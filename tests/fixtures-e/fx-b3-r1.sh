#!/usr/bin/env bash
# B3 Batch T1-R1 fix verification (20261130): R1-19, R1-21d.
# Asserts FIXED behaviour of the REAL functions extracted from the built
# install.sh. The A1 namespace cases r1-19/r1-21d/r1-21a-c verify the full
# rollback/resume path; this fixture pins the new gates at the unit
# level so a later refactor cannot silently drop them.
#
# R1-19 live-path tests run inside `unshare -m` with $T/root bound over
# the production paths: the helpers derive the archive member as
# "root${live-path}", so the live paths must be the production ones
# (relocating them breaks the member mapping). Nothing on the real
# system is touched -- the mounts live only in the new namespace.
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r1.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
export ABOX_LANG=en
export ABOX_DEPLOY_ROLLBACK_STATE_FILE="$T/state"
: > "$T/state"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
for _fn in _tx_family_unit_path _tx_archive_has_member _tx_family_unit_matches_backup _tx_family_config_matches_backup _tx_family_config_path _tx_family_config_archive_member _tx_resume_cleanup_only _tx_restore_retired_xray_latest _tx_reverify_pinned_archive backup_checksum_verify backup_auth_verify backup_auth_verify_with_key_file backup_sidecar_safe backup_hmac_sha256; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done
fx_extract_i18n "$T/i18n.sh" || exit 1
# shellcheck disable=SC1091
source "$T/i18n.sh"
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
validate_backup_archive() { return "${VALIDATE_RC:-0}"; }

GOLD_CFG='{"inbounds":[],"outbounds":[]}'
GOLD_UNIT='[Unit]
Description=xray
[Service]
ExecStart=/usr/local/bin/xray run
'
mkarchive() { # $1=out $2=with-config(0/1) $3=with-unit(0/1) [$4=unit-bytes] [$5=cfg-bytes]
    local _out="$1" _wc="${2:-1}" _wu="${3:-1}" _ub="${4:-$GOLD_UNIT}" _cb="${5:-$GOLD_CFG}"
    local _w="$T/mkarch"; rm -rf "$_w"; mkdir -p "$_w/root/usr/local/etc/xray" "$_w/root/etc/systemd/system" "$_w/meta"
    if [[ "$_wc" == 1 ]]; then printf '%s' "$_cb" > "$_w/root/usr/local/etc/xray/config.json"; fi
    if [[ "$_wu" == 1 ]]; then printf '%s' "$_ub" > "$_w/root/etc/systemd/system/xray.service"; fi
    printf 'xray|1|1|\n' > "$_w/meta/services.state"
    (cd "$_w" && tar --hard-dereference -czf "$_out" root meta) || return 1
    chmod 600 "$_out"
}

# ---- R1-21d pin re-verification (no live paths; outer shell) ----
ARCH="$T/pin.tar.gz"; mkarchive "$ARCH" 1 1 || exit 1
KEYHEX='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
export ABOX_BACKUP_KEY="$T/backup.key"
printf '%s\n' "$KEYHEX" > "$ABOX_BACKUP_KEY"; chmod 600 "$ABOX_BACKUP_KEY"
sha256sum "$ARCH" | awk '{print $1"  pin.tar.gz"}' > "$ARCH.sha256"; chmod 600 "$ARCH.sha256"
HMAC=$(ABOX_HMAC_KEY="$KEYHEX" ABOX_HMAC_FILE="$ARCH" python3 -I -c 'import hashlib,hmac,os; print(hmac.new(bytes.fromhex(os.environ["ABOX_HMAC_KEY"]), open(os.environ["ABOX_HMAC_FILE"],"rb").read(), hashlib.sha256).hexdigest())')
printf '%s  pin.tar.gz\n' "$HMAC" > "$ARCH.hmac"; chmod 600 "$ARCH.hmac"
VALIDATE_RC=0
failures=0
check() { # $1=label $2...=test command
    local _label="$1"; shift
    if "$@"; then fx_pass "$_label"; else fx_fail "$_label"; failures=$((failures + 1)); fi
}
_tx_reverify_pinned_archive "$ARCH" ''; _rc=$?
check 'R1-21d reverify rc 0 on untampered pin' test "$_rc" == 0
printf 'Z' >> "$ARCH"
_tx_reverify_pinned_archive "$ARCH" ''; _rc=$?
check 'R1-21d reverify rc 1 on flipped pin (original sidecars kept)' test "$_rc" != 0

# ---- R1-19: live-path tests inside a mount namespace ----
# The namespace script re-sources the same extracted functions and
# runs the matcher + cleanup-only gates against the production paths
# with $T/root bound over them.
ROOT="$T/root"
mkdir -p "$ROOT/usr/local/etc/xray" "$ROOT/etc/systemd/system"
cat > "$T/ns-test.sh" <<'NS_EOF'
#!/usr/bin/env bash
set -u
T="${1:?}"
source "$T/fn-_tx_family_unit_path.sh"
source "$T/fn-_tx_archive_has_member.sh"
source "$T/fn-_tx_family_unit_matches_backup.sh"
source "$T/fn-_tx_family_config_matches_backup.sh"
source "$T/fn-_tx_family_config_path.sh"
source "$T/fn-_tx_family_config_archive_member.sh"
source "$T/fn-_tx_resume_cleanup_only.sh"
source "$T/fn-_tx_restore_retired_xray_latest.sh"
source "$T/i18n.sh"
source "$T/colors.sh"
export ABOX_LANG=en
export ABOX_DEPLOY_ROLLBACK_STATE_FILE="$T/state"
MSGLOG="$T/msg.log"; SPY="$T/spy.log"
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
effective_init_system() { printf 'systemd\n'; }
_rollback_record_abort() { printf 'abort %s %s\n' "$1" "${2:-1}" >> "$SPY"; return "${2:-1}"; }
rollback_restart_services_from_backup() { printf 'restart-from-backup %s\n' "$1" >> "$SPY"; return 0; }
standalone_preserve_cleanup() { return 0; }
_tx_clear_services_state_snapshot() { ABOX_DEPLOY_TX_STATE_SNAPSHOT=''; return 0; }
failures=0
check() { local _label="$1"; shift; if "$@"; then printf 'PASS: %s\n' "$_label"; else printf 'FAIL: %s\n' "$_label" >&2; failures=$((failures + 1)); fi; }
GOLD_CFG='{"inbounds":[],"outbounds":[]}'
GOLD_UNIT='[Unit]
Description=xray
[Service]
ExecStart=/usr/local/bin/xray run
'
setlive() { # $1=cfg-bytes-or-ABSENT $2=unit-bytes-or-ABSENT
    rm -f /usr/local/etc/xray/config.json /etc/systemd/system/xray.service
    [[ "${1:-ABSENT}" != ABSENT ]] && printf '%s' "$1" > /usr/local/etc/xray/config.json
    [[ "${2:-ABSENT}" != ABSENT ]] && printf '%s' "$2" > /etc/systemd/system/xray.service
    chmod 600 /usr/local/etc/xray/config.json /etc/systemd/system/xray.service 2>/dev/null || true
}
mkarchive_ns() { # $1=out $2=with-config $3=with-unit
    local _out="$1" _wc="${2:-1}" _wu="${3:-1}"
    local _w="$T/mkarch-ns"; rm -rf "$_w"; mkdir -p "$_w/root/usr/local/etc/xray" "$_w/root/etc/systemd/system" "$_w/meta"
    [[ "$_wc" == 1 ]] && printf '%s' "$GOLD_CFG" > "$_w/root/usr/local/etc/xray/config.json"
    [[ "$_wu" == 1 ]] && printf '%s' "$GOLD_UNIT" > "$_w/root/etc/systemd/system/xray.service"
    printf 'xray|1|1|\n' > "$_w/meta/services.state"
    (cd "$_w" && tar --hard-dereference -czf "$_out" root meta) || return 1
    chmod 600 "$_out"
}
# G4: the bind mount point /usr/local/etc/xray is created on the REAL
# filesystem (a mount namespace isolates mounts, not directory
# creation), so remove it on exit when this fixture created it --
# otherwise the leaked empty directory makes the foreign-dir
# fixtures refuse to model. Bind-mount cleanup discipline: umount
# FIRST, then rmdir the (empty) mount point only -- never rm -rf a
# mount alias -- and assert the bind source survived.
_ns_created_xray_dir=0
[[ -d /usr/local/etc/xray ]] || _ns_created_xray_dir=1
_ns_cleanup() {
    local _rc=$?
    umount /usr/local/etc/xray 2>/dev/null || true
    umount /etc/systemd/system 2>/dev/null || true
    if (( _ns_created_xray_dir == 1 )); then
        rmdir /usr/local/etc/xray 2>/dev/null || true
    fi
    if [[ ! -d "$T/root/usr/local/etc/xray" ]]; then
        printf 'FAIL: bind source vanished after mount-point cleanup\n' >&2
        exit 1
    fi
    exit "$_rc"
}
trap '_ns_cleanup' EXIT
mkdir -p /usr/local/etc/xray /etc/systemd/system
mount --bind "$T/root/usr/local/etc/xray" /usr/local/etc/xray || exit 1
mount --bind "$T/root/etc/systemd/system" /etc/systemd/system || exit 1
ARCH="$T/pin-ns.tar.gz"; mkarchive_ns "$ARCH" 1 1 || exit 1
setlive "$GOLD_CFG" "$GOLD_UNIT"
_tx_family_unit_matches_backup xray "$ARCH"; _rc=$?
check 'R1-19 unit matcher rc 0 when unit restored' test "$_rc" == 0
setlive "$GOLD_CFG" ABSENT
_tx_family_unit_matches_backup xray "$ARCH"; _rc=$?
check 'R1-19 unit matcher rc 1 when unit absent' test "$_rc" == 1
setlive "$GOLD_CFG" '[Unit]
Description=xray-tampered
'
_tx_family_unit_matches_backup xray "$ARCH"; _rc=$?
check 'R1-19 unit matcher rc 1 when unit differs' test "$_rc" == 1
mkarchive_ns "$ARCH" 1 0 || exit 1
setlive "$GOLD_CFG" ABSENT
_tx_family_unit_matches_backup xray "$ARCH"; _rc=$?
check 'R1-19 unit matcher rc 0 when archive carries no unit (predate)' test "$_rc" == 0
# cleanup-only choke point
mkarchive_ns "$ARCH" 1 1 || exit 1
PIN="$T/pindir"; rm -rf "$PIN"; mkdir -p "$PIN"; cp "$ARCH" "$PIN/pin.tar.gz"; chmod 600 "$PIN/pin.tar.gz"
export ABOX_DEPLOY_TX_TARGETS='xray'
export ABOX_VERIFY_PINNED_WORK="$PIN"
setlive "$GOLD_CFG" ABSENT
: > "$T/state"; : > "$SPY"
export ABOX_DEPLOY_TX_TARGETS='xray'
_tx_resume_cleanup_only "$PIN" "$PIN/pin.tar.gz"; _rc=$?
check 'R1-19 cleanup-only refuses with unit absent' test "$_rc" != 0
check 'R1-19 cleanup-only writes no complete with unit absent' test "$(grep -c '^rollback: complete$' "$T/state" || true)" == 0
check 'R1-19 cleanup-only retains the pin on refusal' test -d "$PIN"
check 'R1-19 cleanup-only records resume-verify abort' grep -q '^abort resume-verify' "$SPY"
setlive "$GOLD_CFG" "$GOLD_UNIT"
: > "$T/state"; : > "$SPY"
export ABOX_DEPLOY_TX_TARGETS='xray'
_tx_resume_cleanup_only "$PIN" "$PIN/pin.tar.gz"; _rc=$?
check 'R1-19 cleanup-only completes when unit+config restored' test "$_rc" == 0
check 'R1-19 cleanup-only writes complete when restored' test "$(grep -c '^rollback: complete$' "$T/state" || true)" == 1
check 'R1-19 cleanup-only removes the pin on success' test ! -d "$PIN"
rm -rf "$PIN"; mkdir -p "$PIN"; cp "$ARCH" "$PIN/pin.tar.gz"; chmod 600 "$PIN/pin.tar.gz"
setlive '{"tampered":true}' "$GOLD_UNIT"
: > "$T/state"
export ABOX_DEPLOY_TX_TARGETS='xray'
_tx_resume_cleanup_only "$PIN" "$PIN/pin.tar.gz"; _rc=$?
check 'R1-19 cleanup-only refuses when archived config differs live' test "$_rc" != 0
check 'R1-19 cleanup-only retains the pin on config refusal' test -d "$PIN"
mkarchive_ns "$ARCH" 0 1 || exit 1
rm -rf "$PIN"; mkdir -p "$PIN"; cp "$ARCH" "$PIN/pin.tar.gz"; chmod 600 "$PIN/pin.tar.gz"
setlive ABSENT "$GOLD_UNIT"
: > "$T/state"
export ABOX_DEPLOY_TX_TARGETS='xray'
_tx_resume_cleanup_only "$PIN" "$PIN/pin.tar.gz"; _rc=$?
check 'R1-19 cleanup-only passes when config member predates the backup' test "$_rc" == 0
if (( failures == 0 )); then printf 'ALL B3-R1-NS CHECKS PASS\n'; exit 0; fi
printf '%s ns check(s) FAILED\n' "$failures" >&2
exit 1
NS_EOF
chmod 755 "$T/ns-test.sh"
if unshare -m bash "$T/ns-test.sh" "$T" > "$T/ns.log" 2>&1; then
    cat "$T/ns.log"
else
    cat "$T/ns.log"
    failures=$((failures + 1))
    fx_fail 'R1-19 namespace checks (see log above)'
fi

if (( failures == 0 )); then printf 'ALL B3-R1 CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
