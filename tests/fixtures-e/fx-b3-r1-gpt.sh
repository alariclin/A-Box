#!/usr/bin/env bash
# B3 GPT re-review arbitration for Batch T1-R1 (20261130): GPT withheld
# sign-off on gpt-6.2-astra review of 10732f7. Two gaps:
#  (1) _tx_archive_has_member returns 1 for BOTH a genuinely absent
#      member and a failed tar listing; the unit matcher turns either
#      into the predate carve-out (rc 0), and the cleanup-only config
#      guard excuses a mismatch unless membership is POSITIVE -- so a
#      corrupt/unlistable pin can still write "rollback: complete".
#  (2) The pin re-verification does not cover cleanup-only resumes:
#      _tx_resume_run dispatches to cleanup-only without consulting the
#      pin's sidecars, so live files matching a TAMPERED pin complete.
# Each check below must FAIL on unmodified code and PASS after the fix.
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r1gpt.XXXXXX)"; chmod 755 "$T"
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
for _fn in _tx_family_unit_path _tx_archive_has_member _tx_family_unit_matches_backup _tx_family_config_matches_backup _tx_family_config_path _tx_family_config_archive_member _tx_resume_cleanup_only _tx_restore_retired_xray_latest _tx_resume_run _tx_reverify_pinned_archive backup_checksum_verify backup_auth_verify backup_auth_verify_with_key_file backup_sidecar_safe backup_hmac_sha256; do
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
TAMPERED_CFG='{"tampered":true}'
mkarchive() { # $1=out $2=with-config(0/1) $3=with-unit(0/1) [$4=cfg-bytes]
    local _out="$1" _wc="${2:-1}" _wu="${3:-1}" _cb="${4:-$GOLD_CFG}"
    local _w="$T/mkarch"; rm -rf "$_w"; mkdir -p "$_w/root/usr/local/etc/xray" "$_w/root/etc/systemd/system" "$_w/meta"
    if [[ "$_wc" == 1 ]]; then printf '%s' "$_cb" > "$_w/root/usr/local/etc/xray/config.json"; fi
    if [[ "$_wu" == 1 ]]; then printf '%s' "$GOLD_UNIT" > "$_w/root/etc/systemd/system/xray.service"; fi
    printf 'xray|1|1|\n' > "$_w/meta/services.state"
    (cd "$_w" && tar --hard-dereference -czf "$_out" root meta) || return 1
    chmod 600 "$_out"
}
sign_pin() { # $1=archive: write .sha256/.hmac sidecars for its CURRENT bytes
    local _a="$1" _h
    sha256sum "$_a" | awk '{print $1"  pin.tar.gz"}' > "$_a.sha256"; chmod 600 "$_a.sha256"
    _h=$(ABOX_HMAC_KEY="$KEYHEX" ABOX_HMAC_FILE="$_a" python3 -I -c 'import hashlib,hmac,os; print(hmac.new(bytes.fromhex(os.environ["ABOX_HMAC_KEY"]), open(os.environ["ABOX_HMAC_FILE"],"rb").read(), hashlib.sha256).hexdigest())')
    printf '%s  pin.tar.gz\n' "$_h" > "$_a.hmac"; chmod 600 "$_a.hmac"
}
KEYHEX='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
export ABOX_BACKUP_KEY="$T/backup.key"
printf '%s\n' "$KEYHEX" > "$ABOX_BACKUP_KEY"; chmod 600 "$ABOX_BACKUP_KEY"
VALIDATE_RC=0

failures=0
check() { # $1=label $2...=test command
    local _label="$1"; shift
    if "$@"; then fx_pass "$_label"; else fx_fail "$_label"; failures=$((failures + 1)); fi
}

# ---- Gap 1a: three-way membership (outer shell, no live paths) ----
ARCH="$T/pin.tar.gz"; mkarchive "$ARCH" 1 1 || exit 1
_tx_archive_has_member "$ARCH" 'root/etc/systemd/system/xray.service'; _rc=$?
check 'GPT-1a membership rc 0 for a present member' test "$_rc" == 0
_tx_archive_has_member "$ARCH" 'root/etc/systemd/system/nope.service'; _rc=$?
check 'GPT-1a membership rc 1 for a genuinely absent member' test "$_rc" == 1
printf 'this is not a gzip tarball\n' > "$T/bad.tar.gz"
_tx_archive_has_member "$T/bad.tar.gz" 'root/etc/systemd/system/xray.service'; _rc=$?
check 'GPT-1a membership rc 2 for a failed listing (not 1)' test "$_rc" == 2

# ---- Gap 1b: listing error must NOT take the predate carve-out ----
# The unit matcher checks membership before touching live paths, so a
# corrupt archive must yield rc 2 (unknown), never rc 0 (predate).
_tx_family_unit_matches_backup xray "$T/bad.tar.gz"; _rc=$?
check 'GPT-1b unit matcher rc 2 on unlistable pin (not predate 0)' test "$_rc" == 2
# Control: a valid archive without a unit member still takes rc 0.
mkarchive "$T/nounit.tar.gz" 1 0 || exit 1
_tx_family_unit_matches_backup xray "$T/nounit.tar.gz"; _rc=$?
check 'GPT-1b unit matcher rc 0 for genuine predate absence (control)' test "$_rc" == 0

# ---- Gap 1c + Gap 2: namespace tests (live paths bound over production) ----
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
source "$T/fn-_tx_resume_run.sh"
source "$T/fn-_tx_reverify_pinned_archive.sh"
source "$T/fn-backup_checksum_verify.sh"
source "$T/fn-backup_auth_verify.sh"
source "$T/fn-backup_auth_verify_with_key_file.sh"
source "$T/fn-backup_sidecar_safe.sh"
source "$T/fn-backup_hmac_sha256.sh"
source "$T/i18n.sh"
source "$T/colors.sh"
export ABOX_LANG=en
export ABOX_DEPLOY_ROLLBACK_STATE_FILE="$T/state"
MSGLOG="$T/msg.log"; SPY="$T/spy.log"
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
effective_init_system() { printf 'systemd\n'; }
validate_backup_archive() { return 0; }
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
TAMPERED_CFG='{"tampered":true}'
setlive() { # $1=cfg-bytes-or-ABSENT $2=unit-bytes-or-ABSENT
    rm -f /usr/local/etc/xray/config.json /etc/systemd/system/xray.service
    [[ "${1:-ABSENT}" != ABSENT ]] && printf '%s' "$1" > /usr/local/etc/xray/config.json
    [[ "${2:-ABSENT}" != ABSENT ]] && printf '%s' "$2" > /etc/systemd/system/xray.service
    chmod 600 /usr/local/etc/xray/config.json /etc/systemd/system/xray.service 2>/dev/null || true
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
KEYHEX='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
export ABOX_BACKUP_KEY="$T/backup.key"
# Gap 1c: corrupt pin + unit absent + config present. Baseline: the unit
# probe excuses the listing error (predate 0), the config probe excuses
# it too (no positive membership), and cleanup writes complete.
PIN="$T/pindir"; rm -rf "$PIN"; mkdir -p "$PIN"
printf 'this is not a gzip tarball\n' > "$PIN/pin.tar.gz"
export ABOX_DEPLOY_TX_TARGETS='xray'
export ABOX_VERIFY_PINNED_WORK="$PIN"
setlive "$GOLD_CFG" ABSENT
: > "$T/state"; : > "$SPY"
_tx_resume_cleanup_only "$PIN" "$PIN/pin.tar.gz"; _rc=$?
check 'GPT-1c cleanup-only refuses on unlistable pin' test "$_rc" != 0
check 'GPT-1c cleanup-only writes no complete on unlistable pin' test "$(grep -c '^rollback: complete$' "$T/state" || true)" == 0
check 'GPT-1c cleanup-only retains the pin on unlistable pin' test -d "$PIN"
# Gap 2: tampered pin (flipped config byte, ORIGINAL sidecars) with live
# files matching the TAMPERED bytes. The resume must refuse at the pin
# re-verification before any dispatch compares live files to the pin.
build_pin_ns() { # $1=orig|tampered: (re)build $PIN/pin.tar.gz
    local _cfg="$GOLD_CFG"
    [[ "${1:-orig}" == tampered ]] && _cfg="$TAMPERED_CFG"
    rm -rf "$PIN"; mkdir -p "$PIN"
    _w="$T/mkarch2"; rm -rf "$_w"; mkdir -p "$_w/root/usr/local/etc/xray" "$_w/root/etc/systemd/system" "$_w/meta"
    printf '%s' "$_cfg" > "$_w/root/usr/local/etc/xray/config.json"
    printf '%s' "$GOLD_UNIT" > "$_w/root/etc/systemd/system/xray.service"
    printf 'xray|1|1|\n' > "$_w/meta/services.state"
    (cd "$_w" && tar --hard-dereference -czf "$PIN/pin.tar.gz" root meta) || return 1
    chmod 600 "$PIN/pin.tar.gz"
}
sign_pin_ns() { # sign the CURRENT pin bytes
    sha256sum "$PIN/pin.tar.gz" | awk '{print $1"  pin.tar.gz"}' > "$PIN/pin.tar.gz.sha256"
    _h=$(ABOX_HMAC_KEY="$KEYHEX" ABOX_HMAC_FILE="$PIN/pin.tar.gz" python3 -I -c 'import hashlib,hmac,os; print(hmac.new(bytes.fromhex(os.environ["ABOX_HMAC_KEY"]), open(os.environ["ABOX_HMAC_FILE"],"rb").read(), hashlib.sha256).hexdigest())')
    printf '%s  pin.tar.gz\n' "$_h" > "$PIN/pin.tar.gz.hmac"
    # backup_sidecar_safe requires 600 root:root (umask 027 makes 640).
    chmod 600 "$PIN/pin.tar.gz.sha256" "$PIN/pin.tar.gz.hmac"
}
run_resume_restored() { # state file already prepared by caller
    : > "$T/state"; : > "$SPY"
    printf 'retry: 2026-11-30T00:00:00Z pid 1 reason test\nstage: restored\n' > "$T/state"
    _tx_resume_run; return $?
}
export ABOX_DEPLOY_TX_TARGETS='xray'
export ABOX_VERIFY_PINNED_WORK="$PIN"
export ABOX_DEPLOY_TX_BACKUP="$PIN/pin.tar.gz"
export ABOX_DEPLOY_TX_KEY_FILE=''
build_pin_ns orig || exit 1
sign_pin_ns
build_pin_ns tampered || exit 1
# Live files match the TAMPERED pin (as if restored from it).
setlive "$TAMPERED_CFG" "$GOLD_UNIT"
run_resume_restored; _rc=$?
check 'GPT-2 resume refuses a tampered pin on the restored dispatch' test "$_rc" != 0
check 'GPT-2 resume writes no complete for a tampered pin' test "$(grep -c '^rollback: complete$' "$T/state" || true)" == 0
check 'GPT-2 resume retains the pin for a tampered pin' test -d "$PIN"
check 'GPT-2 resume records pinned-verify abort' grep -q '^abort pinned-verify' "$SPY"
# Control: the same setup with a VALID pin (sidecars match the pin bytes)
# must still complete through the restored dispatch. Rebuilt fresh so the
# control does not depend on what the tampered test left behind.
build_pin_ns tampered || exit 1
sign_pin_ns
setlive "$TAMPERED_CFG" "$GOLD_UNIT"
export ABOX_DEPLOY_TX_TARGETS='xray'
export ABOX_VERIFY_PINNED_WORK="$PIN"
export ABOX_DEPLOY_TX_BACKUP="$PIN/pin.tar.gz"
export ABOX_DEPLOY_TX_KEY_FILE=''
run_resume_restored; _rc=$?
check 'GPT-2 resume completes with a valid pin (control)' test "$_rc" == 0
check 'GPT-2 resume writes complete with a valid pin (control)' test "$(grep -c '^rollback: complete$' "$T/state" || true)" == 1
check 'GPT-2 resume removes the pin with a valid pin (control)' test ! -d "$PIN"
if (( failures == 0 )); then printf 'ALL B3-R1-GPT-NS CHECKS PASS\n'; exit 0; fi
printf '%s ns check(s) FAILED\n' "$failures" >&2
exit 1
NS_EOF
chmod 755 "$T/ns-test.sh"
if unshare -m bash "$T/ns-test.sh" "$T" > "$T/ns.log" 2>&1; then
    cat "$T/ns.log"
else
    cat "$T/ns.log"
    failures=$((failures + 1))
    fx_fail 'R1-GPT namespace checks (see log above)'
fi

if (( failures == 0 )); then printf 'ALL B3-R1-GPT CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
