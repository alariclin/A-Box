#!/usr/bin/env bash
# ARB M8 (20261204): the dir filter makes the no-confirm orphan
# auto-delete branch reachable for a binary a live process is still
# executing.
#
# GPT claim (r1.out Q2): conflicts = [manifest-proven geo dir +
# manifest-proven orphan binary, unit and config dir both missing].
# Old flow refuses (the dir is a conflict, not an orphan binary);
# new flow filters the dir out, and the remaining orphan binary is
# manifest-managed, so the no-confirm branch deletes it without
# checking whether any process is running it. If the redeploy then
# fails before reinstalling, the next start loses its executable.
# Setup: unit missing, config dir ABSENT (orphan shape), binary =
# a copy of /bin/sleep (executable, manifest F row matches its sha),
# share dir manifest-proven, no residue takeover (orphan branch is
# the path). A background process executes the binary copy.
#   running case: assert must REFUSE (rc!=0) and the binary survives.
#   control (no process): assert deletes the binary (rc=0) — the
#       deliberate R26-H-F-S1-01 no-confirm managed-orphan behaviour,
#       locked in here so the fix does not overreach into prompting.
# Runs against the built install.sh; real 04-registry functions are
# extracted from it, surroundings stubbed (same pattern as
# fx-foreign-dir-manifest.sh). Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }
command -v sleep >/dev/null 2>&1 || { fx_fail 'sleep required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-arb-m8.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
export MSGLOG

S1_PATHS='/usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray /etc/systemd/system/xray.service'
for _p in $S1_PATHS; do
    if [[ -e "$_p" || -L "$_p" ]]; then fx_fail "pre-existing $_p; refusing to model S1 state here"; exit 1; fi
done
SLEEP_PID=''
trap '[[ -n "$SLEEP_PID" ]] && kill "$SLEEP_PID" 2>/dev/null; command rm -rf -- "$T" /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray; true' EXIT

# ---- extract the real 04 module from the built install.sh ----
S=$(grep -n '^managed_auxiliary_paths() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
E=$(grep -n '^save_firewall_rules() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
[[ -n "$S" && -n "$E" ]] || { fx_fail 'cannot locate 04 module range in install.sh'; exit 1; }
E=$((E - 1))
sed -n "${S},${E}p" "$INSTALL_SH" > "$T/mod04.sh"
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/mod04.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE: %s\n' "$*" >> "$MSGLOG"; exit 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }
path_tree_has_mountpoint() { return 1; }
path_tree_or_ancestors_mounted() { return 1; }
same_name_service_unit_path() { printf '%s' ''; return 0; }
abox_owns_service() { return 1; }
abox_owns_config_only_core_dir() { return 1; }
core_family_paths() {
    case "$1" in
        xray) printf '%s\n' /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray ;;
        sing-box) printf '%s\n' /usr/local/bin/sing-box /etc/sing-box ;;
        hysteria) printf '%s\n' /usr/local/bin/hysteria /etc/hysteria ;;
        xray-latest) printf '%s\n' /usr/local/bin/xray-latest /etc/ddr/xray-latest ;;
        *) return 1 ;;
    esac
}

# build_m8: unit missing, config dir ABSENT, binary = copy of sleep,
# share dir present + manifest-proven (D + both F rows), binary F row
# matches the sleep copy. No ABOX_RESIDUE_TAKEOVER (orphan branch).
build_m8() {
    command rm -rf -- /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray
    mkdir -p /usr/local/share/xray
    printf 'fake-geoip-contents-20261204\n' > /usr/local/share/xray/geoip.dat
    printf 'fake-geosite-contents-20261204\n' > /usr/local/share/xray/geosite.dat
    cp -- /bin/sleep /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
    [[ ! -e /etc/systemd/system/xray.service && ! -L /etc/systemd/system/xray.service ]] \
        || { fx_fail 'xray unit appeared during setup'; exit 1; }
    MANIFEST="$T/manifest.tsv"
    {
        printf 'D\txray\t/usr/local/share/xray\t-\n'
        printf 'F\txray\t/usr/local/share/xray/geoip.dat\t%s\n' "$(sha256sum /usr/local/share/xray/geoip.dat | awk '{print $1}')"
        printf 'F\txray\t/usr/local/share/xray/geosite.dat\t%s\n' "$(sha256sum /usr/local/share/xray/geosite.dat | awk '{print $1}')"
        printf 'F\txray\t/usr/local/bin/xray\t%s\n' "$(sha256sum /usr/local/bin/xray | awk '{print $1}')"
    } > "$MANIFEST"
    chmod 600 "$MANIFEST"
    export ABOX_CORE_OWNERSHIP="$MANIFEST"
    unset ABOX_RESIDUE_TAKEOVER || true
}

PASS=0; FAIL=0

# Control: no process runs the binary -> assert deletes it (rc=0),
# the deliberate no-confirm managed-orphan behaviour.
build_m8
( assert_no_foreign_core_conflicts xray ) >"$T/assert-control.out" 2>&1; _rcc=$?
if [[ "$_rcc" == 0 && ! -e /usr/local/bin/xray ]]; then
    PASS=$((PASS+1)); echo 'PASS: control: idle orphan binary auto-deleted (rc=0)'
else
    FAIL=$((FAIL+1)); echo "FAIL: control: expected auto-delete (rc=$_rcc, exists=$([[ -e /usr/local/bin/xray ]] && echo yes || echo no))"
fi

# Running case: a process executes the binary -> assert must refuse
# and the binary must survive.
build_m8
/usr/local/bin/xray 300 & SLEEP_PID=$!
sleep 1
if ! kill -0 "$SLEEP_PID" 2>/dev/null; then fx_fail 'background sleep copy did not start'; exit 1; fi
if [[ "$(readlink "/proc/$SLEEP_PID/exe" 2>/dev/null || true)" != '/usr/local/bin/xray' ]]; then
    fx_fail "background process exe is not /usr/local/bin/xray: $(readlink "/proc/$SLEEP_PID/exe" 2>/dev/null || true)"; exit 1
fi
( assert_no_foreign_core_conflicts xray ) >"$T/assert-running.out" 2>&1; _rcr=$?
if [[ "$_rcr" != 0 && -f /usr/local/bin/xray ]]; then
    PASS=$((PASS+1)); echo "PASS: M8: running binary refused, binary survives (rc=$_rcr)"
else
    FAIL=$((FAIL+1)); echo "FAIL: M8: running binary deleted or assert passed (rc=$_rcr, exists=$([[ -e /usr/local/bin/xray ]] && echo yes || echo no))"
fi
kill "$SLEEP_PID" 2>/dev/null || true; wait "$SLEEP_PID" 2>/dev/null || true; SLEEP_PID=''

echo "arb-m8-running: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
