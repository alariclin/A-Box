#!/usr/bin/env bash
# M3-B1 Batch 5b fix verification (20261130): P1-1 P1-2 P1-3 P1-4
# P1-13 P1-14 P1-19 (services/status/persistence). Asserts FIXED
# behaviour of the real 04-registry functions extracted from the built
# install.sh. Run via tests/fixtures-e/fx-run-all.sh or standalone
# after `bash build.sh`. Exits non-zero on any failure. Modelling
# mirrors the phase-1 repro fixtures (t07/t10). Real system paths are
# created for the persistence/pidfile tests and removed afterwards.
# Stub notes: the rc-update `del` stub is fixed vs harness2 (its
# `grep -v ... && mv` short-circuits when the deletion empties the
# file, leaving the entry in place); the kill stub for P1-4b is
# stateful (a TERM makes later `kill -0` fail, as a real death would).
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/m3b1-batch5b.XXXXXX)"; chmod 755 "$T"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"; chmod 755 "$ABOX_DIR" "$T"
export ABOX_DIR T
MSGLOG="$T/msg.log"; : > "$MSGLOG"; SPY="$T/spy.log"; : > "$SPY"
EVLOG="$T/ev.log"; : > "$EVLOG"; RC_STATE="$T/rc-state"; : > "$RC_STATE"
export MSGLOG SPY EVLOG RC_STATE
ABOX_ENV="$T/.env"; ABOX_DESIRED_STATE="$T/.desired"; LOCK_FILE="$T/lock"
ABOX_BUILD=test; ABOX_BUILD_EPOCH=0; CORE=xray; MODE=vless; ABOX_LANG=zh
: > "$LOCK_FILE"
export ABOX_ENV ABOX_DESIRED_STATE LOCK_FILE ABOX_BUILD ABOX_BUILD_EPOCH CORE MODE ABOX_LANG
INIT_SYS=systemd
export INIT_SYS

# ---- real-path guards (refuse to overwrite a real install) ----
if [[ -e /run/xray.pid || -L /run/xray.pid ]]; then fx_fail 'a real /run/xray.pid exists; refusing to overwrite it'; exit 1; fi
if [[ -e /etc/systemd/system/A-Box-firewall.service || -L /etc/systemd/system/A-Box-firewall.service ]]; then fx_fail 'a real A-Box-firewall.service exists; refusing to overwrite it'; exit 1; fi
if [[ -e /etc/init.d/A-Box-firewall || -L /etc/init.d/A-Box-firewall ]]; then fx_fail 'a real /etc/init.d/A-Box-firewall exists; refusing to overwrite it'; exit 1; fi
trap 'command rm -rf -- "$T" 2>/dev/null; command rm -f -- /run/xray.pid /etc/systemd/system/A-Box-firewall.service /etc/init.d/A-Box-firewall; exec 8>&- 2>/dev/null; true' EXIT

PASS=0; FAIL=0
ok() { # ok <label> <command...>
    local _label="$1"; shift
    if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label"; fi
}
ok_rc() { # ok_rc <label> <want> <got>
    if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "PASS: $1 (rc=$3)";
    else FAIL=$((FAIL+1)); echo "FAIL: $1 (want rc=$2 got rc=$3)"; fi
}
ok_str() { # ok_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (missing [$_str] in $_file)"; fi
}
ok_not_str() { # ok_not_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then FAIL=$((FAIL+1)); echo "FAIL: $_label (unexpected [$_str] in $_file)";
    else PASS=$((PASS+1)); echo "PASS: $_label"; fi
}
ok_count() { # ok_count <label> <file> <fixed-string> <want-count>
    local _label="$1" _file="$2" _str="$3" _want="$4" _got
    _got=$(grep -Fc -- "$_str" "$_file" 2>/dev/null || true)
    if [[ "$_got" == "$_want" ]]; then PASS=$((PASS+1)); echo "PASS: $_label (count=$_got)";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (want count=$_want got [$_got])"; fi
}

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
MOD04="$T/mod04.sh"
export MOD04

# ---- stubs (defined AFTER sourcing, so they override module helpers) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE:%s\n' "$*" >> "$MSGLOG"; return 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }
path_parent_chain_safe() { return 0; }
same_name_service_unit_path() { printf '%s' "${UNIT_PATH:-}"; return 0; }
abox_owns_service() { case " ${OWNS_SVC:-} " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
service_active_state_value() {
    case "$1" in
        xray) printf '%s\n' "${SVC_XRAY:-0}"; return "${SVC_XRAY_RC:-0}" ;;
        sing-box) printf '%s\n' "${SVC_SINGBOX:-0}"; return "${SVC_SINGBOX_RC:-0}" ;;
        hysteria) printf '%s\n' "${SVC_HY2:-0}"; return "${SVC_HY2_RC:-0}" ;;
        xray-latest) printf '%s\n' "${SVC_XRAYLATEST:-0}"; return "${SVC_XRAYLATEST_RC:-0}" ;;
        A-Box-firewall.service|A-Box-firewall) printf '%s\n' "${SVC_FW:-0}"; return "${SVC_FW_RC:-0}" ;;
        *) printf '%s\n' "${SVC_DEFAULT:-0}"; return "${SVC_DEFAULT_RC:-0}" ;;
    esac
}
service_active_states_batch() { printf '%s\n' "${BATCH_OUT:-}"; return "${BATCH_RC:-0}"; }
systemd_available() { return "${SYSTEMD_RC:-0}"; }
systemctl() {
    printf 'SYSTEMCTL:%s\n' "$*" >> "$SPY"
    case "$1" in
        show) printf '%s\n' "${SYSTEMCTL_SHOW:-disabled}"; return 0 ;;
        *) return "${SYSTEMCTL_RC:-0}" ;;
    esac
}
rc-service() { printf 'RC-SERVICE:%s\n' "$*" >> "$SPY"; return "${RCSERVICE_RC:-0}"; }
rc-update() {
    printf 'RC-UPDATE:%s\n' "$*" >> "$SPY"
    case "$1" in
        # M3-P1-14 (20261130): `rc-update show` with no runlevel
        # lists every service as "service | runlevel" (real OpenRC
        # format); the code enumerates runlevels from it instead of
        # assuming four hardcoded ones.
        show) if [[ -z "${2:-}" ]]; then awk -F: '{print $2" | "$1}' "$RC_STATE" 2>/dev/null; else grep "^${2:-}:" "$RC_STATE" 2>/dev/null | cut -d: -f2-; fi; return "${RCUPDATE_RC:-0}" ;;
        del) grep -v "^${3:-}:${2:-}$" "$RC_STATE" > "$RC_STATE.tmp" 2>/dev/null || true; mv "$RC_STATE.tmp" "$RC_STATE"; return 0 ;;
        add) printf '%s:%s\n' "${3:-}" "${2:-}" >> "$RC_STATE"; return 0 ;;
        *) return 0 ;;
    esac
}
load_abox_env() { return 0; }
clear_abox_env_vars() { return 0; }
get_desired_state() { printf '%s\n' "${DESIRED:-xray-vless}"; return 0; }
get_traffic_block_period() { printf '%s\n' "${PERIOD:-}"; return 0; }
read_ip_pref() { printf 'dual\n'; }
shortcut_primary_paths() { printf '%s\n' "$T/ab" "$T/abox"; }

echo '=== P1-1: status builders include xray-latest ==='
OWNS_SVC='xray sing-box hysteria xray-latest'
SVC_XRAY=0; SVC_SINGBOX=0; SVC_HY2=0; SVC_XRAYLATEST=1
SVC_XRAY_RC=0; SVC_SINGBOX_RC=0; SVC_HY2_RC=0; SVC_XRAYLATEST_RC=0
BATCH_OUT='xray:0
sing-box:0
hysteria:0
xray-latest:1'; BATCH_RC=0
build_status_str > "$T/p11-str.out" 2>&1; _rc=$?
ok_rc 'P1-1 build_status_str rc' 0 "$_rc"
ok_str 'P1-1 build_status_str mentions xray-latest' "$T/p11-str.out" 'xray-latest'
ok_not_str 'P1-1 build_status_str does not report all stopped' "$T/p11-str.out" '已停止'
managed_services_active > "$T/p11-act.out" 2>&1; _rc=$?
ok_rc 'P1-1 managed_services_active rc (0=active, xray-latest running)' 0 "$_rc"
show_status_report > "$T/p11-rep.out" 2>&1; _rc=$?
ok_rc 'P1-1 show_status_report rc' 0 "$_rc"
ok_str 'P1-1 report lists xray-latest as active' "$T/p11-rep.out" 'xray-latest=active'
# M3-B6 (20261130): the Services label goes through tr_msg now, so
# under the stubbed tr_msg it prints as the key marker, not the
# English literal. (The real-table rendering is covered by the
# batch6 fixture's i18n section.)
ok_str 'P1-1 report lists the other three as inactive' "$T/p11-rep.out" 'tr_msg:dp_status_services: xray=inactive sing-box=inactive hysteria=inactive xray-latest=active'
# Control: stop_all_managed_services DOES visit xray-latest (the
# inconsistency P1-1 repairs: the stop path already treated it as
# managed, the status builders did not).
: > "$SPY"
stop_abox_service() { printf 'STOP:%s\n' "$*" >> "$SPY"; return 0; }
kill_managed_residual_pids() { printf 'KILLRESID\n' >> "$SPY"; return 0; }
stop_all_managed_services > "$T/p11-stop.out" 2>&1; _rc=$?
ok_rc 'P1-1 control stop_all rc' 0 "$_rc"
ok_str 'P1-1 control stop_all visits xray-latest' "$SPY" 'STOP:xray-latest'
# Restore the real module functions the control overrode, then
# re-apply the shortcut override the later tests need.
source "$MOD04"
shortcut_primary_paths() { printf '%s\n' "$T/ab" "$T/abox"; }

echo '=== P1-2: managed_services_active treats an invalid value as unknown ==='
OWNS_SVC='xray sing-box hysteria'
SVC_XRAY=bogus; SVC_SINGBOX=bogus; SVC_HY2=bogus
SVC_XRAY_RC=0; SVC_SINGBOX_RC=0; SVC_HY2_RC=0
BATCH_OUT=''; BATCH_RC=0
managed_services_active > "$T/p12.out" 2>&1; _rc=$?
ok_rc 'P1-2 managed_services_active rc (2=unknown, not 1=inactive)' 2 "$_rc"
build_status_str > "$T/p12-str.out" 2>&1; _rc=$?
ok_str 'P1-2 contrast: build_status_str marks the same values unknown' "$T/p12-str.out" '服务状态未知'
# Control: a successful query with value 0 is still inactive (rc 1),
# and value 1 is still active (rc 0).
SVC_XRAY=0; SVC_SINGBOX=0; SVC_HY2=0
managed_services_active > "$T/p12c.out" 2>&1; _rc=$?
ok_rc 'P1-2 control all 0 -> inactive (rc 1)' 1 "$_rc"
SVC_XRAY=1
managed_services_active > "$T/p12d.out" 2>&1; _rc=$?
ok_rc 'P1-2 control one 1 -> active (rc 0)' 0 "$_rc"

echo '=== P1-3: managed_service_pid rejects a two-field pidfile ==='
INIT_SYS=openrc
export INIT_SYS
printf '12\n34\n' > /run/xray.pid
chmod 644 /run/xray.pid
pid_exe_matches() { printf 'PIDEXE:%s %s\n' "$1" "$2" >> "$SPY"; return 0; }
: > "$SPY"
managed_service_pid xray > "$T/p13.out" 2>&1; _rc=$?
ok_rc 'P1-3 managed_service_pid rc (1=rejected, not 0)' 1 "$_rc"
ok_not_str 'P1-3 no concatenated 1234 is printed' "$T/p13.out" '1234'
ok_not_str 'P1-3 downstream check never received a synthesised pid' "$SPY" 'PIDEXE:1234'
rm -f /run/xray.pid
# Control: a clean single-field pidfile still works (our own shell pid).
printf '%s\n' "$$" > /run/xray.pid
chmod 644 /run/xray.pid
: > "$SPY"
managed_service_pid xray > "$T/p13c.out" 2>&1; _rc=$?
ok_rc 'P1-3 control clean pidfile rc' 0 "$_rc"
ok_str 'P1-3 control clean pidfile prints our pid' "$T/p13c.out" "$$"
ok_str 'P1-3 control downstream check received the real pid' "$SPY" "PIDEXE:$$ /usr/local/bin/xray"
rm -f /run/xray.pid
INIT_SYS=systemd
export INIT_SYS
# Restore the real pid_exe_matches the P1-3 stub overrode.
source "$MOD04"
shortcut_primary_paths() { printf '%s\n' "$T/ab" "$T/abox"; }

echo '=== P1-4a: proc_starttime failure is unverified, not success ==='
OWNS_SVC='xray sing-box hysteria xray-latest'
: > "$EVLOG"
managed_service_pid() { printf '%s\n' '99999'; return 0; }
pid_exe_matches() { printf 'PIDEXE:%s\n' "$1" >> "$EVLOG"; return 0; }
proc_starttime() { printf 'PROCST:%s\n' "$1" >> "$EVLOG"; return 1; }
kill() { printf 'KILL:%s\n' "$*" >> "$EVLOG"; return 0; }
kill_managed_residual_pids > "$T/p14a.out" 2>&1; _rc=$?
ok_rc 'P1-4a kill_managed_residual_pids rc (1=unverified, not 0=success)' 1 "$_rc"
ok_str 'P1-4a starttime lookups happened and failed' "$EVLOG" 'PROCST:99999'
ok_not_str 'P1-4a no signal was ever attempted' "$EVLOG" 'KILL:'
unset -f kill
# Restore the real module functions the P1-4a stubs overrode.
source "$MOD04"
shortcut_primary_paths() { printf '%s\n' "$T/ab" "$T/abox"; }

echo '=== P1-4b: TERM loop re-verifies each candidate before its signal ==='
# Single service so the event sequence is exact: collection check,
# live-filter check, TERM-loop recheck, KILL-loop check, poll check.
# The starttime changes after the live filter (pid reuse); the TERM
# loop must now refuse like the KILL loop already did.
OWNS_SVC='xray'
: > "$EVLOG"; : > "$SPY"; printf '0\n' > "$T/pst-count"; rm -f "$T/killed"
managed_service_pid() { printf '%s\n' '99999'; return 0; }
pid_exe_matches() { printf 'PIDEXE:%s\n' "$1" >> "$SPY"; return 0; }
proc_starttime() {
    local _n
    _n=$(cat "$T/pst-count"); _n=$(( _n + 1 )); printf '%s\n' "$_n" > "$T/pst-count"
    printf 'PROCST#%s\n' "$_n" >> "$EVLOG"
    if (( _n <= 2 )); then printf '100\n'; else printf '200\n'; fi
    return 0
}
kill() {
    printf 'KILL:%s\n' "$*" >> "$EVLOG"
    case "$1" in
        -0) [[ -f "$T/killed" ]] && return 1 || return 0 ;;
        -TERM|-KILL) : > "$T/killed"; return 0 ;;
        *) return 0 ;;
    esac
}
kill_managed_residual_pids > "$T/p14b.out" 2>&1; _rc=$?
ok_rc 'P1-4b kill_managed_residual_pids rc' 0 "$_rc"
ok_not_str 'P1-4b no TERM was sent after the identity changed' "$EVLOG" 'KILL:-TERM 99999'
ok_not_str 'P1-4b no KILL was sent' "$EVLOG" 'KILL:-KILL'
ok_count 'P1-4b all five verification points ran (collection, live, TERM-recheck, KILL-recheck, poll)' "$EVLOG" 'PROCST#' 5
unset -f kill
source "$MOD04"
shortcut_primary_paths() { printf '%s\n' "$T/ab" "$T/abox"; }

# Control: when the identity does NOT change, the TERM is sent (the
# recheck passes) and no KILL follows (the process "dies" on TERM).
: > "$EVLOG"; : > "$SPY"; printf '0\n' > "$T/pst-count"; rm -f "$T/killed"
managed_service_pid() { printf '%s\n' '99999'; return 0; }
pid_exe_matches() { printf 'PIDEXE:%s\n' "$1" >> "$SPY"; return 0; }
proc_starttime() {
    local _n
    _n=$(cat "$T/pst-count"); _n=$(( _n + 1 )); printf '%s\n' "$_n" > "$T/pst-count"
    printf 'PROCST#%s\n' "$_n" >> "$EVLOG"
    printf '100\n'
    return 0
}
kill() {
    printf 'KILL:%s\n' "$*" >> "$EVLOG"
    case "$1" in
        -0) [[ -f "$T/killed" ]] && return 1 || return 0 ;;
        -TERM|-KILL) : > "$T/killed"; return 0 ;;
        *) return 0 ;;
    esac
}
kill_managed_residual_pids > "$T/p14c.out" 2>&1; _rc=$?
ok_rc 'P1-4b control stable identity rc' 0 "$_rc"
ok_str 'P1-4b control TERM was sent when the identity held' "$EVLOG" 'KILL:-TERM 99999'
ok_not_str 'P1-4b control no KILL (process died on TERM)' "$EVLOG" 'KILL:-KILL'
ok_count 'P1-4b control three verification points ran (collection, live, TERM-recheck)' "$EVLOG" 'PROCST#' 3
unset -f kill
source "$MOD04"
shortcut_primary_paths() { printf '%s\n' "$T/ab" "$T/abox"; }

echo '=== P1-13: foreign init artefact is refused before any mutation ==='
mkdir -p /etc/systemd/system /etc/init.d
printf '%s\n' '# Managed by A-Box' '[Unit]' 'Description=test' > /etc/systemd/system/A-Box-firewall.service
printf '%s\n' '#!/sbin/openrc-run' '# foreign init script, no A-Box marker' > /etc/init.d/A-Box-firewall
SVC_FW=0; SYSTEMCTL_RC=0; SYSTEMCTL_SHOW=disabled
: > "$SPY"
remove_abox_firewall_persistence > "$T/p113.out" 2>&1; _rc=$?
ok_rc 'P1-13 remove_abox_firewall_persistence rc (1=refused)' 1 "$_rc"
if [[ -e /etc/systemd/system/A-Box-firewall.service ]]; then PASS=$((PASS+1)); echo 'PASS: P1-13 managed unit survived the refusal';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-13 managed unit was deleted before the refusal'; fi
if [[ -e /etc/init.d/A-Box-firewall ]]; then PASS=$((PASS+1)); echo 'PASS: P1-13 foreign OpenRC script still present';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-13 foreign script vanished'; fi
ok_not_str 'P1-13 no mutation was attempted (no systemctl call)' "$SPY" 'SYSTEMCTL:'
ok_not_str 'P1-13 no mutation was attempted (no rc-service call)' "$SPY" 'RC-SERVICE:'
rm -f /etc/systemd/system/A-Box-firewall.service /etc/init.d/A-Box-firewall

echo '=== P1-14: boot-only entry is removed before the script is unlinked ==='
printf '%s\n' '#!/sbin/openrc-run' '# Managed by A-Box' 'command="/bin/true"' > /etc/init.d/A-Box-firewall
printf '%s\n' 'boot:A-Box-firewall' 'default:other-service' > "$RC_STATE"
SVC_FW=0; RCSERVICE_RC=0
: > "$SPY"
remove_abox_firewall_persistence > "$T/p114.out" 2>&1; _rc=$?
ok_rc 'P1-14 remove_abox_firewall_persistence rc (0=success)' 0 "$_rc"
if [[ ! -e /etc/init.d/A-Box-firewall ]]; then PASS=$((PASS+1)); echo 'PASS: P1-14 managed script was unlinked';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-14 script survived'; rm -f /etc/init.d/A-Box-firewall; fi
if grep -q '^boot:A-Box-firewall$' "$RC_STATE"; then FAIL=$((FAIL+1)); echo 'FAIL: P1-14 boot entry still lists the deleted service (dangling)';
else PASS=$((PASS+1)); echo 'PASS: P1-14 boot entry was removed'; fi
if grep -q '^default:other-service$' "$RC_STATE"; then PASS=$((PASS+1)); echo 'PASS: P1-14 unrelated default entry untouched';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-14 unrelated default entry was disturbed'; fi
# Control: the old default-only path still works.
printf '%s\n' '#!/sbin/openrc-run' '# Managed by A-Box' 'command="/bin/true"' > /etc/init.d/A-Box-firewall
printf '%s\n' 'default:A-Box-firewall' 'boot:other-service' > "$RC_STATE"
: > "$SPY"
remove_abox_firewall_persistence > "$T/p114c.out" 2>&1; _rc=$?
ok_rc 'P1-14 control default entry rc (0=success)' 0 "$_rc"
if [[ ! -e /etc/init.d/A-Box-firewall ]]; then PASS=$((PASS+1)); echo 'PASS: P1-14 control script was unlinked';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-14 control script survived'; rm -f /etc/init.d/A-Box-firewall; fi
if grep -q '^default:A-Box-firewall$' "$RC_STATE"; then FAIL=$((FAIL+1)); echo 'FAIL: P1-14 control default entry still lists the deleted service';
else PASS=$((PASS+1)); echo 'PASS: P1-14 control default entry was removed'; fi
if grep -q '^boot:other-service$' "$RC_STATE"; then PASS=$((PASS+1)); echo 'PASS: P1-14 control unrelated boot entry untouched';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-14 control unrelated boot entry was disturbed'; fi
# M3-P1-14 (GPT arbitration, 20261130): a custom runlevel must be
# enumerated too -- the old code only checked boot/default/sysinit/
# shutdown, so a custom entry survived the unlink (dangling).
printf '%s\n' '#!/sbin/openrc-run' '# Managed by A-Box' 'command="/bin/true"' > /etc/init.d/A-Box-firewall
printf '%s\n' 'custom:A-Box-firewall' 'boot:other-service' > "$RC_STATE"
: > "$SPY"
remove_abox_firewall_persistence > "$T/p114x.out" 2>&1; _rc=$?
ok_rc 'P1-14 custom runlevel rc (0=success)' 0 "$_rc"
if grep -q '^custom:A-Box-firewall$' "$RC_STATE"; then FAIL=$((FAIL+1)); echo 'FAIL: P1-14 custom entry still lists the deleted service (dangling)';
else PASS=$((PASS+1)); echo 'PASS: P1-14 custom runlevel entry was removed'; fi
if grep -q '^boot:other-service$' "$RC_STATE"; then PASS=$((PASS+1)); echo 'PASS: P1-14 custom unrelated boot entry untouched';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-14 custom unrelated boot entry was disturbed'; fi
: > "$RC_STATE"

echo '=== P1-19: show_status_report leaves the caller fd 8 alone ==='
OWNS_SVC='xray sing-box hysteria xray-latest'
SVC_XRAY=0; SVC_SINGBOX=0; SVC_HY2=0; SVC_XRAYLATEST=1
BATCH_OUT='xray:0
sing-box:0
hysteria:0
xray-latest:1'; BATCH_RC=0
ABOX_LANG=zh
: > "$T/sentinel8"
exec 8>"$T/sentinel8"
show_status_report > "$T/p119.out" 2>&1; _rc=$?
ok_rc 'P1-19 show_status_report rc' 0 "$_rc"
ok_str 'P1-19 report still printed' "$T/p119.out" 'A-Box status'
ok_str 'P1-19 report lists xray-latest' "$T/p119.out" 'xray-latest=active'
if { true >&8; } 2>/dev/null; then PASS=$((PASS+1)); echo 'PASS: P1-19 caller fd 8 is still open after the call';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-19 caller fd 8 was closed by the call'; fi
if [[ -s "$T/sentinel8" ]]; then FAIL=$((FAIL+1)); echo 'FAIL: P1-19 sentinel file got data';
else PASS=$((PASS+1)); echo 'PASS: P1-19 sentinel file stayed empty'; fi
# M3-P1-19 (GPT arbitration, 20261130): `true >&8` only proves fd 8
# is open to SOMETHING writable -- the call could have reopened it
# onto another file. Write a token through fd 8 and require it to
# land in the ORIGINAL sentinel.
if printf 'P119-TOKEN\n' >&8 2>/dev/null && grep -Fq 'P119-TOKEN' "$T/sentinel8" 2>/dev/null; then PASS=$((PASS+1)); echo 'PASS: P1-19 fd 8 still points at the original sentinel (token landed)';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-19 fd 8 no longer points at the original sentinel'; fi
exec 8>&-

echo "RESULT: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]]
