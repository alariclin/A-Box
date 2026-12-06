#!/usr/bin/env bash
# B3 GPT re-review arbitration for Batch T1-R5 (20261130): GPT withheld
# sign-off on gpt-6.2-astra review of 2dada3e. Each check below must FAIL
# on unmodified code (reproducing a GPT CONFIRMED item) and PASS after
# the fix. Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or
# standalone after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/b3-r5gpt.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
CFG="$T/config.json"
export XRAY_SLOT_CFG="$CFG"
unset ABOX_ENV
export VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201
export VLESS_ENC_DECRYPTION='mlkem768x25519plus.native.600s.cccccccccccccccccccccccccccccccc'
export VLESS_ENC_ENCRYPTION='mlkem768x25519plus.native.0rtt.dddddddddddddddddddddddddddddddd'
export ABOX_LANG=en
export RESTART_COUNT=0 ENVSET_COUNT=0

XRAY_CREATED=0
if [[ ! -e /usr/local/bin/xray ]]; then
    cat > /usr/local/bin/xray <<'EOF_XRAY'
#!/bin/bash
# fake xray: run -test validates JSON; vlessenc prints a fixed pair.
if [[ "$1" == 'run' && "$2" == '-test' ]]; then
    jq empty "$4" >/dev/null 2>&1
    exit $?
fi
exit 0
EOF_XRAY
    chmod 755 /usr/local/bin/xray
    XRAY_CREATED=1
fi
_trap_cleanup() {
    (( XRAY_CREATED == 1 )) && command rm -f -- /usr/local/bin/xray
    command rm -f -- /tmp/A-Box-xray-enc-bak.DECOY999
    command rm -rf -- "$T"
    true
}
trap '_trap_cleanup' EXIT

# ---- extract the REAL ENC functions from the built install.sh ----
for _fn in _vless_enc_restore_bak _vless_enc_apply_inbounds _vless_enc_build_inbounds vless_enc_pick_ports _vless_enc_saved_port_ok _vless_enc_ready _vless_enc_rollback_enable vless_enc_enable vless_enc_disable _xrc_port_entry_members allow_enc_tcp_if_present env_set_value env_quote; do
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
jsonc_strip_comments() { cat -- "$1"; }
install_file_atomically() { command cp -- "$1" "$2" && chmod 600 -- "$2"; }
prepare_abox_runtime_permissions() { printf 'perm %s\n' "$1" >> "$SPY"; return "${PERM_RC:-0}"; }
# Service-state model: $T/svc-up exists iff the service is up.
# RESTART_MODE: '' (default: return RESTART_RC, state untouched),
# stop-fail (stop then fail, every call), stop-fail-then-ok (first call
# stops+fails, later calls start+ok). RESTART_FAIL_NTH=N fails call N.
restart_service_soft() {
    printf 'restart %s\n' "$1" >> "$SPY"
    local _rs_n=$(( ${RESTART_COUNT:-0} + 1 )); RESTART_COUNT="$_rs_n"; export RESTART_COUNT
    if [[ -n "${RESTART_FAIL_NTH:-}" && "$_rs_n" == "$RESTART_FAIL_NTH" ]]; then return 1; fi
    case "${RESTART_MODE:-}" in
        stop-fail) command rm -f -- "$T/svc-up"; return 1 ;;
        stop-fail-then-ok)
            if (( _rs_n == 1 )); then command rm -f -- "$T/svc-up"; return 1; fi
            : > "$T/svc-up"; return 0 ;;
        *) return "${RESTART_RC:-0}" ;;
    esac
}
vless_enc_ensure_pair() { return 0; }
vless_enc_pick_ports() { return 0; }
_vless_enc_ready() { return "${READY_RC:-0}"; }
load_abox_env() { return 0; }
users_reg_ensure() { return 0; }
refresh_subscription_after_deploy() { return 0; }
remove_abox_native_firewall_rule() {
    printf 'remove-fw %s %s\n' "$1" "$2" >> "$SPY"
    if [[ -n "${REMOVE_FAIL:-}" && "$1" == "$REMOVE_FAIL" ]]; then return 1; fi
    return "${REMOVE_RC:-0}"
}
allow_enc_tcp_if_present() {
    printf 'allow %s\n' "$1" >> "$SPY"
    if [[ "${ALLOW_FAIL:-}" == "$1" ]]; then return "${ALLOW_RC:-1}"; fi
    return 0
}
# env_set_value wrapper: default = old spy stub (log + ENVSET_RC);
# ENVSET_REAL=1 delegates to the real function (ABOX_ENV must exist);
# ENVSET_FAIL_NTH=N fails call N (fault injection).
eval "$(declare -f env_set_value | sed '1s/^env_set_value /real_env_set_value /')"
unset -f env_set_value
env_set_value() {
    printf 'env_set %s=%s\n' "$1" "$2" >> "$SPY"
    local _es_n=$(( ${ENVSET_COUNT:-0} + 1 )); ENVSET_COUNT="$_es_n"; export ENVSET_COUNT
    if [[ -n "${ENVSET_FAIL_NTH:-}" && "$_es_n" == "$ENVSET_FAIL_NTH" ]]; then return 1; fi
    if [[ "${ENVSET_REAL:-0}" == 1 ]]; then real_env_set_value "$@"; return $?; fi
    return "${ENVSET_RC:-0}"
}

mkcfg() { # $1 = with-enc (0/1): minimal vision 443 + xhttp 8443 config
    if [[ "${1:-0}" == 1 ]]; then
        /usr/bin/jq -n '{"inbounds":[
          {"tag":"vision","port":443,"protocol":"vless"},
          {"tag":"xhttp","port":8443,"protocol":"vless"},
          {"tag":"vision-enc","port":41200,"protocol":"vless"},
          {"tag":"xhttp-enc","port":41201,"protocol":"vless"}]}' > "$CFG"
    else
        /usr/bin/jq -n '{"inbounds":[
          {"tag":"vision","port":443,"protocol":"vless"},
          {"tag":"xhttp","port":8443,"protocol":"vless"}]}' > "$CFG"
    fi
    chmod 600 "$CFG"
}
cfg_sha() { sha256sum "$CFG" | awk '{print $1}'; }
has_tag() { /usr/bin/jq -e --arg t "$1" 'any(.inbounds[]?; .tag == $t)' "$CFG" >/dev/null 2>&1; }
svc_up() { [[ -f "$T/svc-up" ]]; }

failures=0
check() { # $1=label $2...=test command
    local _label="$1"; shift
    if "$@"; then fx_pass "$_label"; else fx_fail "$_label"; failures=$((failures + 1)); fi
}

# ---- GPT-A: apply restart failure leaves a previously running service down ----
# stop-fail-then-ok models systemctl restart stopping Xray then failing
# to start it; the restored (old, valid) config must be restarted.
mkcfg 0; _c0=$(cfg_sha); : > "$T/svc-up"; PERM_RC=0 RESTART_MODE=stop-fail-then-ok RESTART_COUNT=0
_arr="$T/arr.json"; printf '[{"tag":"vision-enc","port":41200,"protocol":"vless"},{"tag":"xhttp-enc","port":41201,"protocol":"vless"}]' > "$_arr"
_vless_enc_apply_inbounds "$CFG" "$_arr"; _rc=$?
check 'GPT-A1 apply rc!=0 on restart failure' test "$_rc" != 0
check 'GPT-A1 config restored after restart failure' test "$(cfg_sha)" == "$_c0"
check 'GPT-A1 service up again after restore (restart retried)' svc_up
RESTART_MODE=''

# Same at enable level: apply fails, enable returns 1, service must be up.
mkcfg 0; _c0=$(cfg_sha); : > "$T/svc-up"; PERM_RC=0 RESTART_MODE=stop-fail-then-ok RESTART_COUNT=0 READY_RC=0 ALLOW_FAIL=''
vless_enc_enable; _rc=$?
check 'GPT-A2 enable rc!=0 on apply restart failure' test "$_rc" != 0
check 'GPT-A2 config restored after enable apply failure' test "$(cfg_sha)" == "$_c0"
check 'GPT-A2 service up again after failed enable' svc_up
RESTART_MODE=''

# ---- GPT-B(a): missing backup must not be reported as "kept" ----
: > "$MSGLOG"
_vless_enc_restore_bak "$T/no-such-bak" "$CFG"; _rc=$?
check 'GPT-B1 restore rc!=0 for missing backup' test "$_rc" != 0
check 'GPT-B1 message does not claim a copy was kept' test "$(grep -ci 'kept' "$MSGLOG" || true)" == 0
check 'GPT-B1 message still names the rollback failure' grep -qi 'rollback' "$MSGLOG"

# ---- GPT-B(b): copy ok but rm fails -> rc 1, backup kept, config restored ----
mkcfg 0; _c0=$(cfg_sha)
_bakf="$T/bak-rmfail"; command cp -a -- "$CFG" "$_bakf"
printf '{"inbounds":[]}' > "$CFG"
rm() {
    if [[ "$*" == *"$_bakf"* ]]; then printf 'rm-FAULT\n' >> "$SPY"; return 1; fi
    command rm "$@"
}
: > "$MSGLOG"
_vless_enc_restore_bak "$_bakf" "$CFG"; _rc=$?
unset -f rm
check 'GPT-B2 restore rc!=0 when backup removal fails' test "$_rc" == 1
check 'GPT-B2 live config restored' test "$(cfg_sha)" == "$_c0"
check 'GPT-B2 backup file still present' test -f "$_bakf"
check 'GPT-B2 rollback message printed' grep -qi 'rollback' "$MSGLOG"

# ---- GPT-C1: rollback rule-removal failure must be reported ----
mkcfg 0; _c0=$(cfg_sha); : > "$T/svc-up"; PERM_RC=0 RESTART_RC=0 READY_RC=0 ALLOW_FAIL=41201 ALLOW_RC=37 REMOVE_FAIL=41200
: > "$SPY"; : > "$MSGLOG"
vless_enc_enable; _rc=$?
check 'GPT-C1 enable returns 37' test "$_rc" == 37
check 'GPT-C1 config restored' test "$(cfg_sha)" == "$_c0"
check 'GPT-C1 rollback names the remaining firewall rule' grep -q '41200' "$MSGLOG"
REMOVE_FAIL=''

# ---- GPT-C2: rollback restart failure must be reported ----
mkcfg 0; _c0=$(cfg_sha); : > "$T/svc-up"; PERM_RC=0 RESTART_RC=0 READY_RC=1 RESTART_FAIL_NTH=2 RESTART_COUNT=0 ALLOW_FAIL=''
: > "$SPY"; : > "$MSGLOG"
vless_enc_enable; _rc=$?
check 'GPT-C2 enable rc!=0 on readiness failure' test "$_rc" != 0
check 'GPT-C2 config restored' test "$(cfg_sha)" == "$_c0"
check 'GPT-C2 rollback names the restart failure' grep -qi 'restart' "$MSGLOG"
RESTART_FAIL_NTH=''

# ---- GPT-C4: missing snapshot must be reported, not silently skipped ----
: > "$MSGLOG"
_vless_enc_rollback_enable "$T/no-such-snapshot" 41200; _rc=$?
check 'GPT-C3 missing snapshot is reported' grep -qi 'rollback' "$MSGLOG"

# ---- GPT-D1: finalization failure must not leave .env saying enabled ----
mkcfg 0; _c0=$(cfg_sha); : > "$T/svc-up"; PERM_RC=0 RESTART_RC=0 READY_RC=0 ALLOW_FAIL=''
printf 'VLESS_ENC=0\n' > "$T/.env"; export ABOX_ENV="$T/.env"
ENVSET_REAL=1 ENVSET_FAIL_NTH=2 ENVSET_COUNT=0
: > "$SPY"; : > "$MSGLOG"
vless_enc_enable; _rc=$?
check 'GPT-D1 enable rc!=0 on finalization failure' test "$_rc" != 0
check 'GPT-D1 config restored' test "$(cfg_sha)" == "$_c0"
check 'GPT-D1 .env flag reverted to 0' grep -q "^VLESS_ENC='0'$" "$T/.env"
check 'GPT-D1 shell flag reverted to 0' test "${VLESS_ENC:-}" == 0
unset ABOX_ENV; ENVSET_REAL=0; ENVSET_FAIL_NTH=''

# ---- GPT-D2 (guard): re-enable failure must NOT clear a live ENC flag ----
mkcfg 1; _c0=$(cfg_sha); : > "$T/svc-up"; PERM_RC=0 RESTART_RC=0 READY_RC=0 ALLOW_FAIL=''
printf 'VLESS_ENC=1\n' > "$T/.env"; export ABOX_ENV="$T/.env"
ENVSET_REAL=1 ENVSET_FAIL_NTH=2 ENVSET_COUNT=0
: > "$SPY"; : > "$MSGLOG"
vless_enc_enable; _rc=$?
check 'GPT-D2 enable rc!=0 on finalization failure' test "$_rc" != 0
check 'GPT-D2 config restored with ENC tags' test "$(has_tag vision-enc; echo $?)" == 0
check 'GPT-D2 .env flag stays 1 (ENC inbounds restored)' grep -q "^VLESS_ENC='1'$" "$T/.env"
check 'GPT-D2 shell flag stays 1' test "${VLESS_ENC:-}" == 1
unset ABOX_ENV; ENVSET_REAL=0; ENVSET_FAIL_NTH=''

# ---- GPT-E1: failed rule removal must refuse disable with inbounds intact ----
mkcfg 1; : > "$T/svc-up"; PERM_RC=0 RESTART_RC=0 REMOVE_FAIL=41200
: > "$SPY"; : > "$MSGLOG"
vless_enc_disable; _rc=$?
check 'GPT-E1 disable rc!=0 when rule removal fails' test "$_rc" != 0
check 'GPT-E1 no disabled message when removal fails' test "$(grep -c 'disabled' "$MSGLOG" || true)" == 0
check 'GPT-E1 ENC inbounds still present after refused disable' test "$(has_tag vision-enc; echo $?)" == 0
check 'GPT-E1 service still up after refused disable' svc_up
REMOVE_FAIL=''

# ---- GPT-E2: apply failure after removal must re-allow the revoked rules ----
mkcfg 1; : > "$T/svc-up"; PERM_RC=1 RESTART_RC=0
: > "$SPY"; : > "$MSGLOG"
vless_enc_disable; _rc=$?
check 'GPT-E2 disable rc!=0 when apply fails' test "$_rc" != 0
check 'GPT-E2 no disabled message when apply fails' test "$(grep -c 'disabled' "$MSGLOG" || true)" == 0
check 'GPT-E2 ENC inbounds still present after failed disable' test "$(has_tag vision-enc; echo $?)" == 0
check 'GPT-E2 P rule was revoked first' grep -q '^remove-fw 41200 tcp$' "$SPY"
check 'GPT-E2 Q rule was revoked first' grep -q '^remove-fw 41201 tcp$' "$SPY"
check 'GPT-E2 P rule re-allowed after apply failure' grep -q '^allow 41200$' "$SPY"
check 'GPT-E2 Q rule re-allowed after apply failure' grep -q '^allow 41201$' "$SPY"

# ---- GPT-F: drifted saved ports must not leave a live ENC rule behind ----
mkcfg 1; : > "$T/svc-up"; PERM_RC=0 RESTART_RC=0
export VLESS_ENC_PORT='' VLESS_ENC_XHTTP_PORT=41201
: > "$SPY"; : > "$MSGLOG"
vless_enc_disable; _rc=$?
check 'GPT-F1 disable rc 0 with drifted saved port' test "$_rc" == 0
check 'GPT-F1 live ENC port rule revoked despite empty saved port' grep -q '^remove-fw 41200 tcp$' "$SPY"
check 'GPT-F1 saved XHTTP port rule revoked' grep -q '^remove-fw 41201 tcp$' "$SPY"
check 'GPT-F1 ENC tags removed' test "$(has_tag vision-enc; echo $?)" == 1
check 'GPT-F1 disabled message printed' grep -q 'disabled' "$MSGLOG"
export VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201

# ---- GPT-G: R5-09 evidence must name the kept backup; no host-wide glob ----
mkcfg 0; _c0=$(cfg_sha); PERM_RC=1 RESTART_RC=0
printf 'decoy' > /tmp/A-Box-xray-enc-bak.DECOY999
: > "$MSGLOG"
touch "$T/arm-cp-fail"
cp() {
    if [[ -f "$T/arm-cp-fail" ]]; then
        local _last="${@: -1}"
        if [[ "$_last" == "$CFG" ]]; then printf 'cp-FAULT\n' >> "$SPY"; return 1; fi
    fi
    command cp "$@"
}
_vless_enc_apply_inbounds "$CFG" "$_arr"; _rc=$?
unset -f cp
check 'GPT-G1 apply rc!=0 on perm failure' test "$_rc" != 0
_named=$(grep -oE '/tmp/A-Box-xray-enc-bak\.[A-Za-z0-9_.-]+' "$MSGLOG" | head -1)
check 'GPT-G1 message names a backup path' test -n "$_named"
check 'GPT-G1 named backup exists' test -f "$_named"
check 'GPT-G1 named backup holds the pre-apply config' test "$(sha256sum "$_named" | awk '{print $1}')" == "$_c0"
command rm -f -- "$_named"
check 'GPT-G1 unrelated decoy backup survives cleanup' test -f /tmp/A-Box-xray-enc-bak.DECOY999
command rm -f -- /tmp/A-Box-xray-enc-bak.DECOY999

if (( failures == 0 )); then printf 'ALL B3-R5-GPT CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
