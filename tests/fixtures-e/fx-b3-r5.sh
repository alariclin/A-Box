#!/usr/bin/env bash
# B3 Batch T1-R5 fix verification (20261130): R5-07, R5-09, R5-13, R5-14,
# R5-04, R5-16(A), R5-17 (enable rollback + disable revocation).
# Asserts FIXED behaviour of the REAL ENC functions extracted from the
# built install.sh, with the firewall backend and the core binary stubbed
# (the real deletion primitive is covered by the fx-m3b2 fixtures; the
# A1 namespace cases r5-04/07/09/13/14/16/17 verify the full path
# against the fake-iptables model).
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/b3-r5.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
CFG="$T/config.json"
export XRAY_SLOT_CFG="$CFG"
# No .env file: enable/disable skip load_abox_env; ports come from the shell.
unset ABOX_ENV
export VLESS_ENC_PORT=41200 VLESS_ENC_XHTTP_PORT=41201
export VLESS_ENC_DECRYPTION='mlkem768x25519plus.native.600s.cccccccccccccccccccccccccccccccc'
export VLESS_ENC_ENCRYPTION='mlkem768x25519plus.native.0rtt.dddddddddddddddddddddddddddddddd'
export ABOX_LANG=en

# Fake xray at the absolute path the apply step calls. Only installed
# when absent; the trap removes it only when this run created it.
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
    command rm -rf -- "$T"
    true
}
trap '_trap_cleanup' EXIT

# ---- extract the REAL ENC functions from the built install.sh ----
for _fn in _vless_enc_restore_bak _vless_enc_apply_inbounds _vless_enc_build_inbounds vless_enc_pick_ports _vless_enc_saved_port_ok _vless_enc_ready _vless_enc_rollback_enable vless_enc_enable vless_enc_disable _xrc_port_entry_members allow_enc_tcp_if_present; do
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
restart_service_soft() { printf 'restart %s\n' "$1" >> "$SPY"; return "${RESTART_RC:-0}"; }
vless_enc_ensure_pair() { return 0; }
vless_enc_pick_ports() { return 0; }
_vless_enc_ready() { return "${READY_RC:-0}"; }
env_set_value() { printf 'env_set %s=%s\n' "$1" "$2" >> "$SPY"; return "${ENVSET_RC:-0}"; }
users_reg_ensure() { return 0; }
refresh_subscription_after_deploy() { return 0; }
remove_abox_native_firewall_rule() { printf 'remove-fw %s %s\n' "$1" "$2" >> "$SPY"; return "${REMOVE_RC:-0}"; }
# allow_enc_tcp_if_present stub: records calls; fails per ALLOW_FAIL.
allow_enc_tcp_if_present() {
    printf 'allow %s\n' "$1" >> "$SPY"
    if [[ "${ALLOW_FAIL:-}" == "$1" ]]; then return "${ALLOW_RC:-1}"; fi
    return 0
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

failures=0
check() { # $1=label $2...=test command
    local _label="$1"; shift
    if "$@"; then fx_pass "$_label"; else fx_fail "$_label"; failures=$((failures + 1)); fi
}

# ---- R5-07: restart failure restores the pre-apply config ----
mkcfg 0; _c0=$(cfg_sha); PERM_RC=0 RESTART_RC=1
_arr="$T/arr.json"; printf '[{"tag":"vision-enc","port":41200,"protocol":"vless"},{"tag":"xhttp-enc","port":41201,"protocol":"vless"}]' > "$_arr"
_vless_enc_apply_inbounds "$CFG" "$_arr"; _rc=$?
check 'R5-07 apply rc!=0 on restart failure' test "$_rc" != 0
check 'R5-07 config restored after restart failure' test "$(cfg_sha)" == "$_c0"
check 'R5-07 no ENC tag left after restart failure' test "$(has_tag vision-enc; echo $?)" == 1

# ---- R5-09: perm failure + failing rollback copy keeps backup + message ----
mkcfg 0; _c0=$(cfg_sha); PERM_RC=1 RESTART_RC=0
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
check 'R5-09 apply rc!=0 on perm failure' test "$_rc" != 0
# GPT re-review: assert on the backup the message NAMES (path exists, holds
# the pre-apply bytes) and clean up only that file -- never a host-wide glob.
_named=$(grep -oE '/tmp/A-Box-xray-enc-bak\.[A-Za-z0-9_.-]+' "$MSGLOG" | head -1)
check 'R5-09 rollback message names a backup path' test -n "$_named"
check 'R5-09 named recovery backup exists' test -f "$_named"
check 'R5-09 named backup holds the pre-apply config' test "$(sha256sum "$_named" | awk '{print $1}')" == "$_c0"
check 'R5-09 explicit rollback message names the backup' grep -qi 'rollback' "$MSGLOG"
command rm -f -- "$_named"

# ---- R5-13: Q allow fails with 37 -> enable rc 37, config + P rolled back ----
mkcfg 0; _c0=$(cfg_sha); PERM_RC=0 RESTART_RC=0 READY_RC=0 ALLOW_FAIL=41201 ALLOW_RC=37
: > "$SPY"; : > "$MSGLOG"
vless_enc_enable; _rc=$?
check 'R5-13 enable returns the allow failure code 37' test "$_rc" == 37
check 'R5-13 config restored after Q failure' test "$(cfg_sha)" == "$_c0"
check 'R5-13 P rule undo attempted' grep -q '^remove-fw 41200 tcp$' "$SPY"
# GPT re-review: the rollback now names the remaining port in its
# incomplete-rollback message, so assert on the success wording instead.
check 'R5-13 no success message after Q failure' test "$(grep -ci 'enabled' "$MSGLOG" || true)" == 0

# ---- R5-14 (config half): readiness failure restores the applied config ----
mkcfg 0; _c0=$(cfg_sha); ALLOW_FAIL='' READY_RC=1
vless_enc_enable; _rc=$?
check 'R5-14 enable rc!=0 on readiness failure' test "$_rc" != 0
check 'R5-14 config restored after readiness failure' test "$(cfg_sha)" == "$_c0"

# ---- R5-04: disable revokes both ENC firewall rules ----
mkcfg 1; PERM_RC=0 RESTART_RC=0 READY_RC=0 ALLOW_FAIL=''
: > "$SPY"; : > "$MSGLOG"
vless_enc_disable; _rc=$?
check 'R5-04 disable rc 0' test "$_rc" == 0
check 'R5-04 ENC tags removed' test "$(has_tag vision-enc; echo $?)" == 1
check 'R5-04 P rule removal attempted' grep -q '^remove-fw 41200 tcp$' "$SPY"
check 'R5-04 Q rule removal attempted' grep -q '^remove-fw 41201 tcp$' "$SPY"
check 'R5-04 disabled message printed' grep -q 'disabled' "$MSGLOG"

# ---- R5-04 negative: failed removal refuses the disable ----
mkcfg 1; REMOVE_RC=1
: > "$SPY"; : > "$MSGLOG"
vless_enc_disable; _rc=$?
check 'R5-04 disable rc!=0 when rule removal fails' test "$_rc" != 0
check 'R5-04 no disabled message when removal fails' test "$(grep -c 'disabled' "$MSGLOG" || true)" == 0
REMOVE_RC=0

if (( failures == 0 )); then printf 'ALL B3-R5 CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
