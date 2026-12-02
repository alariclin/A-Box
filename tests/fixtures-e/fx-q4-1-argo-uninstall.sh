#!/usr/bin/env bash
# Q4-1 runtime fixture (FU-Q4-1): the self-test nail in
# src/14-selftest-main.sh only proves the prune call SITE exists in
# the source text. This fixture runs the REAL argo_uninstall against
# stubbed surroundings and proves the runtime behaviour:
#   S1: managed units + rewrite succeeds -> prune called EXACTLY
#       ONCE, AFTER the live-config rewrite (install_file_atomically).
#   S2: zero managed units -> prune NOT called, rewrite NOT run.
#   S3a: first-loop gate failure (unit cannot be confirmed stopped)
#       -> rc 1, prune NOT called, rewrite NOT run.
#   S3b: argo_remove_unit failure (after the rewrite) -> rc 1, prune
#       NOT called, config restored from the backup.
#   S4: prune returns non-zero -> warning logged (S1-O1), uninstall
#       still completes (rc 0 + success message).
# Each scenario runs in a subshell (die exits there only); the
# call-order log records every stubbed call with its arguments.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$HERE/fx-lib.sh"
TMP=$(mktemp -d /tmp/q41.XXXXXX)
CALLS="$TMP/calls.log"; MSGLOG="$TMP/msg.log"
CFG='/etc/sing-box/config.json'
SINGBOX='/usr/local/bin/sing-box'
_cfg_real_bak="$TMP/cfg-real.bak"; _cfg_had_real=0
_singbox_created=0
FAILURES=0
ok() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*" >&2; FAILURES=$((FAILURES + 1)); }

cleanup() {
    # Remove the test config and restore any pre-existing real one;
    # remove the fake sing-box only if this fixture created it.
    rm -f -- "$CFG"
    if (( _cfg_had_real )); then cp -a -- "$_cfg_real_bak" "$CFG"; fi
    if (( _singbox_created )); then rm -f -- "$SINGBOX"; fi
    rm -rf -- "$TMP"
}
trap cleanup EXIT

# ---- environment preconditions (fail loudly, do not paper over) ----
[[ -e /etc/systemd/system/argo.service || -e /etc/systemd/system/argo-vmess.service || -e /etc/systemd/system/argo-vless.service ]] && { printf 'FAIL: argo unit files already exist in /etc/systemd/system\n' >&2; exit 1; }
[[ -e /etc/ddr/.abox-cloudflared-owned ]] && { printf 'FAIL: /etc/ddr/.abox-cloudflared-owned already exists\n' >&2; exit 1; }
[[ -e "$SINGBOX" ]] && { printf 'FAIL: %s already exists; refusing to overwrite a real binary\n' "$SINGBOX" >&2; exit 1; }
[[ -w /usr/local/bin ]] || { printf 'FAIL: /usr/local/bin is not writable; cannot place the fake sing-box\n' >&2; exit 1; }

# ---- extract the REAL argo_uninstall + restore helper ----
fx_extract_func "$INSTALL_SH" 'argo_uninstall' "$TMP/funcs.sh" || exit 1
fx_extract_func "$INSTALL_SH" '_argo_uninstall_restore_cfg' "$TMP/funcs-restore.sh" || exit 1
cat "$TMP/funcs-restore.sh" >> "$TMP/funcs.sh"
fx_extract_i18n "$TMP/i18n.sh" || exit 1
fx_extract_colors "$TMP/colors.sh" || exit 1
# shellcheck source=/dev/null
source "$TMP/colors.sh"
# shellcheck source=/dev/null
source "$TMP/i18n.sh"
# shellcheck source=/dev/null
source "$TMP/funcs.sh"

# ---- stubs (each records its call in $CALLS) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; printf '%s\n' "$*"; }
die() { printf 'DIE: %s\n' "$*" >> "$MSGLOG"; exit 1; }
install_file_atomically() { printf 'CALL|install_file_atomically %s\n' "$*" >> "$CALLS"; cp -a -- "$1" "$2" && chmod "${3:-600}" -- "$2"; }
prepare_abox_runtime_permissions() { printf 'CALL|prepare_abox_runtime_permissions %s\n' "$*" >> "$CALLS"; return 0; }
restart_service_soft() { printf 'CALL|restart_service_soft %s\n' "$*" >> "$CALLS"; return 0; }
argo_unit_managed() {
    printf 'CALL|argo_unit_managed %s\n' "$*" >> "$CALLS"
    [[ " ${MANAGED_UNITS:-} " == *" $1 "* ]]
}
argo_unit_stopped_confirmed() {
    printf 'CALL|argo_unit_stopped_confirmed %s\n' "$*" >> "$CALLS"
    [[ " ${STOPPED_FAIL_UNITS:-} " == *" $1 "* ]] && return 1
    return 0
}
argo_remove_unit() {
    printf 'CALL|argo_remove_unit %s\n' "$*" >> "$CALLS"
    return "${REMOVE_RC:-0}"
}
users_reg_prune_stale_after_deploy() {
    printf 'CALL|users_reg_prune_stale_after_deploy %s\n' "$*" >> "$CALLS"
    return "${PRUNE_RC:-0}"
}
_cf_remove_owned_binary() { printf 'CALL|_cf_remove_owned_binary %s\n' "$*" >> "$CALLS"; return 0; }
jsonc_strip_comments() { printf 'CALL|jsonc_strip_comments %s\n' "$*" >> "$CALLS"; cat -- "$1"; }
restore_cfg_backup() { printf 'CALL|restore_cfg_backup %s\n' "$*" >> "$CALLS"; cp -a -- "$1" "$2"; }
systemctl() { printf 'CALL|systemctl %s\n' "$*" >> "$CALLS"; return 0; }

# ---- shared setup: fake sing-box + test config ----
{ printf '%s\n' '#!/usr/bin/env bash' 'exit 0'; } > "$SINGBOX"
chmod 755 "$SINGBOX"
_singbox_created=1
mkdir -p /etc/sing-box
if [[ -e "$CFG" ]]; then cp -a -- "$CFG" "$_cfg_real_bak"; _cfg_had_real=1; fi
write_test_cfg() {
    cat > "$CFG" <<'EOF_CFG'
{"inbounds":[{"tag":"vmess-ws-in","type":"vmess"},{"tag":"vless-ws-in","type":"vless"},{"tag":"other","type":"socks"}],"route":{"rules":[]}}
EOF_CFG
    chmod 600 "$CFG"
}
export ABOX_LANG='en' INIT_SYS='systemd'
export ARGO_STATE_FILE="$TMP/argo-state"

# ---- scenario runner: $1 = name; env vars steer the stubs ----
# Runs argo_uninstall in a subshell with 'y' on stdin; the rc is
# written to $TMP/rc-$1. Logs are cleared first; assertions run in
# the parent shell afterwards.
run_scenario() {
    local name="$1"
    : > "$CALLS"; : > "$MSGLOG"
    write_test_cfg
    rm -f -- "$ARGO_STATE_FILE"
    ( printf 'y\n' | argo_uninstall >/dev/null 2>&1; echo $? > "$TMP/rc-$name" )
}
rc_of() { cat "$TMP/rc-$1"; }
prune_count() { grep -c -F 'CALL|users_reg_prune_stale_after_deploy' "$CALLS" || true; }
call_index() { grep -n -F "CALL|$1" "$CALLS" | head -1 | cut -d: -f1; }

# ================= S1: managed units, rewrite succeeds =================
MANAGED_UNITS='argo argo-vmess argo-vless' STOPPED_FAIL_UNITS='' REMOVE_RC=0 PRUNE_RC=0 run_scenario S1
if [[ "$(rc_of S1)" == 0 ]]; then ok "Q4-1(S1): uninstall completes (rc 0)"; else bad "Q4-1(S1): expected rc 0, got $(rc_of S1) msg=[$(cat "$MSGLOG")]"; fi
if [[ "$(prune_count)" == 1 ]]; then ok "Q4-1(S1): prune called exactly once"; else bad "Q4-1(S1): prune called $(prune_count) times, want 1 (calls=[$(tr '\n' ' ' < "$CALLS")])"; fi
_i_rewrite=$(call_index 'install_file_atomically'); _i_prune=$(call_index 'users_reg_prune_stale_after_deploy')
if [[ -n "$_i_rewrite" && -n "$_i_prune" ]] && (( _i_rewrite < _i_prune )); then ok "Q4-1(S1): prune (call #$_i_prune) runs AFTER the rewrite (call #$_i_rewrite)";
else bad "Q4-1(S1): prune must run after the rewrite (rewrite=#$_i_rewrite prune=#$_i_prune calls=[$(tr '\n' ' ' < "$CALLS")])"; fi
if ! grep -q 'vmess-ws-in' "$CFG" && ! grep -q 'vless-ws-in' "$CFG" && grep -q '"tag": "other"' "$CFG"; then ok "Q4-1(S1): config rewrite dropped the Argo WS inbounds, kept the other inbound";
else bad "Q4-1(S1): config rewrite wrong (cfg=[$(cat "$CFG")])"; fi
if grep -q 'Argo uninstalled\.' "$MSGLOG"; then ok "Q4-1(S1): success message printed"; else bad "Q4-1(S1): no success message (msg=[$(cat "$MSGLOG")])"; fi

# ================= S2: zero managed units =================
MANAGED_UNITS='' STOPPED_FAIL_UNITS='' REMOVE_RC=0 PRUNE_RC=0 run_scenario S2
if [[ "$(rc_of S2)" == 0 ]]; then ok "Q4-1(S2): uninstall completes with zero managed units (rc 0)"; else bad "Q4-1(S2): expected rc 0, got $(rc_of S2) msg=[$(cat "$MSGLOG")]"; fi
if [[ "$(prune_count)" == 0 ]]; then ok "Q4-1(S2): prune NOT called with zero managed units"; else bad "Q4-1(S2): prune called $(prune_count) times with zero managed units"; fi
if [[ -z "$(call_index 'install_file_atomically')" ]]; then ok "Q4-1(S2): config rewrite NOT run with zero managed units"; else bad "Q4-1(S2): rewrite ran with zero managed units"; fi
if grep -q 'vmess-ws-in' "$CFG"; then ok "Q4-1(S2): shared config left untouched"; else bad "Q4-1(S2): shared config was rewritten with zero managed units"; fi

# ================= S3a: first-loop gate failure =================
MANAGED_UNITS='argo' STOPPED_FAIL_UNITS='argo-vmess' REMOVE_RC=0 PRUNE_RC=0 run_scenario S3a
if [[ "$(rc_of S3a)" == 1 ]]; then ok "Q4-1(S3a): unconfirmable non-managed unit refuses the uninstall (rc 1)"; else bad "Q4-1(S3a): expected rc 1, got $(rc_of S3a)"; fi
if [[ "$(prune_count)" == 0 ]]; then ok "Q4-1(S3a): prune NOT called on gate failure"; else bad "Q4-1(S3a): prune called $(prune_count) times on gate failure"; fi
if [[ -z "$(call_index 'install_file_atomically')" ]]; then ok "Q4-1(S3a): rewrite NOT run on gate failure"; else bad "Q4-1(S3a): rewrite ran before the gate failure"; fi
if grep -q 'vmess-ws-in' "$CFG"; then ok "Q4-1(S3a): config untouched on gate failure"; else bad "Q4-1(S3a): config changed on gate failure"; fi

# ================= S3b: argo_remove_unit fails after the rewrite =================
MANAGED_UNITS='argo argo-vmess argo-vless' STOPPED_FAIL_UNITS='' REMOVE_RC=1 PRUNE_RC=0 run_scenario S3b
if [[ "$(rc_of S3b)" == 1 ]]; then ok "Q4-1(S3b): failed unit removal refuses the uninstall (rc 1)"; else bad "Q4-1(S3b): expected rc 1, got $(rc_of S3b)"; fi
if [[ "$(prune_count)" == 0 ]]; then ok "Q4-1(S3b): prune NOT called when unit removal fails"; else bad "Q4-1(S3b): prune called $(prune_count) times when unit removal fails"; fi
if [[ -n "$(call_index 'install_file_atomically')" ]]; then ok "Q4-1(S3b): rewrite DID run before the removal failure (prune gate is later, not the rewrite)"; else bad "Q4-1(S3b): rewrite did not run before the removal failure"; fi
if grep -q 'vmess-ws-in' "$CFG" && grep -q 'vless-ws-in' "$CFG"; then ok "Q4-1(S3b): config restored from the backup after the failure";
else bad "Q4-1(S3b): config NOT restored after the failure (cfg=[$(cat "$CFG")])"; fi

# ================= S4: prune fails, uninstall still completes =================
MANAGED_UNITS='argo argo-vmess argo-vless' STOPPED_FAIL_UNITS='' REMOVE_RC=0 PRUNE_RC=1 run_scenario S4
if [[ "$(rc_of S4)" == 0 ]]; then ok "Q4-1(S4): uninstall still completes when the prune fails (rc 0)"; else bad "Q4-1(S4): expected rc 0, got $(rc_of S4) msg=[$(cat "$MSGLOG")]"; fi
if [[ "$(prune_count)" == 1 ]]; then ok "Q4-1(S4): prune was attempted once"; else bad "Q4-1(S4): prune called $(prune_count) times, want 1"; fi
if grep -q 'S1-O1: stale user registry prune' "$MSGLOG"; then ok "Q4-1(S4): prune failure warns with the S1-O1 message"; else bad "Q4-1(S4): no S1-O1 warning on prune failure (msg=[$(cat "$MSGLOG")])"; fi
if grep -q 'Argo uninstalled\.' "$MSGLOG"; then ok "Q4-1(S4): success message still printed after a prune failure"; else bad "Q4-1(S4): no success message after a prune failure"; fi

echo "RESULT: $FAILURES failures"
exit "$FAILURES"
