#!/usr/bin/env bash
# Q4-1 runtime fixture (FU-Q4-1): the self-test nail in
# src/14-selftest-main.sh only proves the prune call SITE exists in
# the source text. This fixture runs the REAL argo_uninstall against
# stubbed surroundings and proves the runtime behaviour:
#   S1: managed units + rewrite succeeds -> prune called EXACTLY
#       ONCE, AFTER the live-config rewrite (install_file_atomically).
#   S2: zero managed units -> rewrite NOT run, config untouched;
#       prune still called exactly once (A08-10: unconditional, it
#       only removes registries of inbounds confirmed absent).
#   S3a: first-loop gate failure (unit cannot be confirmed stopped)
#       -> rc 1, prune NOT called, rewrite NOT run.
#   S3b: argo_remove_unit failure (after the rewrite) -> rc 1, prune
#       NOT called, config restored from the backup.
#   S4: prune returns non-zero -> warning logged (S1-O1), uninstall
#       still completes (rc 0 + success message).
# Each scenario runs in a subshell (die exits there only); the
# call-order log records every stubbed call with its arguments.
# FU2-Q5-9: this fixture touches REAL paths (/etc/sing-box/config.json,
# /usr/local/bin/sing-box) and must run only in an ISOLATED
# environment (sandbox/VM with no real argo units, no
# /etc/ddr/.abox-cloudflared-owned marker, no real sing-box, and a
# writable /usr/local/bin). On an unsuitable host it SKIPS (exit 0
# with a SKIP line) instead of failing the suite: a precondition
# failure is an environment mismatch, not a product failure.
# FU2-Q5-1: the preconditions run BEFORE the EXIT trap is installed,
# so a precondition exit can never trigger the cleanup delete; and
# cleanup only ever removes paths this fixture created or took over
# (a real config is backed up first and restored, never deleted).
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$HERE/fx-lib.sh"
TMP=$(mktemp -d /tmp/q41.XXXXXX)
CALLS="$TMP/calls.log"; MSGLOG="$TMP/msg.log"
CFG='/etc/sing-box/config.json'
SINGBOX='/usr/local/bin/sing-box'
_cfg_real_bak="$TMP/cfg-real.bak"; _cfg_had_real=0
_cfg_owned=0
_cfg_dir_created=0
_singbox_created=0
FAILURES=0
ok() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*" >&2; FAILURES=$((FAILURES + 1)); }

# ---- environment preconditions (fail loudly, do not paper over) ----
# FU2-Q5-9: unsuitable host -> SKIP, not FAIL. Checked before the
# trap is installed (FU2-Q5-1), so exiting here deletes nothing.
if [[ -e /etc/systemd/system/argo.service || -e /etc/systemd/system/argo-vmess.service || -e /etc/systemd/system/argo-vless.service ]]; then
    printf 'SKIP: argo unit files already exist in /etc/systemd/system; fx-q4-1 needs an isolated host\n'
    rm -rf -- "$TMP"; exit 0
fi
if [[ -e /etc/ddr/.abox-cloudflared-owned ]]; then
    printf 'SKIP: /etc/ddr/.abox-cloudflared-owned already exists; fx-q4-1 needs an isolated host\n'
    rm -rf -- "$TMP"; exit 0
fi
if [[ -e "$SINGBOX" ]]; then
    printf 'SKIP: %s already exists; refusing to overwrite a real binary; fx-q4-1 needs an isolated host\n' "$SINGBOX"
    rm -rf -- "$TMP"; exit 0
fi
if [[ ! -w /usr/local/bin ]]; then
    printf 'SKIP: /usr/local/bin is not writable; cannot place the fake sing-box; fx-q4-1 needs an isolated host\n'
    rm -rf -- "$TMP"; exit 0
fi

cleanup() {
    # Only remove the test config when this fixture owns it (set up
    # below, after any real config was backed up); restore a real
    # config when one was backed up, and if the restore fails keep
    # the backup and say so loudly instead of deleting silently.
    # Remove the fake sing-box only if this fixture created it.
    if (( _cfg_owned )); then
        rm -f -- "$CFG"
        if (( _cfg_had_real )); then
            # FU2-Q5-1: a failed restore must KEEP the backup (it
            # lives inside $TMP, which is deleted below, so copy it
            # out first) and say so loudly.
            if ! cp -a -- "$_cfg_real_bak" "$CFG"; then
                cp -a -- "$_cfg_real_bak" "${TMP}.cfg-real.bak.kept" 2>/dev/null || true
                printf 'FAIL: cleanup could not restore the real config; backup kept at %s\n' "${TMP}.cfg-real.bak.kept" >&2
            fi
        fi
    fi
    if (( _singbox_created )); then rm -f -- "$SINGBOX"; fi
    # Remove the config dir only if this fixture created it (rmdir
    # refuses a non-empty dir, so a restored real config is safe);
    # leaking it makes fx-m3b1-batch1 refuse its own fx_rm cleanup
    # as a pre-existing path on the next full run.
    if (( _cfg_dir_created )); then rmdir -- /etc/sing-box 2>/dev/null || true; fi
    rm -rf -- "$TMP"
}
trap cleanup EXIT

# ---- extract the REAL argo_uninstall + restore helper ----
fx_extract_func "$INSTALL_SH" 'argo_uninstall' "$TMP/funcs.sh" || exit 1
fx_extract_func "$INSTALL_SH" '_argo_uninstall_restore_cfg' "$TMP/funcs-restore.sh" || exit 1
cat "$TMP/funcs-restore.sh" >> "$TMP/funcs.sh"
# A08-07/A08-08: argo_uninstall now takes the REAL cf state lock and
# gates the ws-inbound rewrite on the state uuid matching the live
# config uuid. Extract those helpers verbatim too (no stubs: the
# lock and the ownership gate are part of what is under test).
for _fn in _cf_state_dir_prepare _cf_state_lock_file _cf_lock_acquire _cf_lock_release _argo_state_get _argo_refresh_log_path; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$TMP/fn-$_fn.sh" || exit 1
    cat "$TMP/fn-$_fn.sh" >> "$TMP/funcs.sh"
done
# _argo_config_uuid's definition line carries a trailing comment and
# so does the next function's, which fx_extract_func's end anchor
# sails past; bound the extraction explicitly instead.
fx_extract_until "$INSTALL_SH" '^_argo_config_uuid\(\) \{' '^_argo_refresh_verify_unit\(\) \{' "$TMP/fn-_argo_config_uuid.sh" || exit 1
cat "$TMP/fn-_argo_config_uuid.sh" >> "$TMP/funcs.sh"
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
install_file_atomically() {
    # FU2-Q5-6: record the RESULT, not just the call -- a rewrite
    # that was attempted but failed must not satisfy "the rewrite
    # ran". FU2-Q5-7: record a dedicated event only when the rewrite
    # of THIS fixture's $CFG actually succeeded, so the order check
    # can never mistake a rewrite of some other destination for the
    # live-config rewrite.
    local _rc=0
    printf 'CALL|install_file_atomically %s\n' "$*" >> "$CALLS"
    cp -a -- "$1" "$2" && chmod "${3:-600}" -- "$2" || _rc=$?
    printf 'CALL|install_file_atomically rc=%s\n' "$_rc" >> "$CALLS"
    if (( _rc == 0 )) && [[ "$2" == "$CFG" ]]; then printf 'EVENT|rewrite-cfg-ok\n' >> "$CALLS"; fi
    return "$_rc"
}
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
[[ -d /etc/sing-box ]] || _cfg_dir_created=1
mkdir -p /etc/sing-box
# FU2-Q5-1: the real config is backed up FIRST, and only once the
# backup has succeeded does the fixture take ownership of $CFG (and
# only then may cleanup remove it or write_test_cfg overwrite it).
if [[ -e "$CFG" ]]; then
    cp -a -- "$CFG" "$_cfg_real_bak" || { printf 'FAIL: could not back up the pre-existing config; refusing to overwrite it\n' >&2; exit 1; }
    _cfg_had_real=1
fi
_cfg_owned=1
# A08-08: the ws inbounds are only rewritten when the state uuid
# matches the uuid in BOTH inbounds' ws paths and user entries, so
# the test config and the state file carry the same fixture uuid.
ARGO_FIXTURE_UUID='11111111-2222-4333-8444-555555555555'
write_test_cfg() {
    cat > "$CFG" <<EOF_CFG
{"inbounds":[{"tag":"vmess-ws-in","type":"vmess","users":[{"uuid":"$ARGO_FIXTURE_UUID"}],"transport":{"type":"ws","path":"/$ARGO_FIXTURE_UUID-vmess"}},{"tag":"vless-ws-in","type":"vless","users":[{"uuid":"$ARGO_FIXTURE_UUID"}],"transport":{"type":"ws","path":"/$ARGO_FIXTURE_UUID-vless"}},{"tag":"other","type":"socks"}],"route":{"rules":[]}}
EOF_CFG
    chmod 600 "$CFG"
}
export ABOX_LANG='en' INIT_SYS='systemd'
export ARGO_STATE_FILE="$TMP/argo-state"
# A08-07: redirect the cf state lock into $TMP (the lock file lives
# next to ABOX_CF_VERSION_FILE) and start with no lock held.
export ABOX_CF_VERSION_FILE="$TMP/.abox-cloudflared-version"
_CF_STATE_LOCK_FD=''

# ---- scenario runner: $1 = name; env vars steer the stubs ----
# Runs argo_uninstall in a subshell with 'y' on stdin; the rc is
# written to $TMP/rc-$1. Logs are cleared first; assertions run in
# the parent shell afterwards. FU2-Q5-6: an independent snapshot of
# the pre-rewrite config is taken for every scenario, so a restore
# claim can be checked byte-for-byte instead of by tag grep.
run_scenario() {
    local name="$1"
    : > "$CALLS"; : > "$MSGLOG"
    write_test_cfg
    cp -a -- "$CFG" "$TMP/snap-$name" || { printf 'FAIL: could not snapshot the pre-rewrite config for %s\n' "$name" >&2; exit 1; }
    printf 'uuid=%s\n' "$ARGO_FIXTURE_UUID" > "$ARGO_STATE_FILE"
    chmod 600 "$ARGO_STATE_FILE"
    ( printf 'y\n' | argo_uninstall >/dev/null 2>&1; echo $? > "$TMP/rc-$name" )
}
rc_of() { cat "$TMP/rc-$1"; }
prune_count() { grep -c -F 'CALL|users_reg_prune_stale_after_deploy' "$CALLS" || true; }
call_index() { grep -n -F "CALL|$1" "$CALLS" | head -1 | cut -d: -f1; }
event_index() { grep -n -F "EVENT|$1" "$CALLS" | head -1 | cut -d: -f1; }

# ================= S1: managed units, rewrite succeeds =================
MANAGED_UNITS='argo argo-vmess argo-vless' STOPPED_FAIL_UNITS='' REMOVE_RC=0 PRUNE_RC=0 run_scenario S1
if [[ "$(rc_of S1)" == 0 ]]; then ok "Q4-1(S1): uninstall completes (rc 0)"; else bad "Q4-1(S1): expected rc 0, got $(rc_of S1) msg=[$(cat "$MSGLOG")]"; fi
if [[ "$(prune_count)" == 1 ]]; then ok "Q4-1(S1): prune called exactly once"; else bad "Q4-1(S1): prune called $(prune_count) times, want 1 (calls=[$(tr '\n' ' ' < "$CALLS")])"; fi
# FU2-Q5-7: the order check uses the dedicated rewrite-cfg-ok event
# (a successful rewrite of $CFG itself), never the first
# install_file_atomically call, which could target another file.
_i_rewrite=$(event_index 'rewrite-cfg-ok'); _i_prune=$(call_index 'users_reg_prune_stale_after_deploy')
if [[ -n "$_i_rewrite" && -n "$_i_prune" ]] && (( _i_rewrite < _i_prune )); then ok "Q4-1(S1): prune (call #$_i_prune) runs AFTER the $CFG rewrite (event #$_i_rewrite)";
else bad "Q4-1(S1): prune must run after the $CFG rewrite (rewrite-event=#$_i_rewrite prune=#$_i_prune calls=[$(tr '\n' ' ' < "$CALLS")])"; fi
# FU2-Q5-8: parse the JSON and compare the inbounds tags, not the
# formatting (a compact-JSON rewrite, or a tag that only sits in
# route.rules, must not satisfy or fake this check).
if python3 - "$CFG" <<'PYEOF'
import json, sys
with open(sys.argv[1]) as f:
    cfg = json.load(f)
tags = [i.get("tag") for i in cfg.get("inbounds", [])]
sys.exit(0 if tags == ["other"] else 1)
PYEOF
then ok "Q4-1(S1): config rewrite dropped the Argo WS inbounds, kept the other inbound (inbounds tags parsed from JSON)";
else bad "Q4-1(S1): config rewrite wrong (cfg=[$(cat "$CFG")])"; fi
if grep -q 'Argo uninstalled\.' "$MSGLOG"; then ok "Q4-1(S1): success message printed"; else bad "Q4-1(S1): no success message (msg=[$(cat "$MSGLOG")])"; fi

# ================= S2: zero managed units =================
MANAGED_UNITS='' STOPPED_FAIL_UNITS='' REMOVE_RC=0 PRUNE_RC=0 run_scenario S2
if [[ "$(rc_of S2)" == 0 ]]; then ok "Q4-1(S2): uninstall completes with zero managed units (rc 0)"; else bad "Q4-1(S2): expected rc 0, got $(rc_of S2) msg=[$(cat "$MSGLOG")]"; fi
# A08-10: the prune is unconditional now (a retry with zero targets
# must not skip it); it only removes registries for inbounds
# confirmed absent from the live config, so with the config
# untouched below the ws registries survive inside the prune.
if [[ "$(prune_count)" == 1 ]]; then ok "Q4-1(S2): prune called exactly once with zero managed units (A08-10 unconditional)"; else bad "Q4-1(S2): prune called $(prune_count) times with zero managed units, want 1"; fi
if [[ -z "$(event_index 'rewrite-cfg-ok')" ]]; then ok "Q4-1(S2): config rewrite NOT run with zero managed units"; else bad "Q4-1(S2): rewrite ran with zero managed units"; fi
if grep -q 'vmess-ws-in' "$CFG"; then ok "Q4-1(S2): shared config left untouched"; else bad "Q4-1(S2): shared config was rewritten with zero managed units"; fi

# ================= S3a: first-loop gate failure =================
MANAGED_UNITS='argo' STOPPED_FAIL_UNITS='argo-vmess' REMOVE_RC=0 PRUNE_RC=0 run_scenario S3a
if [[ "$(rc_of S3a)" == 1 ]]; then ok "Q4-1(S3a): unconfirmable non-managed unit refuses the uninstall (rc 1)"; else bad "Q4-1(S3a): expected rc 1, got $(rc_of S3a)"; fi
if [[ "$(prune_count)" == 0 ]]; then ok "Q4-1(S3a): prune NOT called on gate failure"; else bad "Q4-1(S3a): prune called $(prune_count) times on gate failure"; fi
if [[ -z "$(event_index 'rewrite-cfg-ok')" ]]; then ok "Q4-1(S3a): rewrite NOT run on gate failure"; else bad "Q4-1(S3a): rewrite ran before the gate failure"; fi
if grep -q 'vmess-ws-in' "$CFG"; then ok "Q4-1(S3a): config untouched on gate failure"; else bad "Q4-1(S3a): config changed on gate failure"; fi

# ================= S3b: argo_remove_unit fails after the rewrite =================
MANAGED_UNITS='argo argo-vmess argo-vless' STOPPED_FAIL_UNITS='' REMOVE_RC=1 PRUNE_RC=0 run_scenario S3b
if [[ "$(rc_of S3b)" == 1 ]]; then ok "Q4-1(S3b): failed unit removal refuses the uninstall (rc 1)"; else bad "Q4-1(S3b): expected rc 1, got $(rc_of S3b)"; fi
if [[ "$(prune_count)" == 0 ]]; then ok "Q4-1(S3b): prune NOT called when unit removal fails"; else bad "Q4-1(S3b): prune called $(prune_count) times when unit removal fails"; fi
# FU2-Q5-6: the rewrite must have SUCCEEDED (rc=0 logged by the stub)
# before argo_remove_unit was called -- a recorded-but-failed rewrite
# used to satisfy this check while the config was never rewritten.
_i_rewrite_ok=$(grep -n -F 'CALL|install_file_atomically rc=0' "$CALLS" | head -1 | cut -d: -f1)
_i_remove=$(call_index 'argo_remove_unit')
if [[ -n "$_i_rewrite_ok" && -n "$_i_remove" ]] && (( _i_rewrite_ok < _i_remove )); then ok "Q4-1(S3b): rewrite SUCCEEDED (rc=0, line #$_i_rewrite_ok) before the removal failure (call #$_i_remove)";
else bad "Q4-1(S3b): rewrite must SUCCEED before the removal failure (rewrite-ok=#$_i_rewrite_ok remove=#$_i_remove calls=[$(tr '\n' ' ' < "$CALLS")])"; fi
# FU2-Q5-6: the restore must happen AFTER the failed removal, from
# the backup the product made to $CFG -- and the restored config must
# be byte-identical to the independent pre-rewrite snapshot.
_i_restore=$(grep -n -F "CALL|restore_cfg_backup" "$CALLS" | grep -F " $CFG" | head -1 | cut -d: -f1)
if [[ -n "$_i_remove" && -n "$_i_restore" ]] && (( _i_remove < _i_restore )); then ok "Q4-1(S3b): config restored from the backup AFTER the removal failure (restore call #$_i_restore)";
else bad "Q4-1(S3b): no restore to $CFG after the removal failure (remove=#$_i_remove restore=#$_i_restore calls=[$(tr '\n' ' ' < "$CALLS")])"; fi
if cmp -s -- "$TMP/snap-S3b" "$CFG"; then ok "Q4-1(S3b): config restored byte-identical to the pre-rewrite snapshot after the failure";
else bad "Q4-1(S3b): config NOT restored after the failure (cfg=[$(cat "$CFG")])"; fi

# ================= S4: prune fails, uninstall still completes =================
MANAGED_UNITS='argo argo-vmess argo-vless' STOPPED_FAIL_UNITS='' REMOVE_RC=0 PRUNE_RC=1 run_scenario S4
if [[ "$(rc_of S4)" == 0 ]]; then ok "Q4-1(S4): uninstall still completes when the prune fails (rc 0)"; else bad "Q4-1(S4): expected rc 0, got $(rc_of S4) msg=[$(cat "$MSGLOG")]"; fi
if [[ "$(prune_count)" == 1 ]]; then ok "Q4-1(S4): prune was attempted once"; else bad "Q4-1(S4): prune called $(prune_count) times, want 1"; fi
if grep -q 'S1-O1: stale user registry prune' "$MSGLOG"; then ok "Q4-1(S4): prune failure warns with the S1-O1 message"; else bad "Q4-1(S4): no S1-O1 warning on prune failure (msg=[$(cat "$MSGLOG")])"; fi
if grep -q 'Argo uninstalled\.' "$MSGLOG"; then ok "Q4-1(S4): success message still printed after a prune failure"; else bad "Q4-1(S4): no success message after a prune failure"; fi

echo "RESULT: $FAILURES failures"
exit "$FAILURES"
