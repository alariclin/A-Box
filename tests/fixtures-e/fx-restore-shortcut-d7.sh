#!/usr/bin/env bash
# item1 (d-7): restore-path shortcut handling must never kill the driver.
# The d-7 driver was a test wrapper whose $0 lacks the main-entry line;
# during rollback, regenerate_runtime_assets_after_restore called
# setup_shortcut, which validated $0 and died (exit 1) inside a
# >/dev/null 2>&1 call, so no gate, no abort-stage and no retry ever ran.
#
# Fixture contract (GPT A+C): the restore path must validate the
# PERSISTED canonical script ($ABOX_DIR/A-Box.sh, which backups never
# contain and restore_abox_directory preserves), never $0, and must
# return (never die/exit) on failure so the A4 gate / rollback inner
# can record abort-stage: restore. The test driver is an external
# harness file (never the install source); the outer fixture records
# the child driver's wait status (rc + ALIVE marker).
#
# Cases (child = driver shell analog, its $0 is the child file, which
# has no main-entry line, exactly like the d-7 driver):
#   1 valid persisted script   -> regenerate rc 0, child ALIVE, shortcut re-ensured
#   2 corrupt persisted script -> regenerate rc 1, child ALIVE, no install of $0
#   3 missing persisted script -> regenerate rc 1, child ALIVE (fail closed)
#   4 rollback inner, restore ok   -> state file reaches 'rollback: complete'
#   5 rollback inner, restore fails -> state file has 'abort-stage: restore', rc 1
# Pre-fix, cases 1-3 die in the child (no ALIVE) and the fixture FAILs.
set -u
source "$(dirname "$0")/fx-lib.sh"

export ABOX_LANG=zh ABOX_BUILD_EPOCH=20261110193
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
export FX_ROOT="$TMP/fake-root" FX_PIN="$TMP/pin"
mkdir -p "$FX_ROOT"
chmod 711 "$FX_ROOT"
export ABOX_DIR="$FX_ROOT" ABOX_ENV="$TMP/no-such-env" SCRIPT_URL='https://example.invalid/install.sh'
export REC_SHORTCUT="$TMP/rec-shortcut" REC_ENSURE="$TMP/rec-ensure" REC_INSTALL="$TMP/rec-install"

fx_extract_i18n "$TMP/i18n.sh" || exit 1
fx_extract_colors "$TMP/colors.sh" || exit 1
fx_extract_func "$INSTALL_SH" validate_abox_script_file "$TMP/validate.sh" || exit 1
fx_extract_func "$INSTALL_SH" setup_shortcut "$TMP/setup-shortcut.sh" || exit 1
fx_extract_func "$INSTALL_SH" path_owned_by_root "$TMP/owned.sh" || exit 1
fx_extract_func "$INSTALL_SH" path_mode_has_no_group_other_write "$TMP/mode.sh" || exit 1
fx_extract_func "$INSTALL_SH" regenerate_runtime_assets_after_restore "$TMP/regen.sh" || exit 1
# The A-fix function: absent on unfixed code (old regenerate then still
# calls setup_shortcut, which is the bug this fixture reproduces).
RESTORE_SHORTCUT_EXTRACTED=0
if fx_extract_func "$INSTALL_SH" restore_shortcut_from_restored_script "$TMP/restore-shortcut.sh" 2>/dev/null; then
    RESTORE_SHORTCUT_EXTRACTED=1
else
    printf 'NOTE: restore_shortcut_from_restored_script not present in install.sh (unfixed code)\n'
fi

{
    fx_msg_stub
    cat "$TMP/colors.sh" "$TMP/i18n.sh" "$TMP/owned.sh" "$TMP/mode.sh" "$TMP/validate.sh" "$TMP/setup-shortcut.sh"
    if (( RESTORE_SHORTCUT_EXTRACTED == 1 )); then cat "$TMP/restore-shortcut.sh"; fi
    cat "$TMP/regen.sh"
    cat <<'EOF_STUB'
clear_abox_env_vars() { return 0; }
load_abox_env() { return 0; }
abox_owns_service() { return 1; }
backup_root_contains_service() { return 1; }
prepare_abox_runtime_permissions() { return 0; }
restore_abox_cron_from_backup() { return 0; }
converge_fail2ban_after_restore() { return 0; }
confirm_yes_no() { return 1; }
ensure_abox_dir_owned() { printf 'ENSURE\n' >> "$REC_ENSURE"; return 0; }
shortcut_ensure() { printf 'SHORTCUT\n' >> "$REC_SHORTCUT"; return 0; }
install_binary_atomically() { printf 'INSTALL %s\n' "$*" >> "$REC_INSTALL"; return 0; }
EOF_STUB
} > "$TMP/harness.sh"

# Child driver: its $0 is this file (no main-entry line, like d-7).
cat > "$TMP/child.sh" <<'EOF_CHILD'
#!/usr/bin/env bash
set -u
# shellcheck disable=SC1091
source "$HARNESS"
regenerate_runtime_assets_after_restore "$FX_ROOT"
_rc=$?
echo "CHILD_RC=$_rc"
echo 'ALIVE'
exit "$_rc"
EOF_CHILD
chmod +x "$TMP/child.sh"

failures=0
run_child_case() {
    local name="$1" expect_rc="$2"
    rm -f -- "$REC_SHORTCUT" "$REC_ENSURE" "$REC_INSTALL"
    local out rc
    out=$(HARNESS="$TMP/harness.sh" bash "$TMP/child.sh" 2>&1); rc=$?
    printf 'case %s: child_rc=%s expect_rc=%s out=[%s]\n' "$name" "$rc" "$expect_rc" "$(printf '%s' "$out" | tr '\n' '|')"
    if [[ "$rc" != "$expect_rc" ]]; then printf 'FAIL: case %s rc %s != %s\n' "$name" "$rc" "$expect_rc" >&2; return 1; fi
    [[ "$out" == *'ALIVE'* ]] || { printf 'FAIL: case %s driver did not survive (no ALIVE)\n' "$name" >&2; return 1; }
    [[ "$out" == *"CHILD_RC=$expect_rc"* ]] || { printf 'FAIL: case %s CHILD_RC mismatch\n' "$name" >&2; return 1; }
    if [[ -f "$REC_INSTALL" ]]; then printf 'FAIL: case %s installed $0 as the product\n' "$name" >&2; return 1; fi
    if [[ -f "$REC_ENSURE" ]]; then printf 'FAIL: case %s called die-heavy ensure_abox_dir_owned on the restore path\n' "$name" >&2; return 1; fi
    return 0
}

# Case 1: legal snapshot, valid persisted script (copy of real install.sh).
cp -- "$INSTALL_SH" "$ABOX_DIR/A-Box.sh"
chmod 755 "$ABOX_DIR/A-Box.sh"
if run_child_case valid 0; then
    [[ -f "$REC_SHORTCUT" ]] || { printf 'FAIL: case valid did not re-ensure shortcuts\n' >&2; failures=$((failures + 1)); }
else
    failures=$((failures + 1))
fi

# Case 2: corrupt persisted script -> return 1 with a reason, stay alive.
printf '%s\n' 'this is not an A-Box script' > "$ABOX_DIR/A-Box.sh"
if run_child_case corrupt 1; then
    out2=$(HARNESS="$TMP/harness.sh" bash "$TMP/child.sh" 2>&1)
    [[ "$out2" == *'restore shortcut:'* ]] || { printf 'FAIL: case corrupt gave no restore-shortcut reason\n' >&2; failures=$((failures + 1)); }
    [[ ! -f "$REC_SHORTCUT" ]] || { printf 'FAIL: case corrupt re-ensured shortcuts anyway\n' >&2; failures=$((failures + 1)); }
else
    failures=$((failures + 1))
fi

# Case 3: missing persisted script -> fail closed, stay alive.
rm -f -- "$ABOX_DIR/A-Box.sh"
run_child_case missing 1 || failures=$((failures + 1))

# Cases 4-5: real rollback inner with stubbed restore step.
fx_extract_func "$INSTALL_SH" deployment_transaction_rollback_inner "$TMP/inner.sh" || exit 1
fx_extract_func "$INSTALL_SH" _rollback_record_abort "$TMP/abort.sh" || exit 1
# The rollback inner now has an xl-retire-restore step calling the
# real helper; extract it verbatim (unregistered here, so its
# no-op path runs) instead of stubbing it away.
fx_extract_func "$INSTALL_SH" _tx_restore_retired_xray_latest "$TMP/xl-retire.sh" || exit 1
{
    fx_msg_stub
    cat "$TMP/colors.sh" "$TMP/i18n.sh" "$TMP/inner.sh" "$TMP/abort.sh" "$TMP/xl-retire.sh"
    cat <<'EOF_STUB2'
now_iso() { printf '%s' '2026-11-29T10:34:27+0000'; }
rollback_residual_inventory() { printf 'residual: none\n'; }
verify_backup_restorable() {
    mkdir -p "$FX_PIN"
    cp -- "$TMP/fake-backup.tar.gz" "$FX_PIN/fake-backup.tar.gz" 2>/dev/null || printf 'x' > "$FX_PIN/fake-backup.tar.gz"
    ABOX_VERIFY_PINNED_WORK="$FX_PIN"
    return 0
}
_tx_preflight_restore_members() { return 0; }
stop_all_managed_services() { return 0; }
clean_nat_rules() { return 0; }
clean_input_rules() { return 0; }
remove_native_firewall_rules() { return 0; }
remove_core_family_force() { return 0; }
restore_latest_backup_silent() { return "${FX_RESTORE_RC:-0}"; }
_rollback_abort_cron_best_effort() { return 0; }
rollback_restart_services_from_backup() { return 0; }
standalone_preserve_cleanup() { return 0; }
EOF_STUB2
} > "$TMP/inner-harness.sh"
printf 'x' > "$TMP/fake-backup.tar.gz"

run_inner_case() {
    local name="$1" restore_rc="$2" expect_rc="$3" expect_line="$4"
    local state="$TMP/state-$name"
    rm -rf -- "$FX_PIN"
    (
        export ABOX_DEPLOY_TX_ACTIVE=1 ABOX_DEPLOY_TX_RESUMING=0
        export ABOX_DEPLOY_TX_REASON='xray ALL deployment'
        export ABOX_DEPLOY_TX_TARGETS='xray hysteria'
        export ABOX_DEPLOY_TX_BACKUP="$TMP/fake-backup.tar.gz"
        export ABOX_DEPLOY_TX_TMP='' ABOX_DEPLOY_TX_BACKUP_DIR="$TMP"
        export ABOX_DEPLOY_TX_KEY_FILE='' ABOX_DEPLOY_TX_EPHEMERAL_DIR=''
        export ABOX_DEPLOY_TX_STATE_SNAPSHOT="$TMP/services-state"
        export ABOX_DEPLOY_ROLLBACK_STATE_FILE="$state"
        export ABOX_VERIFY_PINNED_WORK='' FX_RESTORE_RC="$restore_rc"
        # shellcheck disable=SC1091
        source "$TMP/inner-harness.sh"
        deployment_transaction_rollback_inner
        echo "INNER_RC=$?"
        echo 'INNER_ALIVE'
    ) > "$TMP/inner-$name.out" 2>&1
    local rc
    rc=$(grep -o 'INNER_RC=[0-9]*' "$TMP/inner-$name.out" | cut -d= -f2)
    printf 'case inner-%s: inner_rc=%s expect_rc=%s state=[%s]\n' "$name" "$rc" "$expect_rc" "$(tr '\n' '|' < "$state" 2>/dev/null)"
    [[ "$rc" == "$expect_rc" ]] || { printf 'FAIL: inner-%s rc %s != %s\n' "$name" "$rc" "$expect_rc" >&2; return 1; }
    grep -q 'INNER_ALIVE' "$TMP/inner-$name.out" || { printf 'FAIL: inner-%s driver did not survive\n' "$name" >&2; return 1; }
    grep -Fq "$expect_line" "$state" || { printf 'FAIL: inner-%s state lacks %s\n' "$name" "$expect_line" >&2; return 1; }
    return 0
}

run_inner_case complete 0 0 'rollback: complete' || failures=$((failures + 1))
run_inner_case restore-fail 1 1 'abort-stage: restore' || failures=$((failures + 1))
if grep -Fq 'rollback: complete' "$TMP/state-restore-fail" 2>/dev/null; then
    printf 'FAIL: inner-restore-fail wrongly reached rollback: complete\n' >&2; failures=$((failures + 1))
fi

if (( failures == 0 )); then fx_pass 'item1 d-7 restore shortcut: driver survives, failure returns to gate, rollback records complete/abort'; exit 0; fi
fx_fail "item1 d-7 $failures case(s) failed"; exit 1
