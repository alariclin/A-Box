#!/usr/bin/env bash
# AP-04 (CI fix, PR #233): the three firewall-state lock holders
# (record/remove/forget) set a RETURN trap that unlocks. The trap must
# save/restore the CALLER's RETURN trap (L10-fix pattern): a bare trap
# lingers after the function returns, refires on ancestor returns, and
# clobbers the caller's own cleanup. Behavioral proof on the REAL
# remove_native_firewall_rules: a wrapper with its own RETURN trap calls
# it; the wrapper's trap must still be installed afterwards and must
# fire when the wrapper returns. Runs against the built install.sh;
# extracts the REAL functions (never a hand copy).
# Fixture-first: on unmodified 71a95c6 code cases 3-4 FAIL (the bare
# trap lingers as '_abox_fw_state_unlock' and the caller's trap never
# fires). The state file is deliberately NOT root-owned, so validation
# fails after the trap is set -- the return-1 path still fires the trap.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
fx_extract_func "$INSTALL_SH" remove_native_firewall_rules "$TMP/remove.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_fw_state_lock "$TMP/lock.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_fw_state_unlock "$TMP/unlock.sh" || exit 1
fx_extract_func "$INSTALL_SH" validate_native_firewall_state_file "$TMP/validate.sh" || exit 1
fx_extract_func "$INSTALL_SH" firewall_state_file_safe "$TMP/safe.sh" || exit 1
cat "$TMP/remove.sh" "$TMP/lock.sh" "$TMP/unlock.sh" "$TMP/validate.sh" "$TMP/safe.sh" > "$TMP/fns.sh"
fx_msg_stub > "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/fns.sh"
failures=0; total=0

ABOX_DIR="$TMP/ddr"
ABOX_FW_STATE="$TMP/ddr/fw-state"
mkdir -p "$ABOX_DIR"
: > "$ABOX_FW_STATE"

caller_wrapper() {
    trap 'touch "$TMP/ci-ap04-caller-trap-fired"' RETURN
    remove_native_firewall_rules 2>/dev/null
    _rc=$?
    total=$((total+1))
    if [[ "$_rc" == 1 ]]; then
        fx_pass 'CI-AP04-1 remove returns 1 on the non-root state file (trap path taken)'
    else
        fx_fail "CI-AP04-1 remove returned $_rc, expected 1"; failures=$((failures + 1))
    fi
    total=$((total+1))
    if [[ -z "${ABOX_FW_STATE_LOCK_FD:-}" ]]; then
        fx_pass 'CI-AP04-2 state lock released on return'
    else
        fx_fail "CI-AP04-2 lock fd still set: $ABOX_FW_STATE_LOCK_FD"; failures=$((failures + 1))
    fi
    total=$((total+1))
    if [[ "$(trap -p RETURN)" == *'ci-ap04-caller-trap-fired'* ]]; then
        fx_pass 'CI-AP04-3 caller RETURN trap still installed after the call'
    else
        fx_fail "CI-AP04-3 caller RETURN trap lost, now: $(trap -p RETURN)"; failures=$((failures + 1))
    fi
}
caller_wrapper
total=$((total+1))
if [[ -f "$TMP/ci-ap04-caller-trap-fired" ]]; then
    fx_pass 'CI-AP04-4 caller RETURN trap fired on wrapper return'
else
    fx_fail 'CI-AP04-4 caller RETURN trap never fired'; failures=$((failures + 1))
fi

if (( failures == 0 )); then fx_pass "CI AP-04 fw trap restore ($total cases)"; exit 0; fi
printf '%s of %s assertion(s) FAILED\n' "$failures" "$total" >&2
exit 1
