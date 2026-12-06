#!/usr/bin/env bash
# GPT-D item8 (evidence, no code change): reality_e2e_probe INT/TERM
# BASHPID guard. GPT: a subshell that registered its own EXIT trap
# then calls the probe loses that trap on INT (guard skips it).
# Analysis: mechanism is real, but (a) no caller runs the probe in a
# subshell (reality_verify_deploy call sites are all main-shell),
# (b) the documented contract is owner-shell-only for all three
# traps, and (c) reverting the guard makes an INHERITED main-shell
# EXIT trap execute inside a subshell on INT (eval re-registers it,
# exit 130 then fires it) -- premature main cleanup, strictly worse.
# Bash cannot distinguish own vs inherited EXIT trap via trap -p.
# This fixture pins all three behaviours with the real trap line.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)" || exit 1
[[ -n "$TMP" && -d "$TMP" ]] || exit 1
trap 'rm -rf -- "$TMP"' EXIT
failures=0

# Real INT trap line from the built script.
grep -F "trap 'trap - EXIT INT TERM;" "$INSTALL_SH" | grep -F "exit 130' INT" | head -1 | sed 's/^ *//' > "$TMP/int-trap.sh"
[[ -s "$TMP/int-trap.sh" ]] || { fx_fail 'INT trap line not found'; exit 1; }
grep -qF '"${BASHPID:-}" == "$$"' "$TMP/int-trap.sh" || { fx_fail 'BASHPID guard missing from INT trap'; exit 1; }
fx_pass 'INT trap carries BASHPID guard'

run_scenario() { # $1=name $2=script-body; marker at $TMP/$1.marker
    rm -f "$TMP/$1.marker"
    MARKER="$TMP/$1.marker" INT_TRAP="$TMP/int-trap.sh" bash -c "$2" >/dev/null 2>&1
    echo $?
}

# 1. Main shell: caller EXIT trap runs on INT, exit 130.
rc=$(run_scenario main '
    trap "touch \"\$MARKER\"" EXIT
    _rv_caller_exit_trap=$(trap -p EXIT)
    ABOX_RV_PROBE_PID=""; ABOX_RV_PROBE_DIR=""
    source "$INT_TRAP"
    kill -INT $$
    sleep 2')
if [[ "$rc" == 130 && -f "$TMP/main.marker" ]]; then
    fx_pass 'main shell INT: caller EXIT trap ran, exit 130'
else fx_fail "main shell INT: rc=$rc marker=$([[ -f "$TMP/main.marker" ]] && echo yes || echo no)"; failures=$((failures + 1)); fi

# 2. Subshell own EXIT trap: skipped by guard (GPT mechanism, no
#    such caller in tree; owner-only contract).
rc=$(run_scenario subown '
    ( trap "touch \"\$MARKER\"" EXIT
      _rv_caller_exit_trap=$(trap -p EXIT)
      ABOX_RV_PROBE_PID=""; ABOX_RV_PROBE_DIR=""
      source "$INT_TRAP"
      kill -INT $BASHPID
      sleep 2 )')
if [[ ! -f "$TMP/subown.marker" ]]; then
    fx_pass 'subshell own EXIT trap: skipped by guard (documented owner-only)'
else fx_fail 'subshell own EXIT trap ran (guard not effective)'; failures=$((failures + 1)); fi

# 3. Subshell inherited EXIT trap: must NOT run (guard purpose;
#    reverting would fire main-shell cleanup inside the subshell).
rc=$(run_scenario subinh '
    trap "touch \"\$MARKER\"" EXIT
    ( _rv_caller_exit_trap=$(trap -p EXIT)
      ABOX_RV_PROBE_PID=""; ABOX_RV_PROBE_DIR=""
      source "$INT_TRAP"
      kill -INT $BASHPID
      sleep 2 )
    trap - EXIT')
if [[ ! -f "$TMP/subinh.marker" ]]; then
    fx_pass 'subshell inherited EXIT trap: not executed (guard purpose holds)'
else fx_fail 'subshell inherited EXIT trap executed in subshell'; failures=$((failures + 1)); fi

# 4. No subshell caller: every reality_verify_deploy call site is a
#    plain main-shell statement (no $(...) / ( ... ) wrapper).
if grep -rn 'reality_verify_deploy' "$FX_DIR/../../src" | grep -v 'reality_verify_deploy()' | grep -qE '\$\([^)]*reality_verify_deploy|\(\s*reality_verify_deploy'; then
    fx_fail 'a subshell caller of reality_verify_deploy exists -- revisit item8'
    failures=$((failures + 1))
else
    fx_pass 'no subshell caller of reality_verify_deploy in src/'
fi

if (( failures == 0 )); then printf 'ALL PASS\n'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
