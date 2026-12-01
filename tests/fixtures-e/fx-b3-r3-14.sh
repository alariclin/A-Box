#!/usr/bin/env bash
# B3 Batch T2-R3-14 fix verification (20261130): R3-14.
# sni_auto_select_default cleaned up with unscoped `kill $(jobs -rp)`
# and bare `wait`, which killed/waited for caller-owned jobs (a latch
# job the caller started before calling the selector), and its RETURN
# trap restored the caller's EXIT trap only in the main shell
# (BASHPID == $$), so a direct call from a plain subshell silently
# lost the caller's EXIT trap. The fix records the selector's own probe
# PIDs and kills/waits for only those, and restores the caller EXIT
# trap unless the call runs in a command-substitution subshell (subshell
# AND piped stdout -- the L11 capture-pollution case).
# F-S1-01 (20261201, GPT-arbitrated) CHANGED the last clause: the
# selector now restores the caller EXIT trap ONLY in the main shell
# (BASHPID == $$) and NEVER reinstalls it -- nor installs the
# forwarder -- in a subshell, because a forwarder in a subshell
# executed the ancestor shell's cleanup at subshell exit (the
# self-test's `rm -rf $tmp`, SELF_TEST_FAILED=124 cascade). The
# blanket rule is pinned by T15 (13 assertions) and the trade-off
# was accepted explicitly: a subshell that genuinely owns its EXIT
# action (this fixture's parent subshell) is suppressed too. No
# production caller runs the selector directly in a plain subshell
# (production callers are main-shell or $( ) captures; main-shell
# restore is pinned by T15f). This fixture therefore asserts the NEW
# contract for its direct call: the EXIT trap is NOT reinstalled in
# the subshell and the parent marker does NOT fire. The capture
# cases (no leak, latch survives) and the INT/TERM restore
# assertions are unchanged.
# Asserts FIXED behaviour of the REAL sni_auto_select_default extracted
# from the built install.sh, with stubbed callees, in a parent subshell
# that owns traps and a latch job. The A1 case r3-14 covers the same
# defect end-to-end with the real fake-curl apparatus.
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r314.XXXXXX)"; chmod 755 "$T"
export T
umask 027
export ABOX_SNI_MAX_BATCHES=1 ABOX_SNI_BATCH_SIZE=16 ABOX_SNI_ROTATE_OFFSET=0
export SEED_FAIL=0

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
# The RETURN trap calls _sni_auto_install_fwd_exit, which installs the
# _sni_auto_fwd_exit forwarding EXIT trap (R3-14/L11); extract both.
for _fn in sni_auto_select_default _sni_auto_install_fwd_exit _sni_auto_fwd_exit _sni_auto_restore_exit_trap; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
# Seed: one passing domain, or fail the load when SEED_FAIL=1.
sni_load_candidate_seed() { [[ "${SEED_FAIL:-0}" == 1 ]] && return 1; printf '%s\n' 'good.example.org' > "$1"; return 0; }
sni_build_diverse_candidate_pool() { cp -f "$1" "$2"; return 0; }
# Probe stub: appends a full 17-field verified-shaped row.
sni_probe_domain() {
    printf '100\t%s\tapp=0.010s\tttfb=0.030s\ttotal=0.040s\thttp=2\tcode=200\tip=93.184.216.34\t1\th2\t1\tAS64500\tUS\t1\t1\tFixture Org\t0\n' "$1" >> "$2"
    return 0
}
sni_verify_raw_report() { cp -f "$1" "$2"; return 0; }
sni_report_fit_tier() { printf 'A\n'; return 0; }
valid_sni() { [[ -n "${1:-}" ]]; }
sni_load_last_successful() { return 1; }
sni_probe_candidate_tier() { printf 'N\n'; return 0; }
tprintf() { printf '%s' "$1"; }
tr_msg() { printf '%s' "$1"; }

PASS=0; FAIL=0
# NOTE: _ok/_bad run inside the parent subshell below, so they log to a
# file; the outer shell counts the lines afterwards (subshell variable
# writes would be lost).
_ok() { printf 'PASS: %s\n' "$1" >> "$T/results.log"; }
_bad() { printf 'FAIL: %s\n' "$1" >> "$T/results.log"; }
: > "$T/results.log"

# ---- parent subshell: owns traps + a latch job (mirrors A1 r3-14) ----
(
    trap 'printf "MARKER\n" >> "$T/marker.log"' EXIT
    trap 'printf "INT\n" >> "$T/marker.log"' INT
    trap 'printf "TERM\n" >> "$T/marker.log"' TERM
    sleep 60 & LATCH=$!
    # Capture 1: [G] passing. The captured value must be exactly the
    # domain (no rollback-marker pollution from a restored EXIT trap).
    SEED_FAIL=0
    _v=$(sni_auto_select_default 2>"$T/cap.err"); _rc=$?
    [[ "$_v" == 'good.example.org' && "$_rc" == 0 ]] && _ok 'capture 1 returns G/rc0' || _bad "capture 1: value=[$_v] rc=$_rc"
    kill -0 "$LATCH" 2>/dev/null && _ok 'latch survives capture 1' || _bad 'latch dead after capture 1'
    # Capture 2: empty library.
    SEED_FAIL=1
    _v=$(sni_auto_select_default 2>"$T/cap2.err"); _rc=$?
    [[ -z "$_v" && "$_rc" == 1 ]] && _ok 'capture 2 returns empty/rc1' || _bad "capture 2: value=[$_v] rc=$_rc"
    kill -0 "$LATCH" 2>/dev/null && _ok 'latch survives capture 2' || _bad 'latch dead after capture 2'
    # Direct call (library [G] again): runs the probe loop with a live
    # latch present -- a bare `wait` would hang here until the latch
    # finished, and `kill $(jobs -rp)` would kill it.
    SEED_FAIL=0
    sni_auto_select_default >"$T/sel.out" 2>"$T/sel.err"; _rc=$?
    [[ "$_rc" == 0 ]] && _ok 'direct call rc0' || _bad "direct call rc=$_rc"
    kill -0 "$LATCH" 2>/dev/null && _ok 'latch survives direct call' || _bad 'latch dead after direct call'
    [[ -n "$(trap -p EXIT)" ]] && _bad 'caller EXIT trap reinstalled after direct call in subshell (F-S1-01: must stay cleared)' || _ok 'caller EXIT trap NOT reinstalled after direct call in subshell (F-S1-01)'
    [[ -n "$(trap -p INT)" ]] && _ok 'caller INT trap still installed' || _bad 'caller INT trap lost'
    [[ -n "$(trap -p TERM)" ]] && _ok 'caller TERM trap still installed' || _bad 'caller TERM trap lost'
    kill "$LATCH" 2>/dev/null || true
    wait "$LATCH" 2>/dev/null || true
    exit 0
) > "$T/parent.out" 2> "$T/parent.err"
# NOTE: the parent subshell's stdout is redirected to a file, as in the
# A1 case r3-14: the forwarding EXIT trap runs the caller action only
# when stdout is not a pipe at exit time, and a harness-piped stdout
# would make it skip even in a plain subshell (out of scope: no
# production caller runs the selector in a plain subshell with stdout
# piped to a log; the menu uses a terminal, pre_install_setup uses
# $( ) where skipping is correct).
_sub_rc=$?
[[ "$_sub_rc" == 0 ]] && _ok 'parent subshell exits 0' || _bad "parent subshell rc=$_sub_rc"
# F-S1-01: the parent EXIT marker must NOT fire -- the selector
# leaves EXIT cleared in a subshell, so the parent subshell's own
# cleanup is suppressed (accepted trade-off, see the header note;
# main-shell restore is pinned by T15f).
_markers=$(grep -c '^MARKER$' "$T/marker.log" 2>/dev/null || true)
_markers=${_markers:-0} # marker.log is never created when nothing fires
[[ "$_markers" == 0 ]] && _ok 'parent EXIT marker does not fire (F-S1-01)' || _bad "parent EXIT markers: $_markers"
# The capture subshells must not print the parent's EXIT marker (a
# restored EXIT trap firing at subshell exit would pollute the capture).
if grep -q 'MARKER' "$T/cap.err" "$T/cap2.err" "$T/sel.err" 2>/dev/null; then _bad 'rollback marker leaked into selector stderr'; else _ok 'no rollback marker in selector stderr'; fi
# No selector temp dirs left behind.
_tmp_left=$(ls -d /tmp/A-Box-sni-auto.* 2>/dev/null | wc -l)
[[ "$_tmp_left" == 0 ]] && _ok 'no selector temp leak' || _bad "selector temp dirs left: $_tmp_left"

cat "$T/results.log"
PASS=$(grep -c '^PASS:' "$T/results.log" || true)
FAIL=$(grep -c '^FAIL:' "$T/results.log" || true)
printf 'r3-14: %s passed, %s failed\n' "$PASS" "$FAIL"
(( FAIL == 0 )) || exit 1
exit 0
