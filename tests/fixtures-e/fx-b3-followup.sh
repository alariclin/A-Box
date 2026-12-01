#!/usr/bin/env bash
# B3 follow-up check 1 (20261201): radar EXIT trap forwards $? to the
# caller's saved EXIT action (GPT re-review follow-up item 1).
# Passing the status TO _sni_auto_fwd_exit does not prove the saved
# action SEES it as $?. This fixture runs the REAL
# run_builtin_sni_radar in a child shell with a caller EXIT trap that
# records $?, forces a radar failure of 37 (stubbed die), and asserts
# one record containing 37 AND a process exit status of 37. A nested
# variant runs with an outer SNI forwarding trap already on the stack
# (the caller EXIT trap is itself a forwarder), checking nested
# dispatch forwards the rc too. The _sni_radar_exit_rc local itself
# already landed in the Unalloc-1 batch; this fixture locks in the
# $? contract and the comment fix that accompanies it.
# F-S1-01 (20261201, GPT-arbitrated): the child shell here is a REAL
# child process (bash driver script), i.e. an owner shell
# (BASHPID == $$), NOT a ( ) subshell. A forwarder installed in a
# subshell must never execute a saved caller EXIT action (T15i/T15g),
# so the old ( ) harness asserted a contract F-S1-01 deliberately
# removed; the $?-forwarding contract itself still holds in the owner
# shell and is what this fixture pins. The nested variant keeps both
# forwarder entries in the SAME child (splitting them across
# processes would stop testing the chain).
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-followup1.XXXXXX)"; chmod 755 "$T"
export T
mkdir -p "$T/out"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
for _fn in run_builtin_sni_radar die valid_decimal_upto valid_port \
    _sni_auto_fwd_exit _sni_auto_install_fwd_exit _sni_radar_restore_exit_trap; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done
fx_extract_colors "$T/colors.sh" || exit 1
# shellcheck disable=SC1091
source "$T/colors.sh"
# SNI forwarder globals (top-level assignments in src/11).
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >&2; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
write_sni_candidate_library() { printf 'example.com\n' > "$2"; }
# die() stub: force a radar failure of 37. The real die exits 1; the
# rc VALUE is the point of this test (the radar's EXIT trap must
# forward whatever rc the radar exits with), and the radar's die path
# is the only failure injection the fixture has.
die() { printf 'die-stub: %s\n' "$*" >&2; exit 37; }

PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1" >&2; }

# --- drivers: the radar runs in a REAL child process (owner shell),
# not a ( ) subshell -- see the header note (F-S1-01). $1 = $T. ---
cat > "$T/driver-simple.sh" <<'DRIVER_EOF'
#!/usr/bin/env bash
set -u
T="$1"
for _fn in run_builtin_sni_radar die valid_decimal_upto valid_port \
    _sni_auto_fwd_exit _sni_auto_install_fwd_exit _sni_radar_restore_exit_trap; do
    source "$T/fn-$_fn.sh"
done
source "$T/colors.sh"
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0
msg() { printf '%s\n' "$*" >&2; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
write_sni_candidate_library() { printf 'example.com\n' > "$2"; }
# die() stub: force a radar failure of 37. The real die exits 1; the
# rc VALUE is the point of this test (the radar's EXIT trap must
# forward whatever rc the radar exits with), and the radar's die path
# is the only failure injection the fixture has.
die() { printf 'die-stub: %s\n' "$*" >&2; exit 37; }
record_rc_simple() { printf '%s\n' "$?" >> "$T/rc37-simple.log"; }
rm -f "$T/rc37-simple.log"
trap 'record_rc_simple' EXIT
ABOX_SNI_FULL_TOPN=99999 ABOX_SNI_FULL_CONCURRENCY=36 ABOX_SNI_FULL_TIMEOUT=6 \
    ABOX_SNI_FULL_VERIFY=120 \
    run_builtin_sni_radar full "test" >"$T/child-simple.out" 2>"$T/child-simple.err"
DRIVER_EOF
cat > "$T/driver-nested.sh" <<'DRIVER_EOF'
#!/usr/bin/env bash
set -u
T="$1"
for _fn in run_builtin_sni_radar die valid_decimal_upto valid_port \
    _sni_auto_fwd_exit _sni_auto_install_fwd_exit _sni_radar_restore_exit_trap; do
    source "$T/fn-$_fn.sh"
done
source "$T/colors.sh"
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0
msg() { printf '%s\n' "$*" >&2; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
write_sni_candidate_library() { printf 'example.com\n' > "$2"; }
die() { printf 'die-stub: %s\n' "$*" >&2; exit 37; }
record_rc_nested() { printf '%s\n' "$?" >> "$T/rc37-nested.log"; }
rm -f "$T/rc37-nested.log"
# Outer SNI forwarding trap already on the stack (the caller EXIT
# trap is itself a forwarder), in the SAME child as the radar call.
_SNI_AUTO_EXIT_STACK=(); _SNI_AUTO_EXIT_STACK_N=0
_SNI_AUTO_EXIT_STACK_N=1
_SNI_AUTO_EXIT_STACK[1]="trap -- 'record_rc_nested' EXIT"
_sni_auto_install_fwd_exit 1
ABOX_SNI_FULL_TOPN=99999 ABOX_SNI_FULL_CONCURRENCY=36 ABOX_SNI_FULL_TIMEOUT=6 \
    ABOX_SNI_FULL_VERIFY=120 \
    run_builtin_sni_radar full "test" >"$T/child-nested.out" 2>"$T/child-nested.err"
DRIVER_EOF
chmod 755 "$T/driver-simple.sh" "$T/driver-nested.sh"

# --- simple: caller EXIT trap records $? ---
rm -f "$T/rc37-simple.log"
bash "$T/driver-simple.sh" "$T" 2>/dev/null
simple_rc=$?
_simple_n=$(grep -c '^37$' "$T/rc37-simple.log" 2>/dev/null || true)
[[ "$_simple_n" == 1 ]] && ok 'radar rc37: caller action saw $? = 37 exactly once' || bad "radar rc37: caller action recorded 37 $_simple_n times (want 1)"
[[ "$simple_rc" == 37 ]] && ok 'radar rc37: child exit status is 37' || bad "radar rc37: child exit status is $simple_rc (want 37)"
workdir_left=$(ls -d /tmp/A-Box-sni-radar.* 2>/dev/null | wc -l)
[[ "$workdir_left" == 0 ]] && ok 'radar rc37: radar workdir reaped' || bad "radar rc37: $workdir_left radar workdir(s) left"

# --- nested: outer SNI forwarding trap already on the stack ---
rm -f "$T/rc37-nested.log"
bash "$T/driver-nested.sh" "$T" 2>/dev/null
nested_rc=$?
_nested_n=$(grep -c '^37$' "$T/rc37-nested.log" 2>/dev/null || true)
[[ "$_nested_n" == 1 ]] && ok 'radar rc37 nested: caller action saw $? = 37 exactly once' || bad "radar rc37 nested: caller action recorded 37 $_nested_n times (want 1)"
[[ "$nested_rc" == 37 ]] && ok 'radar rc37 nested: child exit status is 37' || bad "radar rc37 nested: child exit status is $nested_rc (want 37)"
workdir_left=$(ls -d /tmp/A-Box-sni-radar.* 2>/dev/null | wc -l)
[[ "$workdir_left" == 0 ]] && ok 'radar rc37 nested: radar workdir reaped' || bad "radar rc37 nested: $workdir_left radar workdir(s) left"

printf 'fx-b3-followup: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[[ "$FAIL" == 0 ]]
