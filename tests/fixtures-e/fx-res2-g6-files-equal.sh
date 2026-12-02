#!/usr/bin/env bash
# Group 6 (C2 follow-up known limits, LIM-C2f-1 / LIM-C2f-2):
# _vless_enc_reg_files_equal's cmp-less fallback is not byte-exact.
#
# LIM-C2f-1 (NUL): the fallback compares `$(cat A; printf 'X')` with
# `$(cat B; printf 'X')`; command substitution strips NUL bytes, so
# a file holding a\0b compares equal to ab. The comparison object is
# an xray registry JSON (legal JSON has no bare NUL), so this was
# recorded as unreachable -- but the helper is generic, and the fix is
# cheap: when od is present (coreutils, same package family as cat),
# compare `od -An -v -tx1` hex dumps, which are NUL-faithful; keep the
# cat comparison only when od is also absent, guarded by a byte-count
# check so the a\0b-vs-ab pair still differs.
# LIM-C2f-2 (read-failure TOCTOU): the -f guards run BEFORE the cats,
# so a file that vanishes after the guard (while the other file is
# empty) yields "X" == "X" and compares equal. Fix: re-verify both
# files still exist (and their byte counts) after the reads; a failed
# od/cat/wc on a vanished file returns non-zero and fails closed.
#
# Method: drive the REAL _vless_enc_reg_files_equal extracted from
# the built install.sh, with cmp hidden from PATH (to force the
# fallback) and od/cat/wc provided by absolute-path function shims.
# FAILS on unfixed code (A2, A3, B2).
# Run: bash fx-res2-g6-files-equal.sh (via fx-run-all.sh).
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/res2-g6.XXXXXX)"; chmod 755 "$T"
trap 'command rm -rf -- "$T"' EXIT

fx_extract_func "$INSTALL_SH" _vless_enc_reg_files_equal "$T/fn-eq.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-eq.sh"

# Absolute-path shims so the function can run with a cmp-less PATH.
# od/cat resolve through these FUNCTIONS (inherited by the test
# subshells); od's availability is toggled with `unset -f od` inside
# the test subshell, and `command -v cmp` must fail, so the test
# subshells run with PATH pointing at an empty dir. Both shims carry
# the same deleter hook for the TOCTOU section: when RACE_TARGET names
# a file, the first read of that file (by either reader) deletes it
# first, simulating a concurrent deleter between the -f guard and the
# read -- whichever reader the code under test uses.
# The test subshells run with PATH pointing at an empty dir (so
# `command -v cmp` fails); the deleter must therefore use an absolute
# rm path, or it dies rc=127 and the race never happens.
RM_BIN="$(command -v rm)"
cat() {
    local _a
    for _a in "$@"; do
        if [[ -n "${RACE_TARGET:-}" && "$_a" == "$RACE_TARGET" && ! -e "$T/race.deleted" ]]; then
            : > "$T/race.deleted"; "$RM_BIN" -f -- "$RACE_TARGET"
        fi
    done
    /usr/bin/cat "$@"
}
od() {
    local _a
    for _a in "$@"; do
        if [[ -n "${RACE_TARGET:-}" && "$_a" == "$RACE_TARGET" && ! -e "$T/race.deleted" ]]; then
            : > "$T/race.deleted"; "$RM_BIN" -f -- "$RACE_TARGET"
        fi
    done
    /usr/bin/od "$@"
}
wc() { /usr/bin/wc "$@"; }
mkdir -p "$T/bin-empty"

_pass=0; _fail=0
check() { # check <name> <test...>
    local _name="$1"; shift
    if "$@" >/dev/null 2>&1; then _pass=$(( _pass + 1 )); printf 'PASS: %s\n' "$_name";
    else _fail=$(( _fail + 1 )); printf 'FAIL: %s\n' "$_name"; fi
}
# Run the comparison with cmp hidden. OD_MODE=1 keeps od (via the
# inherited function); OD_MODE=0 hides od too (`unset -f od` in the
# test subshell). PATH points at an empty dir so `command -v cmp`
# fails; cat/wc/od resolve through the functions above.
run_eq() { # run_eq <od-mode> <file-a> <file-b> ; rc in $?
    local _od="$1" _a="$2" _b="$3"
    if [[ "$_od" == 1 ]]; then
        ( PATH="$T/bin-empty" _vless_enc_reg_files_equal "$_a" "$_b" )
    else
        ( unset -f od; PATH="$T/bin-empty" _vless_enc_reg_files_equal "$_a" "$_b" )
    fi
}
mkfile() { # mkfile <path> <printf-format> ; bytes via %b
    printf '%b' "$2" > "$1"
}

# --- A: NUL, od present (the primary fallback path). ---
mkfile "$T/a-nul" 'a\0b'; mkfile "$T/b-plain" 'ab'
run_eq 1 "$T/a-nul" "$T/b-plain"; _rc=$?
check 'A1: od path: a\\0b != ab (NUL-sensitive)' test "$_rc" != 0
mkfile "$T/c-nul" 'a\0b'; mkfile "$T/d-nul" 'ab\0'
run_eq 1 "$T/c-nul" "$T/d-nul"; _rc=$?
check 'A2: od path: a\\0b != ab\\0 (same size, same stripped content)' test "$_rc" != 0
mkfile "$T/e-same" 'hello\nworld\n'; mkfile "$T/f-same" 'hello\nworld\n'
run_eq 1 "$T/e-same" "$T/f-same"; _rc=$?
check 'A3: od path: identical files compare equal' test "$_rc" == 0
mkfile "$T/g-empty" ''; mkfile "$T/h-empty" ''
run_eq 1 "$T/g-empty" "$T/h-empty"; _rc=$?
check 'A4: od path: two empty files compare equal' test "$_rc" == 0
mkfile "$T/i-trail" 'abc\n'; mkfile "$T/j-notrail" 'abc'
run_eq 1 "$T/i-trail" "$T/j-notrail"; _rc=$?
check 'A5: od path: trailing-newline difference is caught' test "$_rc" != 0

# --- B: NUL, od ABSENT (cat-only fallback, size-guarded). ---
mkfile "$T/a-nul" 'a\0b'; mkfile "$T/b-plain" 'ab'
run_eq 0 "$T/a-nul" "$T/b-plain"; _rc=$?
check 'B1: cat path: a\\0b != ab (byte-count guard)' test "$_rc" != 0
mkfile "$T/e-same" 'hello\nworld\n'; mkfile "$T/f-same" 'hello\nworld\n'
run_eq 0 "$T/e-same" "$T/f-same"; _rc=$?
check 'B2: cat path: identical files compare equal' test "$_rc" == 0

# --- C: TOCTOU: file A vanishes between the -f guard and the read,
# file B is empty. The deleter hook above simulates the concurrent
# deleter (first read of A deletes A, whichever reader runs).
mkfile "$T/t-a" 'secret-bytes'; mkfile "$T/t-b" ''
rm -f -- "$T/race.deleted"
RACE_TARGET="$T/t-a" run_eq 1 "$T/t-a" "$T/t-b"; _rc=$?
check 'C1: od path: file vanishing mid-read does not compare equal to empty' test "$_rc" != 0
unset RACE_TARGET
# Reset for the cat-only path.
mkfile "$T/t-a" 'secret-bytes'; rm -f -- "$T/race.deleted"
RACE_TARGET="$T/t-a" run_eq 0 "$T/t-a" "$T/t-b"; _rc=$?
check 'C2: cat path: file vanishing mid-read does not compare equal to empty' test "$_rc" != 0
unset RACE_TARGET

# --- D: regression guards with cmp PRESENT (the normal path). ---
mkfile "$T/a-nul" 'a\0b'; mkfile "$T/b-plain" 'ab'
_vless_enc_reg_files_equal "$T/a-nul" "$T/b-plain"; _rc=$?
check 'D1: cmp path: a\\0b != ab' test "$_rc" != 0
mkfile "$T/e-same" 'hello\nworld\n'; mkfile "$T/f-same" 'hello\nworld\n'
_vless_enc_reg_files_equal "$T/e-same" "$T/f-same"; _rc=$?
check 'D2: cmp path: identical files compare equal' test "$_rc" == 0
_vless_enc_reg_files_equal "$T/nonexistent-a" "$T/nonexistent-b"; _rc=$?
check 'D3: cmp path: two missing files do not compare equal' test "$_rc" != 0
_vless_enc_reg_files_equal "$T/nonexistent-a" "$T/e-same"; _rc=$?
check 'D4: cmp path: missing vs present does not compare equal' test "$_rc" != 0

printf 'G6: %s passed, %s failed\n' "$_pass" "$_fail"
(( _fail == 0 ))
