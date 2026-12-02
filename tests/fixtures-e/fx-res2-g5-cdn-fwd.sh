#!/usr/bin/env bash
# Group 5 (CDN forwarder, CLOSE-CDN): _cdn_fwd_exit has no BASHPID
# guard, so it runs a caller's saved EXIT action at a PLAIN subshell's
# exit -- the exact F-S1-01 hazard class the SNI twin
# (_sni_auto_fwd_exit, src/11) was fixed for with a BASHPID == $$
# enforcement point. The CDN forwarder's only guard is
# `[[ ! -p /dev/stdout ]]`, which skips $( ) captures but NOT a plain
# `( )` subshell whose stdout is a file or terminal: there the saved
# action (e.g. the main shell's `rm -rf $tmp` cleanup) runs while the
# owner shell is still alive, deleting state the owner still uses.
# GPT's "can stay" verdict for CLOSE-CDN is therefore WRONG on this
# evidence; the fix mirrors the SNI twin: run the saved action only
# when BASHPID == $$ (owner shell exiting), keeping the pipe check as
# the second guard. No caller in the tree invokes a CDN renderer in a
# plain subshell that owns its own EXIT trap (callsites: main shell
# deploy paths and the self-test's main shell + $( ) captures), so the
# blanket rule loses no real behaviour -- the same trade-off the SNI
# twin accepted (F-S1-01 comment).
#
# Method: drive the REAL _cdn_fwd_exit / _cdn_install_fwd_exit
# extracted from the built install.sh. The saved trap text is captured
# from a real `trap -p EXIT` so the quoting is authentic. FAILS on
# unfixed code (scenario A: plain subshell deletes the caller's file).
# Run: bash fx-res2-g5-cdn-fwd.sh (via fx-run-all.sh).
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/res2-g5.XXXXXX)"; chmod 755 "$T"
trap 'command rm -rf -- "$T"' EXIT

# Extract the real forwarder + installer + stack init.
fx_extract_until "$INSTALL_SH" '^_CDN_EXIT_STACK=\(\)$' '^_cdn_fwd_exit\(\) {' "$T/stack.sh" || exit 1
fx_extract_func "$INSTALL_SH" _cdn_fwd_exit "$T/fn-fwd.sh" || exit 1
fx_extract_func "$INSTALL_SH" _cdn_install_fwd_exit "$T/fn-install.sh" || exit 1
# shellcheck disable=SC1091
source "$T/stack.sh"
# shellcheck disable=SC1091
source "$T/fn-fwd.sh"
# shellcheck disable=SC1091
source "$T/fn-install.sh"

_pass=0; _fail=0
check() { # check <name> <test...>
    local _name="$1"; shift
    if "$@" >/dev/null 2>&1; then _pass=$(( _pass + 1 )); printf 'PASS: %s\n' "$_name";
    else _fail=$(( _fail + 1 )); printf 'FAIL: %s\n' "$_name"; fi
}

# The caller's EXIT action, captured in authentic `trap -p` form.
MARKER="$T/caller-state"
touch "$MARKER"
trap 'rm -f -- "$MARKER"' EXIT
SAVED="$(trap -p EXIT)"
trap - EXIT
# Restore this fixture's own cleanup (must survive the test traps).
trap 'command rm -rf -- "$T"' EXIT
_CDN_EXIT_STACK[1]="$SAVED"

# --- A: plain subshell, stdout to a FILE (not a pipe). The redirect
# must wrap the WHOLE subshell -- a redirect on the inner command only
# would leave the subshell's own stdout on the inherited pipe and the
# pipe guard would mask the hole. The forwarder is installed inside
# the subshell; at subshell exit it must NOT run the main shell's
# cleanup -- the owner is still alive.
touch "$MARKER"
( _cdn_install_fwd_exit 1 ) >"$T/sub.out" 2>&1
check "A: plain subshell must not run the caller EXIT action" test -e "$MARKER"

# --- B: $( ) capture: stdout is a pipe, both old and new skip.
touch "$MARKER"
_x="$(_cdn_install_fwd_exit 1 2>/dev/null; printf done)"
check "B: command-substitution capture must not run the caller EXIT action" test -e "$MARKER"

# --- C: owner shell exit DOES run the saved action (no over-block).
# A child bash whose main shell is the owner: install the forwarder
# there and exit; the marker must be gone afterwards. The saved trap
# text travels via the environment (interpolating it into the child
# script would break its quoting); the child's stdout goes to a file
# so the pipe guard does not mask the owner-shell path.
touch "$MARKER"
cat > "$T/child.sh" <<'CHILD_EOF'
source "$1/stack.sh"
source "$1/fn-fwd.sh"
source "$1/fn-install.sh"
_CDN_EXIT_STACK[1]="$SAVED"
_cdn_install_fwd_exit 1
exit 0
CHILD_EOF
# The saved trap text names $MARKER; the child shells need it in
# their environment (a plain subshell would inherit it, a child
# process needs it exported).
export MARKER
SAVED="$SAVED" bash "$T/child.sh" "$T" >"$T/child.out" 2>&1
check "C: owner shell exit still runs the saved action" test ! -e "$MARKER"

# --- D: nested forwarder chain in the owner shell still works.
# Stack entry 2 is itself a forwarder for entry 1; exiting the owner
# must run the chain and delete the marker.
touch "$MARKER"
cat > "$T/child2.sh" <<'CHILD_EOF'
source "$1/stack.sh"
source "$1/fn-fwd.sh"
source "$1/fn-install.sh"
_CDN_EXIT_STACK[1]="$SAVED"
_CDN_EXIT_STACK[2]="trap -- '_cdn_fwd_exit 1' EXIT"
_cdn_install_fwd_exit 2
exit 0
CHILD_EOF
SAVED="$SAVED" bash "$T/child2.sh" "$T" >"$T/child2.out" 2>&1
check "D: nested forwarder chain still runs in the owner shell" test ! -e "$MARKER"

# --- E: plain subshell must not run a NESTED forwarder chain either.
touch "$MARKER"
_CDN_EXIT_STACK[2]="trap -- '_cdn_fwd_exit 1' EXIT"
( _cdn_install_fwd_exit 2 ) >"$T/sub2.out" 2>&1
check "E: plain subshell must not run a nested forwarder chain" test -e "$MARKER"

printf 'G5: %s passed, %s failed\n' "$_pass" "$_fail"
(( _fail == 0 ))
