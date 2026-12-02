#!/usr/bin/env bash
# RES-LEG1 item 7 guard test: fx_rm / fx_rmdir (fx-lib.sh) refuse
# paths that pre-existed the run and delete fixture-created paths.
# No install.sh extraction: this tests only the fx-lib helpers.
# Run via tests/fixtures-e/fx-run-all.sh or standalone. Exits
# non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/res-leg1-midrm.XXXXXX)"; chmod 755 "$T"
export T
SENT1=/usr/local/bin/fx-res-leg1-sentinel
SENTDIR1=/usr/local/bin/fx-res-leg1-sentdir
OWN1=/usr/local/bin/fx-res-leg1-own
OWNDIR1=/usr/local/bin/fx-res-leg1-owndir
# Trap first: a plant failure exits before the snapshot, and the
# sentinels must not leak either way (they are this fixture's own
# test artifacts, planted below only to simulate pre-existing paths).
trap 'command rm -rf -- "$T" "$SENT1" "$SENTDIR1" "$OWN1" "$OWNDIR1" 2>/dev/null; true' EXIT
PASS=0; FAIL=0
ok() { # ok <label> <command...>
    local _label="$1"; shift
    if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label"; fi
}

# Simulate the B1/B2/B3 startup snapshot: these two paths
# "pre-existed" the run (planted here only so the test has
# something to refuse; the trap above removes them again).
printf 'SENTINEL\n' > "$SENT1" || { fx_fail 'cannot plant sentinel file'; exit 1; }
mkdir -p "$SENTDIR1" || { fx_fail 'cannot plant sentinel dir'; exit 1; }
_trap_paths="$SENT1 $SENTDIR1"
_trap_preexisting=''
for _tp in $_trap_paths; do
    [[ -e "$_tp" || -L "$_tp" ]] && _trap_preexisting="$_trap_preexisting $_tp"
done

# fx_rm refuses a pre-existing file (subshell: the refusal exits 1).
( fx_rm -f -- "$SENT1" 2>/dev/null ); _rc=$?
ok 'fx_rm refuses a pre-existing file (rc 1)' test "$_rc" -eq 1
ok 'fx_rm left the pre-existing file on disk' test -e "$SENT1"
# fx_rm deletes a fixture-created real-system path.
printf 'OWN\n' > "$OWN1" || { fx_fail 'cannot plant own file'; exit 1; }
fx_rm -f -- "$OWN1" >/dev/null 2>&1; _rc=$?
ok 'fx_rm deletes a fixture-created file (rc 0)' test "$_rc" -eq 0
ok 'fx_rm removed the fixture-created file' test ! -e "$OWN1"
# fx_rm checks ALL paths before deleting any: a mixed call with
# one pre-existing path deletes nothing.
printf 'OWN\n' > "$OWN1" || { fx_fail 'cannot re-plant own file'; exit 1; }
( fx_rm -f -- "$OWN1" "$SENT1" 2>/dev/null ); _rc=$?
ok 'fx_rm refuses a mixed call (rc 1)' test "$_rc" -eq 1
ok 'fx_rm deleted neither path in the refused mixed call' test -e "$OWN1" -a -e "$SENT1"
fx_rm -f -- "$OWN1" >/dev/null 2>&1
# fx_rm allows paths under the fixture's own mktemp dir.
printf 'INNER\n' > "$T/inner"
fx_rm -f -- "$T/inner" >/dev/null 2>&1; _rc=$?
ok 'fx_rm deletes a path under $T (rc 0)' test "$_rc" -eq 0
ok 'fx_rm removed the $T path' test ! -e "$T/inner"
# fx_rm refuses everything real-system when the snapshot is unset.
( unset _trap_preexisting; fx_rm -f -- "$SENT1" 2>/dev/null ); _rc=$?
ok 'fx_rm refuses when _trap_preexisting is unset (rc 1)' test "$_rc" -eq 1
ok 'fx_rm left the file on disk in the unset case' test -e "$SENT1"
# fx_rmdir refuses a pre-existing empty dir.
( fx_rmdir -- "$SENTDIR1" 2>/dev/null ); _rc=$?
ok 'fx_rmdir refuses a pre-existing dir (rc 1)' test "$_rc" -eq 1
ok 'fx_rmdir left the pre-existing dir on disk' test -d "$SENTDIR1"
# fx_rmdir removes a fixture-created empty dir.
mkdir -p "$OWNDIR1" || { fx_fail 'cannot plant own dir'; exit 1; }
fx_rmdir -- "$OWNDIR1" >/dev/null 2>&1; _rc=$?
ok 'fx_rmdir removes a fixture-created dir (rc 0)' test "$_rc" -eq 0
ok 'fx_rmdir removed the fixture-created dir' test ! -e "$OWNDIR1"

echo "RESULT: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]]
