#!/usr/bin/env bash
# B3 Batch T1-R1-10 fix verification (20261130): R1-10.
# shortcut_write_state always committed via tmp+mv, so even a no-op
# ensure (desired set == live set) replaced the live .shortcut file and
# changed its inode. A restore of an old backup (which has no .shortcut
# member) therefore unlinked and recreated the live file although its
# content was identical. The fix leaves the file alone when it already
# holds exactly these bytes with the required owner/mode (600 root:root).
# Asserts FIXED behaviour of the REAL shortcut_write_state extracted
# from the built install.sh. Run via tests/fixtures-e/fx-run-all.sh
# (rebuilds first) or standalone after `bash build.sh`.
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r110.XXXXXX)"; chmod 755 "$T"
export T ABOX_DIR="$T/abox"
mkdir -p "$ABOX_DIR"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
for _fn in shortcut_write_state shortcut_validate_name shortcut_state_path; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done

PASS=0; FAIL=0
_ok() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
_bad() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1"; }

_stat() { stat -c '%i %a %U:%G' "$ABOX_DIR/.shortcut" 2>/dev/null || echo MISSING; }
_hash() { sha256sum "$ABOX_DIR/.shortcut" 2>/dev/null | cut -d' ' -f1 || echo MISSING; }

# Case 1: first write creates the file (mode 600, root:root).
shortcut_write_state 'ab abox' || _bad 'first write rc'
[[ "$(_stat)" == *' 600 root:root' ]] && _ok 'first write mode/owner' || _bad "first write mode/owner: $(_stat)"
_ino1="$(_stat)"; _h1="$(_hash)"

# Case 2: identical rewrite is a no-op -- inode, mode, hash all unchanged.
shortcut_write_state 'ab abox' || _bad 'no-op rewrite rc'
[[ "$(_stat)" == "$_ino1" ]] && _ok 'no-op rewrite keeps inode/mode/owner' || _bad "no-op rewrite changed stat: before=$_ino1 after=$(_stat)"
[[ "$(_hash)" == "$_h1" ]] && _ok 'no-op rewrite keeps bytes' || _bad 'no-op rewrite changed bytes'

# Case 3: a real change rewrites (new inode, new content).
shortcut_write_state 'ab abox sb' || _bad 'changed write rc'
[[ "$(_stat)" != "$_ino1" ]] && _ok 'changed write replaces inode' || _bad 'changed write kept inode'
grep -q '^names=ab abox sb$' "$ABOX_DIR/.shortcut" && _ok 'changed write updates names' || _bad 'changed write content wrong'
_ino2="$(_stat)"

# Case 4: same names but wrong mode -- rewrite happens, mode repaired.
chmod 644 "$ABOX_DIR/.shortcut"
shortcut_write_state 'ab abox sb' || _bad 'mode-repair write rc'
[[ "$(_stat)" == *' 600 root:root' ]] && _ok 'mode-repair write restores 600' || _bad "mode-repair write mode wrong: $(_stat)"
[[ "$(_stat)" != "$_ino2" ]] && _ok 'mode-repair write replaces inode' || _bad 'mode-repair write kept inode despite wrong mode'

# Case 5: missing file is created again.
rm -f "$ABOX_DIR/.shortcut"
shortcut_write_state 'ab abox' || _bad 'recreate write rc'
[[ -f "$ABOX_DIR/.shortcut" ]] && _ok 'missing file recreated' || _bad 'missing file not recreated'

printf 'r1-10: %s passed, %s failed\n' "$PASS" "$FAIL"
(( FAIL == 0 )) || exit 1
exit 0
