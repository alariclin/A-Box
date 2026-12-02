#!/usr/bin/env bash
# FU4 (audit-followup-20261202, GPT round 4) regression for Q3-2 in
# src/12-wallos.sh. Asserts the FIXED behaviour, so this fixture
# FAILS on the f5c1296 baseline and PASSES once the fixes land.
# Method: real _wallos_db_repair_rollback_deleted_sidecars from the
# built install.sh via b5-prelude.sh, three live-path states.
# The snapshot dir is built the FIXED way (metadata-preserving copy
# + a .meta record), exactly as the snapshot loop builds it.
#   (a) dangling symlink: refuse (rc=1), link untouched, no target
#       created, snapshot dir kept.
#   (b) symlink to a live file: refuse (rc=1), link target content
#       UNCHANGED (never overwritten), snapshot dir kept.
#   (c) different regular file: refuse (rc=1), planted file
#       UNCHANGED (bytes and inode), snapshot dir kept.
set -u
source "$(dirname "$0")/b5-prelude.sh"
J="$WALLOS_DIR/.db-repair-journal"
SNAP_BYTES='wal-content
'
mk_case() { # fresh rbdir+journal whose snapshot matches the record
    rm -rf -- "$WALLOS_DIR/db" "$WALLOS_DIR/.db-repair-rollback."* "$J"
    mkdir -p "$WALLOS_DIR/db"
    printf '%s' "$SNAP_BYTES" > "$TMP/q32-snap-bytes"
    RBDIR=$(umask 077; mktemp -d "$WALLOS_DIR/.db-repair-rollback.XXXXXXXXXX")
    cp --preserve=mode,ownership,timestamps -- "$TMP/q32-snap-bytes" "$RBDIR/wal"
    stat -c '%u:%g:%a' -- "$RBDIR/wal" > "$RBDIR/wal.meta"
    H=$(command sha256sum "$TMP/q32-snap-bytes" | awk '{print $1}')
    Z=$(stat -c %s -- "$TMP/q32-snap-bytes")
    printf 'swap=done\nsidecar=wallos.db-wal:%s:%s\n' "$H" "$Z" > "$J"
}
run_rb() { # runs the real rollback; prints rc
    _wallos_db_repair_rollback_deleted_sidecars "$RBDIR" "$J" wallos.db-wal > "$TMP/q32-rb.log" 2>&1
    printf '%s' "$?"
}
# ---- (a) dangling symlink ----
mk_case
ln -s -- "$TMP/q32-no-such-target" "$WALLOS_DIR/db/wallos.db-wal"
rc=$(run_rb)
if [[ "$rc" == 1 && -L "$WALLOS_DIR/db/wallos.db-wal" && ! -e "$TMP/q32-no-such-target" && -d "$RBDIR" ]]; then
    good "FU4-Q3-2-a: dangling symlink -- rollback refused (rc=1) without touching it: no target created, snapshot dir kept"
else
    bad "FU4-Q3-2-a: rc=$rc link=$([ -L "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) target-created=$([ -e "$TMP/q32-no-such-target" ] && echo yes || echo no) rbdir-kept=$([ -d "$RBDIR" ] && echo yes || echo no) log=[$(cat "$TMP/q32-rb.log")]"
fi
# ---- (b) symlink to an existing regular file ----
mk_case
printf 'ORIGINAL-TARGET-CONTENT\n' > "$TMP/q32-target"
ln -s -- "$TMP/q32-target" "$WALLOS_DIR/db/wallos.db-wal"
rc=$(run_rb)
TARGET_NOW=$(command cat "$TMP/q32-target" 2>/dev/null || echo MISSING)
if [[ "$rc" == 1 && "$TARGET_NOW" == "ORIGINAL-TARGET-CONTENT" && -L "$WALLOS_DIR/db/wallos.db-wal" && -d "$RBDIR" ]]; then
    good "FU4-Q3-2-b: symlink to a live file -- rollback refused (rc=1) and the link target is UNCHANGED (original content intact), snapshot dir kept"
else
    bad "FU4-Q3-2-b: rc=$rc target-now=[$TARGET_NOW] rbdir-kept=$([ -d "$RBDIR" ] && echo yes || echo no)"
fi
# ---- (c) different regular file ----
mk_case
printf 'PLANTED-NEWER-WAL!\n' > "$WALLOS_DIR/db/wallos.db-wal"
BEFORE_INO=$(stat -c %i -- "$WALLOS_DIR/db/wallos.db-wal")
rc=$(run_rb)
AFTER_INO=$(stat -c %i -- "$WALLOS_DIR/db/wallos.db-wal" 2>/dev/null || echo GONE)
LIVE_NOW=$(command cat "$WALLOS_DIR/db/wallos.db-wal" 2>/dev/null || echo MISSING)
if [[ "$rc" == 1 && "$LIVE_NOW" == "PLANTED-NEWER-WAL!" && -d "$RBDIR" && "$BEFORE_INO" == "$AFTER_INO" ]]; then
    good "FU4-Q3-2-c: different regular file -- rollback refused (rc=1), planted file UNCHANGED (same bytes, same inode $BEFORE_INO), snapshot dir kept"
else
    bad "FU4-Q3-2-c: rc=$rc live-now=[$LIVE_NOW] rbdir-kept=$([ -d "$RBDIR" ] && echo yes || echo no) ino=$BEFORE_INO->$AFTER_INO"
fi
printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
