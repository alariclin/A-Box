#!/usr/bin/env bash
# FU4 (audit-followup-20261202, GPT round 4) regression for Q3-4 in
# src/12-wallos.sh. Asserts the FIXED behaviour, so this fixture
# FAILS on the f5c1296 baseline and PASSES once the fixes land.
# Method: real _wallos_db_repair_delete_recorded_sidecars from the
# built install.sh via b5-prelude.sh.
#   append-fail  journal appends fail: the helper refuses BEFORE
#         the first deletion (rc=1, all sidecars present, no
#         rollback dir left).
#   kill       killed between `rm` and the journal append: the
#         snapshot dir survives and the journal holds the
#         (mandatory) manifest; a fresh run reconciles -- it
#         restores the deleted -wal from the snapshot (its log
#         names the snapshot dir) and then completes the delete
#         round (rc=0, all sidecars gone).
#   normal     a normal run writes the manifest AND the completion
#         marker: delete-rollback= x1, delete-manifest= x1,
#         delete-manifest-done= x1, sidecar-deleted= x3.
set -u
source "$(dirname "$0")/b5-prelude.sh"
J="$WALLOS_DIR/.db-repair-journal"
mk_state() {
    rm -rf -- "$WALLOS_DIR/db" "$WALLOS_DIR/backups" "$WALLOS_DIR/.db-repair-journal" "$WALLOS_DIR/.db-repair-rollback."*
    mkdir -p "$WALLOS_DIR/db" "$WALLOS_DIR/backups"
    mk_db "$WALLOS_DIR/db/wallos.db"
    printf 'wal-content\n' > "$WALLOS_DIR/db/wallos.db-wal"
    printf 'shm-content\n' > "$WALLOS_DIR/db/wallos.db-shm"
    printf 'journal-content\n' > "$WALLOS_DIR/db/wallos.db-journal"
    mkdir -p "$WALLOS_DIR/backups/bk1"
    cp -- "$WALLOS_DIR/db/wallos.db" "$WALLOS_DIR/backups/bk1/wallos.db"
    cp -- "$WALLOS_DIR/db/wallos.db-wal" "$WALLOS_DIR/backups/bk1/wallos.db-wal"
    cp -- "$WALLOS_DIR/db/wallos.db-shm" "$WALLOS_DIR/backups/bk1/wallos.db-shm"
    cp -- "$WALLOS_DIR/db/wallos.db-journal" "$WALLOS_DIR/backups/bk1/wallos.db-journal"
    local _lh _s _h _z
    _lh=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
    { printf 'phase=active\ndb=%s\nbackup=%s\nimage=bellamy/wallos:2.0.0\ncontainer=%s\npre_repair_hash=%s\nnew_db_hash=%s\nstarted=2026-12-02T00:00:00Z\nswap=done\n' \
        "$WALLOS_DIR/db/wallos.db" "$WALLOS_DIR/backups/bk1" "$OLD_ID" "$_lh" "$_lh"
      for _s in wallos.db-wal wallos.db-shm wallos.db-journal; do
          _h=$(sha256sum "$WALLOS_DIR/db/$_s" | awk '{print $1}')
          _z=$(stat -c %s -- "$WALLOS_DIR/db/$_s")
          printf 'sidecar=%s:%s:%s\n' "$_s" "$_h" "$_z"
      done
    } > "$J"
}
docker_stopped() { docker_present; printf '0\n' > "$TMP/dstate/running"; : > "$TMP/docker.log"; }
rbdir_left() { ls -d "$WALLOS_DIR"/.db-repair-rollback.* 2>/dev/null | head -1 || echo ''; }

# ---- (1) append failure is fatal before any deletion ----
mk_state; docker_stopped
printf() {
    if [[ "${2:-}" == sidecar-deleted=* || "${2:-}" == delete-rollback=* ]]; then return 1; fi
    builtin printf "$@"
}
_wallos_db_repair_delete_recorded_sidecars "$J"; rc1=$?
unset -f printf
RB_LEFT=$(rbdir_left)
if [[ "$rc1" == 1 && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/db/wallos.db-shm" && -e "$WALLOS_DIR/db/wallos.db-journal" && -z "$RB_LEFT" ]]; then
    good "FU4-Q3-4-append-fail: journal appends failed, helper refused (rc=1) BEFORE the first deletion -- all three sidecars present, no rollback dir left"
else
    bad "FU4-Q3-4-append-fail: rc=$rc1 wal-kept=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) rbdir-left=[$RB_LEFT]"
fi

# ---- (2) kill between rm and the journal append, then a fresh run ----
mk_state; docker_stopped
printf() {
    if [[ "${2:-}" == sidecar-deleted=* ]]; then
        kill -KILL "$BASHPID"
    fi
    builtin printf "$@"
}
( trap - EXIT
  _wallos_db_repair_delete_recorded_sidecars "$J" > "$TMP/q34-killed.log" 2>&1
  printf '%s' "$?" > "$TMP/q34-killed-rc" )
rc_kill=$?
unset -f printf
RBDIR=$(rbdir_left)
J_HAS_RB=0; J_HAS_MAN=0; J_HAS_DEL=0
grep -q '^delete-rollback=' "$J" && J_HAS_RB=1
grep -q '^delete-manifest=' "$J" && J_HAS_MAN=1
grep -q '^sidecar-deleted' "$J" && J_HAS_DEL=1
if [[ "$rc_kill" == 137 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/db/wallos.db-shm" \
   && -n "$RBDIR" && -e "$RBDIR/wal" && "$J_HAS_RB" == 1 && "$J_HAS_MAN" == 1 && "$J_HAS_DEL" == 0 ]]; then
    good "FU4-Q3-4-kill: helper killed (rc=137) right after 'rm wal' -- live -wal deleted, -shm/-journal untouched, journal HAS delete-rollback= and the mandatory delete-manifest= but NO sidecar-deleted= line, snapshot dir survives with the wal snapshot"
else
    bad "FU4-Q3-4-kill: rc=$rc_kill wal-gone=$([ ! -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) rbdir=[$RBDIR] snap-wal=$([ -e "$RBDIR/wal" ] && echo yes || echo no) journal-rb=$J_HAS_RB journal-manifest=$J_HAS_MAN journal-del=$J_HAS_DEL"
fi
_wallos_db_repair_delete_recorded_sidecars "$J" > "$TMP/q34-next.log" 2>&1; rc_next=$?
if [[ "$rc_next" == 0 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && ! -e "$WALLOS_DIR/db/wallos.db-shm" && ! -e "$WALLOS_DIR/db/wallos.db-journal" ]] && grep -q -F "$RBDIR" "$TMP/q34-next.log" && grep -q -F "delete-manifest-done=$RBDIR" "$J"; then
    good "FU4-Q3-4-kill-next: a fresh run reconciled the killed round (its log names the surviving snapshot dir $RBDIR, journal has delete-manifest-done= for it) and then completed the delete round (rc=0, all sidecars gone)"
else
    bad "FU4-Q3-4-kill-next: rc=$rc_next wal-gone=$([ ! -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) log-mentions-rbdir=$(grep -c -F "$RBDIR" "$TMP/q34-next.log") done-marker=$(grep -c "delete-manifest-done=$RBDIR" "$J")"
fi

# ---- (3) normal run: manifest + completion marker ----
mk_state; docker_stopped
_wallos_db_repair_delete_recorded_sidecars "$J" > "$TMP/q34-normal.log" 2>&1; rc_n=$?
if [[ "$rc_n" == 0 && $(grep -c '^delete-rollback=' "$J") == 1 && $(grep -c '^delete-manifest=' "$J") == 1 && $(grep -c '^delete-manifest-done=' "$J") == 1 && $(grep -c '^sidecar-deleted=' "$J") == 3 && -z "$(rbdir_left)" ]]; then
    good "FU4-Q3-4-normal: normal run (rc=0) wrote delete-rollback= x1, delete-manifest= x1, delete-manifest-done= x1 and sidecar-deleted= x3, and the snapshot dir is gone"
else
    bad "FU4-Q3-4-normal: rc=$rc_n rb-lines=$(grep -c '^delete-rollback=' "$J") manifest-lines=$(grep -c '^delete-manifest=' "$J") done-lines=$(grep -c '^delete-manifest-done=' "$J") del-lines=$(grep -c '^sidecar-deleted=' "$J") rbdir-left=[$(rbdir_left)]"
fi
printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
