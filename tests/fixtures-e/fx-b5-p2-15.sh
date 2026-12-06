#!/usr/bin/env bash
# B5 P2-15 (fix verification): when the final `mv -fT` fails, the
# repair must keep the live sidecars and the repair journal, restart
# the container, and record where the backup is.
# Fixed behavior: rc=1 with 'replacement install failed', the OLD db
# is still live (hash unchanged), all three live sidecars (-wal/-shm/
# -journal) are PRESENT, the repair journal is PRESENT with
# phase=failed and a backup= line naming the backup directory, and
# the container was stopped AND restarted (running=1). FAILS on
# unfixed code (sidecars deleted, journal deleted, no restart, no
# record of the backup location).
# Method: drive the REAL wallos_db_repair_poisoned with a mock `mv`
# that fails exactly the final `mv -fT ... wallos.db` call (the only
# mv in the path, mv_calls==1) and a stateful docker stub.
set -u
source "$(dirname "$0")/b5-prelude.sh"

setup_15() {
    write_state 'IMAGE=bellamy/wallos:2.0.0
VERSION=2.0.0
PORT=8080
TZ=UTC
BIND=0.0.0.0
MODE=local'
    touch "$WALLOS_DIR/.A-Box-managed"
    docker_present
    mkdir -p "$WALLOS_DIR/db"
    # Rebuild the db from scratch (mk_db alone is CREATE TABLE IF NOT
    # EXISTS, so a second setup_15 call would keep run 1's db and the
    # INSERT below would fail on the duplicate id=1). The rebuild is
    # byte-deterministic, so run 2's live hash still equals run 1's
    # recorded pre_repair_hash.
    rm -f -- "$WALLOS_DIR/db/wallos.db"; mk_db "$WALLOS_DIR/db/wallos.db"
    # The old db carries one row, so it is byte-distinct from a fresh
    # template (a rowless mk_db): the "live db IS the new template"
    # check below is meaningful only then. NOTE: the INSERT must come
    # BEFORE the fake sidecars are written -- opening the db with
    # sqlite3 treats a 12-byte fake -wal/-shm as a corrupt WAL and
    # deletes them. (Found by isolation debugging: with the INSERT
    # after the sidecars, they vanish before the repair even runs.)
    # The row is part of setup_15 (not of the sub-case) on purpose:
    # run 2 rebuilds the SAME old-db bytes, so its live hash equals
    # run 1's recorded pre_repair_hash -- the proof the B-5 (a')
    # hash gate needs to drop run 1's terminal journal once its
    # backup is gone. mk_db + this INSERT are byte-deterministic
    # (verified: three independent runs hash identically).
    python3 - "$WALLOS_DIR/db/wallos.db" <<'PY_ROW'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute('INSERT INTO user(id) VALUES (1)')
c.commit(); c.close()
PY_ROW
    printf 'wal-content\n' > "$WALLOS_DIR/db/wallos.db-wal"
    printf 'shm-content\n' > "$WALLOS_DIR/db/wallos.db-shm"
    printf 'journal-content\n' > "$WALLOS_DIR/db/wallos.db-journal"
    hash_before=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
    export hash_before
}
setup_15

mkdir -p "$TMP/bin15"
cat > "$TMP/bin15/mv" <<'EOF_MV'
#!/usr/bin/env bash
printf '%s\n' "mv $*" >> "$TMP/mv.log"
last="${@: -1}"
if [[ "$1" == -fT && "$last" == */wallos.db ]]; then exit 1; fi
exec /usr/bin/mv "$@"
EOF_MV
# chown stub: the workspace FS rejects chown to uid 82 (the container
# user) with EPERM, while the same call on /tmp succeeds (rc=0) — an
# environment artifact, not product behaviour. In production the
# `chown 82:82` in the repair path succeeds; simulate that here.
cat > "$TMP/bin15/chown" <<'EOF_CHOWN'
#!/usr/bin/env bash
printf '%s\n' "chown $*" >> "$TMP/chown.log"
if [[ "$1" == 82:82 ]]; then exit 0; fi
exec /usr/bin/chown "$@"
EOF_CHOWN
chmod +x "$TMP/bin15/mv" "$TMP/bin15/chown"
: > "$TMP/mv.log"
: > "$TMP/docker.log"
export PATH="$TMP/bin15:$PATH"
export WALLOS_DB_REPAIR_CONFIRM=1
wallos_db_diagnose() { printf 'poisoned\n'; return 0; }
# Same stub as the p2-m7 fixture: the real template extract needs a
# working `docker cp` (the stub only logs it); simulate a valid
# template db instead.
wallos_db_template_extract() { mk_db "$2"; return 0; }

wallos_db_repair_poisoned </dev/null >"$TMP/db15.log" 2>&1; rc15=$?
mv_calls=$(grep -c '^mv ' "$TMP/mv.log" 2>/dev/null || echo 0)
# NOTE: globs do NOT expand inside [[ ]], so resolve the backup dir first.
backup_dirs=( "$WALLOS_DIR"/backups/db-repair-*/ )
bdir="${backup_dirs[0]:-}"
bdir="${bdir%/}"  # the glob adds a trailing slash; the journal's backup= line has none
journal="$WALLOS_DIR/.db-repair-journal"
if [[ "$rc15" == 1 ]] \
   && grep -q 'replacement install failed' "$TMP/db15.log" \
   && [[ -f "$WALLOS_DIR/db/wallos.db-wal" ]] \
   && [[ -f "$WALLOS_DIR/db/wallos.db-shm" ]] \
   && [[ -f "$WALLOS_DIR/db/wallos.db-journal" ]] \
   && [[ "$(cat "$WALLOS_DIR/db/wallos.db-wal")" == 'wal-content' ]] \
   && [[ "$(cat "$WALLOS_DIR/db/wallos.db-shm")" == 'shm-content' ]] \
   && [[ "$(cat "$WALLOS_DIR/db/wallos.db-journal")" == 'journal-content' ]] \
   && [[ -f "$journal" ]] && grep -qx 'phase=failed' "$journal" \
   && grep -q "^backup=$bdir" "$journal" \
   && [[ "$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')" == "$hash_before" ]] \
   && [[ -n "$bdir" && -f "${bdir}/wallos.db-wal" ]] \
   && [[ -f "${bdir}/wallos.db-shm" ]] \
   && [[ -f "${bdir}/wallos.db-journal" ]] \
   && grep -q '^stop ' "$TMP/docker.log" && grep -q '^start ' "$TMP/docker.log" \
   && [[ "$(cat "$TMP/dstate/running")" == 1 ]] \
   && [[ "$mv_calls" == 1 ]]; then
    good "P2-15: final 'mv -fT' failed (rc=1, 'replacement install failed'); the OLD db is still live (hash unchanged), all three live sidecars are PRESENT with their original content, the repair journal is PRESENT (phase=failed, backup=$bdir), the container was stopped AND restarted (running=1), and the backup dir still holds the sidecars (mv.log shows exactly 1 mv call: only the final rename was intercepted)"
else
    bad "P2-15: rc=$rc15 mv_calls=$mv_calls sidecars=[$(ls "$WALLOS_DIR/db/" | tr '\n' ' ')] journal_exists=$([ -e "$journal" ] && echo yes || echo no) journal=[$(cat "$journal" 2>/dev/null | tr '\n' ' ')] db_hash_changed=$([[ "$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')" == "$hash_before" ]] && echo no || echo yes) backup_dir=$bdir running=$(cat "$TMP/dstate/running") docker=[$(cat "$TMP/docker.log" | tr '\n' ' ')] log=$(tail -c 300 "$TMP/db15.log")"
fi

# --- Sidecar-removal failure (GPT arbitration): new db live + stale sidecar -> stay stopped ---
setup_15
# The first run above already created a backup dir named
# db-repair-<second>-$$; this second repair runs in the SAME bash
# process (same $$) and may land in the same second, so its
# `mkdir -m 700` would collide ("File exists") and abort before the
# mv. Clear run 1's backup dir first (its assertions are done).
rm -rf -- "$WALLOS_DIR/backups"
# setup_15 already rebuilds the old db WITH its row and the fake
# sidecars (see its comment): run 2's live db hashes to run 1's
# recorded pre_repair_hash, so the B-5 (a') gate drops run 1's
# terminal journal and the fresh repair proceeds to the sidecar
# step. No separate INSERT here: a second INSERT of id=1 would hit
# the PRIMARY KEY, and rewriting the sidecars after it is what the
# INSERT-before-sidecars ordering in setup_15 already does.
hash_before=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
export hash_before
mkdir -p "$TMP/bin15b"
cat > "$TMP/bin15b/rm" <<'EOF_RM'
#!/usr/bin/env bash
# Fail only the removal of the first live sidecar; everything else is real rm.
for a in "$@"; do
  if [[ "$a" == */wallos.db-wal ]]; then exit 1; fi
done
exec /bin/rm "$@"
EOF_RM
cat > "$TMP/bin15b/mv" <<'EOF_MV2'
#!/usr/bin/env bash
# Pass-through mv: in this sub-case the final rename MUST succeed (the
# new db goes live); only the sidecar removal fails. Shadows bin15's
# failing mv (bin15b precedes bin15 in PATH).
exec /bin/mv "$@"
EOF_MV2
chmod +x "$TMP/bin15b/rm" "$TMP/bin15b/mv"
# The mv must SUCCEED here (new db goes live); only the sidecar removal fails.
export PATH="$TMP/bin15b:$TMP/bin15:$PATH"
: > "$TMP/mv.log"
: > "$TMP/docker.log"
wallos_db_repair_poisoned </dev/null >"$TMP/db15b.log" 2>&1; rc15b=$?
journal="$WALLOS_DIR/.db-repair-journal"
# The docker log may contain an EARLY start: resuming run 1's
# terminal journal restarts the container on the old db once that
# db is verified intact, before this repair stops it again for the
# swap. That start is safe and intended. The invariant under test
# is narrower: no start AFTER the final stop (the swap), i.e. the
# unverified new-db + stale-sidecar combination is never started.
_last_stop=$(grep -n '^stop ' "$TMP/docker.log" | tail -1 | cut -d: -f1)
_start_after_stop=0
if [[ -n "$_last_stop" ]] && tail -n +"$((_last_stop + 1))" "$TMP/docker.log" | grep -q '^start '; then
    _start_after_stop=1
fi
if [[ "$rc15b" == 1 ]] \
   && grep -q 'sidecar removal failed' "$TMP/db15b.log" \
   && grep -q '原数据库保留在' "$TMP/db15b.log" \
   && [[ -f "$journal" ]] && grep -qx 'phase=failed' "$journal" \
   && [[ "$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')" != "$hash_before" ]] \
   && [[ -f "$WALLOS_DIR/db/wallos.db-wal" ]] \
   && [[ "$(cat "$TMP/dstate/running")" == 0 ]] \
   && [[ -n "$_last_stop" && "$_start_after_stop" == 0 ]]; then
    good "P2-15(sidecar, GPT arbitration): new db installed + hash-verified but the old -wal removal fails -> rc=1 ('sidecar removal failed' + backup path), journal phase=failed, live db IS the new template (hash changed), old -wal still present, container stays STOPPED after the swap (no start after the final stop; an earlier resume restart on the verified old db is allowed) -- an unverified db+sidecar combination is never started"
else
    bad "P2-15(sidecar): rc=$rc15b running=$(cat "$TMP/dstate/running") docker=[$(cat "$TMP/docker.log" | tr '\n' ' ')] journal=[$(cat "$journal" 2>/dev/null | tr '\n' ' ')] sidecars=[$(ls "$WALLOS_DIR/db/" | tr '\n' ' ')] log=$(tail -c 300 "$TMP/db15b.log")"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
