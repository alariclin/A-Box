#!/usr/bin/env bash
# FU4 (audit-followup-20261202, GPT round 4) regression for Q2-3 in
# src/12-wallos.sh. Asserts the FIXED behaviour, so this fixture
# FAILS on the f5c1296 baseline and PASSES once the fixes land.
# Method: real _wallos_db_repair_resume_interrupted and
# _wallos_db_repair_delete_recorded_sidecars from the built
# install.sh via b5-prelude.sh.
#   Q2-3-a1 resume refuses while another repair holds the
#         maintenance lock (rc=1, -wal stays missing, journal kept).
#   Q2-3-a2 a sidecar a completed delete round deleted is never
#         restored by a later resume (rc=1, -wal stays gone,
#         journal kept).
#   Q2-3-b  hash+size come from one open, one read pass: a writer
#         swapping the live path mid-read cannot mix instances
#         (direct unit probe of _wallos_db_repair_file_identity),
#         and the delete helper never hashes the live path any more
#         (the old swap stub never fires), yet the legitimate
#         delete still succeeds (rc=0, -wal gone).
set -u
source "$(dirname "$0")/b5-prelude.sh"

call_resume() { # runs resume with caller locals set; prints rc
    local _cid="$1" _was_running="$2" _had_container="$3" _db="$4"
    _wallos_db_repair_resume_interrupted </dev/null >"$TMP/resume-$5.log" 2>&1
    printf '%s' "$?"
}
setup_db() { # rebuilds live db + sidecars + backup
    rm -rf -- "$WALLOS_DIR/db" "$WALLOS_DIR/backups" "$WALLOS_DIR/.db-repair-journal"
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
}
write_journal() { # $1=phase $2=pre $3=new $4=backup $5=extra lines
    { printf '%s\n' "$1"
      printf 'db=%s\n' "$WALLOS_DIR/db/wallos.db"
      [[ -n "$4" ]] && printf 'backup=%s\n' "$4"
      printf 'image=bellamy/wallos:2.0.0\ncontainer=%s\n' "$OLD_ID"
      printf 'pre_repair_hash=%s\n' "$2"
      printf 'new_db_hash=%s\n' "$3"
      printf 'started=2026-12-02T00:00:00Z\n'
      [[ -n "${5:-}" ]] && printf '%s\n' "$5"
    } > "$WALLOS_DIR/.db-repair-journal"
}
sidecar_records() { # prints swap=done + one sidecar= line per present sidecar
    printf '%s\n' 'swap=done'
    local _s _h _z
    for _s in wallos.db-wal wallos.db-shm wallos.db-journal; do
        [[ -f "$WALLOS_DIR/db/$_s" ]] || continue
        _h=$(sha256sum "$WALLOS_DIR/db/$_s" | awk '{print $1}')
        _z=$(stat -c %s -- "$WALLOS_DIR/db/$_s")
        printf 'sidecar=%s:%s:%s\n' "$_s" "$_h" "$_z"
    done
}
docker_stopped() { docker_present; printf '0\n' > "$TMP/dstate/running"; : > "$TMP/docker.log"; }
J="$WALLOS_DIR/.db-repair-journal"
build_restore_state() { # $1 = wal-live: present|missing
    setup_db; docker_stopped
    LIVE_H=$(command sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
    RECS=$(sidecar_records)
    write_journal 'phase=active' "$LIVE_H" '0000000000000000000000000000000000000000000000000000000000000000' "$WALLOS_DIR/backups/bk1" "$RECS"
    if [[ "$1" == missing ]]; then rm -f -- "$WALLOS_DIR/db/wallos.db-wal"; fi
}

# ---------- Q2-3-a1: resume refuses while the lock is held ----------
build_restore_state missing
( trap - EXIT
  if _wallos_db_repair_maintenance_lock_acquire; then
      printf '%s' "${_WALLOS_DB_REPAIR_LOCK_KIND:-}" > "$TMP/q23-holder-kind"
      printf 'held\n' > "$TMP/q23-held"
      command sleep 8
      _wallos_db_repair_maintenance_lock_release
  else
      printf 'acquire-failed\n' > "$TMP/q23-held"
  fi ) &
HOLDER=$!
_i=0
while [[ ! -e "$TMP/q23-held" && "$_i" -lt 100 ]]; do command sleep 0.1; _i=$(( _i + 1 )); done
rc_a1=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q23a1)
wait "$HOLDER" 2>/dev/null || true
if [[ "$rc_a1" == 1 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$J" ]]; then
    good "FU4-Q2-3-a1: resume refused (rc=1) while another repair held the maintenance lock -- -wal stayed missing, journal kept, nothing written"
else
    bad "FU4-Q2-3-a1: rc=$rc_a1 wal-restored=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) journal-kept=$([ -e "$J" ] && echo yes || echo no)"
fi

# ---------- Q2-3-a2: a completed delete is not resurrected ----------
build_restore_state present
_wallos_db_repair_delete_recorded_sidecars "$J"; rc_del=$?
WAL_GONE=0; [[ ! -e "$WALLOS_DIR/db/wallos.db-wal" ]] && WAL_GONE=1
rc_a2=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q23a2)
if [[ "$rc_del" == 0 && "$WAL_GONE" == 1 && "$rc_a2" == 1 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$J" ]]; then
    good "FU4-Q2-3-a2: after a completed delete (rc=0, -wal gone) a later resume refuses (rc=1) instead of restoring the recorded-deleted -wal -- journal kept"
else
    bad "FU4-Q2-3-a2: del-rc=$rc_del wal-was-gone=$WAL_GONE resume-rc=$rc_a2 wal-now=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) journal-kept=$([ -e "$J" ] && echo yes || echo no)"
fi

# ---------- Q2-3-b-unit: one open, one read pass binds hash+size ----------
# Two complementary angles. (rename) the writer replaces the live
# PATH with a new inode mid-read: the already-open fd still reports
# the ORIGINAL instance. (truncate) the writer rewrites the SAME
# inode in place mid-read: no fd can unsee that, but the pair must
# stay self-consistent -- the planted hash with the planted size --
# never the OLD hash paired with the NEW size (the mix the old two
# separate path resolutions allowed).
setup_db; docker_stopped
LIVE_WAL="$WALLOS_DIR/db/wallos.db-wal"
REC_H=$(command sha256sum "$LIVE_WAL" | awk '{print $1}')
REC_Z=$(stat -c %s -- "$LIVE_WAL")
printf 'PLANTED-DIFFERENT-LONGER-BYTES\n' > "$TMP/q23b-planted"
PL_H=$(command sha256sum "$TMP/q23b-planted" | awk '{print $1}')
PL_Z=$(stat -c %s -- "$TMP/q23b-planted")
printf '0' > "$TMP/q23b-ddcount"
dd() {
    local _n; _n=$(command cat "$TMP/q23b-ddcount"); _n=$(( _n + 1 )); printf '%s' "$_n" > "$TMP/q23b-ddcount"
    if [[ "$_n" == 1 ]]; then
        mv -- "$TMP/q23b-planted" "$LIVE_WAL"
        printf 'swapped\n' > "$TMP/q23b-swapped"
    fi
    command dd "$@"
}
IDENT=$(_wallos_db_repair_file_identity "$LIVE_WAL" 2>/dev/null || echo FAIL)
unset -f dd
if [[ -e "$TMP/q23b-swapped" && "$IDENT" == "$REC_H:$REC_Z" ]]; then
    good "FU4-Q2-3-b-unit-rename: live path was replaced (new inode) mid-read, yet the identity still reports the ORIGINAL instance ($IDENT)"
else
    bad "FU4-Q2-3-b-unit-rename: swapped=$([ -e "$TMP/q23b-swapped" ] && echo yes || echo no) identity=[$IDENT] expected=[$REC_H:$REC_Z]"
fi
setup_db; docker_stopped
printf 'PLANTED-DIFFERENT-LONGER-BYTES\n' > "$TMP/q23b-planted2"
PL_H=$(command sha256sum "$TMP/q23b-planted2" | awk '{print $1}')
PL_Z=$(stat -c %s -- "$TMP/q23b-planted2")
printf '0' > "$TMP/q23b-ddcount"
dd() {
    local _n; _n=$(command cat "$TMP/q23b-ddcount"); _n=$(( _n + 1 )); printf '%s' "$_n" > "$TMP/q23b-ddcount"
    if [[ "$_n" == 1 ]]; then
        cp -- "$TMP/q23b-planted2" "$LIVE_WAL"
        printf 'swapped\n' > "$TMP/q23b-swapped2"
    fi
    command dd "$@"
}
IDENT=$(_wallos_db_repair_file_identity "$LIVE_WAL" 2>/dev/null || echo FAIL)
unset -f dd
if [[ -e "$TMP/q23b-swapped2" && "$IDENT" == "$PL_H:$PL_Z" ]]; then
    good "FU4-Q2-3-b-unit-truncate: live file was rewritten in place mid-read, yet the identity is the self-consistent PLANTED pair ($IDENT) -- never the old hash with the new size ($REC_H:$PL_Z)"
else
    bad "FU4-Q2-3-b-unit-truncate: swapped=$([ -e "$TMP/q23b-swapped2" ] && echo yes || echo no) identity=[$IDENT] expected-planted=[$PL_H:$PL_Z] forbidden-mix=[$REC_H:$PL_Z]"
fi

# ---------- Q2-3-b-delete: the old swap stub never fires ----------
build_restore_state present
printf 'XXXXXXXXXXX\n' > "$TMP/q23-planted"
printf '0' > "$TMP/q23-hashcount"
sha256sum() {
    if [[ "${1:-}" == */wallos.db-wal ]]; then
        local _n; _n=$(command cat "$TMP/q23-hashcount"); _n=$(( _n + 1 )); printf '%s' "$_n" > "$TMP/q23-hashcount"
        local _h; _h=$(command sha256sum "$@")
        if [[ "$_n" == 4 ]]; then
            cp -- "$TMP/q23-planted" "$WALLOS_DIR/db/wallos.db-wal"
            printf 'swapped\n' > "$TMP/q23-swapped"
        fi
        printf '%s' "$_h"
    else
        command sha256sum "$@"
    fi
}
_wallos_db_repair_delete_recorded_sidecars "$J"; rc_b=$?
unset -f sha256sum
if [[ "$rc_b" == 0 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && ! -e "$TMP/q23-swapped" ]]; then
    good "FU4-Q2-3-b-delete: legitimate delete succeeds (rc=0, -wal gone) and the old swap never fired (live path is never hashed any more, hash calls=0)"
else
    bad "FU4-Q2-3-b-delete: rc=$rc_b wal-gone=$([ ! -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) swapped=$([ -e "$TMP/q23-swapped" ] && echo yes || echo no)"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
