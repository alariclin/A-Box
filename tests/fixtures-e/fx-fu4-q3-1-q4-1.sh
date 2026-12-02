#!/usr/bin/env bash
# FU4 (audit-followup-20261202, GPT round 4) regression for Q3-1 +
# Q4-1 in src/12-wallos.sh (one fix closes both; verdicts stay
# separate). Asserts the FIXED behaviour, so this fixture FAILS on
# the f5c1296 baseline and PASSES once the fixes land. Method: real
# _wallos_db_repair_delete_recorded_sidecars from the built
# install.sh via b5-prelude.sh.
#   Q3-1  a sidecar absent at snapshot time that reappears before
#         the delete loop is never deleted (it has no verified
#         snapshot): helper refuses (rc=1), the already-deleted
#         -wal is rolled back, the reappeared -shm is left alone.
#   Q4-1a a writer swapping the live path at snapshot time cannot
#         plant bytes: the snapshot is read through the verified
#         fd and checked against the record, so the swap never
#         lands and the legitimate delete succeeds (rc=0).
#   Q4-1b bytes that change (same inode, in place) between the
#         verify loops and the snapshot identity check are refused
#         at snapshot time (rc=1, nothing deleted, journal kept).
set -u
source "$(dirname "$0")/b5-prelude.sh"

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
mk_journal() { # $1=journal path; swap=done + one sidecar= per present sidecar
    local _j="$1" _s _h _z
    { printf 'swap=done\n'
      for _s in wallos.db-wal wallos.db-shm wallos.db-journal; do
          [[ -f "$WALLOS_DIR/db/$_s" ]] || continue
          _h=$(sha256sum "$WALLOS_DIR/db/$_s" | awk '{print $1}')
          _z=$(stat -c %s -- "$WALLOS_DIR/db/$_s")
          printf 'sidecar=%s:%s:%s\n' "$_s" "$_h" "$_z"
      done
    } > "$_j"
}
rollback_left() { ls -d "$WALLOS_DIR"/.db-repair-rollback.* 2>/dev/null | grep -c . || true; }
J="$TMP/drj"
REPO12="$(dirname "$0")/../../src/12-wallos.sh"

# ---------- Q3-1: reappeared sidecar without a snapshot is not deleted ----------
setup_db; mk_journal "$J"
rm -f -- "$WALLOS_DIR/db/wallos.db-shm"
printf '0' > "$TMP/q31-cmpcount"
cmp() {
    local _r; _r=$(command cmp "$@"); local _rc=$?
    local _n; _n=$(command cat "$TMP/q31-cmpcount"); _n=$(( _n + 1 )); printf '%s' "$_n" > "$TMP/q31-cmpcount"
    if [[ "$_n" == 2 ]]; then
        printf 'shm-content\n' > "$WALLOS_DIR/db/wallos.db-shm"
        printf 'reappeared\n' > "$TMP/q31-reappeared"
    fi
    return "$_rc"
}
_wallos_db_repair_delete_recorded_sidecars "$J"; rc=$?
unset -f cmp
if [[ "$rc" == 1 && -e "$TMP/q31-reappeared" && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/db/wallos.db-shm" && -e "$J" && "$(rollback_left)" == 0 ]]; then
    good "FU4-Q3-1: -shm reappeared after snapshot time with record bytes, but the helper refused (rc=1) instead of deleting it -- -wal rolled back, -shm left alone, journal kept, no rollback dir left"
else
    bad "FU4-Q3-1: rc=$rc reappeared=$([ -e "$TMP/q31-reappeared" ] && echo yes || echo no) wal-restored=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) shm-kept=$([ -e "$WALLOS_DIR/db/wallos.db-shm" ] && echo yes || echo no) rollback-left=$(rollback_left)"
fi
# Code-level corroboration: the snapshot loop consults the record.
if grep -n "recorded_sidecar_identity" "$REPO12" | awk -F: '{print $1}' | grep -q .; then
    good "FU4-Q3-1-CODE: snapshot/verify path references the recorded sidecar identity (record-checked snapshots)"
else
    bad "FU4-Q3-1-CODE: no recorded_sidecar_identity reference in src/12-wallos.sh"
fi

# ---------- Q4-1a: path swap at snapshot time cannot plant bytes ----------
setup_db; mk_journal "$J"
cp -- "$WALLOS_DIR/db/wallos.db-wal" "$TMP/q41-real-wal"
printf 'XXXXXXXXXXXX' > "$TMP/q41-attacker"
printf '0' > "$TMP/q41-cpcount"
cp() {
    if [[ "${2:-}" == "$WALLOS_DIR/db/wallos.db-wal" ]]; then
        local _n; _n=$(command cat "$TMP/q41-cpcount"); _n=$(( _n + 1 )); printf '%s' "$_n" > "$TMP/q41-cpcount"
        if [[ "$_n" == 1 ]]; then
            cp -- "$TMP/q41-attacker" "$WALLOS_DIR/db/wallos.db-wal"
            printf 'swapped\n' > "$TMP/q41-swapped"
        fi
    fi
    command cp "$@"
}
_wallos_db_repair_delete_recorded_sidecars "$J"; rc=$?
unset -f cp
if [[ "$rc" == 0 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && ! -e "$WALLOS_DIR/db/wallos.db-shm" && ! -e "$WALLOS_DIR/db/wallos.db-journal" && ! -e "$TMP/q41-swapped" && "$(rollback_left)" == 0 ]]; then
    good "FU4-Q4-1a: the snapshot reads through the verified fd, so the path swap never planted attacker bytes (swap never fired) and the legitimate delete succeeds (rc=0, all sidecars gone)"
else
    bad "FU4-Q4-1a: rc=$rc swapped=$([ -e "$TMP/q41-swapped" ] && echo yes || echo no) wal-gone=$([ ! -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) rollback-left=$(rollback_left)"
fi

# ---------- Q4-1b: in-place byte change before the snapshot refuses ----------
setup_db; mk_journal "$J"
printf '0' > "$TMP/q41b-ddcount"
dd() {
    local _n; _n=$(command cat "$TMP/q41b-ddcount"); _n=$(( _n + 1 )); printf '%s' "$_n" > "$TMP/q41b-ddcount"
    # 7th dd call is the snapshot-loop identity read for -wal
    # (3 loop-1 + 3 loop-2 reads before it): rewrite -wal in place
    # to attacker bytes (same size) right before that read.
    if [[ "$_n" == 7 ]]; then
        printf 'XXXXXXXXXXX\n' > "$WALLOS_DIR/db/wallos.db-wal"
        printf 'tampered\n' > "$TMP/q41b-tampered"
    fi
    command dd "$@"
}
_wallos_db_repair_delete_recorded_sidecars "$J"; rc=$?
unset -f dd
if [[ "$rc" == 1 && -e "$TMP/q41b-tampered" && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/db/wallos.db-shm" && -e "$WALLOS_DIR/db/wallos.db-journal" && -e "$J" && "$(rollback_left)" == 0 ]]; then
    good "FU4-Q4-1b: -wal bytes changed in place before the snapshot identity check -- snapshot refused (rc=1), nothing deleted, journal kept, no rollback dir left"
else
    bad "FU4-Q4-1b: rc=$rc tampered=$([ -e "$TMP/q41b-tampered" ] && echo yes || echo no) wal-kept=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) shm-kept=$([ -e "$WALLOS_DIR/db/wallos.db-shm" ] && echo yes || echo no) rollback-left=$(rollback_left)"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
