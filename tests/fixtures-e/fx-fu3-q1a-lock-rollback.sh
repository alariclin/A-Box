#!/usr/bin/env bash
# FU3 (audit-followup-20261202, GPT round 3) regression for the
# delete-helper rework in src/12-wallos.sh. Asserts the FIXED
# behaviour, so this fixture FAILS on the 1becb82 baseline and
# PASSES once the fixes land. Method: real
# _wallos_db_repair_delete_recorded_sidecars from the built
# install.sh via b5-prelude.sh (same extraction as fx-b5-p2-15.sh).
#   Q1a-3-LOOP3  a sidecar that becomes a dangling symlink AFTER
#         the rollback snapshot (during loop 3's -wal re-hash) is
#         refused by loop 3's `-e || -L` check: rc=1, -wal is
#         rolled back with its original content, the link stays,
#         journal kept. (The old bare `[[ -e ]]` skipped it and
#         returned 0.)
#   Q1a-2-RB     a failed `rm` on the 2nd file rolls the 1st file
#         back with its ORIGINAL content (hash-checked), not just
#         its name: rc=1, both files kept with original hashes,
#         journal kept and records the progress
#         (delete-rollback= / sidecar-deleted= lines), no
#         rollback dir left behind.
#   Q1a-1-LOCK   while another holder owns the maintenance lock
#         the helper refuses (rc=1, nothing deleted, journal
#         kept); once the lock is released the same call succeeds
#         (rc=0, all deleted).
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
mk_journal() { # writes $TMP/drj with swap=done + one sidecar= line per present sidecar
    local _wh _wz _sh _sz _jh _jz
    _wh=$(sha256sum "$WALLOS_DIR/db/wallos.db-wal" | awk '{print $1}')
    _wz=$(stat -c %s -- "$WALLOS_DIR/db/wallos.db-wal")
    _sh=$(sha256sum "$WALLOS_DIR/db/wallos.db-shm" | awk '{print $1}')
    _sz=$(stat -c %s -- "$WALLOS_DIR/db/wallos.db-shm")
    _jh=$(sha256sum "$WALLOS_DIR/db/wallos.db-journal" | awk '{print $1}')
    _jz=$(stat -c %s -- "$WALLOS_DIR/db/wallos.db-journal")
    { printf 'swap=done\nsidecar=wallos.db-wal:%s:%s\nsidecar=wallos.db-shm:%s:%s\nsidecar=wallos.db-journal:%s:%s\n' \
        "$_wh" "$_wz" "$_sh" "$_sz" "$_jh" "$_jz"; } > "$TMP/drj"
}
rollback_left() { # prints the count of leftover rollback dirs
    ls -d "$WALLOS_DIR"/.db-repair-rollback.* 2>/dev/null | grep -c . || true
}

# ---------- Q1a-3-LOOP3: dangling symlink appears after the snapshot ----------
setup_db
mk_journal ""
wal_h0=$(sha256sum "$WALLOS_DIR/db/wallos.db-wal" | awk '{print $1}')
printf '0' > "$TMP/cmp-count"
# FU4: the delete helper no longer hashes the live path (its
# identity comes from one open fd, hashed via stdin), so the old
# hook -- counting the 4th `sha256sum <live-wal>` call -- never
# fires. The hook moved to `cmp`: the snapshot loop still cmps
# each snapshot against its live file (wal, shm, journal), and the
# 3rd cmp (journal's, after the shm snapshot is verified) is the
# last live-path read before loop 3 -- the same interleaving as
# before, only the tripwire moved.
cmp() {
    local _r; _r=$(command cmp "$@"); local _rc=$?
    local _n; _n=$(cat "$TMP/cmp-count"); _n=$((_n+1)); printf '%s' "$_n" > "$TMP/cmp-count"
    if [[ "$_n" == 3 ]]; then
        # Snapshot loop is done (shm snapshot verified), loop 3 has
        # not reached -shm yet: it becomes a dangling symlink now.
        rm -f -- "$WALLOS_DIR/db/wallos.db-shm"
        ln -s "$WALLOS_DIR/db/no-such-target" "$WALLOS_DIR/db/wallos.db-shm"
    fi
    return "$_rc"
}
_wallos_db_repair_delete_recorded_sidecars "$TMP/drj"; rc_l3=$?
unset -f cmp
wal_h1=$(sha256sum "$WALLOS_DIR/db/wallos.db-wal" 2>/dev/null | awk '{print $1}')
if [[ "$rc_l3" == 1 && "$wal_h1" == "$wal_h0" ]] && [[ -L "$WALLOS_DIR/db/wallos.db-shm" ]] \
   && [[ -e "$TMP/drj" ]] && [[ "$(rollback_left)" == 0 ]]; then
    good "FU3-Q1a-3-LOOP3: shm became a dangling symlink after the snapshot -> loop 3 refused (rc=1), -wal rolled back with its original content, link left in place, journal kept, no rollback dir left"
else
    bad "FU3-Q1a-3-LOOP3: rc=$rc_l3 wal-hash-match=$([ "$wal_h1" == "$wal_h0" ] && echo yes || echo no) shm-link=$([ -L "$WALLOS_DIR/db/wallos.db-shm" ] && echo yes || echo no) journal=$([ -e "$TMP/drj" ] && echo kept || echo gone) rollback-left=$(rollback_left)"
fi

# ---------- Q1a-2-RB: failed rm on the 2nd file rolls the 1st back ----------
setup_db
mk_journal ""
wal_h0=$(sha256sum "$WALLOS_DIR/db/wallos.db-wal" | awk '{print $1}')
shm_h0=$(sha256sum "$WALLOS_DIR/db/wallos.db-shm" | awk '{print $1}')
rm() {
    case "$*" in
        *wallos.db-shm*) return 1 ;;
        *) command rm "$@" ;;
    esac
}
_wallos_db_repair_delete_recorded_sidecars "$TMP/drj"; rc_rb=$?
unset -f rm
wal_h1=$(sha256sum "$WALLOS_DIR/db/wallos.db-wal" 2>/dev/null | awk '{print $1}')
shm_h1=$(sha256sum "$WALLOS_DIR/db/wallos.db-shm" 2>/dev/null | awk '{print $1}')
if [[ "$rc_rb" == 1 && "$wal_h1" == "$wal_h0" && "$shm_h1" == "$shm_h0" ]] \
   && [[ -e "$TMP/drj" ]] && grep -q '^delete-rollback=' "$TMP/drj" \
   && grep -q '^sidecar-deleted=wallos.db-wal$' "$TMP/drj" \
   && [[ "$(rollback_left)" == 0 ]]; then
    good "FU3-Q1a-2-RB: shm rm failed -> helper refused (rc=1) with -wal restored to its original content and -shm untouched (both hashes match), journal kept with delete-rollback= and sidecar-deleted= progress, no rollback dir left"
else
    bad "FU3-Q1a-2-RB: rc=$rc_rb wal-hash-match=$([ "$wal_h1" == "$wal_h0" ] && echo yes || echo no) shm-hash-match=$([ "$shm_h1" == "$shm_h0" ] && echo yes || echo no) journal=$([ -e "$TMP/drj" ] && echo kept || echo gone) progress=$([ -e "$TMP/drj" ] && grep -c -e '^delete-rollback=' -e '^sidecar-deleted=' "$TMP/drj" || echo 0) rollback-left=$(rollback_left)"
fi

# ---------- Q1a-1-LOCK: lock held elsewhere refuses, released succeeds ----------
setup_db
mk_journal ""
exec 9>>"$WALLOS_DIR/.db-repair.lock"
if flock -n 9 2>/dev/null; then
    _wallos_db_repair_delete_recorded_sidecars "$TMP/drj"; rc_lk=$?
    if [[ "$rc_lk" == 1 && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/db/wallos.db-shm" && -e "$WALLOS_DIR/db/wallos.db-journal" && -e "$TMP/drj" ]]; then
        good "FU3-Q1a-1-LOCK: maintenance lock held by another holder -> helper refused (rc=1) with nothing deleted and the journal kept"
    else
        bad "FU3-Q1a-1-LOCK: rc=$rc_lk wal-kept=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) shm-kept=$([ -e "$WALLOS_DIR/db/wallos.db-shm" ] && echo yes || echo no)"
    fi
    flock -u 9 2>/dev/null || true
else
    bad "FU3-Q1a-1-LOCK: test setup could not take the lock (flock failed)"
    rc_lk=1
fi
exec 9>&- 2>/dev/null || true
_wallos_db_repair_delete_recorded_sidecars "$TMP/drj"; rc_lk2=$?
if [[ "$rc_lk2" == 0 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && ! -e "$WALLOS_DIR/db/wallos.db-shm" && ! -e "$WALLOS_DIR/db/wallos.db-journal" ]]; then
    good "FU3-Q1a-1-LOCK-RELEASE: after the lock is released the same call succeeds (rc=0, all sidecars deleted)"
else
    bad "FU3-Q1a-1-LOCK-RELEASE: rc=$rc_lk2 wal-kept=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no) shm-kept=$([ -e "$WALLOS_DIR/db/wallos.db-shm" ] && echo yes || echo no)"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
