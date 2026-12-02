#!/usr/bin/env bash
# FU4 (audit-followup-20261202, GPT round 4) regression for Q3-3 in
# src/12-wallos.sh. Asserts the FIXED behaviour, so this fixture
# FAILS on the f5c1296 baseline and PASSES once the fixes land.
# Method: real _wallos_db_repair_delete_recorded_sidecars from the
# built install.sh via b5-prelude.sh, end to end: the snapshot is
# taken by the fixed snapshot loop and the restore by the fixed
# rollback (a forced `rm` failure on -shm triggers the rollback).
#   run 1: -wal owned by nobody:nogroup, mode 640, readable by the
#         container user before; after snapshot+rollback it comes
#         back nobody:nogroup 640 and STAYS readable by nobody.
#   run 2: same, with mode 2777 (setgid+777): the special bits
#         survive the snapshot and the restore.
set -u
source "$(dirname "$0")/b5-prelude.sh"
J="$TMP/drj"
setup_db() { # $1=wal mode; rebuilds live db + sidecars, wal as nobody
    rm -rf -- "$WALLOS_DIR/db" "$WALLOS_DIR/backups" "$WALLOS_DIR/.db-repair-journal"
    mkdir -p "$WALLOS_DIR/db" "$WALLOS_DIR/backups"
    mk_db "$WALLOS_DIR/db/wallos.db"
    printf 'wal-content\n' > "$WALLOS_DIR/db/wallos.db-wal"
    printf 'shm-content\n' > "$WALLOS_DIR/db/wallos.db-shm"
    printf 'journal-content\n' > "$WALLOS_DIR/db/wallos.db-journal"
    chown nobody:nogroup "$WALLOS_DIR/db/wallos.db-wal"
    chmod "$1" "$WALLOS_DIR/db/wallos.db-wal"
    chmod 755 "$WALLOS_DIR" "$WALLOS_DIR/db"
    mkdir -p "$WALLOS_DIR/backups/bk1"
    cp -- "$WALLOS_DIR/db/wallos.db" "$WALLOS_DIR/backups/bk1/wallos.db"
    cp -- "$WALLOS_DIR/db/wallos.db-wal" "$WALLOS_DIR/backups/bk1/wallos.db-wal"
    cp -- "$WALLOS_DIR/db/wallos.db-shm" "$WALLOS_DIR/backups/bk1/wallos.db-shm"
    cp -- "$WALLOS_DIR/db/wallos.db-journal" "$WALLOS_DIR/backups/bk1/wallos.db-journal"
}
mk_journal() { # swap=done + one sidecar= per present sidecar
    local _s _h _z
    { printf 'swap=done\n'
      for _s in wallos.db-wal wallos.db-shm wallos.db-journal; do
          [[ -f "$WALLOS_DIR/db/$_s" ]] || continue
          _h=$(sha256sum "$WALLOS_DIR/db/$_s" | awk '{print $1}')
          _z=$(stat -c %s -- "$WALLOS_DIR/db/$_s")
          printf 'sidecar=%s:%s:%s\n' "$_s" "$_h" "$_z"
      done
    } > "$J"
}
rollback_left() { ls -d "$WALLOS_DIR"/.db-repair-rollback.* 2>/dev/null | grep -c . || true; }
run_case() { # $1=label $2=wal mode
    local _label="$1" _mode="$2" _orig _h0 _rc _rest _rh
    setup_db "$_mode"; mk_journal
    _orig=$(stat -c '%U:%G %a' -- "$WALLOS_DIR/db/wallos.db-wal")
    _h0=$(sha256sum "$WALLOS_DIR/db/wallos.db-wal" | awk '{print $1}')
    if ! runuser -u nobody -- cat "$WALLOS_DIR/db/wallos.db-wal" >/dev/null 2>&1; then
        bad "FU4-Q3-3-$_label-setup: live -wal $_orig not readable by nobody before the test -- setup wrong"
        return
    fi
    rm() {
        case "$*" in
            *wallos.db-shm*) return 1 ;;
            *) command rm "$@" ;;
        esac
    }
    _wallos_db_repair_delete_recorded_sidecars "$J" > "$TMP/q33-$1.log" 2>&1; _rc=$?
    unset -f rm
    _rest=$(stat -c '%U:%G %a' -- "$WALLOS_DIR/db/wallos.db-wal" 2>/dev/null || echo MISSING)
    _rh=$(sha256sum "$WALLOS_DIR/db/wallos.db-wal" 2>/dev/null | awk '{print $1}')
    if [[ "$_rc" == 1 && "$_rh" == "$_h0" && "$_rest" == "$_orig" && "$(rollback_left)" == 0 ]]; then
        good "FU4-Q3-3-$_label: forced rollback (rc=1) restored -wal with its ORIGINAL metadata ($_rest, was $_orig) and bytes intact, no rollback dir left"
    else
        bad "FU4-Q3-3-$_label: rc=$_rc hash-ok=$([ "$_rh" == "$_h0" ] && echo yes || echo no) restored=[$_rest] expected=[$_orig] rollback-left=$(rollback_left)"
    fi
    if runuser -u nobody -- cat "$WALLOS_DIR/db/wallos.db-wal" >/dev/null 2>&1; then
        good "FU4-Q3-3-$_label-access: user nobody can STILL read the restored -wal (was readable before, still readable)"
    else
        bad "FU4-Q3-3-$_label-access: user nobody can NO LONGER read the restored -wal ($_rest)"
    fi
}
run_case 640 640
run_case 2777 2777
printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
