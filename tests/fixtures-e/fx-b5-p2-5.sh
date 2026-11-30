#!/usr/bin/env bash
# B5 P2-5 (fix verification): after the old container is stopped, a
# failure or interruption must leave a journal record AND attempt the
# restart (reporting a failed restart loudly, never swallowing it).
# Fixed behavior:
#  (a) SIGKILL during the backup: a phase=stopping journal already
#      exists (written before the stop); a later recovery restarts
#      the container and drops the journal.
#  (b) backup fails AND the restart fails: rc=1, BOTH the backup-fail
#      and the restart-fail messages are printed, the stopping
#      journal is kept for the next run's recovery.
#  (b2) backup fails but the restart succeeds: rc=1, backup-fail
#      message only, the stopping journal is removed (clean abort),
#      container running again.
#  (c) db repair hash change: rc=1, 'database changed during
#      preparation', but the container IS restarted.
# FAILS on unfixed code (no journal / swallowed restart failure /
# stop with no start). Method: drive the REAL
# wallos_install_or_update / wallos_db_repair_poisoned with a
# stateful docker stub.
set -u
source "$(dirname "$0")/b5-prelude.sh"

confirm_yes_no() { return 0; }
wallos_pull_or_restore_image() { WALLOS_IMAGE_RESULT='bellamy/wallos:2.0.0'; WALLOS_IMAGE_VERSION='2.0.0'; return 0; }
wallos_preseed_db() { return 0; }
wallos_wait_healthy() { return 0; }
wallos_bruteforce_protection() { return 0; }
wallos_php_gate_warn() { return 0; }
wallos_create_backup() {
    case "${IU_BACKUP_MODE:-ok}" in
        kill) kill -9 "$(cat "$TMP/victim.pid")" ;;
        fail) return 1 ;;
        *) mkdir -p "$WALLOS_DIR/backups"; local f="$WALLOS_DIR/backups/wallos-$1.tar.gz"; : > "$f"; printf '%s\n' "$f" ;;
    esac
}

setup_upgrade() {
    write_state 'IMAGE=bellamy/wallos:2.0.0
VERSION=2.0.0
PORT=8080
TZ=UTC
BIND=0.0.0.0
MODE=local'
    touch "$WALLOS_DIR/.A-Box-managed"
    docker_present
    rm -f -- "$WALLOS_DIR/.upgrade-transaction" "$WALLOS_DIR/.upgrade-transaction.cid"
    : > "$TMP/docker.log"
}

# --- (a) SIGKILL between stop and journal write: stopping journal exists; recovery restarts ---
setup_upgrade
IU_BACKUP_MODE=kill; export IU_BACKUP_MODE
( trap - EXIT; echo $BASHPID > "$TMP/victim.pid"
  wallos_install_or_update </dev/null >"$TMP/iu5a.log" 2>&1
  echo $? > "$TMP/rc5a" ) &
vpid=$!
wait $vpid; vra=$?
journal="$WALLOS_DIR/.upgrade-transaction"
if [[ "$vra" == 137 ]] && [[ ! -e "$TMP/rc5a" ]] \
   && grep -q '^stop ' "$TMP/docker.log" && ! grep -q '^start ' "$TMP/docker.log" \
   && [[ -f "$journal" ]] && grep -qx 'phase=stopping' "$journal" \
   && grep -qx "old_container_id=$OLD_ID" "$journal" \
   && [[ "$(cat "$TMP/dstate/running")" == 0 ]]; then
    good "P2-5(a): killed inside wallos_create_backup (after the stop): wait rc=137, no rc file, stop with NO start yet, but a phase=stopping journal already exists (old_container_id pinned), container stopped -- the stop is on record for recovery"
else
    bad "P2-5(a): wait_rc=$vra rc_file_exists=$([ -e "$TMP/rc5a" ] && echo yes || echo no) docker_log=[$(cat "$TMP/docker.log" | tr '\n' ' ')] journal=[$(cat "$journal" 2>/dev/null | tr '\n' ' ')] running=$(cat "$TMP/dstate/running")"
fi
# Recovery from the stopping journal restarts the container and drops the journal.
wallos_recover_interrupted_upgrade </dev/null >"$TMP/rc5a.log" 2>&1; rc_rec5a=$?
if [[ "$rc_rec5a" == 0 ]] && grep -q '^start ' "$TMP/docker.log" \
   && [[ ! -e "$journal" ]] && [[ "$(cat "$TMP/dstate/running")" == 1 ]]; then
    good "P2-5(a-recovery): wallos_recover_interrupted_upgrade on the stopping journal rc=0, container restarted (start in docker log, running=1), journal dropped"
else
    bad "P2-5(a-recovery): rc=$rc_rec5a docker_log=[$(cat "$TMP/docker.log" | tr '\n' ' ')] journal_exists=$([ -e "$journal" ] && echo yes || echo no) running=$(cat "$TMP/dstate/running") log=$(cat "$TMP/rc5a.log")"
fi

# --- (a2, GPT arbitration): stopping journal without a pinned container ID refuses ---
setup_upgrade
printf '0\n' > "$TMP/dstate/running"
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'backup=/tmp/b5-p2-missing.tar.gz'
    echo 'was_running=1'
  } > "$WALLOS_DIR/.upgrade-transaction" )
: > "$TMP/docker.log"
wallos_recover_interrupted_upgrade </dev/null >"$TMP/rc5a2.log" 2>&1; rc_rec5a2=$?
if [[ "$rc_rec5a2" == 1 ]] && ! grep -q '^start ' "$TMP/docker.log" \
   && [[ -f "$WALLOS_DIR/.upgrade-transaction" ]] \
   && [[ "$(cat "$TMP/dstate/running")" == 0 ]]; then
    good "P2-5(a2, GPT arbitration): 7-line stopping journal with NO pinned old_container_id -> recovery REFUSES rc=1, journal kept, container NOT started (a stopping journal is only ever written with a pinned ID; an unpinned one must not start an unverified container)"
else
    bad "P2-5(a2): rc=$rc_rec5a2 docker_log=[$(cat "$TMP/docker.log" | tr '\n' ' ')] journal_exists=$([ -e "$WALLOS_DIR/.upgrade-transaction" ] && echo yes || echo no) running=$(cat "$TMP/dstate/running")"
fi

# --- (b) backup fails AND the restart fails: both failures reported, journal kept ---
setup_upgrade
IU_BACKUP_MODE=fail; START_MODE=fail; export IU_BACKUP_MODE START_MODE
wallos_install_or_update </dev/null >"$TMP/iu5b.log" 2>&1; rc5b=$?
backup_fail_msg=$(tr_msg wl_iu_backup_fail 2>/dev/null || true)
restart_fail_msg=$(tr_msg wl_iu_restart_fail 2>/dev/null || true)
if [[ "$rc5b" == 1 ]] && grep -q '^stop ' "$TMP/docker.log" && grep -q '^start ' "$TMP/docker.log" \
   && [[ -f "$journal" ]] && grep -qx 'phase=stopping' "$journal" \
   && [[ "$(cat "$TMP/dstate/running")" == 0 ]] \
   && grep -qF "$backup_fail_msg" "$TMP/iu5b.log" \
   && grep -qF "$restart_fail_msg" "$TMP/iu5b.log"; then
    good "P2-5(b): backup fails (rc=1) and the restart is attempted but fails; BOTH failures are reported (backup-fail + restart-fail messages), the stopping journal is kept for the next run's recovery, container left stopped"
else
    bad "P2-5(b): rc=$rc5b docker_log=[$(cat "$TMP/docker.log" | tr '\n' ' ')] journal_exists=$([ -e "$journal" ] && echo yes || echo no) running=$(cat "$TMP/dstate/running") log=$(head -c 400 "$TMP/iu5b.log")"
fi

# --- (b2) backup fails but the restart succeeds: clean abort, journal removed ---
setup_upgrade
IU_BACKUP_MODE=fail; START_MODE=ok; export IU_BACKUP_MODE START_MODE
wallos_install_or_update </dev/null >"$TMP/iu5b2.log" 2>&1; rc5b2=$?
if [[ "$rc5b2" == 1 ]] && grep -q '^stop ' "$TMP/docker.log" && grep -q '^start ' "$TMP/docker.log" \
   && [[ ! -e "$journal" ]] \
   && [[ "$(cat "$TMP/dstate/running")" == 1 ]] \
   && grep -qF "$backup_fail_msg" "$TMP/iu5b2.log" \
   && ! grep -qF "$restart_fail_msg" "$TMP/iu5b2.log"; then
    good "P2-5(b2): backup fails (rc=1) but the restart succeeds: backup-fail message only (no restart-fail message), stopping journal removed (clean abort), container running again"
else
    bad "P2-5(b2): rc=$rc5b2 docker_log=[$(cat "$TMP/docker.log" | tr '\n' ' ')] journal_exists=$([ -e "$journal" ] && echo yes || echo no) running=$(cat "$TMP/dstate/running") log=$(head -c 400 "$TMP/iu5b2.log")"
fi

# --- (c) db repair: hash change after the stop restarts the container ---
setup_upgrade
mkdir -p "$TMP/bin5c"
cat > "$TMP/bin5c/sha256sum" <<'EOF_SHA'
#!/usr/bin/env bash
C="$TMP/sha-count"
n=$(cat "$C" 2>/dev/null || echo 0); n=$((n+1)); printf '%s' "$n" > "$C"
if (( n == 1 )); then h='1111111111111111111111111111111111111111111111111111111111111111';
elif (( n == 2 )); then h='2222222222222222222222222222222222222222222222222222222222222222';
else h='1111111111111111111111111111111111111111111111111111111111111111'; fi
printf '%s  %s\n' "$h" "${1:-x}"
EOF_SHA
chmod +x "$TMP/bin5c/sha256sum"
mkdir -p "$WALLOS_DIR/db"; mk_db "$WALLOS_DIR/db/wallos.db"
wallos_db_diagnose() { printf 'poisoned\n'; return 0; }
export PATH="$TMP/bin5c:$PATH"
export WALLOS_DB_REPAIR_CONFIRM=1
: > "$TMP/docker.log"
wallos_db_repair_poisoned </dev/null >"$TMP/db5c.log" 2>&1; rc5c=$?
if [[ "$rc5c" == 1 ]] && grep -q '^stop ' "$TMP/docker.log" && grep -q '^start ' "$TMP/docker.log" \
   && [[ "$(cat "$TMP/dstate/running")" == 1 ]] \
   && grep -q 'database changed during preparation' "$TMP/db5c.log"; then
    good "P2-5(c): db hash changed after the stop -> repair returns 1 with 'database changed during preparation', but the container IS restarted (stop + start in docker log, running=1)"
else
    bad "P2-5(c): rc=$rc5c docker_log=[$(cat "$TMP/docker.log" | tr '\n' ' ')] running=$(cat "$TMP/dstate/running") log=$(head -c 300 "$TMP/db5c.log")"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
