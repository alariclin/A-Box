#!/usr/bin/env bash
# FU4 (audit-followup-20261202, GPT round 4) regression for the
# maintenance lock in src/12-wallos.sh. Asserts the FIXED behaviour,
# so this fixture FAILS on the f5c1296 baseline and PASSES once the
# fixes land. Method: real _wallos_db_repair_maintenance_lock_* from
# the built install.sh via b5-prelude.sh.
#   Q2-1  ONE backend (flock): while one process holds the lock a
#         second process refuses (rc=1); after release the same
#         acquire succeeds (serial handover). No mkdir steal path
#         exists any more, so no two processes can hold "the lock".
#   Q2-2  Without flock there is no backend at all: acquire refuses
#         (rc=1) for every stale-lock state (missing/empty/
#         non-numeric PID, valid dead PID, live PID) and creates no
#         lock dir -- the PID wedge is gone because no PID is ever
#         read. With flock present a stale mkdir lock dir left by an
#         older version is inert litter: acquire succeeds and the
#         dir is left untouched.
#   Q2-4  Mixed PATH: the process with flock holds the lock, the
#         process without flock refuses (rc=1) -- there is no second
#         lock domain to hold at the same time.
set -u
source "$(dirname "$0")/b5-prelude.sh"
# mk_noflock DIR: a PATH dir with symlinks to every executable in
# /usr/bin and /bin EXCEPT flock, so `command -v flock` fails while
# all other tools keep working.
mk_noflock() {
    local _d="$1" _b
    mkdir -p "$_d"
    for _b in /usr/bin/* /bin/*; do
        [[ "$(basename "$_b")" == flock ]] && continue
        [[ -x "$_b" && ! -d "$_b" ]] || continue
        ln -sf "$_b" "$_d/$(basename "$_b")" 2>/dev/null || true
    done
}
dead_pid() {
    command sleep 0.01 & local _p=$!
    wait "$_p" 2>/dev/null || true
    printf '%s' "$_p"
}
LD="$WALLOS_DIR/.db-repair.lock.d"
mk_noflock "$TMP/noflock"

# ---------- Q2-1: flock mutual exclusion + serial handover ----------
rm -rf -- "$LD" "$WALLOS_DIR/.db-repair.lock"
( _wallos_db_repair_maintenance_lock_acquire; printf '%s' "$?" > "$TMP/q21-a-rc"
  printf '%s' "${_WALLOS_DB_REPAIR_LOCK_KIND:-}" > "$TMP/q21-a-kind"
  printf 'held\n' > "$TMP/q21-a-held"
  command sleep 3
  _wallos_db_repair_maintenance_lock_release ) &
PA=$!
_i=0; while [[ ! -e "$TMP/q21-a-held" && "$_i" -lt 100 ]]; do command sleep 0.1; _i=$(( _i + 1 )); done
( _wallos_db_repair_maintenance_lock_acquire; printf '%s' "$?" > "$TMP/q21-b-rc"
  _wallos_db_repair_maintenance_lock_release ) &
PB=$!
wait "$PB" 2>/dev/null; rb=$?
wait "$PA" 2>/dev/null; ra=$?
RA=$(cat "$TMP/q21-a-rc" 2>/dev/null || echo MISSING)
RB=$(cat "$TMP/q21-b-rc" 2>/dev/null || echo MISSING)
KA=$(cat "$TMP/q21-a-kind" 2>/dev/null || echo MISSING)
if [[ "$RA" == 0 && "$KA" == flock && "$RB" == 1 ]]; then
    good "FU4-Q2-1: A holds the flock lock (rc=0 kind=flock) while B refuses (rc=1) -- no second holder, no mkdir steal path"
else
    bad "FU4-Q2-1: A-rc=$RA A-kind=$KA B-rc=$RB (expected 0/flock/1)"
fi
_wallos_db_repair_maintenance_lock_acquire; rc_h=$?
if [[ "$rc_h" == 0 && "${_WALLOS_DB_REPAIR_LOCK_KIND:-}" == flock ]]; then
    good "FU4-Q2-1-HANDOVER: after A released, a fresh acquire succeeds (rc=0 kind=flock) -- serial handover works"
else
    bad "FU4-Q2-1-HANDOVER: rc=$rc_h kind=${_WALLOS_DB_REPAIR_LOCK_KIND:-}"
fi
_wallos_db_repair_maintenance_lock_release
_WALLOS_DB_REPAIR_LOCK_DEPTH=0; _WALLOS_DB_REPAIR_LOCK_KIND=''; _WALLOS_DB_REPAIR_LOCK_FD=''

# ---------- Q2-2: no flock -> refuse, no wedge, no dir created ----------
for state in missing empty nonnumeric deadpid livepid; do
    rm -rf -- "$LD"
    mkdir -p "$LD"
    case "$state" in
        missing) : ;;
        empty) : > "$LD/pid" ;;
        nonnumeric) printf '%s' 'not-a-pid' > "$LD/pid" ;;
        deadpid) printf '%s' "$(dead_pid)" > "$LD/pid" ;;
        livepid) command sleep 30 & _lp=$!; printf '%s' "$_lp" > "$LD/pid" ;;
    esac
    PATH="$TMP/noflock" _wallos_db_repair_maintenance_lock_acquire 2>/dev/null; rc=$?
    _WALLOS_DB_REPAIR_LOCK_DEPTH=0; _WALLOS_DB_REPAIR_LOCK_KIND=''
    if [[ "$state" == livepid ]]; then kill "$_lp" 2>/dev/null || true; wait "$_lp" 2>/dev/null || true; fi
    if [[ "$rc" == 1 ]]; then
        good "FU4-Q2-2-$state: without flock acquire refuses (rc=1) -- no backend, no PID read, no wedge"
    else
        bad "FU4-Q2-2-$state: rc=$rc (expected 1, no flock in PATH)"
    fi
done
# With flock present a stale mkdir dir is inert: acquire succeeds
# and the dir is left exactly as it was.
rm -rf -- "$LD"; mkdir -p "$LD"; STALE=$(dead_pid); printf '%s' "$STALE" > "$LD/pid"
_wallos_db_repair_maintenance_lock_acquire 2>/dev/null; rc=$?
if [[ "$rc" == 0 && "${_WALLOS_DB_REPAIR_LOCK_KIND:-}" == flock && -d "$LD" && "$(cat "$LD/pid")" == "$STALE" ]]; then
    good "FU4-Q2-2-LITTER: with flock present acquire succeeds (rc=0 kind=flock) and the stale mkdir dir (dead pid $STALE) is left untouched"
else
    bad "FU4-Q2-2-LITTER: rc=$rc kind=${_WALLOS_DB_REPAIR_LOCK_KIND:-} dir=$([ -d "$LD" ] && echo yes || echo no)"
fi
_wallos_db_repair_maintenance_lock_release
_WALLOS_DB_REPAIR_LOCK_DEPTH=0; _WALLOS_DB_REPAIR_LOCK_KIND=''; _WALLOS_DB_REPAIR_LOCK_FD=''
rm -rf -- "$LD"

# ---------- Q2-4: mixed PATH, one lock domain ----------
rm -rf -- "$WALLOS_DIR/.db-repair.lock"
( _wallos_db_repair_maintenance_lock_acquire; printf '%s' "$?" > "$TMP/q24-f-rc"
  printf '%s' "${_WALLOS_DB_REPAIR_LOCK_KIND:-}" > "$TMP/q24-f-kind"
  printf 'held\n' > "$TMP/q24-f-held"
  command sleep 3
  _wallos_db_repair_maintenance_lock_release ) &
PF=$!
_i=0; while [[ ! -e "$TMP/q24-f-held" && "$_i" -lt 100 ]]; do command sleep 0.1; _i=$(( _i + 1 )); done
( export PATH="$TMP/noflock"; _wallos_db_repair_maintenance_lock_acquire 2>/dev/null; printf '%s' "$?" > "$TMP/q24-m-rc" ) &
PM=$!
wait "$PM" 2>/dev/null || true
wait "$PF" 2>/dev/null || true
RF=$(cat "$TMP/q24-f-rc" 2>/dev/null || echo MISSING)
KF=$(cat "$TMP/q24-f-kind" 2>/dev/null || echo MISSING)
RM=$(cat "$TMP/q24-m-rc" 2>/dev/null || echo MISSING)
if [[ "$RF" == 0 && "$KF" == flock && "$RM" == 1 ]]; then
    good "FU4-Q2-4: flock process holds the lock (rc=0 kind=flock) while the no-flock process refuses (rc=1) -- a single lock domain, no split brain"
else
    bad "FU4-Q2-4: F-rc=$RF F-kind=$KF M-rc=$RM (expected 0/flock/1)"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
