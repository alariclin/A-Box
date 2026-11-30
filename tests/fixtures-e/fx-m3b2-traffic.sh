#!/bin/bash
# M3-B2 fix verification: Q2-part2 traffic-state findings P0-1..P0-5,
# P1-21..P1-27, P2-6, plus P1-17 (validate_geo_payload head failure,
# also probed by t17; moved here from Batch 8). Asserts FIXED behaviour
# (mirror of M3 t17, with expectations inverted).
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness4.sh"
export ABOX_DIR="$T"
export ABOX_TRAFFIC_PAIR_STATE="$T/pair-state"
export ABOX_DESIRED_STATE="$T/desired-state"
export ABOX_TRAFFIC_BLOCK_STATE="$T/block-state"
export ABOX_ENV="$T/.env"

echo "=== P0-1: rollback must not treat a directory target as a successful restore ==="
printf 'MANUAL_STOPPED|\n' > "$T/b"
mkdir "$T/pair"
__abox_traffic_state_rollback 1 "$T/b" "$T/pair" 0 '' "$T/desired" 0 '' "$T/block"; rc=$?
check_rc "P0-1 rollback returns 1 with a directory pair target" 1 "$rc"
check "P0-1 backup is KEPT (restore failed)" test -e "$T/b"
check "P0-1 no file was written INSIDE the directory target" test ! -e "$T/pair/b"

echo "=== P0-2: commit rollback must not unlink a pre-existing FIFO ==="
rm -f -- "$ABOX_TRAFFIC_PAIR_STATE" "$ABOX_DESIRED_STATE" "$ABOX_TRAFFIC_BLOCK_STATE"
mkfifo "$ABOX_TRAFFIC_BLOCK_STATE"
export WRITE_ATOMIC_FAIL=1
commit_traffic_pair_state RUNNING ''; rc=$?
check_rc "P0-2 commit returns 1 when the first write fails" 1 "$rc"
check "P0-2 the pre-existing FIFO SURVIVES rollback" test -p "$ABOX_TRAFFIC_BLOCK_STATE"
unset WRITE_ATOMIC_FAIL
echo "--- control: commit succeeds without a block file ---"
rm -f -- "$ABOX_TRAFFIC_PAIR_STATE" "$ABOX_DESIRED_STATE" "$ABOX_TRAFFIC_BLOCK_STATE"
WRITE_ATOMIC_N=0
commit_traffic_pair_state RUNNING ''; rc=$?
check_rc "P0-2-control commit returns 0" 0 "$rc"
check "P0-2-control pair file holds RUNNING|" test "$(cat "$ABOX_TRAFFIC_PAIR_STATE")" = 'RUNNING|'

echo "=== P0-3: a failed period re-read must fail, not clear the quota block ==="
printf 'TRAFFIC_BLOCKED|2026-11\n' > "$ABOX_TRAFFIC_PAIR_STATE"
chmod 600 "$ABOX_TRAFFIC_PAIR_STATE"
eval "$(declare -f read_traffic_pair_fields | sed '1s/read_traffic_pair_fields/read_traffic_pair_fields_real/')"
eval "$(declare -f commit_traffic_pair_state | sed '1s/commit_traffic_pair_state/commit_traffic_pair_state_real/')"
READ_COUNT=0
read_traffic_pair_fields() {
    READ_COUNT=$((READ_COUNT + 1))
    if (( READ_COUNT >= 2 )); then return 1; fi
    read_traffic_pair_fields_real
}
COMMIT_ARGS=''
commit_traffic_pair_state() { COMMIT_ARGS="$1|$2"; return 0; }
set_desired_state MANUAL_STOPPED; rc=$?
check_rc "P0-3 set_desired_state returns 1 on the failed re-read" 1 "$rc"
check "P0-3 commit was NOT called with an empty period" test "$COMMIT_ARGS" = ''
check "P0-3 the pair file still holds the 2026-11 period" grep -q '2026-11' "$ABOX_TRAFFIC_PAIR_STATE"
unset -f read_traffic_pair_fields commit_traffic_pair_state
eval "$(declare -f read_traffic_pair_fields_real | sed '1s/read_traffic_pair_fields_real/read_traffic_pair_fields/')"
eval "$(declare -f commit_traffic_pair_state_real | sed '1s/commit_traffic_pair_state_real/commit_traffic_pair_state/')"

echo "=== P0-4: sig gate must enforce on any value but an explicit 0 ==="
_openssl_has_ed25519() { return 0; }
export ABOX_SIGNING_ENFORCE=invalid
( abox_verify_sig_gate "$T/nonexistent-file" "$T/nonexistent.sig" "test metadata" ) 2>/dev/null; rc=$?
check_rc "P0-4 gate returns 1 with ENFORCE=invalid and a missing signature" 1 "$rc"
export ABOX_SIGNING_ENFORCE=1
( abox_verify_sig_gate "$T/nonexistent-file" "$T/nonexistent.sig" "test metadata" ) 2>/dev/null; rc=$?
check_rc "P0-4-control gate returns 1 with ENFORCE=1" 1 "$rc"
unset ABOX_SIGNING_ENFORCE
( abox_verify_sig_gate "$T/nonexistent-file" "$T/nonexistent.sig" "test metadata" ) 2>/dev/null; rc=$?
check_rc "P0-4-control gate returns 1 with ENFORCE unset (default 1)" 1 "$rc"
export ABOX_SIGNING_ENFORCE=0
( abox_verify_sig_gate "$T/nonexistent-file" "$T/nonexistent.sig" "test metadata" ) 2>/dev/null; rc=$?
check_rc "P0-4-control gate returns 0 with an explicit ENFORCE=0 (opt-out)" 0 "$rc"
unset ABOX_SIGNING_ENFORCE
unset -f _openssl_has_ed25519

echo "=== P0-5: mktemp exec dir must refuse a non-sticky public-writable TMPDIR ==="
mkdir "$T/base"; chmod 0777 "$T/base"
out=$(TMPDIR="$T/base" abox_mktemp_exec_dir probe); rc=$?
check_rc "P0-5 mktemp returns 0 (falls back to a safe base)" 0 "$rc"
check "P0-5 the child is NOT under the unsafe base" test "${out#$T/base/}" = "$out"
rm -rf -- "$out"
mkdir "$T/sticky"; chmod 1777 "$T/sticky"
out=$(TMPDIR="$T/sticky" abox_mktemp_exec_dir probe); rc=$?
check_rc "P0-5-control sticky base is accepted (rc 0)" 0 "$rc"
rm -rf -- "$out"

echo "=== P1-22: read_traffic_pair_fields must validate every line, not just the first ==="
printf 'RUNNING|\nTRAFFIC_BLOCKED|2026-11\n' > "$ABOX_TRAFFIC_PAIR_STATE"
chmod 600 "$ABOX_TRAFFIC_PAIR_STATE"
out=$(read_traffic_pair_fields); rc=$?
check_rc "P1-22 corrupt two-line pair returns 1" 1 "$rc"
printf 'RUNNING|\n' > "$ABOX_TRAFFIC_PAIR_STATE"
chmod 600 "$ABOX_TRAFFIC_PAIR_STATE"
out=$(read_traffic_pair_fields); rc=$?
check_rc "P1-22-control single-line pair returns 0" 0 "$rc"

echo "=== P1-24: a failed sed must fail, not look already clean ==="
rm -f -- "$ABOX_TRAFFIC_BLOCK_STATE"
printf 'TRAFFIC_BLOCKED|2026-11\n' > "$ABOX_TRAFFIC_PAIR_STATE"
chmod 600 "$ABOX_TRAFFIC_PAIR_STATE"
sed() { return 1; }
clear_traffic_block_period; rc=$?
check_rc "P1-24 clear returns 1 despite the failed sed" 1 "$rc"
check "P1-24 the period is UNCHANGED in the pair file" grep -q '2026-11' "$ABOX_TRAFFIC_PAIR_STATE"
unset -f sed
clear_traffic_block_period; rc=$?
check_rc "P1-24-control clear with a working sed returns 0" 0 "$rc"
check "P1-24-control the period is gone" test "$(cat "$ABOX_TRAFFIC_PAIR_STATE")" = 'TRAFFIC_BLOCKED|'

echo "=== P1-25: an invalid limit must not leave a created empty .env behind ==="
rm -f -- "$ABOX_ENV"
export GET_ACTIVE_IFACE=eth0 GET_ACTIVE_IFACE_RC=0
update_traffic_state_atomically abc total; rc=$?
check_rc "P1-25 returns 1 for an invalid limit" 1 "$rc"
check "P1-25 no empty .env was created" test ! -e "$ABOX_ENV"
unset GET_ACTIVE_IFACE GET_ACTIVE_IFACE_RC
echo "--- mv must not write into a swapped-in directory ---"
printf 'INGRESS_IF=eth0\nTRAFFIC_LIMIT_GB=10\nTRAFFIC_LIMIT_MODE=total\n' > "$ABOX_ENV"
chmod 600 "$ABOX_ENV"
mv() {
    local _dest="${@: -1}"
    if [[ "$_dest" == "$ABOX_ENV" ]]; then
        rm -f -- "$_dest" && mkdir -p "$_dest"
        printf 'SWAPPED\n' > "$_dest/preexisting"
        printf '%s\n' "swapped" > "$T/mv-armed.txt"
    fi
    command mv "$@"
}
update_traffic_state_atomically 20 total; rc=$?
check_rc "P1-25-mv update returns 1 when the target became a directory" 1 "$rc"
check "P1-25-mv the swap was armed" test -f "$T/mv-armed.txt"
check "P1-25-mv the pre-existing child SURVIVES" test -f "$ABOX_ENV/preexisting"
check "P1-25-mv no stray tmp file was moved into the dir" test -z "$(ls -A "$ABOX_ENV" | grep -v '^preexisting$' || true)"
unset -f mv
rm -rf -- "$ABOX_ENV"

echo "=== P1-26: a failed interface read must fail, not be treated as missing ==="
printf 'INGRESS_IF=eth0\nTRAFFIC_LIMIT_GB=10\nTRAFFIC_LIMIT_MODE=total\n' > "$ABOX_ENV"
chmod 600 "$ABOX_ENV"
export AWK_FAIL_INGRESS=1 GET_ACTIVE_IFACE=eth1 GET_ACTIVE_IFACE_RC=0
update_traffic_state_atomically 20 total; rc=$?
check_rc "P1-26 returns 1 when the interface read fails" 1 "$rc"
check "P1-26 INGRESS_IF was NOT rewritten" grep -q '^INGRESS_IF=eth0$' "$ABOX_ENV"
unset AWK_FAIL_INGRESS
echo "--- variant: inference prints a valid name but returns 1 ---"
# NOTE: .env must carry NO valid INGRESS_IF here, or the valid-interface
# branch short-circuits and inference never runs (that is what the
# first P1-26 section above already covers).
printf 'TRAFFIC_LIMIT_GB=10\nTRAFFIC_LIMIT_MODE=total\n' > "$ABOX_ENV"
chmod 600 "$ABOX_ENV"
export GET_ACTIVE_IFACE=eth1 GET_ACTIVE_IFACE_RC=1
update_traffic_state_atomically 20 total; rc=$?
check_rc "P1-26-v2 returns 1 when inference fails" 1 "$rc"
check "P1-26-v2 no INGRESS_IF was persisted" test "$(grep -c '^INGRESS_IF=' "$ABOX_ENV" || true)" = 0
unset GET_ACTIVE_IFACE GET_ACTIVE_IFACE_RC
echo "--- control: a successful inference still persists ---"
printf 'TRAFFIC_LIMIT_GB=10\nTRAFFIC_LIMIT_MODE=total\n' > "$ABOX_ENV"
chmod 600 "$ABOX_ENV"
export GET_ACTIVE_IFACE=eth1 GET_ACTIVE_IFACE_RC=0
update_traffic_state_atomically 20 total; rc=$?
check_rc "P1-26-control inference success returns 0" 0 "$rc"
check "P1-26-control INGRESS_IF was inferred to eth1" grep -q '^INGRESS_IF=eth1$' "$ABOX_ENV"
unset GET_ACTIVE_IFACE GET_ACTIVE_IFACE_RC

echo "=== P1-27: a failing dirname must terminate, not loop forever ==="
# NOTE: the stub must be defined AFTER sourcing: the harness computes its
# own paths with dirname at source time, and a stub there breaks setup
# (05 never loads -> rc 127) instead of testing the function.
timeout 5 bash -c "source \"$HERE/m3b2-harness4.sh\"; dirname() { return 1; }; path_parent_chain_safe /a/b" < /dev/null; rc=$?
check_rc "P1-27 dirname failure terminates (rc 1, not timeout 124)" 1 "$rc"
timeout 5 bash -c "source \"$HERE/m3b2-harness4.sh\"; path_parent_chain_safe /a/b" < /dev/null; rc=$?
check_rc "P1-27-control real dirname returns 0" 0 "$rc"

echo "=== P1-21: fetch_geo_data mv must not write into a swapped-in directory ==="
fetch_geo_upstream_data() { head -c 600000 /dev/zero | tr '\0' 'x' > "$3"; return 0; }
mv() {
    local _dest="${@: -1}" _src
    _src="${@: -2:1}"
    if [[ "$_dest" == "$T/geo.dat" ]]; then
        mkdir -p "$_dest"
        printf 'PREEXISTING\n' > "$_dest/$(basename "$_src")"
        printf '%s\n' "$_src" > "$T/mv-src.txt"
    fi
    command mv "$@"
}
( fetch_geo_data geo.dat 'https://github.com/owner/repo/releases/latest/download/geo.dat' "$T/geo.dat" ) 2>/dev/null; rc=$?
check_rc "P1-21 fetch dies (mv refuses the directory)" 1 "$rc"
check "P1-21 the mv spy armed (dir was swapped in during mv)" test -f "$T/mv-src.txt"
_mv_src=$(cat "$T/mv-src.txt")
check "P1-21 the pre-existing same-named child SURVIVES" test -e "$T/geo.dat/$(basename "$_mv_src")"
check "P1-21 no regular geo.dat materialized at the requested path" test ! -f "$T/geo.dat"
unset -f fetch_geo_upstream_data mv

echo "=== P1-17: a failed head must fail closed, not look like no HTML ==="
python3 -c "open('$T/big.html','wb').write(b'<html><body>' + b'x'*600000)"
head() { return 1; }
validate_geo_payload "$T/big.html"; rc=$?
check_rc "P1-17 returns 1 when head fails" 1 "$rc"
unset -f head
validate_geo_payload "$T/big.html"; rc=$?
check_rc "P1-17-control real head detects the HTML (rc 1)" 1 "$rc"
python3 -c "open('$T/ok.dat','wb').write(b'x'*600000)"
validate_geo_payload "$T/ok.dat"; rc=$?
check_rc "P1-17-control clean payload returns 0" 0 "$rc"

echo "=== P1-23: rollback failures must warn at every call site ==="
export ABOX_LANG=en
rm -f -- "$MSGLOG"; : > "$MSGLOG"
ROLLBACK_CALLED=0
__abox_traffic_state_rollback() { ROLLBACK_CALLED=1; return 1; }
rm -f -- "$ABOX_TRAFFIC_PAIR_STATE" "$ABOX_DESIRED_STATE" "$ABOX_TRAFFIC_BLOCK_STATE"
export WRITE_ATOMIC_FAIL=1 WRITE_ATOMIC_N=0
commit_traffic_pair_state RUNNING ''; rc=$?
check_rc "P1-23 (a) commit returns 1 on first-write failure" 1 "$rc"
check "P1-23 (a) rollback was called" test "$ROLLBACK_CALLED" = 1
check "P1-23 (a) the incomplete-rollback warning WAS printed" grep -q 'rollback incomplete' "$MSGLOG"
unset WRITE_ATOMIC_FAIL
echo "--- mountpoint branch ---"
rm -f -- "$MSGLOG"; : > "$MSGLOG"
printf 'old\n' > "$ABOX_TRAFFIC_BLOCK_STATE"; chmod 600 "$ABOX_TRAFFIC_BLOCK_STATE"
export MOUNTPOINT_TRUE=1 WRITE_ATOMIC_N=0
commit_traffic_pair_state RUNNING ''; rc=$?
check_rc "P1-23 (d) commit returns 1 on the mountpoint branch" 1 "$rc"
check "P1-23 (d) the incomplete-rollback warning WAS printed" grep -q 'rollback incomplete' "$MSGLOG"
unset MOUNTPOINT_TRUE
echo "--- control: desired-write failure DOES warn ---"
rm -f -- "$MSGLOG"; : > "$MSGLOG"
rm -f -- "$ABOX_TRAFFIC_PAIR_STATE" "$ABOX_DESIRED_STATE" "$ABOX_TRAFFIC_BLOCK_STATE"
export WRITE_ATOMIC_FAIL_AT=2 WRITE_ATOMIC_N=0
commit_traffic_pair_state RUNNING ''; rc=$?
check_rc "P1-23-control commit returns 1" 1 "$rc"
check "P1-23-control the incomplete-rollback warning WAS printed" grep -q 'rollback incomplete' "$MSGLOG"
unset WRITE_ATOMIC_FAIL_AT
unset -f __abox_traffic_state_rollback

echo "=== P2-6: rollback / repair messages must go through i18n ==="
export ABOX_LANG=ja
rm -f -- "$MSGLOG"; : > "$MSGLOG"
printf 'GARBAGE-NO-PIPE\n' > "$ABOX_TRAFFIC_PAIR_STATE"; chmod 600 "$ABOX_TRAFFIC_PAIR_STATE"
( set_desired_state RUNNING ) 2>/dev/null; rc=$?
check_rc "P2-6 set_desired_state refuses a corrupt pair (rc 1)" 1 "$rc"
check "P2-6 the corrupt-pair message is Japanese, not English" grep -q '手動での修復が必要です' "$MSGLOG"
check_not_str "P2-6 no English literal in the corrupt-pair message" "$MSGLOG" 'refusing to overwrite. Manual repair required'
rm -f -- "$MSGLOG"; : > "$MSGLOG"
rm -f -- "$ABOX_TRAFFIC_BLOCK_STATE"
( clear_traffic_block_period ) 2>/dev/null; rc=$?
check_rc "P2-6 clear refuses a corrupt pair (rc 1)" 1 "$rc"
check "P2-6 the not-clean message is Japanese, not English" grep -q 'クリーンとして扱うことを拒否' "$MSGLOG"
check_not_str "P2-6 no English literal in the not-clean message" "$MSGLOG" 'refusing to treat as clean'
check_not_str "P2-6 static: no 'Traffic state rollback incomplete' literal left in 05" "$REPO_ROOT/src/05-firewall.sh" 'Traffic state rollback incomplete'
check_not_str "P2-6 static: no 'refusing to overwrite. Manual repair required' literal left in 05" "$REPO_ROOT/src/05-firewall.sh" 'refusing to overwrite. Manual repair required'
check_not_str "P2-6 static: no 'refusing to treat as clean' literal left in 05" "$REPO_ROOT/src/05-firewall.sh" 'refusing to treat as clean'
unset ABOX_LANG

echo "RESULT: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]]
