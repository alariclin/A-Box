#!/bin/bash
# M3-B2 fix verification: Q2-part1 firewalld findings P0-3, P0-4, P0-5,
# P1-4a, P1-4b, P1-7, P1-15. Asserts FIXED behaviour (mirror of M3 t13,
# with expectations inverted). Backend firewalld (UFW inactive,
# firewall-cmd --state running).
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness.sh"
export UFW_STATUS=inactive FW_STATE_RC=0 FW_DEFAULT_ZONE=public

echo "=== P0-3: sort failure must fail the query, not report all uncovered ==="
fwd_mock_init; rm -f "$ABOX_FW_STATE"
fwd_port_add public runtime '4501/tcp'
export SORT_FAIL=1
out=$(firewalld_uncovered_port_specs "4500:4502" tcp runtime ""); rc=$?
check_rc "P0-3 sort failure returns 2" 2 "$rc"
unset SORT_FAIL
echo "--- control: sort working, only the real gap is reported ---"
out=$(firewalld_uncovered_port_specs "4500:4502" tcp runtime ""); rc=$?
check "P0-3-control uncovered is 4500,4502 (4501 covered)" test "$out" = "4500
4502"

echo "=== P0-4: strictly-contained subrange is left alone, call fails, record kept ==="
# B-2 arbitration (2026-12-02): the NEW semantics is correct and the
# old nail is updated. A record for 4500:4509 with only 4500-4504 live
# is NOT proof the live token is A-Box residue: firewalld coalesces
# overlapping ranges (fw_policy.add_port / breakPortRange), so an
# admin who added 4500-4504 after A-Box added 4500:4509 leaves one
# merged token the record cannot attribute. Deleting it would delete
# the admin's own allowance (proven by re-running the OLD function
# extracted from 45024d3f: rc=0, record gone, admin token deleted).
# The new semantics fails the call loudly and keeps the record for
# manual handling -- fail-closed, not silent deletion.
fwd_mock_init; rm -f "$ABOX_FW_STATE"
fwd_port_add public runtime '4500-4504/tcp'   # may be the admin's own subrange
printf '%s\n' 'firewalld|4500:4509|tcp|runtime|public' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
# FU-Q2-6: snapshot BEFORE the call, and confirm the setup is what
# the test claims -- the old assertions (file exists + a substring
# grep) still passed after the record was truncated to 0 bytes and
# another live token was deleted.
# FU2-Q3-7: the snapshots are real FILES, compared with cmp -s (a
# $(cat) string comparison misses a dropped trailing newline or an
# appended empty line), and the snapshot operations themselves are
# checked -- a failed cp must not silently become an empty snapshot.
check "P0-4 setup: record written as expected" test "$(cat "$ABOX_FW_STATE")" = 'firewalld|4500:4509|tcp|runtime|public'
check "P0-4 setup: live token 4500-4504/tcp present before the call" grep -q '4500-4504/tcp' "$FW_DIR/public.runtime"
check "P0-4 snapshot saved (state file)" cp -- "$ABOX_FW_STATE" "$T/p04-state-before"
check "P0-4 snapshot saved (live rules)" cp -- "$FW_DIR/public.runtime" "$T/p04-live-before"
: > "$FW_DIR/calls.log"
: > "$FW_DIR/mutations.log"
remove_native_firewall_rules; rc=$?
check_rc "P0-4 removal returns 1 (subrange may be the admin's own)" 1 "$rc"
check "P0-4 state file is KEPT (record retained for manual handling)" test -e "$ABOX_FW_STATE"
check "P0-4 live 4500-4504 allowance is UNTOUCHED (admin's subrange preserved)" grep -q '4500-4504/tcp' "$FW_DIR/public.runtime"
# FU-Q2-6: compare the FULL snapshots, not just existence/substring.
check "P0-4 state record is byte-identical after the call" cmp -s "$T/p04-state-before" "$ABOX_FW_STATE"
check "P0-4 live rules snapshot is byte-identical after the call" cmp -s "$T/p04-live-before" "$FW_DIR/public.runtime"
# FU2-Q3-8: the mock parses its arguments and books every mutation
# call separately; the mutations log must exist and stay empty (the
# old checks grepped the full call log for two named mutations and
# missed any other mutation, e.g. --reload).
check "P0-4 mutation log was initialised" test -f "$FW_DIR/mutations.log"
check "P0-4 no firewall-cmd mutation was issued (mutations log empty)" test ! -s "$FW_DIR/mutations.log"

echo "=== P0-5: legacy record without zone: zone pinned, failure kept ==="
fwd_mock_init
fwd_port_add A runtime '443/tcp'   # the port is really open in zone A
printf '%s\n' 'A' > "$FW_DIR/zone-seq"
printf '%s\n' 'B' >> "$FW_DIR/zone-seq"
export FW_ZONE_SEQ_FILE="$FW_DIR/zone-seq" FW_REMOVE_FAIL_ZONES="A"
printf '%s\n' 'firewalld|443|tcp|runtime' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
remove_native_firewall_rules; rc=$?
check_rc "P0-5 removal returns 1 (A-zone removal failed)" 1 "$rc"
check "P0-5 state file is KEPT (record retained)" test -e "$ABOX_FW_STATE"
check "P0-5 port is STILL open in zone A (honest failure)" grep -q '443/tcp' "$FW_DIR/A.runtime"
unset FW_ZONE_SEQ_FILE FW_REMOVE_FAIL_ZONES

echo "=== P1-4a: permanent planning failure must roll back the runtime opening ==="
fwd_mock_init; rm -f "$ABOX_FW_STATE"
export FW_LIST_FAIL_PERM=1
( allowPort 443 tcp ); rc=$?
check_rc "P1-4a allowPort dies on permanent planning failure" 1 "$rc"
check_not_str "P1-4a runtime opening is GONE (rolled back)" "$FW_DIR/public.runtime" '443/tcp'
check "P1-4a runtime record is GONE" test ! -e "$ABOX_FW_STATE"
unset FW_LIST_FAIL_PERM

echo "=== P1-4b: final verification failure must roll back both openings ==="
fwd_mock_init; rm -f "$ABOX_FW_STATE"
export FW_QUERY_FAIL_CALLS="3"   # call 3 = final runtime verification query
( allowPort 443 tcp ); rc=$?
check_rc "P1-4b allowPort dies on final verify failure" 1 "$rc"
check_not_str "P1-4b runtime opening is GONE (rolled back)" "$FW_DIR/public.runtime" '443/tcp'
check_not_str "P1-4b permanent opening is GONE (rolled back)" "$FW_DIR/public.permanent" '443/tcp'
check "P1-4b both records are GONE" test ! -e "$ABOX_FW_STATE"
unset FW_QUERY_FAIL_CALLS

echo "=== P1-7: apply must refuse records of another backend ==="
fwd_mock_init
export UFW_STATUS=active   # selected backend is ufw
ufw_mock_init              # UFW has no rules at all
printf '%s\n' 'firewalld|443|tcp|runtime|public' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
apply_native_firewall_rules_from_state; rc=$?
check_rc "P1-7 apply returns 1 (foreign-backend record refused)" 1 "$rc"
check "P1-7 UFW got nothing" test ! -s "$UFW_DIR/rules.txt"
check_not_str "P1-7 firewalld got NOTHING (not restored to another manager)" "$FW_DIR/public.runtime" '443/tcp'
export UFW_STATUS=inactive

echo "=== P1-15: bad scope must be an error, not the runtime branch ==="
fwd_mock_init; rm -f "$ABOX_FW_STATE"
fwd_port_add public runtime '443/tcp'
firewalld_port_state 443 tcp typo public; rc=$?
check_rc "P1-15 bad scope returns 2" 2 "$rc"

report
[[ "$FAIL" == 0 ]]
