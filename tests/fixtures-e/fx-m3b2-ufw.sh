#!/bin/bash
# M3-B2 fix verification: Q2-part1 UFW findings P0-1, P0-2, P1-2A/B1/B2/C, P1-3.
# Asserts FIXED behaviour (mirror of M3 t12, with expectations inverted).
# Backend ufw (UFW_STATUS=active); firewall-cmd --state fails so no
# firewalld interference.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness.sh"
export UFW_STATUS=active FW_STATE_RC=1
RECORD_REAL="$(declare -f record_native_firewall_rule)"
record_fail() { record_native_firewall_rule() { printf 'RECORD-FAIL\n' >> "$SPY"; return 1; }; }
record_restore() { eval "$RECORD_REAL"; }

echo "=== P0-1: rollback of a completion must keep the pre-existing v6 rule ==="
ufw_mock_init
ufw_rule_add 443 tcp 1 'ALLOW IN' '# A-Box-443-tcp'   # only the owned v6 rule, number 1
record_fail
( allowPort 443 tcp ); rc=$?
check_rc "P0-1 allowPort dies on record failure" 1 "$rc"
check "P0-1 pre-existing v6 rule SURVIVES rollback" grep -q '^443|tcp|1|ALLOW IN|# A-Box-443-tcp$' "$UFW_DIR/rules.txt"
check_not_str "P0-1 newly added v4 rule is GONE after rollback" "$UFW_DIR/rules.txt" '443|tcp|0|ALLOW IN'
record_restore

echo "=== P0-2: suffix-comment rule must NOT be owned ==="
ufw_mock_init
ufw_rule_add 443 tcp 0 'ALLOW IN' '# operations note # A-Box-443-tcp'
out=$(ufw_global_rule_numbers 443 tcp 1); rc=$?
check "P0-2 suffix-comment rule reports NO owned numbers" test -z "$out"
out2=$(ufw_global_rule_numbers 443 tcp 0); rc2=$?
check "P0-2 suffix-comment rule still listed as a matching rule" test "$out2" = 1
# exact-comment control: a genuine owned rule is still recognised
ufw_mock_init
ufw_rule_add 443 tcp 0 'ALLOW IN' '# A-Box-443-tcp'
out3=$(ufw_global_rule_numbers 443 tcp 1)
check "P0-2 control exact-comment rule IS owned" test "$out3" = 1

echo "=== P1-2A: failed pre-add snapshot must not become an empty before-image ==="
ufw_mock_init
ufw_rule_add 443 tcp 1 'ALLOW IN' '# A-Box-443-tcp'
export UFW_NUMBERED_FAIL_CALLS="4"   # call 4 = before-image snapshot
record_fail
( allowPort 443 tcp ); rc=$?
check_rc "P1-2A allowPort dies on record failure" 1 "$rc"
check "P1-2A pre-existing v6 rule SURVIVES" grep -q '^443|tcp|1|ALLOW IN|# A-Box-443-tcp$' "$UFW_DIR/rules.txt"
check_not_str "P1-2A newly added v4 rule is GONE" "$UFW_DIR/rules.txt" '443|tcp|0|ALLOW IN'
record_restore
unset UFW_NUMBERED_FAIL_CALLS

echo "=== P1-2B1: completion verification failure must roll back the added rule ==="
ufw_mock_init
ufw_rule_add 443 tcp 1 'ALLOW IN' '# A-Box-443-tcp'
export UFW_NUMBERED_FAIL_CALLS="5"   # call 5 = post-completion verify query
( allowPort 443 tcp ); rc=$?
check_rc "P1-2B1 allowPort dies on verify failure" 1 "$rc"
check "P1-2B1 pre-existing v6 rule SURVIVES" grep -q '^443|tcp|1|ALLOW IN|# A-Box-443-tcp$' "$UFW_DIR/rules.txt"
check_not_str "P1-2B1 completed v4 rule is GONE (rolled back)" "$UFW_DIR/rules.txt" '443|tcp|0|ALLOW IN'
unset UFW_NUMBERED_FAIL_CALLS

echo "=== P1-2B2: rollback failure must be reported, not swallowed ==="
ufw_mock_init
export UFW_ALLOW_DUAL=1 UFW_DELETE_FAIL=1
record_fail
( allowPort 443 tcp ); rc=$?
check_rc "P1-2B2 allowPort dies on record failure" 1 "$rc"
check_str "P1-2B2 rollback failure is reported in MSGLOG" "$MSGLOG" 'fw2_ufw_rb_fail'
record_restore
unset UFW_ALLOW_DUAL UFW_DELETE_FAIL

echo "=== P1-2C: failed post-add snapshot must not leave the new rule ==="
ufw_mock_init
ufw_rule_add 443 tcp 1 'ALLOW IN' '# A-Box-443-tcp'
export UFW_NUMBERED_FAIL_CALLS="6"   # call 6 = first rollback re-query
record_fail
( allowPort 443 tcp ); rc=$?
check_rc "P1-2C allowPort dies on record failure" 1 "$rc"
check "P1-2C pre-existing v6 rule SURVIVES" grep -q '^443|tcp|1|ALLOW IN|# A-Box-443-tcp$' "$UFW_DIR/rules.txt"
check_not_str "P1-2C newly added v4 rule is GONE" "$UFW_DIR/rules.txt" '443|tcp|0|ALLOW IN'
record_restore
unset UFW_NUMBERED_FAIL_CALLS

echo "=== P1-3: foreign v4 rule must make allowPort DIE, not be overwritten ==="
# B-3 arbitration (2026-12-02): the NEW semantics is correct and the
# old nail is updated. A `ufw allow ... # A-Box-443-tcp` on top of a
# foreign same-tuple rule REWRITES the foreign rule's comment in
# place (real UFW 0.36.2 backend_iptables._update_user_rules, ret < 0
# path), so A-Box's exact-comment parser then mistakes the foreign
# rule for its own and uninstall deletes the admin's rule -- proven
# end to end with the real backend for both ALLOW and LIMIT variants.
# allowPort therefore dies instead of warning-and-adding.
ufw_mock_init
rm -f "$ABOX_FW_STATE"
export UFW_ALLOW_DUAL=1
ufw_rule_add 443 tcp 0 'ALLOW IN' ''   # foreign v4, no comment
# FU-Q2-7: snapshot the FULL rules file before the call; the old
# assertions (one exact line + no owned comment) still passed after
# an extra uncommented ALLOW rule was appended.
# FU2-Q3-7: the snapshot is a real FILE, compared with cmp -s, and
# the snapshot operation itself is checked.
check "P1-3 snapshot saved (rules file)" cp -- "$UFW_DIR/rules.txt" "$T/p13-rules-before"
: > "$UFW_DIR/calls.log"
: > "$UFW_DIR/mutations.log"
( allowPort 443 tcp ); rc=$?
check_rc "P1-3 allowPort dies on a foreign same-tuple rule" 1 "$rc"
check "P1-3 foreign v4 rule is UNCHANGED (no comment rewrite)" grep -q '^443|tcp|0|ALLOW IN|$' "$UFW_DIR/rules.txt"
check_not_str "P1-3 NO owned rule was added" "$UFW_DIR/rules.txt" '# A-Box-443-tcp'
check "P1-3 no record was written" test ! -e "$ABOX_FW_STATE"
check "P1-3 rules file is byte-identical after the call" cmp -s "$T/p13-rules-before" "$UFW_DIR/rules.txt"
# FU2-Q3-8: the mock books every mutation call separately; the
# mutations log must exist and stay empty.
check "P1-3 mutation log was initialised" test -f "$UFW_DIR/mutations.log"
check "P1-3 no ufw mutation was issued (mutations log empty)" test ! -s "$UFW_DIR/mutations.log"
echo "=== P1-3b: foreign LIMIT rule must make allowPort DIE, not be converted ==="
ufw_mock_init
rm -f "$ABOX_FW_STATE"
ufw_rule_add 443 tcp 0 'LIMIT IN' ''
check "P1-3b snapshot saved (rules file)" cp -- "$UFW_DIR/rules.txt" "$T/p13b-rules-before"
: > "$UFW_DIR/calls.log"
: > "$UFW_DIR/mutations.log"
( allowPort 443 tcp ); rc=$?
check_rc "P1-3b allowPort dies on a foreign LIMIT rule" 1 "$rc"
check "P1-3b foreign LIMIT rule is UNCHANGED (action not silently converted to ALLOW)" grep -q '^443|tcp|0|LIMIT IN|$' "$UFW_DIR/rules.txt"
check_not_str "P1-3b NO owned rule was added" "$UFW_DIR/rules.txt" '# A-Box-443-tcp'
check "P1-3b no record was written" test ! -e "$ABOX_FW_STATE"
check "P1-3b rules file is byte-identical after the call" cmp -s "$T/p13b-rules-before" "$UFW_DIR/rules.txt"
check "P1-3b mutation log was initialised" test -f "$UFW_DIR/mutations.log"
check "P1-3b no ufw mutation was issued (mutations log empty)" test ! -s "$UFW_DIR/mutations.log"
unset UFW_ALLOW_DUAL

report
[[ "$FAIL" == 0 ]]
