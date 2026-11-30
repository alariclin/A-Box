#!/bin/bash
# M3-B2 fix verification: Q2-part1 records findings P1-8 (range record
# containing 80 deleted despite Hy2 HTTP-01), P1-13 (validator accepts
# trailing pipe; forget canonicalizes survivors into a duplicate),
# P1-14 (concurrent records lose an update). Asserts FIXED behaviour
# (mirror of M3 t13/t16, with expectations inverted).
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness.sh"
export UFW_STATUS=inactive FW_STATE_RC=0 FW_DEFAULT_ZONE=public

echo "=== P1-8: range record containing 80 must survive while Hy2 HTTP-01 needs it (firewalld) ==="
fwd_mock_init; rm -f "$ABOX_FW_STATE"
export HY2_HTTP01_NEEDED=1
fwd_port_add public runtime '79-81/tcp'
printf '%s\n' 'firewalld|79:81|tcp|runtime|public' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
remove_abox_native_firewall_rule "79:81" tcp; rc=$?
check_rc "P1-8 removal returns 0 (kept)" 0 "$rc"
check "P1-8 range record is RETAINED" grep -q 'firewalld|79:81|tcp|runtime|public' "$ABOX_FW_STATE"
check "P1-8 the 79-81 opening (covering 80) SURVIVES" grep -q '79-81/tcp' "$FW_DIR/public.runtime"
echo "--- control: scalar 80 record IS protected ---"
fwd_mock_init; rm -f "$ABOX_FW_STATE"
fwd_port_add public runtime '80/tcp'
printf '%s\n' 'firewalld|80|tcp|runtime|public' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
remove_abox_native_firewall_rule 80 tcp; rc=$?
check_rc "P1-8-control scalar 80 removal returns 0 (kept)" 0 "$rc"
check "P1-8-control scalar 80 record is retained" grep -q 'firewalld|80|tcp|runtime|public' "$ABOX_FW_STATE"
echo "--- control: range NOT containing 80 is still deleted ---"
fwd_mock_init; rm -f "$ABOX_FW_STATE"
fwd_port_add public runtime '90-92/tcp'
printf '%s\n' 'firewalld|90:92|tcp|runtime|public' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
remove_abox_native_firewall_rule "90:92" tcp; rc=$?
check_rc "P1-8-control 90:92 removal returns 0" 0 "$rc"
check "P1-8-control 90:92 record is GONE" test ! -e "$ABOX_FW_STATE"
check_not_str "P1-8-control 90-92 opening is GONE" "$FW_DIR/public.runtime" '90-92/tcp'
echo "--- control: Hy2 NOT needed, 79:81 is deleted ---"
fwd_mock_init; rm -f "$ABOX_FW_STATE"
unset HY2_HTTP01_NEEDED
fwd_port_add public runtime '79-81/tcp'
printf '%s\n' 'firewalld|79:81|tcp|runtime|public' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
remove_abox_native_firewall_rule "79:81" tcp; rc=$?
check_rc "P1-8-control HY2-off removal returns 0" 0 "$rc"
check "P1-8-control HY2-off record is GONE" test ! -e "$ABOX_FW_STATE"
check_not_str "P1-8-control HY2-off opening is GONE" "$FW_DIR/public.runtime" '79-81/tcp'

echo "=== P1-8-ufw: range record containing 80 must survive under ufw too ==="
export UFW_STATUS=active HY2_HTTP01_NEEDED=1
ufw_mock_init; rm -f "$ABOX_FW_STATE"
ufw_rule_add 79:81 tcp 0 'ALLOW IN' '# A-Box-79:81-tcp'
printf '%s\n' 'ufw|79:81|tcp|rule' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
remove_abox_native_firewall_rule "79:81" tcp; rc=$?
check_rc "P1-8-ufw removal returns 0 (kept)" 0 "$rc"
check "P1-8-ufw range record is RETAINED" grep -q '^ufw|79:81|tcp|rule$' "$ABOX_FW_STATE"
check "P1-8-ufw the 79:81 rule SURVIVES" grep -q '^79:81|tcp|0|ALLOW IN|# A-Box-79:81-tcp$' "$UFW_DIR/rules.txt"
echo "--- control: ufw range NOT containing 80 is still deleted ---"
ufw_mock_init; rm -f "$ABOX_FW_STATE"
ufw_rule_add 90:92 tcp 0 'ALLOW IN' '# A-Box-90:92-tcp'
printf '%s\n' 'ufw|90:92|tcp|rule' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
remove_abox_native_firewall_rule "90:92" tcp; rc=$?
check_rc "P1-8-ufw-control 90:92 removal returns 0" 0 "$rc"
check "P1-8-ufw-control 90:92 record is GONE" test ! -e "$ABOX_FW_STATE"
check_not_str "P1-8-ufw-control 90:92 rule is GONE" "$UFW_DIR/rules.txt" '90:92|tcp|0|ALLOW IN'
unset HY2_HTTP01_NEEDED
export UFW_STATUS=inactive

echo "=== P1-13: validator must reject a trailing-pipe line; forget must not manufacture a duplicate ==="
fw_mock_init; rm -f "$ABOX_FW_STATE"
printf '%s\n' 'ufw|443|tcp|rule' 'ufw|443|tcp|rule|' > "$ABOX_FW_STATE"
chown root:root "$ABOX_FW_STATE"; chmod 600 "$ABOX_FW_STATE"
validate_native_firewall_state_file "$ABOX_FW_STATE"; rc=$?
check_rc "P1-13 validator REJECTS the trailing-pipe line" 1 "$rc"
forget_native_firewall_rule 444 tcp ufw; rc=$?
check_rc "P1-13 forget refuses an invalid file" 1 "$rc"
check "P1-13 file is UNCHANGED (no duplicate manufactured)" test "$(grep -c '^ufw|443|tcp|rule$' "$ABOX_FW_STATE")" = 1
check "P1-13 trailing-pipe line is still there verbatim" grep -q '^ufw|443|tcp|rule|$' "$ABOX_FW_STATE"
echo "--- control: forget on a valid file preserves survivors verbatim ---"
printf '%s\n' 'ufw|443|tcp|rule' 'ufw|444|tcp|rule' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
forget_native_firewall_rule 444 tcp ufw; rc=$?
check_rc "P1-13-control forget of 444 returns 0" 0 "$rc"
check "P1-13-control only the 443 line survives" test "$(cat "$ABOX_FW_STATE")" = 'ufw|443|tcp|rule'
validate_native_firewall_state_file "$ABOX_FW_STATE"; rc=$?
check_rc "P1-13-control file still validates" 0 "$rc"

echo "=== P1-14: two concurrent records must both land ==="
fw_mock_init; rm -f "$ABOX_FW_STATE"
mv() {
    local _a _delay=0
    for _a in "$@"; do [[ "$_a" == "$ABOX_FW_STATE" ]] && _delay=1; done
    if [[ "${MV_GATE:-0}" == 1 && "$_delay" == 1 ]]; then sleep 2; fi
    command mv "$@"
}
MV_GATE=1 record_native_firewall_rule firewalld 443 tcp runtime public &
pidA=$!
sleep 0.5
MV_GATE=0 record_native_firewall_rule firewalld 444 tcp runtime public; rcB=$?
wait $pidA; rcA=$?
check_rc "P1-14 background record returns 0" 0 "$rcA"
check_rc "P1-14 foreground record returns 0" 0 "$rcB"
check "P1-14 state still has 443" grep -q '|443|' "$ABOX_FW_STATE"
check "P1-14 state has 444 (no lost update)" grep -q '|444|' "$ABOX_FW_STATE"
echo "--- bonus: record racing forget must not lose either effect ---"
printf '%s\n' 'firewalld|443|tcp|runtime|public' 'firewalld|444|tcp|runtime|public' > "$ABOX_FW_STATE"
chmod 600 "$ABOX_FW_STATE"
MV_GATE=1 record_native_firewall_rule firewalld 445 tcp runtime public &
pidA=$!
sleep 0.5
MV_GATE=0 forget_native_firewall_rule 444 tcp firewalld public runtime; rcB=$?
wait $pidA; rcA=$?
check_rc "P1-14-bonus background record returns 0" 0 "$rcA"
check_rc "P1-14-bonus foreground forget returns 0" 0 "$rcB"
check "P1-14-bonus state has 443" grep -q '|443|' "$ABOX_FW_STATE"
check "P1-14-bonus state has 445 (record landed)" grep -q '|445|' "$ABOX_FW_STATE"
check "P1-14-bonus state lost 444 (forget landed)" test "$(grep -c '|444|' "$ABOX_FW_STATE" || true)" = 0
unset -f mv
echo "--- control: sequential records both land ---"
rm -f "$ABOX_FW_STATE"
record_native_firewall_rule firewalld 443 tcp runtime public; rc=$?
check_rc "P1-14-control record 443 returns 0" 0 "$rc"
record_native_firewall_rule firewalld 444 tcp runtime public; rc=$?
check_rc "P1-14-control record 444 returns 0" 0 "$rc"
check "P1-14-control state has both" test "$(grep -c 'firewalld|' "$ABOX_FW_STATE")" = 2

echo "RESULT: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]]
