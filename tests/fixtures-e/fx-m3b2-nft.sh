#!/bin/bash
# M3-B2 fix verification: Q2-part1 nft classifier / save / normalize / clean
# P0-10 (PARTIAL main segment only; the 127 sub-item was FALSIFIED in M3
# and stays as-is), P0-11, P1-10a, P1-11, P1-12. Asserts FIXED behaviour
# (mirror of M3 t15, with expectations inverted), except P1-12a, which
# was arbitrated NOT fixed (self-test + F2 require the tolerance) and is
# guarded as retained behaviour instead.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness.sh"
export UFW_STATUS=inactive
export IPT=iptables IPT6=ip6tables HOST_V6=0
export NFT_RC=0; unset NFT_RULESET_FILE NFT_RULESET

echo "=== P0-10a: hysteria-named inet table with an input-hook chain IS native ==="
cat > "$T/ruleset-nft.txt" <<'EOF'
table inet hysteria_ab {
  chain output {
    type filter hook input priority 0; policy drop;
    ip saddr 1.2.3.4 tcp dport 443 drop
  }
}
EOF
export NFT_RULESET_FILE="$T/ruleset-nft.txt" NFT_RC=0
nftables_native_rules_present; rc=$?
check_rc "P0-10a hysteria_ab inet table with input-hook chain is native" 0 "$rc"
# Multi-line base header: type/hook on the line after the chain line.
cat > "$T/ruleset-nft3.txt" <<'EOF'
table inet hysteria_cd {
  chain output {
    type filter hook input priority 0; policy drop;
    tcp dport 443 accept
  }
}
EOF
export NFT_RULESET_FILE="$T/ruleset-nft3.txt"
nftables_native_rules_present; rc=$?
check_rc "P0-10a multi-line base header is also native" 0 "$rc"
# Control: a genuine inet table IS native.
cat > "$T/ruleset-nft2.txt" <<'EOF'
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    tcp dport 443 accept
  }
}
EOF
export NFT_RULESET_FILE="$T/ruleset-nft2.txt"
nftables_native_rules_present; rc=$?
check_rc "P0-10a-control genuine inet table is native" 0 "$rc"
# Control: a genuine hysteria hop table (redirect chains, no base
# header) is still excluded, not native.
cat > "$T/ruleset-hop.txt" <<'EOF'
table ip hysteria_ab12 {
  chain prerouting {
    ip daddr 1.2.3.4 udp dport 10000-20000 redirect to :443
  }
  chain output {
    ip daddr 1.2.3.4 udp dport 10000-20000 redirect to :443
  }
}
EOF
export NFT_RULESET_FILE="$T/ruleset-hop.txt"
nftables_native_rules_present; rc=$?
check_rc "P0-10a-control genuine hysteria hop table is NOT native" 1 "$rc"
unset NFT_RULESET_FILE

echo "=== P0-10b: failed filtering awk must error, not fall through to iptables ==="
export NFT_RULESET_FILE="$T/ruleset-nft2.txt" AWK_FAIL_HY=1
mv "$BIN/firewall-cmd" "$BIN/firewall-cmd.off"; hash -r
out=$(firewall_backend); rc=$?
echo "backend: [$out] rc=$rc"
check_rc "P0-10b backend returns 1 (error) on awk failure" 1 "$rc"
check "P0-10b backend prints nothing (no iptables fall-through)" test -z "$out"
unset AWK_FAIL_HY
mv "$BIN/firewall-cmd.off" "$BIN/firewall-cmd"; hash -r
echo "--- control: same ruleset without awk failure ---"
export NFT_RULESET_FILE="$T/ruleset-nft2.txt"
mv "$BIN/firewall-cmd" "$BIN/firewall-cmd.off"; hash -r
out=$(firewall_backend); rc=$?
check "P0-10b-control backend is nftables-unsupported" test "$out" = nftables-unsupported
mv "$BIN/firewall-cmd.off" "$BIN/firewall-cmd"; hash -r
unset NFT_RULESET_FILE

echo "=== P0-10c (FALSIFIED in M3, regression guard only): nft rc 127 stays an error ==="
export NFT_RULESET_FILE="$T/ruleset-nft2.txt" NFT_RC=127
mv "$BIN/firewall-cmd" "$BIN/firewall-cmd.off"; hash -r
out=$(firewall_backend); rc=$?
check_rc "P0-10c backend returns 1 (error), not iptables" 1 "$rc"
check "P0-10c backend prints nothing (no iptables fall-through)" test -z "$out"
mv "$BIN/firewall-cmd.off" "$BIN/firewall-cmd"; hash -r
unset NFT_RC NFT_RULESET_FILE
export NFT_RC=0

echo "=== P0-11a: grep error on the old v6 snapshot must fail the save, not delete it ==="
mv "$BIN/firewall-cmd" "$BIN/firewall-cmd.off"; hash -r
export NFT_RC=0; unset NFT_RULESET_FILE NFT_RULESET
printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\nCOMMIT\n' > "$ABOX_DIR/iptables.v6"
export MOCK_V6_SAVE_FAIL=1 HOST_V6=0 GREP_FAIL_FILE="$ABOX_DIR/iptables.v6"
save_firewall_rules; rc=$?
check_rc "P0-11a save returns 1 on unreadable old v6 snapshot" 1 "$rc"
check "P0-11a old v6 snapshot SURVIVES (not deleted)" test -e "$ABOX_DIR/iptables.v6"
unset MOCK_V6_SAVE_FAIL HOST_V6 GREP_FAIL_FILE
# Control: honest no-header on the old snapshot still downgrades.
printf '# no rules here\n' > "$ABOX_DIR/iptables.v6"
export MOCK_V6_SAVE_FAIL=1 HOST_V6=0
save_firewall_rules; rc=$?
check_rc "P0-11a-control save returns 0 when old v6 snapshot honestly has no header" 0 "$rc"
check "P0-11a-control old v6 snapshot was replaced (legit downgrade)" test ! -e "$ABOX_DIR/iptables.v6"
unset MOCK_V6_SAVE_FAIL HOST_V6
rm -f "$ABOX_DIR/iptables.v4" "$ABOX_DIR/iptables.v6"

echo "=== P0-11b: grep errors on the new snapshots must fail the save, not remove persistence ==="
export GREP_FAIL_TMP=1
printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\nCOMMIT\n' > "$ABOX_DIR/iptables.v6"
: > "$SPY"
save_firewall_rules; rc=$?
check_rc "P0-11b save returns 1 on unreadable new snapshots" 1 "$rc"
check "P0-11b persistence removal NOT called" test -z "$(grep RM-PERSIST "$SPY" 2>/dev/null)"
unset GREP_FAIL_TMP
# Control: normal save still publishes.
: > "$SPY"
save_firewall_rules; rc=$?
check_rc "P0-11b-control save returns 0 normally" 0 "$rc"
check "P0-11b-control v4 snapshot published" test -e "$ABOX_DIR/iptables.v4"
check "P0-11b-control v6 snapshot published" test -e "$ABOX_DIR/iptables.v6"
mv "$BIN/firewall-cmd.off" "$BIN/firewall-cmd"; hash -r
rm -f "$ABOX_DIR/iptables.v4" "$ABOX_DIR/iptables.v6"

echo "=== P1-10a: normalizer must fail on sed failure, not print empty ==="
export SED_FAIL_NORM=1
out=$(__abox_normalize_managed_rule_line '-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT'); rc=$?
echo "normalized: [$out] rc=$rc"
check_rc "P1-10a normalizer returns 1 on sed failure" 1 "$rc"
check "P1-10a normalizer prints nothing" test -z "$out"
unset SED_FAIL_NORM
out=$(__abox_normalize_managed_rule_line '-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT'); rc=$?
check_rc "P1-10a-control normalizer returns 0 normally" 0 "$rc"
check "P1-10a-control -m tcp stripped" test "$out" = '-A INPUT -p tcp --dport 443 -j ACCEPT'

echo "=== P1-11a: clean_nat_rules must fail when the rule-selecting awk fails ==="
fw_mock_init
export UFW_STATUS=inactive NFT_RC=0
fw_rule v4 '-A INPUT -p udp -m udp --dport 9999 -m comment --comment "A-Box-HY2-HOP" -j ACCEPT'
printf '%s\n' '-A PREROUTING -p udp -m udp --dport 9999 -m comment --comment "A-Box-HY2-HOP" -j REDIRECT' >> "$FW_MOCK_DIR/v4nat.txt"
export AWK_FAIL_CLEAN=1
clean_nat_rules; rc=$?
check_rc "P1-11a clean_nat returns 1 on awk failure" 1 "$rc"
check "P1-11a managed NAT rule is UNTOUCHED" grep -q 'A-Box-HY2-HOP' "$FW_MOCK_DIR/v4nat.txt"
unset AWK_FAIL_CLEAN
clean_nat_rules; rc=$?
check_rc "P1-11a-control clean_nat returns 0 normally" 0 "$rc"
check "P1-11a-control managed NAT rule was removed" test -z "$(grep 'A-Box-HY2-HOP' "$FW_MOCK_DIR/v4nat.txt" 2>/dev/null)"

echo "=== P1-11b: clean_input_rules must fail when the rule-selecting awk fails ==="
fw_mock_init
fw_rule v4 '-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT'
export AWK_FAIL_CLEAN=1
clean_input_rules; rc=$?
check_rc "P1-11b clean_input returns 1 on awk failure" 1 "$rc"
check "P1-11b managed INPUT rule is UNTOUCHED" grep -q 'A-Box-443-tcp-WL' "$FW_MOCK_DIR/v4filter.txt"
unset AWK_FAIL_CLEAN
clean_input_rules; rc=$?
check_rc "P1-11b-control clean_input returns 0 normally" 0 "$rc"
check "P1-11b-control managed INPUT rule was removed" test -z "$(grep 'A-Box-443-tcp-WL' "$FW_MOCK_DIR/v4filter.txt" 2>/dev/null)"

echo "=== P1-12a (ARBITRATED: NOT fixed -- tolerance is the designed behaviour) ==="
# M3's GPT verdict called the incompatible whitelist a misclassification,
# but the repo's own self-test (14-selftest-main.sh: "clean_nat_rules must
# tolerate an nft-incompatible IPv6 NAT table") and F2 G4.5 both require
# tolerance, and it is principled: unlike "permission denied" (state may
# exist unseen), an incompatible table was not created by the iptables
# API, so no iptables-managed v6 NAT rules can be in it. This section
# guards the retained behaviour instead of the M3 fix.
fw_mock_init
fw_rule v4 '-A INPUT -p udp -m udp --dport 9999 -m comment --comment "A-Box-HY2-HOP" -j ACCEPT'
printf '%s\n' '-A PREROUTING -p udp -m udp --dport 9999 -m comment --comment "A-Box-HY2-HOP" -j REDIRECT' >> "$FW_MOCK_DIR/v4nat.txt"
export MOCK_V6_S_FAIL=1 MOCK_V6_S_ERR="table 'nat' is incompatible, use 'nft' tool"
clean_nat_rules; rc=$?
check_rc "P1-12a clean_nat returns 0 (tolerates incompatible v6 NAT)" 0 "$rc"
check "P1-12a v4 owned rule still cleaned when v6 is nft-incompatible" test -z "$(grep 'A-Box-HY2-HOP' "$FW_MOCK_DIR/v4nat.txt" 2>/dev/null)"
unset MOCK_V6_S_FAIL MOCK_V6_S_ERR
export MOCK_V6_S_FAIL=1 MOCK_V6_S_ERR="table 'nat' does not exist"
clean_nat_rules; rc=$?
check_rc "P1-12a-control clean_nat returns 0 when v6 NAT genuinely absent" 0 "$rc"
unset MOCK_V6_S_FAIL MOCK_V6_S_ERR

echo "=== P1-12b: missing ip6tables + objective IPv6 must fail, not skip v6 NAT ==="
fw_mock_init
mv "$BIN/ip6tables" "$BIN/ip6tables.off"
OLD_PATH="$PATH"; PATH="$BIN:/usr/bin:/bin"; hash -r
export HAS_IPV6=0 HOST_V6=1
clean_nat_rules; rc=$?
check_rc "P1-12b clean_nat returns 1 (objective IPv6, binary missing)" 1 "$rc"
export HOST_V6=0
clean_nat_rules; rc=$?
check_rc "P1-12b-control clean_nat returns 0 (objectively no IPv6)" 0 "$rc"
PATH="$OLD_PATH"
mv "$BIN/ip6tables.off" "$BIN/ip6tables"; hash -r
unset HAS_IPV6 HOST_V6

report
[[ "$FAIL" == 0 ]]
