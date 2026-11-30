#!/bin/bash
# M3-B2 fix verification: Q2-part1 iptables findings P0-6a/b/c, P0-7a/b,
# P1-1a-h, P1-5a/b, P1-6a/b/c. Asserts FIXED behaviour (mirror of M3 t14,
# with expectations inverted). Backend iptables: ufw inactive,
# firewall-cmd + nft removed from $BIN.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness.sh"
export UFW_STATUS=inactive
mv "$BIN/firewall-cmd" "$BIN/firewall-cmd.off"
hash -r
export NFT_RC=0; unset NFT_RULESET_FILE NFT_RULESET

echo "=== P0-6a: IPT6 naming the v4 binary must fail, not install v4-only ==="
fw_mock_init
export HAS_IPV6=1 IPT=iptables IPT6=iptables
( allowPort 443 tcp ); rc=$?
check_rc "P0-6a allowPort dies on aliased IPT/IPT6" 1 "$rc"
check_not_str "P0-6a NO v4 rule was installed (died before mutating)" "$FW_MOCK_DIR/v4filter.txt" 'A-Box-443-tcp'
check_not_str "P0-6a NO v6 rule was installed" "$FW_MOCK_DIR/v6filter.txt" 'A-Box-443-tcp'
unset HAS_IPV6 IPT IPT6

echo "=== P0-6b: aliased IPT/IPT6 must fail honestly, not report success ==="
fw_mock_init
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT'
mv "$BIN/ip6tables" "$BIN/ip6tables.off"
OLD_PATH="$PATH"; PATH="$BIN:/usr/bin:/bin"; hash -r
export IPT=iptables IPT6=iptables
remove_abox_native_firewall_rule 443 tcp; rc=$?
PATH="$OLD_PATH"; hash -r
check_rc "P0-6b removal returns 1 (misconfigured family mapping)" 1 "$rc"
mv "$BIN/ip6tables.off" "$BIN/ip6tables"; hash -r
unset IPT IPT6

echo "=== P0-6c: ip6tables_usable must not prove v6 with a v4 query ==="
fw_mock_init
export IPT=iptables IPT6=iptables
ip6tables_usable; rc=$?
check_rc "P0-6c ip6tables_usable returns 1 with IPT6 pointing at v4" 1 "$rc"
check_not_str "P0-6c v6 table was never queried" "$FW_MOCK_DIR/calls.log" 'IPTv6:'
unset IPT IPT6
export IPT=iptables IPT6=ip6tables
ip6tables_usable; rc=$?
check_rc "P0-6c-control ip6tables_usable returns 0 with a real v6 tool" 0 "$rc"
unset IPT IPT6

echo "=== P0-7a: v6 query error must fail, never be excused by no address ==="
fw_mock_init
export IPT=iptables IPT6=ip6tables HOST_V6=0 MOCK_V6_S_FAIL=1
remove_abox_native_firewall_rule 443 tcp; rc=$?
check_rc "P0-7a removal returns 1 on v6 query failure" 1 "$rc"
unset IPT IPT6 HOST_V6 MOCK_V6_S_FAIL

echo "=== P0-7b: stale IPT6 path must fail, never skip silently ==="
fw_mock_init
export IPT=iptables IPT6=/nonexistent/ip6tables
remove_abox_native_firewall_rule 443 tcp; rc=$?
check_rc "P0-7b removal returns 1 with a stale v6 path" 1 "$rc"
unset IPT IPT6

echo "=== P1-1: unset IPT/IPT6 must not abort under set -u ==="
firewall_backend() { printf 'iptables\n'; return 0; }
check_no_unbound() { # check_no_unbound <label> <stderr-file> <rc>
    if grep -q 'unbound variable' "$2" 2>/dev/null; then FAIL=$((FAIL+1)); echo "FAIL: $1 (unbound variable, rc=$3)";
    else PASS=$((PASS+1)); echo "PASS: $1 (rc=$3, no unbound variable)"; fi
}
( unset IPT IPT6; SS_PORT=443; remove_ss_open_accept_rules ) 2>"$T/p11a.err"; rc=$?
check_no_unbound "P1-1a remove_ss_open_accept_rules survives unset IPT" "$T/p11a.err" "$rc"
check_rc "P1-1a remove_ss_open_accept_rules returns 0" 0 "$rc"
( unset IPT IPT6; remove_abox_native_firewall_rule 443 tcp ) 2>"$T/p11b.err"; rc=$?
check_no_unbound "P1-1b remove_abox survives unset IPT" "$T/p11b.err" "$rc"
check_rc "P1-1b remove_abox returns 0 (nothing to remove)" 0 "$rc"
export IPT=iptables IPT6=ip6tables
ip6tables_usable; crc=$?
( unset IPT6; ip6tables_usable ) 2>"$T/p11c.err"; rc=$?
check_no_unbound "P1-1c ip6tables_usable survives unset IPT6" "$T/p11c.err" "$rc"
check_rc "P1-1c ip6tables_usable returns 0 via lazy init (control rc=$crc)" 0 "$rc"
_ss_wl_snapshot_rules 443; crc=$?
( unset IPT IPT6; _ss_wl_snapshot_rules 443 ) 2>"$T/p11d.err"; rc=$?
check_no_unbound "P1-1d _ss_wl_snapshot_rules survives unset IPT" "$T/p11d.err" "$rc"
check_rc "P1-1d snapshot returns 0 (control rc=$crc)" 0 "$rc"
clean_nat_rules; crc=$?
( unset IPT IPT6; clean_nat_rules ) 2>"$T/p11e.err"; rc=$?
check_no_unbound "P1-1e clean_nat_rules survives unset IPT" "$T/p11e.err" "$rc"
check_rc "P1-1e clean_nat_rules returns 0 (control rc=$crc)" 0 "$rc"
unset IPT IPT6
export HOST_V6=0 IPT=iptables IPT6=ip6tables
( SS_PORT=443; enforce_ss_whitelist_order 443 ) 2>/dev/null; crc=$?
( unset IPT IPT6; SS_PORT=443; enforce_ss_whitelist_order 443 ) 2>"$T/p11f.err"; rc=$?
check_no_unbound "P1-1f enforce survives unset IPT" "$T/p11f.err" "$rc"
check_rc "P1-1f enforce rc matches control (control rc=$crc)" "$crc" "$rc"
unset HOST_V6 IPT IPT6
( unset IPT IPT6; _SS_WL_SNAP_TAKEN=1 _SS_WL_SNAP_PORT=443 _SS_WL_SNAP_V4='' _SS_WL_SNAP_V6_TAKEN=0; _ss_wl_rollback_to_snapshot ) 2>"$T/p11g.err"; rc=$?
check_no_unbound "P1-1g _ss_wl_rollback survives unset IPT" "$T/p11g.err" "$rc"
export IPT=iptables IPT6=ip6tables
clean_input_rules; crc=$?
( unset IPT IPT6; clean_input_rules ) 2>"$T/p11h.err"; rc=$?
check_no_unbound "P1-1h clean_input_rules survives unset IPT" "$T/p11h.err" "$rc"
check_rc "P1-1h clean_input_rules rc matches control (control rc=$crc)" "$crc" "$rc"
unset IPT IPT6
unset -f firewall_backend
# Restore the real firewall_backend (the P1-1 override above removed it),
# as t14 does; re-apply the post-source overrides wiped by the re-source.
source "$REPO_ROOT/src/05-firewall.sh"
host_has_usable_ipv6() { [[ "${HOST_V6:-1}" == 1 ]]; }
hy2_http01_port_still_needed() { [[ "${HY2_HTTP01_NEEDED:-0}" == 1 ]]; }

echo "=== P1-5a: v6 failure after the v4 insert must roll the v4 rule back ==="
fw_mock_init
export HAS_IPV6=1 IPT=iptables IPT6=ip6tables
export MOCK_V6_S_FAIL_AT=2   # first v6 -S ok, second fails
( allowPort 443 tcp ); rc=$?
check_rc "P1-5a allowPort dies on the second v6 query" 1 "$rc"
check_not_str "P1-5a the new v4 ACCEPT is GONE (rolled back)" "$FW_MOCK_DIR/v4filter.txt" 'A-Box-443-tcp'
unset HAS_IPV6 IPT IPT6 MOCK_V6_S_FAIL_AT

echo "=== P1-5b: a no-op insert must not pass ==="
fw_mock_init
export HAS_IPV6=1 IPT=iptables IPT6=ip6tables MOCK_V4_I_NOOP=1
( allowPort 443 tcp ); rc=$?
check_rc "P1-5b allowPort dies when the v4 insert installs nothing" 1 "$rc"
check_not_str "P1-5b NO v4 rule was installed" "$FW_MOCK_DIR/v4filter.txt" 'A-Box-443-tcp'
unset HAS_IPV6 IPT IPT6 MOCK_V4_I_NOOP

echo "=== P1-6a: indeterminate ufw status is unknown (rc 2), not inactive ==="
export UFW_STATUS=indeterminate UFW_STATUS_RC=0
ufw_is_active; rc=$?
check_rc "P1-6a indeterminate status returns 2" 2 "$rc"
echo "=== P1-6b: failed ufw status is unknown (rc 2) even with active text ==="
export UFW_STATUS=active UFW_STATUS_RC=1
ufw_is_active; rc=$?
check_rc "P1-6b failed status with active text returns 2" 2 "$rc"
export UFW_STATUS=active UFW_STATUS_RC=0
ufw_is_active; rc=$?
check_rc "P1-6b-control active status with rc 0 returns 0" 0 "$rc"
export UFW_STATUS=inactive UFW_STATUS_RC=0
ufw_is_active; rc=$?
check_rc "P1-6b-control inactive status returns 1" 1 "$rc"
unset UFW_STATUS UFW_STATUS_RC

echo "=== P1-6c: failed --get-default-zone must fail, not yield its output ==="
mv "$BIN/firewall-cmd.off" "$BIN/firewall-cmd"; hash -r
export FW_DEFAULT_ZONE=public FW_ZONE_RC=1
out=$(firewalld_zone_for_abox); rc=$?
check_rc "P1-6c zone helper returns 1 on failed query" 1 "$rc"
check "P1-6c zone helper prints nothing on failure" test -z "$out"
export FW_ZONE_RC=0
out=$(firewalld_zone_for_abox); rc=$?
check_rc "P1-6c-control zone helper returns 0 on success" 0 "$rc"
check "P1-6c-control zone helper yields public" test "$out" = public
unset FW_DEFAULT_ZONE FW_ZONE_RC

report
[[ "$FAIL" == 0 ]]
