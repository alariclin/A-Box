#!/bin/bash
# M3-B2 fix verification: Q2-part1 ss-whitelist/snapshot/reorder/records
# P0-8, P0-9, P1-9a/b, P1-10b, P1-16, P1-17a/b. Asserts FIXED behaviour
# (mirror of M3 t16, with expectations inverted).
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness.sh"
export UFW_STATUS=inactive
mv "$BIN/firewall-cmd" "$BIN/firewall-cmd.off"
hash -r
export NFT_RC=0; unset NFT_RULESET_FILE NFT_RULESET
export IPT=iptables IPT6=ip6tables HOST_V6=0

echo "=== P0-8: transient v6 probe failure must abort the snapshot, not record 'no v6' ==="
fw_mock_init
rm -f "$ABOX_FW_STATE"
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT'
fw_rule v6 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL6" -j ACCEPT'
touch "$FW_MOCK_DIR/v6s-fail-once"
_ss_wl_snapshot_rules 443; rc=$?
check_rc "P0-8 snapshot returns 1 on transient v6 probe failure" 1 "$rc"
check "P0-8 snapshot NOT marked taken after transient failure" test "${_SS_WL_SNAP_TAKEN:-0}" == 0
# Control: no failure -> snapshot succeeds with v6 taken.
fw_mock_init
rm -f "$ABOX_FW_STATE"
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT'
fw_rule v6 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL6" -j ACCEPT'
_ss_wl_snapshot_rules 443; rc=$?
check_rc "P0-8-control snapshot returns 0 when v6 probe works" 0 "$rc"
check "P0-8-control v6 taken" test "${_SS_WL_SNAP_V6_TAKEN:-0}" == 1
# Control: genuinely absent v6 binary -> snapshot proceeds, v6 not taken.
fw_mock_init
rm -f "$ABOX_FW_STATE"
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT'
mv "$BIN/ip6tables" "$BIN/ip6tables.off"
OLD_PATH="$PATH"; PATH="$BIN:/usr/bin:/bin"; hash -r
_ss_wl_snapshot_rules 443; rc=$?
PATH="$OLD_PATH"; hash -r
check_rc "P0-8-control2 snapshot returns 0 when v6 binary is genuinely absent" 0 "$rc"
check "P0-8-control2 v6 NOT taken (genuinely absent)" test "${_SS_WL_SNAP_V6_TAKEN:-0}" == 0
mv "$BIN/ip6tables.off" "$BIN/ip6tables"; hash -r

echo "=== P0-9: failed B snapshot must leave A's globals untouched ==="
fw_mock_init
rm -f "$ABOX_FW_STATE"
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT'
fw_rule v6 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL6" -j ACCEPT'
_ss_wl_snapshot_rules 443; arc=$?
check_rc "P0-9 A snapshot returns 0" 0 "$arc"
_A_PORT="$_SS_WL_SNAP_PORT"; _A_V4="$_SS_WL_SNAP_V4"; _A_TAKEN="$_SS_WL_SNAP_TAKEN"
fw_rule v4 '-A INPUT -p tcp --dport 444 -m comment --comment "A-Box-444-tcp-WL" -j ACCEPT'
export MOCK_V4_S_FAIL=1
_ss_wl_snapshot_rules 444; rc=$?
unset MOCK_V4_S_FAIL
check_rc "P0-9 B snapshot returns 1 on v4 query failure" 1 "$rc"
check "P0-9 port label still A (443)" test "$_SS_WL_SNAP_PORT" == "$_A_PORT"
check "P0-9 v4 payload still A's" test "$_SS_WL_SNAP_V4" == "$_A_V4"
check "P0-9 taken flag still A's ($_A_TAKEN)" test "$_SS_WL_SNAP_TAKEN" == "$_A_TAKEN"

echo "=== P1-9a: enforce must fail when the iptables binary is missing ==="
fw_mock_init
export IPT=/nonexistent/iptables IPT6=/nonexistent/ip6tables HOST_V6=0
enforce_ss_whitelist_order 443; rc=$?
check_rc "P1-9a enforce returns 1 with missing binaries" 1 "$rc"
export IPT=iptables IPT6=ip6tables
# Control: binaries present, nothing to reorder -> returns 0.
fw_mock_init
enforce_ss_whitelist_order 443; rc=$?
check_rc "P1-9a-control enforce returns 0 with binaries present" 0 "$rc"

echo "=== P1-9b: reorder must fail on a v6 query error, never excuse it ==="
fw_mock_init
fw_rule v6 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP6" -j DROP'
fw_rule v6 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL6" -j ACCEPT'
export MOCK_V6_S_FAIL=1 HOST_V6=0
reorder_ss_whitelist_rules_one ip6tables 443 tcp WL6 DROP6; rc=$?
unset MOCK_V6_S_FAIL
check_rc "P1-9b reorder returns 1 on v6 query failure" 1 "$rc"

echo "=== P1-10b: rollback must refuse restore when version probes fail ==="
# Q2-1: when the inner rollback fails but the live rules (policy
# excluded) still match the pre-rollback state byte for byte, the
# terminal DROP rule is provably in place, so the ACCEPT policy is
# restored (no default-deny lockout) and the recovery snapshot is
# kept. When the live rules differ, the DROP clamp stays.
snap_list() { ls "${1:-/run}"/A-Box-firewall-recovery.* 2>/dev/null | sort; }
# Snapshot identification (GPT re-review, cleanup race): /run is shared,
# so "first file not in the before-list" may be a concurrent process's
# recovery snapshot -- deleting it would destroy someone else's rollback
# state. A snapshot is only OURS if it is new (not in the before-list),
# its mtime falls inside this fixture's window, AND its content carries
# this fixture's exact mock rules (443 DROP + WL comments). Cleanup
# deletes only when exactly one such candidate exists; zero or several
# (e.g. an identical twin from a concurrent run of this same fixture)
# means ownership is unprovable -- delete nothing, just report. Leaking
# our own snapshot is safe; deleting a foreign one is not. (Dual-
# candidate test: stable-intersection enumeration deleted the foreign
# file in the only-foreign and old-mtime scenarios; this rule never did.)
snap_candidates() { # $1=dir $2=before-list $3=window-start-epoch; print ours, one per line
    local _dir="$1" _before="$2" _start="$3" _f _mt
    for _f in "$_dir"/A-Box-firewall-recovery.*; do
        [[ -e "$_f" ]] || continue
        grep -qxF "$_f" <<< "$_before" && continue
        _mt=$(stat -c %Y -- "$_f" 2>/dev/null) || continue
        (( _mt >= _start )) || continue
        grep -qF '"A-Box-443-tcp-DROP"' -- "$_f" 2>/dev/null || continue
        grep -qF '"A-Box-443-tcp-WL"' -- "$_f" 2>/dev/null || continue
        printf '%s\n' "$_f"
    done
    return 0
}
cleanup_snapshot() { # $1=dir $2=before-list $3=window-start-epoch
    local _cands _n
    _cands=$(snap_candidates "$1" "$2" "$3")
    _n=$(grep -c . <<< "$_cands")
    if [[ "$_n" == 1 ]]; then
        rm -f -- "$_cands"
        echo "snapshot cleanup: deleted uniquely identified own snapshot $_cands"
    else
        echo "snapshot cleanup: $_n candidate(s) match own-snapshot criteria; ownership unprovable, deleting none (candidates: ${_cands:-none})"
    fi
}
# Discrimination self-test on a fake /run (never touches the real one):
# foreign-only must survive, ours+foreign deletes only ours, an identical
# twin deletes neither.
_snap_fake="$T/fake-run"; mkdir -p "$_snap_fake"
_snap_ours_content='*filter
-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP" -j DROP
-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT
COMMIT'
_snap_foreign_content='*filter
-A INPUT -p tcp --dport 8443 -m comment --comment "A-Box-8443-tcp-DROP" -j DROP
COMMIT'
printf '%s\n' "$_snap_foreign_content" > "$_snap_fake/A-Box-firewall-recovery.preexist"
_snap_fb=$(snap_list "$_snap_fake"); _snap_fs=$(date +%s)
printf '%s\n' "$_snap_foreign_content" > "$_snap_fake/A-Box-firewall-recovery.foreign1"
cleanup_snapshot "$_snap_fake" "$_snap_fb" "$_snap_fs" >/dev/null
check "P1-10b/snap-id foreign-only snapshot NOT deleted" test -f "$_snap_fake/A-Box-firewall-recovery.foreign1"
printf '%s\n' "$_snap_ours_content" > "$_snap_fake/A-Box-firewall-recovery.ours1"
cleanup_snapshot "$_snap_fake" "$_snap_fb" "$_snap_fs" >/dev/null
check "P1-10b/snap-id own snapshot deleted when uniquely identified" test ! -e "$_snap_fake/A-Box-firewall-recovery.ours1"
check "P1-10b/snap-id foreign snapshot survives own cleanup" test -f "$_snap_fake/A-Box-firewall-recovery.foreign1"
printf '%s\n' "$_snap_ours_content" > "$_snap_fake/A-Box-firewall-recovery.ours2"
printf '%s\n' "$_snap_ours_content" > "$_snap_fake/A-Box-firewall-recovery.twin2"
cleanup_snapshot "$_snap_fake" "$_snap_fb" "$_snap_fs" >/dev/null
check "P1-10b/snap-id identical twin: neither deleted (ownership unprovable)" test -f "$_snap_fake/A-Box-firewall-recovery.ours2" -a -f "$_snap_fake/A-Box-firewall-recovery.twin2"
unset _snap_fake _snap_ours_content _snap_foreign_content _snap_fb _snap_fs
fw_mock_init
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP" -j DROP'
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT'
export MOCK_VER_FAIL=1 MOCK_RESTORE_HELP_HAS_TEST=1 HOST_V6=0
touch "$FW_MOCK_DIR/v4i-fail-once"
_snap_before=$(snap_list); _snap_start=$(date +%s)
reorder_ss_whitelist_rules_one iptables 443 tcp WL DROP; rc=$?
check_rc "P1-10b reorder returns 1 when first insert fails" 1 "$rc"
no_restore_apply() { ! grep -q 'RESTOREv4.*--noflush' "$FW_MOCK_DIR/calls.log"; }
check "P1-10b restore NOT invoked (version probes failed)" no_restore_apply
order_ok() { [[ "$(grep -o 'A-Box-443-tcp-[A-Z]*' "$FW_MOCK_DIR/v4filter.txt" | tr '\n' ' ')" == "A-Box-443-tcp-DROP A-Box-443-tcp-WL " ]]; }
check "P1-10b chain untouched (still DROP, WL)" order_ok
check_str "P1-10b/Q2-1 policy restored ACCEPT (live rules match pre-rollback, terminal DROP in place)" "$FW_MOCK_DIR/v4filter.txt" '-P INPUT ACCEPT'
_snap_kept=$(snap_candidates /run "$_snap_before" "$_snap_start")
check "P1-10b/Q2-1 recovery snapshot kept after inner failure" test -n "$_snap_kept"
# Fixture cleanup of the snapshot production deliberately kept --
# only if uniquely identifiable as ours (see snap_candidates).
cleanup_snapshot /run "$_snap_before" "$_snap_start"
# Q2-1 counter-case: an external foreign rule appears mid-transaction,
# so at rollback time the live rules differ from the pre-rollback
# state -- the DROP clamp must stay (fail closed) and the snapshot
# must be kept.
fw_mock_init
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP" -j DROP'
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT'
unset MOCK_VER_FAIL
_orig_ipt_do=$(declare -f _iptables_do)
_q21_mutated=0
_iptables_do() {
    local _cmd="$1"; shift
    "$_cmd" "$@"; local _rc=$?
    if (( _rc == 0 && _q21_mutated == 0 )) && [[ "${1:-}" == -I ]]; then
        _q21_mutated=1
        printf '%s\n' '-A INPUT -p tcp --dport 443 -j ACCEPT' >> "$FW_MOCK_DIR/v4filter.txt"
    fi
    return "$_rc"
}
_snap_before=$(snap_list); _snap_start=$(date +%s)
reorder_ss_whitelist_rules_one iptables 443 tcp WL DROP; rc=$?
eval "$_orig_ipt_do"
check_rc "P1-10b/Q2-1-neg reorder returns 1 on mid-transaction foreign change" 1 "$rc"
check "P1-10b/Q2-1-neg external mutation really happened" test "$_q21_mutated" == 1
check_str "P1-10b/Q2-1-neg policy left DROP (live rules differ from pre-rollback)" "$FW_MOCK_DIR/v4filter.txt" '-P INPUT DROP'
_snap_kept=$(snap_candidates /run "$_snap_before" "$_snap_start")
check "P1-10b/Q2-1-neg recovery snapshot kept" test -n "$_snap_kept"
cleanup_snapshot /run "$_snap_before" "$_snap_start"
unset _orig_ipt_do _q21_mutated _snap_before _snap_kept _snap_start
export MOCK_VER_FAIL=1
# Control: probes OK -> rollback runs restore, chain restored.
fw_mock_init
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP" -j DROP'
fw_rule v4 '-A INPUT -p tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT'
unset MOCK_VER_FAIL
touch "$FW_MOCK_DIR/v4i-fail-once"
_snap_before=$(snap_list); _snap_start=$(date +%s)
reorder_ss_whitelist_rules_one iptables 443 tcp WL DROP; rc=$?
check_rc "P1-10b-control reorder returns 1 (insert failed, rollback ran)" 1 "$rc"
check "P1-10b-control restore WAS invoked" grep -q 'RESTOREv4.*--noflush' "$FW_MOCK_DIR/calls.log"
check "P1-10b-control chain restored to original order" order_ok
# Same ownership-safe cleanup: this path also leaves a snapshot in /run.
cleanup_snapshot /run "$_snap_before" "$_snap_start"
unset MOCK_RESTORE_HELP_HAS_TEST _snap_before _snap_start

echo "=== P1-16: loopback-only is NOT usable IPv6 ==="
# Restore the REAL host_has_usable_ipv6 (harness overrides it with HOST_V6).
unset -f host_has_usable_ipv6
source "$REPO_ROOT/src/05-firewall.sh"
ip() { return 1; }
_IF6="$T/if_inet6"
printf '00000000000000000000000000000001 01 80 10 80       lo\n' > "$_IF6"
export ABOX_IF_INET6_FILE="$_IF6"
host_has_usable_ipv6; rc=$?
check_rc "P1-16 loopback-only (::1 on lo) returns 1" 1 "$rc"
: > "$_IF6"
host_has_usable_ipv6; rc=$?
check_rc "P1-16 empty if_inet6 returns 1" 1 "$rc"
printf 'fe8000000000000070dc7cfffe342ffd 02 40 20 80    host0\n' > "$_IF6"
host_has_usable_ipv6; rc=$?
check_rc "P1-16-control link-local on host0 returns 0" 0 "$rc"
printf 'fd8b4f847d3200990000000000000002 02 40 00 80    host0\n' > "$_IF6"
host_has_usable_ipv6; rc=$?
check_rc "P1-16-control global on host0 returns 0" 0 "$rc"
unset ABOX_IF_INET6_FILE; unset -f ip
host_has_usable_ipv6() { [[ "${HOST_V6:-1}" == 1 ]]; }

echo "=== P1-17a: newline-only input is NOT an owned holder ==="
ss_holder_is_abox_owned $'\n'; rc=$?
check_rc "P1-17a newline-only input returns 1" 1 "$rc"
ss_holder_is_abox_owned $'\n\n'; rc=$?
check_rc "P1-17a multiple newlines return 1" 1 "$rc"
ss_holder_is_abox_owned ""; rc=$?
check_rc "P1-17a-control empty input returns 1" 1 "$rc"
ss_holder_is_abox_owned '""'; rc=$?
check_rc "P1-17a-control quoted-empty returns 1" 1 "$rc"
# Positive control: a real pid line owned by managed xray.
readlink() { if [[ "${1:-}" == "/proc/4242/exe" ]]; then printf '%s\n' /usr/local/bin/xray; return 0; fi; command readlink "$@"; }
export MANAGED_PID_xray=4242
ss_holder_is_abox_owned 'tcp 0 0 0.0.0.0:443 users:(("xray",pid=4242,fd=3))'; rc=$?
check_rc "P1-17a-control managed xray pid returns 0" 0 "$rc"
ss_holder_is_abox_owned 'tcp 0 0 0.0.0.0:443 users:(("xray",pid=4243,fd=3))'; rc=$?
check_rc "P1-17a-control unmanaged pid returns 1" 1 "$rc"
unset -f readlink; unset MANAGED_PID_xray

echo "=== P1-17b: sing-box hysteria v1 binds UDP, not TCP ==="
_PF="$T/preserve.json"
printf '%s' '[{"type":"hysteria","listen_port":4443}]' > "$_PF"
export ABOX_PRESERVE_FILE="$_PF"
_preserve_snapshot_binds_port udp 4443; rc=$?
check_rc "P1-17b hysteria v1 binds UDP" 0 "$rc"
_preserve_snapshot_binds_port tcp 4443; rc=$?
check_rc "P1-17b hysteria v1 does NOT bind TCP" 1 "$rc"
printf '%s' '[{"type":"hysteria2","listen_port":4443}]' > "$_PF"
_preserve_snapshot_binds_port udp 4443; rc=$?
check_rc "P1-17b-control hysteria2 binds UDP" 0 "$rc"
printf '%s' '[{"protocol":"hysteria","port":4443}]' > "$_PF"
_preserve_snapshot_binds_port udp 4443; rc=$?
check_rc "P1-17b-control Xray-style protocol hysteria binds UDP" 0 "$rc"
printf '%s' '[{"type":"socks","listen_port":4443,"settings":{"udp":false}}]' > "$_PF"
_preserve_snapshot_binds_port tcp 4443; rc=$?
check_rc "P1-17b-control socks binds TCP" 0 "$rc"
unset ABOX_PRESERVE_FILE

report
[[ "$FAIL" == 0 ]]
