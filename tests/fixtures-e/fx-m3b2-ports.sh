#!/bin/bash
# M3-B2 fix verification: Q2-part2 ports findings P1-1..P1-4.
# Asserts FIXED behaviour (mirror of M3 t18, with expectations inverted).
# P1-1: a failed port enumeration must fail closed (check dies, release
#   dies after stopping services) instead of looking like "no ports".
# P1-2: a failed holder awk must fail closed (die), not report free;
#   same for the hop-range port extraction awk.
# P1-3: release_ports must enumerate UDP with `ss -a` (connected UDP
#   sockets still hold the port), like check_selected_ports_free does.
# P1-4: (a) numeric spellings (tcp/0443 == tcp/443) must be treated as
#   the same port by the consumers even if an enumerator returns a
#   non-canonical spelling (the real enumerator already normalizes in
#   add_port_pair, so the real-path case passes pre-fix too -- the
#   stubbed cases guard the consumer hardening); (b) an A-Box-owned
#   holder inside the HY2 hop range must consult the preserve snapshot
#   like the main loop does, not be dropped silently.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness.sh"
export ABOX_DIR="$T/ddr"
mkdir -p "$ABOX_DIR"

abox_owns_service() { return 0; }
service_active_state_value() { printf ''; return 0; }
stop_all_managed_services() { printf 'STOP-CALLED\n' >> "$SPY"; return 0; }
sleep() { return 0; }

# Save the real enumerator so stubbed sections can restore it.
eval "$(declare -f selected_port_pairs | sed '1s/selected_port_pairs/selected_port_pairs_real/')"

echo "=== P1-1: a failed selected_port_pairs must fail closed ==="
selected_port_pairs() { return 1; }
export SS_TCP_OUT='' SS_UDP_OUT=''
( check_selected_ports_free ); rc=$?
check_rc "P1-1 check dies when enumeration fails" 1 "$rc"
: > "$SPY"; rm -f -- "$MSGLOG"; : > "$MSGLOG"
( release_ports ); rc=$?
check_rc "P1-1 release dies when enumeration fails" 1 "$rc"
check "P1-1 services were STOPPED before the failure" grep -q 'STOP-CALLED' "$SPY"
check_not_str "P1-1 release did NOT take the no-ports-selected branch" "$MSGLOG" '尚未选定监听端口'
unset -f selected_port_pairs
eval "$(declare -f selected_port_pairs_real | sed '1s/selected_port_pairs_real/selected_port_pairs/')"

echo "=== P1-1b: a failed filter awk in the enumeration pipeline must fail closed ==="
selected_port_pairs() { printf 'tcp/443\n'; }
export AWK_FAIL_NF=1
( check_selected_ports_free ); rc=$?
check_rc "P1-1b check dies when the pairs filter awk fails" 1 "$rc"
: > "$SPY"; rm -f -- "$MSGLOG"; : > "$MSGLOG"
( release_ports ); rc=$?
check_rc "P1-1b release dies when the pairs filter awk fails" 1 "$rc"
check_not_str "P1-1b release did NOT take the no-ports-selected branch" "$MSGLOG" '尚未选定监听端口'
unset AWK_FAIL_NF
unset -f selected_port_pairs
eval "$(declare -f selected_port_pairs_real | sed '1s/selected_port_pairs_real/selected_port_pairs/')"

echo "=== P1-2: a failed holder awk must fail closed, not report free ==="
selected_port_pairs() { printf 'tcp/443\n'; }
export SS_TCP_OUT='LISTEN 0 128 127.0.0.1:443 0.0.0.0:*' SS_UDP_OUT=''
export AWK_FAIL_HOLDER=1
( check_selected_ports_free ); rc=$?
check_rc "P1-2 check dies when the holder awk fails" 1 "$rc"
rm -f -- "$MSGLOG"; : > "$MSGLOG"
( release_ports ); rc=$?
check_rc "P1-2 release dies when the holder awk fails" 1 "$rc"
unset AWK_FAIL_HOLDER
echo "--- control: same setup with a working awk dies on the occupant ---"
( check_selected_ports_free ); rc=$?
check_rc "P1-2-control check dies on the foreign occupant (rc 1)" 1 "$rc"
unset -f selected_port_pairs
eval "$(declare -f selected_port_pairs_real | sed '1s/selected_port_pairs_real/selected_port_pairs/')"

echo "=== P1-2b: a failed hop-range extraction awk must fail closed ==="
selected_port_pairs() { printf 'tcp/443\n'; }
export SS_TCP_OUT='' SS_UDP_OUT='UNCONN 0 0 127.0.0.1:40050 0.0.0.0:*'
export HY2_HOP=true HY2_RANGE_START=40000 HY2_RANGE_END=40100 AWK_FAIL_HOP=1
( check_selected_ports_free ); rc=$?
check_rc "P1-2b check dies when the hop extraction awk fails" 1 "$rc"
unset AWK_FAIL_HOP
echo "--- control: working extraction dies on the in-range socket ---"
( check_selected_ports_free ); rc=$?
check_rc "P1-2b-control check dies on the in-range socket (rc 1)" 1 "$rc"
echo "=== G4: a failed hop-range extraction sed must fail closed ==="
# Stub sed to fail only for the hop-range extraction (the only sed -nE
# in this path); everything else delegates to the real sed.
_orig_sed_g4=$(declare -f sed)
sed() {
    if [[ -n "${SED_FAIL_HY2:-}" ]]; then
        for _a in "$@"; do [[ "$_a" == '-nE' ]] && return 2; done
    fi
    command sed "$@"
}
export SED_FAIL_HY2=1
( check_selected_ports_free ) 2>/dev/null; rc=$?
check_rc "G4 check dies when the hop extraction sed fails" 1 "$rc"
unset SED_FAIL_HY2
eval "$_orig_sed_g4"
unset HY2_HOP HY2_RANGE_START HY2_RANGE_END
unset -f selected_port_pairs
eval "$(declare -f selected_port_pairs_real | sed '1s/selected_port_pairs_real/selected_port_pairs/')"

echo "=== P1-3: release must use ss -a for UDP ==="
selected_port_pairs() { printf 'udp/4444\n'; }
export SS_TCP_OUT='' SS_UDP_OUT='ESTAB 0 0 127.0.0.1:4444 192.168.1.1:53' SS_UDP_CONNECTED_ONLY_A=1
rm -f -- "$MSGLOG"; : > "$MSGLOG"; : > "$FW_MOCK_DIR/calls.log"
( release_ports ); rc=$?
check_rc "P1-3 release returns 0 (warning only)" 0 "$rc"
check "P1-3 release warned about the held UDP port" grep -q 'release_ports_old_port_occupied' "$MSGLOG"
check "P1-3 release queried UDP with -a (not -l)" grep -q 'SS:-H -n -a -p -A udp' "$FW_MOCK_DIR/calls.log"
echo "--- control: the preflight (ss -a) DOES see the same socket ---"
( check_selected_ports_free ); rc=$?
check_rc "P1-3-control check dies on the connected UDP socket (rc 1)" 1 "$rc"
unset SS_UDP_CONNECTED_ONLY_A
unset -f selected_port_pairs
eval "$(declare -f selected_port_pairs_real | sed '1s/selected_port_pairs_real/selected_port_pairs/')"

echo "=== P1-4a: numeric spelling tcp/0443 == tcp/443 ==="
echo "--- real path: VLESS_PORT=0443 + XHTTP_PORT=443 is a duplicate ---"
export VLESS_PORT=0443 XHTTP_PORT=443 SS_TCP_OUT='LISTEN 0 128 127.0.0.1:443 0.0.0.0:*' SS_UDP_OUT=''
( check_selected_ports_free ); rc=$?
check_rc "P1-4a-real check dies on the 0443/443 duplicate" 1 "$rc"
unset VLESS_PORT XHTTP_PORT
echo "--- consumer hardening: a non-canonical enumerator spelling ---"
selected_port_pairs() { printf 'tcp/0443\n'; }
( check_selected_ports_free ); rc=$?
check_rc "P1-4a-stub check dies on tcp/0443 with :443 occupied" 1 "$rc"
selected_port_pairs() { printf 'tcp/443\ntcp/0443\n'; }
export SS_TCP_OUT='' SS_UDP_OUT=''
( check_selected_ports_free ); rc=$?
check_rc "P1-4a-dup check dies on tcp/443 + tcp/0443" 1 "$rc"
echo "--- GPT-review G3: a line with more than one slash is not a port pair ---"
_out=$(printf 'tcp/a/b\ntcp/0443\nudp/53\n' | _normalize_port_pairs)
printf '%s\n' "$_out" > "$T/g3-out.txt"
check "G3 tcp/a/b is dropped and tcp/0443 normalizes to tcp/443" test "$_out" = "$(printf 'tcp/443\nudp/53')"
check_not_str "G3 no malformed tcp/a/a/b pair is emitted" "$T/g3-out.txt" 'tcp/a/a/b'
unset -f selected_port_pairs
eval "$(declare -f selected_port_pairs_real | sed '1s/selected_port_pairs_real/selected_port_pairs/')"

echo "=== P1-4b: an owned in-range socket must consult the preserve snapshot ==="
selected_port_pairs() { printf 'tcp/443\n'; }
export SS_TCP_OUT='' SS_UDP_OUT='UNCONN 0 0 127.0.0.1:40050 0.0.0.0:*'
export HY2_HOP=true HY2_RANGE_START=40000 HY2_RANGE_END=40100 ABOX_PRESERVE_STANDALONE=1
printf '%s\n' '[{"type":"hysteria2","listen_port":40050}]' > "$T/preserve.json"
export ABOX_PRESERVE_FILE="$T/preserve.json"
_preserve_snapshot_binds_port udp 40050; rc=$?
check_rc "P1-4b the snapshot DOES report udp 40050 bound" 0 "$rc"
ss_holder_is_abox_owned() { return 0; }
( check_selected_ports_free ) < /dev/null; rc=$?
check_rc "P1-4b check does NOT silently tolerate the owned in-range socket (rc 1)" 1 "$rc"
echo "--- control: a foreign in-range holder dies ---"
ss_holder_is_abox_owned() { return 1; }
( check_selected_ports_free ) < /dev/null; rc=$?
check_rc "P1-4b-control foreign holder dies (rc 1)" 1 "$rc"
echo "--- control: owned holder + snapshot NOT binding the port is tolerated ---"
ss_holder_is_abox_owned() { return 0; }
printf '%s\n' '[{"type":"hysteria2","listen_port":40060}]' > "$T/preserve.json"
( check_selected_ports_free ) < /dev/null; rc=$?
check_rc "P1-4b-control2 owned holder with no binding is tolerated (rc 0)" 0 "$rc"
echo "--- control: preserve mode off + owned holder is tolerated ---"
unset ABOX_PRESERVE_STANDALONE ABOX_PRESERVE_FILE
printf '%s\n' '[{"type":"hysteria2","listen_port":40050}]' > "$T/preserve.json"
export ABOX_PRESERVE_FILE="$T/preserve.json"
( check_selected_ports_free ) < /dev/null; rc=$?
check_rc "P1-4b-control3 owned holder without preserve mode is tolerated (rc 0)" 0 "$rc"
unset HY2_HOP HY2_RANGE_START HY2_RANGE_END ABOX_PRESERVE_FILE
unset -f selected_port_pairs ss_holder_is_abox_owned

report
[[ "$FAIL" == 0 ]]
