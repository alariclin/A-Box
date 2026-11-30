#!/usr/bin/env bash
# Q2 (finaldef-q2-20261130): D1/Trojan gate normalization fixes.
# Runs against the built install.sh; extracts the REAL helper functions
# (never a hand copy). Fixture-first: every fixed case below FAILS on
# the unmodified 055008b code -- the new _abox_addr_norm helper is
# absent there, so extraction fails outright (pre-fix probe:
# final-defects-20261130/q2/q2-prefix.log, 36 cases, 23 FAILED).
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
fx_extract_func "$INSTALL_SH" _abox_addr_norm "$TMP/norm.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_listen_overlaps "$TMP/overlap.sh" || exit 1
fx_extract_func "$INSTALL_SH" check_merged_inbounds_no_port_conflict "$TMP/check.sh" || exit 1
cat "$TMP/norm.sh" "$TMP/overlap.sh" "$TMP/check.sh" > "$TMP/fns.sh"
fx_msg_stub > "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/fns.sh"
failures=0; total=0
expect_refuse() { # $1=file $2=core $3=label
    total=$((total+1))
    if check_merged_inbounds_no_port_conflict "$1" "$2" 2>"$TMP/err.txt"; then
        fx_fail "$3: expected REFUSAL, got accept"; failures=$((failures + 1))
    else
        fx_pass "$3: refused ($(head -c 200 "$TMP/err.txt" | tr '\n' ' '))"
    fi
}
expect_accept() { # $1=file $2=core $3=label
    total=$((total+1))
    if check_merged_inbounds_no_port_conflict "$1" "$2" 2>"$TMP/err.txt"; then
        fx_pass "$3: accepted"
    else
        fx_fail "$3: expected ACCEPT, got refusal: $(cat "$TMP/err.txt" | tr '\n' ' ')"; failures=$((failures + 1))
    fi
}
expect_refuse_match() { # $1=file $2=core $3=pattern $4=label
    total=$((total+1))
    if check_merged_inbounds_no_port_conflict "$1" "$2" 2>"$TMP/err.txt"; then
        fx_fail "$4: expected REFUSAL, got accept"; failures=$((failures + 1))
    elif grep -qE "$3" "$TMP/err.txt"; then
        fx_pass "$4: refused, stderr matches /$3/"
    else
        fx_fail "$4: refused but stderr lacks /$3/: $(cat "$TMP/err.txt" | tr '\n' ' ')"; failures=$((failures + 1))
    fi
}
expect_norm() { # $1=input $2=expected $3=label
    total=$((total+1))
    if [[ "$(_abox_addr_norm "$1")" == "$2" ]]; then
        fx_pass "$3: norm($1)=$2"
    else
        fx_fail "$3: norm($1)=$(_abox_addr_norm "$1"), expected $2"; failures=$((failures + 1))
    fi
}
expect_overlap() { # $1=a $2=b $3=1|0 $4=label
    total=$((total+1))
    if _abox_listen_overlaps "$1" "$2"; then _rc=0; else _rc=1; fi
    if [[ "$_rc" == "$3" ]]; then fx_pass "$4: overlaps($1,$2)=$_rc";
    else fx_fail "$4: overlaps($1,$2)=$_rc, expected $3"; failures=$((failures + 1)); fi
}
w() { printf '%s' "$2" > "$TMP/$1"; }

# --- _abox_addr_norm unit checks (Q2-2) ---
expect_norm '::1' '0:0:0:0:0:0:0:1' 'Q2-2 norm ::1'
expect_norm '0:0:0:0:0:0:0:1' '0:0:0:0:0:0:0:1' 'Q2-2 norm expanded ::1'
expect_norm '::' '0:0:0:0:0:0:0:0' 'Q2-2 norm ::'
expect_norm '::ffff:127.0.0.1' '127.0.0.1' 'Q2-2 norm mapped ::ffff:127.0.0.1'
expect_norm '0:0:0:0:0:ffff:127.0.0.1' '127.0.0.1' 'Q2-2 norm uncompressed mapped'
expect_norm '::FFFF:127.0.0.1' '127.0.0.1' 'Q2-2 norm uppercase mapped'
expect_norm '127.000.0.1' '127.0.0.1' 'Q2-2 norm leading-zero IPv4'
expect_norm 'localhost' '127.0.0.1' 'Q2-2 norm localhost'
expect_norm '2001:DB8::1' '2001:db8:0:0:0:0:0:1' 'Q2-2 norm mixed-case v6'
expect_overlap '::1' '0:0:0:0:0:0:0:1' 0 'Q2-2 overlap ::1 vs expanded'
expect_overlap '127.0.0.1' '::ffff:127.0.0.1' 0 'Q2-2 overlap v4 vs mapped'
expect_overlap '::1' '::2' 1 'Q2-2 no overlap ::1 vs ::2'
expect_overlap '::' '127.0.0.1' 0 'Q2-3 overlap :: vs IPv4 (fail-closed)'

# --- Q2-1: string / range / env / comma ports ---
w q1-str.json '{"inbounds":[{"tag":"vision","port":"443","protocol":"vless","listen":"127.0.0.1"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q1-str.json" xray 'Q2-1 string port "443" vs trojan 443 refused'
w q1-range.json '{"inbounds":[{"tag":"vision","port":"440-445","protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q1-range.json" xray 'Q2-1 range port "440-445" vs trojan 443 refused'
w q1-range-ok.json '{"inbounds":[{"tag":"vision","port":"440-445","protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":446,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_accept "$TMP/q1-range-ok.json" xray 'Q2-1 range "440-445" vs trojan 446 accepted'
export Q2_PORT=443
w q1-env.json '{"inbounds":[{"tag":"vision","port":"env:Q2_PORT","protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q1-env.json" xray 'Q2-1 env:Q2_PORT=443 vs trojan 443 refused'
export Q2_PORT=8443
expect_accept "$TMP/q1-env.json" xray 'Q2-1 env:Q2_PORT=8443 vs trojan 443 accepted'
unset Q2_PORT
expect_refuse_match "$TMP/q1-env.json" xray 'Q2_PORT' 'Q2-1 env:Q2_PORT unset refused fail-closed naming the var'
w q1-comma.json '{"inbounds":[{"tag":"vision","port":"443,8443","protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q1-comma.json" xray 'Q2-1 comma list "443,8443" vs trojan 8443 refused'
w q1-comma-ok.json '{"inbounds":[{"tag":"vision","port":"8443,9443","protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_accept "$TMP/q1-comma-ok.json" xray 'Q2-1 comma list "8443,9443" vs trojan 443 accepted'
w q1-bad.json '{"inbounds":[{"tag":"vision","port":"abc","protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/q1-bad.json" xray 'abc' 'Q2-1 unparsable port "abc" refused fail-closed'
w q1-range-bad.json '{"inbounds":[{"tag":"vision","port":"0-70000","protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/q1-range-bad.json" xray '0-70000' 'Q2-1 out-of-range port "0-70000" refused fail-closed'

# --- Q2-2: address spelling ---
w q2-v6.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"::1"},{"tag":"b","port":443,"protocol":"vless","listen":"0:0:0:0:0:0:0:1"}]}'
expect_refuse "$TMP/q2-v6.json" xray 'Q2-2 ::1 vs 0:0:0:0:0:0:0:1 refused'
w q2-mapped.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":443,"protocol":"vless","listen":"::ffff:127.0.0.1"}]}'
expect_refuse "$TMP/q2-mapped.json" xray 'Q2-2 0.0.0.0 vs ::ffff:127.0.0.1 refused'
w q2-mapped2.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"127.0.0.1"},{"tag":"b","port":443,"protocol":"vless","listen":"::ffff:127.0.0.1"}]}'
expect_refuse "$TMP/q2-mapped2.json" xray 'Q2-2 127.0.0.1 vs ::ffff:127.0.0.1 refused'
w q2-mapped-ok.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"127.0.0.1"},{"tag":"b","port":443,"protocol":"vless","listen":"::ffff:127.0.0.2"}]}'
expect_accept "$TMP/q2-mapped-ok.json" xray 'Q2-2 127.0.0.1 vs ::ffff:127.0.0.2 accepted'
w q2-mapped3.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"127.0.0.1"},{"tag":"b","port":443,"protocol":"vless","listen":"0:0:0:0:0:ffff:127.0.0.1"}]}'
expect_refuse "$TMP/q2-mapped3.json" xray 'Q2-2 127.0.0.1 vs uncompressed 0:0:0:0:0:ffff:127.0.0.1 refused'
w q2-upper.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"127.0.0.1"},{"tag":"b","port":443,"protocol":"vless","listen":"::FFFF:127.0.0.1"}]}'
expect_refuse "$TMP/q2-upper.json" xray 'Q2-2 uppercase ::FFFF:127.0.0.1 vs 127.0.0.1 refused'
w q2-lead0.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"127.0.0.1"},{"tag":"b","port":443,"protocol":"vless","listen":"127.000.0.1"}]}'
expect_refuse "$TMP/q2-lead0.json" xray 'Q2-2 127.0.0.1 vs 127.000.0.1 refused'
w q2-v6distinct.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"::1"},{"tag":"b","port":443,"protocol":"vless","listen":"::2"}]}'
expect_accept "$TMP/q2-v6distinct.json" xray 'Q2-2 ::1 vs ::2 accepted'

# --- Q2-3: kept fail-closed (:: vs IPv4 still refused) ---
w q3.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"::"},{"tag":"b","port":443,"protocol":"vless","listen":"127.0.0.1"}]}'
expect_refuse "$TMP/q3.json" xray 'Q2-3 :: vs 127.0.0.1 still refused (fail-closed kept; Go cores force dual-stack)'

# --- Q2-4: dokodemo-door network ---
w q4-udp.json '{"inbounds":[{"tag":"door","port":8443,"protocol":"dokodemo-door","listen":"0.0.0.0","settings":{"network":"udp","address":"127.0.0.1","port":80}},{"tag":"mkcp","port":8443,"protocol":"vless","listen":"0.0.0.0","streamSettings":{"network":"kcp"}}]}'
expect_refuse "$TMP/q4-udp.json" xray 'Q2-4 dokodemo-door udp + mKCP udp 8443 refused'
w q4-reason.json '{"inbounds":[{"tag":"door","port":8443,"protocol":"dokodemo-door","listen":"0.0.0.0","settings":{"network":"udp","address":"127.0.0.1","port":80}},{"tag":"ss","port":8443,"protocol":"shadowsocks","listen":"0.0.0.0","settings":{"network":"udp"}}]}'
expect_refuse_match "$TMP/q4-reason.json" xray '/udp/' 'Q2-4 dokodemo-UDP + SS-UDP refused for a UDP reason (not invented TCP)'
w q4-tcp-ok.json '{"inbounds":[{"tag":"door","port":8443,"protocol":"dokodemo-door","listen":"0.0.0.0","settings":{"network":"udp","address":"127.0.0.1","port":80}},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_accept "$TMP/q4-tcp-ok.json" xray 'Q2-4 dokodemo-door udp vs trojan TCP 8443 accepted'
w q4-tcp.json '{"inbounds":[{"tag":"door","port":8443,"protocol":"dokodemo-door","listen":"0.0.0.0","settings":{"network":"tcp","address":"127.0.0.1","port":80}},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q4-tcp.json" xray 'Q2-4 dokodemo-door tcp vs trojan TCP 8443 refused'

# --- Q2-5: SS explicit network ---
w q5-udp.json '{"inbounds":[{"tag":"ss","port":8443,"protocol":"shadowsocks","listen":"0.0.0.0","settings":{"network":"udp"}},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_accept "$TMP/q5-udp.json" xray 'Q2-5 SS explicit udp + trojan TCP 8443 accepted'
w q5-tcp.json '{"inbounds":[{"tag":"ss","port":8443,"protocol":"shadowsocks","listen":"0.0.0.0","settings":{"network":"tcp"}},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q5-tcp.json" xray 'Q2-5 SS explicit tcp + trojan TCP 8443 refused'
w q5-both.json '{"inbounds":[{"tag":"ss","port":8443,"protocol":"shadowsocks","listen":"0.0.0.0"},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q5-both.json" xray 'Q2-5 SS no network (tcp+udp default) + trojan TCP 8443 refused'

# --- Q2-6: sing-box direct ---
w q6.json '{"inbounds":[{"tag":"direct","type":"direct","listen":"0.0.0.0","listen_port":8443},{"tag":"hy2","type":"hysteria2","listen":"0.0.0.0","listen_port":8443}]}'
expect_refuse "$TMP/q6.json" sing-box 'Q2-6 sing-box direct (empty network) + hy2 8443 refused'
w q6-tcp.json '{"inbounds":[{"tag":"direct","type":"direct","listen":"0.0.0.0","listen_port":8443,"network":"tcp"},{"tag":"hy2","type":"hysteria2","listen":"0.0.0.0","listen_port":8443}]}'
expect_accept "$TMP/q6-tcp.json" sing-box 'Q2-6 sing-box direct network=tcp + hy2 8443 accepted'
w q6-udp.json '{"inbounds":[{"tag":"direct","type":"direct","listen":"0.0.0.0","listen_port":8443,"network":"udp"},{"tag":"trojan","type":"trojan","listen":"0.0.0.0","listen_port":8443}]}'
expect_accept "$TMP/q6-udp.json" sing-box 'Q2-6 sing-box direct network=udp + trojan TCP 8443 accepted'

# --- Q2-7: sing-box network list ---
w q7.json '{"inbounds":[{"tag":"ss","type":"shadowsocks","listen":"0.0.0.0","listen_port":8443,"network":["tcp","udp"]},{"tag":"trojan","type":"trojan","listen":"0.0.0.0","listen_port":9443}]}'
expect_accept "$TMP/q7.json" sing-box 'Q2-7 sing-box network ["tcp","udp"] vs trojan 9443 accepted (no cannot-parse)'
w q7-ref.json '{"inbounds":[{"tag":"ss","type":"shadowsocks","listen":"0.0.0.0","listen_port":8443,"network":["tcp","udp"]},{"tag":"trojan","type":"trojan","listen":"0.0.0.0","listen_port":8443}]}'
expect_refuse_match "$TMP/q7-ref.json" sing-box 'Port conflict' 'Q2-7 sing-box network ["tcp","udp"] vs trojan 8443 refused as a real conflict'
w q7-udp.json '{"inbounds":[{"tag":"ss","type":"shadowsocks","listen":"0.0.0.0","listen_port":8443,"network":["udp"]},{"tag":"trojan","type":"trojan","listen":"0.0.0.0","listen_port":8443}]}'
expect_accept "$TMP/q7-udp.json" sing-box 'Q2-7 sing-box network ["udp"] vs trojan TCP 8443 accepted'

# --- Q2-8: tag with | (and tab) ---
w q8.json '{"inbounds":[{"tag":"old|vision","port":443,"protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q8.json" xray 'Q2-8 tag old|vision + trojan 443 refused'
w q8-tab.json '{"inbounds":[{"tag":"a\tb","port":443,"protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/q8-tab.json" xray 'Q2-8 tag with tab + trojan 443 refused'
w q8-sb.json '{"inbounds":[{"tag":"old|vision","type":"vless","listen":"0.0.0.0","listen_port":443},{"tag":"trojan","type":"trojan","listen":"0.0.0.0","listen_port":443}]}'
expect_refuse "$TMP/q8-sb.json" sing-box 'Q2-8 sing-box tag old|vision + trojan 443 refused'

# --- Q2-9: retry diagnosis names the true pair ---
w q9.json '{"inbounds":[{"tag":"a","port":9443,"protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":9443,"protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/q9.json" xray '"a".*"b"|"b".*"a"' 'Q2-9 retained pair 9443 refused naming a and b (not trojan)'
total=$((total+1))
if [[ "$_ABOX_GATE_CONFLICT_DESC" == *'"a"'* && "$_ABOX_GATE_CONFLICT_DESC" == *'"b"'* && "$_ABOX_GATE_CONFLICT_DESC" != *trojan* ]]; then
    fx_pass 'Q2-9 _ABOX_GATE_CONFLICT_DESC names a and b, not trojan'
else
    fx_fail "Q2-9 _ABOX_GATE_CONFLICT_DESC wrong: $_ABOX_GATE_CONFLICT_DESC"; failures=$((failures + 1))
fi
total=$((total+1))
if grep -q 'choose a different Trojan port' "$INSTALL_SH"; then
    fx_fail 'Q2-9 caller die text still blames the Trojan port'; failures=$((failures + 1))
elif grep -q 'change the port of one of the conflicting inbounds' "$INSTALL_SH"; then
    fx_pass 'Q2-9 caller die text names the conflicting inbounds instead'
else
    fx_fail 'Q2-9 caller die text has neither wording'; failures=$((failures + 1))
fi
# The desc resets on an accept, so a later caller never reads a stale pair.
expect_accept "$TMP/q1-range-ok.json" xray 'Q2-9 desc reset check: accept runs'
total=$((total+1))
if [[ -z "${_ABOX_GATE_CONFLICT_DESC:-}" ]]; then
    fx_pass 'Q2-9 _ABOX_GATE_CONFLICT_DESC empty after accept'
else
    fx_fail "Q2-9 _ABOX_GATE_CONFLICT_DESC not reset: $_ABOX_GATE_CONFLICT_DESC"; failures=$((failures + 1))
fi

if (( failures == 0 )); then fx_pass "Q2 gate fixes ($total cases)"; exit 0; fi
printf '%s of %s assertion(s) FAILED\n' "$failures" "$total" >&2
exit 1
