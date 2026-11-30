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
# AP-01 (CI fix): the gate reads live JSONC through jsonc_strip_comments;
# extract the real helper too, or every accept-case fails as cannot-parse.
fx_extract_func "$INSTALL_SH" jsonc_strip_comments "$TMP/strip.sh" || exit 1
cat "$TMP/norm.sh" "$TMP/overlap.sh" "$TMP/check.sh" "$TMP/strip.sh" > "$TMP/fns.sh"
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
expect_overlap4() { # $1=a $2=b $3=a-v6only $4=b-v6only $5=1|0 $6=label
    total=$((total+1))
    if _abox_listen_overlaps "$1" "$2" "$3" "$4"; then _rc=0; else _rc=1; fi
    if [[ "$_rc" == "$5" ]]; then fx_pass "$6: overlaps($1,$2,v6=$3,$4)=$_rc";
    else fx_fail "$6: overlaps($1,$2,v6=$3,$4)=$_rc, expected $5"; failures=$((failures + 1)); fi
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

# --- Q2-3: v6only is a real config signal (xray sockopt.v6only) ---
# Without the flag :: stays a dual-stack wildcard (fail-closed); with
# v6only=true it binds IPv6 only, so it does not overlap an IPv4
# address -- but it still overlaps ::1 and other IPv6 addresses.
w q3.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"::"},{"tag":"b","port":443,"protocol":"vless","listen":"127.0.0.1"}]}'
expect_refuse "$TMP/q3.json" xray 'Q2-3 :: vs 127.0.0.1 still refused without v6only (fail-closed)'
expect_overlap4 '::' '127.0.0.1' 1 0 1 'Q2-3 v6only :: vs 127.0.0.1 no overlap'
expect_overlap4 '::' '::1' 1 0 0 'Q2-3 v6only :: vs ::1 still overlaps'
expect_overlap4 '::' '0.0.0.0' 1 0 1 'Q2-3 v6only :: vs 0.0.0.0 no overlap'
expect_overlap4 '::' '127.0.0.1' 0 1 0 'Q2-3 v6only on the other side only: still overlaps'
w q3-v6.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"::","streamSettings":{"sockopt":{"v6only":true}}},{"tag":"b","port":443,"protocol":"vless","listen":"127.0.0.1"}]}'
expect_accept "$TMP/q3-v6.json" xray 'Q2-3 v6only :: vs IPv4 trojan 443 accepted'
w q3-v6b.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"::","streamSettings":{"sockopt":{"v6only":true}}},{"tag":"b","port":443,"protocol":"vless","listen":"::1"}]}'
expect_refuse "$TMP/q3-v6b.json" xray 'Q2-3 v6only :: vs ::1 refused'
w q3-v6c.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"::","streamSettings":{"sockopt":{"v6only":true}}},{"tag":"b","port":443,"protocol":"vless","listen":"0.0.0.0"}]}'
expect_accept "$TMP/q3-v6c.json" xray 'Q2-3 v6only :: vs 0.0.0.0 accepted'
w q3-v6str.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"::","streamSettings":{"sockopt":{"v6only":"true"}}},{"tag":"b","port":443,"protocol":"vless","listen":"127.0.0.1"}]}'
expect_refuse "$TMP/q3-v6str.json" xray 'Q2-3 v6only as string "true" is not true (strict bool) -- still refused'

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

# --- GPT round-1 arbitration cases (G1-G30; each failed on round-1 code) ---
# G1/G2/G3: numeric-string bounds are enforced (1-65535).
w g1.json '{"inbounds":[{"tag":"a","port":"65536","protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/g1.json" xray '65536' 'G1 string port "65536" refused fail-closed'
w g2.json '{"inbounds":[{"tag":"a","port":"0","protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/g2.json" xray 'invalid port "0"' 'G2 string port "0" refused fail-closed'
w g3.json '{"inbounds":[{"tag":"a","port":"443,65536","protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/g3.json" xray '65536' 'G3 comma member "65536" refused fail-closed'
# G4: comma items are trimmed before parsing.
w g4.json '{"inbounds":[{"tag":"a","port":"443, 8443","protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/g4.json" xray 'G4 comma item with space "443, 8443" vs trojan 8443 refused'
# G5: an array port is invalid, not "cannot parse".
w g5.json '{"inbounds":[{"tag":"a","port":[443],"protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/g5.json" xray 'invalid port' 'G5 array port [443] refused as invalid (not cannot-parse)'
# G6: a sentinel survives an empty net list (domainsocket).
w g6.json '{"inbounds":[{"tag":"a","port":"abc","protocol":"vless","listen":"0.0.0.0","streamSettings":{"network":"domainsocket"}},{"tag":"b","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/g6.json" xray 'abc' 'G6 invalid port on a domainsocket inbound is still refused'
# G7/G8/G9: hex-form mapped IPv6 spellings collapse to IPv4.
expect_norm '::ffff:7f00:1' '127.0.0.1' 'G7 norm ::ffff:7f00:1'
expect_norm '0::ffff:127.0.0.1' '127.0.0.1' 'G8 norm 0::ffff:127.0.0.1'
expect_norm '::ffff:0:0' '0.0.0.0' 'G9 norm ::ffff:0:0'
expect_norm '::127.0.0.1' '0:0:0:0:0:0:7f00:1' 'G9b compatible ::127.0.0.1 stays IPv6 (not mapped)'
w g7.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"127.0.0.1"},{"tag":"b","port":443,"protocol":"vless","listen":"::ffff:7f00:1"}]}'
expect_refuse "$TMP/g7.json" xray 'G7 127.0.0.1 vs ::ffff:7f00:1 refused'
# G10/G11: scoped IPv6 -- same zone overlaps, zone case matters.
w g10.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"fe80::1%eth0"},{"tag":"b","port":443,"protocol":"vless","listen":"fe80:0:0:0:0:0:0:1%eth0"}]}'
expect_refuse "$TMP/g10.json" xray 'G10 fe80::1%eth0 vs expanded same-zone refused'
w g11.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"fe80::1%ETH0"},{"tag":"b","port":443,"protocol":"vless","listen":"fe80::1%eth0"}]}'
expect_accept "$TMP/g11.json" xray 'G11 fe80::1%ETH0 vs fe80::1%eth0 accepted (zones differ)'
# G12: a double :: is malformed and never collapses onto a valid address.
w g12.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"2001::abcd::1"},{"tag":"b","port":443,"protocol":"vless","listen":"2001::1"}]}'
expect_accept "$TMP/g12.json" xray 'G12 2001::abcd::1 vs 2001::1 accepted (malformed, not collapsed)'
# G13: LOCALHOST normalizes after lowercasing.
w g13.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"LOCALHOST"},{"tag":"b","port":443,"protocol":"vless","listen":"127.0.0.1"}]}'
expect_refuse "$TMP/g13.json" xray 'G13 LOCALHOST vs 127.0.0.1 refused'
# G14/G14b: an empty listen is the core default wildcard.
w g14.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":""},{"tag":"b","port":443,"protocol":"vless","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/g14.json" xray 'G14 empty listen "" vs 0.0.0.0 refused'
w g14b.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":""},{"tag":"b","port":443,"protocol":"vless","listen":"127.0.0.1"}]}'
expect_refuse "$TMP/g14b.json" xray 'G14b empty listen "" vs 127.0.0.1 refused'
# G18/G19: xray settings.network accepts a list.
w g18.json '{"inbounds":[{"tag":"ss","port":8443,"protocol":"shadowsocks","listen":"0.0.0.0","settings":{"network":["udp"]}},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_accept "$TMP/g18.json" xray 'G18 SS network ["udp"] + trojan TCP 8443 accepted'
w g19.json '{"inbounds":[{"tag":"door","port":8443,"protocol":"dokodemo-door","listen":"0.0.0.0","settings":{"network":["udp"],"address":"127.0.0.1","port":80}},{"tag":"mkcp","port":8443,"protocol":"vless","listen":"0.0.0.0","streamSettings":{"network":"kcp"}}]}'
expect_refuse "$TMP/g19.json" xray 'G19 dokodemo-door network ["udp"] + mKCP udp 8443 refused'
# G20/G21: dokodemo-door workers map through the stream transport.
w g20.json '{"inbounds":[{"tag":"door","port":8443,"protocol":"dokodemo-door","listen":"0.0.0.0","settings":{"network":"tcp","address":"127.0.0.1","port":80},"streamSettings":{"network":"kcp"}},{"tag":"mkcp","port":8443,"protocol":"vless","listen":"0.0.0.0","streamSettings":{"network":"kcp"}}]}'
expect_refuse "$TMP/g20.json" xray 'G20 dokodemo-door tcp-worker + kcp stream + mKCP udp 8443 refused'
w g20b.json '{"inbounds":[{"tag":"door","port":8443,"protocol":"dokodemo-door","listen":"0.0.0.0","settings":{"network":"tcp","address":"127.0.0.1","port":80},"streamSettings":{"network":"kcp"}},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_accept "$TMP/g20b.json" xray 'G20b dokodemo-door tcp-worker + kcp stream vs trojan TCP 8443 accepted'
w g21.json '{"inbounds":[{"tag":"door","port":8443,"protocol":"dokodemo-door","listen":"0.0.0.0","settings":{"network":"tcp","address":"127.0.0.1","port":80},"streamSettings":{"network":"domainsocket"}},{"tag":"trojan","port":8443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_accept "$TMP/g21.json" xray 'G21 dokodemo-door tcp-worker + domainsocket stream opens no IP socket -- accepted'
# G22: sing-box direct with an empty network list is tcp+udp.
w g22.json '{"inbounds":[{"tag":"direct","type":"direct","listen":"0.0.0.0","listen_port":8443,"network":[]},{"tag":"hy2","type":"hysteria2","listen":"0.0.0.0","listen_port":8443}]}'
expect_refuse "$TMP/g22.json" sing-box 'G22 sing-box direct network [] + hy2 8443 refused'
# G23/G24: Q2-8 framing -- a U+001F tag cannot shift fields; empty tags participate.
w g23.json '{"inbounds":[{"tag":"old\u001fvision","port":443,"protocol":"vless","listen":"0.0.0.0"},{"tag":"trojan","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/g23.json" xray 'G23 tag with U+001F + trojan 443 refused'
w g24.json '{"inbounds":[{"tag":"","port":443,"protocol":"vless","listen":"0.0.0.0"},{"tag":"","port":443,"protocol":"vless","listen":"0.0.0.0"}]}'
expect_refuse "$TMP/g24.json" xray 'G24 two empty-tag inbounds on 443 refused'
# G26: an unexported shell variable does not resolve env:.
Q2_PORT_LOCAL=443
w g26.json '{"inbounds":[{"tag":"a","port":"env:Q2_PORT_LOCAL","protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/g26.json" xray 'Q2_PORT_LOCAL' 'G26 env:Q2_PORT_LOCAL unexported -- refused fail-closed naming the var'
unset Q2_PORT_LOCAL
# G27: sing-box listen_port must be a JSON number; a string is invalid.
w g27.json '{"inbounds":[{"tag":"a","type":"vless","listen":"0.0.0.0","listen_port":"8443"},{"tag":"b","type":"trojan","listen":"0.0.0.0","listen_port":8443}]}'
expect_refuse_match "$TMP/g27.json" sing-box '8443' 'G27 sing-box string listen_port "8443" refused fail-closed'
# G28/G28b: the range cap counts ports (max 1024).
w g28.json '{"inbounds":[{"tag":"a","port":"1-1025","protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/g28.json" xray '1-1025' 'G28 range "1-1025" (1025 ports) refused fail-closed'
w g28b.json '{"inbounds":[{"tag":"a","port":"1-1024","protocol":"vless","listen":"0.0.0.0"},{"tag":"b","port":2000,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_accept "$TMP/g28b.json" xray 'G28b range "1-1024" (1024 ports) vs trojan 2000 accepted'
# G29: malformed non-object .settings falls back to defaults, not "cannot parse".
w g29.json '{"inbounds":[{"tag":"a","port":443,"protocol":"vless","listen":"0.0.0.0","settings":"x"},{"tag":"b","port":443,"protocol":"trojan","listen":"0.0.0.0"}]}'
expect_refuse_match "$TMP/g29.json" xray 'Port conflict' 'G29 non-object .settings still yields a real conflict (not cannot-parse)'
# G30: the caller has a generic validation-failed fallback when no pair was recorded.
total=$((total+1))
if grep -q 'failed validation (see the diagnostic above)' "$INSTALL_SH"; then
    fx_pass 'G30 caller die has a generic validation-failed fallback'
else
    fx_fail 'G30 caller die lacks the generic validation-failed fallback'; failures=$((failures + 1))
fi
# No gate temp files are left behind after the calls above.
total=$((total+1))
if ls "${TMPDIR:-/tmp}"/abox-gate-rows.* >/dev/null 2>&1; then
    fx_fail "gate temp files left behind: $(ls "${TMPDIR:-/tmp}"/abox-gate-rows.* 2>/dev/null | tr '\n' ' ')"; failures=$((failures + 1))
else
    fx_pass 'no abox-gate-rows.* temp files left behind'
fi

if (( failures == 0 )); then fx_pass "Q2 gate fixes ($total cases)"; exit 0; fi
printf '%s of %s assertion(s) FAILED\n' "$failures" "$total" >&2
exit 1
