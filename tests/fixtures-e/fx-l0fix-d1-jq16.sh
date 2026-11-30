#!/usr/bin/env bash
# L0FIX D1: the merged-config port-collision gate must work on jq 1.5/1.6,
# not only jq 1.7+. L0 (tip efcbc5b) failed 9 systems because the embedded
# jq program declared `def _abox_netlist($def):` -- jq 1.5/1.6 lex `$def`
# as the `def` keyword, so the program never compiles and the gate refuses
# every input (fail-closed, with assert_bad dup cases passing vacuously).
# This fixture: (1) runs the real gate accept/refuse matrix under the
# system jq, (2) statically scans src/ for any jq def parameter named
# after a jq keyword ($def, $if, $then, ...), which jq 1.5/1.6 reject.
# Fixture-first: on unmodified efcbc5b code the static scan finds $def.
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
failures=0
expect_refuse() { # $1=file $2=core $3=label
    if check_merged_inbounds_no_port_conflict "$1" "$2" 2>"$TMP/err.txt"; then
        fx_fail "$3: expected REFUSAL, got accept"; failures=$((failures + 1))
    else
        fx_pass "$3: refused ($(head -c 160 "$TMP/err.txt" | tr '\n' ' '))"
    fi
}
expect_accept() { # $1=file $2=core $3=label
    if check_merged_inbounds_no_port_conflict "$1" "$2" 2>"$TMP/err.txt"; then
        fx_pass "$3: accepted"
    else
        fx_fail "$3: expected ACCEPT, got refusal: $(cat "$TMP/err.txt" | tr '\n' ' ')"; failures=$((failures + 1))
    fi
}
w() { printf '%s' "$2" > "$TMP/$1"; }

# --- Accept cases: these are the L0 failures (jq 1.6 refused all three). ---
w xray-ok.json '{"inbounds":[{"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},{"tag":"trojan-landing","protocol":"trojan","port":8444,"listen":"::","streamSettings":{"network":"tcp"}}]}'
expect_accept "$TMP/xray-ok.json" xray 'D1 xray-ok accepted'
w xray-tcp-udp.json '{"inbounds":[{"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},{"tag":"hy2like","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"quic"}}]}'
expect_accept "$TMP/xray-tcp-udp.json" xray 'D1 xray TCP/443 + UDP/443 accepted'
w sb-ok.json '{"inbounds":[{"tag":"vision","type":"vless","listen":"::","listen_port":443},{"tag":"hy2","type":"hysteria2","listen":"::","listen_port":443},{"tag":"trojan-landing","type":"trojan","listen":"::","listen_port":8444}]}'
expect_accept "$TMP/sb-ok.json" sing-box 'D1 sing-box ok accepted'
# --- Refuse cases: must refuse for a REAL collision, not a compile error. ---
w xray-dup.json '{"inbounds":[{"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},{"tag":"trojan-landing","protocol":"trojan","port":443,"listen":"::","streamSettings":{"network":"tcp"}}]}'
expect_refuse "$TMP/xray-dup.json" xray 'D1 xray dup refused'
w xray-loopback.json '{"inbounds":[{"tag":"api","protocol":"dokodemo-door","port":10085,"listen":"127.0.0.1"},{"tag":"trojan-landing","protocol":"trojan","port":10085,"listen":"0.0.0.0","streamSettings":{"network":"tcp"}}]}'
expect_refuse "$TMP/xray-loopback.json" xray 'D1 xray loopback dup refused'
w sb-dup.json '{"inbounds":[{"tag":"vision","type":"vless","listen":"::","listen_port":443},{"tag":"trojan-landing","type":"trojan","listen":"::","listen_port":443}]}'
expect_refuse "$TMP/sb-dup.json" sing-box 'D1 sing-box dup refused'

# --- Static scan: no jq def parameter named after a jq keyword. ---
# jq 1.5/1.6 reject `$def` (and any other keyword) as a def parameter;
# jq 1.7 accepts it, so only a source scan guards the old versions.
SRC_DIR="$(cd "$(dirname "$0")/../../src" && pwd)"
_kw='def|if|then|elif|else|end|as|try|catch|import|include|module|modulemeta|foreach|reduce|label|break|while|until|recurse|not|and|or|__loc__'
if grep -rEn "def [A-Za-z_][A-Za-z0-9_]*\\([^)]*\\\$($_kw)\\b" "$SRC_DIR" >"$TMP/kw.txt" 2>/dev/null; then
    fx_fail "jq keyword def-parameter found: $(head -c 300 "$TMP/kw.txt" | tr '\n' ' ')"; failures=$((failures + 1))
else
    fx_pass 'no jq def parameter named after a jq keyword'
fi
if grep -rn '\$def\b' "$SRC_DIR" >"$TMP/def.txt" 2>/dev/null; then
    fx_fail "\$def still present in src: $(head -c 300 "$TMP/def.txt" | tr '\n' ' ')"; failures=$((failures + 1))
else
    fx_pass 'no $def identifier left in src'
fi

if (( failures == 0 )); then printf 'ALL L0FIX-D1 CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
