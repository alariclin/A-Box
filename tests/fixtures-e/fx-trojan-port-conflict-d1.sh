#!/usr/bin/env bash
# D1 (fix-226-d1): merged-config port-collision gate.
# The Trojan deploys must refuse to write a merged config in which two
# inbounds share (overlapping listen, transport, port). Runs against
# the built install.sh; extracts the REAL helper functions (never a
# hand copy). Fixture-first: every refuse-case below FAILS on the
# unmodified 68a7004 code (helper absent -> extraction fails).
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
# The helper calls _abox_listen_overlaps, which calls _abox_addr_norm;
# keep all four in one file.
cat "$TMP/norm.sh" "$TMP/overlap.sh" "$TMP/check.sh" "$TMP/strip.sh" > "$TMP/fns.sh"
# Stub surroundings used by the extracted code (none call msg/die, but
# keep the standard stubs so sourcing matches other fixtures).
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

# --- Xray: D1 core case (S1 live shape: vision ::/tcp/443) ---
w xray-dup.json '{"inbounds":[
 {"tag":"api","protocol":"dokodemo-door","port":10085,"listen":"127.0.0.1"},
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"ss","protocol":"shadowsocks","port":8443,"listen":"::","settings":{"network":"tcp,udp"}},
 {"tag":"socks5-landing","protocol":"socks","port":1080,"listen":"::"},
 {"tag":"trojan-landing","protocol":"trojan","port":443,"listen":"::","streamSettings":{"network":"tcp"}}]}'
expect_refuse "$TMP/xray-dup.json" xray 'D1 xray: vision ::/tcp/443 + trojan-landing ::/tcp/443 refused'
# Same file with trojan on 8444: no collision.
w xray-ok.json '{"inbounds":[
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"trojan-landing","protocol":"trojan","port":8444,"listen":"::","streamSettings":{"network":"tcp"}}]}'
expect_accept "$TMP/xray-ok.json" xray 'D1 xray: trojan 8444 alongside vision 443 accepted'
# TCP/443 + UDP/443 must NOT be flagged (independent port spaces).
w xray-tcp-udp.json '{"inbounds":[
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"hy2like","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"quic"}}]}'
expect_accept "$TMP/xray-tcp-udp.json" xray 'D1 xray: TCP/443 + UDP(quic)/443 accepted'
# 127.0.0.1 vs 0.0.0.0 on the same TCP port DO collide (wildcard covers loopback).
w xray-loopback.json '{"inbounds":[
 {"tag":"api","protocol":"dokodemo-door","port":10085,"listen":"127.0.0.1"},
 {"tag":"trojan-landing","protocol":"trojan","port":10085,"listen":"0.0.0.0","streamSettings":{"network":"tcp"}}]}'
expect_refuse "$TMP/xray-loopback.json" xray 'D1 xray: 127.0.0.1:10085/tcp vs 0.0.0.0:10085/tcp refused'
# Two distinct specific addresses do NOT collide.
w xray-specific.json '{"inbounds":[
 {"tag":"a","protocol":"vless","port":443,"listen":"127.0.0.1","streamSettings":{"network":"tcp"}},
 {"tag":"b","protocol":"trojan","port":443,"listen":"127.0.0.2","streamSettings":{"network":"tcp"}}]}'
expect_accept "$TMP/xray-specific.json" xray 'D1 xray: 127.0.0.1:443 vs 127.0.0.2:443 accepted'
# :: (dual-stack wildcard) vs a specific IPv4 address collides.
w xray-v6wild.json '{"inbounds":[
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"trojan-landing","protocol":"trojan","port":443,"listen":"127.0.0.1","streamSettings":{"network":"tcp"}}]}'
expect_refuse "$TMP/xray-v6wild.json" xray 'D1 xray: :::443/tcp vs 127.0.0.1:443/tcp refused'
# Redeploy of the same tag on the same port (merged file holds only one
# trojan entry after the tag replace) must NOT self-flag.
w xray-redeploy.json '{"inbounds":[
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"trojan-landing","protocol":"trojan","port":8444,"listen":"::","streamSettings":{"network":"tcp"}}]}'
expect_accept "$TMP/xray-redeploy.json" xray 'D1 xray: single trojan entry (tag-replace redeploy) accepted'
# Shadowsocks serves tcp+udp on its port: trojan TCP on the ss port collides.
w xray-ss.json '{"inbounds":[
 {"tag":"ss","protocol":"shadowsocks","port":8443,"listen":"::","settings":{"network":"tcp,udp"}},
 {"tag":"trojan-landing","protocol":"trojan","port":8443,"listen":"::","streamSettings":{"network":"tcp"}}]}'
expect_refuse "$TMP/xray-ss.json" xray 'D1 xray: ss tcp,udp/8443 vs trojan tcp/8443 refused'
# Inbounds without a numeric port are skipped, not fatal.
w xray-noport.json '{"inbounds":[
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"odd","protocol":"vless","listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"trojan-landing","protocol":"trojan","port":8444,"listen":"::","streamSettings":{"network":"tcp"}}]}'
expect_accept "$TMP/xray-noport.json" xray 'D1 xray: portless inbound skipped, trojan 8444 accepted'

# --- sing-box: same gate, listen_port shape ---
w sb-dup.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"hy2","type":"hysteria2","listen":"::","listen_port":443},
 {"tag":"ss","type":"shadowsocks","listen":"::","listen_port":8443},
 {"tag":"trojan-landing","type":"trojan","listen":"::","listen_port":443}]}'
expect_refuse "$TMP/sb-dup.json" sing-box 'D1 sing-box: vision tcp/443 + trojan tcp/443 refused (hy2 udp/443 untouched by the verdict)'
w sb-ok.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"hy2","type":"hysteria2","listen":"::","listen_port":443},
 {"tag":"trojan-landing","type":"trojan","listen":"::","listen_port":8444}]}'
expect_accept "$TMP/sb-ok.json" sing-box 'D1 sing-box: trojan 8444 + hy2 udp/443 accepted'
# Missing listen defaults to the :: wildcard: vision without listen still
# collides with an explicit :: trojan on the same TCP port.
w sb-nolisten.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen_port":443},
 {"tag":"trojan-landing","type":"trojan","listen":"::","listen_port":443}]}'
expect_refuse "$TMP/sb-nolisten.json" sing-box 'D1 sing-box: missing listen (= ::) vision vs :: trojan 443 refused'
# sing-box shadowsocks (tcp+udp) vs trojan TCP on the same port.
w sb-ss.json '{"inbounds":[
 {"tag":"ss","type":"shadowsocks","listen":"::","listen_port":8443},
 {"tag":"trojan-landing","type":"trojan","listen":"::","listen_port":8443}]}'
expect_refuse "$TMP/sb-ss.json" sing-box 'D1 sing-box: ss 8443 vs trojan tcp/8443 refused'
# Explicit .network list wins: a tcp-only inbound does not collide on UDP.
w sb-net.json '{"inbounds":[
 {"tag":"a","type":"socks","listen":"::","listen_port":1080,"network":"tcp"},
 {"tag":"b","type":"socks","listen":"::","listen_port":1080,"network":"udp"}]}'
expect_accept "$TMP/sb-net.json" sing-box 'D1 sing-box: explicit tcp vs udp on 1080 accepted'

if (( failures == 0 )); then fx_pass 'D1 merged-config port-collision gate'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
