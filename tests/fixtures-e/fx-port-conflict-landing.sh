#!/usr/bin/env bash
# D1 gate extension (finaldef-gate): the merged-config port-collision gate
# must also guard the six independent deploy paths (plus the xray
# socks5 hot-add helper, the same path's second merged-write site).
# Runs against the built install.sh; extracts the REAL functions (never
# a hand copy). Fixture-first: every order assertion below FAILS on the
# unmodified 055008b code (no gate call in these functions).
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
fx_extract_func "$INSTALL_SH" _abox_listen_overlaps "$TMP/overlap.sh" || exit 1
fx_extract_func "$INSTALL_SH" check_merged_inbounds_no_port_conflict "$TMP/check.sh" || exit 1
# AP-01 (CI fix): the gate reads live JSONC through jsonc_strip_comments;
# extract the real helper too, or every accept-case fails as cannot-parse.
fx_extract_func "$INSTALL_SH" jsonc_strip_comments "$TMP/strip.sh" || exit 1
# The helper calls _abox_listen_overlaps; keep both in one file.
cat "$TMP/overlap.sh" "$TMP/check.sh" "$TMP/strip.sh" > "$TMP/fns.sh"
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
expect_ordered() { # $1=func $2=before $3=after $4=label
    local f="$1" before="$2" after="$3" label="$4" bf af
    fx_extract_func "$INSTALL_SH" "$f" "$TMP/fn.sh" || { fx_fail "$label: extract $f"; failures=$((failures + 1)); return; }
    bf=$(grep -nF "$before" "$TMP/fn.sh" | head -1 | cut -d: -f1)
    af=$(grep -nF "$after" "$TMP/fn.sh" | head -1 | cut -d: -f1)
    if [[ -n "$bf" && -n "$af" && "$bf" -lt "$af" ]]; then
        fx_pass "$label: line $bf before line $af"
    else
        fx_fail "$label: order wrong/missing (before=$bf after=$af)"; failures=$((failures + 1))
    fi
}
w() { printf '%s' "$2" > "$TMP/$1"; }

# --- A. call-site order: gate after the loopback guard, before check/run-test ---
expect_ordered deploy_singbox_socks5_landing 'singbox_apply_loopback_guard "$tmp_cfg"' 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'landing sb-socks5: loopback guard before gate'
expect_ordered deploy_singbox_socks5_landing 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' 'landing sb-socks5: gate before sing-box check'
expect_ordered deploy_singbox_tuic 'singbox_apply_loopback_guard "$tmp_cfg"' 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'landing tuic: loopback guard before gate'
expect_ordered deploy_singbox_tuic 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' 'landing tuic: gate before sing-box check'
expect_ordered deploy_singbox_snell 'singbox_apply_loopback_guard "$tmp_cfg"' 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'landing snell: loopback guard before gate'
expect_ordered deploy_singbox_snell 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' 'landing snell: gate before sing-box check'
expect_ordered deploy_singbox_anytls 'singbox_apply_loopback_guard "$tmp_cfg"' 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'landing anytls: loopback guard before gate'
expect_ordered deploy_singbox_anytls 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' 'landing anytls: gate before sing-box check'
expect_ordered deploy_singbox_shadowtls 'singbox_apply_loopback_guard "$tmp_cfg"' 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'landing shadowtls: loopback guard before gate'
expect_ordered deploy_singbox_shadowtls 'check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box' 'sing-box check -c "$tmp_cfg"' 'landing shadowtls: gate before sing-box check'
expect_ordered deploy_socks5_landing 'xray_apply_loopback_guard "$tmp_cfg"' 'check_merged_inbounds_no_port_conflict "$tmp_cfg" xray' 'landing xray-socks5: loopback guard before gate'
expect_ordered deploy_socks5_landing 'check_merged_inbounds_no_port_conflict "$tmp_cfg" xray' 'xray run -test -config "$tmp_cfg"' 'landing xray-socks5: gate before run -test'
expect_ordered xray_hot_add_inbound 'xray_apply_loopback_guard "$tmp"' 'check_merged_inbounds_no_port_conflict "$tmp" xray' 'landing xray-hot-add: loopback guard before gate'
expect_ordered xray_hot_add_inbound 'check_merged_inbounds_no_port_conflict "$tmp" xray' 'xray run -test -config "$tmp"' 'landing xray-hot-add: gate before run -test'

# --- B. merged-config behaviour per path (gate function level) ---
# xray socks5: live vision ::/tcp/443 + socks5-landing ::/tcp/443.
w xray-socks5-dup.json '{"inbounds":[
 {"tag":"api","protocol":"dokodemo-door","port":10085,"listen":"127.0.0.1"},
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"socks5-landing","protocol":"socks","port":443,"listen":"::","settings":{"auth":"password","accounts":[{"user":"main","pass":"dummy"}],"udp":true,"ip":"::"}}]}'
expect_refuse "$TMP/xray-socks5-dup.json" xray 'landing xray-socks5: vision ::/tcp/443 + socks5-landing ::/tcp/443 refused'
w xray-socks5-ok.json '{"inbounds":[
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"socks5-landing","protocol":"socks","port":8444,"listen":"::","settings":{"auth":"password","accounts":[{"user":"main","pass":"dummy"}],"udp":true,"ip":"::"}}]}'
expect_accept "$TMP/xray-socks5-ok.json" xray 'landing xray-socks5: socks5-landing 8444 alongside vision 443 accepted'
# Fresh-tag (hot-add) shape: same collision, no pre-existing socks5 entry.
w xray-hotadd-dup.json '{"inbounds":[
 {"tag":"vision","protocol":"vless","port":443,"listen":"::","streamSettings":{"network":"tcp"}},
 {"tag":"socks5-landing","protocol":"socks","port":443,"listen":"::","settings":{"auth":"password","accounts":[{"user":"main","pass":"dummy"}],"udp":true,"ip":"::"}}]}'
expect_refuse "$TMP/xray-hotadd-dup.json" xray 'landing xray-hot-add: fresh-tag socks5-landing ::/tcp/443 vs vision refused'
# sing-box socks5 (mixed): vision tcp/443 + mixed tcp/443.
w sb-socks5-dup.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"socks5-landing","type":"mixed","listen":"::","listen_port":443}]}'
expect_refuse "$TMP/sb-socks5-dup.json" sing-box 'landing sb-socks5: vision tcp/443 + mixed tcp/443 refused'
w sb-socks5-ok.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"socks5-landing","type":"mixed","listen":"::","listen_port":8444}]}'
expect_accept "$TMP/sb-socks5-ok.json" sing-box 'landing sb-socks5: mixed 8444 alongside vision 443 accepted'
# TUIC is UDP-only: hy2 udp/443 + tuic udp/443 collides, but vision
# tcp/443 + tuic udp/443 must NOT (independent port spaces).
w tuic-dup.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"hy2","type":"hysteria2","listen":"::","listen_port":443},
 {"tag":"tuic-in","type":"tuic","listen":"::","listen_port":443}]}'
expect_refuse "$TMP/tuic-dup.json" sing-box 'landing tuic: hy2 udp/443 + tuic udp/443 refused'
w tuic-ok.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"hy2","type":"hysteria2","listen":"::","listen_port":443},
 {"tag":"tuic-in","type":"tuic","listen":"::","listen_port":8444}]}'
expect_accept "$TMP/tuic-ok.json" sing-box 'landing tuic: tuic 8444 + hy2 udp/443 accepted'
w tuic-tcp-udp.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"tuic-in","type":"tuic","listen":"::","listen_port":443}]}'
expect_accept "$TMP/tuic-tcp-udp.json" sing-box 'landing tuic: vision tcp/443 + tuic udp/443 accepted'
# Snell (TCP in the gate mapping) vs vision TCP/443.
w snell-dup.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"snell-in","type":"snell","listen":"::","listen_port":443}]}'
expect_refuse "$TMP/snell-dup.json" sing-box 'landing snell: vision tcp/443 + snell tcp/443 refused'
w snell-ok.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"snell-in","type":"snell","listen":"::","listen_port":8444}]}'
expect_accept "$TMP/snell-ok.json" sing-box 'landing snell: snell 8444 alongside vision 443 accepted'
# AnyTLS (TCP) vs vision TCP/443.
w anytls-dup.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"anytls-in","type":"anytls","listen":"::","listen_port":443}]}'
expect_refuse "$TMP/anytls-dup.json" sing-box 'landing anytls: vision tcp/443 + anytls tcp/443 refused'
w anytls-ok.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"anytls-in","type":"anytls","listen":"::","listen_port":8444}]}'
expect_accept "$TMP/anytls-ok.json" sing-box 'landing anytls: anytls 8444 alongside vision 443 accepted'
# ShadowTLS (TCP) vs vision TCP/443; the companion loopback SS detour
# carries no listen_port, so it must never self-flag the gate.
w shadowtls-dup.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"shadowtls-in","type":"shadowtls","listen":"::","listen_port":443},
 {"tag":"shadowtls-ss","type":"shadowsocks","listen":"127.0.0.1","network":"tcp","method":"2022-blake3-aes-128-gcm"}]}'
expect_refuse "$TMP/shadowtls-dup.json" sing-box 'landing shadowtls: vision tcp/443 + shadowtls tcp/443 refused'
w shadowtls-ok.json '{"inbounds":[
 {"tag":"vision","type":"vless","listen":"::","listen_port":443},
 {"tag":"shadowtls-in","type":"shadowtls","listen":"::","listen_port":8444},
 {"tag":"shadowtls-ss","type":"shadowsocks","listen":"127.0.0.1","network":"tcp","method":"2022-blake3-aes-128-gcm"}]}'
expect_accept "$TMP/shadowtls-ok.json" sing-box 'landing shadowtls: shadowtls 8444 + portless loopback detour accepted'

if (( failures == 0 )); then fx_pass 'D1 gate extension: landing-path port-collision gates'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
