#!/usr/bin/env bash
# MENU-PORT d-6 (fix-menu-port-20261128): ANY rebuild defaults each wizard
# port to its LIVE value (valid only), else the recorded .env value, else
# the stock default. The old code only carried ports on the confirmed
# 4-in-1 -> 3-in-1 conversion path (via .env); an ordinary rebuild of the
# same 3-in-1 silently reset a custom SS port (e.g. 3053) to 8443 on one
# Enter (see d6-repro-old-code.log). Chain under test (real extracted
# code, stubbed surroundings only):
#   _rebuild_load_live_port_defaults -> DEF override lines (live-first)
#   -> prompt_ss_port_input / prompt_port_input
#   -> check_selected_ports_free (whole-group conflict gate).
# Regression matrix: live 3053 stays 3053 (live beats stale .env);
# live absent + .env 9000 -> 9000; fresh install -> 8443; live reserved /
# illegal -> 8443 with a fallback warning; duplicate-tag ambiguity ->
# 8443 with a warning; sing-box live ports carried by tag/type; hysteria
# single-port listen carried, hop range -> .env fallback; no carry across
# cores; whole-group dup / foreign-holder conflicts die (never silently
# pass). Runs against the built install.sh (INSTALL_SH, default
# ../../install.sh).
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
MSG_LOG="$TMP/msg.log"
: > "$MSG_LOG"
fx_extract_func "$INSTALL_SH" _rebuild_load_live_port_defaults "$TMP/loader.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_port "$TMP/valid_port.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_decimal_upto "$TMP/valid_decimal.sh" || exit 1
fx_extract_func "$INSTALL_SH" is_reserved_port "$TMP/reserved.sh" || exit 1
fx_extract_func "$INSTALL_SH" prompt_ss_port_input "$TMP/prompt_ss.sh" || exit 1
fx_extract_func "$INSTALL_SH" prompt_port_input "$TMP/prompt_port.sh" || exit 1
fx_extract_func "$INSTALL_SH" check_selected_ports_free "$TMP/check_free.sh" || exit 1
fx_extract_func "$INSTALL_SH" selected_port_pairs "$TMP/pairs.sh" || exit 1
fx_extract_func "$INSTALL_SH" add_port_pair "$TMP/add_pair.sh" || exit 1
fx_extract_func "$INSTALL_SH" ss_holder_is_abox_owned "$TMP/owned.sh" || exit 1
fx_extract_func "$INSTALL_SH" hy2_http01_enabled "$TMP/hy2http.sh" || exit 1
fx_extract_colors "$TMP/colors.sh"
sed -n '/^pre_install_setup() {/,/^}/p' "$INSTALL_SH" | grep 'ABOX_REBUILD_.*DEF_' > "$TMP/def-override.sh"
[[ -s "$TMP/def-override.sh" ]] || { fx_fail 'DEF override lines not found in pre_install_setup'; exit 1; }
[[ "$(wc -l < "$TMP/def-override.sh")" == '4' ]] || { fx_fail 'expected 4 DEF override lines'; exit 1; }
grep -q 'ABOX_LIVE_' "$TMP/def-override.sh" || { fx_fail 'DEF override lines must prefer ABOX_LIVE_ first'; exit 1; }
sed -n '/^pre_install_setup() {/,/^}/p' "$INSTALL_SH" > "$TMP/pre_install_setup.sh"
[[ -s "$TMP/pre_install_setup.sh" ]] || { fx_fail 'pre_install_setup not found'; exit 1; }

# --- stubs (surroundings only; everything asserted is real code) ---
# shellcheck disable=SC1090
source "$TMP/colors.sh"
# shellcheck disable=SC1090
source "$TMP/valid_decimal.sh"
# shellcheck disable=SC1090
source "$TMP/valid_port.sh"
# shellcheck disable=SC1090
source "$TMP/reserved.sh"
# shellcheck disable=SC1090
source "$TMP/loader.sh"
# shellcheck disable=SC1090
source "$TMP/prompt_ss.sh"
# shellcheck disable=SC1090
source "$TMP/prompt_port.sh"
# shellcheck disable=SC1090
source "$TMP/check_free.sh"
# shellcheck disable=SC1090
source "$TMP/pairs.sh"
# shellcheck disable=SC1090
source "$TMP/add_pair.sh"
# shellcheck disable=SC1090
source "$TMP/owned.sh"
# shellcheck disable=SC1090
source "$TMP/hy2http.sh"
XRAY_CFG="$TMP/xray.json"
SB_CFG="$TMP/sb.json"
HY2_CFG="$TMP/hy2.yaml"
FAKE_ENV="$TMP/fake.env"
ABOX_ENV="$FAKE_ENV"
msg() { printf '%s\n' "$*" >> "$MSG_LOG"; }
die() { printf 'DIE: %s\n' "$*" >> "$MSG_LOG"; exit 1; }
tr_msg() { printf '%s' "$1"; }
tprintf() { local _k="$1"; shift; printf '%s' "$_k"; for _a in "$@"; do printf '|%s' "$_a"; done; }
normalize_fa_ar_digits() { printf '%s' "$1"; }
users_cfg_of() { case "$1" in xray) printf '%s' "$XRAY_CFG" ;; sing-box) printf '%s' "$SB_CFG" ;; hy2) printf '%s' "$HY2_CFG" ;; *) return 1 ;; esac; }
jsonc_strip_comments() { cat "$1"; }
load_abox_env() { [[ -f "$FAKE_ENV" ]] && . "$FAKE_ENV"; return 0; }

# Wrappers: the extracted functions use `local`, so they must run inside
# a function body.
call_loader() { _rebuild_load_live_port_defaults "$1"; }
ask_ss() { prompt_ss_port_input "$1" "$2"; }
ask_port() { prompt_port_input "$1" "$2"; }
run_check_free() { check_selected_ports_free; }

reset_state() {
    unset VLESS_PORT XHTTP_PORT HY2_BASE_PORT SS_PORT VISION_SNI VLESS_SNI
    unset ABOX_REBUILD_VLESS_PORT ABOX_REBUILD_XHTTP_PORT ABOX_REBUILD_HY2_BASE_PORT ABOX_REBUILD_SS_PORT ABOX_REBUILD_SNI_ONCE
    unset ABOX_LIVE_VLESS_PORT ABOX_LIVE_XHTTP_PORT ABOX_LIVE_HY2_BASE_PORT ABOX_LIVE_SS_PORT
    unset CORE MODE CORE_IN MODE_IN HY2_DOMAIN HY2_HOP HY2_HOP_IMPL SOCKS_PORT TROJAN_PORT
    unset ABOX_PRESERVE_STANDALONE VLESS_SNI XHTTP_SNI
    rm -f -- "$XRAY_CFG" "$SB_CFG" "$HY2_CFG" "$FAKE_ENV"
    : > "$MSG_LOG"
}

failures=0
write_env_file() { printf '%s\n' "$@" > "$FAKE_ENV"; }
write_xray() { printf '%s' "$1" > "$XRAY_CFG"; }
write_sb() { printf '%s' "$1" > "$SB_CFG"; }
write_hy2() { printf '%s' "$1" > "$HY2_CFG"; }

# Full chain for the SS wizard port: loader -> DEF lines -> prompt.
# $1 = core, $2 = prompt stdin bytes, $3 = expected port.
chain_ss() {
    local _core="$1" _input="$2" _expect="$3"
    call_loader "$_core"
    local DEF_V_PORT=443 DEF_X_PORT=2053 DEF_H_PORT=443 DEF_S_PORT=8443
    # shellcheck disable=SC1090
    source "$TMP/def-override.sh"
    local _got
    _got=$(printf '%b' "$_input" | ask_ss 'SS-2022' "$DEF_S_PORT")
    [[ "$_got" == "$_expect" ]]
}
# Full chain for a generic (non-SS) wizard port via prompt_port_input.
# $1 = core, $2 = label, $3 = DEF var name, $4 = stdin bytes, $5 = expected.
chain_port() {
    local _core="$1" _label="$2" _defvar="$3" _input="$4" _expect="$5"
    call_loader "$_core"
    local DEF_V_PORT=443 DEF_X_PORT=2053 DEF_H_PORT=443 DEF_S_PORT=8443
    # shellcheck disable=SC1090
    source "$TMP/def-override.sh"
    local _def="${!_defvar}" _got
    _got=$(printf '%b' "$_input" | ask_port "$_label" "$_def")
    [[ "$_got" == "$_expect" ]]
}

CFG_XRAY_ALL='{"inbounds": [{"tag": "vision", "port": 443, "protocol": "vless"}, {"tag": "ss", "port": 3053, "protocol": "shadowsocks"}]}'
CFG_XRAY_VISION_ONLY='{"inbounds": [{"tag": "vision", "port": 443, "protocol": "vless"}]}'
CFG_SB_ALL='{"inbounds": [{"tag": "vision", "type": "vless", "listen_port": 8443}, {"tag": "hy2", "type": "hysteria2", "listen_port": 2443}, {"tag": "ss", "type": "shadowsocks", "listen_port": 3053}]}'

# D1: ordinary rebuild, live SS 3053 beats a stale .env SS 8443.
reset_state; write_xray "$CFG_XRAY_ALL"; write_env_file 'VLESS_PORT=443' 'SS_PORT=8443' 'HY2_BASE_PORT=443'
chain_ss xray '\n' '3053' || { fx_fail 'D1 live SS 3053 + Enter must stay 3053 (live beats stale .env)'; failures=$((failures + 1)); }
grep -q 'd6_live_kept' "$MSG_LOG" || { fx_fail 'D1 loader must report the live-kept ports'; failures=$((failures + 1)); }
grep -q 'SS 3053' "$MSG_LOG" || { fx_fail 'D1 kept report must name SS 3053'; failures=$((failures + 1)); }

# D2: live has no SS; .env fills the gap.
reset_state; write_xray "$CFG_XRAY_VISION_ONLY"; write_env_file 'VLESS_PORT=443' 'SS_PORT=9000' 'HY2_BASE_PORT=443'
chain_ss xray '\n' '9000' || { fx_fail 'D2 live without SS + .env 9000 must default to 9000'; failures=$((failures + 1)); }

# D3: fresh install -- no live config, no .env -- stays stock 8443.
reset_state
chain_ss xray '\n' '8443' || { fx_fail 'D3 fresh install + Enter must be 8443'; failures=$((failures + 1)); }
grep -q 'd6_live_fallback' "$MSG_LOG" && { fx_fail 'D3 fresh install must not warn about a fallback'; failures=$((failures + 1)); }

# D4: live SS reserved (80) -> stock 8443 with an explicit fallback warning.
reset_state; write_xray '{"inbounds": [{"tag": "vision", "port": 443, "protocol": "vless"}, {"tag": "ss", "port": 80, "protocol": "shadowsocks"}]}'
chain_ss xray '\n' '8443' || { fx_fail 'D4 live SS 80 (reserved) must fall back to 8443'; failures=$((failures + 1)); }
grep -q 'd6_live_fallback|SS|8443' "$MSG_LOG" || { fx_fail 'D4 reserved live SS must warn with the fallback default'; failures=$((failures + 1)); }

# D5: live SS illegal value -> stock 8443 with a warning.
reset_state; write_xray '{"inbounds": [{"tag": "vision", "port": 443, "protocol": "vless"}, {"tag": "ss", "port": "abc", "protocol": "shadowsocks"}]}'
chain_ss xray '\n' '8443' || { fx_fail 'D5 live SS "abc" must fall back to 8443'; failures=$((failures + 1)); }
grep -q 'd6_live_fallback|SS|8443' "$MSG_LOG" || { fx_fail 'D5 illegal live SS must warn with the fallback default'; failures=$((failures + 1)); }

# D6: duplicate SS tags with two different ports -> ambiguous, stock + warn.
reset_state; write_xray '{"inbounds": [{"tag": "ss", "port": 3053, "protocol": "shadowsocks"}, {"tag": "ss", "port": 4053, "protocol": "shadowsocks"}]}'
chain_ss xray '\n' '8443' || { fx_fail 'D6 ambiguous live SS (3053 vs 4053) must fall back to 8443, never guess'; failures=$((failures + 1)); }
grep -q 'd6_live_fallback|SS|8443' "$MSG_LOG" || { fx_fail 'D6 ambiguous live SS must warn with the fallback default'; failures=$((failures + 1)); }

# D6b: duplicate SS tags with the SAME port -> not ambiguous, carried.
reset_state; write_xray '{"inbounds": [{"tag": "ss", "port": 3053, "protocol": "shadowsocks"}, {"tag": "ss", "port": 3053, "protocol": "shadowsocks"}]}'
chain_ss xray '\n' '3053' || { fx_fail 'D6b duplicate SS tags on the same port 3053 must stay 3053'; failures=$((failures + 1)); }

# D7: sing-box live ports carried by tag/type.
reset_state; write_sb "$CFG_SB_ALL"
chain_ss singbox '\n' '3053' || { fx_fail 'D7 sing-box live SS 3053 + Enter must stay 3053'; failures=$((failures + 1)); }
reset_state; write_sb "$CFG_SB_ALL"
chain_port singbox 'VLESS-Vision' DEF_V_PORT '\n' '8443' || { fx_fail 'D7 sing-box live VLESS 8443 + Enter must stay 8443'; failures=$((failures + 1)); }
reset_state; write_sb "$CFG_SB_ALL"
chain_port singbox 'Hysteria 2' DEF_H_PORT '\n' '2443' || { fx_fail 'D7 sing-box live HY2 2443 + Enter must stay 2443'; failures=$((failures + 1)); }

# D8: hysteria single-port listen carried; hop range -> .env fallback.
reset_state; write_hy2 'listen: :3053
'
chain_port hysteria 'Hysteria 2' DEF_H_PORT '\n' '3053' || { fx_fail 'D8 hysteria listen :3053 must stay 3053'; failures=$((failures + 1)); }
reset_state; write_hy2 'listen: :20000-25000
'; write_env_file 'HY2_BASE_PORT=4443'
chain_port hysteria 'Hysteria 2' DEF_H_PORT '\n' '4443' || { fx_fail 'D8 hysteria hop range + .env 4443 must fall back to the .env base port'; failures=$((failures + 1)); }

# D9: no carry across cores (xray rebuild ignores a sing-box config).
reset_state; write_sb "$CFG_SB_ALL"
chain_ss xray '\n' '8443' || { fx_fail 'D9 xray rebuild must not carry ports from a sing-box config'; failures=$((failures + 1)); }

# D10: untagged xray vless classification (network xhttp -> XHTTP, else Vision).
reset_state; write_xray '{"inbounds": [{"protocol": "vless", "port": 8443, "streamSettings": {"network": "xhttp"}}, {"protocol": "vless", "port": 443, "streamSettings": {"network": "tcp"}}]}'
call_loader xray
[[ "${ABOX_LIVE_XHTTP_PORT:-}" == '8443' ]] || { fx_fail 'D10 untagged xhttp-network vless must map to XHTTP 8443'; failures=$((failures + 1)); }
[[ "${ABOX_LIVE_VLESS_PORT:-}" == '443' ]] || { fx_fail 'D10 untagged tcp vless must map to VLESS 443'; failures=$((failures + 1)); }

# D11: whole-group conflict -- live Vision 443 + live SS 443 (same TCP
# port) must die in the group check, never silently reassign a port.
reset_state; write_xray '{"inbounds": [{"tag": "vision", "port": 443, "protocol": "vless"}, {"tag": "ss", "port": 443, "protocol": "shadowsocks"}]}'
call_loader xray
[[ "${ABOX_LIVE_SS_PORT:-}" == '443' ]] || { fx_fail 'D11 setup: live SS must be 443'; failures=$((failures + 1)); }
( VLESS_PORT=443 SS_PORT=443 HY2_BASE_PORT='' XHTTP_PORT='' SOCKS_PORT='' TROJAN_PORT='' HY2_HOP='' ABOX_PRESERVE_STANDALONE=0; run_check_free ) 2>/dev/null
[[ "$?" != '0' ]] || { fx_fail 'D11 Vision 443 + SS 443 must die in check_selected_ports_free, never silently pass'; failures=$((failures + 1)); }

# D12: whole-group conflict -- live SS 3053 now held by a foreign process
# must die (explicit), never silently move the service elsewhere.
ss() {
    case "$*" in
        *"-A tcp"*) printf '%s\n' 'tcp LISTEN 0 4096 0.0.0.0:3053 0.0.0.0:* users:(("nginx",pid=999991,fd=3))' ;;
        *) printf '%s\n' '' ;;
    esac
    return 0
}
reset_state
( VLESS_PORT='' SS_PORT=3053 HY2_BASE_PORT='' XHTTP_PORT='' SOCKS_PORT='' TROJAN_PORT='' HY2_HOP='' ABOX_PRESERVE_STANDALONE=0; run_check_free ) 2>/dev/null
[[ "$?" != '0' ]] || { fx_fail 'D12 SS 3053 held by a foreign process must die in check_selected_ports_free'; failures=$((failures + 1)); }
unset -f ss

# D13: wiring -- pre_install_setup calls the loader before the DEF lines.
_loader_line=$(grep -n '_rebuild_load_live_port_defaults' "$TMP/pre_install_setup.sh" | head -1 | cut -d: -f1)
[[ -n "$_loader_line" ]] || { fx_fail 'D13 pre_install_setup must call _rebuild_load_live_port_defaults'; failures=$((failures + 1)); }
_def_line=$(grep -n 'ABOX_REBUILD_.*DEF_' "$TMP/pre_install_setup.sh" | head -1 | cut -d: -f1)
[[ -n "$_def_line" ]] && (( _loader_line < _def_line )) || { fx_fail 'D13 loader call must precede the DEF override lines'; failures=$((failures + 1)); }

# D14: i18n keys exist in all six languages.
[[ "$(grep -c 'd6_live_kept)' "$INSTALL_SH")" == '6' ]] || { fx_fail 'D14 d6_live_kept must have 6 language lines'; failures=$((failures + 1)); }
[[ "$(grep -c 'd6_live_fallback)' "$INSTALL_SH")" == '6' ]] || { fx_fail 'D14 d6_live_fallback must have 6 language lines'; failures=$((failures + 1)); }

if (( failures == 0 )); then fx_pass 'menu-port d-6 any-rebuild live port defaults'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
