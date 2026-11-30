#!/usr/bin/env bash
# Final-defects Q1 (20261130): post-fix verification for the 9 D-6 /
# removal findings (Q1-1..Q1-9). Runs the REAL functions extracted from
# the built install.sh against stubbed surroundings only.
#
# What each check proves (fixed behaviour, not the pre-fix recording in
# fixtures/fx-q1.sh, which asserted the bugs as CONFIRMED):
#   Q1-1 guard + list_xhttp_live_uuids match XHTTP by network/tag
#         semantics (xhttp-cdn tag, untagged xhttp network), not by
#         exact tag == "xhttp".
#   Q1-2 guard is fail-closed: jq missing, mktemp failure, or
#         jsonc-strip failure warns (mp_all_xhttp_remove_unverifiable)
#         and returns 1 instead of silently passing.
#   Q1-3 xray loader classifies protocol-first: SS tagged
#         "provisioning" is SS, a "vless-enc" leg yields no VLESS
#         evidence, Vision 14443 is unambiguous.
#   Q1-4 sing-box loader uses protocol + vision flow (tag auxiliary):
#         a vision-flow VLESS tagged "edge" yields VLESS evidence.
#   Q1-5 a stopped service's config file is a leftover, not live
#         evidence: .env wins (with a d6_live_stopped note). A running
#         service still lets live win (D1 preserved); an unqueryable
#         service state is NOT "stopped" and keeps the live-carry.
#   Q1-6 Hy2 YAML quoted keys ("listen": / 'listen':) parse, in the
#         loader and in _hy2hop_read_config_listen.
#   Q1-7 the kept report lists only the ports the target mode deploys:
#         ALL never lists XHTTP; XHTTP mode does.
#   Q1-8 ABOX_REBUILD_* is cleared on a loader call with ABOX_ENV
#         unset instead of surviving from an earlier wizard.
#   Q1-9 the guard cites the xhttp path only when the live inbound
#         really sets one; otherwise it uses the no-path wording and
#         never prints a fabricated "/xhttp".
# GPT review round (astra/high, 27061 tokens, 2026-11-30) raised 7
# follow-ups, all confirmed by fixture on the pre-fix code and fixed
# here (see q1/gpt-answer.txt + q1/gpt-arbitration-probe.log):
#   G1 jq present but failing (malformed JSON) is fail-closed.
#   G2 a symlinked live config is unverifiable, not absent.
#   G3 a missing live config stays a no-op even when jq is absent.
#   G4 guard/list/loader agree: an SS inbound tagged xhttp-cdn is
#      SS, never XHTTP (protocol gate + bounded xhttp tag).
#   G5 one checked jq query renders one record per XHTTP inbound;
#      port/path/SNI can never be mixed across inbounds.
#   G6 a match missing a display field still earns confirmation.
#   G7 the nonport clearer treats a surviving -enc leg as VLESS
#      presence (UUID/VLESS_SNI/VISION_SNI survive); only port
#      selection excludes it.
#   G8 the three single-listen Hy2 readers take exactly listen /
#      "listen" / 'listen' at column zero; a nested quoted listen
#      never wins, mismatched quotes never count.
#   G9 the sing-box flow test is exact (xtls-rprx-vision), not a
#      substring; the xhttp tag test is bounded (notxhttp is not xhttp).
#   G10 guard detail/link wording is neutral VLESS-XHTTP (a CDN
#      inbound is not Reality); d6_live_stopped says .env is
#      preferred when usable, stock defaults otherwise.
# Runs against the built install.sh (INSTALL_SH, default
# ../../install.sh). Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }

TMP="$(mktemp -d)"
chmod 755 "$TMP"
trap 'rm -rf -- "$TMP"' EXIT
MSG_LOG="$TMP/msg.log"
: > "$MSG_LOG"
XRAY_CFG="$TMP/xray.json"
SB_CFG="$TMP/sb.json"
HY2_CFG="$TMP/hy2.yaml"
ENV_FILE="$TMP/fake.env"
ABOX_ENV="$ENV_FILE"
CORE=xray MODE=ALL
CONFIRM_RC=1
SVC_STATE=active

fx_extract_func "$INSTALL_SH" _rebuild_load_live_port_defaults "$TMP/loader.sh" || exit 1
fx_extract_func "$INSTALL_SH" xray_all_xhttp_removal_confirm "$TMP/guard.sh" || exit 1
fx_extract_func "$INSTALL_SH" list_xhttp_live_uuids "$TMP/listx.sh" || exit 1
fx_extract_func "$INSTALL_SH" _hy2hop_read_config_listen "$TMP/hy2hop.sh" || exit 1
fx_extract_func "$INSTALL_SH" xl_hy2_port "$TMP/xlhy2.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_port "$TMP/valid_port.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_decimal_upto "$TMP/valid_decimal.sh" || exit 1
fx_extract_func "$INSTALL_SH" is_reserved_port "$TMP/reserved.sh" || exit 1
fx_extract_func "$INSTALL_SH" jsonc_strip_comments "$TMP/jsonc.sh" || exit 1
fx_extract_colors "$TMP/colors.sh"
fx_extract_func "$INSTALL_SH" sync_env_ports_after_removal "$TMP/clearer.sh" || exit 1
fx_extract_func "$INSTALL_SH" _clear_stale_nonport_env_vars "$TMP/nonport.sh" || exit 1

# --- source real code first, then define stubs (03-validate.sh defines
# real tprintf/confirm_yes_no/load_abox_env; stubs must win) ---
# shellcheck disable=SC1090
source "$TMP/colors.sh"
# shellcheck disable=SC1090
source "$TMP/valid_decimal.sh"
# shellcheck disable=SC1090
source "$TMP/valid_port.sh"
# shellcheck disable=SC1090
source "$TMP/reserved.sh"
# shellcheck disable=SC1090
source "$TMP/jsonc.sh"
# shellcheck disable=SC1090
source "$TMP/loader.sh"
# shellcheck disable=SC1090
source "$TMP/guard.sh"
# shellcheck disable=SC1090
source "$TMP/listx.sh"
# shellcheck disable=SC1090
source "$TMP/hy2hop.sh"

msg() { printf '%s\n' "$*" >> "$MSG_LOG"; }
die() { printf 'DIE|%s\n' "$*" >> "$MSG_LOG"; return 1; }
tr_msg() { printf '%s' "$1"; }
tprintf() { local _k="$1"; shift; printf '%s' "$_k"; for _a in "$@"; do printf '|%s' "$_a"; done; }
confirm_yes_no() { return "${CONFIRM_RC:-1}"; }
load_abox_env() { local _f="${1:-}"; [[ -n "$_f" && -f "$_f" ]] && . "$_f"; return 0; }
users_cfg_of() { case "$1" in xray) printf '%s' "$XRAY_CFG" ;; sing-box) printf '%s' "$SB_CFG" ;; hy2) printf '%s' "$HY2_CFG" ;; *) return 1 ;; esac; }
service_active_state_value() {
    local _s="${SVC_STATE:-active}"
    case "$1" in
        xray) _s="${SVC_STATE_XRAY:-$_s}" ;;
        sing-box) _s="${SVC_STATE_SB:-$_s}" ;;
        hysteria) _s="${SVC_STATE_HY2:-$_s}" ;;
    esac
    case "$_s" in
        active) printf '1\n' ;;
        stopped) printf '0\n' ;;
        *) return 1 ;;
    esac
    return 0
}

# Wrappers: the extracted functions use `local`, so they must run inside
# a function body.
call_loader() { _rebuild_load_live_port_defaults "$1" "${2:-}"; }
call_guard() { xray_all_xhttp_removal_confirm xray ALL; }
call_list() { list_xhttp_live_uuids; }
call_xlhy2() { xl_hy2_port; }

failures=0
expect_true() { local _d="$1" _c="$2"; if eval "$_c"; then fx_pass "$_d"; else fx_fail "$_d"; failures=$((failures + 1)); fi; }
expect_false() { local _d="$1" _c="$2"; if eval "$_c"; then fx_fail "$_d"; failures=$((failures + 1)); else fx_pass "$_d"; fi; }
msg_has() { grep -qF "$1" "$MSG_LOG"; }
msg_lacks() { ! grep -qF "$1" "$MSG_LOG"; }
write_env_file() { printf '%s\n' "$@" > "$ENV_FILE"; }
write_xray() { printf '%s' "$1" > "$XRAY_CFG"; }
write_sb() { printf '%s' "$1" > "$SB_CFG"; }
write_hy2() { printf '%s' "$1" > "$HY2_CFG"; }
reset_state() {
    unset VLESS_PORT XHTTP_PORT HY2_BASE_PORT SS_PORT VISION_SNI VLESS_SNI
    unset ABOX_REBUILD_VLESS_PORT ABOX_REBUILD_XHTTP_PORT ABOX_REBUILD_HY2_BASE_PORT ABOX_REBUILD_SS_PORT ABOX_REBUILD_SNI_ONCE
    unset ABOX_LIVE_VLESS_PORT ABOX_LIVE_XHTTP_PORT ABOX_LIVE_HY2_BASE_PORT ABOX_LIVE_SS_PORT
    unset _XRAY_ALL_XHTTP_REMOVAL_CONFIRMED
    unset SVC_STATE_XRAY SVC_STATE_SB SVC_STATE_HY2
    SVC_STATE=active; CONFIRM_RC=1; ABOX_ENV="$ENV_FILE"
    rm -f -- "$XRAY_CFG" "$SB_CFG" "$HY2_CFG" "$ENV_FILE"
    : > "$MSG_LOG"
}

UUID_A='11111111-1111-4111-8111-111111111111'
UUID_B='22222222-2222-4222-8222-222222222222'
UUID_C='33333333-3333-4333-8333-333333333333'
CFG_XHTTP_CDN="{\"inbounds\":[{\"tag\":\"xhttp-cdn\",\"port\":22053,\"protocol\":\"vless\",\"settings\":{\"clients\":[{\"id\":\"$UUID_A\"}]},\"streamSettings\":{\"network\":\"xhttp\",\"realitySettings\":{\"serverNames\":[\"www.example.com\"]},\"xhttpSettings\":{\"path\":\"/xhttp\"}}}]}"
CFG_XHTTP_UNTAGGED="{\"inbounds\":[{\"protocol\":\"vless\",\"port\":22053,\"settings\":{\"clients\":[{\"id\":\"$UUID_C\"}]},\"streamSettings\":{\"network\":\"xhttp\",\"realitySettings\":{\"serverNames\":[\"www.example.com\"]},\"xhttpSettings\":{\"path\":\"/xhttp\"}}}]}"
CFG_VISION_ONLY="{\"inbounds\":[{\"tag\":\"vision\",\"port\":443,\"protocol\":\"vless\",\"settings\":{\"clients\":[{\"id\":\"$UUID_B\",\"flow\":\"xtls-rprx-vision\"}]}}]}"
CFG_XHTTP_NOPATH="{\"inbounds\":[{\"tag\":\"xhttp\",\"port\":22053,\"protocol\":\"vless\",\"settings\":{\"clients\":[{\"id\":\"$UUID_A\"}]},\"streamSettings\":{\"network\":\"xhttp\",\"realitySettings\":{\"serverNames\":[\"www.example.com\"]}}}]}"
CFG_XHTTP_CUSTOMPATH="{\"inbounds\":[{\"tag\":\"xhttp\",\"port\":22053,\"protocol\":\"vless\",\"settings\":{\"clients\":[{\"id\":\"$UUID_A\"}]},\"streamSettings\":{\"network\":\"xhttp\",\"realitySettings\":{\"serverNames\":[\"www.example.com\"]},\"xhttpSettings\":{\"path\":\"/custom\"}}}]}"
CFG_Q13='{"inbounds":[{"tag":"vision","port":14443,"protocol":"vless"},{"tag":"vless-enc","port":15443,"protocol":"vless"},{"tag":"provisioning","port":16443,"protocol":"shadowsocks"}]}'
CFG_Q13B='{"inbounds":[{"tag":"provisioning","port":16443,"protocol":"shadowsocks"}]}'
CFG_VISION_ENC='{"inbounds":[{"tag":"vision","port":443,"protocol":"vless","settings":{"clients":[{"id":"'"$UUID_A"'","flow":"xtls-rprx-vision"}]}},{"tag":"vision-enc","port":14443,"protocol":"vless","settings":{"clients":[{"id":"'"$UUID_A"'","flow":"xtls-rprx-vision"}],"decryption":"mlkem768x25519"}}]}'
CFG_D10='{"inbounds":[{"protocol":"vless","port":8443,"streamSettings":{"network":"xhttp"}},{"protocol":"vless","port":443,"streamSettings":{"network":"tcp"}}]}'
CFG_SB_EDGE='{"inbounds":[{"type":"vless","tag":"edge","listen_port":14443,"users":[{"flow":"xtls-rprx-vision"}]}]}'
CFG_SB_PLAIN='{"inbounds":[{"type":"vless","tag":"edge","listen_port":14443,"users":[{"uuid":"'"$UUID_A"'"}]},{"type":"shadowsocks","tag":"ss","listen_port":16443}]}'
CFG_ALL_KEPT='{"inbounds":[{"tag":"vision","port":443,"protocol":"vless"},{"tag":"xhttp","port":22053,"protocol":"vless","streamSettings":{"network":"xhttp"}}]}'

# --- Q1-1: guard matches xhttp-cdn and untagged xhttp-network ---
reset_state; write_xray "$CFG_XHTTP_CDN"; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'Q1-1a guard warns (rc 1) on live xhttp-cdn inbound' '[[ $_rc == 1 ]]'
expect_true 'Q1-1a guard warns on xhttp-cdn' "msg_has 'mp_all_xhttp_remove_warn'"
expect_true 'Q1-1a guard detail names port 22053 path /xhttp' "msg_has 'mp_all_xhttp_remove_detail|22053|/xhttp|www.example.com'"

reset_state; write_xray "$CFG_XHTTP_UNTAGGED"; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'Q1-1b guard warns (rc 1) on untagged xhttp-network inbound' '[[ $_rc == 1 ]]'
expect_true 'Q1-1b guard warns on untagged xhttp' "msg_has 'mp_all_xhttp_remove_warn'"

reset_state; write_xray "$CFG_VISION_ONLY"; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'Q1-1c guard passes silently (rc 0) with vision-only config' '[[ $_rc == 0 ]]'
expect_false 'Q1-1c guard prints no removal warning for vision-only' "msg_has 'mp_all_xhttp_remove_warn'"

reset_state; write_xray "$CFG_XHTTP_CDN"; CONFIRM_RC=0
call_guard; _rc=$?
expect_true 'Q1-1e guard confirms (rc 0) on explicit yes for xhttp-cdn' '[[ $_rc == 0 ]]'
expect_true 'Q1-1e guard records the confirmed removal flag' '[[ "${_XRAY_ALL_XHTTP_REMOVAL_CONFIRMED:-0}" == 1 ]]'

# --- Q1-1: list_xhttp_live_uuids ---
reset_state; write_xray "$CFG_XHTTP_CDN"
_out=$(call_list); _rc=$?
expect_true 'Q1-1d list_xhttp rc 0 with xhttp-cdn inbound' '[[ $_rc == 0 ]]'
expect_true 'Q1-1d list_xhttp lists the xhttp-cdn client UUID' '[[ "$_out" == *"$UUID_A"* ]]'
reset_state; write_xray "$CFG_VISION_ONLY"
_out=$(call_list); _rc=$?
expect_true 'Q1-1d list_xhttp rc 1 with vision-only config (no xhttp)' '[[ $_rc == 1 ]]'
expect_false 'Q1-1d list_xhttp does not list vision UUIDs as xhttp' '[[ "$_out" == *"$UUID_B"* ]]'
reset_state; write_xray "$CFG_XHTTP_UNTAGGED"
_out=$(call_list); _rc=$?
expect_true 'Q1-1d list_xhttp rc 0 with untagged xhttp-network inbound' '[[ $_rc == 0 ]]'
expect_true 'Q1-1d list_xhttp lists the untagged-xhttp client UUID' '[[ "$_out" == *"$UUID_C"* ]]'

# --- Q1-2: guard fail-closed ---
reset_state; write_xray "$CFG_XHTTP_CDN"
mkdir -p "$TMP/bin"
for c in bash cat head tr grep sed awk rm printf chmod python3 mktemp; do ln -sf "$(command -v $c)" "$TMP/bin/$c" 2>/dev/null; done
( PATH="$TMP/bin" command -v jq >/dev/null 2>&1 ) && { fx_fail 'Q1-2a setup: jq still visible in restricted PATH'; failures=$((failures + 1)); } || fx_pass 'Q1-2a setup: jq hidden in restricted PATH'
( PATH="$TMP/bin" call_guard ); _rc=$?
expect_true 'Q1-2a guard refuses (rc 1) with jq unavailable' '[[ $_rc == 1 ]]'
expect_true 'Q1-2a guard warns it cannot verify the removal' "msg_has 'mp_all_xhttp_remove_unverifiable'"

reset_state; write_xray "$CFG_XHTTP_CDN"
mktemp() { return 1; }
call_guard; _rc=$?
unset -f mktemp
expect_true 'Q1-2b guard refuses (rc 1) on mktemp failure' '[[ $_rc == 1 ]]'
expect_true 'Q1-2b guard warns it cannot verify the removal' "msg_has 'mp_all_xhttp_remove_unverifiable'"

reset_state; write_xray "$CFG_XHTTP_CDN"
jsonc_strip_comments() { return 1; }
call_guard; _rc=$?
unset -f jsonc_strip_comments
# shellcheck disable=SC1090
source "$TMP/jsonc.sh"
expect_true 'Q1-2c guard refuses (rc 1) on jsonc-strip failure' '[[ $_rc == 1 ]]'
expect_true 'Q1-2c guard warns it cannot verify the removal' "msg_has 'mp_all_xhttp_remove_unverifiable'"

# --- Q1-3: xray loader, protocol first ---
reset_state; write_xray "$CFG_Q13"; ABOX_ENV=''
call_loader xray ALL
expect_true 'Q1-3a Vision 14443 unambiguous despite vless-enc leg' '[[ "${ABOX_LIVE_VLESS_PORT:-}" == 14443 ]]'
expect_true 'Q1-3a SS tagged provisioning classified SS 16443' '[[ "${ABOX_LIVE_SS_PORT:-}" == 16443 ]]'
expect_true 'Q1-3a kept report names VLESS 14443 and SS 16443' "msg_has 'd6_live_kept|VLESS 14443, SS 16443'"

reset_state; write_xray "$CFG_Q13B"; ABOX_ENV=''
call_loader xray ALL
expect_true 'Q1-3b provisioning-only SS is SS 16443, not VLESS' '[[ "${ABOX_LIVE_SS_PORT:-}" == 16443 ]]'
expect_true 'Q1-3b provisioning-only SS leaves VLESS unset' '[[ -z "${ABOX_LIVE_VLESS_PORT:-}" ]]'

reset_state; write_xray "$CFG_VISION_ENC"; ABOX_ENV=''
call_loader xray ALL
expect_true 'Q1-3c builder vision-enc leg does not compete for VLESS' '[[ "${ABOX_LIVE_VLESS_PORT:-}" == 443 ]]'

reset_state; write_xray "$CFG_D10"; ABOX_ENV=''
call_loader xray ALL
expect_true 'Q1-3d D10: untagged tcp vless still maps to VLESS 443' '[[ "${ABOX_LIVE_VLESS_PORT:-}" == 443 ]]'
expect_true 'Q1-3d D10: untagged xhttp vless still maps to XHTTP 8443' '[[ "${ABOX_LIVE_XHTTP_PORT:-}" == 8443 ]]'

# --- Q1-4: sing-box loader, protocol + flow ---
reset_state; write_sb "$CFG_SB_EDGE"; ABOX_ENV=''
call_loader singbox ALL
expect_true 'Q1-4a sing-box vision-flow VLESS tagged edge yields VLESS 14443' '[[ "${ABOX_LIVE_VLESS_PORT:-}" == 14443 ]]'

reset_state; write_sb "$CFG_SB_PLAIN"; ABOX_ENV=''
call_loader singbox ALL
expect_true 'Q1-4b sing-box plain vless (no vision flow/tag) yields no VLESS' '[[ -z "${ABOX_LIVE_VLESS_PORT:-}" ]]'
expect_true 'Q1-4b sing-box SS still classified SS 16443' '[[ "${ABOX_LIVE_SS_PORT:-}" == 16443 ]]'

# --- Q1-3/Q1-4: the same classification in the 09 stale-clearers ---
grep -E "^[[:space:]]*_jq_prog='\.inbounds" "$TMP/clearer.sh" > "$TMP/clearer-progs.txt"
[[ "$(wc -l < "$TMP/clearer-progs.txt")" == '2' ]] || { fx_fail 'Q1-3f sync_env_ports_after_removal must carry exactly 2 _jq_prog lines'; failures=$((failures + 1)); }
sed -n '1p' "$TMP/clearer-progs.txt" > "$TMP/clearer-xray.sh"
sed -n '2p' "$TMP/clearer-progs.txt" > "$TMP/clearer-sb.sh"
grep -E "^[[:space:]]*_jq_prog='\.inbounds" "$TMP/nonport.sh" > "$TMP/nonport-progs.txt"
[[ "$(wc -l < "$TMP/nonport-progs.txt")" == '2' ]] || { fx_fail 'Q1-3f nonport clearer must carry exactly 2 _jq_prog lines'; failures=$((failures + 1)); }
sed -n '1p' "$TMP/nonport-progs.txt" > "$TMP/nonport-xray.sh"
sed -n '2p' "$TMP/nonport-progs.txt" > "$TMP/nonport-sb.sh"
printf '%s' "$CFG_Q13" > "$TMP/prog-cfg.json"
# shellcheck disable=SC1090
source "$TMP/clearer-xray.sh"
_out=$(jq -r "$_jq_prog" "$TMP/prog-cfg.json" 2>/dev/null)
expect_true 'Q1-3f port clearer xray prog: VLESS 14443 present' '[[ "$_out" == *"VLESS 14443"* ]]'
expect_true 'Q1-3f port clearer xray prog: SS 16443 present' '[[ "$_out" == *"SS 16443"* ]]'
expect_false 'Q1-3f port clearer xray prog: no VLESS 15443 from vless-enc' '[[ "$_out" == *"VLESS 15443"* ]]'
expect_false 'Q1-3f port clearer xray prog: no VLESS 16443 from provisioning SS' '[[ "$_out" == *"VLESS 16443"* ]]'
# shellcheck disable=SC1090
source "$TMP/nonport-xray.sh"
_out=$(jq -r "$_jq_prog" "$TMP/prog-cfg.json" 2>/dev/null)
expect_true 'Q1-3f nonport xray prog labels VLESS and SS only' '[[ "$_out" == *"VLESS"* && "$_out" == *"SS"* ]]'
# GPT-G7: the nonport clearer is a PRESENCE check, not port selection:
# the surviving -enc leg is a live Vision inbound, so it counts as
# VLESS presence (2 VLESS labels: vision + vision-enc).
expect_true 'Q1-3f nonport xray prog: enc leg counts as VLESS presence' '[[ "$(printf "%s" "$_out" | grep -c VLESS)" == 2 ]]'
printf '%s' "$CFG_SB_EDGE" > "$TMP/prog-sb.json"
# shellcheck disable=SC1090
source "$TMP/clearer-sb.sh"
_out=$(jq -r "$_jq_prog" "$TMP/prog-sb.json" 2>/dev/null)
expect_true 'Q1-4c port clearer sing-box prog: edge vision-flow yields VLESS 14443' '[[ "$_out" == *"VLESS 14443"* ]]'
# shellcheck disable=SC1090
source "$TMP/nonport-sb.sh"
_out=$(jq -r "$_jq_prog" "$TMP/prog-sb.json" 2>/dev/null)
expect_true 'Q1-4c nonport sing-box prog: edge vision-flow labels VLESS' '[[ "$_out" == *"VLESS"* ]]'

# --- Q1-5: stopped service config loses to .env; running keeps live ---
reset_state; write_xray '{"inbounds":[{"tag":"vision","port":14443,"protocol":"vless"}]}'
write_env_file 'VLESS_PORT=24443' 'XHTTP_PORT=' 'HY2_BASE_PORT=' 'SS_PORT='
SVC_STATE_XRAY=stopped
call_loader xray ALL
expect_true 'Q1-5a stopped xray: live 14443 ignored, .env 24443 carried' '[[ "${ABOX_REBUILD_VLESS_PORT:-}" == 24443 ]]'
expect_true 'Q1-5a stopped xray: no LIVE VLESS from the leftover config' '[[ -z "${ABOX_LIVE_VLESS_PORT:-}" ]]'
expect_true 'Q1-5a stopped xray: d6_live_stopped names xray' "msg_has 'd6_live_stopped|xray'"

reset_state; write_xray '{"inbounds":[{"tag":"vision","port":14443,"protocol":"vless"}]}'
write_env_file 'VLESS_PORT=24443' 'XHTTP_PORT=' 'HY2_BASE_PORT=' 'SS_PORT='
SVC_STATE_XRAY=active
call_loader xray ALL
expect_true 'Q1-5b running xray: live 14443 still beats .env 24443 (D1)' '[[ "${ABOX_LIVE_VLESS_PORT:-}" == 14443 ]]'
expect_false 'Q1-5b running xray: no stopped-service note' "msg_has 'd6_live_stopped'"

reset_state; write_xray '{"inbounds":[{"tag":"vision","port":14443,"protocol":"vless"}]}'
write_env_file 'VLESS_PORT=24443' 'XHTTP_PORT=' 'HY2_BASE_PORT=' 'SS_PORT='
SVC_STATE=unknown
call_loader xray ALL
expect_true 'Q1-5c unqueryable state is not stopped: live-carry kept' '[[ "${ABOX_LIVE_VLESS_PORT:-}" == 14443 ]]'

# --- Q1-6: quoted Hy2 listen keys ---
reset_state; write_xray '{"inbounds":[]}'; write_hy2 '"listen": ":15443"
'; ABOX_ENV=''
call_loader xray ALL
expect_true 'Q1-6a loader reads double-quoted listen key' '[[ "${ABOX_LIVE_HY2_BASE_PORT:-}" == 15443 ]]'
reset_state; write_xray '{"inbounds":[]}'; write_hy2 "'listen': ':15443'
"; ABOX_ENV=''
call_loader xray ALL
expect_true "Q1-6a loader reads single-quoted listen key" '[[ "${ABOX_LIVE_HY2_BASE_PORT:-}" == 15443 ]]'
reset_state; write_xray '{"inbounds":[]}'; write_hy2 'listen : ":15443"
'; ABOX_ENV=''
call_loader xray ALL
expect_true 'Q1-6a loader reads unquoted listen with space before colon' '[[ "${ABOX_LIVE_HY2_BASE_PORT:-}" == 15443 ]]'

reset_state; write_hy2 '"listen": ":15443"
'
ABOX_HY2_CFG="$HY2_CFG"
expect_true 'Q1-6b _hy2hop_read_config_listen reads quoted key' '[[ "$(_hy2hop_read_config_listen)" == ":15443" ]]'
unset ABOX_HY2_CFG

# --- Q1-7: kept report filtered by target mode ---
reset_state; write_xray "$CFG_ALL_KEPT"; ABOX_ENV=''
call_loader xray ALL
expect_true 'Q1-7a ALL kept report names VLESS 443' "msg_has 'd6_live_kept|VLESS 443'"
expect_false 'Q1-7a ALL kept report does not list XHTTP 22053' "msg_has 'XHTTP 22053'"

reset_state; write_xray "$CFG_ALL_KEPT"; ABOX_ENV=''
call_loader xray XHTTP
expect_true 'Q1-7b XHTTP kept report names XHTTP 22053' "msg_has 'd6_live_kept|XHTTP 22053'"
expect_false 'Q1-7b XHTTP kept report does not list VLESS 443' "msg_has 'VLESS 443'"

reset_state; write_xray "$CFG_ALL_KEPT"; ABOX_ENV=''
call_loader xray
expect_false 'Q1-7c no-mode call still does not list XHTTP 22053' "msg_has 'XHTTP 22053'"
expect_true 'Q1-7c no-mode call still names VLESS 443' "msg_has 'd6_live_kept|VLESS 443'"

# --- Q1-8: stale REBUILD cleared when ABOX_ENV is unset ---
reset_state; write_xray '{"inbounds":[]}'
write_env_file 'HY2_BASE_PORT=15443'
call_loader xray ALL
expect_true 'Q1-8a first call carries .env HY2 15443 into REBUILD' '[[ "${ABOX_REBUILD_HY2_BASE_PORT:-}" == 15443 ]]'
ABOX_ENV=''
call_loader xray ALL
expect_true 'Q1-8b second call with ABOX_ENV unset clears stale REBUILD' '[[ -z "${ABOX_REBUILD_HY2_BASE_PORT:-}" ]]'

# --- Q1-9: guard cites the path only when it really exists ---
reset_state; write_xray "$CFG_XHTTP_NOPATH"; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'Q1-9a guard refuses (rc 1) when path omitted and answer is no' '[[ $_rc == 1 ]]'
expect_true 'Q1-9a guard uses the no-path wording' "msg_has 'mp_all_xhttp_remove_detail_nopath'"
expect_true 'Q1-9a guard uses the no-path link wording' "msg_has 'mp_all_xhttp_remove_link_nopath'"
expect_false 'Q1-9a guard never prints a fabricated /xhttp path' "msg_has '/xhttp'"

reset_state; write_xray "$CFG_XHTTP_CUSTOMPATH"; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'Q1-9b guard uses the with-path wording when path is set' "msg_has 'mp_all_xhttp_remove_detail|22053|/custom|www.example.com'"
expect_false 'Q1-9b guard does not use the no-path wording when path is set' "msg_has 'detail_nopath'"

# --- GPT review follow-ups (G1-G10) ---
# G1: jq present but failing (malformed JSON) is fail-closed.
reset_state; write_xray '{ "inbounds": [ { "protocol": "vless", "tag": "xhttp", "port": } ] }'; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'G1 guard refuses (rc 1) on malformed JSON (jq fails)' '[[ $_rc == 1 ]]'
expect_true 'G1 guard warns it cannot verify the removal' "msg_has 'mp_all_xhttp_remove_unverifiable'"

# G2: a symlinked live config is unverifiable, not absent.
reset_state
printf '%s' "$CFG_XHTTP_CDN" > "$TMP/real.json"
ln -s "$TMP/real.json" "$XRAY_CFG"; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'G2 guard refuses (rc 1) on symlinked live config' '[[ $_rc == 1 ]]'
expect_true 'G2 guard warns it cannot verify the removal' "msg_has 'mp_all_xhttp_remove_unverifiable'"

# G3: a missing live config stays a no-op even when jq is absent.
reset_state; CONFIRM_RC=1
( PATH="$TMP/bin" call_guard ); _rc=$?
expect_true 'G3 guard passes silently (rc 0) with absent config and no jq' '[[ $_rc == 0 ]]'
expect_false 'G3 guard does not warn when there is nothing to inspect' "msg_has 'mp_all_xhttp_remove_unverifiable'"

# G4: an SS inbound tagged xhttp-cdn is SS, never XHTTP.
reset_state; write_xray '{"inbounds":[{"protocol":"shadowsocks","tag":"xhttp-cdn","port":22053,"settings":{"password":"p"}}]}'; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'G4 guard passes silently (rc 0) for SS tagged xhttp-cdn' '[[ $_rc == 0 ]]'
expect_false 'G4 guard does not warn for SS tagged xhttp-cdn' "msg_has 'mp_all_xhttp_remove_warn'"
_out=$(call_list); _rc=$?
expect_true 'G4 list_xhttp rc 1 for SS tagged xhttp-cdn (no xhttp UUIDs)' '[[ $_rc == 1 ]]'

# G4b: a protocol-less inbound tagged xhttp still counts (the old
# tag-first guard matched it, and the menu-port fixture encodes that);
# only a KNOWN other protocol is excluded.
reset_state; write_xray "{\"inbounds\":[{\"tag\":\"xhttp\",\"port\":22053,\"settings\":{\"clients\":[{\"id\":\"$UUID_A\"}]},\"streamSettings\":{\"network\":\"xhttp\",\"realitySettings\":{\"serverNames\":[\"www.example.com\"]},\"xhttpSettings\":{\"path\":\"/xhttp\"}}}]}"; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'G4b guard warns (rc 1) for protocol-less xhttp-tagged inbound' '[[ $_rc == 1 ]]'
_out=$(call_list); _rc=$?
expect_true 'G4b list_xhttp rc 0 for protocol-less xhttp-tagged inbound' '[[ $_rc == 0 ]]'
expect_true 'G4b list_xhttp lists its client UUID' '[[ "$_out" == *"$UUID_A"* ]]'

# G5: two XHTTP inbounds render one record each, no cross-mixing.
reset_state; write_xray '{"inbounds":[{"protocol":"vless","tag":"xhttp","port":22053,"streamSettings":{"network":"xhttp"}},{"protocol":"vless","tag":"xhttp-cdn","port":22054,"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/cdn"}}}]}'; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'G5 guard refuses (rc 1) with two XHTTP inbounds' '[[ $_rc == 1 ]]'
expect_true 'G5 first inbound renders its own no-path record' "msg_has 'mp_all_xhttp_remove_detail_nopath|22053|-'"
expect_true 'G5 second inbound renders its own /cdn record' "msg_has 'mp_all_xhttp_remove_detail|22054|/cdn|-'"
expect_false 'G5 no cross-inbound mixing (22053 never paired with /cdn)' "msg_has 'mp_all_xhttp_remove_detail|22053|/cdn'"
expect_false 'G5 no no-path record for the inbound that has a path' "msg_has 'mp_all_xhttp_remove_detail_nopath|22054'"

# G6: a match missing a display field still earns confirmation.
reset_state; write_xray '{"inbounds":[{"tag":"xhttp","protocol":"vless","streamSettings":{"network":"xhttp"}}]}'; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'G6 guard refuses (rc 1) for XHTTP inbound without a port' '[[ $_rc == 1 ]]'
expect_true 'G6 guard renders the port-less inbound with a dash' "msg_has 'mp_all_xhttp_remove_detail_nopath|-|-'"

# G7: enc-only survivor keeps UUID/VLESS_SNI/VISION_SNI in .env.
reset_state; write_xray "$CFG_VISION_ENC"
printf '%s' '{"inbounds":[{"tag":"vision-enc","port":14443,"protocol":"vless","settings":{"clients":[{"id":"'"$UUID_A"'","flow":"xtls-rprx-vision"}]}}]}' > "$XRAY_CFG"
write_env_file 'VISION_SNI=example.com' 'VLESS_SNI=example.com' "UUID=$UUID_A" 'XHTTP_SNI=' 'SS_PASS='
# shellcheck disable=SC1090
source "$TMP/nonport.sh"
XRAY_SLOT_CFG="$XRAY_CFG" ABOX_SB_CFG="$SB_CFG" _clear_stale_nonport_env_vars; _rc=$?
expect_true 'G7 enc-only survivor: nonport clearer keeps VISION_SNI' "grep -q '^VISION_SNI=example.com$' \"\$ENV_FILE\""
expect_true 'G7 enc-only survivor: nonport clearer keeps VLESS_SNI' "grep -q '^VLESS_SNI=example.com$' \"\$ENV_FILE\""
expect_true 'G7 enc-only survivor: nonport clearer keeps UUID' "grep -q '^UUID=$UUID_A$' \"\$ENV_FILE\""

# G8: xl_hy2_port takes only a column-zero exact listen key.
sed 's#/etc/hysteria/config.yaml#'"$HY2_CFG"'#' "$TMP/xlhy2.sh" > "$TMP/xlhy2-test.sh"
# shellcheck disable=SC1090
source "$TMP/xlhy2-test.sh"
reset_state; write_hy2 $'trafficStats:\n  "listen": ":15443"\nlisten: ":15555"\n'
expect_true 'G8 xl_hy2_port ignores a nested quoted listen, takes top-level' '[[ "$(call_xlhy2)" == "15555" ]]'
reset_state; write_hy2 '"listen": ":15443"
'
expect_true 'G8 xl_hy2_port still reads a quoted top-level listen' '[[ "$(call_xlhy2)" == "15443" ]]'
reset_state; write_hy2 'listen": ":15443"
'
expect_true 'G8 xl_hy2_port rejects a mismatched-quote key' '[[ -z "$(call_xlhy2)" ]]'

# G9: bounded xhttp tag + exact flow value.
reset_state; write_xray '{"inbounds":[{"tag":"notxhttp","port":14443,"protocol":"vless"}]}'; CONFIRM_RC=1
call_guard; _rc=$?
expect_true 'G9a guard passes silently (rc 0) for vless tagged notxhttp' '[[ $_rc == 0 ]]'
reset_state; write_xray '{"inbounds":[{"tag":"notxhttp","port":14443,"protocol":"vless"}]}'; ABOX_ENV=''
call_loader xray ALL
expect_true 'G9a loader maps notxhttp-tagged tcp vless to VLESS, not XHTTP' '[[ "${ABOX_LIVE_VLESS_PORT:-}" == 14443 ]]'
expect_true 'G9a loader leaves XHTTP unset for notxhttp tag' '[[ -z "${ABOX_LIVE_XHTTP_PORT:-}" ]]'
reset_state; write_sb '{"inbounds":[{"type":"vless","tag":"edge","listen_port":14443,"users":[{"flow":"visionx"}]}]}'; ABOX_ENV=''
call_loader singbox ALL
expect_true 'G9b sing-box flow visionx (substring only) yields no VLESS' '[[ -z "${ABOX_LIVE_VLESS_PORT:-}" ]]'

# G10: guard detail/link wording is neutral VLESS-XHTTP, and the
# d6_live_stopped note says .env is preferred when usable.
expect_false 'G10 guard detail/link keys never claim Reality' "grep -q \"mp_all_xhttp_remove_detail.*VLESS-XHTTP-Reality\" \"$INSTALL_SH\""
expect_false 'G10 guard detail/link keys never claim Reality (nopath)' "grep -q \"mp_all_xhttp_remove_detail_nopath.*VLESS-XHTTP-Reality\" \"$INSTALL_SH\""
expect_true 'G10 d6_live_stopped says .env preferred when usable (zh)' "grep -q 'd6_live_stopped.*优先取已记录部署' \"$INSTALL_SH\""
expect_true 'G10 d6_live_stopped says stock defaults otherwise (en)' "grep -q 'd6_live_stopped.*fall back to stock defaults' \"$INSTALL_SH\""

# G12: loader Hy2 reader ignores nested listen, rejects mismatched quotes.
reset_state; write_xray '{"inbounds":[]}'; write_hy2 $'trafficStats:\n  "listen": ":15443"\nlisten: ":15555"\n'; ABOX_ENV=''
call_loader xray ALL
expect_true 'G12 loader ignores nested quoted listen, takes top-level 15555' '[[ "${ABOX_LIVE_HY2_BASE_PORT:-}" == 15555 ]]'
reset_state; write_xray '{"inbounds":[]}'; write_hy2 'listen": ":15443"
'; ABOX_ENV=''
call_loader xray ALL
expect_true 'G12 loader rejects a mismatched-quote listen key' '[[ -z "${ABOX_LIVE_HY2_BASE_PORT:-}" ]]'

if (( failures == 0 )); then printf 'Q1-FINALDEF: ALL CHECKS PASS\n'; exit 0; fi
printf 'Q1-FINALDEF: %s check(s) FAILED\n' "$failures" >&2
exit 1
