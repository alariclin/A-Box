#!/usr/bin/env bash
# MENU-PORT fix1 (fix-menu-port-20261128-fix1): xray ALL rebuild carries
# the old .env wizard ports after a confirmed 4-in-1 -> 3-in-1 conversion.
# Chain under test (real extracted code, stubbed surroundings only):
#   xray_all_xhttp_removal_confirm (flag) -> _xray_all_load_rebuild_port_defaults
#   -> pre_install_setup DEF override lines -> prompt_ss_port_input.
# Regression matrix: old 2053 -> 2053; custom 9000 -> 9000; missing /
# illegal / reserved / 0 -> 8443; explicit reselect wins; fresh install
# stays 8443. SNI and XHTTP must NOT be carried. Runs against the built
# install.sh (INSTALL_SH, default ../../install.sh).
# Fixture-first: every assertion below FAILS on the unmodified 6bb4be1 code
# (the loader function does not exist there).
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
fx_extract_func "$INSTALL_SH" _xray_all_load_rebuild_port_defaults "$TMP/loader.sh" || exit 1
fx_extract_func "$INSTALL_SH" _f3_clear_rebuild_wizard_defaults "$TMP/clear.sh" || exit 1
fx_extract_func "$INSTALL_SH" xray_all_xhttp_removal_confirm "$TMP/confirm.sh" || exit 1
fx_extract_func "$INSTALL_SH" deploy_xray "$TMP/deploy_xray.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_port "$TMP/valid_port.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_decimal_upto "$TMP/valid_decimal.sh" || exit 1
fx_extract_func "$INSTALL_SH" is_reserved_port "$TMP/reserved.sh" || exit 1
fx_extract_func "$INSTALL_SH" prompt_ss_port_input "$TMP/prompt_ss.sh" || exit 1
fx_extract_colors "$TMP/colors.sh"
# The exact DEF-override lines from pre_install_setup (never a hand copy).
sed -n '/^pre_install_setup() {/,/^}/p' "$INSTALL_SH" | grep 'ABOX_REBUILD_.*DEF_' > "$TMP/def-override.sh"
[[ -s "$TMP/def-override.sh" ]] || { fx_fail 'DEF override lines not found in pre_install_setup'; exit 1; }
[[ "$(wc -l < "$TMP/def-override.sh")" == '4' ]] || { fx_fail 'expected 4 DEF override lines'; exit 1; }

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
source "$TMP/clear.sh"
# shellcheck disable=SC1090
source "$TMP/confirm.sh"
# shellcheck disable=SC1090
source "$TMP/prompt_ss.sh"
FAKE_ENV="$TMP/fake.env"
CONFIRM_RC=0
CFG_FILE="$TMP/cfg.json"
DIE_CALLED=0
ABOX_ENV="$TMP/does-not-exist.env"
CORE='xray'
MODE='ALL'
msg() { printf '%s\n' "$*" >&2; }
die() { DIE_CALLED=1; printf 'DIE: %s\n' "$*" >&2; return 1; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
normalize_fa_ar_digits() { printf '%s' "$1"; }
confirm_yes_no() { return "$CONFIRM_RC"; }
list_xhttp_live_uuids() { return 0; }
users_cfg_of() { printf '%s' "$CFG_FILE"; }
jsonc_strip_comments() { cat "$1"; }
load_abox_env() { [[ -f "$FAKE_ENV" ]] && . "$FAKE_ENV"; return 0; }

# Wrappers: the extracted functions use `local`, so they must run inside
# a function body.
call_confirm() { xray_all_xhttp_removal_confirm "$1" "$2"; }
ask_ss() { prompt_ss_port_input "$1" "$2"; }

reset_state() {
    unset VLESS_PORT XHTTP_PORT HY2_BASE_PORT SS_PORT VISION_SNI VLESS_SNI
    unset ABOX_REBUILD_VLESS_PORT ABOX_REBUILD_XHTTP_PORT ABOX_REBUILD_HY2_BASE_PORT ABOX_REBUILD_SS_PORT ABOX_REBUILD_SNI_ONCE
    _XRAY_ALL_XHTTP_REMOVAL_CONFIRMED=0
    DIE_CALLED=0
    CONFIRM_RC=0
}

failures=0
write_env_file() { printf '%s\n' "$@" > "$FAKE_ENV"; }
write_cfg() { printf '%s' "$1" > "$CFG_FILE"; }
CFG_XHTTP='{"inbounds": [{"tag": "xhttp", "port": 8443, "streamSettings": {"xhttpSettings": {"path": "/xhttp"}, "realitySettings": {"serverNames": ["www.example.com"]}}}]}'
CFG_NO_XHTTP='{"inbounds": [{"tag": "vision", "port": 443}]}'

# C1: confirmed conversion sets the flag; refusal / no-live-XHTTP /
# non-xray do not.
reset_state; write_cfg "$CFG_XHTTP"; CONFIRM_RC=0
call_confirm xray ALL || { fx_fail 'C1a confirm(yes) must return 0'; failures=$((failures + 1)); }
[[ "${_XRAY_ALL_XHTTP_REMOVAL_CONFIRMED:-0}" == '1' ]] || { fx_fail 'C1a flag must be 1 after confirmed conversion'; failures=$((failures + 1)); }
reset_state; write_cfg "$CFG_XHTTP"; CONFIRM_RC=1
call_confirm xray ALL && { fx_fail 'C1b confirm(no) must return non-zero'; failures=$((failures + 1)); }
[[ "${_XRAY_ALL_XHTTP_REMOVAL_CONFIRMED:-0}" == '0' ]] || { fx_fail 'C1b flag must stay 0 on refusal'; failures=$((failures + 1)); }
[[ "$DIE_CALLED" == '1' ]] || { fx_fail 'C1b refusal must die'; failures=$((failures + 1)); }
reset_state; write_cfg "$CFG_NO_XHTTP"; CONFIRM_RC=0
call_confirm xray ALL || { fx_fail 'C1c no-live-xhttp must return 0'; failures=$((failures + 1)); }
[[ "${_XRAY_ALL_XHTTP_REMOVAL_CONFIRMED:-0}" == '0' ]] || { fx_fail 'C1c flag must stay 0 without live XHTTP'; failures=$((failures + 1)); }
reset_state; write_cfg "$CFG_XHTTP"; CONFIRM_RC=0
call_confirm singbox ALL || { fx_fail 'C1d non-xray must return 0'; failures=$((failures + 1)); }
[[ "${_XRAY_ALL_XHTTP_REMOVAL_CONFIRMED:-0}" == '0' ]] || { fx_fail 'C1d flag must stay 0 for non-xray'; failures=$((failures + 1)); }

# C2: loader carries ports only -- never SNI, never XHTTP.
reset_state
write_env_file 'VLESS_PORT=443' 'XHTTP_PORT=8443' 'HY2_BASE_PORT=443' 'SS_PORT=2053' 'VISION_SNI=www.old.example.com'
_xray_all_load_rebuild_port_defaults
[[ "${ABOX_REBUILD_SS_PORT:-}" == '2053' ]] || { fx_fail 'C2 loader must carry SS 2053'; failures=$((failures + 1)); }
[[ "${ABOX_REBUILD_VLESS_PORT:-}" == '443' ]] || { fx_fail 'C2 loader must carry VLESS 443'; failures=$((failures + 1)); }
[[ "${ABOX_REBUILD_HY2_BASE_PORT:-}" == '443' ]] || { fx_fail 'C2 loader must carry HY2 443'; failures=$((failures + 1)); }
[[ -z "${ABOX_REBUILD_SNI_ONCE:-}" ]] || { fx_fail 'C2 loader must NOT carry SNI'; failures=$((failures + 1)); }
[[ -z "${ABOX_REBUILD_XHTTP_PORT:-}" ]] || { fx_fail 'C2 loader must NOT carry XHTTP port'; failures=$((failures + 1)); }
_f3_clear_rebuild_wizard_defaults
[[ -z "${ABOX_REBUILD_SS_PORT:-}" && -z "${ABOX_REBUILD_VLESS_PORT:-}" && -z "${ABOX_REBUILD_HY2_BASE_PORT:-}" ]] \
    || { fx_fail 'C2 clear must unset all rebuild ports'; failures=$((failures + 1)); }

# C3: full chain per matrix row -- loader -> DEF override -> SS prompt.
# $1 = env SS_PORT value (empty = missing), $2 = prompt stdin, $3 = expected.
run_chain() {
    local _ss_old="$1" _input="$2" _expect="$3"
    reset_state
    if [[ -n "$_ss_old" ]]; then write_env_file "SS_PORT=$_ss_old" 'VLESS_PORT=443' 'HY2_BASE_PORT=443'; else write_env_file 'VLESS_PORT=443' 'HY2_BASE_PORT=443'; fi
    write_cfg "$CFG_XHTTP"; CONFIRM_RC=0
    call_confirm xray ALL || return 1
    [[ "${_XRAY_ALL_XHTTP_REMOVAL_CONFIRMED:-0}" == '1' ]] || return 1
    _xray_all_load_rebuild_port_defaults
    local DEF_V_PORT=443 DEF_X_PORT=2053 DEF_H_PORT=443 DEF_S_PORT=8443
    # shellcheck disable=SC1090
    source "$TMP/def-override.sh"
    _f3_clear_rebuild_wizard_defaults
    local _got
    _got=$(printf '%b' "$_input" | ask_ss 'SS-2022' "$DEF_S_PORT")
    [[ "$_got" == "$_expect" ]]
}
run_chain '2053' '\n' '2053' || { fx_fail 'M1 old 2053 + Enter must stay 2053'; failures=$((failures + 1)); }
run_chain '9000' '\n' '9000' || { fx_fail 'M2 custom 9000 + Enter must stay 9000'; failures=$((failures + 1)); }
run_chain '' '\n' '8443' || { fx_fail 'M3a missing old SS must fall back to 8443'; failures=$((failures + 1)); }
run_chain 'abc' '\n' '8443' || { fx_fail 'M3b illegal old SS must fall back to 8443'; failures=$((failures + 1)); }
run_chain '80' '\n' '8443' || { fx_fail 'M3c reserved old SS 80 must fall back to 8443'; failures=$((failures + 1)); }
run_chain '0' '\n' '8443' || { fx_fail 'M3d old SS 0 must fall back to 8443'; failures=$((failures + 1)); }
run_chain '2053' '9443\n' '9443' || { fx_fail 'M4 explicit 9443 over a 2053 default must win'; failures=$((failures + 1)); }

# C4: fresh install -- no loader call, no rebuild vars -- stays 8443.
reset_state
DEF_V_PORT=443 DEF_X_PORT=2053 DEF_H_PORT=443 DEF_S_PORT=8443
# shellcheck disable=SC1090
source "$TMP/def-override.sh"
[[ "$DEF_S_PORT" == '8443' ]] || { fx_fail 'M5 fresh install DEF_S_PORT must stay 8443'; failures=$((failures + 1)); }
_got=$(printf '\n' | ask_ss 'SS-2022' "$DEF_S_PORT")
[[ "$_got" == '8443' ]] || { fx_fail 'M5 fresh install + Enter must be 8443'; failures=$((failures + 1)); }

# C5: deploy_xray wiring (grep on the extracted real function).
grep -Fq '_XRAY_ALL_XHTTP_REMOVAL_CONFIRMED=0' "$TMP/deploy_xray.sh" \
    || { fx_fail 'C5 deploy_xray must reset the conversion flag'; failures=$((failures + 1)); }
grep -Fq 'confirm_deployment_replacement xray "$MODE_IN"' "$TMP/deploy_xray.sh" \
    || { fx_fail 'C5 deploy_xray must call confirm_deployment_replacement'; failures=$((failures + 1)); }
grep -Fq "_xray_all_load_rebuild_port_defaults" "$TMP/deploy_xray.sh" \
    || { fx_fail 'C5 deploy_xray must call the xray rebuild port loader'; failures=$((failures + 1)); }
grep -Fq 'pre_install_setup xray "$MODE_IN" || { _f3_clear_rebuild_wizard_defaults; deployment_transaction_rollback; return 1; }' "$TMP/deploy_xray.sh" \
    || { fx_fail 'C5 deploy_xray must clear rebuild defaults on pre_install_setup failure'; failures=$((failures + 1)); }
grep -A1 -F 'pre_install_setup xray "$MODE_IN" || { _f3_clear_rebuild_wizard_defaults; deployment_transaction_rollback; return 1; }' "$TMP/deploy_xray.sh" | grep -Fq '_f3_clear_rebuild_wizard_defaults' \
    || { fx_fail 'C5 deploy_xray must clear rebuild defaults after pre_install_setup'; failures=$((failures + 1)); }
# The loader must not be reachable from a fresh-install path: the only
# call site is the flag-guarded line inside deploy_xray.
[[ "$(grep -c '_xray_all_load_rebuild_port_defaults' "$TMP/deploy_xray.sh")" == '1' ]] \
    || { fx_fail 'C5 loader must have exactly one call site in deploy_xray'; failures=$((failures + 1)); }

if (( failures == 0 )); then fx_pass 'menu-port xray ALL rebuild carries old ports'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
