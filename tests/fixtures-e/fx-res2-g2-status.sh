#!/usr/bin/env bash
# Group 2 (F-S1-02 observation 2, LIM-FS102-2): `--vless-enc status`
# names an XHTTP port that does not exist.
#
# Mechanism (baseline src/07-core-deploy.sh vless_enc_status): the ON
# branch always prints `vless_enc_status_on` with BOTH .env ports
# (VLESS_ENC_PORT and VLESS_ENC_XHTTP_PORT), even when the live config
# has only one ENC leg -- a default ALL deploy has no xhttp-enc
# inbound, yet status claims "Vision-ENC port 24139, XHTTP-ENC port
# 20414". The function already computes _has_vision_enc /
# _has_xhttp_enc from the live config; the message must name only the
# legs actually present (mirroring the enable success message, which
# already has three variants). The fix adds two i18n keys
# (vless_enc_status_on_vision / vless_enc_status_on_xhttp, six arms
# each) and selects the variant by the live-config legs.
#
# Method: drive the REAL vless_enc_status extracted from the built
# install.sh, with the real tr_msg/tprintf, a stubbed env loader, a
# stubbed service check and no residual rules. FAILS on unfixed code
# (vision-only status names the absent 20414).
# Run: bash fx-res2-g2-status.sh (via fx-run-all.sh).
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/res2-g2.XXXXXX)"; chmod 755 "$T"
trap 'command rm -rf -- "$T"' EXIT
export ABOX_ENV="$T/.env"
export XRAY_SLOT_CFG="$T/config.json"

for _fn in vless_enc_status jsonc_strip_comments; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done
fx_extract_i18n "$T/i18n.sh" || exit 1
# shellcheck disable=SC1091
source "$T/i18n.sh"
fx_extract_colors "$T/colors.sh" || exit 1
# shellcheck disable=SC1091
source "$T/colors.sh"

# Stubs: load the .env for real (it only holds the three ENC keys);
# service is running; no residual firewall rules.
load_abox_env() { set -a; source "$1"; set +a; return 0; }
is_service_running() { return 0; }
_vless_enc_fw_residual() { return 1; }
msg() { printf '%s\n' "$*" >> "$T/status.out"; }

_pass=0; _fail=0
check() { # check <name> <test...>
    local _name="$1"; shift
    if "$@" >/dev/null 2>&1; then _pass=$(( _pass + 1 )); printf 'PASS: %s\n' "$_name";
    else _fail=$(( _fail + 1 )); printf 'FAIL: %s\n' "$_name"; fi
}
run_status() {
    : > "$T/status.out"
    vless_enc_status >/dev/null 2>&1
    cat "$T/status.out"
}

# --- A: vision-only deploy (the S1 observation): status must name
# 24139 and must NOT name the absent XHTTP port 20414.
printf "VLESS_ENC='1'\nVLESS_ENC_PORT='24139'\nVLESS_ENC_XHTTP_PORT='20414'\n" > "$ABOX_ENV"
printf '%s\n' '{"inbounds": [{"tag": "vision-enc", "protocol": "vless", "port": 24139}]}' > "$XRAY_SLOT_CFG"
_out="$(run_status)"
check "A: vision-only status names the live 24139 leg" sh -c 'printf "%s" "$0" | grep -q 24139' "$_out"
check "A: vision-only status does not name absent XHTTP 20414" sh -c '! printf "%s" "$0" | grep -q 20414' "$_out"

# --- B: both legs present: status names both ports (no regression).
printf '%s\n' '{"inbounds": [{"tag": "vision-enc", "protocol": "vless", "port": 24139}, {"tag": "xhttp-enc", "protocol": "vless", "port": 20414}]}' > "$XRAY_SLOT_CFG"
_out="$(run_status)"
check "B: both-leg status names 24139" sh -c 'printf "%s" "$0" | grep -q 24139' "$_out"
check "B: both-leg status names 20414" sh -c 'printf "%s" "$0" | grep -q 20414' "$_out"

# --- C: xhttp-only deploy: status must name 20414, not 24139.
printf '%s\n' '{"inbounds": [{"tag": "xhttp-enc", "protocol": "vless", "port": 20414}]}' > "$XRAY_SLOT_CFG"
_out="$(run_status)"
check "C: xhttp-only status names the live 20414 leg" sh -c 'printf "%s" "$0" | grep -q 20414' "$_out"
check "C: xhttp-only status does not name absent Vision 24139" sh -c '! printf "%s" "$0" | grep -q 24139' "$_out"

# --- D: disabled: status still says disabled (no regression).
printf "VLESS_ENC='0'\nVLESS_ENC_PORT='24139'\nVLESS_ENC_XHTTP_PORT='20414'\n" > "$ABOX_ENV"
printf '%s\n' '{"inbounds": []}' > "$XRAY_SLOT_CFG"
_out="$(run_status)"
check "D: disabled status says not enabled" sh -c 'printf "%s" "$0" | grep -q "未启用"' "$_out"

printf 'G2: %s passed, %s failed\n' "$_pass" "$_fail"
(( _fail == 0 ))
