#!/usr/bin/env bash
# GPT-D items 3+5: _xhttp_plain_live_state must reject malformed
# protocol/decryption (false/missing protocol is not "vless",
# decryption:false is not "none"), and the three consumers
# (view_config, write_clash_yaml, write_mihomo_user_yaml) must emit
# the LIVE exact xhttp inbound's port, not the .env XHTTP_PORT.
# Fixture-first: malformed cases return 0 and the port helper /
# consumer wiring are absent on the pre-fix tree.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)" || exit 1
[[ -n "$TMP" && -d "$TMP" ]] || exit 1
trap 'rm -rf -- "$TMP"' EXIT
failures=0

fx_extract_func "$INSTALL_SH" _xhttp_plain_live_query "$TMP/query.sh" || exit 1
fx_extract_func "$INSTALL_SH" _xhttp_plain_live_state "$TMP/state.sh" || exit 1
fx_extract_func "$INSTALL_SH" _xhttp_plain_live_port "$TMP/port.sh" 2>/dev/null || : > "$TMP/port.sh"
fx_extract_func "$INSTALL_SH" valid_decimal_upto "$TMP/vdu.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_port "$TMP/vp.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_canonical_port "$TMP/vcp.sh" || exit 1

CFG="$TMP/xray.json"
users_cfg_of() { printf '%s' "$CFG"; }
jsonc_strip_comments() { cat "$1"; }
# shellcheck disable=SC1091
source "$TMP/vdu.sh"
# shellcheck disable=SC1091
source "$TMP/vp.sh"
# shellcheck disable=SC1091
source "$TMP/vcp.sh"
# shellcheck disable=SC1091
source "$TMP/query.sh"
# shellcheck disable=SC1091
source "$TMP/state.sh"
# shellcheck disable=SC1091
source "$TMP/port.sh"

mkcfg() { printf '%s' "$1" > "$CFG"; }
expect_state() { # $1=label $2=json $3=want_rc
    mkcfg "$2"
    _xhttp_plain_live_state; local rc=$?
    if [[ "$rc" == "$3" ]]; then fx_pass "$1: state rc=$rc"; else
        fx_fail "$1: state rc=$rc want $3"; failures=$((failures + 1)); fi
}
expect_port() { # $1=label $2=json $3=want_port_or_empty
    mkcfg "$2"
    local out='' rc=0
    out=$(_xhttp_plain_live_port 2>/dev/null) || rc=$?
    if [[ -n "$3" && "$rc" == 0 && "$out" == "$3" ]]; then fx_pass "$1: live port $out"
    elif [[ -z "$3" && "$rc" != 0 ]]; then fx_pass "$1: no live port (rc=$rc)"
    else fx_fail "$1: port=[$out] rc=$rc want [$3]"; failures=$((failures + 1)); fi
}

BASE='"tag":"xhttp","streamSettings":{"network":"xhttp"}'
expect_state 'valid none' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"port\":2053,\"settings\":{\"decryption\":\"none\"}}]}" 0
expect_state 'valid absent decryption' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"port\":2053,\"settings\":{}}]}" 0
expect_state 'protocol false' "{\"inbounds\":[{\"protocol\":false,$BASE,\"port\":2053,\"settings\":{\"decryption\":\"none\"}}]}" 1
expect_state 'protocol missing' "{\"inbounds\":[{$BASE,\"port\":2053,\"settings\":{\"decryption\":\"none\"}}]}" 1
expect_state 'decryption false' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"port\":2053,\"settings\":{\"decryption\":false}}]}" 1
expect_state 'decryption enc' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"port\":2053,\"settings\":{\"decryption\":\"mlkem768x25519plus\"}}]}" 1

expect_port 'live differs from env' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"port\":9443,\"settings\":{\"decryption\":\"none\"}}]}" 9443
expect_port 'string port' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"port\":\"9443\",\"settings\":{}}]}" 9443
expect_port 'invalid port' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"port\":\"env:X\",\"settings\":{}}]}" ''
expect_port 'missing port' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"settings\":{}}]}" ''
expect_port 'ambiguous ports' "{\"inbounds\":[{\"protocol\":\"vless\",$BASE,\"port\":9443,\"settings\":{}},{\"protocol\":\"vless\",$BASE,\"port\":9444,\"settings\":{}}]}" ''
expect_port 'no inbound' '{"inbounds":[]}' ''

# Consumer wiring: all three resolve the live port; view URI/JSON use
# it instead of the .env value.
for f in view_config write_clash_yaml write_mihomo_user_yaml; do
    fx_extract_func "$INSTALL_SH" "$f" "$TMP/fn.sh" || { fx_fail "$f extract"; failures=$((failures + 1)); continue; }
    if grep -qF '_xhttp_plain_live_port' "$TMP/fn.sh"; then
        fx_pass "$f resolves live xhttp port"
    else
        fx_fail "$f does not resolve live xhttp port"; failures=$((failures + 1))
    fi
done
fx_extract_func "$INSTALL_SH" view_config "$TMP/fn.sh" || exit 1
if grep -F 'XHTTP_URL=' "$TMP/fn.sh" | grep -qF '${_xhttp_live_port'; then
    fx_pass 'view URI uses live port'
else
    fx_fail 'view URI does not use live port'; failures=$((failures + 1))
fi
if grep -qF '"port": "${_xhttp_live_port' "$TMP/fn.sh"; then
    fx_pass 'view JSON uses live port'
else
    fx_fail 'view JSON does not use live port'; failures=$((failures + 1))
fi

if (( failures == 0 )); then printf 'ALL PASS\n'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
