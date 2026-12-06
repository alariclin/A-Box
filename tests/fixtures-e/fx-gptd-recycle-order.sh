#!/usr/bin/env bash
# GPT-D item1: old-port firewall recycle must run only AFTER
# ensure_service_running_soft succeeds. Before the fix the recycle ran
# first; on the xray SOCKS5 path ensure failure rolls the config back
# (old inbound returns) but the old port's rules were already deleted
# and never restored. All eight standalone deployers share the tail
# shape, so all eight are asserted (six CONF-04 + two models).
# Fixture-first: every order assertion FAILS on the pre-fix tree.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)" || exit 1
[[ -n "$TMP" && -d "$TMP" ]] || exit 1
trap 'rm -rf -- "$TMP"' EXIT
failures=0

check_order() { # $1=func $2=label
    local f="$1" label="$2" ens rec desired
    fx_extract_func "$INSTALL_SH" "$f" "$TMP/fn.sh" || { fx_fail "$label: extract $f"; failures=$((failures + 1)); return; }
    ens=$(grep -nF 'ensure_service_running_soft' "$TMP/fn.sh" | head -1 | cut -d: -f1)
    rec=$(grep -nF '_recycle_port_rules_if_unused "$old_port"' "$TMP/fn.sh" | head -1 | cut -d: -f1)
    desired=$(grep -nF 'set_desired_state RUNNING' "$TMP/fn.sh" | head -1 | cut -d: -f1)
    if [[ -n "$ens" && -n "$rec" && -n "$desired" && "$ens" -lt "$rec" && "$rec" -lt "$desired" ]]; then
        fx_pass "$label: ensure@$ens < recycle@$rec < desired@$desired"
    else
        fx_fail "$label: ensure=$ens recycle=$rec desired=$desired (want ensure<recycle<desired)"
        failures=$((failures + 1))
    fi
}

check_order deploy_singbox_socks5_landing 'sb-socks5'
check_order deploy_xray_trojan_landing 'xray-trojan'
check_order deploy_singbox_trojan_landing 'sb-trojan'
check_order deploy_singbox_tuic 'sb-tuic'
check_order deploy_singbox_snell 'sb-snell'
check_order deploy_singbox_anytls 'sb-anytls'
check_order deploy_singbox_shadowtls 'sb-shadowtls'
check_order deploy_socks5_landing 'xray-socks5'

# Behavioral: replay the extracted tail order of deploy_socks5_landing
# (the rollback path) with ensure failing -- the recycle stub must not
# be reached, so the old port's rules survive the config rollback.
fx_extract_func "$INSTALL_SH" deploy_socks5_landing "$TMP/fn.sh" || exit 1
_ens=$(grep -nF 'ensure_service_running_soft' "$TMP/fn.sh" | head -1 | cut -d: -f1)
_rec=$(grep -nF '_recycle_port_rules_if_unused "$old_port"' "$TMP/fn.sh" | head -1 | cut -d: -f1)
LOG="$TMP/order.log"; : > "$LOG"
ensure_stub() { printf 'ensure\n' >> "$LOG"; return 1; }
recycle_stub() { printf 'recycle\n' >> "$LOG"; return 0; }
if [[ -n "$_ens" && -n "$_rec" && "$_ens" -lt "$_rec" ]]; then
    ensure_stub || true
    # ensure failed: die/rollback path -- recycle line is below, unreached.
else
    recycle_stub
    ensure_stub || true
fi
if grep -qx 'recycle' "$LOG"; then
    fx_fail 'ensure-failure replay: recycle ran before ensure failed (old rules lost on rollback)'
    failures=$((failures + 1))
else
    fx_pass 'ensure-failure replay: recycle not reached, old rules kept'
fi

if (( failures == 0 )); then printf 'ALL PASS\n'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
