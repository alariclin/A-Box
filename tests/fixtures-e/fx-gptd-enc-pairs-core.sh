#!/usr/bin/env bash
# GPT-D item4: selected_port_pairs must not reserve ENC ports when the
# deploy target core is sing-box (ENC is xray-only; a retained
# VLESS_ENC=1 after switching cores dup-blocked the wizard).
# CORE_IN (dynamic scope from pre_install_setup) wins over CORE;
# no core information keeps the old behaviour.
# Fixture-first: the sing-box cases FAIL on the pre-fix tree.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)" || exit 1
[[ -n "$TMP" && -d "$TMP" ]] || exit 1
trap 'rm -rf -- "$TMP"' EXIT
failures=0

fx_extract_func "$INSTALL_SH" add_port_pair "$TMP/add.sh" || exit 1
fx_extract_func "$INSTALL_SH" selected_port_pairs "$TMP/pairs.sh" || exit 1
hy2_http01_enabled() { return 1; }
# shellcheck disable=SC1091
source "$TMP/add.sh"
# shellcheck disable=SC1091
source "$TMP/pairs.sh"

run_case() { # $1=label $2=want_enc(yes/no) $3..=env assignments
    local label="$1" want="$2"; shift 2
    local out
    out=$(env -i PATH="$PATH" VLESS_ENC=1 VLESS_ENC_PORT=24443 VLESS_ENC_XHTTP_PORT=24444 \
        VLESS_PORT=443 MODE_IN=VISION_XHTTP "$@" bash -c '
        hy2_http01_enabled() { return 1; }
        source "$1"; source "$2"; selected_port_pairs' _ "$TMP/add.sh" "$TMP/pairs.sh")
    if [[ "$want" == yes ]]; then
        if grep -qx 'tcp/24443' <<< "$out" && grep -qx 'tcp/24444' <<< "$out"; then
            fx_pass "$label: ENC ports reserved"
        else fx_fail "$label: ENC ports missing in [$out]"; failures=$((failures + 1)); fi
    else
        if grep -qE '^tcp/2444[34]$' <<< "$out"; then
            fx_fail "$label: ENC ports reserved for sing-box target [$out]"; failures=$((failures + 1))
        else fx_pass "$label: ENC ports not reserved"; fi
    fi
}

run_case 'CORE_IN=singbox' no CORE_IN=singbox
run_case 'CORE=singbox' no CORE=singbox
run_case 'CORE_IN=xray overrides CORE=singbox' yes CORE_IN=xray CORE=singbox
run_case 'CORE_IN=xray' yes CORE_IN=xray
run_case 'no core info (old behaviour)' yes

if (( failures == 0 )); then printf 'ALL PASS\n'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
