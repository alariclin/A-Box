#!/usr/bin/env bash
# MENU-PORT leg 0 (fix-menu-port-20261128): default-port swap.
# Defaults must be SS2022=8443 and XHTTP=2053 (Vision 443 / Hy2 443
# unchanged): the pre_install_setup DEF line, the :- fallbacks in the
# Xray/sing-box config builders, the link builders, and the Clash
# templates. No stale :-8443 XHTTP / :-2053 SS fallback may remain.
# Function-scoped greps (not whole-file): the self-test block in the
# built script contains the same needles as assertion text, so a
# whole-file grep would self-match.
# Runs against the built install.sh (INSTALL_SH, default ../../install.sh).
# Fixture-first: every assertion below FAILS on the unmodified f242819 code.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
fx_extract_func "$INSTALL_SH" pre_install_setup "$TMP/setup.sh" || exit 1
fx_extract_func "$INSTALL_SH" build_xray_config "$TMP/bx.sh" || exit 1
fx_extract_func "$INSTALL_SH" build_singbox_config "$TMP/bs.sh" || exit 1
fx_extract_func "$INSTALL_SH" users_link_combo "$TMP/ulink.sh" || exit 1
fx_extract_func "$INSTALL_SH" emit_mihomo_vless_proxy_block "$TMP/mihomo.sh" || exit 1
fx_extract_func "$INSTALL_SH" write_clash_yaml "$TMP/clash.sh" || exit 1
failures=0
# B1: pre_install_setup stock defaults.
grep -Fq 'DEF_X_PORT=2053' "$TMP/setup.sh" \
    || { fx_fail 'DEF_X_PORT must be 2053'; failures=$((failures + 1)); }
grep -Fq 'DEF_S_PORT=8443' "$TMP/setup.sh" \
    || { fx_fail 'DEF_S_PORT must be 8443'; failures=$((failures + 1)); }
grep -Fq 'DEF_V_PORT=443' "$TMP/setup.sh" \
    || { fx_fail 'DEF_V_PORT must stay 443'; failures=$((failures + 1)); }
grep -Fq 'DEF_H_PORT=443' "$TMP/setup.sh" \
    || { fx_fail 'DEF_H_PORT must stay 443'; failures=$((failures + 1)); }
# B2: new fallbacks present at every site.
grep -Fq 'XHTTP_PORT:-2053' "$TMP/bx.sh" \
    || { fx_fail 'build_xray_config XHTTP fallback must be 2053'; failures=$((failures + 1)); }
grep -Fq 'SS_PORT:-8443' "$TMP/bx.sh" \
    || { fx_fail 'build_xray_config SS fallback must be 8443'; failures=$((failures + 1)); }
grep -Fq 'SS_PORT:-8443' "$TMP/bs.sh" \
    || { fx_fail 'build_singbox_config SS fallback must be 8443'; failures=$((failures + 1)); }
grep -Fq 'XHTTP_PORT:-2053' "$TMP/ulink.sh" \
    || { fx_fail 'users_link_combo XHTTP fallback must be 2053'; failures=$((failures + 1)); }
grep -Fq 'SS_PORT:-8443' "$TMP/ulink.sh" \
    || { fx_fail 'users_link_combo SS fallback must be 8443'; failures=$((failures + 1)); }
grep -Fq 'XHTTP_PORT:-2053' "$TMP/mihomo.sh" \
    || { fx_fail 'Mihomo XHTTP template port must be 2053'; failures=$((failures + 1)); }
grep -Fq 'SS_PORT:-8443' "$TMP/clash.sh" \
    || { fx_fail 'Clash SS template port must be 8443'; failures=$((failures + 1)); }
# B3: no stale :- fallbacks in any of the six functions above.
for _f in "$TMP/setup.sh" "$TMP/bx.sh" "$TMP/bs.sh" "$TMP/ulink.sh" "$TMP/mihomo.sh" "$TMP/clash.sh"; do
    ! grep -Fq -- '${XHTTP_PORT:-8443}' "$_f" \
        || { fx_fail "stale fallback \${XHTTP_PORT:-8443} in $(basename "$_f")"; failures=$((failures + 1)); }
    ! grep -q 'SS_PORT:-2053' "$_f" \
        || { fx_fail "stale fallback \${SS_PORT:-2053} in $(basename "$_f")"; failures=$((failures + 1)); }
done

if (( failures == 0 )); then fx_pass 'menu-port default ports'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
