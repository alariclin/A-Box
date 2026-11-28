#!/usr/bin/env bash
# MENU-PORT leg 0 (fix-menu-port-20261128): main-menu layout.
# Menu 2 must be VLESS+SS2022 (not XHTTP), menu 5 must be the Xray 3-in-1
# without XHTTP, and menu 18 (More Protocols) must gain an XHTTP direct
# entry. Also pins the Xray ALL composition: the xhttp inbound must not be
# added for mode ALL (that is what makes menu 5 a 3-in-1).
# Runs against the built install.sh (INSTALL_SH, default ../../install.sh).
# Fixture-first: every assertion below FAILS on the unmodified f242819 code.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
fx_extract_func "$INSTALL_SH" main_loop "$TMP/main_loop.sh" || exit 1
fx_extract_func "$INSTALL_SH" other_protocols_menu "$TMP/opm.sh" || exit 1
fx_extract_func "$INSTALL_SH" build_xray_config "$TMP/bx.sh" || exit 1
fx_extract_func "$INSTALL_SH" build_singbox_config "$TMP/bs.sh" || exit 1
failures=0

# A1: menu 2 dispatches VLESS_SS.
grep -Fq '2) deploy_xray VLESS_SS' "$TMP/main_loop.sh" \
    || { fx_fail 'menu 2 must dispatch deploy_xray VLESS_SS'; failures=$((failures + 1)); }
# A2: menu 2 Xray-column label is VLESS + SS-2022 (checked on the label
# directly after the "2." marker, so the sing-box column 7 text on the
# same line cannot mask a wrong Xray label).
grep -Eq '\$\{CYAN\}2\.\$\{NC\} +VLESS \+ SS-2022' "$TMP/main_loop.sh" \
    || { fx_fail 'menu 2 Xray label must be VLESS + SS-2022'; failures=$((failures + 1)); }
# A3: no XHTTP label remains in the main-menu 1-10 rows.
! grep -q 'VLESS-XHTTP-Reality' "$TMP/main_loop.sh" \
    || { fx_fail 'main menu must not list VLESS-XHTTP-Reality in rows 1-10'; failures=$((failures + 1)); }
# A4: menu 5 is the Xray 3-in-1 (zh + en spellings), no 4-in-1 left.
grep -Eq '\$\{CYAN\}5\.\$\{NC\} +全协议三合一 \(Xray\+Hy2\)' "$TMP/main_loop.sh" \
    || { fx_fail 'menu 5 zh label must be 全协议三合一 (Xray+Hy2)'; failures=$((failures + 1)); }
grep -Eq 'All protocols: 3-in-1 \(Xray\+Hy2\)' "$TMP/main_loop.sh" \
    || { fx_fail 'menu 5 en label must be All protocols: 3-in-1 (Xray+Hy2)'; failures=$((failures + 1)); }
! grep -q '四合一' "$TMP/main_loop.sh" \
    || { fx_fail 'main menu must not list 四合一 in rows 1-10'; failures=$((failures + 1)); }
! grep -q '4-in-1' "$TMP/main_loop.sh" \
    || { fx_fail 'main menu must not list 4-in-1 in rows 1-10'; failures=$((failures + 1)); }
# A5: Xray ALL must not add the xhttp inbound (the jq guard line that adds
# [xhttp] must not mention ALL).
_bx_xhttp_line="$(grep -F '. + [xhttp]' "$TMP/bx.sh" || true)"
[[ -n "$_bx_xhttp_line" ]] \
    || { fx_fail 'build_xray_config xhttp guard line not found'; failures=$((failures + 1)); }
case "$_bx_xhttp_line" in
    *ALL*) fx_fail 'Xray ALL must not include the xhttp inbound'; failures=$((failures + 1)) ;;
esac
# A5b: Q1 VLESS_SS baseline pins (pass on unmodified code: the composition
# is already correct, the menu wiring is what changes). The vision and ss
# guards must include VLESS_SS; the xhttp guard must not.
_bx_vision_line="$(grep -F '. + [vision]' "$TMP/bx.sh" || true)"
_bx_ss_line="$(grep -F '. + [ss]' "$TMP/bx.sh" || true)"
case "$_bx_vision_line" in
    *VLESS_SS*) : ;;
    *) fx_fail 'build_xray_config vision guard must include VLESS_SS'; failures=$((failures + 1)) ;;
esac
case "$_bx_ss_line" in
    *VLESS_SS*) : ;;
    *) fx_fail 'build_xray_config ss guard must include VLESS_SS'; failures=$((failures + 1)) ;;
esac
case "$_bx_xhttp_line" in
    *VLESS_SS*) fx_fail 'build_xray_config xhttp guard must not include VLESS_SS'; failures=$((failures + 1)) ;;
esac
_bx_sb_vision_line="$(grep -F '. + [vision("vision")]' "$TMP/bs.sh" || true)"
_bx_sb_ss_line="$(grep -F '. + [ss("ss")]' "$TMP/bs.sh" || true)"
case "$_bx_sb_vision_line" in
    *VLESS_SS*) : ;;
    *) fx_fail 'build_singbox_config vision guard must include VLESS_SS'; failures=$((failures + 1)) ;;
esac
case "$_bx_sb_ss_line" in
    *VLESS_SS*) : ;;
    *) fx_fail 'build_singbox_config ss guard must include VLESS_SS'; failures=$((failures + 1)) ;;
esac
# A6: menu 18 (More Protocols) lists an XHTTP direct entry and dispatches it.
grep -qi 'xhttp' "$TMP/opm.sh" \
    || { fx_fail 'menu 18 must list an XHTTP entry'; failures=$((failures + 1)); }
grep -Fq 'deploy_xray XHTTP' "$TMP/opm.sh" \
    || { fx_fail 'menu 18 XHTTP entry must dispatch deploy_xray XHTTP'; failures=$((failures + 1)); }
# Control: sing-box ALL never had an xhttp inbound definition; it must stay that way.
! grep -q 'def xhttp' "$TMP/bs.sh" \
    || { fx_fail 'sing-box builder must not define an xhttp inbound'; failures=$((failures + 1)); }

if (( failures == 0 )); then fx_pass 'menu-port menu layout'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
