#!/usr/bin/env bash
# MENU-PORT fix (20261204) negative cases: the manifest proof for a
# directory conflict must be complete, or the assert still hard-refuses
# (fail-closed). Four mutations of the S1 state in
# fx-foreign-dir-manifest.sh, one per case:
#   1. bad-digest: an F-row SHA256 does not match the live file.
#   2. extra-file: an unregistered file sits in the share dir.
#   3. no-D-row: the D row for the share dir is missing.
#   4. bad-manifest-mode: the manifest is 0640, not 0600 root-owned.
# Each case expects the assert to refuse (rc != 0) AND the helper to
# refuse, and the geo files to survive the refusal (nothing deleted).
# Runs against the built install.sh; real 04-registry functions are
# extracted from it, surroundings stubbed (same pattern as
# fx-m3b1-batch1.sh). Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-foreign-dir-neg.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
export MSGLOG

# Same abort-if-pre-existing rule as the positive fixture: never
# touch a real install.
S1_PATHS='/usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray /etc/systemd/system/xray.service'
for _p in $S1_PATHS; do
    if [[ -e "$_p" || -L "$_p" ]]; then fx_fail "pre-existing $_p; refusing to model S1 state here"; exit 1; fi
done
trap 'command rm -rf -- "$T" /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray; true' EXIT

# ---- extract the real 04 module from the built install.sh ----
S=$(grep -n '^managed_auxiliary_paths() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
E=$(grep -n '^save_firewall_rules() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
[[ -n "$S" && -n "$E" ]] || { fx_fail 'cannot locate 04 module range in install.sh'; exit 1; }
E=$((E - 1))
sed -n "${S},${E}p" "$INSTALL_SH" > "$T/mod04.sh"
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/mod04.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE: %s\n' "$*" >> "$MSGLOG"; exit 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }
path_tree_has_mountpoint() { return 1; }
path_tree_or_ancestors_mounted() { return 1; }
same_name_service_unit_path() { printf '%s' ''; return 0; }
abox_owns_service() { return 1; }
abox_owns_config_only_core_dir() { return 1; }
core_family_paths() {
    case "$1" in
        xray) printf '%s\n' /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray ;;
        sing-box) printf '%s\n' /usr/local/bin/sing-box /etc/sing-box ;;
        hysteria) printf '%s\n' /usr/local/bin/hysteria /etc/hysteria ;;
        xray-latest) printf '%s\n' /usr/local/bin/xray-latest /etc/ddr/xray-latest ;;
        *) return 1 ;;
    esac
}

# build_s1 <mutation>: (re)create the S1 state; $1 is one of
# ok | bad-digest | extra-file | no-D-row | bad-manifest-mode.
build_s1() {
    local _mut="$1" _geo_hash _site_hash
    command rm -rf -- /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray
    mkdir -p /usr/local/share/xray /usr/local/etc/xray
    printf 'fake-geoip-contents-20261204\n' > /usr/local/share/xray/geoip.dat
    printf 'fake-geosite-contents-20261204\n' > /usr/local/share/xray/geosite.dat
    printf '{"inbounds":[]}\n' > /usr/local/etc/xray/config.json
    printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
    [[ "$_mut" == 'extra-file' ]] && printf 'unregistered\n' > /usr/local/share/xray/extra.dat
    _geo_hash=$(sha256sum /usr/local/share/xray/geoip.dat | awk '{print $1}')
    _site_hash=$(sha256sum /usr/local/share/xray/geosite.dat | awk '{print $1}')
    [[ "$_mut" == 'bad-digest' ]] && _site_hash='0000000000000000000000000000000000000000000000000000000000000000'
    MANIFEST="$T/manifest.tsv"
    {
        [[ "$_mut" != 'no-D-row' ]] && printf 'D\txray\t/usr/local/share/xray\t-\n'
        printf 'F\txray\t/usr/local/share/xray/geoip.dat\t%s\n' "$_geo_hash"
        printf 'F\txray\t/usr/local/share/xray/geosite.dat\t%s\n' "$_site_hash"
        printf 'D\txray\t/usr/local/etc/xray\t-\n'
        printf 'F\txray\t/usr/local/etc/xray/config.json\t%s\n' "$(sha256sum /usr/local/etc/xray/config.json | awk '{print $1}')"
        printf 'F\txray\t/usr/local/bin/xray\t%s\n' "$(sha256sum /usr/local/bin/xray | awk '{print $1}')"
    } > "$MANIFEST"
    chmod 600 "$MANIFEST"
    [[ "$_mut" == 'bad-manifest-mode' ]] && chmod 640 "$MANIFEST"
    export ABOX_CORE_OWNERSHIP="$MANIFEST"
    ABOX_RESIDUE_TAKEOVER='xray|/usr/local/bin/xray xray|/usr/local/etc/xray'
    export ABOX_RESIDUE_TAKEOVER
}

PASS=0; FAIL=0
# run_case <label> <mutation>: assert AND helper must both refuse,
# and the geo files must survive the refusal.
run_case() {
    local _label="$1" _mut="$2" _rc=0 _hrc=0
    : > "$MSGLOG"
    build_s1 "$_mut"
    ( assert_no_foreign_core_conflicts xray ) >"$T/assert.out" 2>&1; _rc=$?
    if (( _rc != 0 )); then PASS=$((PASS+1)); echo "PASS: $_label -- assert refuses (rc=$_rc)";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label -- assert passed, expected refusal"; fi
    core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1; _hrc=$?
    if (( _hrc != 0 )); then PASS=$((PASS+1)); echo "PASS: $_label -- helper refuses (rc=$_hrc)";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label -- helper passed, expected refusal"; fi
    if [[ -f /usr/local/share/xray/geoip.dat && -f /usr/local/share/xray/geosite.dat ]]; then
        PASS=$((PASS+1)); echo "PASS: $_label -- geo files survive refusal"
    else
        FAIL=$((FAIL+1)); echo "FAIL: $_label -- geo files missing after refusal"
    fi
}

run_case 'bad-digest (F-row SHA256 mismatch)' 'bad-digest'
run_case 'extra-file (unregistered file in share dir)' 'extra-file'
run_case 'no-D-row (missing D row for share dir)' 'no-D-row'
run_case 'bad-manifest-mode (manifest 0640, not 0600)' 'bad-manifest-mode'

echo "foreign-dir-manifest-neg: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
