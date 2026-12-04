#!/usr/bin/env bash
# ARB M1 (20261204): the manifest is re-opened by path for every awk
# call, so one verification can mix two manifest versions.
#
# Setup: live dir has geoip.dat + geosite.dat, both with correct
# content. Two manifest versions, NEITHER of which alone accepts:
#   v1: D row for the dir + F row for geoip.dat + a STALE F row for a
#       nonexistent ghost.dat (walk passes, stale refuses).
#   v2: D row for the dir + F row for geoip.dat, NO F row for
#       geosite.dat, no ghost (walk refuses: geosite has no digest).
# A concurrent writer (simulated by a PATH shim `awk` that atomically
# swaps v2 into place just before the stale query runs) makes the
# pre-fix helper read the walk from v1 and the stale check from v2:
# it ACCEPTS although the manifest in force at the end (v2) does not
# register the tree, and v1 did not describe it either.
# Post-fix the helper reads a single snapshot taken before the first
# check, so the verdict matches v1 (refuses on the ghost row).
# Controls (no shim): v1 alone refuses, v2 alone refuses.
# Runs against the built install.sh; real 04-registry functions are
# extracted from it, surroundings stubbed (same pattern as
# fx-foreign-dir-manifest.sh). Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-arb-m1.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
export MSGLOG

if [[ -e /usr/local/share/xray || -L /usr/local/share/xray ]]; then fx_fail 'pre-existing /usr/local/share/xray; refusing to model S1 state here'; exit 1; fi
trap 'command rm -rf -- "$T" /usr/local/share/xray; true' EXIT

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
        *) return 1 ;;
    esac
}

# Live tree (never changes during this fixture).
command rm -rf -- /usr/local/share/xray
mkdir -p /usr/local/share/xray
printf 'fake-geoip-contents-20261204\n' > /usr/local/share/xray/geoip.dat
printf 'fake-geosite-contents-20261204\n' > /usr/local/share/xray/geosite.dat
GEO_HASH=$(sha256sum /usr/local/share/xray/geoip.dat | awk '{print $1}')
SITE_HASH=$(sha256sum /usr/local/share/xray/geosite.dat | awk '{print $1}')
ZERO_HASH='0000000000000000000000000000000000000000000000000000000000000000'

# v1: walk passes (D + both F rows), stale refuses (ghost F row).
{
    printf 'D\txray\t/usr/local/share/xray\t-\n'
    printf 'F\txray\t/usr/local/share/xray/geoip.dat\t%s\n' "$GEO_HASH"
    printf 'F\txray\t/usr/local/share/xray/geosite.dat\t%s\n' "$SITE_HASH"
    printf 'F\txray\t/usr/local/share/xray/ghost.dat\t%s\n' "$ZERO_HASH"
} > "$T/v1.tsv"
# v2: walk refuses (no F row for geosite.dat), stale would pass.
{
    printf 'D\txray\t/usr/local/share/xray\t-\n'
    printf 'F\txray\t/usr/local/share/xray/geoip.dat\t%s\n' "$GEO_HASH"
} > "$T/v2.tsv"
chmod 600 "$T/v1.tsv" "$T/v2.tsv"

PASS=0; FAIL=0
expect() { # expect <label> <want-rc>
    local _label="$1" _want="$2" _rc=0
    core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1 || _rc=$?
    if [[ "$_rc" == "$_want" ]]; then PASS=$((PASS+1)); echo "PASS: $_label (rc=$_rc)";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (rc=$_rc, want $_want)"; fi
}

# Controls: each version alone refuses.
cp -- "$T/v1.tsv" "$T/manifest.tsv"; chmod 600 "$T/manifest.tsv"
export ABOX_CORE_OWNERSHIP="$T/manifest.tsv"
expect 'control: v1 alone refuses (stale ghost row)' 1
cp -- "$T/v2.tsv" "$T/manifest.tsv"; chmod 600 "$T/manifest.tsv"
expect 'control: v2 alone refuses (geosite has no F row)' 1

# Mixed run: start on v1; the awk shim atomically swaps v2 into place
# just before the stale query (recognised by 'index($3' in its program).
cp -- "$T/v1.tsv" "$T/manifest.tsv"; chmod 600 "$T/manifest.tsv"
mkdir -p "$T/shim1"
cat > "$T/shim1/awk" <<'EOF_SHIM'
#!/bin/bash
for _a in "$@"; do
    case "$_a" in *'index($3'*)
        if [[ ! -e "$ARB_SWAPPED" ]]; then : > "$ARB_SWAPPED"; mv -f -- "$ARB_V2" "$ABOX_CORE_OWNERSHIP"; fi
        ;;
    esac
done
exec /usr/bin/awk "$@"
EOF_SHIM
chmod 755 "$T/shim1/awk"
export ARB_V2="$T/v2.tsv" ARB_SWAPPED="$T/swapped.flag"
rm -f -- "$ARB_SWAPPED"
PATH="$T/shim1:$PATH" core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1; _rcm=$?
if [[ "$_rcm" == 1 ]]; then PASS=$((PASS+1)); echo 'PASS: M1: mixed-version read refuses (rc=1)';
else FAIL=$((FAIL+1)); echo "FAIL: M1: mixed-version read accepted (rc=$_rcm, want 1)"; fi

echo "arb-m1-mixed: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
