#!/usr/bin/env bash
# ARB M6 (20261204): a file added after enumeration is invisible.
#
# GPT claim (r1.out Q1-7): the temp file holds a path list, not an
# atomic snapshot; a file landing in the dir after `find` ran is not
# in the list, and the stale check only looks from the manifest to
# live entries, so it never notices the newcomer.
# Fault injection: a PATH shim `find` that, on its FIRST call only,
# plants an unregistered file in the dir right after the real find
# returns. Pre-fix the helper accepts the dir although the unregistered
# file already exists when it returns. Post-fix the helper re-enumerates
# before returning and refuses. A control run without the shim accepts.
# Runs against the built install.sh; real 04-registry functions are
# extracted from it, surroundings stubbed (same pattern as
# fx-foreign-dir-manifest.sh). Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-arb-m6.XXXXXX)"; chmod 755 "$T"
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

# Valid tree + valid manifest.
command rm -rf -- /usr/local/share/xray
mkdir -p /usr/local/share/xray
printf 'fake-geoip-contents-20261204\n' > /usr/local/share/xray/geoip.dat
printf 'fake-geosite-contents-20261204\n' > /usr/local/share/xray/geosite.dat
MANIFEST="$T/manifest.tsv"
{
    printf 'D\txray\t/usr/local/share/xray\t-\n'
    printf 'F\txray\t/usr/local/share/xray/geoip.dat\t%s\n' "$(sha256sum /usr/local/share/xray/geoip.dat | awk '{print $1}')"
    printf 'F\txray\t/usr/local/share/xray/geosite.dat\t%s\n' "$(sha256sum /usr/local/share/xray/geosite.dat | awk '{print $1}')"
} > "$MANIFEST"
chmod 600 "$MANIFEST"
export ABOX_CORE_OWNERSHIP="$MANIFEST"

PASS=0; FAIL=0

# Control: no concurrent writer, the helper accepts.
core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1; _rcc=$?
if [[ "$_rcc" == 0 ]]; then PASS=$((PASS+1)); echo 'PASS: control: valid manifest accepted (rc=0)';
else FAIL=$((FAIL+1)); echo "FAIL: control: valid manifest refused (rc=$_rcc, want 0)"; fi

# Injected run: the find shim plants planted.dat right after the first
# enumeration. The planted file must be visible to the verdict.
mkdir -p "$T/shim6"
cat > "$T/shim6/find" <<'EOF_SHIM'
#!/bin/bash
/usr/bin/find "$@"; _rc=$?
_c=$(cat "$ARB_FIND_COUNT" 2>/dev/null || echo 0); _c=$((_c + 1)); echo "$_c" > "$ARB_FIND_COUNT"
if [[ "$_c" == 1 ]]; then printf 'planted\n' > "$ARB_PLANT_DIR/planted.dat"; fi
exit "$_rc"
EOF_SHIM
chmod 755 "$T/shim6/find"
export ARB_FIND_COUNT="$T/find.count" ARB_PLANT_DIR=/usr/local/share/xray
rm -f -- "$ARB_FIND_COUNT" /usr/local/share/xray/planted.dat
PATH="$T/shim6:$PATH" core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1; _rcm=$?
if [[ "$_rcm" == 1 ]]; then PASS=$((PASS+1)); echo 'PASS: M6: file added after enumeration refuses (rc=1)';
else FAIL=$((FAIL+1)); echo "FAIL: M6: file added after enumeration accepted (rc=$_rcm, want 1)"; fi
# The planted file really is there (the verdict missed it, not the setup).
if [[ -f /usr/local/share/xray/planted.dat ]]; then PASS=$((PASS+1)); echo 'PASS: M6: planted file present at verdict time';
else FAIL=$((FAIL+1)); echo 'FAIL: M6: planted file missing; injection did not run'; fi

echo "arb-m6-enum: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
