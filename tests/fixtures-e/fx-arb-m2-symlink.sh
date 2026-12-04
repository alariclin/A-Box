#!/usr/bin/env bash
# ARB M2 (20261204): ancestor symlink gap in core_dir_managed_registered.
#
# GPT claim (r1.out Q1-2): only the final component is checked
# (`[[ -d "$dir" && ! -L "$dir" ]]`); an ancestor of the input dir
# that is a symlink to another tree still passes, as does a symlinked
# ancestor of the manifest path (the manifest gate checks only the
# final component too).
#   A: dir $T/dlink/share/xray where dlink -> dreal; manifest rows
#      use the dlink path. Pre-fix the helper accepts it.
#   B: manifest $T/mlink/manifest.tsv where mlink -> mreal; the dir
#      itself is a real path. Pre-fix the helper accepts it.
# Each case expects the helper to REFUSE (rc=1). A control with real
# paths is accepted. Runs against the built install.sh; real
# 04-registry functions are extracted from it, surroundings stubbed
# (same pattern as fx-foreign-dir-manifest.sh). Exits non-zero on any
# failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-arb-m2.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
export MSGLOG
trap 'command rm -rf -- "$T"; true' EXIT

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

# build_tree <dir>: geo files under <dir>; prints nothing.
build_tree() {
    local _d="$1"
    mkdir -p -- "$_d"
    printf 'fake-geoip-contents-20261204\n' > "$_d/geoip.dat"
    printf 'fake-geosite-contents-20261204\n' > "$_d/geosite.dat"
}

# build_manifest <dir> <manifest>: D row for <dir> + matching F rows.
build_manifest() {
    local _d="$1" _m="$2"
    {
        printf 'D\txray\t%s\t-\n' "$_d"
        printf 'F\txray\t%s/geoip.dat\t%s\n' "$_d" "$(sha256sum "$_d/geoip.dat" | awk '{print $1}')"
        printf 'F\txray\t%s/geosite.dat\t%s\n' "$_d" "$(sha256sum "$_d/geosite.dat" | awk '{print $1}')"
    } > "$_m"
    chmod 600 "$_m"
}

PASS=0; FAIL=0
expect() { # expect <label> <want-rc> <dir>
    local _label="$1" _want="$2" _dir="$3" _rc=0
    core_dir_managed_registered xray "$_dir" >/dev/null 2>&1 || _rc=$?
    if [[ "$_rc" == "$_want" ]]; then PASS=$((PASS+1)); echo "PASS: $_label (rc=$_rc)";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (rc=$_rc, want $_want)"; fi
}

# Control: real paths, no symlinks anywhere.
build_tree "$T/real/share/xray"
build_manifest "$T/real/share/xray" "$T/manifest.tsv"
export ABOX_CORE_OWNERSHIP="$T/manifest.tsv"
expect 'control: real dir + real manifest accepted' 0 "$T/real/share/xray"

# Case A: an ANCESTOR of the dir is a symlink to another tree.
mkdir -p "$T/dreal"
build_tree "$T/dreal/share/xray"
ln -s "$T/dreal" "$T/dlink"
build_manifest "$T/dlink/share/xray" "$T/manifest-a.tsv"
export ABOX_CORE_OWNERSHIP="$T/manifest-a.tsv"
expect 'M2-A: dir under symlinked ancestor refuses' 1 "$T/dlink/share/xray"

# Case B: an ANCESTOR of the manifest path is a symlink.
mkdir -p "$T/mreal"
build_manifest "$T/real/share/xray" "$T/mreal/manifest.tsv"
ln -s "$T/mreal" "$T/mlink"
export ABOX_CORE_OWNERSHIP="$T/mlink/manifest.tsv"
expect 'M2-B: manifest under symlinked ancestor refuses' 1 "$T/real/share/xray"

echo "arb-m2-symlink: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
