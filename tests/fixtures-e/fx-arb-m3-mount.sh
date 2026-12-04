#!/usr/bin/env bash
# ARB M3 (20261204): mount gap in core_dir_managed_registered.
#
# GPT claim (r1.out Q1-3): type + SHA256 prove the currently visible
# content, not that the underlying storage is A-Box-owned. If the
# candidate dir (or an ancestor) is bind-mounted to a shared geo tree
# whose content happens to match the manifest, the filter passes and
# later deploy writes land on the shared backend. A single-file bind
# mount passes the same way. The dir filter has no mount guard,
# although the orphan delete path does (path_tree_or_ancestors_mounted).
# Each bind case expects the helper to REFUSE (rc=1). The control
# (same tree, no bind) is accepted. Binds are made inside `unshare -rm`
# (private mount namespace; the host mount table is untouched), and the
# REAL mount helpers are sourced from the built install.sh (not the
# return-1 stubs the other fixtures use).
# Runs against the built install.sh. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }
command -v unshare >/dev/null 2>&1 || { fx_fail 'unshare required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-arb-m3.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
export MSGLOG

if [[ -e /usr/local/share/xray || -L /usr/local/share/xray ]]; then fx_fail 'pre-existing /usr/local/share/xray; refusing to model S1 state here'; exit 1; fi
trap 'command rm -rf -- "$T" /usr/local/share/xray; true' EXIT

# ---- extract the real 04 module + the real mount helpers ----
S=$(grep -n '^managed_auxiliary_paths() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
E=$(grep -n '^save_firewall_rules() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
[[ -n "$S" && -n "$E" ]] || { fx_fail 'cannot locate 04 module range in install.sh'; exit 1; }
E=$((E - 1))
sed -n "${S},${E}p" "$INSTALL_SH" > "$T/mod04.sh"
fx_extract_func "$INSTALL_SH" path_is_mountpoint "$T/mount1.sh" || { fx_fail 'cannot extract path_is_mountpoint'; exit 1; }
fx_extract_func "$INSTALL_SH" path_tree_has_mountpoint "$T/mount2.sh" || { fx_fail 'cannot extract path_tree_has_mountpoint'; exit 1; }
fx_extract_func "$INSTALL_SH" path_tree_or_ancestors_mounted "$T/mount3.sh" || { fx_fail 'cannot extract path_tree_or_ancestors_mounted'; exit 1; }
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/mount1.sh"
# shellcheck disable=SC1091
source "$T/mount2.sh"
# shellcheck disable=SC1091
source "$T/mount3.sh"
# shellcheck disable=SC1091
source "$T/mod04.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule; the mount
# helpers are deliberately NOT stubbed here) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE: %s\n' "$*" >> "$MSGLOG"; exit 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }
same_name_service_unit_path() { printf '%s' ''; return 0; }
abox_owns_service() { return 1; }
abox_owns_config_only_core_dir() { return 1; }
core_family_paths() {
    case "$1" in
        xray) printf '%s\n' /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray ;;
        *) return 1 ;;
    esac
}

# ---- live tree + manifest (content-identical copies for bind sources) ----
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
# Bind sources with byte-identical content (same digests as live).
mkdir -p "$T/src" "$T/anc/share/xray"
cp -- /usr/local/share/xray/geoip.dat /usr/local/share/xray/geosite.dat "$T/src/"
cp -- /usr/local/share/xray/geoip.dat "$T/srcfile"
cp -- /usr/local/share/xray/geoip.dat /usr/local/share/xray/geosite.dat "$T/anc/share/xray/"

# Inner script: runs inside `unshare -rm`, binds per $1, runs the helper.
cat > "$T/inner.sh" <<'EOF_INNER'
#!/bin/bash
set -u
T="$1"; MODE="$2"
source "$T/colors.sh"
source "$T/mount1.sh"
source "$T/mount2.sh"
source "$T/mount3.sh"
source "$T/mod04.sh"
msg() { printf '%s\n' "$*" >> "$T/msg.log"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE: %s\n' "$*" >> "$T/msg.log"; exit 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }
same_name_service_unit_path() { printf '%s' ''; return 0; }
abox_owns_service() { return 1; }
abox_owns_config_only_core_dir() { return 1; }
core_family_paths() {
    case "$1" in
        xray) printf '%s\n' /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray ;;
        *) return 1 ;;
    esac
}
export ABOX_CORE_OWNERSHIP="$T/manifest.tsv"
case "$MODE" in
    dirbind) mount --bind "$T/src" /usr/local/share/xray || exit 2 ;;
    filebind) mount --bind "$T/srcfile" /usr/local/share/xray/geoip.dat || exit 2 ;;
    ancestorbind) mount --bind "$T/anc/share" /usr/local/share || exit 2 ;;
    *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac
core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1
exit $?
EOF_INNER
chmod 755 "$T/inner.sh"

PASS=0; FAIL=0

# Control: same tree, no bind, real mount helpers -> accepted.
core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1; _rcc=$?
if [[ "$_rcc" == 0 ]]; then PASS=$((PASS+1)); echo 'PASS: control: unmounted tree accepted (rc=0)';
else FAIL=$((FAIL+1)); echo "FAIL: control: unmounted tree refused (rc=$_rcc, want 0)"; fi

# Bind cases (each runs in its own private mount namespace).
for _mode in dirbind filebind ancestorbind; do
    unshare -rm bash "$T/inner.sh" "$T" "$_mode" >/dev/null 2>&1; _rc=$?
    if [[ "$_rc" == 1 ]]; then PASS=$((PASS+1)); echo "PASS: M3-$_mode: bind-mounted tree refuses (rc=1)";
    elif [[ "$_rc" == 2 ]]; then FAIL=$((FAIL+1)); echo "FAIL: M3-$_mode: bind setup failed (rc=2)";
    else FAIL=$((FAIL+1)); echo "FAIL: M3-$_mode: bind-mounted tree accepted (rc=$_rc, want 1)"; fi
done

echo "arb-m3-mount: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
