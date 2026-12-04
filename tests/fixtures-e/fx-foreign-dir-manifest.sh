#!/usr/bin/env bash
# MENU-PORT fix (20261204): a non-empty geo dir the ownership manifest
# proves is A-Box-managed must NOT be refused as a foreign install.
#
# S1 state modelled here (coordinator-verified): the xray unit is
# missing (only a drop-in remains on the host), /usr/local/share/xray
# is non-empty (A-Box's own geoip.dat / geosite.dat), bin + config
# dir are both present, and /etc/ddr/.managed-core-files.tsv carries
# the D row for the share dir plus F rows whose SHA256 match live.
# The menu flow approves the bin+cfg residue takeover before the
# assert, so ABOX_RESIDUE_TAKEOVER is set to those two paths here.
#
# Defect on unmodified code: assert_no_foreign_core_conflicts lists
# the share dir as a foreign conflict (list_foreign_core_conflicts
# :767) and, not being an orphan binary, hard-refuses with
# `die af_migrate` -- the redeploy is locked out and the prompt tells
# the user to delete A-Box's own geo data.
#
# Fixed behaviour: the assert excludes a directory conflict the
# manifest proves (D row + one F row per file with a matching SHA256
# + no unregistered file + no stale row); the dir is NOT deleted,
# the redeploy reuses it. This fixture FAILS on the unmodified code
# (the refusal is the repro evidence) and PASSES once fixed.
#
# Runs against the built install.sh (INSTALL_SH, default
# ../../install.sh). Real 04-registry functions are extracted from
# it; only the surroundings are stubbed (same pattern as
# fx-m3b1-batch1.sh). Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-foreign-dir.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
export MSGLOG

# S1 paths this fixture creates. Abort if any pre-exists: never touch
# (or overwrite) a real install, and never delete a path that was
# already there when the run started.
S1_PATHS='/usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray /etc/systemd/system/xray.service'
for _p in $S1_PATHS; do
    if [[ -e "$_p" || -L "$_p" ]]; then fx_fail "pre-existing $_p; refusing to model S1 state here"; exit 1; fi
done
trap 'command rm -rf -- "$T" /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray; true' EXIT

# ---- S1 state: unit missing, share dir non-empty, bin + cfg present ----
mkdir -p /usr/local/share/xray /usr/local/etc/xray
printf 'fake-geoip-contents-20261204\n' > /usr/local/share/xray/geoip.dat
printf 'fake-geosite-contents-20261204\n' > /usr/local/share/xray/geosite.dat
printf '{"inbounds":[]}\n' > /usr/local/etc/xray/config.json
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
[[ ! -e /etc/systemd/system/xray.service && ! -L /etc/systemd/system/xray.service ]] \
    || { fx_fail 'xray unit appeared during setup'; exit 1; }

# ---- ownership manifest: D row for the share dir + matching F rows ----
# (mirrors record_core_family_ownership output for this stack)
MANIFEST="$T/manifest.tsv"
{
    printf 'D\txray\t/usr/local/share/xray\t-\n'
    printf 'F\txray\t/usr/local/share/xray/geoip.dat\t%s\n' "$(sha256sum /usr/local/share/xray/geoip.dat | awk '{print $1}')"
    printf 'F\txray\t/usr/local/share/xray/geosite.dat\t%s\n' "$(sha256sum /usr/local/share/xray/geosite.dat | awk '{print $1}')"
    printf 'D\txray\t/usr/local/etc/xray\t-\n'
    printf 'F\txray\t/usr/local/etc/xray/config.json\t%s\n' "$(sha256sum /usr/local/etc/xray/config.json | awk '{print $1}')"
    printf 'F\txray\t/usr/local/bin/xray\t%s\n' "$(sha256sum /usr/local/bin/xray | awk '{print $1}')"
} > "$MANIFEST"
chmod 600 "$MANIFEST"
export ABOX_CORE_OWNERSHIP="$MANIFEST"
# Approved residue takeover for bin+cfg (what residue_takeover_plan
# records before the assert runs in the real menu flow).
ABOX_RESIDUE_TAKEOVER='xray|/usr/local/bin/xray xray|/usr/local/etc/xray'
export ABOX_RESIDUE_TAKEOVER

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

PASS=0; FAIL=0
ok_rc() { # ok_rc <label> <want-rc> <cmd...>
    local _label="$1" _want="$2"; shift 2
    local _rc=0; "$@" >/dev/null 2>&1 || _rc=$?
    if [[ "$_rc" == "$_want" ]]; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (rc=$_rc, want $_want)"; fi
}

# 1. The conflict list itself still reports the share dir (the fix
# lives in the assert, not in list_foreign_core_conflicts).
if list_foreign_core_conflicts xray 2>/dev/null | grep -Fxq 'xray|/usr/local/share/xray'; then
    PASS=$((PASS+1)); echo 'PASS: list_foreign still reports the share dir'
else
    FAIL=$((FAIL+1)); echo 'FAIL: list_foreign does not report the share dir'
fi

# 2. The manifest proof itself: the helper must accept the dir.
# (On unmodified code the function does not exist: rc 127, FAIL.)
ok_rc 'core_dir_managed_registered accepts manifest-proven share dir' 0 \
    core_dir_managed_registered xray /usr/local/share/xray

# 3. The assert must NOT refuse: bin+cfg are takeover-approved and
# the share dir is manifest-proven, so no conflict remains. Runs in
# a subshell because the real die exits.
( assert_no_foreign_core_conflicts xray ) >"$T/assert.out" 2>&1; _arc=$?
if [[ "$_arc" == 0 ]]; then PASS=$((PASS+1)); echo 'PASS: assert passes with takeover-approved bin+cfg and proven share dir';
else FAIL=$((FAIL+1)); echo "FAIL: assert refuses manifest-proven share dir (rc=$_arc)"; cat "$T/assert.out" "$MSGLOG" >&2; fi

# 4. The geo dir is reused, not deleted, by the passing assert.
if [[ -f /usr/local/share/xray/geoip.dat && -f /usr/local/share/xray/geosite.dat ]]; then
    PASS=$((PASS+1)); echo 'PASS: geo files still present after assert (reused, not deleted)'
else
    FAIL=$((FAIL+1)); echo 'FAIL: geo files missing after assert'
fi

echo "foreign-dir-manifest: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
