#!/usr/bin/env bash
# ARB M5 (20261204): stale / malformed manifest rows must refuse
# (fail-closed), not be silently skipped.
#
# GPT claims (r1.out Q1-5), three static exceptions:
#   1a/1b: a trailing D row whose 4th field is missing (1a) or empty
#       (1b) is erased by command substitution stripping trailing
#       newlines, so the root/nested D check still sees only '-'.
#   2: a row with an empty type field is selected by the stale awk,
#      but `read` swallows the leading tab, the path lands in _type,
#      _mpath is empty, and the loop `continue`s past it.
#   3: if the stale awk fails and prints nothing, `|| true` lets the
#      function continue and return success.
# Each case expects the helper to REFUSE (rc=1). Pre-fix the helper
# accepts cases 1a/1b/2/3 (fixture FAILs = gap proven); post-fix it
# refuses all of them. A valid manifest is the control (accepts).
# Runs against the built install.sh; real 04-registry functions are
# extracted from it, surroundings stubbed (same pattern as
# fx-foreign-dir-manifest.sh). Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-arb-m5.XXXXXX)"; chmod 755 "$T"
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

# build_ok: valid tree + valid manifest (control state).
build_ok() {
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
}

PASS=0; FAIL=0
expect() { # expect <label> <want-rc>
    local _label="$1" _want="$2" _rc=0
    core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1 || _rc=$?
    if [[ "$_rc" == "$_want" ]]; then PASS=$((PASS+1)); echo "PASS: $_label (rc=$_rc)";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (rc=$_rc, want $_want)"; fi
}

# Control: valid manifest is accepted.
build_ok; expect 'control: valid manifest accepted' 0

# M5-1a: trailing D row with the 4th field MISSING (3 fields).
build_ok; printf 'D\txray\t/usr/local/share/xray\n' >> "$MANIFEST"
expect 'M5-1a: trailing D row, missing 4th field, refuses' 1

# M5-1b: trailing D row with an EMPTY 4th field (trailing tab).
build_ok; printf 'D\txray\t/usr/local/share/xray\t\n' >> "$MANIFEST"
expect 'M5-1b: trailing D row, empty 4th field, refuses' 1

# M5-2: row with an EMPTY type field (leading tab).
build_ok; printf '\txray\t/usr/local/share/xray/ghost\t-\n' >> "$MANIFEST"
expect 'M5-2: empty-type row refuses' 1

# M5-3: the stale awk fails (fault injection: a PATH shim that exits 1
# only for the stale query, recognised by 'index($3' in its program).
# The helper must refuse, not continue to success via `|| true`.
build_ok
mkdir -p "$T/shim3"
cat > "$T/shim3/awk" <<'EOF_SHIM'
#!/bin/bash
for _a in "$@"; do case "$_a" in *'index($3'*) exit 1 ;; esac; done
exec /usr/bin/awk "$@"
EOF_SHIM
chmod 755 "$T/shim3/awk"
PATH="$T/shim3:$PATH" core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1; _rc3=$?
if [[ "$_rc3" == 1 ]]; then PASS=$((PASS+1)); echo 'PASS: M5-3: stale awk failure refuses (rc=1)';
else FAIL=$((FAIL+1)); echo "FAIL: M5-3: stale awk failure accepted (rc=$_rc3, want 1)"; fi

echo "arb-m5-stale: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
