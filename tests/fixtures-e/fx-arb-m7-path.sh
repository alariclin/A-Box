#!/usr/bin/env bash
# ARB M7 (20261204): path parsing gaps in core_dir_managed_registered.
#
# GPT claims (r1.out Q1-8):
#   A. `awk -v p=...` interprets backslash escapes, so two different
#      subdir names can be looked up as the same D key: the registered
#      dir `a0b` and the unregistered dir `a\060b` (literal backslash
#      + 060) collide, because awk reads `\060` as octal for `0`
#      (verified on both gawk 5.2.1 and mawk in this sandbox).
#      The unregistered empty subdir must be refused.
#   B. GNU sha256sum escapes a backslash filename and prefixes the
#      output line with `\`, so $1 is `\<digest>` (65 chars) and never
#      equals the 64-hex manifest digest: a correctly registered file
#      named `a\b.dat` is falsely refused. It must be accepted.
#   C. (hardlink note, FALSIFIED as an impact): the deploy writes geo
#      files via stage + rename, which replaces the directory entry;
#      another hardlink name keeps the old bytes. Verified here as a
#      control, not a helper case.
# Pre-fix: A accepts (FAIL = gap proven), B refuses (FAIL = false
# refusal proven); post-fix A refuses and B accepts. Runs against the
# built install.sh; real 04-registry functions are extracted from it,
# surroundings stubbed (same pattern as fx-foreign-dir-manifest.sh).
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-arb-m7.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
export MSGLOG

if [[ -e /usr/local/share/xray || -L /usr/local/share/xray ]]; then fx_fail 'pre-existing /usr/local/share/xray; refusing to model S1 state here'; exit 1; fi
trap 'command rm -rf -- "$T" /usr/local/share/xray /tmp/fx-arb-m7-hl; true' EXIT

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

# build_base: geo files + manifest with matching F rows + root D row.
build_base() {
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

# Control: valid tree is accepted.
build_base; expect 'control: valid manifest accepted' 0

# Case A: registered empty subdir `a0b` plus UNREGISTERED empty subdir
# `a\060b` (literal backslash + 060). awk -v collapses \060 to `0`,
# so the unregistered dir is looked up as the registered one.
build_base
mkdir -p -- /usr/local/share/xray/a0b /usr/local/share/xray/a\\060b
printf 'D\txray\t/usr/local/share/xray/a0b\t-\n' >> "$MANIFEST"
expect 'M7-A: unregistered a\060b colliding with registered a0b refuses' 1

# Case B: correctly registered file whose name contains a backslash.
build_base
printf 'backslash-name-contents\n' > '/usr/local/share/xray/a\b.dat'
printf 'F\txray\t/usr/local/share/xray/a\\b.dat\t%s\n' "$(sha256sum -- '/usr/local/share/xray/a\b.dat' | awk '{sub(/^\\/,"",$1); print $1}')" >> "$MANIFEST"
expect 'M7-B: registered backslash-named file is accepted' 0

# Case C (control, no helper): a rename-based write over one hardlink
# name must not change the other name's bytes (deploy geo writes use
# stage + mv -f, not in-place truncation).
rm -rf /tmp/fx-arb-m7-hl; mkdir -p /tmp/fx-arb-m7-hl
printf 'OLD\n' > /tmp/fx-arb-m7-hl/f; ln /tmp/fx-arb-m7-hl/f /tmp/fx-arb-m7-hl/f2
printf 'NEW\n' > /tmp/fx-arb-m7-hl/stage; mv -f /tmp/fx-arb-m7-hl/stage /tmp/fx-arb-m7-hl/f
if [[ "$(cat /tmp/fx-arb-m7-hl/f)" == 'NEW' && "$(cat /tmp/fx-arb-m7-hl/f2)" == 'OLD' ]]; then
    PASS=$((PASS+1)); echo 'PASS: M7-C: rename write leaves other hardlink name at OLD bytes'
else
    FAIL=$((FAIL+1)); echo 'FAIL: M7-C: rename write changed the other hardlink name'
fi

echo "arb-m7-path: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
