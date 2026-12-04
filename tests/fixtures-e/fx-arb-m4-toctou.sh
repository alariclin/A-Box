#!/usr/bin/env bash
# ARB M4 (20261204): TOCTOU inside the check — a file replaced after
# its digest was read is not re-verified before the verdict.
#
# GPT claim (r1.out Q1-4): type check, digest read, stale check and
# the later deploy write are not bound to the same object; a writer
# with access can swap a file after verification.
# Fault injection: a PATH shim `sha256sum` that, right after computing
# the FIRST digest of geoip.dat, replaces that file's content with
# different bytes. The digest the helper compared is for bytes that
# no longer exist; the stale check only tests existence/kind, so the
# pre-fix helper ACCEPTS a tree whose live content no longer matches
# the manifest. Post-fix the helper re-hashes before returning and
# refuses. A control run without the shim accepts.
# NOTE on scope: this closes the intra-check window only. The window
# between the helper returning and the later deploy write cannot be
# closed from shell (no fd-bound object identity); it needs a writer
# with root-level write access to a root-owned tree, so the residual
# is LOW (see ARB.md). Runs against the built install.sh; real
# 04-registry functions are extracted from it, surroundings stubbed
# (same pattern as fx-foreign-dir-manifest.sh). Exits non-zero on any
# failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v sha256sum >/dev/null 2>&1 || { fx_fail 'sha256sum required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/fx-arb-m4.XXXXXX)"; chmod 755 "$T"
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

# Injected run: the sha256sum shim swaps geoip.dat content right after
# its first digest is computed (once only, flag file).
mkdir -p "$T/shim4"
cat > "$T/shim4/sha256sum" <<'EOF_SHIM'
#!/bin/bash
_out=$(/usr/bin/sha256sum "$@"); _rc=$?
printf '%s\n' "$_out"
for _a in "$@"; do
    if [[ "$_a" == "$ARB_SWAP_TARGET" && ! -e "$ARB_SWAPPED" ]]; then
        : > "$ARB_SWAPPED"
        printf 'SWAPPED-CONTENT-20261204\n' > "$ARB_SWAP_TARGET"
    fi
done
exit "$_rc"
EOF_SHIM
chmod 755 "$T/shim4/sha256sum"
export ARB_SWAP_TARGET=/usr/local/share/xray/geoip.dat ARB_SWAPPED="$T/swapped.flag"
rm -f -- "$ARB_SWAPPED"
# Restore the original bytes first (control run left them intact, but
# be explicit: the injected run must start from manifest-matching bytes).
printf 'fake-geoip-contents-20261204\n' > /usr/local/share/xray/geoip.dat
PATH="$T/shim4:$PATH" core_dir_managed_registered xray /usr/local/share/xray >/dev/null 2>&1; _rcm=$?
if [[ "$_rcm" == 1 ]]; then PASS=$((PASS+1)); echo 'PASS: M4: file swapped after digest read refuses (rc=1)';
else FAIL=$((FAIL+1)); echo "FAIL: M4: file swapped after digest read accepted (rc=$_rcm, want 1)"; fi
# The live bytes really differ from the manifest now (the verdict
# missed it, not the setup).
if [[ "$(cat /usr/local/share/xray/geoip.dat)" == 'SWAPPED-CONTENT-20261204' ]]; then
    PASS=$((PASS+1)); echo 'PASS: M4: live bytes differ from manifest at verdict time'
else
    FAIL=$((FAIL+1)); echo 'FAIL: M4: swap did not happen; injection did not run'
fi

echo "arb-m4-toctou: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]] || exit 1
exit 0
