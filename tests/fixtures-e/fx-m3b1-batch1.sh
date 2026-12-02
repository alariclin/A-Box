#!/usr/bin/env bash
# M3-B1 Batch 1 fix verification (20261130): F1 F2 F3 F4 F5 F7 F8 F11 F12.
# Asserts FIXED behaviour of the REAL 04-registry functions extracted
# from the built install.sh (module range + real path_parent_chain_safe),
# with cross-module helpers stubbed AFTER sourcing (function lookup is
# at call time). Run via tests/fixtures-e/fx-run-all.sh (rebuilds first)
# or standalone after `bash build.sh`. Exits non-zero on any failure.
# Modelling mirrors the phase-1 repro fixtures (t01/t03): real host
# paths /usr/local/bin/xray, /etc/sing-box/config.json and
# /usr/local/share/xray are created and removed again here; no live
# service is touched. `rm` is stubbed only inside the F12 section and
# restored right after (fixture cleanup uses fx_rm, fx-lib.sh, which
# refuses paths that pre-existed the run).
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/m3b1-batch1.XXXXXX)"; chmod 755 "$T"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"; chmod 755 "$ABOX_DIR" "$T"
export ABOX_DIR T
MSGLOG="$T/msg.log"; : > "$MSGLOG"; SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
# M3 trap hardening (GPT arbitration, 20261130): the trap must only
# delete paths this run created. Snapshot the trap paths that already
# exist at startup; the cleanup skips those, so an early exit can
# never delete a real install.
_trap_paths='/usr/local/bin/xray /usr/local/bin/abx-test /usr/local/bin/abox-hy2-xtables-lock-grant /usr/local/bin/sb /usr/local/share/xray /etc/sing-box'
_trap_preexisting=''
for _tp in $_trap_paths; do
    [[ -e "$_tp" || -L "$_tp" ]] && _trap_preexisting="$_trap_preexisting $_tp"
done
_trap_cleanup() {
    local _p _q _skip
    for _p in "$T" $_trap_paths; do
        _skip=0
        for _q in $_trap_preexisting; do
            [[ "$_p" == "$_q" ]] && _skip=1
        done
        (( _skip == 0 )) && command rm -rf -- "$_p" 2>/dev/null
    done
    true
}
trap '_trap_cleanup' EXIT

# ---- extract the real 04 module from the built install.sh ----
S=$(grep -n '^managed_auxiliary_paths() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
E=$(grep -n '^save_firewall_rules() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
[[ -n "$S" && -n "$E" ]] || { fx_fail 'cannot locate 04 module range in install.sh'; exit 1; }
E=$((E - 1))
sed -n "${S},${E}p" "$INSTALL_SH" > "$T/mod04.sh"
fx_extract_func "$INSTALL_SH" path_parent_chain_safe "$T/pcs.sh" || exit 1
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/mod04.sh"
# shellcheck disable=SC1091
source "$T/pcs.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE: %s\n' "$*" >> "$MSGLOG"; exit 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }
normalize_fa_ar_digits() { printf '%s' "$1"; }
path_tree_has_mountpoint() { return 1; }
path_tree_or_ancestors_mounted() { return "${MOUNTED_RC:-1}"; }
path_owned_by_root() { [[ "$(stat -c %u:%g "$1" 2>/dev/null || echo -1:-1)" == "0:0" ]]; }
path_mode_has_no_group_other_write() {
    local _m; _m=$(stat -c %a "$1" 2>/dev/null || echo 999)
    (( (8#$_m & 8#022) == 0 ))
}
jsonc_strip_comments() { cat -- "$1"; }
same_name_service_unit_path() { printf '%s' "${UNIT_PATH:-}"; return 0; }
abox_owns_service() { case " ${OWNS_SVC:-} " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
abox_owns_config_only_core_dir() { case " ${OWNS_CFGONLY:-} " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
abox_runtime_identity() { printf 'root\troot\n'; return 0; }
install_binary_atomically() { cp -- "$1" "$2" && chmod 755 -- "$2"; }
stop_abox_service() { printf 'STOP:%s\n' "$*" >> "$SPY"; return 0; }
service_manager() { printf 'SVC-MGR:%s\n' "$*" >> "$SPY"; return 0; }
remove_recorded_core_family() { printf 'RECORDED:%s\n' "$*" >> "$SPY"; return "${RECORDED_RC:-0}"; }
remove_core_family_force() { printf 'FORCE:%s\n' "$*" >> "$SPY"; return "${FORCE_RC:-0}"; }
core_family_paths() {
    case "$1" in
        xray) printf '%s\n' /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray ;;
        sing-box) printf '%s\n' /usr/local/bin/sing-box /etc/sing-box ;;
        hysteria) printf '%s\n' /usr/local/bin/hysteria /etc/hysteria ;;
        xray-latest) printf '%s\n' /usr/local/bin/xray-latest /etc/ddr/xray-latest ;;
        *) return 1 ;;
    esac
}
hy2_hop_xtables_lock_revoke() { printf 'HY2-REVOKE\n' >> "$SPY"; return 0; }
remove_hy2_official_hop_rules() { printf 'HY2-RULES-RM\n' >> "$SPY"; return 0; }
argo_remove_unit() { printf 'ARGO-RM:%s\n' "$*" >> "$SPY"; return 0; }
argo_unit_stopped_confirmed() { return 0; }
_hy2hop_history_has_entries() { return 1; }
_hy2hop_service_stopped_quiet() { return 0; }
backup_root_contains_service() { return "${BACKUP_HAS_SVC:-1}"; }
backup_root_service_is_config_only() { return "${BACKUP_CFGONLY:-1}"; }
hysteria_acme_owner_marker_valid() { return 1; }
hysteria_acme_current_tree_matches_manifest() { return 1; }
prepare_hysteria_acme_dir_ownership() { return 0; }
refresh_dynamic_core_subtree_ownership() { return 0; }
# _standalone_link_survivor is used only by the F3 positive control
# (stem `tuic` takes the _keys branch); the tag branch used by F4/F11/
# F12 uses the real _standalone_link_tag_survivor from the module.
_standalone_link_survivor() { return "${SURVIVOR_RC:-1}"; }

PASS=0; FAIL=0
ok() { # ok <label> <cmd...>
    local _label="$1"; shift
    if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label"; fi
}
ok_rc() { # ok_rc <label> <want-rc> <cmd...>
    local _label="$1" _want="$2"; shift 2
    local _rc=0; "$@" >/dev/null 2>&1 || _rc=$?
    if [[ "$_rc" == "$_want" ]]; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (rc=$_rc, want $_want)"; fi
}
not_str() { # not_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then FAIL=$((FAIL+1)); echo "FAIL: $_label (unexpected [$_str])";
    else PASS=$((PASS+1)); echo "PASS: $_label"; fi
}

export ABOX_CORE_OWNERSHIP="$T/manifest.tsv"
export UNIT_PATH=''
export OWNS_SVC='' OWNS_CFGONLY=''

# core_family_binary_orphaned hardcodes /usr/local/etc/xray and requires
# it ABSENT. The shared sandbox may carry an empty leftover dir from an
# earlier fixture run (never a real install: a real one has config.json).
# Remove it only when it is empty; refuse to touch a non-empty one.
if [[ -d /usr/local/etc/xray ]]; then
    if [[ -z "$(ls -A /usr/local/etc/xray 2>/dev/null)" ]]; then rmdir /usr/local/etc/xray 2>/dev/null || true;
    else { fx_fail '/usr/local/etc/xray is non-empty; refusing to model orphan fixtures here'; exit 1; }; fi
fi

# ================= F1: marker-only non-wrapper is not a shortcut =================
HELPER=/usr/local/bin/abox-hy2-xtables-lock-grant
printf '#!/usr/bin/env bash\n# Managed by A-Box\n# harmless non-wrapper helper body\nexit 0\n' > "$HELPER"
chmod 755 "$HELPER"; chown root:root "$HELPER"
ok_rc 'F1 marker-only helper is NOT managed' 1 shortcut_is_abox_managed "$HELPER"
ok_rc 'F1 marker-only helper is NOT a usable candidate' 1 shortcut_check_candidate abox-hy2-xtables-lock-grant
fx_rm -f -- "$HELPER"
# positive: a real wrapper built by shortcut_build_wrapper IS managed
shortcut_build_wrapper "$T/wrapper.sh" || { fx_fail 'F1 shortcut_build_wrapper failed'; exit 1; }
ok_rc 'F1 genuine wrapper is managed' 0 shortcut_is_abox_managed "$T/wrapper.sh"
cp -- "$T/wrapper.sh" /usr/local/bin/abx-test; chmod 755 /usr/local/bin/abx-test; chown root:root /usr/local/bin/abx-test
ok_rc 'F1 genuine wrapper is a usable candidate' 0 shortcut_check_candidate abx-test
fx_rm -f -- /usr/local/bin/abx-test

# ================= F1 (RES-LEG1 design pins): arbitrary-path /A-Box.sh delegation is accepted as managed =================
# Design decision (see REPORT.md): shortcut_is_abox_managed is a
# classifier, not a runtime guard. Only root can create a
# root-owned, non-group-writable, owner-executable file carrying
# the marker, so an exec line delegating to ANY path ending in
# /A-Box.sh (e.g. /tmp/evil/A-Box.sh) is accepted as a managed
# wrapper -- the check never executes the target. The safety is
# in the ownership/mode gates below, not in the path. These pins
# document the decision and its gates; they PASS on the baseline
# (no src change for F1).
printf '#!/usr/bin/env bash\n# Managed by A-Box\nexec bash /tmp/evil/A-Box.sh "$@"\n' > "$HELPER"
chmod 755 "$HELPER"; chown root:root "$HELPER"
ok_rc 'F1c arbitrary-path delegation is managed (design: classifier, not a runtime guard)' 0 shortcut_is_abox_managed "$HELPER"
ok_rc 'F1c arbitrary-path delegation is a usable candidate' 0 shortcut_check_candidate abox-hy2-xtables-lock-grant
fx_rm -f -- "$HELPER"
# The gates that make (c) safe: the same file, but group-writable,
# non-root-owned, or not owner-executable, is NOT managed.
printf '#!/usr/bin/env bash\n# Managed by A-Box\nexec bash /tmp/evil/A-Box.sh "$@"\n' > "$HELPER"
chmod 775 "$HELPER"; chown root:root "$HELPER"
ok_rc 'F1d1 group-writable delegation is NOT managed' 1 shortcut_is_abox_managed "$HELPER"
fx_rm -f -- "$HELPER"
printf '#!/usr/bin/env bash\n# Managed by A-Box\nexec bash /tmp/evil/A-Box.sh "$@"\n' > "$HELPER"
chmod 755 "$HELPER"; chown nobody:nogroup "$HELPER"
ok_rc 'F1d2 non-root-owned delegation is NOT managed' 1 shortcut_is_abox_managed "$HELPER"
fx_rm -f -- "$HELPER"
printf '#!/usr/bin/env bash\n# Managed by A-Box\nexec bash /tmp/evil/A-Box.sh "$@"\n' > "$HELPER"
chmod 644 "$HELPER"; chown root:root "$HELPER"
ok_rc 'F1d3 non-owner-executable delegation is NOT managed' 1 shortcut_is_abox_managed "$HELPER"
fx_rm -f -- "$HELPER"

# ================= F2: sb legacy fingerprint =================
SBF="$T/sb-comment"; SBG="$T/sb-genuine"; SBS="$T/sb-sudo"; SBB="$T/sb-both"; SBM="$T/sb-marker"
printf '# example: exec bash /etc/ddr/A-Box.sh "$@"\n# example: exec sudo bash /etc/ddr/A-Box.sh "$@"\n' > "$SBF"
printf '#!/usr/bin/env bash\nexec bash /etc/ddr/A-Box.sh "$@"\n' > "$SBG"
printf '#!/usr/bin/env bash\nexec sudo bash /etc/ddr/A-Box.sh "$@"\n' > "$SBS"
printf '#!/usr/bin/env bash\nexec bash /etc/ddr/A-Box.sh "$@"\nexec sudo bash /etc/ddr/A-Box.sh "$@"\n' > "$SBB"
printf '#!/usr/bin/env bash\n# Managed by A-Box\necho hi\n' > "$SBM"
chmod 644 "$SBF" "$SBG" "$SBS" "$SBB" "$SBM"
ok_rc 'F2 comment-only file is foreign' 1 auxiliary_content_is_abox_managed "$SBF" /usr/local/bin/sb
ok_rc 'F2 genuine direct-exec wrapper is managed' 0 auxiliary_content_is_abox_managed "$SBG" /usr/local/bin/sb
ok_rc 'F2 genuine sudo-exec wrapper is managed' 0 auxiliary_content_is_abox_managed "$SBS" /usr/local/bin/sb
ok_rc 'F2 both-spelling wrapper is managed (self-test parity)' 0 auxiliary_content_is_abox_managed "$SBB" /usr/local/bin/sb
ok_rc 'F2 marker-only file is managed' 0 auxiliary_content_is_abox_managed "$SBM" /usr/local/bin/sb
# legacy sb as a managed shortcut: real wrapper at the sb path passes
cp -- "$SBG" /usr/local/bin/sb; chmod 755 /usr/local/bin/sb; chown root:root /usr/local/bin/sb
ok_rc 'F2 genuine sb wrapper passes shortcut_is_abox_managed' 0 shortcut_is_abox_managed /usr/local/bin/sb
fx_rm -f -- /usr/local/bin/sb

# ================= F3: linked parents are not traversed =================
mkdir -p "$ABOX_DIR/standalone-links.d"
# (a) standalone-links.d itself is a directory symlink: sweep refuses
REALD="$T/real-links"; mkdir -p "$REALD"
printf 'tuic link\n' > "$REALD/tuic.link"
fx_rm -rf -- "$ABOX_DIR/standalone-links.d"; ln -s "$REALD" "$ABOX_DIR/standalone-links.d"
ok_rc 'F3a sweep under symlinked dir refuses (rc 0, no deletion)' 0 _prune_standalone_links sing-box
ok 'F3a entry inside symlinked dir survives' test -e "$REALD/tuic.link"
fx_rm -f -- "$ABOX_DIR/standalone-links.d"; mkdir -p "$ABOX_DIR/standalone-links.d"
printf 'tuic link\n' > "$ABOX_DIR/standalone-links.d/tuic.link"
ok_rc 'F3a+ real dir + confirmed-absent entry is pruned' 0 _prune_standalone_links sing-box
ok 'F3a+ entry in a real dir is deleted' test ! -e "$ABOX_DIR/standalone-links.d/tuic.link"
# (b) auxiliary leaf under a symlinked parent: refused
REALP="$T/real-aux"; mkdir -p "$REALP"
printf '# Managed by A-Box\n' > "$REALP/leaf"
LINKP="$T/link-aux"; ln -s "$REALP" "$LINKP"
ok_rc 'F3b leaf under symlinked parent is refused' 1 remove_owned_auxiliary_path "$LINKP/leaf"
ok 'F3b leaf under symlinked parent survives' test -e "$REALP/leaf"
ok_rc 'F3b+ leaf under a real parent is removed' 0 remove_owned_auxiliary_path "$REALP/leaf"
ok 'F3b+ leaf under a real parent is gone' test ! -e "$REALP/leaf"
fx_rm -f -- "$LINKP"

# ================= F4: M-02 migration needs title + replacement =================
export XRAY_SLOT_CFG="$T/xray-config.json"
printf '{"inbounds":[{"tag":"trojan-landing-2","protocol":"trojan"}]}' > "$XRAY_SLOT_CFG"
LINK4="$ABOX_DIR/standalone-links.d/trojan-landing-2.link"
printf 'title: landing 2 (Xray)\n' > "$LINK4"
ok_rc 'F4 no replacement link: only live carrier is kept' 0 _prune_standalone_link_file xray trojan-landing-2 "$LINK4"
ok 'F4 no replacement link: file survives' test -e "$LINK4"
# (b) per-core replacement exists: migration proceeds
printf 'replacement carrier\n' > "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
ok_rc 'F4 replacement exists: legacy shared file is migrated' 0 _prune_standalone_link_file xray trojan-landing-2 "$LINK4"
ok 'F4 replacement exists: legacy file is gone' test ! -e "$LINK4"
ok 'F4 replacement carrier itself is untouched' test -e "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
fx_rm -f -- "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
# (c) (Xray) only on the URI line, not the title line: kept even with a replacement
printf 'trojan://user@host:443\nnote: this link is (Xray) flavored\n' > "$LINK4"
printf 'replacement carrier\n' > "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
ok_rc 'F4 marker outside title line: kept' 0 _prune_standalone_link_file xray trojan-landing-2 "$LINK4"
ok 'F4 marker outside title line: file survives' test -e "$LINK4"
fx_rm -f -- "$LINK4" "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"

# ================= F5: structurally invalid config keeps argo.link =================
mkdir -p /etc/sing-box
printf '{"inbounds":false}' > /etc/sing-box/config.json
printf 'argo link\n' > "$ABOX_DIR/standalone-links.d/argo.link"
ok_rc 'F5 invalid config: argo.link kept' 0 _prune_standalone_links sing-box
ok 'F5 invalid config: argo.link survives' test -e "$ABOX_DIR/standalone-links.d/argo.link"
printf '{"inbounds":[]}' > /etc/sing-box/config.json
ok_rc 'F5+ valid empty config: argo.link pruned' 0 _prune_standalone_links sing-box
ok 'F5+ valid empty config: argo.link gone' test ! -e "$ABOX_DIR/standalone-links.d/argo.link"
printf '{"inbounds":[{"tag":"vmess-ws-in","protocol":"vmess"}]}' > /etc/sing-box/config.json
printf 'argo link\n' > "$ABOX_DIR/standalone-links.d/argo.link"
ok_rc 'F5+ live ws inbound: argo.link kept' 0 _prune_standalone_links sing-box
ok 'F5+ live ws inbound: argo.link survives' test -e "$ABOX_DIR/standalone-links.d/argo.link"
fx_rm -rf -- /etc/sing-box

# ================= F7: manifest ambiguity + deletion recheck =================
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
GOOD=$(sha256sum -- /usr/local/bin/xray | awk '{print $1}')
BAD='0000000000000000000000000000000000000000000000000000000000000000'
printf 'F\txray\t/usr/local/bin/xray\t%s\nF\txray\t/usr/local/bin/xray\t%s\n' "$GOOD" "$BAD" > "$ABOX_CORE_OWNERSHIP"
chmod 600 "$ABOX_CORE_OWNERSHIP"; chown root:root "$ABOX_CORE_OWNERSHIP"
ok_rc 'F7a contradictory rows are ambiguous (rc 1)' 1 core_binary_managed_registered xray /usr/local/bin/xray
printf 'F\txray\t/usr/local/bin/xray\t%s\nF\txray\t/usr/local/bin/xray\t%s\n' "$BAD" "$GOOD" > "$ABOX_CORE_OWNERSHIP"
ok_rc 'F7a reversed rows are still ambiguous (order-independent)' 1 core_binary_managed_registered xray /usr/local/bin/xray
printf 'F\txray\t/usr/local/bin/xray\t%s\nF\txray\t/usr/local/bin/xray\t%s\n' "$GOOD" "$GOOD" > "$ABOX_CORE_OWNERSHIP"
ok_rc 'F7a duplicate identical rows agree (rc 0)' 0 core_binary_managed_registered xray /usr/local/bin/xray
printf 'F\txray\t/usr/local/bin/xray\t%s\n' "$BAD" > "$ABOX_CORE_OWNERSHIP"
ok_rc 'F7a single mismatching row is foreign (rc 1)' 1 core_binary_managed_registered xray /usr/local/bin/xray
printf 'F\txray\t/usr/local/bin/xray\t%s\n' "$GOOD" > "$ABOX_CORE_OWNERSHIP"
ok_rc 'F7a single matching row is managed (rc 0)' 0 core_binary_managed_registered xray /usr/local/bin/xray
# (b) two-phase: unit appears between classification and deletion
rm() { printf 'RM:%s\n' "$*" >> "$SPY"; command rm "$@"; }
list_foreign_core_conflicts() { printf 'xray|/usr/local/bin/xray\n'; return 0; }
# stateful unit resolver: 1st call (classification) sees no unit,
# later calls (deletion recheck) see the unit that just appeared.
same_name_service_unit_path() {
    local _n=0
    _n=$(cat "$T/unit-calls" 2>/dev/null || echo 0); _n=$((_n+1))
    printf '%s' "$_n" > "$T/unit-calls"
    if (( _n == 1 )); then printf '%s' ''; else printf '%s' "$UNIT_PATH"; fi
    return 0
}
UNIT_FILE="$T/xray.service"; printf '[Unit]\n' > "$UNIT_FILE"
# phase 1: no unit at all -> delete proceeds
export UNIT_PATH=''
: > "$T/unit-calls"; : > "$SPY"
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
( assert_no_foreign_core_conflicts xray ); rc7b1=$?
ok 'F7b phase1 (no unit): assert succeeds' test "$rc7b1" -eq 0
ok 'F7b phase1 (no unit): binary is deleted' test ! -e /usr/local/bin/xray
# phase 2: unit appears after classification -> abort, binary survives
export UNIT_PATH="$UNIT_FILE"
: > "$T/unit-calls"; : > "$SPY"
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
( assert_no_foreign_core_conflicts xray ); rc7b2=$?
ok 'F7b phase2 (unit appeared): assert refuses' test "$rc7b2" -ne 0
ok 'F7b phase2 (unit appeared): binary survives' test -e /usr/local/bin/xray
not_str 'F7b phase2 (unit appeared): no deletion attempted' "$SPY" 'RM:-f -- /usr/local/bin/xray'
unset -f rm list_foreign_core_conflicts same_name_service_unit_path
same_name_service_unit_path() { printf '%s' "${UNIT_PATH:-}"; return 0; }
fx_rm -f -- /usr/local/bin/xray; : > "$SPY"; export UNIT_PATH=''

# ================= F8: orphan binary must not trigger family-force =================
mkdir -p /usr/local/share/xray; printf 'user geo data\n' > /usr/local/share/xray/geoip.dat
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
: > "$SPY"
remove_owned_core_family xray 1; rc8=$?
ok 'F8 orphan binary removal succeeds' test "$rc8" -eq 0
not_str 'F8 family-force is NOT called' "$SPY" 'FORCE:xray'
ok 'F8 orphan binary itself is gone' test ! -e /usr/local/bin/xray
ok 'F8 shared data dir is untouched' test -e /usr/local/share/xray/geoip.dat
fx_rm -rf -- /usr/local/share/xray; : > "$SPY"

# ================= F11: numbered-stem guard validates the original stem =================
mkdir -p /etc/sing-box
printf '{"inbounds":[{"tag":"tuic-in-2","protocol":"tuic"}]}' > /etc/sing-box/config.json
printf 'tuic link 2 xray-suffixed\n' > "$ABOX_DIR/standalone-links.d/tuic-in-2-xray.link"
printf 'tuic link 2\n' > "$ABOX_DIR/standalone-links.d/tuic-in-2.link"
ok_rc 'F11 suffixed stem is unmapped (no action)' 0 _prune_standalone_link_file sing-box tuic-in-2-xray "$ABOX_DIR/standalone-links.d/tuic-in-2-xray.link"
ok 'F11 suffixed stem survives while the base instance is live' test -e "$ABOX_DIR/standalone-links.d/tuic-in-2-xray.link"
ok_rc 'F11 plain stem with a live tag is kept' 0 _prune_standalone_link_file sing-box tuic-in-2 "$ABOX_DIR/standalone-links.d/tuic-in-2.link"
ok 'F11 plain stem survives while its tag is live' test -e "$ABOX_DIR/standalone-links.d/tuic-in-2.link"
printf 'tuic link 3\n' > "$ABOX_DIR/standalone-links.d/tuic-in-3.link"
ok_rc 'F11+ unnumbered-absent instance is pruned' 0 _prune_standalone_link_file sing-box tuic-in-3 "$ABOX_DIR/standalone-links.d/tuic-in-3.link"
ok 'F11+ absent instance link is gone' test ! -e "$ABOX_DIR/standalone-links.d/tuic-in-3.link"
# suffixed LANDING stem is still a supported shape: pruned when gone
export XRAY_SLOT_CFG="$T/xray-missing.json"
printf 'trojan landing 2 xray\n' > "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
ok_rc 'F11+ suffixed landing stem is pruned when its tag is gone' 0 _prune_standalone_link_file xray trojan-landing-2-xray "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
ok 'F11+ suffixed landing link is gone' test ! -e "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
fx_rm -rf -- /etc/sing-box

# ================= F12: failed unlink is reported =================
# The real _standalone_link_tag_survivor reports rc 1 (confirmed absent)
# for the missing /etc/sing-box/config.json (removed at the end of F11),
# so no stub is needed here.
rm() { printf 'RM-FAIL:%s\n' "$*" >> "$SPY"; return 1; }
printf 'tuic link\n' > "$ABOX_DIR/standalone-links.d/tuic-in-2.link"
: > "$SPY"
ok_rc 'F12 failed unlink returns 1' 1 _prune_standalone_link_file sing-box tuic-in-2 "$ABOX_DIR/standalone-links.d/tuic-in-2.link"
ok 'F12 link survives the failed unlink' test -e "$ABOX_DIR/standalone-links.d/tuic-in-2.link"
ok_rc 'F12 sweep reports the failed unlink (rc 1)' 1 _prune_standalone_links sing-box
unset -f rm
ok_rc 'F12+ working unlink returns 0' 0 _prune_standalone_link_file sing-box tuic-in-2 "$ABOX_DIR/standalone-links.d/tuic-in-2.link"
ok 'F12+ link is gone after a working unlink' test ! -e "$ABOX_DIR/standalone-links.d/tuic-in-2.link"

echo "RESULT: PASS=$PASS FAIL=$FAIL"
(( FAIL == 0 ))
