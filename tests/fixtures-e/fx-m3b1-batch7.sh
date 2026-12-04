#!/usr/bin/env bash
# M3-B1 Batch 7 fix verification (20261130): GPT post-rebase review
# arbitration fixes (F2 F3 F4 F5 F6 F7 F9 F10 F17 F19 F23 F25 F28 P0-2
# P0-3 P0-5 P0-6 P0-7 P1-3 P1-5 P1-7 P1-9 P1-10 P1-14 P1-18 + fixture
# gaps F16 F26 P1-16 P1-19). Asserts FIXED behaviour of the REAL
# 04-registry functions extracted from the built install.sh, with
# cross-module helpers stubbed AFTER sourcing. Run via
# tests/fixtures-e/fx-run-all.sh or standalone after `bash build.sh`.
# Exits non-zero on any failure.
# Trap discipline (GPT arbitration): the trap only removes paths this
# run created (recorded in CREATED_* flags); a pre-existing real path
# is never deleted by this fixture.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/m3b1-batch7.XXXXXX)"; chmod 755 "$T"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"; chmod 755 "$ABOX_DIR" "$T"
export ABOX_DIR T
MSGLOG="$T/msg.log"; : > "$MSGLOG"; SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
ABOX_PRESERVE_DIAG_DIR="$T/diag"; mkdir -p "$ABOX_PRESERVE_DIAG_DIR"
export ABOX_PRESERVE_DIAG_DIR
ALLOWPORT_FAIL=''; SAVE_FW_RC=0; SS_OUT=''; SS_RC=0; FW_SAFE_RC=0
export ALLOWPORT_FAIL SAVE_FW_RC SS_OUT SS_RC FW_SAFE_RC
UNIT_PATH=''; OWNS_SVC=''; OWNS_CFGONLY=''
export UNIT_PATH OWNS_SVC OWNS_CFGONLY

# ---- stub xray binary (a real one, if present, is moved aside and
# restored by the trap; the restore hardcodes /usr/local/bin/xray) ----
FAKE_XRAY=0; REAL_XRAY_MOVED=0
if [[ -e /usr/local/bin/xray || -L /usr/local/bin/xray ]]; then
    mv -- /usr/local/bin/xray "$T/real-xray.bak" || { fx_fail 'cannot move aside /usr/local/bin/xray'; exit 1; }
    REAL_XRAY_MOVED=1
fi
cat > /usr/local/bin/xray <<'EOF_XRAY'
#!/bin/bash
# Stub xray: only `run -test -config <file>` is used by the restore;
# it validates the config as JSON via jq, like the real binary would.
if [[ "${1:-}" == run && "${2:-}" == -test && "${3:-}" == -config && -n "${4:-}" ]]; then
    jq empty -- "$4" >/dev/null 2>&1
else
    exit 0
fi
EOF_XRAY
chmod 755 /usr/local/bin/xray
FAKE_XRAY=1
# ---- real config dirs (only if absent) ----
SB_CREATED=0; XR_CREATED=0
[[ -e /etc/sing-box ]] || { mkdir -p /etc/sing-box; SB_CREATED=1; }
[[ -e /usr/local/etc/xray ]] || { mkdir -p /usr/local/etc/xray; XR_CREATED=1; }
SB_CFG_CREATED=0; XR_CFG_CREATED=0
trap '[[ "$FAKE_XRAY" == 1 ]] && command rm -f -- /usr/local/bin/xray; [[ "$REAL_XRAY_MOVED" == 1 && ! -e /usr/local/bin/xray && ! -L /usr/local/bin/xray ]] && command mv -- "$T/real-xray.bak" /usr/local/bin/xray 2>/dev/null; [[ "$SB_CFG_CREATED" == 1 ]] && command rm -f -- /etc/sing-box/config.json; [[ "$XR_CFG_CREATED" == 1 ]] && command rm -f -- /usr/local/etc/xray/config.json; [[ "$SB_CREATED" == 1 ]] && command rmdir -- /etc/sing-box 2>/dev/null; [[ "$XR_CREATED" == 1 ]] && command rmdir -- /usr/local/etc/xray 2>/dev/null; command rm -rf -- "$T" 2>/dev/null; true' EXIT

PASS=0; FAIL=0
ok() { # ok <label> <command...>
    local _label="$1"; shift
    if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label"; fi
}
ok_rc() { # ok_rc <label> <want> <got>
    if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "PASS: $1 (rc=$3)";
    else FAIL=$((FAIL+1)); echo "FAIL: $1 (want rc=$2 got rc=$3)"; fi
}
ok_str() { # ok_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (missing [$_str] in $_file)"; fi
}
ok_not_str() { # ok_not_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then FAIL=$((FAIL+1)); echo "FAIL: $_label (unexpected [$_str] in $_file)";
    else PASS=$((PASS+1)); echo "PASS: $_label"; fi
}
has_str() { # has_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (missing [$_str])"; fi
}
not_str() { # not_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then FAIL=$((FAIL+1)); echo "FAIL: $_label (unexpected [$_str])";
    else PASS=$((PASS+1)); echo "PASS: $_label"; fi
}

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
install_file_atomically() { cp -- "$1" "$2" && chmod "${3:-600}" -- "$2"; }
firewall_state_file_safe() { return "${FW_SAFE_RC:-0}"; }
allowPort() {
    printf 'ALLOWPORT:%s/%s\n' "$2" "$1" >> "$SPY"
    case " ${ALLOWPORT_FAIL:-} " in *" $2:$1 "*) return 1 ;; *) return 0 ;; esac
}
save_firewall_rules() { printf 'SAVE-FW\n' >> "$SPY"; return "${SAVE_FW_RC:-0}"; }
ss() { printf '%s\n' "${SS_OUT:-}"; return "${SS_RC:-0}"; }

# ================= F2: legacy sb fingerprint requires "$@" forwarding =================
SBF2="$T/sb-fixed"; SBG2="$T/sb-genuine7"
printf '#!/usr/bin/env bash\nexec bash /etc/ddr/A-Box.sh status\n' > "$SBF2"
printf '#!/usr/bin/env bash\nexec bash /etc/ddr/A-Box.sh "$@"\n' > "$SBG2"
chmod 644 "$SBF2" "$SBG2"
auxiliary_content_is_abox_managed "$SBF2" /usr/local/bin/sb; _rc=$?
ok_rc 'F2 fixed-purpose command (no "$@" forwarding) is foreign' 1 "$_rc"
auxiliary_content_is_abox_managed "$SBG2" /usr/local/bin/sb; _rc=$?
ok_rc 'F2 control: genuine forwarding wrapper is managed' 0 "$_rc"

# ================= F3: parent-chain guard runs BEFORE the content check =================
# A foreign file under a symlinked parent: the old order read the
# content first (foreign -> early return 0, guard never ran); the
# fixed order refuses before any traversal (rc 1).
REALF3="$T/real-f3"; mkdir -p "$REALF3"
printf 'foreign content, no marker\n' > "$REALF3/leaf"
LINKF3="$T/link-f3"; ln -s "$REALF3" "$LINKF3"
remove_owned_auxiliary_path "$LINKF3/leaf"; _rc=$?
ok_rc 'F3 foreign leaf under symlinked parent is refused (rc 1)' 1 "$_rc"
ok 'F3 foreign leaf under symlinked parent survives' test -e "$REALF3/leaf"
# Control: owned leaf under a symlinked parent is refused on both orders.
printf '# Managed by A-Box\n' > "$REALF3/leaf2"
remove_owned_auxiliary_path "$LINKF3/leaf2"; _rc=$?
ok_rc 'F3 control: owned leaf under symlinked parent is refused' 1 "$_rc"
ok 'F3 control: owned leaf survives' test -e "$REALF3/leaf2"
# Control: owned leaf under a real parent is removed.
remove_owned_auxiliary_path "$REALF3/leaf2"; _rc=$?
ok_rc 'F3 control: owned leaf under a real parent is removed' 0 "$_rc"
ok 'F3 control: owned leaf is gone' test ! -e "$REALF3/leaf2"
# assert_abox_auxiliary_safe: an owned file under a linked parent is
# no longer "safe" (the content check used to read through the link).
printf '# Managed by A-Box\n' > "$REALF3/leaf3"
assert_abox_auxiliary_safe "$LINKF3/leaf3"; _rc=$?
ok_rc 'F3 assert: owned file under symlinked parent is NOT safe' 1 "$_rc"
assert_abox_auxiliary_safe "$REALF3/leaf3"; _rc=$?
ok_rc 'F3 assert control: owned file under a real parent is safe' 0 "$_rc"
command rm -f -- "$LINKF3"

# ================= F4: replacement link must be a real file, not a symlink =================
export XRAY_SLOT_CFG="$T/xray-config7.json"
printf '{"inbounds":[{"tag":"trojan-landing-2","protocol":"trojan"}]}' > "$XRAY_SLOT_CFG"
mkdir -p "$ABOX_DIR/standalone-links.d"
LINK7="$ABOX_DIR/standalone-links.d/trojan-landing-2.link"
printf 'title: landing 2 (Xray)\n' > "$LINK7"
ln -s "$LINK7" "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
_prune_standalone_link_file xray trojan-landing-2 "$LINK7"; _rc=$?
ok_rc 'F4 symlink replacement (pointing at the legacy link) does NOT migrate' 0 "$_rc"
ok 'F4 legacy link survives a symlink replacement' test -e "$LINK7"
ok 'F4 symlink replacement itself is untouched' test -L "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
command rm -f -- "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
printf 'replacement carrier\n' > "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"
_prune_standalone_link_file xray trojan-landing-2 "$LINK7"; _rc=$?
ok_rc 'F4 control: real-file replacement migrates' 0 "$_rc"
ok 'F4 control: legacy file is gone' test ! -e "$LINK7"
command rm -f -- "$ABOX_DIR/standalone-links.d/trojan-landing-2-xray.link"

# ================= F5: null inbound element is unverifiable, not absent =================
CFG7="$T/cfg7-null.json"
printf '%s' '{"inbounds":[null]}' > "$CFG7"
_standalone_link_tag_survivor 'trojan-landing-2' "$CFG7"; _rc=$?
ok_rc 'F5 null inbound element is unverifiable (rc 2)' 2 "$_rc"
printf '%s' '{"inbounds":[]}' > "$CFG7"
_standalone_link_tag_survivor 'trojan-landing-2' "$CFG7"; _rc=$?
ok_rc 'F5 control: empty inbounds is confirmed absent (rc 1)' 1 "$_rc"
# argo branch: a null inbound must keep argo.link.
printf '%s' '{"inbounds":[null]}' > /etc/sing-box/config.json; SB_CFG_CREATED=1
printf 'argo link\n' > "$ABOX_DIR/standalone-links.d/argo.link"
_prune_standalone_links sing-box; _rc=$?
ok_rc 'F5 argo: null inbound keeps argo.link (rc 0)' 0 "$_rc"
ok 'F5 argo: argo.link survives a null inbound' test -e "$ABOX_DIR/standalone-links.d/argo.link"
printf '%s' '{"inbounds":[]}' > /etc/sing-box/config.json
_prune_standalone_links sing-box; _rc=$?
ok_rc 'F5 argo control: empty inbounds prunes argo.link' 0 "$_rc"
ok 'F5 argo control: argo.link is gone' test ! -e "$ABOX_DIR/standalone-links.d/argo.link"

# ================= F7: empty-digest row must not collapse onto a good digest =================
CF7=/usr/local/bin/m3core7; printf 'hello\n' > "$CF7"; chmod 755 "$CF7"
MF7="$T/manifest7.tsv"
GOODH7=$(sha256sum -- "$CF7" | awk '{print $1}')
# Good row first, empty-digest row after: $() strips the trailing
# empty line, so the old awk collapsed both rows into one digest.
printf 'F\txray\t%s\t%s\nF\txray\t%s\t\n' "$CF7" "$GOODH7" "$CF7" > "$MF7"
chmod 600 "$MF7"; chown root:root "$MF7"
export ABOX_CORE_OWNERSHIP="$MF7"
core_binary_managed_registered xray "$CF7"; _rc=$?
ok_rc 'F7 good + trailing empty-digest rows are ambiguous (rc 1)' 1 "$_rc"
printf 'F\txray\t%s\t%s\n' "$CF7" "$GOODH7" > "$MF7"
chmod 600 "$MF7"; chown root:root "$MF7"
core_binary_managed_registered xray "$CF7"; _rc=$?
ok_rc 'F7 control: single good row is managed (rc 0)' 0 "$_rc"
command rm -f -- "$CF7"

# ================= P1-7: "0::" is the unspecified address, like "::" =================
# The live side must be a SPECIFIC address: against "::" the old code
# already overlaps via the live side's own wildcard normalisation.
# Against 2001:db8::1 only a normalised "0::" overlaps.
# REG-08 (20261203): restore only merges a snapshot from this run's
# own preserve dir (genuine /tmp/A-Box-preserve.XXXXXX, mode 700,
# ownership marker matching ABOX_PRESERVE_TOKEN -- exactly what
# standalone_preserve_snapshot publishes). A hand-made dir under $T
# is refused with dp_preserve_fail owner (rc 1) before any merge, so
# the skip assertions below would pass vacuously. Plant the genuine
# shape per case, like fx-ci-ap05-mktemp.sh make_genuine.
_p17_genuine() { # $1 = preserved listen address
    P17D=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
    chmod 700 "$P17D"
    printf '[{"tag":"trojan-landing","protocol":"trojan","listen":"%s","port":8443}]' "$1" > "$P17D/preserve.json"
    P17TOK="p17-token-$$-$RANDOM"
    printf '%s' "$P17TOK" > "$P17D/.abox-preserve-owner"; chmod 600 "$P17D/.abox-preserve-owner"
    ABOX_PRESERVE_TOKEN="$P17TOK"
    ABOX_PRESERVE_DIR="$P17D"; ABOX_PRESERVE_FILE="$P17D/preserve.json"
}
_p17_reap() { # restore removes the genuine dir on success; reap on failure
    if [[ "${P17D:-}" =~ ^/tmp/A-Box-preserve\.[A-Za-z0-9]{6}$ && -d "$P17D" ]]; then
        command rm -rf -- "$P17D"
    fi
    P17D=''
}
ABOX_PRESERVE_STANDALONE=1
_p17_genuine '0::'
printf '%s' '{"inbounds":[{"tag":"existing","protocol":"trojan","listen":"2001:db8::1","port":8443}]}' > "$T/cfg7x.json"
: > "$SPY"; : > "$MSGLOG"
ALLOWPORT_FAIL=''
standalone_preserve_restore xray "$T/cfg7x.json" > "$T/p17x.out" 2>&1; _rc=$?
ok_rc 'P1-7 restore rc' 0 "$_rc"
if jq -e '.inbounds | map(.tag) | index("trojan-landing") == null' "$T/cfg7x.json" >/dev/null 2>&1; then
    PASS=$((PASS+1)); echo 'PASS: P1-7 "0::" vs "2001:db8::1" overlaps (unspecified wildcard), inbound skipped as a conflict'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P1-7 trojan-landing was added ("0::" not recognised as the wildcard)'
fi
ok_not_str 'P1-7 no firewall opening for the skipped inbound' "$SPY" 'ALLOWPORT:tcp/8443'
# The skip must be a reported conflict, not a refused restore
# (dp_preserve_fail owner would also leave the inbound unadded).
ok_str 'P1-7 skip is reported as a conflict' "$MSGLOG" 'tprintf:dp_preserve_conflict trojan-landing'
_p17_reap
# Control: the true "::" wildcard against the same specific address is
# skipped on both builds (the wildcard clause itself works).
_p17_genuine '::'
printf '%s' '{"inbounds":[{"tag":"existing","protocol":"trojan","listen":"2001:db8::1","port":8443}]}' > "$T/cfg7y.json"
: > "$SPY"; : > "$MSGLOG"
standalone_preserve_restore xray "$T/cfg7y.json" > "$T/p17y.out" 2>&1; _rc=$?
ok_rc 'P1-7 control: restore rc' 0 "$_rc"
if jq -e '.inbounds | map(.tag) | index("trojan-landing") == null' "$T/cfg7y.json" >/dev/null 2>&1; then
    PASS=$((PASS+1)); echo 'PASS: P1-7 control: "::" vs "2001:db8::1" is skipped as a conflict'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P1-7 control: "::" wildcard was added'
fi
ok_str 'P1-7 control: skip is reported as a conflict' "$MSGLOG" 'tprintf:dp_preserve_conflict trojan-landing'
_p17_reap
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''

# ================= 7b: GPT arbitration, second half =================
# B3-style stubs for the transaction / restore tests (defined after
# sourcing; function lookup is at call time).
service_manager() { printf 'SVC-MGR:%s\n' "$*" >> "$SPY"; return 0; }
remove_recorded_core_family() { printf 'RECORDED:%s\n' "$*" >> "$SPY"; return "${RECORDED_RC:-0}"; }
remove_core_family_force() { printf 'FORCE:%s\n' "$*" >> "$SPY"; return "${FORCE_RC:-0}"; }
remove_owned_core_family() { printf 'RM-FAMILY:%s\n' "$*" >> "$SPY"; return 0; }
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
_hy2hop_history_has_entries() { return "${HY2HIST_RC:-1}"; }
_hy2hop_service_stopped_quiet() { return 0; }
backup_root_contains_service() { return "${BACKUP_HAS_SVC:-1}"; }
backup_root_service_is_config_only() { return "${BACKUP_CFGONLY:-1}"; }
hysteria_acme_owner_marker_valid() { return 1; }
hysteria_acme_current_tree_matches_manifest() { return 1; }
prepare_hysteria_acme_dir_ownership() { return 0; }
refresh_dynamic_core_subtree_ownership() { return 0; }
_standalone_link_survivor() { return "${SURVIVOR_RC:-1}"; }
MIG="$ABOX_DIR/.shortcut-migrate"

# ================= F6: two listings disagreeing must not rm -rf the aux dir =================
# Single-item takeover on $T paths (lying listers, no real system
# paths). The aux lister emits on call #1 (and creates the child,
# simulating the race) and omits on call #2. The old code derived aux
# membership from the SECOND call, so the dir fell into the rm -rf
# branch; the fix derives it from the single _rp snapshot (rmdir).
mkdir -p "$T/bin7" "$T/cfg7" "$T/aux7"
printf 'x' > "$T/bin7/xray"; chmod 755 "$T/bin7/xray"
REAL_RP7=$(declare -f core_family_residue_paths)
REAL_RPA7=$(declare -f core_family_residue_aux_paths)
core_family_residue_paths() { printf '%s\n' "$T/bin7/xray" "$T/cfg7"; }
AUXCALLS7="$T/auxcalls7"; echo 0 > "$AUXCALLS7"
core_family_residue_aux_paths() {
    local _n; _n=$(cat "$AUXCALLS7"); _n=$(( _n + 1 )); echo "$_n" > "$AUXCALLS7"
    if (( _n == 1 )); then
        printf '%s\n' "$T/aux7"
        printf 'raced child\n' > "$T/aux7/geoip.dat"
    fi
}
rm() { printf 'RM:%s\n' "$*" >> "$SPY"; command rm "$@"; }
export ABOX_RESIDUE_TAKEOVER="xray|$T/aux7"
: > "$SPY"
residue_takeover_clear; _rc=$?
ok_rc 'F6 disagreeing listings fail the clear (rc 1)' 1 "$_rc"
ok 'F6 raced child survives (rmdir, not rm -rf)' test -e "$T/aux7/geoip.dat"
ok 'F6 aux dir itself survives' test -d "$T/aux7"
not_str 'F6 rm -rf never reaches the aux dir' "$SPY" "RM:-rf -- $T/aux7"
unset -f rm core_family_residue_paths core_family_residue_aux_paths
eval "$REAL_RP7"; eval "$REAL_RPA7"
ABOX_RESIDUE_TAKEOVER=''

# ================= F10: lock-dir inventory must see "..foo" and a pid dir =================
LOCKD7="$T/lock7"; mkdir -p "$LOCKD7"
printf 'x\n' > "$LOCKD7/..foo"
_shortcut_lock_dir_only_pid "$LOCKD7"; _rc=$?
ok_rc 'F10 "..foo" entry is not ignored' 1 "$_rc"
command rm -f -- "$LOCKD7/..foo"
mkdir -p "$LOCKD7/pid"
_shortcut_lock_dir_only_pid "$LOCKD7"; _rc=$?
ok_rc 'F10 a directory named pid is not a pid file' 1 "$_rc"
command rmdir -- "$LOCKD7/pid"
printf '12345\n' > "$LOCKD7/pid"
_shortcut_lock_dir_only_pid "$LOCKD7"; _rc=$?
ok_rc 'F10 control: a regular pid file passes' 0 "$_rc"
command rm -f -- "$LOCKD7/pid"
mkfifo "$LOCKD7/pid"
_shortcut_lock_dir_only_pid "$LOCKD7"; _rc=$?
ok_rc 'F10 control: a FIFO pid still passes (old-FIFO reclaim, B3 F19A)' 0 "$_rc"
command rm -rf -- "$LOCKD7"

# ================= F9b: migrate record names are validated at parse time =================
MIG7="$T/mig7"
printf '# A-Box shortcut migration record v1 (do not edit by hand)\nversion=1\nold=ab abox\nnew=ab abox\nstage=committed\npending=*\n' > "$MIG7"
chmod 600 "$MIG7"; chown root:root "$MIG7"
shortcut_parse_migrate_file "$MIG7"; _rc=$?
ok_rc 'F9b migrate record with pending=* is rejected' 1 "$_rc"
printf '# A-Box shortcut migration record v1 (do not edit by hand)\nversion=1\nold=ab abox\nnew=ab abox\nstage=committed\npending=aa\n' > "$MIG7"
chmod 600 "$MIG7"; chown root:root "$MIG7"
shortcut_parse_migrate_file "$MIG7"; _rc=$?
ok_rc 'F9b control: a valid record parses' 0 "$_rc"
printf '# A-Box shortcut migration record v1 (do not edit by hand)\nversion=1\nold=ab abox\nnew=ab abox\nstage=committed\npending=\n' > "$MIG7"
chmod 600 "$MIG7"; chown root:root "$MIG7"
shortcut_parse_migrate_file "$MIG7"; _rc=$?
ok_rc 'F9b control: empty pending parses' 0 "$_rc"

# ================= F9a: a non-regular migrate record fails closed =================
shortcut_change_transaction "ab abox" >/dev/null 2>&1 || { fx_fail 'F9a setup transaction failed'; exit 1; }
command rm -f -- "$MIG"; mkfifo "$MIG"
shortcut_change_transaction "ab abox" >/dev/null 2>&1; _rc=$?
ok_rc 'F9a a FIFO migrate record fails the transaction (rc 1)' 1 "$_rc"
ok 'F9a the FIFO record survives (its debt is not discarded)' test -p "$MIG"
command rm -f -- "$MIG"
command rm -f -- /usr/local/bin/ab /usr/local/bin/abox "$ABOX_DIR/.shortcut" "$MIG"

# ================= F17: corrupt state proves no membership =================
printf 'version=bogus\nnames=ab abox\n' > "$ABOX_DIR/.shortcut"
chmod 600 "$ABOX_DIR/.shortcut"; chown root:root "$ABOX_DIR/.shortcut"
shortcut_managed_paths > "$T/mp7.out" 2>&1; _rc=$?
ok_rc 'F17 managed_paths reports corrupt state (rc 1)' 1 "$_rc"
ok 'F17 managed_paths still lists the defaults' grep -Fq '/usr/local/bin/ab' "$T/mp7.out"
shortcut_is_managed_path /usr/local/bin/ab; _rc=$?
ok_rc 'F17 corrupt state proves no membership (is_managed_path rc 1)' 1 "$_rc"
shortcut_write_state "ab abox" || { fx_fail 'F17 write_state failed'; exit 1; }
shortcut_managed_paths > "$T/mp7b.out" 2>&1; _rc=$?
ok_rc 'F17 control: valid state lists paths with rc 0' 0 "$_rc"
shortcut_is_managed_path /usr/local/bin/ab; _rc=$?
ok_rc 'F17 control: valid state proves membership (rc 0)' 0 "$_rc"
command rm -f -- "$ABOX_DIR/.shortcut"

# ================= F19a: release succeeds when a successor recreates the lock =================
LOCK7="$(shortcut_lock_path)"
command rm -rf -- "$LOCK7"
mkdir -p "$LOCK7"; printf '%s\n' "$$" > "$LOCK7/pid"
SHORTCUT_LOCK_HELD=1
rm() {
    local _a _hit=0
    for _a in "$@"; do [[ "$_a" == "$LOCK7" ]] && _hit=1; done
    command rm "$@"
    if (( _hit == 1 )); then mkdir -p -- "$LOCK7"; fi
}
shortcut_lock_release; _rc=$?
unset -f rm
ok_rc 'F19a release succeeds when a successor recreates the lock dir' 0 "$_rc"
ok 'F19a the held flag is cleared' test "${SHORTCUT_LOCK_HELD:-}" = "0"
command rm -rf -- "$LOCK7"

# ================= F19b: a failed release is reported by the transaction =================
LOCK7B="$(shortcut_lock_path)"
command rm -rf -- "$LOCK7B" /usr/local/bin/ab /usr/local/bin/abox "$ABOX_DIR/.shortcut" "$MIG"
# The stub blocks only the SECOND rm of the lock dir (the transaction's
# tail release). The first one belongs to shortcut_migrate_legacy_
# xray_latest, which the transaction calls at its head (line 2082)
# and which acquires + releases the lock before the transaction's own
# acquire; blocking that first rm leaves a live lock behind and the
# transaction then fails at acquire with lock_timeout instead of
# reaching the tail -- a stub artifact, not the F19b defect.
_RM7B_COUNT=0
rm() {
    local _a _hit=0
    for _a in "$@"; do [[ "$_a" == "$LOCK7B" ]] && _hit=1; done
    if (( _hit == 1 )); then
        _RM7B_COUNT=$(( _RM7B_COUNT + 1 ))
        (( _RM7B_COUNT >= 2 )) && return 1
    fi
    command rm "$@"
}
shortcut_change_transaction "ab abox" >/dev/null 2>&1; _rc=$?
unset -f rm
ok_rc 'F19b transaction reports a failed release (rc 1)' 1 "$_rc"
ok 'F19b the failure reason is release_failed' test "${SHORTCUT_ERR:-}" = "release_failed"
ok 'F19b the state was still committed' grep -Fq 'names=ab abox' "$ABOX_DIR/.shortcut"
command rm -rf -- "$LOCK7B"
command rm -f -- /usr/local/bin/ab /usr/local/bin/abox "$ABOX_DIR/.shortcut" "$MIG"

# ================= F23: a surviving created name is cleanup-blocked, not rolled-back =================
command rm -f -- /usr/local/bin/m3tx1 /usr/local/bin/m3tx2 "$ABOX_DIR/.shortcut" "$MIG"
INSTCOUNT7="$T/instcount7"; echo 0 > "$INSTCOUNT7"
install_binary_atomically() {
    local _n; _n=$(cat "$INSTCOUNT7"); _n=$(( _n + 1 )); echo "$_n" > "$INSTCOUNT7"
    if (( _n == 2 )); then
        # Second install fails -- but first replace the already
        # installed wrapper with a directory, so the rollback cannot
        # remove it (rm -f on a directory fails, and the -f gate skips it).
        command rm -f -- /usr/local/bin/m3tx1; mkdir -p -- /usr/local/bin/m3tx1
        return 1
    fi
    cp -- "$1" "$2" && chmod 755 -- "$2"
}
shortcut_change_transaction "m3tx1 m3tx2" >/dev/null 2>&1; _rc=$?
unset -f install_binary_atomically
install_binary_atomically() { cp -- "$1" "$2" && chmod 755 -- "$2"; }
ok_rc 'F23 install failure returns 1' 1 "$_rc"
ok 'F23 the directory that replaced the wrapper survives' test -d /usr/local/bin/m3tx1
ok 'F23 the record says cleanup-blocked, not rolled-back' grep -Fq 'stage=cleanup-blocked' "$MIG"
not_str 'F23 the record does NOT claim rolled-back' "$MIG" 'stage=rolled-back'
command rm -rf -- /usr/local/bin/m3tx1 /usr/local/bin/m3tx2 "$ABOX_DIR/.shortcut" "$MIG"

# ================= F25: a committed record with empty debt is still debt =================
shortcut_change_transaction "ab abox" >/dev/null 2>&1 || { fx_fail 'F25 setup transaction failed'; exit 1; }
shortcut_migrate_write "ab abox" "ab abox" "committed" "" || { fx_fail 'F25 writer failed'; exit 1; }
printf '2\n0\n' | shortcut_custom_menu 2> "$T/menu25b.err"
not_str 'F25 option 2 does NOT report noop for a surviving committed record' "$T/menu25b.err" 'sc_tb_noop'
has_str 'F25 option 2 runs the transaction to completion' "$T/menu25b.err" 'sc_tb_done'
ok 'F25 the surviving record is cleared by the transaction' test ! -e "$MIG"
command rm -f -- /usr/local/bin/ab /usr/local/bin/abox "$ABOX_DIR/.shortcut" "$MIG"

# ================= F28: the corrupt notice carries the specific reason =================
printf 'version=bogus\nnames=ab abox\n' > "$ABOX_DIR/.shortcut"
chmod 600 "$ABOX_DIR/.shortcut"; chown root:root "$ABOX_DIR/.shortcut"
printf '0\n' | shortcut_custom_menu 2> "$T/menu28c.err"
has_str 'F28 corrupt notice shows the reason (bad_version)' "$T/menu28c.err" 'sc_state_corrupt bad_version'
not_str 'F28 corrupt notice is NOT shown as current' "$T/menu28c.err" 'sc_tb_current'
command rm -f -- "$ABOX_DIR/.shortcut"

# ================= F16 (fixture gap): sole malformed F row =================
CF7X=/usr/local/bin/m3core7x; printf 'hello\n' > "$CF7X"; chmod 755 "$CF7X"
MF7X="$T/manifest16x.tsv"
printf 'F\txray\t%s\tnot-a-digest\n' "$CF7X" > "$MF7X"
chmod 600 "$MF7X"; chown root:root "$MF7X"
export ABOX_CORE_OWNERSHIP="$MF7X"
core_family_reregister_changed xray; _rc=$?
ok_rc 'F16 sole malformed F row is refused (rc 1)' 1 "$_rc"
has_str 'F16 sole malformed F row is NOT rewritten' "$MF7X" 'not-a-digest'
command rm -f -- "$CF7X"

# ================= F26 (fixture gap): restore loop rc + xray-latest config-only skip =================
: > "$SPY"
remove_owned_core_families_for_restore "$T/backup"; _rc=$?
ok_rc 'F26 restore loop rc is 0 on success' 0 "$_rc"
ok 'F26 restore visits xray' grep -Fq 'RM-FAMILY:xray ' "$SPY"
ok 'F26 restore visits sing-box' grep -Fq 'RM-FAMILY:sing-box ' "$SPY"
ok 'F26 restore visits hysteria' grep -Fq 'RM-FAMILY:hysteria ' "$SPY"
ok 'F26 restore visits xray-latest' grep -Fq 'RM-FAMILY:xray-latest ' "$SPY"
# Config-only xray-latest is skipped; the other families are visited.
backup_root_contains_service() { return 0; }
backup_root_service_is_config_only() { [[ "$2" == 'xray-latest' ]] && return 0; return 1; }
: > "$SPY"
remove_owned_core_families_for_restore "$T/backup"; _rc=$?
ok_rc 'F26 config-only restore rc is 0' 0 "$_rc"
ok 'F26 config-only restore still visits xray' grep -Fq 'RM-FAMILY:xray ' "$SPY"
ok 'F26 config-only restore still visits sing-box' grep -Fq 'RM-FAMILY:sing-box ' "$SPY"
ok 'F26 config-only restore still visits hysteria' grep -Fq 'RM-FAMILY:hysteria ' "$SPY"
not_str 'F26 config-only xray-latest is skipped' "$SPY" 'RM-FAMILY:xray-latest '
# A failing family removal fails the loop.
remove_owned_core_family() { printf 'RM-FAMILY:%s\n' "$*" >> "$SPY"; [[ "$1" == 'sing-box' ]] && return 1; return 0; }
: > "$SPY"
remove_owned_core_families_for_restore "$T/backup"; _rc=$?
ok_rc 'F26 a failing family removal fails the loop (rc 1)' 1 "$_rc"
backup_root_contains_service() { return "${BACKUP_HAS_SVC:-1}"; }
backup_root_service_is_config_only() { return "${BACKUP_CFGONLY:-1}"; }
remove_owned_core_family() { printf 'RM-FAMILY:%s\n' "$*" >> "$SPY"; return 0; }

# ================= P1-3: a NUL byte in the pidfile must not concatenate to a live PID =================
# `$(cat pidfile)` drops NUL bytes, so "12<NUL>34" would read as 1234
# and reach pid_exe_matches. The fix rejects a NUL-containing
# pidfile first. Discriminating case: a live process whose exe is
# /usr/local/bin/xray, with a pidfile of first-two-digits + NUL +
# rest-of-pid (NUL-stripping yields the real pid). Old code returns
# the pid (rc 0); fixed code returns 1.
INIT_SYS=openrc
# The fixture stub at /usr/local/bin/xray (a shell script) cannot be
# a process exe, so swap in a real /bin/sleep copy for this section
# and restore the stub afterwards.
cp -- /bin/sleep /usr/local/bin/xray
/usr/local/bin/xray 300 & _p13_pid=$!
for _i in 1 2 3 4 5 6 7 8 9 10; do
    [[ "$(readlink /proc/$_p13_pid/exe 2>/dev/null)" == '/usr/local/bin/xray' ]] && break
    sleep 0.1
done
_p13_head=${_p13_pid:0:2}; _p13_rest=${_p13_pid:2}
{ printf '%s' "$_p13_head"; printf '\0'; printf '%s' "$_p13_rest"; } > /run/xray.pid
chmod 644 /run/xray.pid
managed_service_pid xray > "$T/p13.out" 2>&1; _rc=$?
ok_rc 'P1-3 NUL pidfile is rejected (rc 1)' 1 "$_rc"
if [[ -s "$T/p13.out" ]]; then FAIL=$((FAIL+1)); echo 'FAIL: P1-3 NUL pidfile printed a pid'; else PASS=$((PASS+1)); echo 'PASS: P1-3 NUL pidfile printed nothing'; fi
# Control: the same live pid without the NUL is accepted.
printf '%s' "$_p13_pid" > /run/xray.pid
managed_service_pid xray > "$T/p13c.out" 2>&1; _rc=$?
ok_rc 'P1-3 control clean pidfile rc (0)' 0 "$_rc"
ok_str 'P1-3 control clean pidfile prints the live pid' "$T/p13c.out" "$_p13_pid"
# Cleanup: kill the sleep, remove the pidfile, restore the stub.
kill "$_p13_pid" 2>/dev/null; wait "$_p13_pid" 2>/dev/null
rm -f -- /run/xray.pid
cat > /usr/local/bin/xray <<'EOF_XRAY'
#!/bin/bash
# Stub xray: only `run -test -config <file>` is used by the restore;
# it validates the config as JSON via jq, like the real binary would.
if [[ "${1:-}" == run && "${2:-}" == -test && "${3:-}" == -config && -n "${4:-}" ]]; then
    jq empty -- "$4" >/dev/null 2>&1
else
    exit 0
fi
EOF_XRAY
chmod 755 /usr/local/bin/xray

# ---- fixture-created host paths ----
command rm -f -- /usr/local/bin/m3tx1 /usr/local/bin/m3tx2 /usr/local/bin/ab /usr/local/bin/abox /usr/local/bin/bb /usr/local/bin/cc /usr/local/bin/aa /usr/local/bin/m3core7 /usr/local/bin/m3core7x /usr/local/bin/m3new1 /usr/local/bin/fixtureOld 2>/dev/null

echo "RESULT: PASS=$PASS FAIL=$FAIL"
(( FAIL == 0 ))
