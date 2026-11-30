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
ABOX_PRESERVE_STANDALONE=1
printf '%s' '[{"tag":"trojan-landing","protocol":"trojan","listen":"0::","port":8443}]' > "$T/preserve7x.json"
ABOX_PRESERVE_FILE="$T/preserve7x.json"
mkdir -p "$T/preserve7xdir"; ABOX_PRESERVE_DIR="$T/preserve7xdir"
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
# Control: the true "::" wildcard against the same specific address is
# skipped on both builds (the wildcard clause itself works).
printf '%s' '[{"tag":"trojan-landing","protocol":"trojan","listen":"::","port":8443}]' > "$T/preserve7y.json"
ABOX_PRESERVE_FILE="$T/preserve7y.json"
printf '%s' '{"inbounds":[{"tag":"existing","protocol":"trojan","listen":"2001:db8::1","port":8443}]}' > "$T/cfg7y.json"
: > "$SPY"
standalone_preserve_restore xray "$T/cfg7y.json" > "$T/p17y.out" 2>&1; _rc=$?
ok_rc 'P1-7 control: restore rc' 0 "$_rc"
if jq -e '.inbounds | map(.tag) | index("trojan-landing") == null' "$T/cfg7y.json" >/dev/null 2>&1; then
    PASS=$((PASS+1)); echo 'PASS: P1-7 control: "::" vs "2001:db8::1" is skipped as a conflict'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P1-7 control: "::" wildcard was added'
fi
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''

echo "BATCH7-PART1: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]]
