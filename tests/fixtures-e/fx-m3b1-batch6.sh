#!/usr/bin/env bash
# M3-B1 Batch 6 fix verification (20261130): F27, P2-1, P2-2 (i18n in
# 04-registry). Asserts FIXED behaviour of the real 04-registry
# functions extracted from the built install.sh. Run via
# tests/fixtures-e/fx-run-all.sh or standalone after `bash build.sh`.
# Exits non-zero on any failure. Modelling mirrors the phase-1 repro
# fixtures (t04 F27, t07 P2). The i18n stubs print markers
# (tr_msg:<key> / tprintf:<key> <args>), so a translated message is
# proven by the marker appearing and the English literal disappearing;
# the tail section then checks the fifteen new keys against the REAL
# tables in all six languages. NOTE (scope): F27's VERDICT.md table
# line mislabels the defect ("delete paths not re-verified"); the GPT
# answer item 27 and the t04 fixture both define it as sibling
# diagnostics bypassing translation, and the fix follows that
# definition. Two same-function siblings in remove_owned_core_family
# (the "No per-file ownership manifest for ..." force-heal line and
# the two "One or more ... files changed ..." lines) are fixed with
# the same keys; other untranslated literals elsewhere in 04 (mounted
# binary/shortcut refusals, "Skip non-A-Box path:", preserve-dir
# family, generated firewall-restore echoes) are NOT in M3 scope and
# are left alone.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/m3b1-batch6.XXXXXX)"; chmod 755 "$T"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"; chmod 755 "$ABOX_DIR" "$T"
export ABOX_DIR T
MSGLOG="$T/msg.log"; : > "$MSGLOG"; SPY="$T/spy.log"; : > "$SPY"
EVLOG="$T/ev.log"; : > "$EVLOG"; RC_STATE="$T/rc-state"; : > "$RC_STATE"
export MSGLOG SPY EVLOG RC_STATE
ABOX_ENV="$T/.env"; ABOX_DESIRED_STATE="$T/.desired"; LOCK_FILE="$T/lock"
ABOX_BUILD=test; ABOX_BUILD_EPOCH=0; CORE=xray; MODE=vless; ABOX_LANG=zh
: > "$LOCK_FILE"
export ABOX_ENV ABOX_DESIRED_STATE LOCK_FILE ABOX_BUILD ABOX_BUILD_EPOCH CORE MODE ABOX_LANG
INIT_SYS=systemd
export INIT_SYS
ABOX_CORE_OWNERSHIP="$T/manifest6.tsv"
export ABOX_CORE_OWNERSHIP

# ---- real-path guards (refuse to overwrite a real install) ----
if [[ -e /usr/local/bin/m3core6 || -L /usr/local/bin/m3core6 ]]; then fx_fail 'a real /usr/local/bin/m3core6 exists; refusing to overwrite it'; exit 1; fi
if [[ -e /run/xray.pid || -L /run/xray.pid ]]; then fx_fail 'a real /run/xray.pid exists; refusing to overwrite it'; exit 1; fi
trap 'command rm -rf -- "$T" 2>/dev/null; command rm -f -- /usr/local/bin/m3core6 /run/xray.pid; exec 8>&- 2>/dev/null; true' EXIT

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
MOD04="$T/mod04.sh"
export MOD04

# ---- stubs (defined AFTER sourcing, so they override module helpers) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE:%s\n' "$*" >> "$MSGLOG"; return 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }
path_parent_chain_safe() { return 0; }
path_tree_or_ancestors_mounted() { return 1; }
path_tree_has_mountpoint() { return 1; }
normalize_fa_ar_digits() { printf '%s' "$1"; }
jsonc_strip_comments() { cat -- "$1"; }
install_file_atomically() { cp -- "$1" "$2" && chmod "${3:-600}" -- "$2"; }
firewall_state_file_safe() { return "${FW_SAFE_RC:-0}"; }
allowPort() {
    printf 'ALLOWPORT:%s/%s\n' "$2" "$1" >> "$SPY"
    case " ${ALLOWPORT_FAIL:-} " in *" $2:$1 "*) return 1 ;; *) return 0 ;; esac
}
save_firewall_rules() { printf 'SAVE-FW\n' >> "$SPY"; return "${SAVE_FW_RC:-0}"; }
ss() { printf '%s\n' "${SS_OUT:-}"; return "${SS_RC:-0}"; }
abox_owns_service() { case " ${OWNS_SVC:-} " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
service_active_state_value() {
    case "$1" in
        xray) printf '%s\n' "${SVC_XRAY:-0}"; return "${SVC_XRAY_RC:-0}" ;;
        sing-box) printf '%s\n' "${SVC_SINGBOX:-0}"; return "${SVC_SINGBOX_RC:-0}" ;;
        hysteria) printf '%s\n' "${SVC_HY2:-0}"; return "${SVC_HY2_RC:-0}" ;;
        xray-latest) printf '%s\n' "${SVC_XRAYLATEST:-0}"; return "${SVC_XRAYLATEST_RC:-0}" ;;
        A-Box-firewall.service|A-Box-firewall) printf '%s\n' "${SVC_FW:-0}"; return "${SVC_FW_RC:-0}" ;;
        *) printf '%s\n' "${SVC_DEFAULT:-0}"; return "${SVC_DEFAULT_RC:-0}" ;;
    esac
}
service_active_states_batch() { printf '%s\n' "${BATCH_OUT:-}"; return "${BATCH_RC:-0}"; }
systemd_available() { return "${SYSTEMD_RC:-0}"; }
systemctl() {
    printf 'SYSTEMCTL:%s\n' "$*" >> "$SPY"
    case "$1" in
        show) printf '%s\n' "${SYSTEMCTL_SHOW:-disabled}"; return 0 ;;
        *) return "${SYSTEMCTL_RC:-0}" ;;
    esac
}
rc-service() { printf 'RC-SERVICE:%s\n' "$*" >> "$SPY"; return "${RCSERVICE_RC:-0}"; }
rc-update() {
    printf 'RC-UPDATE:%s\n' "$*" >> "$SPY"
    case "$1" in
        show) grep "^${2:-}:" "$RC_STATE" 2>/dev/null | cut -d: -f2- ; return "${RCUPDATE_RC:-0}" ;;
        del) grep -v "^${3:-}:${2:-}$" "$RC_STATE" > "$RC_STATE.tmp" 2>/dev/null || true; mv "$RC_STATE.tmp" "$RC_STATE"; return 0 ;;
        add) printf '%s:%s\n' "${3:-}" "${2:-}" >> "$RC_STATE"; return 0 ;;
        *) return 0 ;;
    esac
}
load_abox_env() { return 0; }
clear_abox_env_vars() { return 0; }
get_desired_state() { printf '%s\n' "${DESIRED:-xray-vless}"; return 0; }
get_traffic_block_period() { printf '%s\n' "${PERIOD:-}"; return 0; }
read_ip_pref() { printf 'dual\n'; }
shortcut_primary_paths() { printf '%s\n' "$T/ab" "$T/abox"; }
abox_runtime_identity() { printf 'root\troot\n'; }
core_family_binary_of() { printf '%s' "${BIN_OF:-/usr/local/bin/other}"; }
list_foreign_core_conflicts() { printf 'xray|/usr/local/bin/xray\n'; }
core_family_binary_orphaned() { return "${ORPHAN_RC:-1}"; }
core_binary_managed_registered() { return 1; }
abox_owns_config_only_core_dir() { return "${CFGONLY_RC:-1}"; }
core_family_residue_known_only() { return 0; }
core_family_paths() { printf '%s\n' /usr/local/bin/xray; }
remove_core_family_force() { printf 'FORCE:%s\n' "$*" >> "$SPY"; return "${FORCE_RC:-0}"; }
RRC_MODE=rc2
remove_recorded_core_family() {
    case "$RRC_MODE" in
        rc2) return 2 ;;
        rc3) return 3 ;;
        rc3then0)
            local _c
            _c=$(cat "$T/rrc-n" 2>/dev/null || echo 0); _c=$((_c + 1)); printf '%s' "$_c" > "$T/rrc-n"
            if [[ "$_c" == 1 ]]; then return 3; else return 0; fi ;;
        *) return 0 ;;
    esac
}

# Fresh reregister setup: manifest carries the v1 digest, the file
# already holds v2 content, so the next reregister run finds exactly
# one changed file and rewrites the manifest (rc 0).
setup_rereg() {
    local _cf=/usr/local/bin/m3core6 _h
    printf 'version-one\n' > "$_cf"; chmod 644 "$_cf"
    _h=$(sha256sum -- "$_cf" | awk '{print $1}')
    printf 'F\txray\t%s\t%s\n' "$_cf" "$_h" > "$T/manifest6.tsv"
    chmod 600 "$T/manifest6.tsv"; chown root:root "$T/manifest6.tsv"
    printf 'version-two\n' > "$_cf"
}

echo '=== F27 static: the English literals are gone from the 04 module ==='
ok_not_str 'F27 static: Refusing to overwrite literal gone' "$MOD04" 'Refusing to overwrite non-A-Box core files/services:'
ok_not_str 'F27 static: Re-registered changed literal gone' "$MOD04" 'Re-registered changed'
ok_not_str 'F27 static: Re-registering changed literal gone' "$MOD04" 'Re-registering changed'
ok_not_str 'F27 static: No per-file manifest exists literal gone' "$MOD04" 'No per-file ownership manifest exists'
ok_not_str 'F27 static: No per-file manifest for literal gone' "$MOD04" 'No per-file ownership manifest for'
ok_not_str 'F27 static: force-heal is removing literal gone' "$MOD04" 'force-heal is removing the known core-family paths'
ok_not_str 'F27 static: preserved instead of being deleted literal gone' "$MOD04" 'they were preserved instead of being deleted'
ok_not_str 'F27 static: Skip non-A-Box shortcut literal gone' "$MOD04" 'Skip non-A-Box shortcut:'
ok_not_str 'F27 static: Root privileges required literal gone' "$MOD04" 'Root privileges required. Please run: su -'

echo '=== F27 runtime: foreign-conflict refusal goes through tr_msg ==='
OWNS_SVC=''; BIN_OF=/usr/local/bin/other; ABOX_RESIDUE_TAKEOVER=''
: > "$MSGLOG"
assert_no_foreign_core_conflicts xray > "$T/f27a.out" 2>&1; _rc=$?
ok_rc 'F27 refusal rc is 1' 1 "$_rc"
ok_str 'F27 refusal uses tr_msg dp_refuse_overwrite_foreign' "$MSGLOG" 'tr_msg:dp_refuse_overwrite_foreign'
ok_not_str 'F27 refusal has no English literal' "$MSGLOG" 'Refusing to overwrite non-A-Box core files/services:'

echo '=== F27 runtime: embedded Python re-register message goes through tr_msg ==='
setup_rereg
core_family_reregister_changed xray 2> "$T/rereg.err"; _rc=$?
ok_rc 'F27 reregister rc is 0 (one changed file)' 0 "$_rc"
ok_str 'F27 python print uses tr_msg dp_reregistering_changed' "$T/rereg.err" 'tr_msg:dp_reregistering_changed'
ok_not_str 'F27 python print has no English literal' "$T/rereg.err" 'Re-registering changed'

echo '=== F27 runtime: re-registered retry message goes through tprintf ==='
# Full retry path via the outer function: the first recorded-removal
# attempt fails (rc 3), the third argument enables the reregister
# retry, the second recorded-removal attempt succeeds (rc 0).
setup_rereg
RRC_MODE=rc3then0; printf '0' > "$T/rrc-n"
OWNS_SVC='xray'; CFGONLY_RC=1
: > "$MSGLOG"
remove_owned_core_family xray 0 1 > "$T/f27b.out" 2>&1; _rc=$?
ok_rc 'F27 after-reregister rc is 0 (retry removal succeeded)' 0 "$_rc"
ok_str 'F27 retry uses tprintf dp_reregister_changed' "$MSGLOG" 'tprintf:dp_reregister_changed xray'
ok_not_str 'F27 retry has no English literal' "$MSGLOG" 'Re-registered changed'

echo '=== F27 runtime: missing-manifest messages go through tprintf ==='
OWNS_SVC='xray'; CFGONLY_RC=1; RRC_MODE=rc2
: > "$MSGLOG"
remove_owned_core_family xray 1 > "$T/f27c.out" 2>&1; _rc=$?
ok_rc 'F27 no-manifest force-heal rc is 0' 0 "$_rc"
ok_str 'F27 force-heal uses tprintf dp_no_manifest_force_heal' "$MSGLOG" 'tprintf:dp_no_manifest_force_heal xray'
ok_not_str 'F27 force-heal has no English literal' "$MSGLOG" 'No per-file ownership manifest for'
: > "$MSGLOG"
remove_owned_core_family xray 0 > "$T/f27d.out" 2>&1; _rc=$?
ok_rc 'F27 no-manifest refusal rc is 1' 1 "$_rc"
ok_str 'F27 refusal uses tprintf dp_no_manifest_refuse' "$MSGLOG" 'tprintf:dp_no_manifest_refuse xray'
ok_not_str 'F27 refusal has no English literal' "$MSGLOG" 'No per-file ownership manifest exists'

echo '=== F27 runtime: changed-files force-heal / preserved messages ==='
OWNS_SVC=''; CFGONLY_RC=0; RRC_MODE=rc3
: > "$MSGLOG"
remove_owned_core_family xray 1 > "$T/f27e.out" 2>&1; _rc=$?
ok_rc 'F27 config-only changed force-heal rc is 0' 0 "$_rc"
ok_str 'F27 config-only branch uses tprintf dp_force_heal_changed' "$MSGLOG" 'tprintf:dp_force_heal_changed xray'
OWNS_SVC='xray'; CFGONLY_RC=1; RRC_MODE=rc3
: > "$MSGLOG"
remove_owned_core_family xray 1 > "$T/f27f.out" 2>&1; _rc=$?
ok_rc 'F27 manifest changed force-heal rc is 0' 0 "$_rc"
ok_str 'F27 manifest branch uses tprintf dp_force_heal_changed' "$MSGLOG" 'tprintf:dp_force_heal_changed xray'
ok_not_str 'F27 force-heal has no English literal' "$MSGLOG" 'force-heal is removing the known core-family paths'
: > "$MSGLOG"
remove_owned_core_family xray 0 > "$T/f27g.out" 2>&1; _rc=$?
ok_rc 'F27 changed-preserved rc is 1' 1 "$_rc"
ok_str 'F27 preserved uses tprintf dp_changed_preserved' "$MSGLOG" 'tprintf:dp_changed_preserved xray'
ok_not_str 'F27 preserved has no English literal' "$MSGLOG" 'they were preserved instead of being deleted'

echo '=== F27 runtime: foreign shortcut + wrapper su line ==='
printf 'foreign content\n' > "$T/foreign-shortcut"
: > "$MSGLOG"
remove_abox_shortcut "$T/foreign-shortcut" > "$T/f27h.out" 2>&1; _rc=$?
ok_rc 'F27 foreign shortcut rc is 0 (skipped)' 0 "$_rc"
ok_str 'F27 skip uses tprintf dp_skip_foreign_shortcut' "$MSGLOG" 'tprintf:dp_skip_foreign_shortcut'
ok_not_str 'F27 skip has no English literal' "$MSGLOG" 'Skip non-A-Box shortcut:'
shortcut_build_wrapper "$T/wrapper.sh" > "$T/f27i.out" 2>&1; _rc=$?
ok_rc 'F27 wrapper build rc is 0' 0 "$_rc"
ok_str 'F27 wrapper embeds tr_msg dp_root_required_su' "$T/wrapper.sh" 'tr_msg:dp_root_required_su'
ok_not_str 'F27 wrapper has no English literal' "$T/wrapper.sh" 'Root privileges required. Please run: su -'
ok_str 'F27 wrapper still execs the managed script (control)' "$T/wrapper.sh" 'exec bash'

echo '=== P2-1 static: the three literals are gone from the 04 module ==='
ok_not_str 'P2-1 static: Skip non-A-Box service literal gone' "$MOD04" 'Skip non-A-Box service:'
ok_not_str 'P2-1 static: Preserved standalone inbounds literal gone' "$MOD04" 'Preserved standalone inbounds'
ok_not_str 'P2-1 static: preserve diagnostics copy failed literal gone' "$MOD04" 'preserve diagnostics copy failed'

echo '=== P2-1 runtime: skip service / preserved inbounds / diag copy fail ==='
OWNS_SVC=''
: > "$MSGLOG"
stop_abox_service nosuch > "$T/p21a.out" 2>&1; _rc=$?
ok_rc 'P2-1 stop foreign service rc is 0' 0 "$_rc"
ok_str 'P2-1 skip uses tprintf dp_skip_foreign_service' "$MSGLOG" 'tprintf:dp_skip_foreign_service nosuch'
ok_not_str 'P2-1 skip has no English literal' "$MSGLOG" 'Skip non-A-Box service:'
ABOX_PRESERVE_STANDALONE=1
ABOX_PRESERVE_DROP_PORTS='tcp:8443'
cat > "$T/cfg6.json" <<'EOF'
{"inbounds":[
 {"tag":"trojan-landing","type":"trojan","listen_port":8443},
 {"tag":"tuic-in","type":"tuic","listen_port":8444}
]}
EOF
: > "$MSGLOG"
standalone_preserve_snapshot sing-box "$T/cfg6.json" > "$T/p21b.out" 2>&1; _rc=$?
ok_rc 'P2-1 snapshot rc is 0' 0 "$_rc"
ok_str 'P2-1 snapshot uses tprintf dp_preserved_inbounds' "$MSGLOG" 'tprintf:dp_preserved_inbounds 1 tuic-in'
ok_not_str 'P2-1 snapshot has no English literal' "$MSGLOG" 'Preserved standalone inbounds'
[[ -n "${ABOX_PRESERVE_DIR:-}" ]] && command rm -rf -- "$ABOX_PRESERVE_DIR"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_DROP_PORTS=''; ABOX_PRESERVE_STANDALONE=0; ABOX_PRESERVE_TOKEN=''
P6D=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
printf '%s' '{"inbounds":[]}' > "$P6D/preserve.json"
# RES-LEG1 (P0-4): plant the ownership proof so cleanup reaches
# the diag-copy path (an unowned dir is refused before any copy).
P6TOK="p21-token-$$-$RANDOM"
printf '%s' "$P6TOK" > "$P6D/.abox-preserve-owner"; chmod 600 "$P6D/.abox-preserve-owner"
ABOX_PRESERVE_TOKEN="$P6TOK"
ABOX_PRESERVE_DIR="$P6D"; ABOX_PRESERVE_FILE="$P6D/preserve.json"
printf 'x' > "$T/blocker"
ABOX_PRESERVE_DIAG_DIR="$T/blocker/sub"
: > "$MSGLOG"
standalone_preserve_cleanup > "$T/p21c.out" 2>&1; _rc=$?
ok_rc 'P2-1 diag-copy-fail cleanup rc is 0 (dir itself removed)' 0 "$_rc"
ok_str 'P2-1 diag failure uses tr_msg dp_preserve_diag_copy_fail' "$MSGLOG" 'tr_msg:dp_preserve_diag_copy_fail'
ok_not_str 'P2-1 diag failure has no English literal' "$MSGLOG" 'preserve diagnostics copy failed'
[[ -d "$P6D" ]] && command rm -rf -- "$P6D"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_DIAG_DIR=''; ABOX_PRESERVE_TOKEN=''

echo '=== P2-2 static + runtime: status report labels go through tr_msg ==='
ok_not_str 'P2-2 static: IP preference label gone' "$MOD04" 'IP preference:'
ok_not_str 'P2-2 static: Desired state label gone' "$MOD04" 'Desired state:'
ok_not_str 'P2-2 static: Services label gone' "$MOD04" 'Services:'
OWNS_SVC='xray sing-box hysteria xray-latest'
SVC_XRAY=0; SVC_SINGBOX=0; SVC_HY2=0; SVC_XRAYLATEST=1
SVC_XRAY_RC=0; SVC_SINGBOX_RC=0; SVC_HY2_RC=0; SVC_XRAYLATEST_RC=0
BATCH_OUT='xray:0
sing-box:0
hysteria:0
xray-latest:1'; BATCH_RC=0
ABOX_LANG=ja
show_status_report > "$T/p22.out" 2>&1; _rc=$?
ok_rc 'P2-2 show_status_report rc is 0' 0 "$_rc"
ok_str 'P2-2 IP preference label uses tr_msg' "$T/p22.out" 'tr_msg:dp_status_ip_pref:'
ok_str 'P2-2 Desired state label uses tr_msg' "$T/p22.out" 'tr_msg:dp_status_desired:'
ok_str 'P2-2 Services label uses tr_msg' "$T/p22.out" 'tr_msg:dp_status_services:'
ok_not_str 'P2-2 no English IP preference label' "$T/p22.out" 'IP preference:'
ok_not_str 'P2-2 no English Desired state label' "$T/p22.out" 'Desired state:'
ok_not_str 'P2-2 no English Services label' "$T/p22.out" 'Services:'
ABOX_LANG=zh

echo '=== i18n: the fifteen new keys resolve in the real tables ==='
fx_extract_i18n "$T/i18n.sh"
_i18n_bad=0
(
    # shellcheck disable=SC1091
    source "$T/i18n.sh"
    for _lang in zh en ru fa zh-tw ja; do
        ABOX_LANG="$_lang"
        for _key in dp_refuse_overwrite_foreign dp_reregistering_changed dp_reregister_changed dp_no_manifest_force_heal dp_no_manifest_refuse dp_force_heal_changed dp_changed_preserved dp_skip_foreign_shortcut dp_root_required_su dp_skip_foreign_service dp_preserved_inbounds dp_preserve_diag_copy_fail dp_status_ip_pref dp_status_desired dp_status_services; do
            _v=$(tr_msg "$_key")
            if [[ -z "$_v" || "$_v" == "$_key" ]]; then printf 'BAD KEY %s %s\n' "$_lang" "$_key" >&2; exit 1; fi
        done
        [[ "$(tprintf dp_reregistering_changed xray /tmp/f)" == *'xray'*'/tmp/f'* ]] || exit 1
        [[ "$(tprintf dp_reregister_changed xray)" == *'xray'* ]] || exit 1
        [[ "$(tprintf dp_no_manifest_force_heal xray)" == *'xray'* ]] || exit 1
        [[ "$(tprintf dp_no_manifest_refuse xray)" == *'xray'* ]] || exit 1
        [[ "$(tprintf dp_force_heal_changed xray)" == *'xray'* ]] || exit 1
        [[ "$(tprintf dp_changed_preserved xray)" == *'xray'* ]] || exit 1
        [[ "$(tprintf dp_skip_foreign_shortcut /tmp/f)" == *'/tmp/f'* ]] || exit 1
        [[ "$(tprintf dp_skip_foreign_service nosuch)" == *'nosuch'* ]] || exit 1
        [[ "$(tprintf dp_preserved_inbounds 2 'a, b')" == *'2'*'a, b'* ]] || exit 1
    done
    ABOX_LANG=en; _en_svc=$(tr_msg dp_status_services); _en_skip=$(tprintf dp_skip_foreign_service nosuch)
    ABOX_LANG=ja; _ja_svc=$(tr_msg dp_status_services); _ja_skip=$(tprintf dp_skip_foreign_service nosuch)
    [[ "$_en_svc" != "$_ja_svc" && "$_en_skip" != "$_ja_skip" ]] || exit 1
) || _i18n_bad=1
if (( _i18n_bad == 0 )); then PASS=$((PASS+1)); echo 'PASS: i18n fifteen new keys resolve in all six languages (en differs from ja)'; else FAIL=$((FAIL+1)); echo 'FAIL: i18n new keys do not resolve'; fi

echo "RESULT: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]]
