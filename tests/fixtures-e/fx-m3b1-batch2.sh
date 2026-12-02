#!/usr/bin/env bash
# M3-B1 Batch 2 fix verification (20261130): F6 F9 F10 F13 F14A F14B F15
# F16 F17 F18 (+ F22 merge exclusion, same code as F9's consumer).
# Asserts FIXED behaviour of the REAL 04-registry functions extracted
# from the built install.sh (module range + real path_parent_chain_safe),
# with cross-module helpers stubbed AFTER sourcing. Run via
# tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone after
# `bash build.sh`. Exits non-zero on any failure.
# Modelling mirrors the phase-1 repro fixtures (t02/t04/t04b/t05): real
# host paths /usr/local/bin/xray, /usr/local/etc/xray and
# /usr/local/share/xray are created and removed again here; no live
# service is touched. `rm` is stubbed only inside the F6 sections and
# restored right after (fixture cleanup uses fx_rm, fx-lib.sh, which
# refuses paths that pre-existed the run).
# NOTE: the F10 check waits out the 30 s lock-acquire window; total
# fixture time is ~35 s.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }
command -v python3 >/dev/null 2>&1 || { fx_fail 'python3 required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/m3b1-batch2.XXXXXX)"; chmod 755 "$T"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"; chmod 755 "$ABOX_DIR" "$T"
export ABOX_DIR T
MSGLOG="$T/msg.log"; : > "$MSGLOG"; SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
export ABOX_USERS_DIR="$T/users.d"; mkdir -p "$ABOX_USERS_DIR"
# M3 trap hardening (GPT arbitration, 20261130): the trap must only
# delete paths this run created. Snapshot the trap paths that already
# exist at startup; the cleanup skips those, so an early exit can
# never delete a real install.
_trap_paths='/usr/local/bin/xray /usr/local/bin/m3core16 /usr/local/bin/m3tx1 /usr/local/bin/m3new1 /usr/local/bin/fixtureOld /usr/local/bin/fixtureAlias /usr/local/bin/aa /usr/local/bin/bb /usr/local/etc/xray /usr/local/share/xray /usr/local/share/xray/geoip.dat'
# RES-LEG1 (item 7): /usr/local/share/xray/geoip.dat is a real
# file a real install carries -- the snapshot must record the file
# itself, not just its directory, or fx_rm would delete it.
# The _trap_preexisting snapshot itself is taken AFTER the
# /usr/local/etc/xray pre-guard below (not here): the guard may
# rmdir an empty pre-existing dir at startup, and the fixture
# recreates it in F6a -- a snapshot taken before the guard would
# then make fx_rm refuse the fixture's own dir. The trap function
# reads the global at EXIT time, so defining it early and
# populating it later is safe.
_trap_preexisting=''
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
# F13: registry remover fails on its first call only (t04 model).
USERS_CALLS="$T/users-calls"; : > "$USERS_CALLS"
users_registries_remove_core() {
    printf 'USERS-RM:%s\n' "$*" >> "$SPY"; printf 'x\n' >> "$USERS_CALLS"
    [[ "$(wc -l < "$USERS_CALLS")" -ge 2 ]]
}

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
has_str() { # has_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (missing [$_str])"; fi
}

export ABOX_CORE_OWNERSHIP="$T/manifest.tsv"
export UNIT_PATH=''
export OWNS_SVC='' OWNS_CFGONLY=''

# core_family_binary_orphaned hardcodes /usr/local/etc/xray and requires
# it ABSENT for the positive cases. The shared sandbox may carry an empty
# leftover dir from an earlier fixture run (never a real install: a real
# one has config.json). Remove it only when it is empty.
if [[ -d /usr/local/etc/xray ]]; then
    if [[ -z "$(ls -A /usr/local/etc/xray 2>/dev/null)" ]]; then rmdir /usr/local/etc/xray 2>/dev/null || true;
    else { fx_fail '/usr/local/etc/xray is non-empty; refusing to model orphan fixtures here'; exit 1; }; fi
fi
# RES-LEG1 (item 7): snapshot the pre-existing trap paths only
# now, after the pre-guard above (see the note at _trap_paths).
for _tp in $_trap_paths; do
    [[ -e "$_tp" || -L "$_tp" ]] && _trap_preexisting="$_trap_preexisting $_tp"
done

# ================= F6a: FIFO at the binary slot must fail, never reach rm =================
rm() { printf 'RM:%s\n' "$*" >> "$SPY"; command rm "$@"; }
mkdir -p /usr/local/etc/xray
mkfifo /usr/local/bin/xray
export ABOX_RESIDUE_TAKEOVER='xray|/usr/local/bin/xray xray|/usr/local/etc/xray'
: > "$SPY"
ok_rc 'F6a FIFO binary fails the clear (rc 1)' 1 residue_takeover_clear
ok 'F6a FIFO binary survives' test -p /usr/local/bin/xray
not_str 'F6a FIFO never reaches rm -f' "$SPY" 'RM:-f -- /usr/local/bin/xray'
fx_rm -f -- /usr/local/bin/xray 2>/dev/null; : > "$SPY"
unset -f rm

# ================= F6b (control): non-empty aux dir survives, clear fails =================
rm() { printf 'RM:%s\n' "$*" >> "$SPY"; command rm "$@"; }
mkdir -p /usr/local/etc/xray /usr/local/share/xray
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
printf 'user data\n' > /usr/local/share/xray/geoip.dat
export ABOX_RESIDUE_TAKEOVER='xray|/usr/local/bin/xray xray|/usr/local/etc/xray xray|/usr/local/share/xray'
: > "$SPY"
ok_rc 'F6b non-empty aux dir fails the clear (rc 1)' 1 residue_takeover_clear
ok 'F6b non-empty aux dir survives' test -e /usr/local/share/xray/geoip.dat
fx_rm -f -- /usr/local/share/xray/geoip.dat /usr/local/bin/xray
fx_rmdir /usr/local/share/xray /usr/local/etc/xray 2>/dev/null; : > "$SPY"
unset -f rm

# ================= F14B: vanished config is idempotent success =================
mkdir -p /usr/local/etc/xray
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
export ABOX_RESIDUE_TAKEOVER='xray|/usr/local/bin/xray xray|/usr/local/etc/xray'
fx_rm -rf -- /usr/local/etc/xray   # config vanishes after approval
ok_rc 'F14B vanished config clears successfully (rc 0)' 0 residue_takeover_clear
ok 'F14B binary is removed by the clear' test ! -e /usr/local/bin/xray
ok 'F14B plan is cleared after success' test -z "${ABOX_RESIDUE_TAKEOVER:-}"

# ================= F14A: declined plan clears the approval global =================
mkdir -p /usr/local/etc/xray
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
export ABOX_RESIDUE_TAKEOVER=''
residue_takeover_plan xray <<< 'n'; rc14a=$?
ok 'F14A declined plan returns 1' test "$rc14a" -eq 1
ok 'F14A declined plan leaves the approval global EMPTY' test -z "${ABOX_RESIDUE_TAKEOVER:-}"
# With the global cleared, the conflict is no longer filtered: the
# config dir is present, so the binary is not an orphan and the assert
# must refuse (die), not silently drop the conflict.
list_foreign_core_conflicts() { printf 'xray|/usr/local/bin/xray\n'; return 0; }
: > "$MSGLOG"
( assert_no_foreign_core_conflicts xray ); rc14a2=$?
ok 'F14A assert refuses the unapproved conflict (rc 1)' test "$rc14a2" -ne 0
ok 'F14A binary survives the refusal' test -e /usr/local/bin/xray
# M3-B6 (20261130): the refusal goes through tr_msg now, so under
# the stubbed tr_msg it prints as the key marker, not the English
# literal. (The real-table rendering is covered by the batch6
# fixture's i18n section.)
has_str 'F14A refusal message is emitted' "$MSGLOG" 'tr_msg:dp_refuse_overwrite_foreign'
unset -f list_foreign_core_conflicts
fx_rm -f -- /usr/local/bin/xray; fx_rm -rf -- /usr/local/etc/xray

# ================= F6-race: aux dir that gains a child is rmdir'd, not rm -rf'd =================
# The real residue listers only ever return EMPTY aux dirs, so the
# TOCTOU window is modelled by lying listers (saved real bodies are
# restored right after via declare -f).
REAL_RP=$(declare -f core_family_residue_paths)
REAL_RPA=$(declare -f core_family_residue_aux_paths)
core_family_residue_paths() { printf '%s\n' /usr/local/bin/xray /usr/local/etc/xray; }
core_family_residue_aux_paths() { printf '%s\n' /usr/local/share/xray; }
rm() { printf 'RM:%s\n' "$*" >> "$SPY"; command rm "$@"; }
mkdir -p /usr/local/etc/xray /usr/local/share/xray
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
printf 'raced child\n' > /usr/local/share/xray/geoip.dat
export ABOX_RESIDUE_TAKEOVER='xray|/usr/local/bin/xray xray|/usr/local/etc/xray xray|/usr/local/share/xray'
: > "$SPY"
ok_rc 'F6-race aux dir with a child fails the clear (rc 1)' 1 residue_takeover_clear
ok 'F6-race raced child survives (rmdir, not rm -rf)' test -e /usr/local/share/xray/geoip.dat
ok 'F6-race aux dir itself survives' test -d /usr/local/share/xray
ok 'F6-race binary is still removed' test ! -e /usr/local/bin/xray
ok 'F6-race config dir is still removed' test ! -e /usr/local/etc/xray
fx_rm -f -- /usr/local/share/xray/geoip.dat
fx_rmdir /usr/local/share/xray 2>/dev/null; : > "$SPY"
unset -f rm core_family_residue_paths core_family_residue_aux_paths
eval "$REAL_RP"; eval "$REAL_RPA"

# ================= F15: directory at the binary slot is not an orphan =================
mkdir -p /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
ok_rc 'F15 directory at the binary slot is NOT an orphan (rc 1)' 1 core_family_binary_orphaned xray
fx_rm -rf -- /usr/local/bin/xray
printf 'x' > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray
ok_rc 'F15+ regular executable file IS an orphan (rc 0)' 0 core_family_binary_orphaned xray
fx_rm -f -- /usr/local/bin/xray

# ================= F16: malformed digest + contradictory F/D rows are refused =================
CF=/usr/local/bin/m3core16; printf 'hello\n' > "$CF"; chmod 755 "$CF"
MF16="$T/manifest16.tsv"
# M3-F16 (GPT arbitration, 20261130): the malformed-digest case
# must be a SOLE F row. With a D row for the same path, the
# duplicate-key check alone rejects it, so the test never isolates
# the malformed-digest check. (The duplicate case below keeps its
# F+D pair with a valid-but-wrong digest.)
printf 'F\txray\t%s\tnot-a-digest\n' "$CF" > "$MF16"
chmod 600 "$MF16"; chown root:root "$MF16"
export ABOX_CORE_OWNERSHIP="$MF16"
ok_rc 'F16 malformed digest is refused (rc 1)' 1 core_family_reregister_changed xray
has_str 'F16 malformed digest is NOT rewritten' "$MF16" 'not-a-digest'
REALH=$(sha256sum -- "$CF" | awk '{print $1}')
# The duplicate key must ignore the row type: use a VALID but WRONG
# digest, so the baseline (type-in-key) proceeds to the changed
# detection, rewrites the manifest and returns 0, while the fix
# refuses at the duplicate check and leaves the manifest alone.
WRONGH='0000000000000000000000000000000000000000000000000000000000000000'
printf 'F\txray\t%s\t%s\nD\txray\t%s\t-\n' "$CF" "$WRONGH" "$CF" > "$MF16"
chmod 600 "$MF16"; chown root:root "$MF16"
ok_rc 'F16 contradictory F+D rows for one path are duplicates (rc 1)' 1 core_family_reregister_changed xray
has_str 'F16 duplicate rows leave the manifest unchanged' "$MF16" "$WRONGH"
not_str 'F16 duplicate rows are NOT rewritten to the real digest' "$MF16" "$REALH"
fx_rm -f -- "$CF"

# ================= F9: migration record is a trust anchor =================
MIG="$ABOX_DIR/.shortcut-migrate"
# (a) incomplete 0644 record establishes nothing
printf 'pending=fixtureAlias\n' > "$MIG"; chmod 644 "$MIG"
ok_rc 'F9a incomplete 0644 record: no membership' 1 shortcut_is_managed_path /usr/local/bin/fixtureAlias
# (b) a valid record (written by the real writer) establishes membership
shortcut_migrate_write "aa" "" "committed" "fixtureAlias" || { fx_fail 'F9 writer failed'; exit 1; }
ok_rc 'F9b valid committed record: pending name IS managed' 0 shortcut_is_managed_path /usr/local/bin/fixtureAlias
# (c) a rolled-back record's new= names are not listed
shortcut_migrate_write "aa" "fixtureOld" "rolled-back" "" || { fx_fail 'F9 writer failed'; exit 1; }
ok_rc 'F9c rolled-back record: new name is NOT managed' 1 shortcut_is_managed_path /usr/local/bin/fixtureOld
# (d) transaction with a 0644 record fails closed (migrate_mode), record kept
printf 'pending=fixtureAlias\n' > "$MIG"; chmod 644 "$MIG"
: > "$MSGLOG"
shortcut_change_transaction "m3tx1"; rc9d=$?
ok 'F9d transaction with 0644 record fails (rc 1)' test "$rc9d" -eq 1
ok 'F9d failure reason is migrate_mode' test "${SHORTCUT_ERR:-}" = "migrate_mode"
ok 'F9d record is kept after the refusal' test -e "$MIG"
ok 'F9d no wrapper is installed' test ! -e /usr/local/bin/m3tx1
ok 'F9d lock is released after the refusal' test ! -d "$ABOX_DIR/.shortcut.lock"
# (e) transaction with a 0600-but-incomplete record fails closed (migrate_schema)
printf 'pending=fixtureAlias\n' > "$MIG"; chmod 600 "$MIG"; chown root:root "$MIG"
shortcut_change_transaction "m3tx1"; rc9e=$?
ok 'F9e transaction with incomplete 0600 record fails (rc 1)' test "$rc9e" -eq 1
ok 'F9e failure reason is migrate_schema' test "${SHORTCUT_ERR:-}" = "migrate_schema"
ok 'F9e record is kept after the refusal' test -e "$MIG"
ok 'F9e no wrapper is installed' test ! -e /usr/local/bin/m3tx1
fx_rm -f -- "$MIG" /usr/local/bin/m3tx1

# ================= F22: rolled-back new= debt is NOT inherited by the next transaction =================
shortcut_write_state "aa" || { fx_fail 'F22 write_state failed'; exit 1; }
shortcut_migrate_write "aa" "fixtureOld" "rolled-back" "" || { fx_fail 'F22 writer failed'; exit 1; }
printf 'foreign content\n' > /usr/local/bin/fixtureOld; chmod 644 /usr/local/bin/fixtureOld
shortcut_change_transaction "m3new1"; rc22=$?
ok 'F22 transaction succeeds without the rolled-back debt (rc 0)' test "$rc22" -eq 0
ok 'F22 new wrapper is installed' test -e /usr/local/bin/m3new1
ok 'F22 foreign file at the rolled-back name is untouched' test -e /usr/local/bin/fixtureOld
fx_rm -f -- /usr/local/bin/m3new1 /usr/local/bin/fixtureOld "$ABOX_DIR/.shortcut" "$MIG"

# ================= F10: stale-lock reclaim refuses a directory with unrelated contents =================
LOCKD="$ABOX_DIR/.shortcut.lock"
mkdir -p "$LOCKD"; printf 'unrelated sentinel\n' > "$LOCKD/sentinel.txt"
touch -d '130 seconds ago' "$LOCKD"
# `timeout` cannot run a shell function, so drive the acquire in a
# background subshell and bound the wait by polling its rc file (the
# fixed acquire needs its full 30 s window before returning 1).
: > "$T/f10rc"
( shortcut_lock_acquire; printf '%s' "$?" > "$T/f10rc" ) &
_f10pid=$!
_f10wait=0
while [[ ! -s "$T/f10rc" ]] && (( _f10wait < 80 )); do sleep 0.5; _f10wait=$(( _f10wait + 1 )); done
if [[ ! -s "$T/f10rc" ]]; then kill "$_f10pid" 2>/dev/null; printf 'timeout' > "$T/f10rc"; fi
wait "$_f10pid" 2>/dev/null || true
rc10=$(cat "$T/f10rc" 2>/dev/null || echo timeout)
ok 'F10 acquire refuses the foreign lock dir (rc 1, ~30 s wait)' test "$rc10" = "1"
ok 'F10 sentinel survives the refused reclaim' test -e "$LOCKD/sentinel.txt"
ok 'F10 lock dir itself survives' test -d "$LOCKD"
fx_rm -rf -- "$LOCKD"

# ================= F13: prune retry re-opens after registry cleanup fails once =================
mkdir -p "$ABOX_DIR/standalone-links.d"
printf 'xray__panel\n' > "$ABOX_USERS_DIR/xray__panel.json"
export OWNS_SVC="xray"
( prune_owned_core_families_except "hysteria sing-box" ); rc13a=$?
ok 'F13 phase1 prune dies at the registry removal (rc 1)' test "$rc13a" -eq 1
ok 'F13 phase1 registry remover called once' test "$(wc -l < "$USERS_CALLS")" -eq 1
ok 'F13 debt predicate sees the leftover registry file' _prune_family_cleanup_debt xray
export OWNS_SVC="" OWNS_CFGONLY=""
( prune_owned_core_families_except "hysteria sing-box" ); rc13b=$?
ok 'F13 phase2 prune succeeds on retry (rc 0)' test "$rc13b" -eq 0
ok 'F13 phase2 registry remover IS retried (2 calls)' test "$(wc -l < "$USERS_CALLS")" -eq 2
fx_rm -f -- "$ABOX_USERS_DIR/xray__panel.json"
ok_rc 'F13+ no registry file and no hop history: no debt' 1 _prune_family_cleanup_debt xray
export OWNS_SVC='' OWNS_CFGONLY=''

# ================= F17: corrupt state propagates rc 1; missing file still rc 0 =================
printf 'version=bogus\nnames=ab abox\n' > "$ABOX_DIR/.shortcut"
chmod 600 "$ABOX_DIR/.shortcut"; chown root:root "$ABOX_DIR/.shortcut"
OUT17=$(shortcut_primary_names); rc17=$?
ok 'F17 corrupt state prints the defaults' test "$OUT17" = "ab abox"
ok 'F17 corrupt state returns 1 from primary_names' test "$rc17" -eq 1
ok_rc 'F17 corrupt state returns 1 from primary_paths' 1 shortcut_primary_paths
fx_rm -f -- "$ABOX_DIR/.shortcut"
OUT17M=$(shortcut_primary_paths); rc17m=$?
ok 'F17+ missing state file prints the defaults' test "$OUT17M" = "$(printf '/usr/local/bin/ab\n/usr/local/bin/abox')"
ok 'F17+ missing state file returns 0 from primary_paths' test "$rc17m" -eq 0

# ================= F18: NUL bytes are corrupt, never silently dropped =================
python3 -c "open('$ABOX_DIR/.shortcut','wb').write(b'version=1\nnames=ab\x00ox\n')"
chmod 600 "$ABOX_DIR/.shortcut"; chown root:root "$ABOX_DIR/.shortcut"
shortcut_parse_state_file "$ABOX_DIR/.shortcut"; rc18=$?
ok 'F18 NUL in the state file is rejected (rc 1)' test "$rc18" -eq 1
ok 'F18 state NUL reason is bad_nul' test "${SHORTCUT_ERR:-}" = "bad_nul"
fx_rm -f -- "$ABOX_DIR/.shortcut"
# NUL in the migration record: the strict parser rejects it.
python3 -c "open('$MIG','wb').write(b'# A-Box shortcut migration record v1\nversion=1\nold=aa\nnew=\nstage=committed\npending=fixture\x00Alias\n')"
chmod 600 "$MIG"; chown root:root "$MIG"
ok_rc 'F18 NUL in the migration record: no membership' 1 shortcut_is_managed_path /usr/local/bin/fixtureAlias
shortcut_parse_migrate_file "$MIG"; rc18m=$?
ok 'F18 migration-record NUL is rejected (rc 1)' test "$rc18m" -eq 1
ok 'F18 migration NUL reason is bad_nul' test "${SHORTCUT_ERR:-}" = "bad_nul"
fx_rm -f -- "$MIG"
# NUL in the legacy file: rejected before the cat into a substitution.
LEG="$T/legacy-state"
python3 -c "open('$LEG','wb').write(b'version=1\nnames=ab\x00ox\n')"
chmod 600 "$LEG"; chown root:root "$LEG"
shortcut_migrate_legacy_file "$LEG"; rc18l=$?
ok 'F18 NUL in the legacy file is rejected (rc 1)' test "$rc18l" -eq 1
ok 'F18 legacy NUL reason is bad_nul' test "${SHORTCUT_ERR:-}" = "bad_nul"
printf 'version=1\nnames=ab abox\n' > "$LEG"; chmod 600 "$LEG"; chown root:root "$LEG"
ok_rc 'F18+ clean legacy file without the retired token returns 2' 2 shortcut_migrate_legacy_file "$LEG"
fx_rm -f -- "$LEG"

echo "RESULT: PASS=$PASS FAIL=$FAIL"
(( FAIL == 0 ))
