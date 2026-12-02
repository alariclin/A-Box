#!/usr/bin/env bash
# M3-B1 Batch 3 fix verification (20261130): F19 F20 F21 F23 F24 F25 F26 F28.
# Asserts FIXED behaviour of the REAL 04-registry functions extracted
# from the built install.sh (module range + real path_parent_chain_safe),
# with cross-module helpers stubbed AFTER sourcing. Run via
# tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone after
# `bash build.sh`. Exits non-zero on any failure.
# Modelling mirrors the phase-1 repro fixtures (t04/t05): real host
# paths /usr/local/bin/* are created and removed again here; no live
# service is touched. `rm`/`mktemp` are stubbed only inside their own
# sections and restored right after (fixture cleanup always uses
# `command rm` / `command mktemp`).
# NOTE: the F19A check waits out the 30 s lock-acquire window; total
# fixture time is ~35 s.
set -u
source "$(dirname "$0")/fx-lib.sh"

command -v jq >/dev/null 2>&1 || { fx_fail 'jq required for this fixture'; exit 1; }

T="$(mktemp -d /tmp/m3b1-batch3.XXXXXX)"; chmod 755 "$T"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"; chmod 755 "$ABOX_DIR" "$T"
export ABOX_DIR T
MSGLOG="$T/msg.log"; : > "$MSGLOG"; SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
# M3 trap hardening (GPT arbitration, 20261130): the trap must only
# delete paths this run created. Snapshot the trap paths that already
# exist at startup; the cleanup skips those, so an early exit can
# never delete a real install. (The /tmp/A-Box-shortcut.* glob
# expands at both snapshot and cleanup time, so only matches created
# during the run are removed.)
_trap_paths='/usr/local/bin/m3tx1 /usr/local/bin/m3new1 /usr/local/bin/fixtureOld /usr/local/bin/aa /usr/local/bin/bb /usr/local/bin/ab /usr/local/bin/abox /usr/local/bin/cc /tmp/A-Box-shortcut.*'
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
MIG="$ABOX_DIR/.shortcut-migrate"
LOCKD="$ABOX_DIR/.shortcut.lock"

# Drive a lock acquire in a background subshell and bound the wait by
# polling its rc file (`timeout` cannot run a shell function). Leaves
# the acquire rc in $T/acqrc ('timeout' when the bound is hit).
# The timeout arm uses SIGKILL: on the baseline the subshell blocks in
# a `cat` on a FIFO pid (the very defect under test) and defers SIGTERM
# while waiting for it, so a plain kill leaves `wait` stuck; the cat
# itself is reaped explicitly (bracket trick avoids pgrep self-match).
drive_acquire() {
    : > "$T/acqrc"
    ( shortcut_lock_acquire; printf '%s' "$?" > "$T/acqrc" ) &
    local _pid=$! _wait=0 _catpid
    while [[ ! -s "$T/acqrc" ]] && (( _wait < 80 )); do sleep 0.5; _wait=$(( _wait + 1 )); done
    if [[ ! -s "$T/acqrc" ]]; then
        kill -9 "$_pid" 2>/dev/null || true
        for _catpid in $(pgrep -f "ca[t] $LOCKD/pid" 2>/dev/null || true); do
            kill -9 "$_catpid" 2>/dev/null || true
        done
        printf 'timeout' > "$T/acqrc"
    fi
    wait "$_pid" 2>/dev/null || true
    cat "$T/acqrc" 2>/dev/null || echo timeout
}

# ================= F19A: FIFO pid never blocks the acquire =================
# Fresh FIFO dir: no pid can be read, age 0 -> wait out the window, rc 1.
mkdir -p "$LOCKD"; mkfifo "$LOCKD/pid"
rc19a=$(drive_acquire)
ok 'F19A fresh FIFO pid: acquire returns 1 (bounded ~30 s wait)' test "$rc19a" = "1"
ok 'F19A fresh FIFO pid: lock dir still present' test -d "$LOCKD"
fx_rm -rf -- "$LOCKD"
# Old FIFO dir (130 s): the age branch reclaims it (only a pid entry).
# This MUST also run via the background driver: on the baseline a
# direct acquire blocks forever in `cat` on the FIFO pid (the F19
# defect itself). The release-after-reclaim checks are covered by
# F19B's clean release below -- a background acquire cannot set
# SHORTCUT_LOCK_HELD in this shell.
mkdir -p "$LOCKD"; mkfifo "$LOCKD/pid"
touch -d '130 seconds ago' "$LOCKD"
rc19a2=$(drive_acquire)
ok 'F19A old FIFO pid: acquire reclaims and succeeds (rc 0)' test "$rc19a2" = "0"
ok 'F19A old FIFO pid: fresh pid file is a regular file' test -f "$LOCKD/pid" -a ! -p "$LOCKD/pid"
# Only read the pid when the file is regular: on the baseline the pid
# is still the FIFO, and an unguarded cat here would block forever
# (the same F19 hazard, in the fixture itself).
if [[ -f "$LOCKD/pid" ]]; then
    ok 'F19A old FIFO pid: fresh pid file holds our pid' test "$(cat "$LOCKD/pid" 2>/dev/null)" = "$$"
else
    ok 'F19A old FIFO pid: fresh pid file holds our pid' false
fi
fx_rm -rf -- "$LOCKD"

# ================= F19B: release reports failure, keeps HELD =================
shortcut_lock_acquire; rc19b0=$?
ok 'F19B setup acquire succeeds' test "$rc19b0" -eq 0
rm() { printf 'RM-FAIL\n' >> "$SPY"; return 1; }
shortcut_lock_release; rc19b=$?
ok 'F19B failed rm: release returns 1' test "$rc19b" -eq 1
ok 'F19B failed rm: HELD stays 1' test "${SHORTCUT_LOCK_HELD:-}" = "1"
ok 'F19B failed rm: lock dir survives' test -d "$LOCKD"
unset -f rm
# Pid mismatch: release refuses, keeps HELD and the dir.
printf '999999\n' > "$LOCKD/pid"
shortcut_lock_release; rc19b2=$?
ok 'F19B pid mismatch: release returns 1' test "$rc19b2" -eq 1
ok 'F19B pid mismatch: reason is release_pid_mismatch' test "${SHORTCUT_ERR:-}" = "release_pid_mismatch"
ok 'F19B pid mismatch: HELD stays 1' test "${SHORTCUT_LOCK_HELD:-}" = "1"
ok 'F19B pid mismatch: lock dir survives' test -d "$LOCKD"
# Restore our pid and release cleanly for the later sections.
printf '%s\n' "$$" > "$LOCKD/pid"
shortcut_lock_release; rc19b3=$?
ok 'F19B+ normal release succeeds (rc 0)' test "$rc19b3" -eq 0
ok 'F19B+ HELD is 0 after a clean release' test "${SHORTCUT_LOCK_HELD:-}" = "0"
ok 'F19B+ lock dir is gone after a clean release' test ! -e "$LOCKD"
# Force-clean the lock for the later sections: on the baseline the
# mismatch release above already cleared HELD while leaving the dir
# (live pid) behind, which would time out every later acquire in
# this fixture. Then prove a clean acquire+release from scratch.
fx_rm -rf -- "$LOCKD"; SHORTCUT_LOCK_HELD=0
shortcut_lock_acquire; rc19b4=$?
ok 'F19B+ fresh acquire after the force-clean succeeds' test "$rc19b4" -eq 0
shortcut_lock_release; rc19b5=$?
ok 'F19B+ fresh release succeeds (rc 0)' test "$rc19b5" -eq 0
ok 'F19B+ lock dir is gone after the fresh release' test ! -e "$LOCKD"

# ================= F20: failed clear is reported; step 10 checks it =================
mkdir -p "$MIG"
ok_rc 'F20 directory at the record path: clear returns 1' 1 shortcut_migrate_clear
ok 'F20 directory at the record path survives the clear' test -d "$MIG"
fx_rmdir -- "$MIG"
# Transaction step 10: only rm calls targeting the record fail.
shortcut_write_state "aa" || { fx_fail 'F20 write_state failed'; exit 1; }
rm() { case "$*" in *".shortcut-migrate"*) return 1 ;; *) command rm "$@" ;; esac; }
shortcut_change_transaction "m3tx1"; rc20=$?
unset -f rm
ok 'F20 transaction with a failing clear returns 1' test "$rc20" -eq 1
ok 'F20 failure reason is migrate_clear' test "${SHORTCUT_ERR:-}" = "migrate_clear"
ok 'F20 record is retained after the failed clear' test -e "$MIG"
ok 'F20 lock is released after the failed clear' test ! -d "$LOCKD"
ok 'F20 wrapper is installed (transaction reached step 10)' test -e /usr/local/bin/m3tx1
ok 'F20 state was committed before the clear' grep -Fq 'names=m3tx1' "$ABOX_DIR/.shortcut"
fx_rm -f -- /usr/local/bin/m3tx1 "$ABOX_DIR/.shortcut" "$MIG"

# ================= F21A: duplicate names rejected before any side effect =================
shortcut_change_transaction "m3tx1 m3tx1"; rc21a=$?
ok 'F21A duplicate set returns 1' test "$rc21a" -eq 1
ok 'F21A failure reason is dup_name' test "${SHORTCUT_ERR:-}" = "dup_name:m3tx1"
ok 'F21A no wrapper is installed' test ! -e /usr/local/bin/m3tx1
ok 'F21A no migration record is left' test ! -e "$MIG"
fx_rm -f -- "$ABOX_DIR/.shortcut" "$MIG"

# ================= F21B: tab-separated set is canonicalised =================
shortcut_write_state "aa bb" || { fx_fail 'F21B write_state failed'; exit 1; }
for _w in aa bb; do
    TMPW=$(umask 077; command mktemp /tmp/m3b-wrap.XXXXXX)
    shortcut_build_wrapper "$TMPW" || { fx_fail 'F21B build_wrapper failed'; exit 1; }
    install_binary_atomically "$TMPW" "/usr/local/bin/$_w"
    fx_rm -f -- "$TMPW"
done
shortcut_change_transaction "$(printf 'aa\tbb')"; rc21b=$?
ok 'F21B tab-separated set returns 0' test "$rc21b" -eq 0
ok 'F21B still-desired wrapper aa survives' test -e /usr/local/bin/aa
ok 'F21B still-desired wrapper bb survives' test -e /usr/local/bin/bb
ok 'F21B state is canonicalised to single spaces' grep -Fq 'names=aa bb' "$ABOX_DIR/.shortcut"
fx_rm -f -- /usr/local/bin/aa /usr/local/bin/bb "$ABOX_DIR/.shortcut" "$MIG"

# ================= F23: second mktemp failure rolls back =================
MKCOUNT="$T/mkcount"; echo 0 > "$MKCOUNT"
mktemp() {
    local _n; _n=$(cat "$MKCOUNT"); _n=$((_n+1)); echo "$_n" > "$MKCOUNT"
    printf 'MKTEMP-CALL:%s:%s\n' "$_n" "$*" >> "$SPY"
    if [[ "$_n" -eq 3 ]]; then return 1; fi
    command mktemp "$@"
}
: > "$SPY"
shortcut_change_transaction "m3tx1"; rc23=$?
unset -f mktemp
ok 'F23 second mktemp failure returns 1' test "$rc23" -eq 1
ok 'F23 failure reason is mktemp' test "${SHORTCUT_ERR:-}" = "mktemp"
ok 'F23 created wrapper IS rolled back' test ! -e /usr/local/bin/m3tx1
ok 'F23 record says rolled-back' grep -Fq 'stage=rolled-back' "$MIG"
LEFTTMP=$(ls /tmp/A-Box-shortcut.* 2>/dev/null | head -1)
ok 'F23 first temp file is removed' test -z "${LEFTTMP:-}"
ok 'F23 call 2 was the record temp (ordering pin)' grep -Fq 'MKTEMP-CALL:2:' "$SPY"
has_str 'F23 call 2 args name the record temp' "$SPY" '.shortcut-migrate.'
fx_rm -f -- /usr/local/bin/m3tx1 "$ABOX_DIR/.shortcut" "$MIG" $LEFTTMP

# ================= F24: ensure re-resolves when the state moves =================
shortcut_change_transaction "ab abox" >/dev/null 2>&1 || { fx_fail 'F24 setup transaction failed'; exit 1; }
REAL_RESOLVE=$(declare -f shortcut_resolve_desired)
eval "${REAL_RESOLVE/shortcut_resolve_desired/real_shortcut_resolve_desired}"
REPAIRED=''
shortcut_resolve_desired() {
    real_shortcut_resolve_desired "$@"
    local _rrc=$?
    # Concurrent repair, once only: state becomes bb with a bb wrapper.
    if [[ -z "${REPAIRED:-}" ]]; then
        REPAIRED=1
        shortcut_write_state "bb"
        local _tw
        _tw=$(umask 077; command mktemp /tmp/m3b-wrap.XXXXXX)
        shortcut_build_wrapper "$_tw" && install_binary_atomically "$_tw" /usr/local/bin/bb
        fx_rm -f -- "$_tw"
    fi
    return "$_rrc"
}
shortcut_ensure; rc24=$?
unset -f shortcut_resolve_desired
eval "$REAL_RESOLVE"
ok 'F24 ensure succeeds (rc 0)' test "$rc24" -eq 0
ok 'F24 repaired state bb is kept (not overwritten by the stale set)' grep -Fq 'names=bb' "$ABOX_DIR/.shortcut"
ok 'F24 repaired wrapper bb exists' test -e /usr/local/bin/bb
ok 'F24 repaired wrapper bb is managed' shortcut_is_abox_managed /usr/local/bin/bb
ok 'F24 stale wrapper ab was NOT deleted as cleanup' test -e /usr/local/bin/ab
fx_rm -f -- /usr/local/bin/ab /usr/local/bin/abox /usr/local/bin/bb "$ABOX_DIR/.shortcut" "$MIG"

# ================= F24b (RES-LEG1 follow-up): repair landing between ensure's re-read and the transaction's lock =================
# Batch 3's re-read catches a repair that lands during resolve; the
# window AFTER the re-read (before the transaction's lock) still
# lost the update: the transaction adopted the repaired set as old
# but committed the stale desired set. The fix records the state
# the resolve was based on (SHORTCUT_TX_EXPECT_NAMES); the
# transaction compares it in-lock and refuses with state_moved,
# and ensure re-resolves and retries. Stub the lock acquire (not
# the resolve): the repair fires when the transaction takes the
# lock, i.e. after ensure's re-read. SHORTCUT_RESOLVED is reset
# first -- ensure's migrate step also takes the lock, before the
# resolve, and a leftover value would fire the repair too early
# (before the re-read, which batch 3 already covers).
shortcut_change_transaction "ab abox" >/dev/null 2>&1 || { fx_fail 'F24b setup transaction failed'; exit 1; }
SHORTCUT_RESOLVED=''
REAL_ACQUIRE=$(declare -f shortcut_lock_acquire)
eval "${REAL_ACQUIRE/shortcut_lock_acquire/real_shortcut_lock_acquire}"
REPAIRED24B=''
shortcut_lock_acquire() {
    real_shortcut_lock_acquire "$@"
    local _arc=$?
    # Concurrent repair, once only: state becomes bb with a bb wrapper.
    # Fires on the transaction's acquire (SHORTCUT_RESOLVED is set by
    # then); the migrate step's acquire runs while it is still empty.
    # NOTE: the repair runs AFTER the real acquire returns, so the
    # transaction's in-lock re-read (step 4) sees the moved state.
    # Only when the acquire succeeded: a failed acquire aborts the
    # transaction before any re-read, and a repair there would
    # confuse the failure path.
    if (( _arc == 0 )) && [[ -n "${SHORTCUT_RESOLVED:-}" && -z "${REPAIRED24B:-}" ]]; then
        REPAIRED24B=1
        shortcut_write_state "bb"
        local _tw
        _tw=$(umask 077; command mktemp /tmp/m3b-wrap.XXXXXX)
        shortcut_build_wrapper "$_tw" && install_binary_atomically "$_tw" /usr/local/bin/bb
        fx_rm -f -- "$_tw"
    fi
    return "$_arc"
}
shortcut_ensure; rc24b=$?
unset -f shortcut_lock_acquire
eval "$REAL_ACQUIRE"
ok 'F24b ensure succeeds after the retry (rc 0)' test "$rc24b" -eq 0
ok 'F24b repaired state bb is kept (not overwritten by the stale set)' grep -Fq 'names=bb' "$ABOX_DIR/.shortcut"
ok 'F24b repaired wrapper bb exists' test -e /usr/local/bin/bb
ok 'F24b repaired wrapper bb is managed' shortcut_is_abox_managed /usr/local/bin/bb
ok 'F24b stale wrapper ab was NOT deleted as cleanup' test -e /usr/local/bin/ab
fx_rm -f -- /usr/local/bin/ab /usr/local/bin/abox /usr/local/bin/bb "$ABOX_DIR/.shortcut" "$MIG"

# ================= F25: menu defaults fast path respects migration debt =================
shortcut_change_transaction "ab abox" >/dev/null 2>&1 || { fx_fail 'F25 setup transaction failed'; exit 1; }
shortcut_migrate_write "ab abox" "ab abox" "committed" "m3tx1" || { fx_fail 'F25 writer failed'; exit 1; }
TMPW2=$(umask 077; command mktemp /tmp/m3b-wrap.XXXXXX)
shortcut_build_wrapper "$TMPW2" || { fx_fail 'F25 build_wrapper failed'; exit 1; }
install_binary_atomically "$TMPW2" /usr/local/bin/m3tx1
fx_rm -f -- "$TMPW2"
printf '2\n0\n' | shortcut_custom_menu 2> "$T/menu25.err"
not_str 'F25 option 2 does NOT report noop while debt is outstanding' "$T/menu25.err" 'sc_tb_noop'
has_str 'F25 option 2 runs the transaction to completion' "$T/menu25.err" 'sc_tb_done'
ok 'F25 pending wrapper m3tx1 is removed by the transaction' test ! -e /usr/local/bin/m3tx1
ok 'F25 migration record is cleared by the transaction' test ! -e "$MIG"
fx_rm -f -- /usr/local/bin/ab /usr/local/bin/abox /usr/local/bin/m3tx1 "$ABOX_DIR/.shortcut" "$MIG"

# ================= F26: restore loop visits xray-latest =================
: > "$SPY"
( remove_owned_core_families_for_restore "$T/backup" )
ok 'F26 restore visits xray' grep -Fq 'RM-FAMILY:xray ' "$SPY"
ok 'F26 restore visits sing-box' grep -Fq 'RM-FAMILY:sing-box ' "$SPY"
ok 'F26 restore visits hysteria' grep -Fq 'RM-FAMILY:hysteria ' "$SPY"
ok 'F26 restore visits xray-latest' grep -Fq 'RM-FAMILY:xray-latest ' "$SPY"

# ================= F28A: corrupt state is not displayed as current =================
printf 'version=bogus\nnames=ab abox\n' > "$ABOX_DIR/.shortcut"
chmod 600 "$ABOX_DIR/.shortcut"; chown root:root "$ABOX_DIR/.shortcut"
printf '0\n' | shortcut_custom_menu 2> "$T/menu28a.err"
has_str 'F28A corrupt state shows the corrupt notice' "$T/menu28a.err" 'sc_state_corrupt'
not_str 'F28A corrupt state is NOT shown as current' "$T/menu28a.err" 'sc_tb_current'
fx_rm -f -- "$ABOX_DIR/.shortcut"

# ================= F28B: removing a nonexistent name reports not-found =================
shortcut_write_state "aa  bb" || { fx_fail 'F28B write_state failed'; exit 1; }
printf '3\ncc\n0\n' | shortcut_custom_menu 2> "$T/menu28b.err"
has_str 'F28B nonexistent name reports not-found' "$T/menu28b.err" 'sc_tb_notfound'
ok 'F28B state is unchanged after the not-found' grep -Fq 'names=aa  bb' "$ABOX_DIR/.shortcut"
printf '3\naa\n0\n' | shortcut_custom_menu 2> "$T/menu28b2.err"
has_str 'F28B+ removing an existing name runs the transaction' "$T/menu28b2.err" 'sc_tb_done'
ok 'F28B+ state is bb after removing aa' grep -Fq 'names=bb' "$ABOX_DIR/.shortcut"
ok 'F28B+ bb wrapper is installed by the removal transaction' test -e /usr/local/bin/bb
fx_rm -f -- /usr/local/bin/bb "$ABOX_DIR/.shortcut" "$MIG"

echo "RESULT: PASS=$PASS FAIL=$FAIL"
(( FAIL == 0 ))
