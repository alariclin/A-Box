#!/usr/bin/env bash
# Q5 final-defects (20261130): restore helper + menu pause + i18n.
# Extracts the REAL functions from the built install.sh and runs them
# against stubbed surroundings.
#
# Cases (Q5-1..Q5-7, Q6-S5 is covered by the selftest S5 rework, not here):
#   R1 (Q5-1): shortcut_ensure fails -> restore rc 1 (no swallow).
#   R2 (Q5-2): mode-0600 script under umask 0177 -> rc 0 AND owner
#       exec bit actually set (chmod a+x, verified from the mode).
#   R3 (Q5-3): unset ABOX_DIR under set -u -> return 1, shell survives.
#   R4 (Q5-5): missing persisted script in all 6 languages -> rc 1 and
#       the failure text is in the selected language (no hard-coded
#       English sentence outside en).
#   R5 (Q5-7): non-root-owned valid script -> rc 1, owner NOT repaired.
#   R6 (Q5-7): group-writable valid script -> rc 1, mode NOT repaired.
#   R7 (Q5-7 control): root-owned 0755 valid script -> rc 0, shortcut
#       re-ensured exactly once.
#   R8 (Q5-4): menu 8: failed deploy -> 1 pause; success -> 1 pause;
#       Back / empty input / submenu EOF -> 0 pauses; CDN 2 then Back
#       -> 1 pause (the CDN message pause only).
#   R9 (Q5-6): mp_all_xhttp_remove_confirm promises the same rollback
#       guarantee in all 6 languages ("can be rolled back"), and none
#       of the 6 lines keeps the old "will roll back" wording.
set -u
source "$(dirname "$0")/fx-lib.sh"

export ABOX_LANG=zh ABOX_BUILD_EPOCH=20261110193
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
export FX_ROOT="$TMP/fake-root"
mkdir -p "$FX_ROOT"
chmod 755 "$FX_ROOT"
export ABOX_DIR="$FX_ROOT" ABOX_ENV="$TMP/no-such-env" SCRIPT_URL='https://example.invalid/install.sh'
export REC_SHORTCUT="$TMP/rec-shortcut" PAUSE_LOG="$TMP/pause.log" DEPLOY_LOG="$TMP/deploy.log"

fx_extract_i18n "$TMP/i18n.sh" || exit 1
fx_extract_colors "$TMP/colors.sh" || exit 1
fx_extract_func "$INSTALL_SH" validate_abox_script_file "$TMP/validate.sh" || exit 1
fx_extract_func "$INSTALL_SH" path_owned_by_root "$TMP/owned.sh" || exit 1
fx_extract_func "$INSTALL_SH" path_mode_has_no_group_other_write "$TMP/mode.sh" || exit 1
fx_extract_func "$INSTALL_SH" restore_shortcut_from_restored_script "$TMP/restore-shortcut.sh" || exit 1
fx_extract_func "$INSTALL_SH" other_protocols_menu "$TMP/menu8.sh" || exit 1

{
    fx_msg_stub
    cat "$TMP/colors.sh" "$TMP/i18n.sh" "$TMP/owned.sh" "$TMP/mode.sh" "$TMP/validate.sh" "$TMP/restore-shortcut.sh" "$TMP/menu8.sh"
    cat <<'EOF_STUB'
clear() { :; }
normalize_fa_ar_digits() { printf '%s' "$1"; }
trojan_toolbox_entry() { :; }
socks5_toolbox_entry() { :; }
argo_menu() { :; }
deploy_with_instance_choice() { :; }
DEPLOY_RC=0
deploy_xray() { echo "deploy_xray $*" >> "$DEPLOY_LOG"; return "$DEPLOY_RC"; }
SHORTCUT_RC=0
shortcut_ensure() { printf 'SHORTCUT\n' >> "$REC_SHORTCUT"; return "$SHORTCUT_RC"; }
pause_return() { echo "PAUSE" >> "$PAUSE_LOG"; return 0; }
EOF_STUB
} > "$TMP/harness.sh"
# shellcheck disable=SC1091
source "$TMP/harness.sh"

failures=0
make_valid_script() { # $1=path $2=mode
  # rm first: truncating would keep a stale owner staged by an earlier
  # case (R5 chowns to uid 1000); a fresh file is owned by this user.
  rm -f -- "$1"
  { printf '#!/usr/bin/env bash\n'; printf '# ==============================A-Box===============================\n'; printf 'echo hi\n'; printf 'main "$@"\n'; } > "$1"
  chmod "$2" "$1"
  chown 0:0 "$1" 2>/dev/null || true
}

# R1 (Q5-1): shortcut failure must fail the restore.
make_valid_script "$ABOX_DIR/A-Box.sh" 755
SHORTCUT_RC=1; rm -f -- "$REC_SHORTCUT"
restore_shortcut_from_restored_script >/dev/null 2>&1; rc=$?
if [[ "$rc" == 1 ]]; then printf 'PASS: R1 shortcut failure -> restore rc 1\n';
else printf 'FAIL: R1 shortcut failure -> restore rc %s (want 1)\n' "$rc" >&2; failures=$((failures + 1)); fi
SHORTCUT_RC=0

# R2 (Q5-2): umask 0177 must not swallow the exec-bit repair.
make_valid_script "$ABOX_DIR/A-Box.sh" 0600
( umask 0177; restore_shortcut_from_restored_script ) >/dev/null 2>&1; rc=$?
mode=$(stat -c %a "$ABOX_DIR/A-Box.sh")
if [[ "$rc" == 0 && "$((8#$mode & 0100))" != 0 ]]; then printf 'PASS: R2 umask 0177 -> rc 0, mode %s has owner exec bit\n' "$mode";
else printf 'FAIL: R2 umask 0177 -> rc %s mode %s\n' "$rc" "$mode" >&2; failures=$((failures + 1)); fi

# R3 (Q5-3): unset ABOX_DIR under nounset must return, not abort.
( unset ABOX_DIR; set -u; restore_shortcut_from_restored_script || echo caught ) > "$TMP/nounset.out" 2>&1
if grep -q "caught" "$TMP/nounset.out"; then printf 'PASS: R3 unset ABOX_DIR under set -u -> caught (return 1)\n';
else printf 'FAIL: R3 unset ABOX_DIR under set -u aborted the shell\n' >&2; failures=$((failures + 1)); fi

# R4 (Q5-5): missing-script failure in all 6 languages.
rm -f -- "$ABOX_DIR/A-Box.sh"
for _lang in zh en ru fa zh-tw ja; do
    case "$_lang" in
        zh)    _want='没有可恢复的持久化 A-Box 脚本' ;;
        en)    _want='No persisted A-Box script to restore from' ;;
        ru)    _want='Нет сохранённого скрипта A-Box для восстановления' ;;
        fa)    _want='اسکریپت ذخیره‌شده A-Box برای بازیابی وجود ندارد' ;;
        zh-tw) _want='沒有可還原的持久化 A-Box 腳本' ;;
        ja)    _want='復元元の永続化された A-Box スクリプトがありません' ;;
    esac
    _out=$(ABOX_LANG="$_lang" restore_shortcut_from_restored_script 2>&1 >/dev/null); _rc=$?
    if [[ "$_rc" == 1 && "$_out" == *"$_want"* ]]; then printf 'PASS: R4 %s missing-script failure is localized\n' "$_lang";
    else printf 'FAIL: R4 %s rc=%s out=[%s] want=[%s]\n' "$_lang" "$_rc" "$_out" "$_want" >&2; failures=$((failures + 1)); fi
    if [[ "$_lang" != en && "$_out" == *'No persisted A-Box script to restore from'* ]]; then
        printf 'FAIL: R4 %s still prints the hard-coded English sentence\n' "$_lang" >&2; failures=$((failures + 1))
    fi
done

# R5 (Q5-7): non-root owner is refused, not chowned (root only; skip
# when the chown cannot be staged).
make_valid_script "$ABOX_DIR/A-Box.sh" 755
if chown 1000:1000 "$ABOX_DIR/A-Box.sh" 2>/dev/null && [[ "$(stat -c %u "$ABOX_DIR/A-Box.sh")" == "1000" ]]; then
    rm -f -- "$REC_SHORTCUT"
    restore_shortcut_from_restored_script >/dev/null 2>&1; rc=$?
    owner=$(stat -c %u "$ABOX_DIR/A-Box.sh")
    if [[ "$rc" == 1 && "$owner" == "1000" && ! -e "$REC_SHORTCUT" ]]; then printf 'PASS: R5 non-root-owned script refused, owner still 1000, no shortcut\n';
    else printf 'FAIL: R5 non-root owner -> rc %s owner %s shortcut=%s\n' "$rc" "$owner" "$([[ -e "$REC_SHORTCUT" ]] && echo yes || echo no)" >&2; failures=$((failures + 1)); fi
else
    printf 'NOTE: R5 skipped (cannot stage uid-1000 owner as this user)\n'
fi

# R6 (Q5-7): group-writable mode is refused, not chmod-repaired.
make_valid_script "$ABOX_DIR/A-Box.sh" 775
rm -f -- "$REC_SHORTCUT"
restore_shortcut_from_restored_script >/dev/null 2>&1; rc=$?
mode=$(stat -c %a "$ABOX_DIR/A-Box.sh")
if [[ "$rc" == 1 && "$mode" == "775" && ! -e "$REC_SHORTCUT" ]]; then printf 'PASS: R6 group-writable script refused, mode still 775, no shortcut\n';
else printf 'FAIL: R6 group-writable -> rc %s mode %s\n' "$rc" "$mode" >&2; failures=$((failures + 1)); fi

# R7 (Q5-7 control): compliant file still restores fine.
make_valid_script "$ABOX_DIR/A-Box.sh" 755
rm -f -- "$REC_SHORTCUT"
restore_shortcut_from_restored_script >/dev/null 2>&1; rc=$?
if [[ "$rc" == 0 && -f "$REC_SHORTCUT" && "$(wc -l < "$REC_SHORTCUT")" == "1" ]]; then printf 'PASS: R7 compliant script -> rc 0, shortcut re-ensured once\n';
else printf 'FAIL: R7 compliant script -> rc %s\n' "$rc" >&2; failures=$((failures + 1)); fi

# R8 (Q5-4): menu 8 pause counts.
run_menu_case() { # $1=name $2=deploy_rc $3=input $4=want_pauses
    local _name="$1" _want="$4" _n
    : > "$PAUSE_LOG"; : > "$DEPLOY_LOG"
    DEPLOY_RC="$2"
    printf '%b' "$3" | ( other_protocols_menu ) >/dev/null 2>&1
    _n=$(wc -l < "$PAUSE_LOG")
    if [[ "$_n" == "$_want" ]]; then printf 'PASS: R8 %s -> %s pause(s)\n' "$_name" "$_n";
    else printf 'FAIL: R8 %s -> %s pause(s) (want %s)\n' "$_name" "$_n" "$_want" >&2; failures=$((failures + 1)); fi
}
run_menu_case 'failed-deploy' 1 '8\n1\n0\n' 1
run_menu_case 'success-deploy' 0 '8\n1\n0\n' 1
run_menu_case 'back' 0 '8\n0\n0\n' 0
run_menu_case 'empty-input' 0 '8\n\n0\n' 0
run_menu_case 'submenu-eof' 0 '8\n' 0
run_menu_case 'cdn-then-back' 0 '8\n2\n0\n0\n' 1

# R9 (Q5-6): one rollback guarantee in all 6 languages.
for _spec in 'zh:可回滚' 'en:can be rolled back' 'ru:возможен откат' 'fa:امکان بازگشت' 'zh-tw:可回復' 'ja:ロールバックが可能です'; do
    _lang="${_spec%%:*}"; _frag="${_spec#*:}"
    _line=$(grep -F "${_lang}:mp_all_xhttp_remove_confirm)" "$INSTALL_SH" | head -1)
    if [[ "$_line" == *"$_frag"* ]]; then printf 'PASS: R9 %s rollback guarantee is the shared "can roll back" form\n' "$_lang";
    else printf 'FAIL: R9 %s confirm line lacks [%s]: [%s]\n' "$_lang" "$_frag" "$_line" >&2; failures=$((failures + 1)); fi
done
_r9_before=$failures
for _old in 'rolls back' 'выполнит откат' 'بازمی‌گردد' 'ロールバックします'; do
    if grep -F 'mp_all_xhttp_remove_confirm)' "$INSTALL_SH" | grep -Fq "$_old"; then
        printf 'FAIL: R9 old "will roll back" wording still present: [%s]\n' "$_old" >&2; failures=$((failures + 1))
    fi
done
if [[ "$failures" == "$_r9_before" ]]; then printf 'PASS: R9 no old "will roll back" wording remains in mp_all_xhttp_remove_confirm\n'; fi

if (( failures == 0 )); then fx_pass 'Q5 final-defects: restore helper (Q5-1/2/3/5/7), menu pause (Q5-4), rollback wording (Q5-6)'; exit 0; fi
fx_fail "Q5 final-defects: $failures case(s) failed"; exit 1
