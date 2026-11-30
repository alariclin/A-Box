#!/usr/bin/env bash
# fx-ensure-abox-dir-owned.sh — §8 A 版（函数级 return-based）逐点夹具。
#
# 覆盖 DESIGN §5.3 F-A01–F-A24。每个用例先在未改代码（055008b）上跑出
# 失败、再在改后代码上跑出通过；“先失败后通过”指用例在旧行为下不满
# 足新断言、在新行为下满足。F-A23/F-A24 是收敛/静态锁，在新旧行为下
# 均成立（会注明）；F-A21 在旧代码上失败是因为静态锁本身不存在。
#
# 投毒法只用复现腿已证实可达的触发器（REANCHOR-AND-V2V3.md §6–§7）：
#   目录 nobody 属主（do_not_root，CONFIRMED #3）
#   目录 0775（do_writable，CONFIRMED #4）
#   backups/ 0777（tighten do_writable，CONFIRMED）
#   无 legacy 指纹且 preserved 条目 >=2（do_legacy，CONFIRMED #10 条件性）
#   父链不受信（pc_writable，CONFIRMED 带保留；stat 桩）
# marker 0664 只可作“首 die”触发，不可作嵌套 die 触发（已被证伪），
# 本夹具不用它作嵌套断言。
#
# 方法：从 built install.sh 抽取真实函数（fx-lib.sh），在子 shell 里
# 对投毒/合法目录运行，子 shell 的生死（ALIVE 标记）区分 die 与
# return 1；stderr 文案区分体内 die 与调用点 die。合法对照的含义：
# 轻函数要求 rc=0；重函数（F-A03/F-A17/F-A18）要求“越过 ensure”
# （其后第一个 helper 的 marker 被触到）且不再报 ensure 原因。
set -u
source "$(dirname "$0")/fx-lib.sh"

export ABOX_LANG=en LC_ALL=C ABOX_BUILD_EPOCH=202611301
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
export FX_T="$TMP"
PASS_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N + 1)); printf 'PASS: %s\n' "$1"; }
fail() { FAIL_N=$((FAIL_N + 1)); printf 'FAIL: %s\n' "$1"; }

# --- extract real functions from the built install.sh ---
fx_extract_i18n "$TMP/i18n.sh" || exit 1
fx_extract_colors "$TMP/colors.sh" || exit 1
for f in die msg path_owned_by_root path_mode_has_no_group_other_write \
    abox_dir_has_legacy_fingerprint assert_default_abox_parent_chain_trusted \
    abox_dir_tighten_secrets ensure_abox_dir_owned path_parent_chain_safe \
    path_tree_has_nested_mountpoint abox_restore_preserved_name \
    save_lang cache_public_ip init_system_environment \
    record_core_family_ownership ensure_backup_auth_key \
    install_recovery_backup_key enter_runtime \
    prepare_noninteractive_file_operation prepare_noninteractive_service_control \
    setup_shortcut commit_traffic_pair_state update_traffic_state_atomically \
    restore_abox_directory write_clash_yaml write_mihomo_user_yaml \
    validate_abox_env_file_for_write; do
    fx_extract_func "$INSTALL_SH" "$f" "$TMP/$f.sh" || { printf 'EXTRACT FAIL: %s\n' "$f" >&2; exit 1; }
done
{
    cat "$TMP/colors.sh" "$TMP/i18n.sh"
    for f in die msg path_owned_by_root path_mode_has_no_group_other_write \
        abox_dir_has_legacy_fingerprint assert_default_abox_parent_chain_trusted \
        abox_dir_tighten_secrets ensure_abox_dir_owned path_parent_chain_safe \
        path_tree_has_nested_mountpoint abox_restore_preserved_name \
        save_lang cache_public_ip init_system_environment \
        record_core_family_ownership ensure_backup_auth_key \
        install_recovery_backup_key enter_runtime \
        prepare_noninteractive_file_operation prepare_noninteractive_service_control \
        setup_shortcut commit_traffic_pair_state update_traffic_state_atomically \
        restore_abox_directory write_clash_yaml write_mihomo_user_yaml \
        validate_abox_env_file_for_write; do
        cat "$TMP/$f.sh"
    done
    cat <<'EOF_STUB'
# --- stubs: downstream helpers only; the accused functions stay real ---
write_file_atomically_from_stdin() { touch "$FX_T/mark-write"; cat >/dev/null; return 0; }
detect_lang() { return 0; }
need_interactive_tty() { return 0; }
acquire_runtime_lock() { touch "$FX_T/mark-lock"; return 0; }
users_normalize_all_default_names() { return 0; }
initial_language_select() { return 0; }
systemd_available() { return 0; }
ensure_commands() { return 0; }
__abox_reconcile_systemd_unit() { return 0; }
__abox_reconcile_openrc_service() { return 0; }
openrc_cron_service_name() { printf 'crond\n'; return 0; }
apt-get() { touch "$FX_T/mark-apt"; return 0; }
dnf() { return 0; }
yum() { return 0; }
apk() { return 0; }
desired_state_valid() { return 0; }
traffic_period_valid() { return 0; }
backup_sidecar_safe() { return 0; }
abox_owns_service() { return 0; }
core_family_paths() { touch "$FX_T/mark-corefam"; return 0; }
abox_runtime_identity() { printf 'root\troot\n'; }
path_tree_has_mountpoint() { return 1; }
clash_reality_mlkem_enabled() { return 1; }
valid_canonical_port() { return 0; }
valid_hy2_clash_ports() { return 0; }
validate_abox_script_file() { touch "$FX_T/mark-validate"; return 0; }
install_binary_atomically() { touch "$FX_T/mark-installbin"; return 0; }
install_remote_abox_script_guarded() { touch "$FX_T/mark-remote"; return 0; }
shortcut_ensure() { touch "$FX_T/mark-shortcut"; return 0; }
confirm_yes_no() { return 0; }
__abox_traffic_state_rollback() { return 0; }
_abox_sync_file() { return 0; }
valid_interface_name() { return 0; }
get_active_interface() { printf 'eth0\n'; return 0; }
python3() { touch "$FX_T/mark-py"; command python3 "$@"; }
load_abox_env() { return 0; }
commit_deployment_transaction() { touch "$FX_T/mark-commit"; return 0; }
EOF_STUB
} > "$TMP/lib.sh"

# --- poison builders (only repro-confirmed triggers) ---
mk_legit() { # $1=dir : root-owned 711 + valid marker 600
    mkdir -p "$1"; chmod 711 "$1"
    printf '%s\n' 'A-Box managed directory v1' > "$1/.A-Box-owner"
    chmod 600 "$1/.A-Box-owner"
}
mk_owner_poison() { mk_legit "$1"; chown nobody:nogroup "$1"; }
mk_mode_poison() { mk_legit "$1"; chmod 0775 "$1"; }
mk_backups_poison() { # legit dir + backups/ 0777 (preserved, clear never touches)
    mk_legit "$1"; mkdir -p "$1/backups"; chmod 0777 "$1/backups"
}
mk_nolegacy() { # no marker, no A-Box.sh, no .env; only preserved entries remain
    mkdir -p "$1/backups" "$1/diagnostics"; chmod 711 "$1"
}

# --- harness ---
# run_sub <outfile-prefix> <bash -c body> : sources the lib, runs the body
# in a child bash; child exit 1 without ALIVE means something died.
run_sub() {
    local pfx="$1"; shift
    rm -f -- "$FX_T/mark-write" "$FX_T/mark-lock" "$FX_T/mark-apt" \
        "$FX_T/mark-corefam" "$FX_T/mark-validate" "$FX_T/mark-installbin" \
        "$FX_T/mark-remote" "$FX_T/mark-shortcut" "$FX_T/mark-commit" "$FX_T/mark-py"
    bash -c "source \"$TMP/lib.sh\"; $1" >"$pfx.out" 2>"$pfx.err"
    printf '%s' "$?" > "$pfx.rc"
}
sub_rc() { cat "$1.rc"; }
alive_rc() { # $1=pfx : prints the rc from the ALIVE line, empty if died
    grep -o 'ALIVE rc=[0-9]*' "$1.out" | head -1 | cut -d= -f2
}

# F-A00 — ensure 正向对照：合法目录 rc=0、711、marker 600、内容正确；
# 不存在目录被创建；二次调用仍 rc=0。
D="$TMP/a00"; mk_legit "$D"
export ABOX_DIR="$D"
run_sub "$TMP/a00" 'ensure_abox_dir_owned "$ABOX_DIR"; echo "ALIVE rc=$?"; stat -c "%a %u" "$ABOX_DIR"; stat -c "%a" "$ABOX_DIR/.A-Box-owner"; cat "$ABOX_DIR/.A-Box-owner"'
if [[ "$(sub_rc "$TMP/a00")" == 0 && "$(alive_rc "$TMP/a00")" == 0 ]] \
    && grep -q '^711 0$' "$TMP/a00.out" && grep -q '^600$' "$TMP/a00.out" \
    && grep -q '^A-Box managed directory v1$' "$TMP/a00.out"; then
    pass 'F-A00 ensure legit dir returns 0, 711, marker 600'
else fail 'F-A00 ensure legit dir returns 0, 711, marker 600'; fi
D2="$TMP/a00b"
run_sub "$TMP/a00b" 'ABOX_DIR="$FX_T/a00b"; ensure_abox_dir_owned "$ABOX_DIR"; echo "ALIVE rc=$?"; stat -c "%a" "$ABOX_DIR"'
if [[ "$(alive_rc "$TMP/a00b")" == 0 ]] && grep -q '^711$' "$TMP/a00b.out"; then
    pass 'F-A00b ensure creates missing dir 711'
else fail 'F-A00b ensure creates missing dir 711'; fi

# F-A01 — 03:86 save_lang：投毒（owner）时调用点 die state_dir_prep，
# 语言文件未写；合法时写成功。
D="$TMP/a01"; mk_owner_poison "$D"
export ABOX_DIR="$D" LANG_FILE="$D/.lang"
run_sub "$TMP/a01" 'save_lang; echo "ALIVE rc=$?"'
if [[ "$(sub_rc "$TMP/a01")" == 1 ]] && grep -q 'Cannot prepare the A-Box state directory' "$TMP/a01.err" \
    && [[ ! -e "$FX_T/mark-write" && ! -e "$D/.lang" ]]; then
    pass 'F-A01 save_lang poisoned dies state_dir_prep, no lang file'
else fail 'F-A01 save_lang poisoned dies state_dir_prep, no lang file'; fi
D="$TMP/a01g"; mk_legit "$D"; export ABOX_DIR="$D" LANG_FILE="$D/.lang"
run_sub "$TMP/a01g" 'ABOX_LANG=zh; save_lang; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a01g")" == 0 && -e "$FX_T/mark-write" ]]; then
    pass 'F-A01g save_lang legit writes lang file'
else fail 'F-A01g save_lang legit writes lang file'; fi

# F-A02 — 03:1169 cache_public_ip：投毒时 return 1（子 shell 存活）、
# 缓存未写；合法时缓存写成功。
D="$TMP/a02"; mk_mode_poison "$D"
export ABOX_DIR="$D" PUBLIC_IP_CACHE="$D/.public-ip"
run_sub "$TMP/a02" 'cache_public_ip "1.2.3.4"; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a02")" == 1 ]] && grep -q 'Refusing to use an A-Box directory writable by group/others' "$TMP/a02.err" \
    && [[ ! -e "$FX_T/mark-write" ]]; then
    pass 'F-A02 cache_public_ip poisoned returns 1, no cache write'
else fail 'F-A02 cache_public_ip poisoned returns 1, no cache write'; fi
D="$TMP/a02g"; mk_legit "$D"; export ABOX_DIR="$D" PUBLIC_IP_CACHE="$D/.public-ip"
run_sub "$TMP/a02g" 'cache_public_ip "1.2.3.4"; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a02g")" == 0 && -e "$FX_T/mark-write" ]]; then
    pass 'F-A02g cache_public_ip legit writes cache'
else fail 'F-A02g cache_public_ip legit writes cache'; fi

# F-A03 — 03:1498 init_system_environment：投毒时 die state_dir_prep，
# DEPS_MARKER 未写；合法时走完（apt 桩被调、marker 落盘、rc=0）。
D="$TMP/a03"; mk_owner_poison "$D"
export ABOX_DIR="$D" DEPS_MARKER="$D/.deps.v20260725"
run_sub "$TMP/a03" 'init_system_environment; echo "ALIVE rc=$?"'
if [[ "$(sub_rc "$TMP/a03")" == 1 ]] && grep -q 'Cannot prepare the A-Box state directory' "$TMP/a03.err" \
    && [[ ! -e "$D/.deps.v20260725" ]]; then
    pass 'F-A03 init_system_environment poisoned dies state_dir_prep, no marker'
else fail 'F-A03 init_system_environment poisoned dies state_dir_prep, no marker'; fi
D="$TMP/a03g"; mk_legit "$D"; export ABOX_DIR="$D" DEPS_MARKER="$D/.deps.v20260725"
run_sub "$TMP/a03g" 'init_system_environment; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a03g")" == 0 && -e "$FX_T/mark-apt" && -e "$D/.deps.v20260725" ]]; then
    pass 'F-A03g init_system_environment legit completes, marker written'
else fail 'F-A03g init_system_environment legit completes, marker written'; fi

# F-A04 — 03:2037 record_core_family_ownership：投毒时 return 1，
# ownership 清单未写；合法时 rc=0、清单落盘；联合：11:7446 侧的
# || die 在投毒时触发（文案为调用点文案，非体内 do_* 文案）。
D="$TMP/a04"; mk_owner_poison "$D"
export ABOX_DIR="$D" ABOX_CORE_OWNERSHIP="$D/.managed-core-files.tsv"
run_sub "$TMP/a04" 'record_core_family_ownership xray; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a04")" == 1 ]] && grep -q 'Refusing to use an A-Box directory not owned by root' "$TMP/a04.err" \
    && [[ ! -e "$D/.managed-core-files.tsv" ]]; then
    pass 'F-A04 record_core_family_ownership poisoned returns 1, no manifest'
else fail 'F-A04 record_core_family_ownership poisoned returns 1, no manifest'; fi
run_sub "$TMP/a04b" 'record_core_family_ownership xray || die "record failed; restore was not committed."; echo "ALIVE rc=$?"'
if [[ "$(sub_rc "$TMP/a04b")" == 1 ]] && grep -q 'restore was not committed' "$TMP/a04b.err"; then
    pass 'F-A04b 11:7446-style || die fires on record failure'
else fail 'F-A04b 11:7446-style || die fires on record failure'; fi
D="$TMP/a04g"; mk_legit "$D"; export ABOX_DIR="$D" ABOX_CORE_OWNERSHIP="$D/.managed-core-files.tsv"
run_sub "$TMP/a04g" 'record_core_family_ownership xray; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a04g")" == 0 && -e "$D/.managed-core-files.tsv" ]]; then
    pass 'F-A04g record_core_family_ownership legit writes manifest'
else fail 'F-A04g record_core_family_ownership legit writes manifest'; fi

# F-A05 — 11:4662 ensure_backup_auth_key：投毒时 return 1、无
# .backup-hmac-key.* 残留、无 key 文件；合法时 key 生成且 600。
D="$TMP/a05"; mk_owner_poison "$D"
export ABOX_DIR="$D" ABOX_BACKUP_KEY="$D/.backup-hmac.key"
run_sub "$TMP/a05" 'ensure_backup_auth_key; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a05")" == 1 ]] && [[ ! -e "$D/.backup-hmac.key" ]] \
    && [[ -z "$(ls "$D"/.backup-hmac-key.* 2>/dev/null)" ]]; then
    pass 'F-A05 ensure_backup_auth_key poisoned returns 1, no key material'
else fail 'F-A05 ensure_backup_auth_key poisoned returns 1, no key material'; fi
D="$TMP/a05g"; mk_legit "$D"; export ABOX_DIR="$D" ABOX_BACKUP_KEY="$D/.backup-hmac.key"
run_sub "$TMP/a05g" 'ensure_backup_auth_key; echo "ALIVE rc=$?"; stat -c "%a" "$ABOX_BACKUP_KEY"; cat "$ABOX_BACKUP_KEY"'
if [[ "$(alive_rc "$TMP/a05g")" == 0 ]] && grep -q '^600$' "$TMP/a05g.out" \
    && grep -qE '^[A-Fa-f0-9]{64}$' "$TMP/a05g.out"; then
    pass 'F-A05g ensure_backup_auth_key legit generates 600 key'
else fail 'F-A05g ensure_backup_auth_key legit generates 600 key'; fi

# F-A06 — 11:4754 install_recovery_backup_key：投毒时 return 1、无
# .backup-hmac-import.* 残留、无 key 文件；合法时 import 成功。
printf '%s\n' '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' > "$TMP/key-in.txt"
D="$TMP/a06"; mk_mode_poison "$D"
export ABOX_DIR="$D" ABOX_BACKUP_KEY="$D/.backup-hmac.key"
run_sub "$TMP/a06" 'install_recovery_backup_key "$FX_T/key-in.txt"; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a06")" == 1 ]] && [[ ! -e "$D/.backup-hmac.key" ]] \
    && [[ -z "$(ls "$D"/.backup-hmac-import.* 2>/dev/null)" ]]; then
    pass 'F-A06 install_recovery_backup_key poisoned returns 1, no key material'
else fail 'F-A06 install_recovery_backup_key poisoned returns 1, no key material'; fi
D="$TMP/a06g"; mk_legit "$D"; export ABOX_DIR="$D" ABOX_BACKUP_KEY="$D/.backup-hmac.key"
run_sub "$TMP/a06g" 'install_recovery_backup_key "$FX_T/key-in.txt"; echo "ALIVE rc=$?"; cat "$ABOX_BACKUP_KEY"'
if [[ "$(alive_rc "$TMP/a06g")" == 0 ]] && grep -qE '^[A-Fa-f0-9]{64}$' "$TMP/a06g.out"; then
    pass 'F-A06g install_recovery_backup_key legit imports key'
else fail 'F-A06g install_recovery_backup_key legit imports key'; fi

# F-A07 — 11:7461 M-10(2)：投毒时 die 字面英文、commit 未执行；
# 合法时 commit 执行。断言文案本身（非体内 do_* 文案）。
D="$TMP/a07"; mk_owner_poison "$D"
export ABOX_DIR="$D"
run_sub "$TMP/a07" 'ensure_abox_dir_owned "$ABOX_DIR" || die "Restored A-Box directory ownership verification failed; restore was not committed."; commit_deployment_transaction; echo "ALIVE rc=$?"'
if [[ "$(sub_rc "$TMP/a07")" == 1 ]] && grep -q 'restore was not committed' "$TMP/a07.err" \
    && [[ ! -e "$FX_T/mark-commit" ]]; then
    pass 'F-A07 M-10(2) poisoned dies literal, commit not executed'
else fail 'F-A07 M-10(2) poisoned dies literal, commit not executed'; fi
D="$TMP/a07g"; mk_legit "$D"; export ABOX_DIR="$D"
run_sub "$TMP/a07g" 'ensure_abox_dir_owned "$ABOX_DIR" || die "Restored A-Box directory ownership verification failed; restore was not committed."; commit_deployment_transaction; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a07g")" == 0 && -e "$FX_T/mark-commit" ]]; then
    pass 'F-A07g M-10(2) legit commits'
else fail 'F-A07g M-10(2) legit commits'; fi

# F-A08 — 13:4724 enter_runtime：投毒时 die state_dir_prep、锁未取；
# 合法时 rc=0、锁已取。
D="$TMP/a08"; mk_owner_poison "$D"
export ABOX_DIR="$D"
run_sub "$TMP/a08" 'enter_runtime; echo "ALIVE rc=$?"'
if [[ "$(sub_rc "$TMP/a08")" == 1 ]] && grep -q 'Cannot prepare the A-Box state directory' "$TMP/a08.err" \
    && [[ ! -e "$FX_T/mark-lock" ]]; then
    pass 'F-A08 enter_runtime poisoned dies state_dir_prep, no lock'
else fail 'F-A08 enter_runtime poisoned dies state_dir_prep, no lock'; fi
D="$TMP/a08g"; mk_legit "$D"; export ABOX_DIR="$D"
run_sub "$TMP/a08g" 'enter_runtime; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a08g")" == 0 && -e "$FX_T/mark-lock" ]]; then
    pass 'F-A08g enter_runtime legit acquires lock'
else fail 'F-A08g enter_runtime legit acquires lock'; fi

# F-A09 — 13:4790 prepare_noninteractive_file_operation（U2 路径）：
# 投毒时 die state_dir_prep、锁未取；合法时 rc=0、锁已取。
D="$TMP/a09"; mk_mode_poison "$D"
export ABOX_DIR="$D"
run_sub "$TMP/a09" 'prepare_noninteractive_file_operation; echo "ALIVE rc=$?"'
if [[ "$(sub_rc "$TMP/a09")" == 1 ]] && grep -q 'Cannot prepare the A-Box state directory' "$TMP/a09.err" \
    && [[ ! -e "$FX_T/mark-lock" ]]; then
    pass 'F-A09 prepare_noninteractive_file_operation poisoned dies, no lock'
else fail 'F-A09 prepare_noninteractive_file_operation poisoned dies, no lock'; fi
D="$TMP/a09g"; mk_legit "$D"; export ABOX_DIR="$D"
run_sub "$TMP/a09g" 'prepare_noninteractive_file_operation; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a09g")" == 0 && -e "$FX_T/mark-lock" ]]; then
    pass 'F-A09g prepare_noninteractive_file_operation legit acquires lock'
else fail 'F-A09g prepare_noninteractive_file_operation legit acquires lock'; fi

# F-A10 — 13:4797 prepare_noninteractive_service_control（U2 路径）：
# 投毒时 die state_dir_prep、锁未取；合法时 rc=0、锁已取。
D="$TMP/a10"; mk_owner_poison "$D"
export ABOX_DIR="$D"
run_sub "$TMP/a10" 'prepare_noninteractive_service_control; echo "ALIVE rc=$?"'
if [[ "$(sub_rc "$TMP/a10")" == 1 ]] && grep -q 'Cannot prepare the A-Box state directory' "$TMP/a10.err" \
    && [[ ! -e "$FX_T/mark-lock" ]]; then
    pass 'F-A10 prepare_noninteractive_service_control poisoned dies, no lock'
else fail 'F-A10 prepare_noninteractive_service_control poisoned dies, no lock'; fi
D="$TMP/a10g"; mk_legit "$D"; export ABOX_DIR="$D"
run_sub "$TMP/a10g" 'prepare_noninteractive_service_control; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a10g")" == 0 && -e "$FX_T/mark-lock" ]]; then
    pass 'F-A10g prepare_noninteractive_service_control legit acquires lock'
else fail 'F-A10g prepare_noninteractive_service_control legit acquires lock'; fi

# F-A11 — 05:2770 setup_shortcut：投毒时 return 1（不 die）、
# 后续 validate 未执行；合法时 rc=0（A-Box.sh 占位，桩 validate）。
D="$TMP/a11"; mk_owner_poison "$D"
export ABOX_DIR="$D" SCRIPT_URL='https://example.invalid/install.sh'
run_sub "$TMP/a11" 'setup_shortcut; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a11")" == 1 ]] && [[ ! -e "$FX_T/mark-validate" ]]; then
    pass 'F-A11 setup_shortcut poisoned returns 1, no downstream validate'
else fail 'F-A11 setup_shortcut poisoned returns 1, no downstream validate'; fi
D="$TMP/a11g"; mk_legit "$D"; cp -- "$0" "$D/A-Box.sh"; export ABOX_DIR="$D"
run_sub "$TMP/a11g" 'setup_shortcut; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a11g")" == 0 && -e "$FX_T/mark-validate" ]]; then
    pass 'F-A11g setup_shortcut legit succeeds'
else fail 'F-A11g setup_shortcut legit succeeds'; fi

# F-A12 — 05:4754 commit_traffic_pair_state：投毒时 return 1 且 stderr
# 含失败原因（>/dev/null 改动验证）、三状态文件未动；合法时 rc=0。
D="$TMP/a12"; mk_mode_poison "$D"
export ABOX_DIR="$D" ABOX_TRAFFIC_PAIR_STATE="$D/.traffic-pair" \
    ABOX_DESIRED_STATE="$D/.desired-state" ABOX_TRAFFIC_BLOCK_STATE="$D/.traffic-block"
run_sub "$TMP/a12" 'commit_traffic_pair_state RUNNING ""; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a12")" == 1 ]] && grep -q 'Refusing to use an A-Box directory writable by group/others' "$TMP/a12.err" \
    && [[ ! -e "$D/.traffic-pair" && ! -e "$D/.desired-state" && ! -e "$D/.traffic-block" ]]; then
    pass 'F-A12 commit_traffic_pair_state poisoned returns 1, stderr visible, no writes'
else fail 'F-A12 commit_traffic_pair_state poisoned returns 1, stderr visible, no writes'; fi
D="$TMP/a12g"; mk_legit "$D"
export ABOX_DIR="$D" ABOX_TRAFFIC_PAIR_STATE="$D/.traffic-pair" \
    ABOX_DESIRED_STATE="$D/.desired-state" ABOX_TRAFFIC_BLOCK_STATE="$D/.traffic-block"
run_sub "$TMP/a12g" 'commit_traffic_pair_state RUNNING ""; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a12g")" == 0 && -e "$FX_T/mark-write" ]]; then
    pass 'F-A12g commit_traffic_pair_state legit commits'
else fail 'F-A12g commit_traffic_pair_state legit commits'; fi

# F-A13 — 05:4942 update_traffic_state_atomically（.env 不存在分支）：
# 投毒时 return 1、.env 未创建；合法时 .env 建成 600 且 rc=0。
D="$TMP/a13"; mk_owner_poison "$D"
export ABOX_DIR="$D" ABOX_ENV="$D/.env"
run_sub "$TMP/a13" 'update_traffic_state_atomically "" ""; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a13")" == 1 ]] && grep -q 'Refusing to use an A-Box directory not owned by root' "$TMP/a13.err" \
    && [[ ! -e "$D/.env" ]]; then
    pass 'F-A13 update_traffic_state no-env poisoned returns 1, no .env'
else fail 'F-A13 update_traffic_state no-env poisoned returns 1, no .env'; fi
D="$TMP/a13g"; mk_legit "$D"; export ABOX_DIR="$D" ABOX_ENV="$D/.env"
run_sub "$TMP/a13g" 'update_traffic_state_atomically "" ""; echo "ALIVE rc=$?"; stat -c "%a" "$ABOX_ENV"'
if [[ "$(alive_rc "$TMP/a13g")" == 0 ]] && grep -q '^600$' "$TMP/a13g.out"; then
    pass 'F-A13g update_traffic_state no-env legit creates .env 600'
else fail 'F-A13g update_traffic_state no-env legit creates .env 600'; fi

# F-A14 — 05:4947 同函数（.env 已存在分支）：投毒时 return 1、
# .env 未改写；合法时 rc=0。
D="$TMP/a14"; mk_legit "$D"; printf 'INGRESS_IF=eth0\n' > "$D/.env"; chmod 600 "$D/.env"
export ABOX_DIR="$D" ABOX_ENV="$D/.env"
SUM_BEFORE="$(sha256sum "$D/.env" | cut -d' ' -f1)"
chmod 0775 "$D"  # poison the dir mode only; the .env file itself stays legit
run_sub "$TMP/a14" 'update_traffic_state_atomically "" ""; echo "ALIVE rc=$?"'
SUM_AFTER="$(sha256sum "$D/.env" | cut -d' ' -f1)"
if [[ "$(alive_rc "$TMP/a14")" == 1 ]] && grep -q 'Refusing to use an A-Box directory writable by group/others' "$TMP/a14.err" \
    && [[ "$SUM_BEFORE" == "$SUM_AFTER" ]]; then
    pass 'F-A14 update_traffic_state env-exists poisoned returns 1, .env untouched'
else fail 'F-A14 update_traffic_state env-exists poisoned returns 1, .env untouched'; fi
D="$TMP/a14g"; mk_legit "$D"; printf 'INGRESS_IF=eth0\n' > "$D/.env"; chmod 600 "$D/.env"
export ABOX_DIR="$D" ABOX_ENV="$D/.env"
run_sub "$TMP/a14g" 'update_traffic_state_atomically "" ""; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a14g")" == 0 ]]; then
    pass 'F-A14g update_traffic_state env-exists legit succeeds'
else fail 'F-A14g update_traffic_state env-exists legit succeeds'; fi

# F-A15 — 11:5860 restore_abox_directory（复制前）：投毒（owner）时
# return 1、备份文件未复制进 live；合法时 rc=0、文件复制成功。
setup_restore_case() { # $1=live dir (already built), $2=backup root
    mkdir -p "$2$1"; printf 'backup-payload\n' > "$2$1/test.txt"
}
D="$TMP/a15"; mk_owner_poison "$D"; R="$TMP/a15-root"; setup_restore_case "$D" "$R"
export ABOX_DIR="$D"
run_sub "$TMP/a15" 'restore_abox_directory "$FX_T/a15-root"; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a15")" == 1 ]] && grep -q 'Refusing to use an A-Box directory not owned by root' "$TMP/a15.err" \
    && [[ ! -e "$D/test.txt" ]]; then
    pass 'F-A15 restore_abox_directory pre-copy poisoned returns 1, nothing copied'
else fail 'F-A15 restore_abox_directory pre-copy poisoned returns 1, nothing copied'; fi
D="$TMP/a15g"; mk_legit "$D"; R="$TMP/a15g-root"; setup_restore_case "$D" "$R"
export ABOX_DIR="$D"
run_sub "$TMP/a15g" 'restore_abox_directory "$FX_T/a15g-root"; echo "ALIVE rc=$?"; cat "$ABOX_DIR/test.txt"'
if [[ "$(alive_rc "$TMP/a15g")" == 0 ]] && grep -q '^backup-payload$' "$TMP/a15g.out"; then
    pass 'F-A15g restore_abox_directory legit copies and returns 0'
else fail 'F-A15g restore_abox_directory legit copies and returns 0'; fi

# F-A16 — 11:5876 同函数（复制后，两段式）：合法复制后、第二 ensure
# 前把 live 目录改坏（cp 桩），投毒时 return 1、文件已复制但函数
# 失败；旧代码在此 die。
D="$TMP/a16"; mk_legit "$D"; R="$TMP/a16-root"; setup_restore_case "$D" "$R"
export ABOX_DIR="$D"
cat >> "$TMP/lib.sh" <<'EOF_CPSTUB'
# F-A16 only: poison the live dir on the first real copy, then delegate.
cp() { chmod 0775 "$ABOX_DIR"; command cp "$@"; }
EOF_CPSTUB
run_sub "$TMP/a16" 'restore_abox_directory "$FX_T/a16-root"; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a16")" == 1 ]] && grep -q 'Refusing to use an A-Box directory writable by group/others' "$TMP/a16.err" \
    && [[ -e "$D/test.txt" ]]; then
    pass 'F-A16 restore_abox_directory post-copy poisoned returns 1, copy kept'
else fail 'F-A16 restore_abox_directory post-copy poisoned returns 1, copy kept'; fi

# F-A17 — 13:812 write_clash_yaml：投毒时 return 1、无输出文件、
# python3 未被调用（未越过 ensure）；合法时越过 ensure（python3
# marker 被触到），输出是否生成取决于下游配置（本夹具只锁 ensure）。
D="$TMP/a17"; mk_owner_poison "$D"
export ABOX_DIR="$D" CLASH_YAML_PATH="$D/A-Box-clash.yaml"
run_sub "$TMP/a17" 'write_clash_yaml; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a17")" == 1 ]] && grep -q 'Refusing to use an A-Box directory not owned by root' "$TMP/a17.err" \
    && [[ ! -e "$D/A-Box-clash.yaml" && ! -e "$FX_T/mark-py" ]]; then
    pass 'F-A17 write_clash_yaml poisoned returns 1, no output, no python3'
else fail 'F-A17 write_clash_yaml poisoned returns 1, no output, no python3'; fi
D="$TMP/a17g"; mk_legit "$D"; export ABOX_DIR="$D" CLASH_YAML_PATH="$D/A-Box-clash.yaml"
run_sub "$TMP/a17g" 'write_clash_yaml; echo "ALIVE rc=$?"'
if [[ -e "$FX_T/mark-py" ]] && ! grep -q 'Refusing to use an A-Box directory' "$TMP/a17g.err"; then
    pass 'F-A17g write_clash_yaml legit passes ensure (python3 reached)'
else fail 'F-A17g write_clash_yaml legit passes ensure (python3 reached)'; fi

# F-A18 — 13:1381 write_mihomo_user_yaml：同 F-A17。
D="$TMP/a18"; mk_mode_poison "$D"
export ABOX_DIR="$D" MIHOMO_USER_YAML_PATH="$D/A-Box-mihomo-single.yaml"
run_sub "$TMP/a18" 'write_mihomo_user_yaml "11111111-1111-1111-1111-111111111111"; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a18")" == 1 ]] && grep -q 'Refusing to use an A-Box directory writable by group/others' "$TMP/a18.err" \
    && [[ ! -e "$D/A-Box-mihomo-single.yaml" && ! -e "$FX_T/mark-py" ]]; then
    pass 'F-A18 write_mihomo_user_yaml poisoned returns 1, no output, no python3'
else fail 'F-A18 write_mihomo_user_yaml poisoned returns 1, no output, no python3'; fi
D="$TMP/a18g"; mk_legit "$D"; export ABOX_DIR="$D" MIHOMO_USER_YAML_PATH="$D/A-Box-mihomo-single.yaml"
run_sub "$TMP/a18g" 'write_mihomo_user_yaml "11111111-1111-1111-1111-111111111111"; echo "ALIVE rc=$?"'
if [[ -e "$FX_T/mark-py" ]] && ! grep -q 'Refusing to use an A-Box directory' "$TMP/a18g.err"; then
    pass 'F-A18g write_mihomo_user_yaml legit passes ensure (python3 reached)'
else fail 'F-A18g write_mihomo_user_yaml legit passes ensure (python3 reached)'; fi

# F-A19 — 14:2951 自测点：投毒 clash_dir 时计 1 次 FAIL、自测继续
# （ALIVE 且 failures=1）；旧代码整轮被腰斩（无 FAIL、无 ALIVE）。
D="$TMP/a19"; mk_owner_poison "$D"
run_sub "$TMP/a19" 'clash_dir="$FX_T/a19"; failures=0; ensure_abox_dir_owned "$clash_dir" || { echo "FAIL: self-test A-Box temp ownership setup"; failures=$((failures + 1)); }; echo "ALIVE failures=$failures"'
if grep -q 'FAIL: self-test A-Box temp ownership setup' "$TMP/a19.out" \
    && grep -q 'ALIVE failures=1' "$TMP/a19.out"; then
    pass 'F-A19 self-test point poisoned counts 1 FAIL and continues'
else fail 'F-A19 self-test point poisoned counts 1 FAIL and continues'; fi
D="$TMP/a19g"; mk_legit "$D"
run_sub "$TMP/a19g" 'clash_dir="$FX_T/a19g"; failures=0; ensure_abox_dir_owned "$clash_dir" || { echo "FAIL: self-test A-Box temp ownership setup"; failures=$((failures + 1)); }; echo "ALIVE failures=$failures"'
if grep -q 'ALIVE failures=0' "$TMP/a19g.out"; then
    pass 'F-A19g self-test point legit counts 0 FAIL'
else fail 'F-A19g self-test point legit counts 0 FAIL'; fi

# F-A20 — 派生 D1（09:1755 do_cleanup 内裸 setup_shortcut）：投毒时
# die cu_shortcut 文案、commit 未执行；合法时 commit 执行。
D="$TMP/a20"; mk_owner_poison "$D"; export ABOX_DIR="$D" SCRIPT_URL='https://example.invalid/install.sh'
run_sub "$TMP/a20" 'setup_shortcut || die "$(tr_msg cu_shortcut)"; commit_deployment_transaction; echo "ALIVE rc=$?"'
if [[ "$(sub_rc "$TMP/a20")" == 1 ]] && grep -q 'cleanup is incomplete' "$TMP/a20.err" \
    && [[ ! -e "$FX_T/mark-commit" ]]; then
    pass 'F-A20 D1 poisoned dies cu_shortcut, commit not executed'
else fail 'F-A20 D1 poisoned dies cu_shortcut, commit not executed'; fi
D="$TMP/a20g"; mk_legit "$D"; cp -- "$0" "$D/A-Box.sh"; export ABOX_DIR="$D"
run_sub "$TMP/a20g" 'setup_shortcut || die "$(tr_msg cu_shortcut)"; commit_deployment_transaction; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a20g")" == 0 && -e "$FX_T/mark-commit" ]]; then
    pass 'F-A20g D1 legit commits'
else fail 'F-A20g D1 legit commits'; fi

# F-A21 — 静态锁（负向）：在 built install.sh 的副本里故意留一处裸
# 调用，自测必须变红（且必须报出本批的锁文案）。旧代码上锁不存在，
# 故本例失败——这正是“锁不存在”的证据。
TAM="$TMP/tampered-install.sh"; cp -- "$INSTALL_SH" "$TAM"
python3 - "$TAM" <<'EOF_PY'
import sys
p = sys.argv[1]
s = open(p).read()
anchor = '    ensure_abox_dir_owned "$ABOX_DIR" || die "$(tr_msg state_dir_prep)"'
assert s.count(anchor) >= 1, 'anchor not found'
s = s.replace(anchor, anchor + '\n    ensure_abox_dir_owned "$ABOX_DIR"', 1)
open(p, 'w').write(s)
EOF_PY
mkdir -p /etc/ddr
if timeout 900 bash "$TAM" --self-test >"$TMP/a21.log" 2>&1; then A21_RC=0; else A21_RC=$?; fi
if [[ "$A21_RC" != 0 ]] && grep -q 'FAIL: ensure_abox_dir_owned call site' "$TMP/a21.log"; then
    pass 'F-A21 static lock trips on a deliberately bare call site'
else fail 'F-A21 static lock trips on a deliberately bare call site'; fi

# F-A22 — 助手直测：(a) 父链 /etc 777（stat 桩）→ return 1；
# (b) 顶层 secret 是 symlink → return 1；(c) backups/ 0777 → return 1。
cat >> "$TMP/lib.sh" <<'EOF_STATSTUB'
# F-A22a only: fake stat for / and /etc (mode 777), real stat otherwise.
stat() {
    if [[ "${3:-}" == / || "${3:-}" == /etc ]]; then
        case "${2:-}" in
            %u) printf '0\n' ;;
            %g) printf '0\n' ;;
            %a) printf '777\n' ;;
            *) command stat "$@" ;;
        esac
        return 0
    fi
    command stat "$@"
}
EOF_STATSTUB
run_sub "$TMP/a22a" 'assert_default_abox_parent_chain_trusted /etc/ddr; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a22a")" == 1 ]] && grep -q 'writable by non-root' "$TMP/a22a.err"; then
    pass 'F-A22a parent chain /etc 777 returns 1'
else fail 'F-A22a parent chain /etc 777 returns 1'; fi
D="$TMP/a22b"; mk_legit "$D"; ln -s /etc/passwd "$D/.env"; export ABOX_DIR="$D"
run_sub "$TMP/a22b" 'abox_dir_tighten_secrets "$ABOX_DIR"; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a22b")" == 1 ]] && grep -q 'symlinked A-Box secret file' "$TMP/a22b.err"; then
    pass 'F-A22b symlinked secret returns 1'
else fail 'F-A22b symlinked secret returns 1'; fi
D="$TMP/a22c"; mk_backups_poison "$D"; export ABOX_DIR="$D"
run_sub "$TMP/a22c" 'abox_dir_tighten_secrets "$ABOX_DIR"; echo "ALIVE rc=$?"'
if [[ "$(alive_rc "$TMP/a22c")" == 1 ]] && grep -q 'writable by group/others' "$TMP/a22c.err"; then
    pass 'F-A22c backups/ 0777 returns 1'
else fail 'F-A22c backups/ 0777 returns 1'; fi

# F-A23 — 派生 D2/D3（末尾传播，静态锁）：4 处 record 调用与 3 处
# commit 调用必须是所在函数的最后一条语句（其后只剩 else/fi/}）。
# 新旧行为下均成立——这是防止日后追加语句吞掉 rc 的锁。
python3 - "$INSTALL_SH" <<'EOF_PY' >"$TMP/a23.out" 2>"$TMP/a23.err"
import re, sys
path = sys.argv[1]
lines = open(path).read().splitlines()
sites = []
for i, l in enumerate(lines):
    # bare calls only: guarded calls (|| die / || return 1, e.g. 11:7446)
    # are not tail sites and must not be counted.
    if '||' in l:
        continue
    if re.search(r'^\s*(record_core_family_ownership "\$srv"|commit_traffic_pair_state )', l):
        sites.append((i + 1, l.strip()))
bad = []
for ln, text in sites:
    j = ln  # 0-based index of the line AFTER the site
    nxt = None
    while j < len(lines):
        s = lines[j].strip()
        if s == '' or s.startswith('#'):
            j += 1
            continue
        nxt = s
        break
    if nxt is None or not re.match(r'^(else|fi|\})', nxt):
        bad.append((ln, text, nxt))
print('sites=%d bad=%d' % (len(sites), len(bad)))
for b in bad:
    print('BAD', b)
sys.exit(1 if bad or len(sites) != 7 else 0)
EOF_PY
if [[ $? == 0 ]] && grep -q '^sites=7 bad=0$' "$TMP/a23.out"; then
    pass 'F-A23 D2/D3 tail propagation: all 7 sites are last statements'
else fail 'F-A23 D2/D3 tail propagation: all 7 sites are last statements'; fi

# F-A24 — 派生 D4（子 shell 收敛）：$(write_clash_yaml 2>/dev/null || true)
# 在投毒时得空串、父进程继续。新旧行为收敛——本例是回归锁。
D="$TMP/a24"; mk_owner_poison "$D"
export ABOX_DIR="$D" CLASH_YAML_PATH="$D/A-Box-clash.yaml"
run_sub "$TMP/a24" 'out=$(write_clash_yaml 2>/dev/null || true); echo "OUT_LEN=${#out}"; echo "ALIVE rc=$?"'
if grep -q '^OUT_LEN=0$' "$TMP/a24.out" && grep -q 'ALIVE rc=0' "$TMP/a24.out"; then
    pass 'F-A24 D4 subshell converges: empty output, parent continues'
else fail 'F-A24 D4 subshell converges: empty output, parent continues'; fi

printf 'ensure-abox-dir-owned fixture: %s PASS, %s FAIL\n' "$PASS_N" "$FAIL_N"
[[ "$FAIL_N" == 0 ]]
