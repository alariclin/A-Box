#!/usr/bin/env bash
# Q4 (finaldef-20261130): Argo/cloudflared state-lock, target, register,
# downgrade-guard, restart, unit-path, reader, digest and rebuild-default
# defects. Extracts the REAL functions from the built install.sh (never a
# hand copy) and runs them against stubbed surroundings.
#
# Each check asserts the FIXED behaviour, so this fixture FAILS on the
# 055008b baseline (the reproduction) and PASSES once the fixes land.
# Harness lessons applied (VERDICT Q4): die() EXITS; install_file_atomically
# is extracted WITH its helpers (path_parent_chain_safe,
# path_is_mountpoint, _abox_sync_file); the real core_version_compare is
# used (wrapped so CMP_FAIL=1 makes it fail); stubs are defined AFTER
# sourcing the extracts.
set -u
source "$(dirname "$0")/fx-lib.sh"

export ABOX_LANG=en
TMP="$(mktemp -d)"
chmod 755 "$TMP"
trap 'rm -rf -- "$TMP"' EXIT
mkdir -p "$TMP/ddr" "$TMP/bin" "$TMP/units" "$TMP/units2"
export MSG_LOG="$TMP/msg.log" CURL_LOG="$TMP/curl.log" RESTART_LOG="$TMP/restarts.log"
: > "$MSG_LOG"; : > "$CURL_LOG"; : > "$RESTART_LOG"
# FU2-Q3-1: the mock binary's own write failures are recorded here as
# an independent fixture error -- a mock that silently fails to log
# an execution must never be read as "the product never executed it".
: > "$TMP/mock-errors.log"

failures=0
ok()   { printf 'ok: %s\n' "$*"; }
bad()  { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }

# ---- extract real code from the built install.sh ----
fx_extract_until "$INSTALL_SH" '^CLOUDFLARED_VERSION=' '^_cf_trusted_sha256\(\) {' "$TMP/consts.sh" || exit 1
{
for _f in _cf_trusted_sha256 _cf_state_dir_prepare _cf_state_lock_file \
    _cf_lock_acquire _cf_lock_release _cf_read_target _cf_effective_target \
    _cf_target_set _cf_target_clear _cf_installed_version _cf_staged_reports \
    _cf_register_current _cf_unit_path _cf_restart_managed_units \
    install_file_atomically install_binary_atomically install_cloudflared \
    argo_update_cloudflared argo_register_cloudflared deploy_xray \
    _xray_all_load_rebuild_port_defaults _f3_clear_rebuild_wizard_defaults \
    deploy_singbox _f3_load_rebuild_wizard_defaults \
    core_version_compare xray_version_compare decimal_component_compare \
    path_parent_chain_safe path_is_mountpoint _abox_sync_file \
    abox_mktemp_exec_dir get_architecture; do
    fx_extract_func "$INSTALL_SH" "$_f" "$TMP/fn-$_f.sh" || exit 1
    cat "$TMP/fn-$_f.sh"
done
# New Q4 helpers: absent on the baseline (that absence IS the repro for
# the helper-level checks); extract opportunistically, never fatal here.
for _f in _cf_target_clear_locked _cf_remove_owned_binary _cf_identify_by_digest _cf_target_backup _cf_target_restore _cf_unit_restart_eligible _cf_sha256_file _cf_restart_pending_read _cf_restart_pending_save _cf_restart_pending_path; do
    if fx_extract_func "$INSTALL_SH" "$_f" "$TMP/fn-$_f.sh" 2>/dev/null; then
        cat "$TMP/fn-$_f.sh"
    fi
done
} > "$TMP/cf.sh"
fx_extract_i18n "$TMP/i18n.sh" || exit 1
fx_extract_colors "$TMP/colors.sh" || exit 1
# shellcheck disable=SC1091
source "$TMP/colors.sh"
source "$TMP/i18n.sh"
source "$TMP/consts.sh"
source "$TMP/cf.sh"

# ---- stubs AFTER sourcing (harness lesson) ----
msg() { printf 'MSG|%s\n' "$*" >> "$MSG_LOG"; }
die() { printf 'DIE|%s\n' "$*" >> "$MSG_LOG"; exit 1; }
# FU-Q3-4: record every i18n message KEY the product asks for, so a
# check can tell cf_installed_unverified_replace apart from any other
# message that happens to share its wording (and can check the
# YELLOW level on the rendered line). The rendered text alone, which
# is all msg() ever sees, cannot distinguish keys or levels.
# FU2-Q3-2: the TPRINTF|key line is written while the msg argument
# is expanded, so it immediately precedes its own MSG line -- a
# check must match the key AND the level on that one adjacent pair,
# never the key from one message and the level from another.
eval "$(declare -f tprintf | sed '1s/^tprintf/_tprintf_real/')"
tprintf() { printf 'TPRINTF|%s\n' "${1:-}" >> "$MSG_LOG"; _tprintf_real "$@"; }
# Real comparator, wrapped so CMP_FAIL=1 makes it fail (Q4-5 repro).
eval "$(declare -f core_version_compare | sed '1s/^core_version_compare/_core_version_compare_real/')"
core_version_compare() { if [[ -n "${CMP_FAIL:-}" ]]; then return 2; fi; _core_version_compare_real "$@"; }
get_architecture() { SB_ARCH="${SB_ARCH:-amd64}"; }
fetch_util_mirror_asset() {
    if [[ -n "${_CF_STUB_MIRROR_SERVE:-}" && -f "$_CF_STUB_MIRROR_SERVE" ]]; then
        cp -- "$_CF_STUB_MIRROR_SERVE" "$2" || return 1; return 0
    fi
    return 1
}
curl() {
    local _a='' _prev='' _dest='' _url=''
    for _a in "$@"; do
        case "$_a" in
            https://github.com/cloudflare/cloudflared/releases/latest)
                printf '%s' "https://github.com/cloudflare/cloudflared/releases/tag/${_CF_STUB_LATEST:-2026.11.2}"; return 0 ;;
        esac
    done
    for _a in "$@"; do
        if [[ "$_prev" == '-o' ]]; then _dest="$_a"; fi
        _prev="$_a"
    done
    _url="$_a"
    printf '%s -> %s\n' "$_url" "$_dest" >> "$CURL_LOG"
    if [[ -n "${_CF_STUB_SERVE:-}" && -f "$_CF_STUB_SERVE" && -n "$_dest" ]]; then
        cp -- "$_CF_STUB_SERVE" "$_dest" || return 1; return 0
    fi
    return 1
}
sha256sum() {
    if [[ "${_CF_SHA_MODE:-real}" == 'fail' ]]; then return 1; fi
    if [[ "${_CF_SHA_MODE:-real}" == 'fake' ]]; then printf '%s  %s\n' "${_CF_SHA_VALUE:-}" "${1:-}"; return 0; fi
    if [[ "${_CF_SHA_MODE:-real}" == 'lie-rc1' ]]; then printf '%s  %s\n' "${_CF_SHA_VALUE:-}" "${1:-}"; return 1; fi
    if [[ "${_CF_SHA_MODE:-real}" == 'swap-after' || "${_CF_SHA_MODE:-real}" == 'fail-after' ]]; then
        # Stateful TOCTOU stub (B-4 arbitration, Q4-6r1/6r12): the FIRST
        # hash of the installed binary returns the trusted digest, so
        # identification succeeds and the already-current branch is
        # entered; LATER hashes of the same file return a different
        # digest (swap-after) or fail (fail-after), exercising the
        # pending gate's defence in depth. Other files hash for real.
        # The counter is a file: upa hashes inside subshells, so a
        # shell variable would not survive. _CF_SHA_COUNT must be set
        # by the test (and the count file removed before the run).
        # FU-Q3-2: the counter is load-bearing, so a missing or
        # unreadable count path is an explicit FIXTURE ERROR (stderr
        # + rc 2), never a silent reset to "always the first digest":
        # with the counter reset every call the TOCTOU swap never
        # fires, and with a missing second digest the all-zeros
        # default still differs from any trusted digest, so a broken
        # input used to PASS 6r1 as a "mismatch".
        if [[ "${1:-}" == "$ABOX_CF_BIN" ]]; then
            local _n=0
            if [[ -z "${_CF_SHA_COUNT:-}" ]]; then printf 'FIXTURE-ERROR: stateful sha mode requires _CF_SHA_COUNT to be set\n' >&2; return 2; fi
            if [[ -e "$_CF_SHA_COUNT" ]]; then
                _n=$(cat "$_CF_SHA_COUNT" 2>/dev/null) || { printf 'FIXTURE-ERROR: cannot read _CF_SHA_COUNT=%s\n' "$_CF_SHA_COUNT" >&2; return 2; }
                [[ "$_n" =~ ^[0-9]+$ ]] || { printf 'FIXTURE-ERROR: _CF_SHA_COUNT holds non-numeric content\n' >&2; return 2; }
            fi
            _n=$((_n + 1))
            printf '%s' "$_n" > "$_CF_SHA_COUNT" 2>/dev/null || { printf 'FIXTURE-ERROR: cannot write _CF_SHA_COUNT=%s\n' "$_CF_SHA_COUNT" >&2; return 2; }
            if (( _n == 1 )); then printf '%s  %s\n' "${_CF_SHA_VALUE:-}" "$1"; return 0; fi
            if [[ "$_CF_SHA_MODE" == 'fail-after' ]]; then return 1; fi
            # FU-Q3-2: in swap-after mode the second digest is the
            # point of the test: an unset VALUE2 must be an explicit
            # FIXTURE ERROR, never a silent all-zeros stand-in (the
            # all-zeros digest still differs from any trusted digest,
            # so a broken input used to PASS 6r1 as a "mismatch").
            if [[ -z "${_CF_SHA_VALUE2:-}" ]]; then printf 'FIXTURE-ERROR: swap-after mode requires _CF_SHA_VALUE2 to be set\n' >&2; return 2; fi
            printf '%s  %s\n' "$_CF_SHA_VALUE2" "$1"; return 0
        fi
        # FU-Q3-1: pass the REAL exit status through: a hash failure
        # of any OTHER file used to be rewritten to rc 0 here.
        command sha256sum "$@"; return $?
    fi
    command sha256sum "$@"
}
systemctl() {
    printf 'systemctl %s\n' "$*" >> "$RESTART_LOG"
    if [[ "$1" == 'restart' ]]; then
        # r3g capture hook: on the FIRST restart call, snapshot the
        # pending record (proves whether the fresh upa pre-recorded
        # the intended work before restarting).
        if [[ -n "${_CF_CAPTURE_PENDING:-}" && ! -e "$_CF_CAPTURE_PENDING" ]]; then
            cat "$(_cf_restart_pending_path)" > "$_CF_CAPTURE_PENDING" 2>/dev/null || true
        fi
        # FU-Q3-6: also record the restart in the shared event log,
        # so 6r8b can assert the relative order of publish, swap and
        # restart events in a single file.
        printf 'restart %s\n' "$2" >> "$TMP/cf-events.log"
        [[ " ${_CF_FAIL_RESTART:-} " == *" $2 "* ]] && return 1
        return 0
    fi
    if [[ "$1" == 'is-active' ]]; then
        local _n="${@: -1}"
        [[ " ${_CF_STUB_ACTIVE:-} " == *" $_n "* ]] && return 0 || return 1
    fi
    if [[ "$1" == 'is-failed' ]]; then
        local _n="${@: -1}"
        [[ " ${_CF_STUB_FAILED:-} " == *" $_n "* ]] && return 0 || return 1
    fi
    return 0
}
argo_unit_active() { [[ " ${CF_ACTIVE:-} " == *" $1 "* ]]; }
rc-service() { return 0; }
clear() { :; }

export ABOX_CF_VERSION_FILE="$TMP/ddr/.abox-cloudflared-version"
export ABOX_CF_BIN="$TMP/bin/cloudflared"
export ABOX_CF_OWNED_FILE="$TMP/ddr/.abox-cloudflared-owned"
export ABOX_CF_UNIT_DIR="$TMP/units"
export ABOX_DIR="$TMP/ddr"
export INIT_SYS='systemd'
export CLOUDFLARED_VERSION='2026.10.2'

make_fake_bin() { # $1=path $2=version
    { printf '%s\n' '#!/usr/bin/env bash' 'if [[ "${1:-}" == "--version" ]]; then' "    printf 'cloudflared version $2 (built fake)\\n'" '    exit 0' 'fi' 'exit 0'; } > "$1"
    chmod 755 "$1"
}
make_exec_log_bin() { # $1=path $2=version $3=log
    # FU2-Q3-1: if the log append fails (bad path, symlink to
    # /dev/null), the mock records it as an independent fixture
    # error instead of silently returning 0 with no log -- the old
    # mock returned 0 either way and `[[ ! -s log ]]` then read a
    # never-created log as "never executed".
    { printf '%s\n' '#!/usr/bin/env bash' "echo \"EXECUTED:\$*\" >> \"$3\" 2>/dev/null || printf 'MOCK-WRITE-FAIL:%s\n' \"$3\" >> \"$TMP/mock-errors.log\"" 'if [[ "${1:-}" == "--version" ]]; then' "    printf 'cloudflared version $2 (built fake)\\n'" '    exit 0' 'fi' 'exit 0'; } > "$1"
    chmod 755 "$1"
}
hold_lock() { # background holder of the state lock; sets LOCK_HOLDER pid
    ( exec 8>"$TMP/ddr/.abox-cloudflared.lock"; flock 8; sleep 10 8<&- ) &
    LOCK_HOLDER=$!
    sleep 0.5
}
release_lock() { kill "$LOCK_HOLDER" 2>/dev/null || true; wait "$LOCK_HOLDER" 2>/dev/null || true; }

# ================= Q4-1: stderr must survive lock acquire+release =================
# The marker only counts when acquire AND release both succeeded;
# otherwise a failed acquire could still print the marker.
( _cf_lock_acquire && _cf_lock_release && _rc=0 || _rc=1; printf 'rc=%s\n' "$_rc" > "$TMP/q41.rc"; echo "q41-stderr-mark" >&2 ) 2>"$TMP/q41.err"
_q41rc=$(cat "$TMP/q41.rc")
if [[ "$_q41rc" == 'rc=0' ]] && grep -q "q41-stderr-mark" "$TMP/q41.err"; then ok "Q4-1 stderr survives lock release";
else bad "Q4-1 stderr LOST after lock acquire+release (rc=[$_q41rc])"; fi

# ================= Q4-2: target clear is locked; binary removal gated on it =================
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
hold_lock
( _cf_target_clear; echo $? > "$TMP/rc" )
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 1 && -e "$ABOX_CF_VERSION_FILE" ]]; then ok "Q4-2a clear fails (rc 1) under a foreign lock, target intact";
else bad "Q4-2a clear under foreign lock: rc=$_rc file=$([ -e "$ABOX_CF_VERSION_FILE" ] && echo present || echo gone)"; fi
release_lock
rm -f "$ABOX_CF_VERSION_FILE"
hold_lock
( _cf_target_clear; echo $? > "$TMP/rc" )
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 1 ]]; then ok "Q4-2b clear with no file still takes the lock (rc 1 under a foreign lock)";
else bad "Q4-2b clear with no file returned rc=$_rc without taking the lock"; fi
release_lock
# helper: binary+target removal under one lock hold
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
touch "$ABOX_CF_OWNED_FILE"
hold_lock
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 1 && -x "$ABOX_CF_BIN" && -e "$ABOX_CF_VERSION_FILE" ]]; then ok "Q4-2c owned-binary removal fails under a foreign lock, binary+target intact";
else bad "Q4-2c owned-binary removal under foreign lock: rc=$_rc bin=$([ -x "$ABOX_CF_BIN" ] && echo present || echo gone) target=$([ -e "$ABOX_CF_VERSION_FILE" ] && echo present || echo gone)"; fi
release_lock
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 0 && ! -e "$ABOX_CF_BIN" && ! -e "$ABOX_CF_VERSION_FILE" && ! -e "$ABOX_CF_OWNED_FILE" ]]; then ok "Q4-2d owned-binary removal clears target+binary+marker";
else bad "Q4-2d owned-binary removal: rc=$_rc bin=$([ -e "$ABOX_CF_BIN" ] && echo present || echo gone) target=$([ -e "$ABOX_CF_VERSION_FILE" ] && echo present || echo gone) marker=$([ -e "$ABOX_CF_OWNED_FILE" ] && echo present || echo gone)"; fi
# ---- call-site order (static, on the built script) ----
# argo_uninstall (08): the target must be cleared (via the locked helper)
# before any binary removal, and no bare binary rm may precede it.
_au_body=$(awk '/^argo_uninstall\(\) \{/{f=1; next} f && /^}/{f=0} f' "$INSTALL_SH")
if printf '%s' "$_au_body" | grep -q '_cf_remove_owned_binary'; then
    if printf '%s' "$_au_body" | grep -q 'rm -f /usr/local/bin/cloudflared'; then
        bad "Q4-2e argo_uninstall still removes the binary with a bare rm"
    else ok "Q4-2e argo_uninstall removes the binary only via the locked helper"; fi
else bad "Q4-2e argo_uninstall does not use the locked owned-binary helper"; fi
# do_cleanup (09): target clear must precede token/state removal, and a
# failed later step must restore the target.
_dc_body=$(awk '/^do_cleanup\(\) \{/{f=1; next} f && /^}/{f=0} f' "$INSTALL_SH")
_dc_clear=$(printf '%s' "$_dc_body" | grep -n '_cf_target_clear' | head -1 | cut -d: -f1)
_dc_token=$(printf '%s' "$_dc_body" | grep -n 'rm -f "\$ARGO_STATE_FILE" "\$ABOX_DIR/.argo-token"' | head -1 | cut -d: -f1)
if [[ -n "$_dc_clear" && -n "$_dc_token" && "$_dc_clear" -lt "$_dc_token" ]]; then ok "Q4-2f/Q4-8 do_cleanup clears the target (line $_dc_clear) before removing token/state (line $_dc_token)";
else bad "Q4-2f/Q4-8 do_cleanup order: clear line=${_dc_clear:-none} token-rm line=${_dc_token:-none}"; fi
if printf '%s' "$_dc_body" | grep -q '_cf_target_backup'; then ok "Q4-8 do_cleanup backs up the target for restore-on-failure";
else bad "Q4-8 do_cleanup has no target backup for restore-on-failure"; fi
if printf '%s' "$_dc_body" | grep -q '_cf_bin_removed'; then ok "Q4-8 do_cleanup tracks the binary disposition for its failure messages";
else bad "Q4-8 do_cleanup has no binary-disposition tracking in its failure messages"; fi
# check_virgin_state (09): same ordering as the uninstall (binary via helper).
_vg_body=$(awk '/^check_virgin_state\(\) \{/{f=1; next} f && /^}/{f=0} f' "$INSTALL_SH")
if printf '%s' "$_vg_body" | grep -q '_cf_remove_owned_binary'; then ok "Q4-2g check_virgin_state removes the binary only via the locked helper";
else bad "Q4-2g check_virgin_state does not use the locked owned-binary helper"; fi

# ================= Q4-3: lock + clear honour the state-dir safety checks =================
printf 'ORIGINAL-CONTENT' > "$TMP/victim.txt"
rm -f "$TMP/ddr/.abox-cloudflared.lock"
ln -sf "$TMP/victim.txt" "$TMP/ddr/.abox-cloudflared.lock"
( _cf_lock_acquire; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
_victim=$(cat "$TMP/victim.txt" 2>/dev/null)
if [[ "$_rc" == 1 && "$_victim" == "ORIGINAL-CONTENT" ]]; then ok "Q4-3a lock acquire refuses a symlinked lock leaf, victim intact";
else bad "Q4-3a lock acquire with symlinked leaf: rc=$_rc victim=[$_victim]"; fi
( _cf_lock_release ) 2>/dev/null || true
rm -f "$TMP/ddr/.abox-cloudflared.lock"
mkdir -p "$TMP/realdir"; printf '%s\n' '2026.11.2' > "$TMP/realdir/.abox-cloudflared-version"
ln -sfn "$TMP/realdir" "$TMP/linkdir"
export ABOX_CF_VERSION_FILE="$TMP/linkdir/.abox-cloudflared-version"
( _cf_target_clear; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 1 && -e "$TMP/realdir/.abox-cloudflared-version" ]]; then ok "Q4-3b clear refuses a symlinked state dir, target intact";
else bad "Q4-3b clear through symlinked dir: rc=$_rc file=$([ -e "$TMP/realdir/.abox-cloudflared-version" ] && echo present || echo gone)"; fi
export ABOX_CF_VERSION_FILE="$TMP/ddr/.abox-cloudflared-version"
ln -sfn "$TMP/realdir" "$TMP/linkddr"
export ABOX_CF_VERSION_FILE="$TMP/linkddr/.abox-cloudflared-version"
( _cf_lock_acquire; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
( _cf_lock_release ) 2>/dev/null || true
export ABOX_CF_VERSION_FILE="$TMP/ddr/.abox-cloudflared-version"
if [[ "$_rc" == 1 ]]; then ok "Q4-3c lock acquire refuses a symlinked state dir";
else bad "Q4-3c lock acquire with symlinked state dir: rc=$_rc"; fi

# ================= Q4-4: register authenticates before executing =================
: > "$TMP/exec.log"
make_exec_log_bin "$ABOX_CF_BIN" '2026.11.2' "$TMP/exec.log"
rm -f "$ABOX_CF_VERSION_FILE"
( argo_register_cloudflared ) >/dev/null 2>&1; _rc=$?
if [[ "$_rc" != 0 && ! -s "$TMP/exec.log" && ! -e "$ABOX_CF_VERSION_FILE" ]]; then ok "Q4-4a register refuses an unauthenticated binary WITHOUT executing it";
else bad "Q4-4a register with bad digest: rc=$_rc executed=$([ -s "$TMP/exec.log" ] && echo yes || echo no) target=$([ -e "$ABOX_CF_VERSION_FILE" ] && echo present || echo absent)"; fi
# success path: the fixture binary's real digest is the trusted one.
_fake_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_fake_sha"
: > "$TMP/exec.log"
( argo_register_cloudflared ) >/dev/null 2>&1; _rc=$?
if [[ "$_rc" == 0 && "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.11.2' ]]; then ok "Q4-4b register of a digest-matching binary succeeds and records the target";
else bad "Q4-4b register of a digest-matching binary: rc=$_rc target=$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)"; fi
# digest matches 2026.11.2 but --version lies (reports 2026.10.2):
# register NEVER executes the candidate -- the version comes from the
# digest table alone, so it succeeds and the exec log stays empty.
rm -f "$ABOX_CF_VERSION_FILE"
make_exec_log_bin "$ABOX_CF_BIN" '2026.10.2' "$TMP/exec.log"
_fake_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_fake_sha"
: > "$TMP/exec.log"
( argo_register_cloudflared ) >/dev/null 2>&1; _rc=$?
if [[ "$_rc" == 0 && "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.11.2' && ! -s "$TMP/exec.log" ]]; then ok "Q4-4c register of a digest-matching binary succeeds WITHOUT executing it, even when --version lies";
else bad "Q4-4c lying-binary register: rc=$_rc target=$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null) executed=$([ -s "$TMP/exec.log" ] && echo yes || echo no)"; fi
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'

# ================= Q4-5: downgrade guards fail closed =================
# Full downgrade repro (VERDICT q4c method): pin digest overridden to the
# fixture's real sha; guard logic untouched. Installed 2026.11.2, pin
# 2026.10.2, comparator fails -> install must refuse, binary untouched.
make_fake_bin "$TMP/fixture-2026.10.2" '2026.10.2'
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_OWNED_FILE"
_pin_fixture_sha=$(command sha256sum "$TMP/fixture-2026.10.2" | awk '{print $1}')
export CLOUDFLARED_SHA256_AMD64="$_pin_fixture_sha"
# B-4 arbitration: install/upa never execute the installed binary --
# they identify it by digest. For the comparator to be reached at
# all, the installed 2026.11.2 binary must be IDENTIFIABLE: its real
# digest is registered as the trusted 2026.11.2 digest (the Q4-4b
# pattern). An unidentified binary is replaced, not compared -- that
# is Q4-5d's case, not this one.
_installed_112_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_installed_112_sha"
export _CF_STUB_SERVE="$TMP/fixture-2026.10.2" _CF_STUB_SHA='' _CF_SHA_MODE='real'
export CMP_FAIL=1
: > "$CURL_LOG"; : > "$MSG_LOG"
( install_cloudflared ) >/dev/null 2>&1; _rc=$?
_newver=$("$ABOX_CF_BIN" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
if [[ "$_rc" != 0 && "$_newver" == "2026.11.2" ]]; then ok "Q4-5a comparator failure refuses the install, newer binary intact";
else bad "Q4-5a comparator failure: rc=$_rc installed=$_newver (downgrade to 2026.10.2 must not happen)"; fi
if grep -q 'download/' "$CURL_LOG"; then bad "Q4-5b comparator failure still downloaded (guard passed)"; else ok "Q4-5b comparator failure downloads nothing"; fi
unset CMP_FAIL
# upa comparator failure: installed 2026.11.2 (identifiable via the
# Q4-5a override above), latest stub 2026.10.2.
export _CF_STUB_LATEST='2026.10.2' CMP_FAIL=1
: > "$CURL_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
_newver=$("$ABOX_CF_BIN" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
if [[ "$_rc" != 0 && "$_newver" == "2026.11.2" ]]; then ok "Q4-5c upa comparator failure refuses, newer binary intact";
else bad "Q4-5c upa comparator failure: rc=$_rc installed=$_newver"; fi
unset CMP_FAIL
export _CF_STUB_LATEST='2026.11.2'
# B-4 arbitration: Q4-5's refusal for an unparsable binary is
# SUPERSEDED. install/upa never execute the installed binary, so
# "old release" and "unparsable" are indistinguishable without
# execution -- an unidentified binary is replaced with verified
# bytes, loudly (cf_installed_unverified_replace), once the download
# verifies. The pin digest is still the 2026.10.2 fixture's real sha
# and _CF_STUB_SERVE still supplies it (both set in Q4-5a above), so
# the replacement bytes are the verified fixture.
make_exec_log_bin "$ABOX_CF_BIN" 'unparsable' "$TMP/exec-5d.log"
_hash_before=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
: > "$MSG_LOG"; : > "$TMP/exec-5d.log"
# FU2-Q3-1: check the log initialisation result -- the prebuilt log
# must still be a regular file and empty (a symlink to /dev/null, or
# a path in a missing directory, used to satisfy `[[ ! -s log ]]`
# while the mock never logged anything).
if [[ -f "$TMP/exec-5d.log" && ! -s "$TMP/exec-5d.log" ]]; then :; else bad "Q4-5d exec-log init failed (log is not a regular empty file)"; fi
# FU2-Q3-2: YELLOW must be non-empty before it is used as evidence
# for the message level (an empty YELLOW matches every line).
if [[ -n "$YELLOW" ]]; then :; else bad "Q4-5d YELLOW is empty; the message level cannot be verified"; fi
( ABOX_LANG='en'; install_cloudflared ) >/dev/null 2>&1; _rc=$?
_hash_after=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
# FU-Q3-3: the unverified binary must never have been executed (its
# exec log must stay empty). FU-Q3-4: the warning must be the YELLOW
# cf_installed_unverified_replace message (key + level), not just any
# line containing the phrase.
# FU2-Q3-2: the key and the level must belong to ONE record -- the
# old check joined the key from one message with the yellow phrase
# from another. The TPRINTF|key line is written while the msg
# argument is expanded, so it immediately precedes its own MSG line;
# the check below requires that adjacency, with YELLOW and the phrase
# on the same MSG line. FU2-Q3-1: a mock write failure is an
# independent fixture error (mock-errors.log must stay empty), not
# something the product rc can stand in for.
if [[ "$_rc" == 0 && "$_hash_after" == "$_pin_fixture_sha" ]] && [[ ! -s "$TMP/mock-errors.log" ]] && awk -v y="$YELLOW" '
    /^TPRINTF\|cf_installed_unverified_replace$/ { want=1; next }
    want == 1 && /^MSG\|/ && index($0, y) && index($0, "could not be authenticated") { found=1 }
    { want=0 }
    END { exit !found }' "$MSG_LOG" && [[ ! -s "$TMP/exec-5d.log" ]]; then ok "Q4-5d unidentified installed binary is replaced with verified bytes (rc 0), warned by the YELLOW cf_installed_unverified_replace message (key and level on one record), and never executed";
else bad "Q4-5d unidentified installed binary: rc=$_rc replaced=$([ "$_hash_after" == "$_pin_fixture_sha" ] && echo yes || echo no) warned-key=$(grep -q 'TPRINTF|cf_installed_unverified_replace' "$MSG_LOG" && echo yes || echo no) warned-yellow-one-record=$(awk -v y="$YELLOW" '/^TPRINTF\|cf_installed_unverified_replace$/ { want=1; next } want == 1 && /^MSG\|/ && index($0, y) && index($0, "could not be authenticated") { found=1 } { want=0 } END { exit !found }' "$MSG_LOG" && echo yes || echo no) executed=$([ -s "$TMP/exec-5d.log" ] && echo yes || echo no) mock-errors=$([ -s "$TMP/mock-errors.log" ] && echo yes || echo no)"; fi
# Negative: with no verifiable download available the replacement
# cannot happen -- the install must fail and leave the binary alone.
make_exec_log_bin "$ABOX_CF_BIN" 'unparsable' "$TMP/exec-5d2.log"
_hash_before=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
export _CF_STUB_SERVE=''
: > "$MSG_LOG"; : > "$CURL_LOG"; : > "$TMP/exec-5d2.log"
# FU2-Q3-1: same log-init check as 5d (regular empty file).
if [[ -f "$TMP/exec-5d2.log" && ! -s "$TMP/exec-5d2.log" ]]; then :; else bad "Q4-5d2 exec-log init failed (log is not a regular empty file)"; fi
( ABOX_LANG='en'; install_cloudflared ) >/dev/null 2>&1; _rc=$?
_hash_after=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
# FU-Q3-3/FU-Q3-4: the refusal must come AFTER a real download
# attempt at the expected release URL (a lock failure with zero
# download attempts used to satisfy the same rc/hash assertions),
# and the unverified binary must never have been executed.
# FU2-Q3-1: a mock write failure is an independent fixture error.
if [[ "$_rc" != 0 && "$_hash_before" == "$_hash_after" ]] && grep -q 'releases/download/2026.10.2/cloudflared-linux-amd64' "$CURL_LOG" && [[ ! -s "$TMP/exec-5d2.log" ]] && [[ ! -s "$TMP/mock-errors.log" ]]; then ok "Q4-5d2 unidentified binary with no verifiable download is refused after a download attempt at the expected URL, binary untouched, never executed";
else bad "Q4-5d2 unidentified binary, no download: rc=$_rc hash-changed=$([ "$_hash_before" == "$_hash_after" ] && echo no || echo yes) download-attempted=$(grep -q 'releases/download/2026.10.2/cloudflared-linux-amd64' "$CURL_LOG" && echo yes || echo no) executed=$([ -s "$TMP/exec-5d2.log" ] && echo yes || echo no) mock-errors=$([ -s "$TMP/mock-errors.log" ] && echo yes || echo no)"; fi
export CLOUDFLARED_SHA256_AMD64='35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005'
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
export _CF_STUB_SERVE=''

# ================= Q4-6: restart loop tries every unit; upa retry restarts =================
printf '# Managed by A-Box\n' > "$TMP/units/argo-vmess"
printf '# Managed by A-Box\n' > "$TMP/units/argo-vless"
export CF_ACTIVE='argo-vmess argo-vless' _CF_FAIL_RESTART='argo-vmess'
: > "$RESTART_LOG"
( _cf_restart_managed_units; echo $? > "$TMP/rc" )
_rc=$(cat "$TMP/rc")
if grep -q "restart argo-vless" "$RESTART_LOG" && [[ "$_rc" == 1 ]]; then ok "Q4-6a first restart failure does not block the second unit (rc 1)";
else bad "Q4-6a restart loop: rc=$_rc log=$(tr '\n' ';' < "$RESTART_LOG")"; fi
# upa retry (round 3): a fresh upa whose vmess restart fails RECORDS
# the pending restart; the retry at latest restarts ONLY the pending
# unit; a further upa with nothing pending restarts nothing.
make_fake_bin "$ABOX_CF_BIN" '2026.10.2'
make_fake_bin "$TMP/fixture-2026.11.2" '2026.11.2'
rm -f "$ABOX_CF_VERSION_FILE" "$(_cf_restart_pending_path)"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='argo-vmess' _CF_STUB_SERVE="$TMP/fixture-2026.11.2"
# B-4 arbitration: the 'fake' sha mode is GONE here. It made every
# file hash to the same value, so the installed 2026.10.2 fixture was
# misidentified as 2026.11.2 and upa took the already-current branch
# (no upgrade, no restarts) -- the 6b/6b2 failures were a fixture
# artifact, not a product defect. Real digests + dual overrides make
# the upgrade path genuinely run: the pin digest is the installed
# fixture's real sha, the 2026.11.2 override is the staged fixture's
# real sha.
_installed_102_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
_staged_112_sha=$(command sha256sum "$TMP/fixture-2026.11.2" | awk '{print $1}')
export CLOUDFLARED_SHA256_AMD64="$_installed_102_sha"
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_staged_112_sha"
export _CF_SHA_MODE='real'
: > "$RESTART_LOG"; : > "$MSG_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
if [[ "$_rc" == 0 ]] && grep -q "restart argo-vmess" "$RESTART_LOG" && grep -q "restart argo-vless" "$RESTART_LOG" && [[ "$(cat "$(_cf_restart_pending_path)" 2>/dev/null)" == 'argo-vmess' ]]; then ok "Q4-6b fresh upa records the failed vmess restart as pending";
else bad "Q4-6b fresh upa with failing restart: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") pending=[$(cat "$(_cf_restart_pending_path)" 2>/dev/null)]"; fi
export _CF_FAIL_RESTART=''
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
if [[ "$_rc" == 0 ]] && grep -q "restart argo-vmess" "$RESTART_LOG" && ! grep -q "restart argo-vless" "$RESTART_LOG" && [[ ! -e "$(_cf_restart_pending_path)" ]]; then ok "Q4-6b2 upa retry restarts ONLY the pending unit and clears the record";
else bad "Q4-6b2 upa retry: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") pending=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo cleared)"; fi
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real' _CF_STUB_SERVE=''
# Restore the dummy digests the later fake-sha tests rely on (their
# fake value 56f133... must equal the trusted 2026.11.2 digest).
export CLOUDFLARED_SHA256_AMD64='35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005'
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
if [[ "$_rc" == 0 && ! -s "$RESTART_LOG" ]]; then ok "Q4-6b3 upa with nothing pending restarts nothing";
else bad "Q4-6b3 upa with nothing pending: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG")"; fi
export _CF_FAIL_RESTART=''

# ================= Q4-7: unit-dir override keeps the .service suffix =================
rm -rf "$TMP/units2"; mkdir -p "$TMP/units2"
printf '# Managed by A-Box\n' > "$TMP/units2/argo-vmess.service"
printf '# Managed by A-Box\n' > "$TMP/units2/argo-vless.service"
export ABOX_CF_UNIT_DIR="$TMP/units2"
: > "$RESTART_LOG"
( _cf_restart_managed_units; echo $? > "$TMP/rc" )
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 0 ]] && grep -q "restart argo-vmess" "$RESTART_LOG" && grep -q "restart argo-vless" "$RESTART_LOG"; then ok "Q4-7a override dir with real .service files restarts both units";
else bad "Q4-7a override dir with .service files: rc=$_rc log=$(tr '\n' ';' < "$RESTART_LOG")"; fi
export ABOX_CF_UNIT_DIR="$TMP/units"
: > "$RESTART_LOG"
( _cf_restart_managed_units; echo $? > "$TMP/rc" )
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 0 ]] && grep -q "restart argo-vmess" "$RESTART_LOG"; then ok "Q4-7b suffixless unit files in the override dir still work";
else bad "Q4-7b suffixless override dir: rc=$_rc log=$(tr '\n' ';' < "$RESTART_LOG")"; fi
# Q4-7c: when BOTH a bare name and a .service file exist, the real
# systemd unit wins; a bare entry must never shadow it in production.
printf '# Managed by A-Box\n' > "$TMP/units2/argo-vmess"
export ABOX_CF_UNIT_DIR="$TMP/units2"
if [[ "$(_cf_unit_path argo-vmess)" == "$TMP/units2/argo-vmess.service" ]]; then ok "Q4-7c .service file wins over a bare name in the override dir";
else bad "Q4-7c unit path with both present: [$(_cf_unit_path argo-vmess)]"; fi
rm -f "$TMP/units2/argo-vmess"
export ABOX_CF_UNIT_DIR="$TMP/units"

# ================= Q4-9: strict reader validates file bytes =================
printf '2026.11.2\0\n' > "$ABOX_CF_VERSION_FILE"
_v=$( ( _cf_read_target 2>/dev/null ); echo "rc=$?" )
if [[ "$_v" == 'rc=2' ]]; then ok "Q4-9a NUL-containing version file is rejected (rc 2)";
else bad "Q4-9a NUL-containing version file: out=[$_v] (must be rc 2)"; fi
printf '2026.11.2\x01\n' > "$ABOX_CF_VERSION_FILE"
_v=$( ( _cf_read_target 2>/dev/null ); echo "rc=$?" )
if [[ "$_v" == 'rc=2' ]]; then ok "Q4-9b control-byte version file is rejected (rc 2)";
else bad "Q4-9b control-byte version file: out=[$_v] (must be rc 2)"; fi
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
_v=$(_cf_read_target 2>/dev/null); _rc=$?
if [[ "$_rc" == 0 && "$_v" == '2026.11.2' ]]; then ok "Q4-9c clean version file still reads";
else bad "Q4-9c clean version file: rc=$_rc v=[$_v]"; fi
# An oversized record is refused before it is read (bounded snapshot).
head -c 2000 /dev/zero | tr '\0' '9' > "$ABOX_CF_VERSION_FILE"
_v=$( ( _cf_read_target 2>/dev/null ); echo "rc=$?" )
if [[ "$_v" == 'rc=2' ]]; then ok "Q4-9d oversized version file is rejected (rc 2)";
else bad "Q4-9d oversized version file: out=[$_v] (must be rc 2)"; fi
# A clean version without a trailing newline still reads.
printf '%s' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
_v=$(_cf_read_target 2>/dev/null); _rc=$?
if [[ "$_rc" == 0 && "$_v" == '2026.11.2' ]]; then ok "Q4-9e clean version file without trailing newline still reads";
else bad "Q4-9e no-newline version file: rc=$_rc v=[$_v]"; fi
rm -f "$ABOX_CF_VERSION_FILE"

# ================= Q4-10: an empty digest never equals anything =================
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='' _CF_SHA_MODE='fail'
( _cf_register_current "2026.11.2" "amd64"; echo $? > "$TMP/rc" ) >/dev/null 2>&1
_rc=$(cat "$TMP/rc")
export _CF_SHA_MODE='real'
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
if [[ "$_rc" != 0 && ! -e "$ABOX_CF_VERSION_FILE" ]]; then ok "Q4-10 empty trusted digest + failing sha256sum refuses, no target written";
else bad "Q4-10 empty digest + failing sha: rc=$_rc target=$([ -e "$ABOX_CF_VERSION_FILE" ] && echo present || echo absent)"; fi

# ================= Q4-11: failed deploy clears the rebuild wizard defaults =================
# deploy_xray stubs: everything up to the failure point is stubbed; the
# loader itself is real. Failure at the snapshot, then at the transaction.
# IPT/IPT6 are script-load globals in the real install.sh (deploy_singbox
# probes them before init_system_environment runs).
IPT='/sbin/iptables'; IPT6='/sbin/ip6tables'
xray_latest_legacy_retire() { return 0; }
init_system_environment() { return 0; }
load_optional_abox_env_or_die() { return 0; }
light_preflight_check() { return 0; }
residue_takeover_plan() { return 0; }
assert_no_foreign_core_conflicts() { return 0; }
confirm_deployment_replacement() { _XRAY_ALL_XHTTP_REMOVAL_CONFIRMED=1; return 0; }
load_abox_env() { VLESS_PORT='41111'; HY2_BASE_PORT='42222'; SS_PORT='43333'; return 0; }
standalone_preserve_snapshot() { [[ "${_Q411_FAIL_AT:-}" == 'snapshot' ]] && return 1; return 0; }
begin_deployment_transaction() { [[ "${_Q411_FAIL_AT:-}" == 'tx' ]] && return 1; return 0; }
deployment_transaction_rollback() { return 0; }
residue_takeover_clear() { [[ "${_Q411_FAIL_AT:-}" == 'residue' ]] && return 1; return 0; }
export ABOX_ENV="$TMP/fake.env"
export _Q411_FAIL_AT='snapshot'
# The deploy runs in a subshell (die() exits); observe the leaked vars
# from INSIDE that subshell, since the parent never sees them.
( unset ABOX_REBUILD_VLESS_PORT ABOX_REBUILD_HY2_BASE_PORT ABOX_REBUILD_SS_PORT
  deploy_xray ALL >/dev/null 2>&1
  printf 'rc=%s VLESS=%s HY2=%s SS=%s\n' "$?" "${ABOX_REBUILD_VLESS_PORT-unset}" "${ABOX_REBUILD_HY2_BASE_PORT-unset}" "${ABOX_REBUILD_SS_PORT-unset}" > "$TMP/q411a.out" )
_q411a=$(cat "$TMP/q411a.out")
if [[ "$_q411a" == 'rc=1 VLESS=unset HY2=unset SS=unset' ]]; then ok "Q4-11a snapshot failure clears the rebuild wizard defaults";
else bad "Q4-11a snapshot failure: [$_q411a]"; fi
export _Q411_FAIL_AT='tx'
( unset ABOX_REBUILD_VLESS_PORT ABOX_REBUILD_HY2_BASE_PORT ABOX_REBUILD_SS_PORT
  deploy_xray ALL >/dev/null 2>&1
  printf 'rc=%s VLESS=%s HY2=%s SS=%s\n' "$?" "${ABOX_REBUILD_VLESS_PORT-unset}" "${ABOX_REBUILD_HY2_BASE_PORT-unset}" "${ABOX_REBUILD_SS_PORT-unset}" > "$TMP/q411b.out" )
_q411b=$(cat "$TMP/q411b.out")
if [[ "$_q411b" == 'rc=1 VLESS=unset HY2=unset SS=unset' ]]; then ok "Q4-11b transaction failure clears the rebuild wizard defaults";
else bad "Q4-11b transaction failure: [$_q411b]"; fi
export _Q411_FAIL_AT='residue'
( unset ABOX_REBUILD_VLESS_PORT ABOX_REBUILD_HY2_BASE_PORT ABOX_REBUILD_SS_PORT
  deploy_xray ALL >/dev/null 2>&1
  printf 'rc=%s VLESS=%s HY2=%s SS=%s\n' "$?" "${ABOX_REBUILD_VLESS_PORT-unset}" "${ABOX_REBUILD_HY2_BASE_PORT-unset}" "${ABOX_REBUILD_SS_PORT-unset}" > "$TMP/q411c.out" )
_q411c=$(cat "$TMP/q411c.out")
if [[ "$_q411c" == 'rc=1 VLESS=unset HY2=unset SS=unset' ]]; then ok "Q4-11c takeover-clear failure clears the rebuild wizard defaults";
else bad "Q4-11c takeover-clear failure: [$_q411c]"; fi
# Q4-11 sing-box: the loader runs only AFTER snapshot/transaction/
# takeover-clear, so those three failure exits must leave the wizard
# defaults unset even in the confirmed-rebuild branch. Static order
# first, then dynamic with the rebuild branch forced on.
_sb_body=$(awk '/^deploy_singbox\(\) \{/{f=1; next} f && /^}/{f=0} f' "$INSTALL_SH")
_sb_snap=$(printf '%s' "$_sb_body" | grep -n 'standalone_preserve_snapshot' | head -1 | cut -d: -f1)
_sb_tx=$(printf '%s' "$_sb_body" | grep -n 'begin_deployment_transaction' | head -1 | cut -d: -f1)
_sb_res=$(printf '%s' "$_sb_body" | grep -n 'residue_takeover_clear' | head -1 | cut -d: -f1)
_sb_load=$(printf '%s' "$_sb_body" | grep -n '_f3_load_rebuild_wizard_defaults' | head -1 | cut -d: -f1)
if [[ -n "$_sb_snap" && -n "$_sb_tx" && -n "$_sb_res" && -n "$_sb_load" && "$_sb_snap" -lt "$_sb_load" && "$_sb_tx" -lt "$_sb_load" && "$_sb_res" -lt "$_sb_load" ]]; then ok "Q4-11d sing-box loader (line $_sb_load) runs after snapshot ($_sb_snap), transaction ($_sb_tx) and takeover-clear ($_sb_res)";
else bad "Q4-11d sing-box loader order: snap=${_sb_snap:-none} tx=${_sb_tx:-none} res=${_sb_res:-none} load=${_sb_load:-none}"; fi
detect_singbox_orphan_state() { printf 'orphan-verdict: rebuild-offerable\n'; return 0; }
singbox_orphan_rebuild_prompt() { return 0; }
_f3_preserve_rollback_bundle() { return 0; }
for _fail_at in snapshot tx residue; do
    export _Q411_FAIL_AT="$_fail_at"
    ( unset ABOX_REBUILD_VLESS_PORT ABOX_REBUILD_XHTTP_PORT ABOX_REBUILD_HY2_BASE_PORT ABOX_REBUILD_SS_PORT ABOX_REBUILD_SNI_ONCE
      deploy_singbox ALL >/dev/null 2>&1
      printf 'rc=%s VLESS=%s XHTTP=%s HY2=%s SS=%s SNI=%s\n' "$?" "${ABOX_REBUILD_VLESS_PORT-unset}" "${ABOX_REBUILD_XHTTP_PORT-unset}" "${ABOX_REBUILD_HY2_BASE_PORT-unset}" "${ABOX_REBUILD_SS_PORT-unset}" "${ABOX_REBUILD_SNI_ONCE-unset}" > "$TMP/q411sb.out" )
    _q411sb=$(cat "$TMP/q411sb.out")
    if [[ "$_q411sb" == 'rc=1 VLESS=unset XHTTP=unset HY2=unset SS=unset SNI=unset' ]]; then ok "Q4-11e sing-box $_fail_at failure leaves the rebuild wizard defaults unset";
    else bad "Q4-11e sing-box $_fail_at failure: [$_q411sb]"; fi
done

# ================= Round-2 (GPT review) additions =================
# rm stub: fail removals of paths listed in _RM_FAIL_PATHS (space-separated).
rm() {
    local _a
    for _a in "$@"; do
        if [[ -n "${_RM_FAIL_PATHS:-}" && " ${_RM_FAIL_PATHS} " == *" $_a "* ]]; then return 1; fi
    done
    command rm "$@"
}
# Q4-2r1: a MALFORMED target must survive (raw bytes) when the binary
# removal fails -- the old code remembered only a parsed version, so a
# malformed target was deleted and never restored.
printf '%s\n' 'not-a-version' > "$ABOX_CF_VERSION_FILE"
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
touch "$ABOX_CF_OWNED_FILE"
export _RM_FAIL_PATHS="$ABOX_CF_BIN"
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
export _RM_FAIL_PATHS=''
if [[ "$_rc" == 1 && -x "$ABOX_CF_BIN" && "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == 'not-a-version' ]]; then ok "Q4-2r1 malformed target is preserved byte-for-byte when binary removal fails";
else bad "Q4-2r1 malformed target after failed binary removal: rc=$_rc bin=$([ -x "$ABOX_CF_BIN" ] && echo present || echo gone) target=[$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)]"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_BIN" "$ABOX_CF_OWNED_FILE"
# Q4-2r2: valid target + failed binary removal restores the target.
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
touch "$ABOX_CF_OWNED_FILE"
export _RM_FAIL_PATHS="$ABOX_CF_BIN"
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
export _RM_FAIL_PATHS=''
if [[ "$_rc" == 1 && -x "$ABOX_CF_BIN" && "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.11.2' ]]; then ok "Q4-2r2 valid target is restored when binary removal fails";
else bad "Q4-2r2 valid target after failed binary removal: rc=$_rc target=[$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)]"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_BIN" "$ABOX_CF_OWNED_FILE"
# Q4-2r3: a failed marker removal is an incomplete removal, not success.
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
touch "$ABOX_CF_OWNED_FILE"
export _RM_FAIL_PATHS="$ABOX_CF_OWNED_FILE"
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
export _RM_FAIL_PATHS=''
if [[ "$_rc" == 1 && ! -e "$ABOX_CF_BIN" && ! -e "$ABOX_CF_VERSION_FILE" && -e "$ABOX_CF_OWNED_FILE" ]]; then ok "Q4-2r3 marker removal failure reports incomplete (rc 1), binary+target gone, marker kept";
else bad "Q4-2r3 marker removal failure: rc=$_rc bin=$([ -e "$ABOX_CF_BIN" ] && echo present || echo gone) target=$([ -e "$ABOX_CF_VERSION_FILE" ] && echo present || echo gone) marker=$([ -e "$ABOX_CF_OWNED_FILE" ] && echo present || echo gone)"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_BIN" "$ABOX_CF_OWNED_FILE"
# Q4-2r4: a SYMLINKED target is refused before any copy/clear -- the
# helper fails with the symlink and the binary both intact.
ln -s "$TMP/victim-target" "$ABOX_CF_VERSION_FILE"
printf '%s\n' '2026.11.2' > "$TMP/victim-target"
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
touch "$ABOX_CF_OWNED_FILE"
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 1 && -L "$ABOX_CF_VERSION_FILE" && -x "$ABOX_CF_BIN" ]]; then ok "Q4-2r4 symlinked target is refused before copy/clear, symlink and binary intact";
else bad "Q4-2r4 symlinked target: rc=$_rc link=$([ -L "$ABOX_CF_VERSION_FILE" ] && echo present || echo gone) bin=$([ -x "$ABOX_CF_BIN" ] && echo present || echo gone)"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$TMP/victim-target" "$ABOX_CF_BIN" "$ABOX_CF_OWNED_FILE"
# Q4-2r5: a FIFO target must not block the backup -- _cf_target_backup
# refuses non-regular sources before copying. Run in a child bash
# under timeout so a blocking copy cannot hang the fixture; the
# backup takes no lock, so even a stray copy cannot poison later
# tests (the earlier in-process form left an orphaned cp holding the
# lock fd and invalidated every later lock-taking check).
mkfifo "$ABOX_CF_VERSION_FILE"
cat > "$TMP/fifo-driver.sh" <<'EOF'
source "$1"
source "$2"
# cf.sh resets ABOX_CF_VERSION_FILE at source time; restore the
# fixture's path afterwards (the same reason the main fixture sets
# it only after sourcing cf.sh).
export ABOX_CF_VERSION_FILE="$4"
if _cf_target_backup > "$3" 2>/dev/null; then echo "rc=0" >> "$3"; else echo "rc=1" >> "$3"; fi
EOF
: > "$TMP/fifo.out"
timeout 10 bash "$TMP/fifo-driver.sh" "$TMP/cf.sh" "$TMP/i18n.sh" "$TMP/fifo.out" "$ABOX_CF_VERSION_FILE" </dev/null >/dev/null 2>&1; _fifo_rc=$?
_fifo_out=$(cat "$TMP/fifo.out" 2>/dev/null)
if [[ "$_fifo_rc" == 124 ]]; then bad "Q4-2r5 FIFO target BLOCKED the backup (timeout 10s)";
elif [[ "$_fifo_out" == 'rc=1' && -p "$ABOX_CF_VERSION_FILE" ]]; then ok "Q4-2r5 FIFO target is refused fast, FIFO intact";
else bad "Q4-2r5 FIFO target: timeout_rc=$_fifo_rc out=[$_fifo_out] fifo=$([ -p "$ABOX_CF_VERSION_FILE" ] && echo present || echo gone)"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$TMP/fifo-driver.sh" "$TMP/fifo.out"
# Q4-2r6: a ZERO-LENGTH (empty) target is restored byte-for-byte when
# the binary removal fails -- the atomic commit must accept an empty
# source.
: > "$ABOX_CF_VERSION_FILE"
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
touch "$ABOX_CF_OWNED_FILE"
export _RM_FAIL_PATHS="$ABOX_CF_BIN"
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
export _RM_FAIL_PATHS=''
if [[ "$_rc" == 1 && -x "$ABOX_CF_BIN" && -e "$ABOX_CF_VERSION_FILE" && ! -s "$ABOX_CF_VERSION_FILE" ]]; then ok "Q4-2r6 empty target is restored as an empty file when binary removal fails";
else bad "Q4-2r6 empty target after failed binary removal: rc=$_rc bin=$([ -x "$ABOX_CF_BIN" ] && echo present || echo gone) target=$([ -e "$ABOX_CF_VERSION_FILE" ] && echo present || echo gone) size=$([ -e "$ABOX_CF_VERSION_FILE" ] && wc -c < "$ABOX_CF_VERSION_FILE" || echo none)"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_BIN" "$ABOX_CF_OWNED_FILE"
# B-4 arbitration: the OLD scenario (identified by an executed
# --version, digest mismatch in the gate) is unreachable under digest
# identification -- a binary whose digest mismatches is never
# identified as current in the first place. The reachable form is a
# TOCTOU: the bytes change between identification and the gate. The
# stateful 'swap-after' stub returns the trusted digest on the FIRST
# hash of the installed binary (identification succeeds, the
# already-current branch is entered) and a different digest
# afterwards, so the gate sees the mismatch and must fail visibly
# (rc 1), not report "current" success. A pending restart must exist
# for the gate to be reached.
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
printf '%s\n' 'argo-vmess' > "$(_cf_restart_pending_path)"
_installed_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
_staged102_sha=$(command sha256sum "$TMP/fixture-2026.10.2" | awk '{print $1}')
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_installed_sha"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='' _CF_SHA_MODE='swap-after' _CF_SHA_VALUE="$_installed_sha" _CF_SHA_VALUE2="$_staged102_sha"
rm -f "$TMP/sha-count"; export _CF_SHA_COUNT="$TMP/sha-count"
: > "$RESTART_LOG"; : > "$MSG_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
_count_after=$(cat "$TMP/sha-count" 2>/dev/null || echo 0)
export _CF_SHA_MODE='real' _CF_SHA_COUNT='' _CF_SHA_VALUE='' _CF_SHA_VALUE2=''
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
# FU-Q3-2: the second digest is what 6r1 is FOR: it must be a
# well-formed hex digest and DIFFERENT from the first one (an all-
# zeros VALUE2, or a counter that never advanced, both used to pass
# 6r1 as a "mismatch"). The count file must show at least two hashes
# of the installed binary during the run.
if [[ "$_rc" == 1 && ! -s "$RESTART_LOG" ]] && grep -q 'does not match its trusted digest' "$MSG_LOG" && [[ "$(cat "$(_cf_restart_pending_path)" 2>/dev/null)" == 'argo-vmess' ]] && [[ "$_staged102_sha" =~ ^[0-9a-f]{64}$ && "$_staged102_sha" != "$_installed_sha" ]] && (( _count_after >= 2 )); then ok "Q4-6r1 upa retry with digest mismatch skips restarts, fails visibly (rc 1), and keeps the pending record (second digest well-formed and different, installed binary hashed $_count_after times)";
else bad "Q4-6r1 upa retry with digest mismatch: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") warned=$(grep -q 'does not match its trusted digest' "$MSG_LOG" && echo yes || echo no) pending=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo gone) second-well-formed=$([[ "$_staged102_sha" =~ ^[0-9a-f]{64}$ ]] && echo yes || echo no) second-differs=$([ "$_staged102_sha" != "$_installed_sha" ] && echo yes || echo no) hash-count=$_count_after"; fi
rm -f "$(_cf_restart_pending_path)"
# Q4-6r3: a pending restart for a version with NO trusted digest at
# all must also be refused (rc 1), not restarted on the version
# string alone.
# B-4 arbitration: the OLD scenario (refused IN the gate) is
# unreachable -- a version with no trusted digest can never be
# identified as current, so upa never reaches the gate for it. The
# reachable behaviour is the refusal at the digest LOOKUP: the
# unidentified binary is reported loudly, then the update dies for
# want of a trusted digest for the latest version
# (cf_no_trusted_sha), before any restart or target commit. The
# pending record and the target are both kept.
make_fake_bin "$ABOX_CF_BIN" '2026.12.0'
# FU-Q3-5: the initial target must be a value the product would
# actually have written (2026.12.0 is a real release and differs from
# the latest 2026.12.1); with the old 2026.12.1 start, a republish of
# 2026.12.1 by the product was indistinguishable from "nothing was
# written".
printf '%s\n' '2026.12.0' > "$ABOX_CF_VERSION_FILE"
printf '%s\n' 'argo-vmess' > "$(_cf_restart_pending_path)"
export _CF_STUB_LATEST='2026.12.1' _CF_SHA_MODE='real'
: > "$RESTART_LOG"; : > "$MSG_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
if [[ "$_rc" == 1 && ! -s "$RESTART_LOG" ]] && grep -q 'No trusted SHA-256 digest exists for version 2026.12.1' "$MSG_LOG" && grep -q 'could not be authenticated' "$MSG_LOG" && [[ "$(cat "$(_cf_restart_pending_path)" 2>/dev/null)" == 'argo-vmess' ]] && [[ "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.12.0' ]]; then ok "Q4-6r3 upa with no trusted digest for the latest version dies at the digest lookup (rc 1), no restarts, pending and target kept";
else bad "Q4-6r3 upa with no trusted digest: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") no-digest=$(grep -q 'No trusted SHA-256 digest exists for version 2026.12.1' "$MSG_LOG" && echo yes || echo no) warned=$(grep -q 'could not be authenticated' "$MSG_LOG" && echo yes || echo no) pending=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo gone) target=[$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)]"; fi
rm -f "$(_cf_restart_pending_path)"
export _CF_STUB_LATEST='2026.11.2'
# Q4-6r2: a unit that FAILED mid-restart stays restart-eligible on retry
# (active OR failed); a deliberately stopped unit is still never started.
printf '# Managed by A-Box\n' > "$TMP/units/argo-vmess"
printf '# Managed by A-Box\n' > "$TMP/units/argo-vless"
export ABOX_CF_UNIT_DIR="$TMP/units"
export CF_ACTIVE='argo-vless' _CF_STUB_FAILED='argo-vmess' _CF_FAIL_RESTART=''
: > "$RESTART_LOG"
( _cf_restart_managed_units; echo $? > "$TMP/rc" )
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 0 ]] && grep -q "restart argo-vmess" "$RESTART_LOG" && grep -q "restart argo-vless" "$RESTART_LOG"; then ok "Q4-6r2 failed unit stays restart-eligible, active unit restarts";
else bad "Q4-6r2 failed-unit eligibility: rc=$_rc log=$(tr '\n' ';' < "$RESTART_LOG")"; fi
export CF_ACTIVE='argo-vmess argo-vless' _CF_STUB_FAILED=''
# Q4-10r1: install with an EMPTY pin digest and a failing sha256sum must
# refuse BEFORE any staged execution or binary swap.
make_exec_log_bin "$TMP/fixture-2026.10.2" '2026.10.2' "$TMP/exec10.log"
rm -f "$ABOX_CF_BIN" "$ABOX_CF_VERSION_FILE" "$ABOX_CF_OWNED_FILE"
export CLOUDFLARED_SHA256_AMD64='' _CF_SHA_MODE='fail' _CF_STUB_SERVE="$TMP/fixture-2026.10.2"
: > "$TMP/exec10.log"; : > "$CURL_LOG"
( install_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real' _CF_STUB_SERVE=''
export CLOUDFLARED_SHA256_AMD64='35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005'
if [[ "$_rc" != 0 && ! -e "$ABOX_CF_BIN" && ! -s "$TMP/exec10.log" ]]; then ok "Q4-10r1 install with empty pin digest + failing sha refuses, staged binary never executed";
else bad "Q4-10r1 install empty digest + failing sha: rc=$_rc bin=$([ -e "$ABOX_CF_BIN" ] && echo present || echo absent) staged-executed=$([ -s "$TMP/exec10.log" ] && echo yes || echo no)"; fi
# Q4-10r2: upa with an EMPTY latest digest and a failing sha256sum must
# refuse BEFORE any staged execution or binary swap.
make_fake_bin "$ABOX_CF_BIN" '2026.10.2'
make_exec_log_bin "$TMP/fixture-2026.11.2" '2026.11.2' "$TMP/exec10b.log"
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_OWNED_FILE"
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='' _CF_SHA_MODE='fail' _CF_STUB_SERVE="$TMP/fixture-2026.11.2" _CF_STUB_LATEST='2026.11.2'
: > "$TMP/exec10b.log"; : > "$CURL_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
_newver=$("$ABOX_CF_BIN" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
export _CF_SHA_MODE='real' _CF_STUB_SERVE=''
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
if [[ "$_rc" != 0 && "$_newver" == "2026.10.2" && ! -s "$TMP/exec10b.log" ]]; then ok "Q4-10r2 upa with empty latest digest + failing sha refuses, staged binary never executed, old binary intact";
else bad "Q4-10r2 upa empty digest + failing sha: rc=$_rc installed=$_newver staged-executed=$([ -s "$TMP/exec10b.log" ] && echo yes || echo no)"; fi
# Q4-10r3: a VALID trusted digest plus a sha256sum that FAILS while
# still emitting the matching digest must refuse -- the hash
# command's own exit status is checked, not just the emitted string.
make_exec_log_bin "$TMP/fixture-2026.10.2" '2026.10.2' "$TMP/exec10c.log"
rm -f "$ABOX_CF_BIN" "$ABOX_CF_VERSION_FILE" "$ABOX_CF_OWNED_FILE"
export _CF_SHA_MODE='lie-rc1' _CF_SHA_VALUE='35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005' _CF_STUB_SERVE="$TMP/fixture-2026.10.2"
: > "$TMP/exec10c.log"; : > "$CURL_LOG"
( install_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real' _CF_STUB_SERVE=''
if [[ "$_rc" != 0 && ! -e "$ABOX_CF_BIN" && ! -s "$TMP/exec10c.log" ]]; then ok "Q4-10r3 install with a lying sha256sum (matching digest, rc 1) refuses, staged binary never executed";
else bad "Q4-10r3 install lying sha: rc=$_rc bin=$([ -e "$ABOX_CF_BIN" ] && echo present || echo absent) staged-executed=$([ -s "$TMP/exec10c.log" ] && echo yes || echo no)"; fi

# ================= Round-3 GPT (r3g) additions =================
# Each check asserts the round-4 fix for a GPT round-3 objection, so it
# FAILS on the round-3 build (the arbitration) and PASSES once fixed.
# Flag-gated wrappers (defined here, after all earlier checks ran):
# - install_file_atomically fails while _CF_FAIL_INSTALL_ATOMIC=1.
# - wc lies (prints 10) while _CF_WC_LIE=1: simulates the file having
#   grown between the size check and the later read/copy.
eval "$(declare -f install_file_atomically | sed '1s/^install_file_atomically/_install_file_atomically_real/')"
# Fail ONLY atomic publishes of the pending-restart record while the flag
# is set -- the target commit uses the same helper and must not fail.
# Counting failure (Q4-6r8b): fail only the Nth pending-record publish
# while _CF_FAIL_INSTALL_ATOMIC_AFTER is set, so the earlier saves run.
# The counter is a file: upa runs inside a subshell, so a shell
# variable would not survive across the calls the test must observe.
install_file_atomically() {
    if [[ -n "${_CF_FAIL_INSTALL_ATOMIC:-}" && "${2:-}" == *'.abox-cf-restart-pending' ]]; then return 1; fi
    if [[ -n "${_CF_FAIL_INSTALL_ATOMIC_AFTER:-}" && "${2:-}" == *'.abox-cf-restart-pending' ]]; then
        # FU-Q3-6: the contract is a SINGLE injected failure, so the
        # comparison is == (the old >= failed the 4th publish too,
        # had there been one). The counter is load-bearing, so a
        # missing or unreadable count path is an explicit FIXTURE
        # ERROR (stderr + rc 2), never a silent reset to "always the
        # first publish". Every pending publish attempt is recorded
        # in the shared event log for the 6r8b order assertion.
        if [[ -z "${_CF_INSTALL_COUNT:-}" ]]; then printf 'FIXTURE-ERROR: _CF_FAIL_INSTALL_ATOMIC_AFTER requires _CF_INSTALL_COUNT to be set\n' >&2; return 2; fi
        local _c=0
        if [[ -e "$_CF_INSTALL_COUNT" ]]; then
            _c=$(cat "$_CF_INSTALL_COUNT" 2>/dev/null) || { printf 'FIXTURE-ERROR: cannot read _CF_INSTALL_COUNT=%s\n' "$_CF_INSTALL_COUNT" >&2; return 2; }
            [[ "$_c" =~ ^[0-9]+$ ]] || { printf 'FIXTURE-ERROR: _CF_INSTALL_COUNT holds non-numeric content\n' >&2; return 2; }
        fi
        _c=$((_c + 1))
        printf '%s' "$_c" > "$_CF_INSTALL_COUNT" 2>/dev/null || { printf 'FIXTURE-ERROR: cannot write _CF_INSTALL_COUNT=%s\n' "$_CF_INSTALL_COUNT" >&2; return 2; }
        printf 'publish-pending %s\n' "$_c" >> "$TMP/cf-events.log"
        if (( _c == _CF_FAIL_INSTALL_ATOMIC_AFTER )); then return 1; fi
    fi
    _install_file_atomically_real "$@"
}
# FU-Q3-6: record the binary swap in the same event log, so 6r8b can
# assert publish-1 < swap < publish-2 < restart < publish-3.
eval "$(declare -f install_binary_atomically | sed '1s/^install_binary_atomically/_install_binary_atomically_real/')"
# FU2-Q3-4: log the swap only AFTER the real call succeeds, and pass
# its return code through -- the old wrapper logged at entry, so the
# log proved the call was attempted, not that the binary was swapped.
install_binary_atomically() { _install_binary_atomically_real "$@" || return $?; printf 'swap\n' >> "$TMP/cf-events.log"; }
wc() { if [[ -n "${_CF_WC_LIE:-}" ]]; then printf '10\n'; return 0; fi; command wc "$@"; }
# Q4-9f: an over-1-KiB but GRAMMATICALLY VALID version must be refused.
# The wc lie makes the size check observe a small file while od reads
# the real 2005-byte record -- exactly the grow-between-opens race.
{ head -c 2000 /dev/zero | tr '\0' '9'; printf '.1.1\n'; } > "$ABOX_CF_VERSION_FILE"
export _CF_WC_LIE=1
_v=$( ( _cf_read_target 2>/dev/null ); echo "rc=$?" )
export _CF_WC_LIE=''
if [[ "$_v" == 'rc=2' ]]; then ok "Q4-9f oversized-but-valid version is refused (rc 2) even when the size check saw a small file";
else bad "Q4-9f oversized-but-valid version: out=[$_v] (must be rc 2; bound not enforced on the read)"; fi
# Q4-9g/Q4-9h: the 1 KiB boundary itself -- 1024 bytes read, 1025 refused.
{ head -c 1019 /dev/zero | tr '\0' '9'; printf '.1.1\n'; } > "$ABOX_CF_VERSION_FILE"
_v=$(_cf_read_target 2>/dev/null); _rc=$?
if [[ "$_rc" == 0 && "${#_v}" == 1023 ]]; then ok "Q4-9g exactly-1024-byte valid version still reads";
else bad "Q4-9g exactly-1024-byte version: rc=$_rc len=${#_v}"; fi
{ head -c 1020 /dev/zero | tr '\0' '9'; printf '.1.1\n'; } > "$ABOX_CF_VERSION_FILE"
_v=$( ( _cf_read_target 2>/dev/null ); echo "rc=$?" )
if [[ "$_v" == 'rc=2' ]]; then ok "Q4-9h exactly-1025-byte valid version is refused (rc 2)";
else bad "Q4-9h exactly-1025-byte version: out=[$_v] (must be rc 2)"; fi
rm -f "$ABOX_CF_VERSION_FILE"
# Q4-2r7: the backup copy itself must be bounded -- with the wc lie the
# size precheck passes, so the old cp copies all 2005 bytes; the fix
# refuses once the bounded capture reaches 1025 bytes.
{ head -c 2000 /dev/zero | tr '\0' '9'; printf '.1.1\n'; } > "$ABOX_CF_VERSION_FILE"
export _CF_WC_LIE=1
_bak_out=$( ( _cf_target_backup 2>/dev/null ); echo "rc=$?" )
export _CF_WC_LIE=''
_bak_rc="${_bak_out##*rc=}"
_bak_path="${_bak_out%%rc=*}"
_bak_size='none'; [[ -n "$_bak_path" && -e "$_bak_path" ]] && _bak_size=$(command wc -c < "$_bak_path" 2>/dev/null)
[[ -n "$_bak_path" ]] && rm -f -- "$_bak_path" 2>/dev/null
if [[ "$_bak_rc" == '1' ]]; then ok "Q4-2r7 oversized target backup is refused (rc 1) even when the size check saw a small file";
else bad "Q4-2r7 oversized target backup: rc=$_bak_rc copied-size=$_bak_size (must refuse; copy unbounded)"; fi
rm -f "$ABOX_CF_VERSION_FILE"
# Q4-6r4: a 9-line pending record is malformed -- it must fail visibly,
# not silently restart the first eight names and certify completion.
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
printf '%s\n' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' 'argo-vmess' > "$(_cf_restart_pending_path)"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='' _CF_SHA_MODE='fake' _CF_SHA_VALUE='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
: > "$RESTART_LOG"; : > "$MSG_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real'
_r4_lines='gone'; [[ -e "$(_cf_restart_pending_path)" ]] && _r4_lines=$(command wc -l < "$(_cf_restart_pending_path)" 2>/dev/null)
if [[ "$_rc" == 1 && ! -s "$RESTART_LOG" && "$_r4_lines" == '9' ]]; then ok "Q4-6r4 9-line pending record is refused (rc 1), no restarts, record kept";
else bad "Q4-6r4 9-line pending record: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") lines=$_r4_lines"; fi
rm -f "$(_cf_restart_pending_path)"
# Q4-6r5: duplicate names must restart a unit once, not once per line.
printf '%s\n' 'argo-vmess' 'argo-vmess' > "$(_cf_restart_pending_path)"
export _CF_SHA_MODE='fake' _CF_SHA_VALUE='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real'
_n_vmess=$(grep -c "restart argo-vmess" "$RESTART_LOG")
if [[ "$_rc" == 0 && "$_n_vmess" == 1 && ! -e "$(_cf_restart_pending_path)" ]]; then ok "Q4-6r5 duplicate pending names restart the unit exactly once";
else bad "Q4-6r5 duplicate pending names: rc=$_rc vmess-restarts=$_n_vmess pending=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo cleared)"; fi
# Q4-6r6: a non-file at the pending path (here a directory) is malformed
# -- it must fail visibly, not read as "nothing pending" and return 0.
mkdir -p "$(_cf_restart_pending_path)"
export _CF_SHA_MODE='fake' _CF_SHA_VALUE='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real'
if [[ "$_rc" == 1 && ! -s "$RESTART_LOG" && -d "$(_cf_restart_pending_path)" ]]; then ok "Q4-6r6 non-file pending record is refused (rc 1), no restarts, record kept";
else bad "Q4-6r6 non-file pending record: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG")"; fi
rm -rf "$(_cf_restart_pending_path)"
# Q4-6r7: an unknown name in the record is malformed -- the whole record
# is refused, not silently filtered to the known names.
printf '%s\n' 'argo-vmess' 'not-a-unit' > "$(_cf_restart_pending_path)"
export _CF_SHA_MODE='fake' _CF_SHA_VALUE='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real'
_r7_rec='gone'; [[ -e "$(_cf_restart_pending_path)" ]] && _r7_rec=$(cat "$(_cf_restart_pending_path)" 2>/dev/null | tr '\n' ';')
if [[ "$_rc" == 1 && ! -s "$RESTART_LOG" && "$_r7_rec" == 'argo-vmess;not-a-unit;' ]]; then ok "Q4-6r7 unknown name in the pending record is refused (rc 1), no restarts, record kept";
else bad "Q4-6r7 unknown pending name: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") record=[$_r7_rec]"; fi
rm -f "$(_cf_restart_pending_path)"
# Q4-6r8: a fresh upa whose PRE-STORE pending save fails must fail
# visibly (rc 1) with the OLD binary still in place and NO restart
# attempted. B-4 arbitration: the pre-store runs BEFORE the swap, so
# a failing save refuses the update before any binary is replaced --
# the old test's "restart attempted" expectation belonged to the
# post-restart save failure, which is now Q4-6r8b below. The target
# commit precedes the pre-store, so the new target IS recorded (the
# next run resumes toward it). Real digests + dual overrides here too
# (same 'fake'-sha removal as Q4-6b: the fake mode misidentified the
# installed 2026.10.2 as 2026.11.2 and the upgrade never ran).
make_fake_bin "$ABOX_CF_BIN" '2026.10.2'
make_fake_bin "$TMP/fixture-2026.11.2" '2026.11.2'
rm -f "$ABOX_CF_VERSION_FILE" "$(_cf_restart_pending_path)"
_installed_102_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
_staged_112_sha=$(command sha256sum "$TMP/fixture-2026.11.2" | awk '{print $1}')
export CLOUDFLARED_SHA256_AMD64="$_installed_102_sha"
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_staged_112_sha"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='argo-vmess' _CF_STUB_SERVE="$TMP/fixture-2026.11.2"
export _CF_SHA_MODE='real' _CF_FAIL_INSTALL_ATOMIC=1
: > "$RESTART_LOG"; : > "$MSG_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real' _CF_STUB_SERVE='' _CF_FAIL_INSTALL_ATOMIC=''
export CLOUDFLARED_SHA256_AMD64='35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005'
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
_installed_after=$(command sha256sum "$ABOX_CF_BIN" 2>/dev/null | awk '{print $1}')
if [[ "$_rc" == 1 && ! -s "$RESTART_LOG" && ! -e "$(_cf_restart_pending_path)" ]] && grep -q 'could not be saved' "$MSG_LOG" && [[ "$_installed_after" == "$_installed_102_sha" ]] && [[ "$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)" == '2026.11.2' ]]; then ok "Q4-6r8 pre-store save failure fails visibly (rc 1), old binary intact, no restart, no pending record, new target recorded";
else bad "Q4-6r8 pre-store save failure: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") pending=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo gone) old-bin-intact=$([ "$_installed_after" == "$_installed_102_sha" ] && echo yes || echo no) target=[$(cat "$ABOX_CF_VERSION_FILE" 2>/dev/null)]"; fi
rm -f "$(_cf_restart_pending_path)"
export _CF_FAIL_RESTART=''
# Q4-6r8b: the POST-RESTART save failure. The counting wrapper fails
# only the 3rd pending-record publish: 1 = pre-store (before the
# swap), 2 = post-swap pre-record (best-effort), 3 = post-restart
# save (strict). The upgrade and the restarts happen, the final save
# fails, and the pre-recorded SUPERSET record (all four units)
# survives -- the next upa retries at most that superset.
make_fake_bin "$ABOX_CF_BIN" '2026.10.2'
make_fake_bin "$TMP/fixture-2026.11.2" '2026.11.2'
rm -f "$ABOX_CF_VERSION_FILE" "$(_cf_restart_pending_path)" "$TMP/install-count"
_installed_102_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
_staged_112_sha=$(command sha256sum "$TMP/fixture-2026.11.2" | awk '{print $1}')
export CLOUDFLARED_SHA256_AMD64="$_installed_102_sha"
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_staged_112_sha"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='argo-vmess' _CF_STUB_SERVE="$TMP/fixture-2026.11.2"
export _CF_SHA_MODE='real' _CF_FAIL_INSTALL_ATOMIC_AFTER=3 _CF_INSTALL_COUNT="$TMP/install-count"
: > "$RESTART_LOG"; : > "$MSG_LOG"; : > "$TMP/cf-events.log"
# FU2-Q3-4: check the log truncation succeeded before the round --
# the event log must be a regular empty file, or a stale event from
# an earlier round would pollute this round's sequence check.
if [[ -f "$TMP/cf-events.log" && ! -s "$TMP/cf-events.log" ]]; then :; else bad "Q4-6r8b event-log truncation failed (log is not a regular empty file)"; fi
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real' _CF_STUB_SERVE='' _CF_FAIL_INSTALL_ATOMIC_AFTER=''
export CLOUDFLARED_SHA256_AMD64='35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005'
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
# FU-Q3-8: the pending record is a SET of units, not an ordered
# string: compare the sorted lines against the expected set, keeping
# line boundaries and duplicates -- FU2-Q3-6: the old `sort -u` made
# a duplicated unit (5 lines) compare EQUAL to the exact 4-unit set,
# and a single space-joined line compare EQUAL to four records.
# The record must hold EXACTLY four lines, sorted without dedup.
mapfile -t _pending_lines_6r8b < "$(_cf_restart_pending_path)" 2>/dev/null || _pending_lines_6r8b=()
_pending_sorted_6r8b=$(printf '%s\n' "${_pending_lines_6r8b[@]}" | LC_ALL=C sort | tr '\n' ' ')
_count_6r8b=$(cat "$TMP/install-count" 2>/dev/null || echo 0)
_installed_digest_6r8b=$(command sha256sum "$ABOX_CF_BIN" 2>/dev/null | awk '{print $1}')
if [[ "$_rc" == 1 ]] && grep -q "restart argo-vmess" "$RESTART_LOG" && [[ "${#_pending_lines_6r8b[@]}" == 4 ]] && [[ "$_pending_sorted_6r8b" == 'abox-wallos-cftunnel argo argo-vless argo-vmess ' ]] && [[ "$_count_6r8b" == 3 ]] && [[ "$_installed_digest_6r8b" == "$_staged_112_sha" ]]; then ok "Q4-6r8b post-restart save failure fails visibly (rc 1) with the pre-recorded 4-unit superset record surviving (exactly four lines, exact unit set, installed digest matches staged)";
else bad "Q4-6r8b post-restart save failure: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") pending-lines=${#_pending_lines_6r8b[@]} pending-set=[$_pending_sorted_6r8b] saves=$_count_6r8b installed-digest=$_installed_digest_6r8b staged-digest=$_staged_112_sha"; fi
# FU-Q3-6: the event log must show the real sequence: the pre-store
# publish (1) happens BEFORE the binary swap, the post-swap
# pre-record (2) after it, the restarts after that, and the final
# strict save (3) last.
# FU2-Q3-4: assert the COMPLETE event sequence, not just first
# occurrences -- the old check passed [p1,swap,p2,restart,p3,
# restart,swap] (a late restart and an extra swap invisible).
# The sequence must be exactly: publish-pending 1, ONE swap,
# publish-pending 2, one or more restart lines, publish-pending 3.
_ev_6r8b=$(tr '\n' ' ' < "$TMP/cf-events.log")
mapfile -t _ev_lines_6r8b < "$TMP/cf-events.log"
_ev_ok_6r8b=0
if (( ${#_ev_lines_6r8b[@]} >= 5 )) && [[ "${_ev_lines_6r8b[0]}" == 'publish-pending 1' && "${_ev_lines_6r8b[1]}" == 'swap' && "${_ev_lines_6r8b[2]}" == 'publish-pending 2' ]]; then
    _ev_last_6r8b=$(( ${#_ev_lines_6r8b[@]} - 1 ))
    if [[ "${_ev_lines_6r8b[$_ev_last_6r8b]}" == 'publish-pending 3' && "$(grep -c '^swap$' "$TMP/cf-events.log")" == 1 ]]; then
        _ev_ok_6r8b=1
        for (( _ev_i_6r8b=3; _ev_i_6r8b<_ev_last_6r8b; _ev_i_6r8b++ )); do
            [[ "${_ev_lines_6r8b[$_ev_i_6r8b]}" == restart\ * ]] || _ev_ok_6r8b=0
        done
    fi
fi
if (( _ev_ok_6r8b == 1 )); then ok "Q4-6r8b event order: exactly [publish-pending 1, swap, publish-pending 2, restart(s), publish-pending 3] with one swap (events=[$_ev_6r8b])";
else bad "Q4-6r8b event order: expected exactly publish-pending 1 < swap < publish-pending 2 < restart(s) < publish-pending 3 with one swap, got events=[$_ev_6r8b]"; fi
# FU-Q3-7: retry the upgrade with the pending record kept, the real
# digest override restored, and all faults off. The retry must
# actually restart (non-empty restart set), only units in the kept
# record, and clear the pending record on success. (p37b form.)
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_staged_112_sha"
export _CF_FAIL_RESTART='' _CF_SHA_MODE='real' _CF_STUB_SERVE=''
# FU2-Q3-5: the kept set is read BEFORE the retry clears the record.
_kept_6r8b=$(LC_ALL=C sort -u "$(_cf_restart_pending_path)" 2>/dev/null | tr '\n' ' ')
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc2_6r8b=$?
_pending_after_retry_6r8b=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo cleared)
_retried_6r8b=$(tr '\n' ' ' < "$RESTART_LOG")
# FU2-Q3-5: the systemctl stub records every restart call's unit
# operands, so the check compares the ACTUAL restarted-unit SET
# (non-empty) against the kept record -- the old check required
# every log line to be a single-unit call, so a batch restart of
# exactly the kept units (`systemctl restart argo-vmess argo-vless`)
# failed it although it restarts the right set. Single-unit form is
# NOT a contract here; what matters is that every restarted unit is
# in the kept record (the retry restarts the ACTIVE subset of the
# pre-recorded superset) and the set is non-empty.
_actual_6r8b=$(grep '^systemctl restart ' "$RESTART_LOG" 2>/dev/null | sed 's/^systemctl restart //' | tr ' ' '\n' | grep -v '^$' | LC_ALL=C sort -u | tr '\n' ' ')
_actual_subset_6r8b=1
for _u_6r8b in $_actual_6r8b; do
    case " $_kept_6r8b " in *" $_u_6r8b "*) : ;; *) _actual_subset_6r8b=0 ;; esac
done
if [[ "$_rc2_6r8b" == 0 && -n "$_actual_6r8b" && "$_actual_subset_6r8b" == 1 && "$_pending_after_retry_6r8b" == 'cleared' ]]; then ok "Q4-6r8b-retry upa retry with the kept record and real digest restarts a non-empty subset of the kept unit set ([$_retried_6r8b]) and clears the pending record";
else bad "Q4-6r8b-retry upa retry: rc=$_rc2_6r8b restarts=[$_retried_6r8b] actual-set=[$_actual_6r8b] kept-set=[$_kept_6r8b] pending=$_pending_after_retry_6r8b"; fi
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
rm -f "$(_cf_restart_pending_path)" "$TMP/install-count"
export _CF_FAIL_RESTART=''
# Q4-6r9: same, on the retry branch -- a failing restart whose save
# fails must fail visibly instead of returning 0 with the record lost.
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
printf '%s\n' 'argo-vmess' > "$(_cf_restart_pending_path)"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='argo-vmess' _CF_SHA_MODE='fake' _CF_SHA_VALUE='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf' _CF_FAIL_INSTALL_ATOMIC=1
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real' _CF_FAIL_RESTART='' _CF_FAIL_INSTALL_ATOMIC=''
if [[ "$_rc" == 1 ]] && grep -q "restart argo-vmess" "$RESTART_LOG" && [[ -e "$(_cf_restart_pending_path)" ]]; then ok "Q4-6r9 retry upa with a failed restart and a failed pending save fails visibly (rc 1), record kept";
else bad "Q4-6r9 retry upa save failure: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") pending=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo gone)"; fi
rm -f "$(_cf_restart_pending_path)"
# Q4-6r10: a successful owned-binary removal invalidates the pending
# record under the lock, so a later install cannot replay old work.
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
touch "$ABOX_CF_OWNED_FILE"
printf '%s\n' 'argo-vmess' > "$(_cf_restart_pending_path)"
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
if [[ "$_rc" == 0 && ! -e "$ABOX_CF_BIN" && ! -e "$ABOX_CF_VERSION_FILE" && ! -e "$(_cf_restart_pending_path)" ]]; then ok "Q4-6r10 owned-binary removal clears the pending-restart record";
else bad "Q4-6r10 owned-binary removal: rc=$_rc pending=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo cleared)"; fi
# Q4-6r11 (guard): when the binary removal FAILS, the record is kept --
# the installation was not removed, so the retry is still owed.
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
touch "$ABOX_CF_OWNED_FILE"
printf '%s\n' 'argo-vmess' > "$(_cf_restart_pending_path)"
export _RM_FAIL_PATHS="$ABOX_CF_BIN"
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
export _RM_FAIL_PATHS=''
if [[ "$_rc" == 1 && -x "$ABOX_CF_BIN" && "$(cat "$(_cf_restart_pending_path)" 2>/dev/null)" == 'argo-vmess' ]]; then ok "Q4-6r11 failed owned-binary removal keeps the pending-restart record";
else bad "Q4-6r11 failed owned-binary removal: rc=$_rc pending=[$(cat "$(_cf_restart_pending_path)" 2>/dev/null)]"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_BIN" "$ABOX_CF_OWNED_FILE" "$(_cf_restart_pending_path)"
# Q4-6r12: a hash-command failure in the pending gate is "cannot be
# verified", not "mismatch" -- the bytes were never authenticated.
# B-4 arbitration: the OLD scenario (a hash failure on the FIRST
# hash -- identification itself fails) never reaches the gate, so it
# cannot test the gate's 'unavailable' handling. The reachable form
# is a TOCTOU: identification succeeds, the gate's re-hash fails.
# The stateful 'fail-after' stub returns the trusted digest on the
# first hash of the installed binary and fails afterwards.
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
printf '%s\n' 'argo-vmess' > "$(_cf_restart_pending_path)"
_installed_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_installed_sha"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='' _CF_SHA_MODE='fail-after' _CF_SHA_VALUE="$_installed_sha"
rm -f "$TMP/sha-count"; export _CF_SHA_COUNT="$TMP/sha-count"
: > "$RESTART_LOG"; : > "$MSG_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real' _CF_SHA_COUNT='' _CF_SHA_VALUE=''
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
if [[ "$_rc" == 1 && ! -s "$RESTART_LOG" ]] && grep -q 'cannot be verified against the trusted table' "$MSG_LOG" && [[ "$(cat "$(_cf_restart_pending_path)" 2>/dev/null)" == 'argo-vmess' ]]; then ok "Q4-6r12 hash failure in the pending gate reports unverified (rc 1), no restarts, record kept";
else bad "Q4-6r12 hash failure in the pending gate: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG") unverified=$(grep -q 'cannot be verified against the trusted table' "$MSG_LOG" && echo yes || echo no) mismatch=$(grep -q 'does not match its trusted digest' "$MSG_LOG" && echo yes || echo no)"; fi
rm -f "$(_cf_restart_pending_path)"
# Q4-6r13: the fresh upa pre-records the intended restarts BEFORE
# restarting -- the record must already list every managed unit when
# the first restart is attempted, so an interruption mid-restart
# cannot lose the retry.
make_fake_bin "$ABOX_CF_BIN" '2026.10.2'
make_fake_bin "$TMP/fixture-2026.11.2" '2026.11.2'
rm -f "$ABOX_CF_VERSION_FILE" "$(_cf_restart_pending_path)" "$TMP/pending-at-restart.txt"
# B-4 arbitration: same 'fake'-sha removal as Q4-6b -- with the fake
# mode the installed 2026.10.2 fixture misidentified as 2026.11.2
# and the upgrade never ran, so nothing was ever pre-recorded.
_installed_102_sha=$(command sha256sum "$ABOX_CF_BIN" | awk '{print $1}')
_staged_112_sha=$(command sha256sum "$TMP/fixture-2026.11.2" | awk '{print $1}')
export CLOUDFLARED_SHA256_AMD64="$_installed_102_sha"
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64="$_staged_112_sha"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='argo-vmess' _CF_STUB_SERVE="$TMP/fixture-2026.11.2"
export _CF_SHA_MODE='real' _CF_CAPTURE_PENDING="$TMP/pending-at-restart.txt"
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real' _CF_STUB_SERVE='' _CF_FAIL_RESTART='' _CF_CAPTURE_PENDING=''
export CLOUDFLARED_SHA256_AMD64='35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005'
export CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
_cap=$(cat "$TMP/pending-at-restart.txt" 2>/dev/null | tr '\n' ' ')
if [[ "$_rc" == 0 ]] && [[ "$_cap" == *'argo-vmess'* && "$_cap" == *'argo-vless'* && "$_cap" == *'argo '* && "$_cap" == *'abox-wallos-cftunnel'* ]]; then ok "Q4-6r13 fresh upa pre-records all managed units before the first restart";
else bad "Q4-6r13 pre-record at first restart: rc=$_rc captured=[$_cap]"; fi
rm -f "$(_cf_restart_pending_path)" "$TMP/pending-at-restart.txt"
# Q4-6r14: when the pending record itself cannot be removed, the
# owned-binary removal fails visibly instead of certifying a clean
# removal with stale retry state behind.
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
touch "$ABOX_CF_OWNED_FILE"
printf '%s\n' 'argo-vmess' > "$(_cf_restart_pending_path)"
export _RM_FAIL_PATHS="$(_cf_restart_pending_path)"
( _cf_remove_owned_binary; echo $? > "$TMP/rc" ) 2>/dev/null
_rc=$(cat "$TMP/rc")
export _RM_FAIL_PATHS=''
if [[ "$_rc" == 1 && ! -e "$ABOX_CF_BIN" && ! -e "$ABOX_CF_VERSION_FILE" && -e "$(_cf_restart_pending_path)" ]]; then ok "Q4-6r14 owned-binary removal fails visibly when the pending record cannot be removed";
else bad "Q4-6r14 pending-rm failure: rc=$_rc bin=$([ -e "$ABOX_CF_BIN" ] && echo present || echo gone) pending=$([ -e "$(_cf_restart_pending_path)" ] && echo kept || echo cleared)"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_BIN" "$ABOX_CF_OWNED_FILE" "$(_cf_restart_pending_path)"
# Q4-6r15: uninstall followed by reinstall does not replay old work --
# after the helper cleared the record, an already-current upa
# restarts nothing.
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
touch "$ABOX_CF_OWNED_FILE"
printf '%s\n' 'argo-vmess' > "$(_cf_restart_pending_path)"
( _cf_remove_owned_binary ) 2>/dev/null
make_fake_bin "$ABOX_CF_BIN" '2026.11.2'
printf '%s\n' '2026.11.2' > "$ABOX_CF_VERSION_FILE"
export _CF_STUB_LATEST='2026.11.2' _CF_FAIL_RESTART='' _CF_SHA_MODE='fake' _CF_SHA_VALUE='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
: > "$RESTART_LOG"
( argo_update_cloudflared ) >/dev/null 2>&1; _rc=$?
export _CF_SHA_MODE='real'
if [[ "$_rc" == 0 && ! -s "$RESTART_LOG" ]]; then ok "Q4-6r15 reinstall after uninstall replays no stale pending restart";
else bad "Q4-6r15 reinstall after uninstall: rc=$_rc restarts=$(tr '\n' ';' < "$RESTART_LOG")"; fi
rm -f "$ABOX_CF_VERSION_FILE" "$ABOX_CF_BIN" "$ABOX_CF_OWNED_FILE"
# Q4-8r1 (structural): the 'reappeared' message must carry the restore
# note -- on the race path where the target vanished again and the
# restore failed, the note holds the only recovery-copy location.
if printf '%s' "$_dc_body" | grep -q "reappeared during cleanup.*\${_cf_restore_note}"; then ok "Q4-8r1 reappeared message carries the restore note";
else bad "Q4-8r1 reappeared message does not print the restore note (recovery copy unreported on that path)"; fi
# Q4-8r2 (structural): do_cleanup must verify the pending-record removal
# instead of best-effort rm with no check -- a dedicated 'pending' stage.
if printf '%s' "$_dc_body" | grep -q "_cf_stage='pending'"; then ok "Q4-8r2 do_cleanup verifies the pending-record removal (pending stage)";
else bad "Q4-8r2 do_cleanup has no verified pending-record removal"; fi
# Q4-11r1: every version in the trusted table must be listed -- the
# list->table loop cannot see a table version omitted from the list.
_table_vers=$(awk '/^_cf_trusted_sha256\(\) \{/{f=1; next} f && /^}/{f=0} f' "$INSTALL_SH" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | sort -u)
_q11r1_fail=0
for _tv in $_table_vers; do
    [[ " $CLOUDFLARED_KNOWN_VERSIONS " == *" $_tv "* ]] || _q11r1_fail=1
done
if [[ "$_q11r1_fail" == 0 && -n "$_table_vers" ]]; then ok "Q4-11r1 every trusted-table version is listed (table->list: $_table_vers)";
else bad "Q4-11r1 trusted-table version missing from the list (table: $_table_vers list: $CLOUDFLARED_KNOWN_VERSIONS)"; fi

if (( failures == 0 )); then fx_pass 'Q4 finaldef: all checks pass'; exit 0; fi
fx_fail "Q4 finaldef: $failures check(s) failed"; exit 1
