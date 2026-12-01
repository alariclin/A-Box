#!/usr/bin/env bash
# B3 follow-up check 1 (20261130): run_builtin_sni_radar EXIT trap,
# R3-15同形. The radar saves the caller's EXIT trap and its EXIT trap
# re-installs it with eval on shell exit. Per R3-15, a trap reinstalled
# DURING exit never re-fires, so a die() mid-radar loses the caller's
# EXIT cleanup. (The normal-return path restores the traps while the
# shell is not exiting, so it is unaffected; INT/TERM reinstall before
# calling exit, so they are unaffected too.)
# Reproduction: run the REAL run_builtin_sni_radar in a child shell
# that has a caller EXIT trap (appends a marker). Force a die() via an
# out-of-range ABOX_SNI_FULL_TOPN (valid_decimal_upto topn 200 fails).
# The die() exits the shell while the radar's EXIT trap is installed.
# PASS: the caller EXIT marker runs exactly once (and the radar
# workdir is reaped). FAIL: the marker never runs.
# The fix (when confirmed): the radar's EXIT trap must push the saved
# caller trap onto _SNI_AUTO_EXIT_STACK and call _sni_auto_fwd_exit
# (execute, R3-15 double-eval), like sni_auto_select_default.
# F-S1-01 (20261201, GPT-arbitrated): the child shell here is a REAL
# child process (bash driver script), i.e. an owner shell
# (BASHPID == $$), NOT a ( ) subshell. A forwarder/radar-EXIT-trap in
# a subshell must never execute a saved caller EXIT action (T15g),
# so the old ( ) harness asserted a contract F-S1-01 deliberately
# removed; the R3-15 die-path contract itself still holds in the
# owner shell and is what this fixture pins (T15h pins the
# selector's version; this pins the radar's).
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-radar-exit.XXXXXX)"; chmod 755 "$T"
export T
mkdir -p "$T/out"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
fx_extract_func "$INSTALL_SH" "run_builtin_sni_radar" "$T/fn-radar.sh" || exit 1
fx_extract_func "$INSTALL_SH" "die" "$T/fn-die.sh" || exit 1
fx_extract_func "$INSTALL_SH" "valid_decimal_upto" "$T/fn-valid_decimal.sh" || exit 1
fx_extract_func "$INSTALL_SH" "valid_port" "$T/fn-valid_port.sh" || exit 1
fx_extract_func "$INSTALL_SH" "_sni_auto_fwd_exit" "$T/fn-sni-fwd.sh" || exit 1
fx_extract_func "$INSTALL_SH" "_sni_auto_install_fwd_exit" "$T/fn-sni-install-fwd.sh" || exit 1
fx_extract_func "$INSTALL_SH" "_sni_radar_restore_exit_trap" "$T/fn-sni-radar-restore.sh" || exit 1
fx_extract_colors "$T/colors.sh" || exit 1
# SNI forwarder globals (top-level assignments in src/11).
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0
source "$T/colors.sh"
source "$T/fn-radar.sh"
source "$T/fn-die.sh"
source "$T/fn-valid_decimal.sh"
source "$T/fn-valid_port.sh"
source "$T/fn-sni-fwd.sh"
source "$T/fn-sni-install-fwd.sh"
source "$T/fn-sni-radar-restore.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >&2; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
write_sni_candidate_library() { printf 'example.com\n' > "$2"; }

PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1" >&2; }

# --- driver: the radar runs in a REAL child process (owner shell),
# not a ( ) subshell -- see the header note (F-S1-01). $1 = $T. ---
cat > "$T/driver.sh" <<'DRIVER_EOF'
#!/usr/bin/env bash
set -u
T="$1"
# NOTE: the extracted files use this fixture's short names, not fn-<func>.
source "$T/fn-radar.sh"
source "$T/fn-die.sh"
source "$T/fn-valid_decimal.sh"
source "$T/fn-valid_port.sh"
source "$T/fn-sni-fwd.sh"
source "$T/fn-sni-install-fwd.sh"
source "$T/fn-sni-radar-restore.sh"
source "$T/colors.sh"
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0
msg() { printf '%s\n' "$*" >&2; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
write_sni_candidate_library() { printf 'example.com\n' > "$2"; }
rm -f "$T/marker.log" "$T/child.out"
trap 'printf "CALLER-EXIT\n" >> "$T/marker.log"' EXIT
ABOX_SNI_FULL_TOPN=99999 ABOX_SNI_FULL_CONCURRENCY=36 ABOX_SNI_FULL_TIMEOUT=6 \
    ABOX_SNI_FULL_VERIFY=120 \
    run_builtin_sni_radar full "test" >"$T/child.out" 2>"$T/child.err"
printf 'RADAR-RC=%s\n' "$?" >> "$T/marker.log"
DRIVER_EOF
chmod 755 "$T/driver.sh"

# Child process: caller EXIT trap records a marker; the radar dies on
# the out-of-range topn. The child stdout goes to a file (not a pipe),
# so a forwarder must execute the caller action there.
rm -f "$T/marker.log" "$T/child.out"
bash "$T/driver.sh" "$T" 2>/dev/null
child_rc=$?
# The child exits via die() (exit 1); the RADAR-RC line must NOT be
# there (die exits the shell), the CALLER-EXIT marker MUST be there.
[[ "$child_rc" == 1 ]] && ok 'radar die: child exit status is 1' || bad "radar die: child exit status is $child_rc (want 1)"
marker_n=$(grep -c '^CALLER-EXIT$' "$T/marker.log" 2>/dev/null || true)
[[ "$marker_n" == 1 ]] && ok 'radar die: caller EXIT trap ran exactly once' || bad "radar die: caller EXIT marker ran $marker_n times (want 1)"
grep -q '^RADAR-RC=' "$T/marker.log" 2>/dev/null && bad 'radar die: RADAR-RC line present (die did not exit)' || ok 'radar die: die() exited the child shell'
# The radar workdir must be reaped by the radar's own EXIT cleanup.
workdir_left=$(ls -d /tmp/A-Box-sni-radar.* 2>/dev/null | wc -l)
[[ "$workdir_left" == 0 ]] && ok 'radar die: radar workdir reaped' || bad "radar die: $workdir_left radar workdir(s) left"

printf 'fx-b3-radar-exit: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[[ "$FAIL" == 0 ]]
