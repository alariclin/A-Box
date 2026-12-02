#!/usr/bin/env bash
# AP-05 (CI fix, PR #233): standalone_preserve_cleanup built its
# diagnostics copy with mktemp template 'preserve-XXXXXX.json'. BusyBox
# mktemp requires the template to end with XXXXXX, so on Alpine the
# mktemp failed and no diagnostics copy was ever saved. The fix creates
# the file suffix-less and renames it to .json afterwards (mktemp + mv).
# Behavioral proof on the REAL function: the diagnostics copy must
# exist, end with .json, hold the preserved content, and be mode 600 --
# under GNU mktemp and, when busybox is installed, under a BusyBox
# mktemp shim (Alpine semantics). Runs against the built install.sh;
# extracts the REAL functions (never a hand copy).
# Fixture-first: on unmodified 71a95c6 code the BusyBox case FAILS
# (mktemp rc=1, ABOX_PRESERVE_DIAG_SAVED stays empty).
# Needs root: _preserve_dir_is_genuine requires a root-owned mode-700
# dir, like the self-test's root-only sections; non-root prints SKIP.
set -u
source "$(dirname "$0")/fx-lib.sh"

if [[ "$(id -u)" != 0 ]]; then
    echo 'SKIP: CI-AP05 needs root (_preserve_dir_is_genuine requires uid 0)'
    exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP" /tmp/A-Box-preserve.?????? 2>/dev/null; true' EXIT
fx_extract_func "$INSTALL_SH" standalone_preserve_cleanup "$TMP/cleanup.sh" || exit 1
fx_extract_func "$INSTALL_SH" _preserve_dir_is_genuine "$TMP/genuine.sh" || exit 1
# RES-LEG1 (P0-4): cleanup now gates on ownership, not just the
# mktemp identity -- extract the new helpers too when they exist.
# Baseline code has no _preserve_dir_is_owned (it lands with the
# src fix); the token planting in make_genuine is inert there, so
# the cases still pass on the baseline and prove the planting is
# behavior-preserving.
if grep -q '^_preserve_dir_is_owned() {' "$INSTALL_SH"; then
    fx_extract_func "$INSTALL_SH" _preserve_dir_is_owned "$TMP/owned.sh" || exit 1
    fx_extract_func "$INSTALL_SH" _file_contains_nul "$TMP/nul.sh" || exit 1
    cat "$TMP/cleanup.sh" "$TMP/genuine.sh" "$TMP/owned.sh" "$TMP/nul.sh" > "$TMP/fns.sh"
else
    cat "$TMP/cleanup.sh" "$TMP/genuine.sh" > "$TMP/fns.sh"
fi
fx_extract_colors "$TMP/colors.sh"
fx_msg_stub > "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/colors.sh"
# shellcheck disable=SC1091
source "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/fns.sh"
tr_msg() { printf 'tr_msg:%s' "$*"; }
failures=0; total=0

make_genuine() { # $1=label-content; sets PDIR (+ PTOK)
    PDIR=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
    chmod 700 "$PDIR"
    printf '%s' "$1" > "$PDIR/preserve.json"
    # RES-LEG1 (P0-4): cleanup only deletes an owned dir; plant
    # the ownership marker + token so both cases below still
    # reach the diagnostics-copy path.
    PTOK="ap05-token-$$-$RANDOM"
    printf '%s' "$PTOK" > "$PDIR/.abox-preserve-owner"; chmod 600 "$PDIR/.abox-preserve-owner"
    ABOX_PRESERVE_TOKEN="$PTOK"
}
check_saved() { # $1=label $2=expected-content
    total=$((total+1))
    if [[ -n "${ABOX_PRESERVE_DIAG_SAVED:-}" && "${ABOX_PRESERVE_DIAG_SAVED}" == *.json && -f "$ABOX_PRESERVE_DIAG_SAVED" ]]; then
        fx_pass "$1: diagnostics copy saved as ${ABOX_PRESERVE_DIAG_SAVED##*/}"
    else
        fx_fail "$1: no .json diagnostics copy (SAVED='${ABOX_PRESERVE_DIAG_SAVED:-}')"; failures=$((failures + 1)); return
    fi
    total=$((total+1))
    if [[ "$(cat "$ABOX_PRESERVE_DIAG_SAVED")" == "$2" ]]; then
        fx_pass "$1: diagnostics copy holds the preserved content"
    else
        fx_fail "$1: diagnostics copy content wrong"; failures=$((failures + 1))
    fi
    total=$((total+1))
    if [[ "$(stat -c %a "$ABOX_PRESERVE_DIAG_SAVED")" == 600 ]]; then
        fx_pass "$1: diagnostics copy is mode 600"
    else
        fx_fail "$1: diagnostics copy mode is $(stat -c %a "$ABOX_PRESERVE_DIAG_SAVED")"; failures=$((failures + 1))
    fi
    total=$((total+1))
    if [[ ! -e "$PDIR" ]]; then
        fx_pass "$1: preserve dir removed"
    else
        fx_fail "$1: preserve dir still on disk"; failures=$((failures + 1))
    fi
}

# --- case 1: GNU mktemp (default PATH) ---
ABOX_PRESERVE_DIAG_DIR="$TMP/diag-gnu"; mkdir -p "$ABOX_PRESERVE_DIAG_DIR"
make_genuine 'SECRET-GNU'
ABOX_PRESERVE_DIR="$PDIR"; ABOX_PRESERVE_FILE="$PDIR/preserve.json"
ABOX_PRESERVE_DIAG_SAVED=''
standalone_preserve_cleanup > "$TMP/gnu.out" 2>&1; _rc=$?
total=$((total+1))
if [[ "$_rc" == 0 ]]; then fx_pass 'CI-AP05-1 GNU cleanup rc 0';
else fx_fail "CI-AP05-1 GNU cleanup rc $_rc"; failures=$((failures + 1)); fi
check_saved 'CI-AP05-1 GNU' 'SECRET-GNU'

# --- case 2: BusyBox mktemp via a PATH shim (Alpine semantics) ---
if command -v busybox >/dev/null 2>&1; then
    mkdir -p "$TMP/bin"
    ln -sf "$(command -v busybox)" "$TMP/bin/mktemp"
    ABOX_PRESERVE_DIAG_DIR="$TMP/diag-bb"; mkdir -p "$ABOX_PRESERVE_DIAG_DIR"
    make_genuine 'SECRET-BB'
    ( ABOX_PRESERVE_DIR="$PDIR" ABOX_PRESERVE_FILE="$PDIR/preserve.json" \
      ABOX_PRESERVE_TOKEN="$PTOK" \
      ABOX_PRESERVE_DIAG_DIR="$TMP/diag-bb" \
      PATH="$TMP/bin:$PATH" \
      standalone_preserve_cleanup > "$TMP/bb.out" 2>&1; echo "$?" > "$TMP/bb.rc"; printf '%s' "${ABOX_PRESERVE_DIAG_SAVED:-}" > "$TMP/bb.savedpath" )
    _rc=$(cat "$TMP/bb.rc")
    ABOX_PRESERVE_DIAG_SAVED="$(cat "$TMP/bb.savedpath")"
    # The subshell's SAVED path is read back; the file itself lives in diag-bb.
    total=$((total+1))
    if [[ "$_rc" == 0 ]]; then fx_pass 'CI-AP05-2 BusyBox cleanup rc 0';
    else fx_fail "CI-AP05-2 BusyBox cleanup rc $_rc"; failures=$((failures + 1)); fi
    check_saved 'CI-AP05-2 BusyBox' 'SECRET-BB'
else
    echo 'SKIP: CI-AP05-2 BusyBox case (no busybox binary on this machine)'
fi

# --- case 3: static -- no suffixed mktemp template remains in the function ---
total=$((total+1))
if grep -Eq 'mktemp "[^"]*XXXXXX\.' "$TMP/cleanup.sh"; then
    fx_fail 'CI-AP05-3 extracted cleanup still has a suffixed mktemp template'; failures=$((failures + 1))
else
    fx_pass 'CI-AP05-3 no suffixed mktemp template in the extracted cleanup'
fi

if (( failures == 0 )); then fx_pass "CI AP-05 mktemp suffix ($total cases)"; exit 0; fi
printf '%s of %s assertion(s) FAILED\n' "$failures" "$total" >&2
exit 1
