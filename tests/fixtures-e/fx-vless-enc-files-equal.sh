#!/usr/bin/env bash
# C2-followup (20261201): _vless_enc_reg_files_equal fallback must be a true
# byte comparison. GPT review of commit 7e2a097 found the cat fallback is
# NOT byte-exact: command substitution strips trailing newlines (a file
# ending in "\n" compares equal to the same bytes without it) and two
# missing files compare equal (both substitutions yield ""). The helper's
# own comment claims "Byte-compare two files".
# This fixture pins byte-exactness of the fallback path by hiding cmp from
# the helper (function shadow of `command -v cmp`), so the cat branch runs
# even on hosts where cmp exists. The same cases are also run WITHOUT the
# shadow as a control: they must pass via the real cmp branch.
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/fx-files-equal.XXXXXX)"; chmod 755 "$T"
export T

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL function from the built install.sh ----
fx_extract_func "$INSTALL_SH" "_vless_enc_reg_files_equal" "$T/fn.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn.sh"

failures=0
check() { # $1=label $2=expected_rc $3...=args (run under current command shadow)
    local label="$1" want="$2"; shift 2
    if _vless_enc_reg_files_equal "$@"; then local got=0; else local got=1; fi
    if [[ "$got" == "$want" ]]; then
        printf 'PASS: %s\n' "$label"
    else
        printf 'FAIL: %s (want rc=%s got rc=%s)\n' "$label" "$want" "$got"
        failures=$((failures + 1))
    fi
}

printf '%s' '{"users":[]}' > "$T/a.json"
printf '%s' '{"users":[]}' > "$T/b.json"
printf '%s\n' '{"users":[]}' > "$T/c.json"
printf '%s' '{"users":[1]}' > "$T/d.json"
: > "$T/empty.json"
printf '\n' > "$T/nl-only.json"

# ---- fallback path: hide cmp AND od (fixture-only shadow) ----
# v9 (residuals-20261202 leg2): the helper now tries od before cat,
# so hiding cmp alone would exercise the od branch, not the cat
# branch this fixture pins. Hide od too; the od branch is covered by
# fx-res2-g6-files-equal.sh (sections A/C).
command() { if [[ "${1:-}" == "-v" && ( "${2:-}" == "cmp" || "${2:-}" == "od" ) ]]; then return 1; fi; builtin command "$@"; }
# sanity: the shadow really hides cmp and od from the helper's checks
if command -v cmp >/dev/null 2>&1 || command -v od >/dev/null 2>&1; then printf 'FAIL: cmp/od shadow did not hide cmp/od\n'; failures=$((failures + 1)); fi

check "fallback: identical files equal" 0 "$T/a.json" "$T/b.json"
check "fallback: different content not equal" 1 "$T/a.json" "$T/d.json"
check "fallback: trailing-newline-only difference NOT equal" 1 "$T/a.json" "$T/c.json"
check "fallback: two missing files NOT equal" 1 "$T/no-such-1.json" "$T/no-such-2.json"
check "fallback: empty vs empty equal" 0 "$T/empty.json" "$T/empty.json"
check "fallback: empty vs newline-only NOT equal" 1 "$T/empty.json" "$T/nl-only.json"
check "fallback: missing vs present NOT equal" 1 "$T/no-such-1.json" "$T/a.json"
check "fallback: present vs missing NOT equal" 1 "$T/a.json" "$T/no-such-1.json"

# ---- control: real cmp branch (shadow off) ----
unset -f command
if ! command -v cmp >/dev/null 2>&1; then
    printf 'SKIP: control needs cmp present on this host\n'
else
    check "control(cmp): trailing-newline-only difference NOT equal" 1 "$T/a.json" "$T/c.json"
    check "control(cmp): two missing files NOT equal" 1 "$T/no-such-1.json" "$T/no-such-2.json"
fi

printf 'RESULT: %s failures\n' "$failures"
[[ "$failures" -eq 0 ]] || exit 1
exit 0
