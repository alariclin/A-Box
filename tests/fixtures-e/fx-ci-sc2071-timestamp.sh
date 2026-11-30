#!/usr/bin/env bash
# SC2071 (CI fix, PR #233): abox_signing_timestamp_ok compared two
# digit strings with `>` (string comparison) instead of -ge. On the
# validated domain (both sides "0" or exactly 14 digits) the two agree,
# so this fixture is a REGRESSION guard, not a discriminator: it pins
# the boundary behaviour -- equal-to-floor passes (a naive -gt fix
# would break this), below-floor fails, above-floor passes, floor "0"
# passes even for the smallest valid stamp, and a fractional-second
# floor is malformed. The discriminator for the fix itself is
# ShellCheck: SC2071 error before, clean after.
# Runs against the built install.sh; extracts the REAL functions
# (never a hand copy). Must pass identically before and after the fix.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
fx_extract_func "$INSTALL_SH" abox_signing_timestamp_ok "$TMP/ok.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_timestamp_components_valid "$TMP/valid.sh" || exit 1
cat "$TMP/ok.sh" "$TMP/valid.sh" > "$TMP/fns.sh"
fx_msg_stub > "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/fns.sh"
failures=0; total=0
expect_ok() { # $1=stamp $2=floor $3=label
    total=$((total+1))
    if ABOX_SIGNING_MIN_TIMESTAMP_UTC="$2" abox_signing_timestamp_ok "$1" 2>/dev/null; then
        fx_pass "$3: accepted"
    else
        fx_fail "$3: expected ACCEPT, got refusal"; failures=$((failures + 1))
    fi
}
expect_bad() { # $1=stamp $2=floor $3=label
    total=$((total+1))
    if ABOX_SIGNING_MIN_TIMESTAMP_UTC="$2" abox_signing_timestamp_ok "$1" 2>/dev/null; then
        fx_fail "$3: expected REFUSAL, got accept"; failures=$((failures + 1))
    else
        fx_pass "$3: refused"
    fi
}

export ABOX_SIGNING_MIN_TIMESTAMP_UTC='2026-06-01T00:00:00Z'
expect_ok '2026-06-01T00:00:00Z' '2026-06-01T00:00:00Z' 'CI-SC2071-1 stamp equal to floor passes (-ge, not -gt)'
expect_bad '2026-05-31T23:59:59Z' '2026-06-01T00:00:00Z' 'CI-SC2071-2 stamp one second below floor refused'
expect_ok '2026-06-01T00:00:01Z' '2026-06-01T00:00:00Z' 'CI-SC2071-3 stamp one second above floor passes'
expect_ok '20260601000000' '2026-06-01T00:00:00Z' 'CI-SC2071-4 compact stamp equal to ISO floor passes'
expect_bad '2026-01-01T00:00:00Z' '2026-06-01T00:00:00Z' 'CI-SC2071-5 stamp months below floor refused'
expect_ok '0001-01-01T00:00:00Z' '0' 'CI-SC2071-6 smallest valid stamp passes with floor 0'
expect_ok '2026-07-01T00:00:00Z' '0' 'CI-SC2071-7 any valid stamp passes with floor 0'
expect_bad '2026-07-01T00:00:00Z' '2026-06-01T00:00:00.500Z' 'CI-SC2071-8 fractional-second floor is malformed'
expect_bad 'not-a-timestamp' '0' 'CI-SC2071-9 malformed stamp refused'
# GPT arbitration (20261130): plain -ge treats a leading zero as octal,
# so a year-0999 floor/stamp containing 8/9 errored ("value too great
# for base") and a valid stamp was refused. These cases FAIL on the
# -ge code and PASS on the 10# decimal code.
expect_ok '2025-01-01T00:00:00Z' '0999-01-01T00:00:00Z' 'CI-SC2071-10 stamp 2025 passes a year-0999 floor (8/9 digits, not octal)'
expect_ok '0999-01-01T00:00:00Z' '0999-01-01T00:00:00Z' 'CI-SC2071-11 stamp equal to a year-0999 floor passes'
expect_bad '0998-12-31T23:59:59Z' '0999-01-01T00:00:00Z' 'CI-SC2071-12 stamp below a year-0999 floor refused'
expect_ok '0899-08-09T08:09:08Z' '0' 'CI-SC2071-13 year-0899 stamp with 8/9 digits passes with floor 0'
unset ABOX_SIGNING_MIN_TIMESTAMP_UTC

if (( failures == 0 )); then fx_pass "CI SC2071 timestamp boundary ($total cases)"; exit 0; fi
printf '%s of %s assertion(s) FAILED\n' "$failures" "$total" >&2
exit 1
