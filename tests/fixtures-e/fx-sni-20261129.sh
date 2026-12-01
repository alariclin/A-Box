#!/usr/bin/env bash
# SNI leg fixture (fix-sni-20261129): behavioral tests for the SNI selector.
# Extracts REAL functions from the built install.sh (never hand copies) and
# runs them against stubbed network surroundings.
# Usage: INSTALL_SH=<path> bash tests/fixtures-e/fx-sni-20261129.sh
# Exit 0 = all pass, 1 = any fail. Each test prints PASS:/FAIL:.
set -u
FX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$FX_DIR/fx-lib.sh"
FIXDIR="$HOME/workspace/finalcheck/fix-sni-20261129"
TMP=$(mktemp -d /tmp/A-Box-fx-sni.XXXXXX) || exit 1
trap 'rm -rf -- "$TMP"' EXIT
FAILURES=0
pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; FAILURES=$((FAILURES + 1)); }
check() { # check <desc> <cmd...>
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}

# ---- extract real functions from built install.sh ----
FNS="$TMP/fns.sh"; : > "$FNS"
fx_extract_colors "$TMP/colors.sh" && cat "$TMP/colors.sh" >> "$FNS"
fx_extract_i18n "$TMP/i18n.sh" && cat "$TMP/i18n.sh" >> "$FNS"
cat >> "$FNS" <<'EOF_STUB'
msg() { printf '%s\n' "$*"; }
die() { printf 'DIE: %s\n' "$*" >&2; exit 1; }
pause_return() { return 0; }
EOF_STUB
for fn in valid_domain valid_sni valid_public_ip valid_ip_address valid_ipv4_cidr valid_ipv6_cidr valid_decimal_upto resolve_domain_addresses is_yes \
    get_public_ip install_file_atomically path_owned_by_root path_mode_has_no_group_other_write \
    path_parent_chain_safe path_tree_has_mountpoint ensure_abox_dir_owned \
    sni_seed_age_days sni_note_seed_origin \
    sni_normalize_candidate_file sni_load_candidate_seed sni_store_candidate_cache \
    write_sni_candidate_library sni_build_diverse_candidate_pool sni_domain_penalty \
    sni_org_cdn_penalty sni_report_fit_tier sni_raw_score sni_adjust_score \
    sni_probe_domain sni_openssl_check sni_verify_raw_report _sni_pad_unverified_rows \
    sni_resolve_public_ip sni_san_matches_domain sni_probe_candidate_tier \
    sni_auto_select_default sni_verified_amazon_fallback _sni_auto_restore_exit_trap \
    _sni_auto_fwd_exit _sni_auto_install_fwd_exit \
    sni_save_last_successful sni_load_last_successful sni_seed_freshness_warning \
    sni_mainland_verify_guide sni_record_mainland_result sni_mainland_status \
    asn_lookup_ip; do
    fx_extract_func "$INSTALL_SH" "$fn" "$TMP/fn-$fn.sh" 2>/dev/null && cat "$TMP/fn-$fn.sh" >> "$FNS" || true
done
# shellcheck source=/dev/null
source "$FNS"

export ABOX_LANG=en ABOX_DIR="$TMP/abox"
mkdir -p -m 700 "$ABOX_DIR"
ABOX_SNI_CANDIDATE_URL_DEFAULT='https://raw.githubusercontent.com/alariclin/A-Box/main/data/sni-candidates.txt'
ABOX_SNI_CANDIDATE_MAX_BYTES=1048576
ABOX_SNI_CANDIDATE_MAX_ROWS=12000
ABOX_SNI_CANDIDATE_MIN_ROWS=100
ABOX_SNI_DEFAULT_MAX=8192
ABOX_SNI_HARD_MAX=16384
ABOX_CURL_TLS13_SUPPORTED=1
ABOX_CURL_HTTP2_SUPPORTED=1

REPO_DIR="$(cd "$FX_DIR/../.." && pwd)"
SEED="$REPO_DIR/data/sni-candidates.txt"

# ---- T1: data file ----
check 'T1a no microsoft/bing lines in seed' bash -c "[[ \$(grep -cE '(\\.|^)(microsoft\\.com|bing\\.com)\$' '$SEED') == 0 ]]"
check 'T1b www.jetbrains.com in seed' grep -qx 'www.jetbrains.com' "$SEED"
check 'T1c www.ti.com in seed' grep -qx 'www.ti.com' "$SEED"
check 'T1d slack.com in seed' grep -qx 'slack.com' "$SEED"
check 'T1e ftp.osuosl.org NOT in seed (TLS1.2-only, S1 verified)' bash -c "! grep -qx 'ftp.osuosl.org' '$SEED'"
check 'T1f no amazon lines in seed' bash -c "[[ \$(grep -ci 'amazon' '$SEED') == 0 ]]"
check 'T1g university roots in seed' bash -c "grep -qx 'www.cam.ac.uk' '$SEED' && grep -qx 'www.ox.ac.uk' '$SEED' && grep -qx 'www.unimelb.edu.au' '$SEED' && grep -qx 'www.sydney.edu.au' '$SEED' && grep -qx 'www.unsw.edu.au' '$SEED' && grep -qx 'www.monash.edu' '$SEED' && grep -qx 'www.auckland.ac.nz' '$SEED'"
check 'T1h terraform.io in seed' grep -qx 'terraform.io' "$SEED"

# ---- T2: strong table ----
STRONG_LIST=$(sed -n 's/.*split("\([^"]*\)", _strong.*/\1/p' "$INSTALL_SH" | head -1)
for dead in github cloudflare google openai anthropic huggingface fastly akamai cloudfront amazonaws microsoft pytorch tensorflow ovhcloud wikimedia wikipedia nist cisa cambridge ox unimelb sydney unsw monash auckland; do
    check "T2 strong table drops $dead" bash -c "[[ \"\$(tr ' ' '\n' <<< \"$STRONG_LIST\" | grep -xc '$dead' 2>/dev/null)\" == 0 ]]"
done
check 'T2b strong table keeps jetbrains' bash -c "[[ \"\$(tr ' ' '\n' <<< \"$STRONG_LIST\" | grep -xc 'jetbrains')\" == 1 ]]"
check 'T2c strong table keeps terraform' bash -c "[[ \"\$(tr ' ' '\n' <<< \"$STRONG_LIST\" | grep -xc 'terraform')\" == 1 ]]"

# ---- T3: generated library (subshell: die() exits) ----
(
    ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$SEED" ABOX_SNI_FULL_MAX=0 \
        write_sni_candidate_library full "$TMP/lib-full.txt" 2>"$TMP/lib-err.txt"
    rc=$?
    (( rc == 0 )) || { echo "library build rc=$rc"; cat "$TMP/lib-err.txt" >&2; exit 1; }
    n=$(wc -l < "$TMP/lib-full.txt" | tr -d ' ')
    (( n >= 2500 )) || { echo "library too small: $n"; exit 1; }
    grep -qx 'www.jetbrains.com' "$TMP/lib-full.txt" || { echo 'missing www.jetbrains.com'; exit 1; }
    grep -qx 'www.ti.com' "$TMP/lib-full.txt" || { echo 'missing www.ti.com'; exit 1; }
    grep -qx 'slack.com' "$TMP/lib-full.txt" || { echo 'missing slack.com'; exit 1; }
    ! grep -qx 'ftp.osuosl.org' "$TMP/lib-full.txt" || { echo 'ftp.osuosl.org must not be generated'; exit 1; }
    ! grep -Eq '^(api|status|cdn|assets|static|img|images|auth|login|mail|smtp|metrics|telemetry|edge|mobile|support|help|download|downloads|registry|acme-v02)\.' "$TMP/lib-full.txt" || { echo 'infra prefixes must not be generated'; exit 1; }
    ! grep -Eq '(^|\.)(microsoft|bing)\.com$' "$TMP/lib-full.txt" || { echo 'microsoft/bing must be gone'; exit 1; }
    ! grep -Eiq '(^|\.)(google|gstatic|googleapis|googleusercontent|youtube|facebook|instagram|twitter|x|tiktok|telegram|whatsapp|wikipedia|wikimedia|openai|anthropic|huggingface|torproject|apple|icloud|nist|cisa|github)\.' "$TMP/lib-full.txt" || { echo 'excluded brands must stay out'; exit 1; }
) >/dev/null 2>&1 && pass 'T3 generated library: size/new entries/no infra prefixes/no dead brands' || fail 'T3 generated library: size/new entries/no infra prefixes/no dead brands'

# ---- T4/T5/T7/T8: selector behavior with stubbed network ----
# Fixture seed: 40 distinct roots, www.rootNN.com, one per line, plus 60
# filler hosts so the seed clears the 100-row minimum (fillers share one
# root, so the pool stays 41 lines: roots 1-40 + filler001.example.org).
: > "$TMP/fx-seed.txt"
for i in $(seq -w 1 40); do printf 'www.root%s.com\n' "$i" >> "$TMP/fx-seed.txt"; done
for i in $(seq -w 1 60); do printf 'filler%s.example.org\n' "$i" >> "$TMP/fx-seed.txt"; done
# Stubs (defined after sourcing real fns, so they win).
FX_PASS_DOMAINS=''
sni_probe_domain() { # $1 domain $2 raw $3 timeout: append a stage-1 row only for pass domains
    local domain="$1" raw="$2"
    case " $FX_PASS_DOMAINS " in *" $domain "*) printf '%s\t%s\tapp=0.04s\tttfb=0.1s\ttotal=0.11s\thttp=2\tcode=200\tip=1.1.1.1\n' '1000' "$domain" >> "$raw" ;; esac
    return 0
}
sni_verify_raw_report() { # $1 raw_sorted $2 verified: every raw row verifies as C (tls13/h2/san ok, ASN unknown)
    local raw_sorted="$1" verified="$2" line score domain c3 c4 c5 c6 c7 c8
    : > "$verified" || return 1
    while IFS=$'\t' read -r score domain c3 c4 c5 c6 c7 c8; do
        [[ -n "$domain" ]] || continue
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\ttls13=1\talpn=h2\tsan=1\tasn=unknown\tcountry=unknown\tasnmatch=0\tsamecountry=0\torg=unknown\tcdnpenalty=0\n' \
            "$score" "$domain" "$c3" "$c4" "$c5" "$c6" "$c7" "$c8" >> "$verified"
    done < "$raw_sorted"
    return 0
}
FX_TIER='A'
sni_probe_candidate_tier() { printf '%s\n' "$FX_TIER"; return 0; }
sni_dns_resolvable() { return 0; }
get_public_ip() { printf '1.2.3.4\n'; return 0; }
asn_lookup_ip() { printf 'asn=unknown\tcountry=unknown\torg=unknown'; return 0; }

run_selector() { # env set by caller; stdin from /dev/null; prints stdout, stderr to file
    ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$1" ABOX_SNI_ROTATE_OFFSET="${2:-0}" \
        sni_auto_select_default </dev/null >"$TMP/sel-out.txt" 2>"$TMP/sel-err.txt"
    printf '%s' "$?"
}

# T4: all batches fail, no saved target, no explicit -> nonzero, no amazon.
FX_PASS_DOMAINS=''
rm -f -- "$ABOX_DIR/A-Box-sni-last-successful"
rc=$(run_selector "$TMP/fx-seed.txt" 0)
if [[ "$rc" != '0' ]] && ! grep -qi 'amazon' "$TMP/sel-out.txt" "$TMP/sel-err.txt"; then pass 'T4 all batches fail -> nonzero, no Amazon substitution'; else fail "T4 all batches fail -> nonzero, no Amazon substitution (rc=$rc out=$(cat "$TMP/sel-out.txt"))"; fi

# T5: first batch fails, second batch succeeds (pass domains only in rows 17-18).
FX_PASS_DOMAINS='www.root17.com www.root18.com'
rc=$(run_selector "$TMP/fx-seed.txt" 0)
if [[ "$rc" == '0' ]] && grep -qx 'www.root17.com' "$TMP/sel-out.txt"; then pass 'T5 later disjoint batch succeeds after first batch fails'; else fail "T5 later disjoint batch succeeds (rc=$rc out=$(cat "$TMP/sel-out.txt"))"; fi

# T5b: rotation offset changes the first batch (offset 16 -> first batch starts at row 17).
FX_PASS_DOMAINS='www.root17.com www.root18.com'
rc=$(run_selector "$TMP/fx-seed.txt" 16)
if [[ "$rc" == '0' ]] && grep -qx 'www.root17.com' "$TMP/sel-out.txt"; then pass 'T5b rotation offset moves first batch'; else fail "T5b rotation offset (rc=$rc out=$(cat "$TMP/sel-out.txt"))"; fi

# T7a: library unavailable, saved target revalidates (tier A) -> saved target returned.
printf 'www.saved-example.com\t443\t2026-11-29\n' > "$ABOX_DIR/A-Box-sni-last-successful"
chmod 600 "$ABOX_DIR/A-Box-sni-last-successful"
FX_TIER='A'; FX_PASS_DOMAINS=''
rc=$(run_selector '/nonexistent/seed-missing.txt' 0)
if [[ "$rc" == '0' ]] && grep -qx 'www.saved-example.com' "$TMP/sel-out.txt"; then pass 'T7a saved target revalidates and is used when library is unavailable'; else fail "T7a saved target revalidation (rc=$rc out=$(cat "$TMP/sel-out.txt") err=$(cat "$TMP/sel-err.txt"))"; fi

# T7b: saved target fails revalidation (tier D) -> nonzero, no substitution.
FX_TIER='D'
rc=$(run_selector '/nonexistent/seed-missing.txt' 0)
if [[ "$rc" != '0' ]] && ! grep -qi 'amazon' "$TMP/sel-out.txt" "$TMP/sel-err.txt"; then pass 'T7b failed saved target -> nonzero, no substitution'; else fail "T7b failed saved target (rc=$rc out=$(cat "$TMP/sel-out.txt"))"; fi
rm -f -- "$ABOX_DIR/A-Box-sni-last-successful"

# T8: fresh non-interactive, no library/cache/saved -> nonzero + explicit message, no files created.
rm -rf -- "$TMP/abox-fresh"; mkdir -p -m 700 "$TMP/abox-fresh"
(
    export ABOX_DIR="$TMP/abox-fresh"
    unset ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE
    ABOX_SNI_CANDIDATE_URL='https://invalid.example.invalid/sni-candidates.txt'
    FX_TIER='D'; FX_PASS_DOMAINS=''
    sni_auto_select_default </dev/null >"$TMP/sel8-out.txt" 2>"$TMP/sel8-err.txt"
    echo "$?" > "$TMP/sel8-rc.txt"
)
rc8=$(cat "$TMP/sel8-rc.txt")
if [[ "$rc8" != '0' ]] && grep -q 'Candidate library unavailable; no candidates tested; no saved target' "$TMP/sel8-err.txt" && [[ -z "$(find "$TMP/abox-fresh" -type f | head -1)" ]]; then
    pass 'T8 fresh non-interactive: nonzero, exact message, no service/file change'
else
    fail "T8 fresh non-interactive (rc=$rc8 err=$(cat "$TMP/sel8-err.txt") files=$(find "$TMP/abox-fresh" -type f))"
fi

# T12: explicit SNI honored (tier A) and explicit failure stops (tier D, no fallback).
FX_TIER='A'; FX_PASS_DOMAINS=''
rc=$(ABOX_SNI_EXPLICIT='www.root17.com' ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$TMP/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null >"$TMP/sel-out.txt" 2>"$TMP/sel-err.txt"; echo "$?")
if [[ "$rc" == '0' ]] && grep -qx 'www.root17.com' "$TMP/sel-out.txt"; then pass 'T12a explicit SNI (tier A) is used'; else fail "T12a explicit SNI (rc=$rc out=$(cat "$TMP/sel-out.txt"))"; fi
FX_TIER='D'
rc=$(ABOX_SNI_EXPLICIT='www.root17.com' ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$TMP/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null >"$TMP/sel-out.txt" 2>"$TMP/sel-err.txt"; echo "$?")
if [[ "$rc" != '0' ]] && ! grep -qx 'www.root17.com' "$TMP/sel-out.txt" && ! grep -qi 'amazon' "$TMP/sel-out.txt" "$TMP/sel-err.txt"; then pass 'T12b explicit SNI failure stops, no silent substitution'; else fail "T12b explicit failure (rc=$rc out=$(cat "$TMP/sel-out.txt"))"; fi
unset ABOX_SNI_EXPLICIT

# T6: 429 locality-unknown note (real verify + stubbed ASN 429 + stubbed openssl).
(
    sni_openssl_check() { printf 'tls13=1\talpn=h2\tsan=1'; return 0; }
    asn_lookup_ip() { # $1 ip $2 cache_dir: 429 short-circuit marker
        if [[ -n "${2:-}" ]]; then : > "$2/.rate_limited" 2>/dev/null || true; fi
        printf 'asn=unknown\tcountry=unknown\torg=unknown'; return 0
    }
    # Re-source real verify (stub above replaced it in this subshell? No:
    # the stub is defined in the parent shell; here we must restore the real one.)
    # The real sni_verify_raw_report was overwritten by the stub in this shell,
    # so this test uses the extracted real function file directly.
    source "$TMP/fn-sni_verify_raw_report.sh"
    source "$TMP/fn-sni_openssl_check.sh" 2>/dev/null || true
    sni_openssl_check() { printf 'tls13=1\talpn=h2\tsan=1'; return 0; }
    asn_lookup_ip() {
        if [[ -n "${2:-}" ]]; then : > "$2/.rate_limited" 2>/dev/null || true; fi
        printf 'asn=unknown\tcountry=unknown\torg=unknown'; return 0
    }
    printf '%s\t%s\tapp=0.04s\tttfb=0.1s\ttotal=0.11s\thttp=2\tcode=200\tip=1.1.1.1\n' '1000' 'www.root17.com' > "$TMP/t6-raw.tsv"
    FX_PASS_DOMAINS='www.root17.com'
    ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$TMP/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=16 \
        sni_auto_select_default </dev/null >"$TMP/sel-out.txt" 2>"$TMP/sel-err.txt"
    echo "$?" > "$TMP/t6-rc.txt"
) 2>/dev/null
rc6=$(cat "$TMP/t6-rc.txt" 2>/dev/null || echo '?')
if [[ "$rc6" == '0' ]] && grep -qx 'www.root17.com' "$TMP/sel-out.txt" && grep -qi 'ASN.*unknown\|locality unknown' "$TMP/sel-err.txt"; then
    pass 'T6 429: C-tier selection succeeds, locality-unknown is stated'
else
    fail "T6 429 locality note (rc=$rc6 out=$(cat "$TMP/sel-out.txt" 2>/dev/null) err=$(cat "$TMP/sel-err.txt" 2>/dev/null))"
fi

# ---- T9: freshness warning ----
if declare -F sni_seed_freshness_warning >/dev/null 2>&1; then
    touch -d '2026-01-01' "$TMP/old-seed.txt"
    touch "$TMP/new-seed.txt"
    if sni_seed_freshness_warning "$TMP/old-seed.txt" 2>&1 | grep -qi '90 days\|stale\|expired'; then pass 'T9a old seed warns'; else fail 'T9a old seed warns'; fi
    if sni_seed_freshness_warning "$TMP/new-seed.txt" 2>&1 | grep -qi '90 days\|stale\|expired'; then fail 'T9b fresh seed must not warn'; else pass 'T9b fresh seed must not warn'; fi
else
    fail 'T9 sni_seed_freshness_warning missing'
fi

# ---- T10: mainland record/status ----
if declare -F sni_record_mainland_result >/dev/null 2>&1 && declare -F sni_mainland_status >/dev/null 2>&1; then
    printf 'y\ny\n' | sni_record_mainland_result 'www.root17.com' '443' >/dev/null 2>&1
    if grep -q 'www.root17.com' "$ABOX_DIR/A-Box-sni-mainland.tsv" 2>/dev/null && sni_mainland_status 2>&1 | grep -q 'www.root17.com'; then
        pass 'T10 mainland record round-trips and status shows it'
    else
        fail 'T10 mainland record round-trip'
    fi
    rm -f -- "$ABOX_DIR/A-Box-sni-mainland.tsv"
    if sni_mainland_status 2>&1 | grep -qi 'not.*verified\|未验证\|no mainland'; then pass 'T10b no record -> clearly unverified'; else fail 'T10b no record -> clearly unverified'; fi
else
    fail 'T10 mainland functions missing'
fi

# ---- T11: self-steal prototype ----
_PROTO="${SNI_PROTOTYPE_PATH:-$FIXDIR/self-steal-prototype.sh}"
if [[ -x "$_PROTO" ]]; then
    if "$_PROTO" 'nonexistent.invalid' '1.2.3.4' "$TMP/no-nginx" >/dev/null 2>&1; then
        fail 'T11 self-steal prototype must fail closed on fake domain'
    else
        pass 'T11 self-steal prototype fails closed on fake domain'
    fi
else
    printf 'SKIP: T11 self-steal prototype not present in this checkout (set SNI_PROTOTYPE_PATH)\n'
fi

# ---- T13: no Amazon-specific selector remains (outside the self-test region,
# which mentions the name only in its own removal assertions) ----
if grep -q 'sni_verified_amazon_fallback() {' "$INSTALL_SH"; then fail 'T13 sni_verified_amazon_fallback must be gone'; else pass 'T13 sni_verified_amazon_fallback gone'; fi
if sed '/^run_self_tests() {$/,/^main() {$/d' "$INSTALL_SH" | grep -qi 'amazon fallback'; then fail 'T13b no Amazon-fallback wording may remain outside self-test'; else pass 'T13b no Amazon-fallback wording outside self-test'; fi

# ---- T14: XTLS #2256 downgraded (checked in the penalty function itself;
# the self-test region mentions the number only in its removal assertion) ----
if sed -n '/^sni_domain_penalty() {$/,/^}/p' "$INSTALL_SH" | grep -q 'XTLS #2256'; then fail 'T14 XTLS #2256 citation must be downgraded'; else pass 'T14 XTLS #2256 citation gone'; fi
if grep -q '\[无法核实\]' "$INSTALL_SH"; then pass 'T14b unverifiable marker present'; else fail 'T14b unverifiable marker present'; fi

# ---- T15: F-S1-01 -- a subshell must never execute the caller's EXIT cleanup ----
# Shape: the self-test's SNI `( )` block calls the selector directly in a
# subshell that inherits the main shell's lone `rm -rf $tmp` EXIT trap.
# The old forwarder (installed by the R3-14 gate whenever the caller
# also had an INT/TERM trap) executed that cleanup at subshell exit,
# deleting the temp dir mid-run (SELF_TEST_FAILED=124). The gate could
# not hold because trap presence cannot prove ownership: a
# backgrounded run inherits SIGINT ignored, which `trap -p` reports
# as the non-empty `trap -- '' SIGINT`, so the gate opened on every
# backgrounded `--self-test`; an inherited RETURN trap opens it the
# same way (`trap -p RETURN` inside a function called in a `( )`
# subshell shows the inherited trap; it reads empty only in the main
# shell). T15-fg is the lone-EXIT control (passes on old code too);
# T15-bg/int/term/return/g fail on the old code and pass on the fix.
# T15-bg runs through a driver script that the fixture backgrounds as
# a whole: that is the leg3 shape. Backgrounding only the `( )` block
# inside a foreground script does NOT trigger the old code -- the
# selector's `$(trap -p INT)` capture reads empty there even though a
# direct `trap -p INT` in the same shell shows the pseudo-trap -- so
# a `( )`-only backgrounded test would pass on old code for the wrong
# reason and is not used.
_t15_saved_exit_trap=$(trap -p EXIT || true)
_t15_saved_int_trap=$(trap -p INT || true)
_t15_saved_term_trap=$(trap -p TERM || true)
_t15_saved_return_trap=$(trap -p RETURN || true)
_t15_restore_traps() { # restore the dispositions this section found, not `trap -`
    if [[ -n "$_t15_saved_int_trap" ]]; then eval "$_t15_saved_int_trap"; else trap - INT; fi
    if [[ -n "$_t15_saved_term_trap" ]]; then eval "$_t15_saved_term_trap"; else trap - TERM; fi
    if [[ -n "$_t15_saved_return_trap" ]]; then eval "$_t15_saved_return_trap"; else trap - RETURN; fi
    if [[ -n "$_t15_saved_exit_trap" ]]; then eval "$_t15_saved_exit_trap"; else trap - EXIT; fi
}
_t15_run_block() { # $1 = mode (fg|int|term|return), $2 = victim dir
    local _mode="$1" _d="$2" _t15_block_rc=0
    trap "rm -rf -- '$_d'" EXIT
    FX_PASS_DOMAINS=''
    rm -f -- "$ABOX_DIR/A-Box-sni-last-successful"
    case "$_mode" in
        int) trap 'true' INT ;;
        term) trap 'true' TERM ;;
        return) trap 'true' RETURN ;;
    esac
    # NOTE: the stdout/stderr redirect sits OUTSIDE the parens so it
    # applies to the whole subshell INCLUDING its exit-trap execution.
    # A redirect inside the parens binds only to the selector call,
    # leaving the ( ) exit stdout as the fixture's stdout -- under
    # `| tee` that is a pipe, and the forwarder's pipe backstop would
    # suppress a reintroduced forwarder, passing T15 for the wrong
    # reason (GPT r1 finding 5, verified: int/term/return passed
    # under tee on the old build before this fix).
    ( ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$TMP/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null ) >/dev/null 2>&1 || _t15_block_rc=$?
    # Positive witness: the selector must have run and returned 1 (all
    # batches fail with FX_PASS_DOMAINS empty). Any other rc means the
    # exercised path did not run as designed (a silent early failure
    # would otherwise pass by leaving the victim untouched).
    [[ "$_t15_block_rc" == '1' ]] || fail "T15-$_mode selector call returned $_t15_block_rc, expected 1"
    _t15_restore_traps
}
_t15_run_bg_driver() { # $1 = victim dir: background the whole driver script
    local _d="$1"
    cat > "$TMP/t15bg-driver.sh" <<'EOF_T15BG'
#!/usr/bin/env bash
# T15-bg driver: foreground ( ) block inside a script the fixture runs
# BACKGROUNDED (the leg3 shape). Reads FNS_PATH, SEED_PATH, ABOX_DIR,
# VICTIM from the environment. Stubs are redefined here AFTER sourcing
# $FNS, so they win over the real network functions.
set -u
source "$FNS_PATH"
# Positive witness: a stale FNS_PATH must fail loudly here instead of
# silently skipping the selector call and passing on an untouched
# victim (the driver has no `set -e`, so the check is explicit).
command -v sni_auto_select_default >/dev/null || exit 2
export ABOX_LANG=en ABOX_DIR="$ABOX_DIR"
ABOX_SNI_CANDIDATE_URL_DEFAULT='https://raw.githubusercontent.com/alariclin/A-Box/main/data/sni-candidates.txt'
ABOX_SNI_CANDIDATE_MAX_BYTES=1048576
ABOX_SNI_CANDIDATE_MAX_ROWS=12000
ABOX_SNI_CANDIDATE_MIN_ROWS=100
ABOX_SNI_DEFAULT_MAX=8192
ABOX_SNI_HARD_MAX=16384
ABOX_CURL_TLS13_SUPPORTED=1
ABOX_CURL_HTTP2_SUPPORTED=1
FX_PASS_DOMAINS=''
sni_probe_domain() {
    local domain="$1" raw="$2"
    case " $FX_PASS_DOMAINS " in *" $domain "*) printf '%s\t%s\tapp=0.04s\tttfb=0.1s\ttotal=0.11s\thttp=2\tcode=200\tip=1.1.1.1\n' '1000' "$domain" >> "$raw" ;; esac
    return 0
}
sni_verify_raw_report() {
    local raw_sorted="$1" verified="$2" line score domain c3 c4 c5 c6 c7 c8
    : > "$verified" || return 1
    while IFS=$'\t' read -r score domain c3 c4 c5 c6 c7 c8; do
        [[ -n "$domain" ]] || continue
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\ttls13=1\talpn=h2\tsan=1\tasn=unknown\tcountry=unknown\tasnmatch=0\tsamecountry=0\torg=unknown\tcdnpenalty=0\n' \
            "$score" "$domain" "$c3" "$c4" "$c5" "$c6" "$c7" "$c8" >> "$verified"
    done < "$raw_sorted"
    return 0
}
rm -f -- "$ABOX_DIR/A-Box-sni-last-successful"
trap "rm -rf -- '$VICTIM'" EXIT
# Redirect outside the parens (same reason as _t15_run_block: the
# forwarder's pipe check must see a file at ( ) exit, not the
# fixture's stdout).
( ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$SEED_PATH" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null ) >/dev/null 2>&1
printf '%s\n' "$?" > "$VICTIM/witness-rc"
: > "$VICTIM/witness-ran"
# Clear this shell's own EXIT trap before exiting: the fixture checks
# the victim dir afterwards, and this trap firing at driver exit would
# delete it and mask the result either way.
trap - EXIT
EOF_T15BG
    local _t15_driver_rc=0
    FNS_PATH="$FNS" SEED_PATH="$TMP/fx-seed.txt" ABOX_DIR="$ABOX_DIR" VICTIM="$_d" bash "$TMP/t15bg-driver.sh" >/dev/null 2>&1 &
    wait "$!" 2>/dev/null || _t15_driver_rc=$?
    # Witnesses are returned through globals for the caller's checks.
    _T15_BG_DRIVER_RC="$_t15_driver_rc"
}
for _t15_mode in fg bg int term return; do
    _t15_d=$(mktemp -d /tmp/A-Box-fx-sni-t15.XXXXXX) || exit 1
    if [[ "$_t15_mode" == 'bg' ]]; then
        _t15_run_bg_driver "$_t15_d"
        if [[ -d "$_t15_d" ]]; then
            pass "T15-$_t15_mode subshell selector call must not delete the caller's temp dir"
            if [[ "$_T15_BG_DRIVER_RC" == '0' ]] && [[ -e "$_t15_d/witness-ran" ]] && [[ "$(cat "$_t15_d/witness-rc" 2>/dev/null)" == '1' ]]; then
                pass 'T15-bg driver witness: selector ran and returned 1'
            else
                fail 'T15-bg driver witness: selector ran and returned 1'
            fi
        else
            fail "T15-$_t15_mode subshell selector call must not delete the caller's temp dir"
        fi
    else
        _t15_run_block "$_t15_mode" "$_t15_d"
        if [[ -d "$_t15_d" ]]; then pass "T15-$_t15_mode subshell selector call must not delete the caller's temp dir"; else fail "T15-$_t15_mode subshell selector call must not delete the caller's temp dir"; fi
    fi
    rm -rf -- "$_t15_d"
done

# T15f: main-shell reinstall preserved -- a direct selector call in the
# main shell must leave the caller's EXIT trap installed afterwards
# (not executed by the call itself).
_t15f_d=$(mktemp -d /tmp/A-Box-fx-sni-t15f.XXXXXX) || exit 1
trap "touch '$_t15f_d/fired'" EXIT
FX_PASS_DOMAINS=''
ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$TMP/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null >/dev/null 2>&1 || true
if trap -p EXIT | grep -q 'fired' && [[ ! -e "$_t15f_d/fired" ]]; then pass 'T15f main-shell selector call reinstalls (not runs) the caller EXIT trap'; else fail 'T15f main-shell selector call reinstalls (not runs) the caller EXIT trap'; fi
_t15_restore_traps
rm -rf -- "$_t15f_d"

# T15g: die() inside the selector in a subshell must NOT run the
# caller's EXIT action (same invariant as the forwarder). The stub
# leaves an entry marker and the ( ) block writes `nodie` only if the
# selector returns normally, so a test that never reaches the stub
# cannot pass silently; the workdir snapshot proves the selector's OWN
# cleanup still ran in the subshell.
_t15g_d=$(mktemp -d /tmp/A-Box-fx-sni-t15g.XXXXXX) || exit 1
_t15g_marker="$_t15g_d/fired"
_t15g_stub="$_t15g_d/stub-ran"
_t15g_wd_before=$(ls -d /tmp/A-Box-sni-auto.* 2>/dev/null | sort || true)
( trap "touch '$_t15g_marker'" EXIT
  sni_load_candidate_seed() { touch "$_t15g_stub"; die 't15g-boom'; }
  FX_PASS_DOMAINS=''
  ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$TMP/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null >/dev/null 2>&1
  printf 't15g-nodie\n' > "$_t15g_d/nodie" ) 2>/dev/null || true
source "$TMP/fn-sni_load_candidate_seed.sh"
_t15g_wd_after=$(ls -d /tmp/A-Box-sni-auto.* 2>/dev/null | sort || true)
if [[ -e "$_t15g_marker" ]]; then fail 'T15g subshell die() must not run the caller EXIT action'; else pass 'T15g subshell die() must not run the caller EXIT action'; fi
if [[ -e "$_t15g_stub" ]] && [[ ! -e "$_t15g_d/nodie" ]]; then pass 'T15g die stub was reached (no normal return)'; else fail 'T15g die stub was reached (no normal return)'; fi
if [[ "$_t15g_wd_before" == "$_t15g_wd_after" ]]; then pass 'T15g selector workdir was cleaned up in the subshell'; else fail 'T15g selector workdir was cleaned up in the subshell'; fi
rm -rf -- "$_t15g_d"

# T15h: die() inside the selector in the MAIN shell MUST still run the
# caller's EXIT action (R3-15 preserved). Runs in a child so the
# fixture shell itself is not exited. The stub leaves an entry marker,
# so a child that never reaches the stub cannot pass on the ordinary
# exit-time trap alone. NOTE: this runs WITHOUT errexit, matching
# install.sh (which sets -u but not -e). Under `bash -e` a stub that
# exits nonzero can terminate the EXIT handler at the standalone
# `(exit "$_sni_auto_rc")` before the saved action runs -- verified
# on the old build too, i.e. a pre-existing R3-15 limitation, not a
# regression of this fix, and unreachable in production.
_t15h_d=$(mktemp -d /tmp/A-Box-fx-sni-t15h.XXXXXX) || exit 1
FNS_PATH="$FNS" SEED_PATH="$TMP/fx-seed.txt" MARKER_PATH="$_t15h_d/fired" STUB_PATH="$_t15h_d/stub-ran" ABOX_DIR="$ABOX_DIR" bash -c '
  source "$FNS_PATH"
  trap "touch '\''$MARKER_PATH'\''" EXIT
  sni_load_candidate_seed() { touch "$STUB_PATH"; die "t15h-boom"; }
  ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$SEED_PATH" ABOX_SNI_ROTATE_OFFSET=0 sni_auto_select_default </dev/null >/dev/null 2>&1
' 2>/dev/null || true
if [[ -e "$_t15h_d/fired" ]] && [[ -e "$_t15h_d/stub-ran" ]]; then pass 'T15h main-shell die() still runs the caller EXIT action (R3-15)'; else fail 'T15h main-shell die() still runs the caller EXIT action (R3-15)'; fi
rm -rf -- "$_t15h_d"

# T15i/T15j: the shared forwarder guard, tested directly. The selector
# path no longer installs a forwarder, so without these tests a revert
# of the guard alone would pass every other T15 test while a
# radar-installed forwarder could again execute the ancestor's
# cleanup. Both install a forwarder with a saved caller action via the
# real installer; stdout is a file (not a pipe) so the pipe backstop
# cannot mask the result.
_t15i_d=$(mktemp -d /tmp/A-Box-fx-sni-t15i.XXXXXX) || exit 1
( trap "touch '$_t15i_d/fired'" EXIT
  _SNI_AUTO_EXIT_STACK_N=1
  _SNI_AUTO_EXIT_STACK[1]="$(trap -p EXIT)"
  trap - EXIT
  _sni_auto_install_fwd_exit 1 ) >/dev/null 2>&1 || true
if [[ -e "$_t15i_d/fired" ]]; then fail 'T15i forwarder in a subshell must not run the saved caller action'; else pass 'T15i forwarder in a subshell must not run the saved caller action'; fi
rm -rf -- "$_t15i_d"

# T15j: the same forwarder in the OWNER shell must still run the saved
# action at owner exit (the guard allows BASHPID == $$). Child process
# so the fixture shell itself is not exited.
_t15j_d=$(mktemp -d /tmp/A-Box-fx-sni-t15j.XXXXXX) || exit 1
FNS_PATH="$FNS" MARKER_PATH="$_t15j_d/fired" bash -c '
  source "$FNS_PATH"
  trap "touch '\''$MARKER_PATH'\''" EXIT
  _SNI_AUTO_EXIT_STACK_N=1
  _SNI_AUTO_EXIT_STACK[1]="$(trap -p EXIT)"
  trap - EXIT
  _sni_auto_install_fwd_exit 1
' >/dev/null 2>&1 || true
if [[ -e "$_t15j_d/fired" ]]; then pass 'T15j forwarder in the owner shell still runs the saved action'; else fail 'T15j forwarder in the owner shell still runs the saved action'; fi
rm -rf -- "$_t15j_d"

printf 'fx-sni-20261129: %s failure(s)\n' "$FAILURES"
[[ "$FAILURES" == '0' ]]
