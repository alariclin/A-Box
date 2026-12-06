#!/bin/bash
# M3-B2 fix verification: watchdog/deadline P1-18..P1-20, P2-3, P2-4, P2-5.
# Asserts FIXED behaviour (mirror of M3 t20, expectations inverted).
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness4.sh"
export ABOX_DIR="$T/ddr"
mkdir -p "$ABOX_DIR"
sleep() { return 0; }

echo "=== P1-18: malformed fetch budgets must fail closed, not look unarmed ==="
_now=$(date +%s)
unset ABOX_FETCH_DEADLINE_EPOCH
_out=$(abox_fetch_deadline_remaining 2>/dev/null); rc=$?
check_rc "P1-18-remaining unarmed returns 1" 1 "$rc"
export ABOX_FETCH_DEADLINE_EPOCH=abc
_out=$(abox_fetch_deadline_remaining 2>/dev/null); rc=$?
check_rc "P1-18-remaining malformed returns 2" 2 "$rc"
export ABOX_FETCH_DEADLINE_EPOCH=$((_now + 600))
_out=$(abox_fetch_deadline_remaining 2>/dev/null); rc=$?
check_rc "P1-18-remaining valid future returns 0" 0 "$rc"
check "P1-18-remaining the value is a positive number" test "$_out" -gt 0
export ABOX_FETCH_DEADLINE_EPOCH=$((_now - 10))
_out=$(abox_fetch_deadline_remaining 2>/dev/null); rc=$?
check_rc "P1-18-remaining expired returns 0" 0 "$rc"
check "P1-18-remaining the value is negative" test "$_out" -lt 0
unset ABOX_FETCH_DEADLINE_EPOCH
( abox_fetch_deadline_check 'test-label' ) 2> "$T/dc-err.txt"; rc=$?
check_rc "P1-18-check unarmed passes (rc 0)" 0 "$rc"
export ABOX_FETCH_DEADLINE_EPOCH=abc
( abox_fetch_deadline_check 'test-label' ) 2> "$T/dc-err2.txt"; rc=$?
check_rc "P1-18-check malformed budget fails (rc 1)" 1 "$rc"
export ABOX_FETCH_DEADLINE_EPOCH=$((_now - 10))
( abox_fetch_deadline_check 'test-label' ) 2> "$T/dc-err3.txt"; rc=$?
check_rc "P1-18-check expired budget fails (rc 1)" 1 "$rc"
export ABOX_FETCH_DEADLINE_EPOCH=$((_now + 600))
( abox_fetch_deadline_check 'test-label' ) 2> "$T/dc-err4.txt"; rc=$?
check_rc "P1-18-check valid budget passes (rc 0)" 0 "$rc"
unset ABOX_FETCH_DEADLINE_EPOCH
_out=$(abox_fetch_curl_max_time 15); rc=$?
check_rc "P1-18-cap unarmed returns 0" 0 "$rc"
check "P1-18-cap unarmed prints the default 15" test "$_out" = 15
export ABOX_FETCH_DEADLINE_EPOCH=abc
_out=$(abox_fetch_curl_max_time 15 2>/dev/null); rc=$?
check_rc "P1-18-cap malformed returns 1" 1 "$rc"
_now=$(date +%s)  # refresh: the 5s assertion below is wall-clock sensitive
export ABOX_FETCH_DEADLINE_EPOCH=$((_now + 5))
_out=$(abox_fetch_curl_max_time 15); rc=$?
check_rc "P1-18-cap 5s remaining returns 0" 0 "$rc"
# 5 at setup time, 4 if a second boundary crossed before the call; both
# are the correct remaining time, so accept either.
check "P1-18-cap 5s remaining prints 4 or 5" test "$_out" = 5 -o "$_out" = 4
# GPT-review G1: a leading-zero epoch (08/09) is decimal, not octal.
# $(( 08 - now )) is an invalid-octal arithmetic error, which used to
# make the deadline silently vanish (remaining rc 1 -> "unarmed").
_out=$(ABOX_FETCH_DEADLINE_EPOCH=08999999999 abox_fetch_deadline_remaining 2>/dev/null); rc=$?
check_rc "G1 a leading-zero epoch parses (rc 0)" 0 "$rc"
check "G1 a leading-zero epoch prints a huge positive remainder" test "$_out" -gt 1000000000
_now=$(date +%s)
export ABOX_FETCH_DEADLINE_EPOCH="0$((_now + 5))"
_out=$(abox_fetch_deadline_remaining 2>/dev/null); rc=$?
check_rc "G1 leading-zero near-future epoch parses (rc 0)" 0 "$rc"
check "G1 leading-zero near-future epoch prints 4 or 5" test "$_out" = 5 -o "$_out" = 4
_out=$(abox_fetch_curl_max_time 15 2>/dev/null); rc=$?
check_rc "G1 leading-zero cap returns 0" 0 "$rc"
check "G1 leading-zero cap prints 4 or 5, not the default 15" test "$_out" = 5 -o "$_out" = 4
unset ABOX_FETCH_DEADLINE_EPOCH
export ABOX_FETCH_DEADLINE_EPOCH=$((_now + 600))
_out=$(abox_fetch_curl_max_time 15); rc=$?
check "P1-18-cap 600s remaining caps at 15" test "$_out" = 15
export ABOX_FETCH_DEADLINE_EPOCH=$((_now - 10))
_out=$(abox_fetch_curl_max_time 15 2>/dev/null); rc=$?
check_rc "P1-18-cap expired returns 1" 1 "$rc"
unset ABOX_FETCH_DEADLINE_EPOCH

echo "=== P1-19: guard start must fail when the watchdog cannot be set up ==="
export ABOX_FETCH_WATCHDOG_GRACE_SECONDS=0
mktemp() { return 1; }
: > "$MSGLOG"
abox_fetch_guard_start 'test-label' 300 2>/dev/null; rc=$?
check_rc "P1-19 mktemp failure returns 1" 1 "$rc"
check "P1-19 the watchdog-unavailable warning was printed" grep -q 'tprintf:fb_watchdog_unavailable' "$MSGLOG"
check_not_str "P1-19 no 'segment started' message was printed" "$MSGLOG" 'fb_segment_started'
check "P1-19 no watchdog dir is left armed" test -z "${ABOX_FETCH_WATCHDOG_DIR:-}"
unset -f mktemp
unset ABOX_FETCH_DEADLINE_EPOCH ABOX_FETCH_TOTAL_BUDGET_SECONDS ABOX_FETCH_SEGMENT_START ABOX_FETCH_SEGMENT_LABEL
mktemp() { local _d="$T/wd-svc-fail"; mkdir -p "$_d/services"; printf '%s\n' "$_d"; }
: > "$MSGLOG"
abox_fetch_guard_start 'test-label' 1 2>/dev/null; rc=$?
check_rc "P1-19 services-snapshot failure returns 1" 1 "$rc"
check "P1-19 the watchdog-unavailable warning was printed (snapshot)" grep -q 'tprintf:fb_watchdog_unavailable' "$MSGLOG"
check "P1-19 no watchdog dir is left armed (snapshot)" test -z "${ABOX_FETCH_WATCHDOG_DIR:-}"
check "P1-19 the failed watchdog dir was removed" test ! -e "$T/wd-svc-fail"
if [[ -n "${ABOX_FETCH_WATCHDOG_PID:-}" ]]; then kill "$ABOX_FETCH_WATCHDOG_PID" 2>/dev/null; wait "$ABOX_FETCH_WATCHDOG_PID" 2>/dev/null; ABOX_FETCH_WATCHDOG_PID=''; fi
unset -f mktemp
unset ABOX_FETCH_DEADLINE_EPOCH ABOX_FETCH_TOTAL_BUDGET_SECONDS ABOX_FETCH_SEGMENT_START ABOX_FETCH_SEGMENT_LABEL ABOX_FETCH_WATCHDOG_GRACE_SECONDS

echo "=== P1-20: the watchdog must stand down for a live/completed rollback, fire for a stale one ==="
export ABOX_DEPLOY_WATCHDOG_STALL_FILE="$T/stall.log" ABOX_DEPLOY_ROLLBACK_STATE_FILE="$T/rollback-state" ABOX_FETCH_WATCHDOG_GRACE_SECONDS=60
mkdir -p "$T/wd"
_now=$(date +%s); _deadline=$((_now - 70))
printf 'time: 2026-11-30T00:00:00+0000\npid: 999999\nreason: test\n' > "$T/rollback-state"
touch -d "@$((_deadline - 1))" "$T/rollback-state"
rm -f -- "$T/stall.log"
( abox_deploy_watchdog_loop "$T/wd" "$$" "$_deadline" 'test' ) 2>/dev/null; rc=$?
check_rc "P1-20-A fresh-mtime rollback stands down (rc 0)" 0 "$rc"
check "P1-20-A no stall file was written" test ! -e "$T/stall.log"
touch -d "@$((_deadline + 5))" "$T/rollback-state"
rm -f -- "$T/stall.log"
( abox_deploy_watchdog_loop "$T/wd" "$$" "$_deadline" 'test' ) 2>/dev/null; rc=$?
check "P1-20-B a deadline+5 mtime stands down (no stall)" test ! -e "$T/stall.log"
tail -f /dev/null & _livepid=$!
printf 'time: 2026-11-30T00:00:00+0000\npid: %s\nreason: test\n' "$_livepid" > "$T/rollback-state"
touch -d "@$((_now - 1000))" "$T/rollback-state"
rm -f -- "$T/stall.log"
( abox_deploy_watchdog_loop "$T/wd" "$$" "$_deadline" 'test' ) 2>/dev/null; rc=$?
check "P1-20-C a live rollback pid stands down (no stall)" test ! -e "$T/stall.log"
kill "$_livepid" 2>/dev/null; wait "$_livepid" 2>/dev/null || true
printf 'time: 2026-11-30T00:00:00+0000\npid: 999999\nreason: test\nrollback: complete\n' > "$T/rollback-state"
touch -d "@$((_deadline + 5))" "$T/rollback-state"
rm -f -- "$T/stall.log"
( abox_deploy_watchdog_loop "$T/wd" "$$" "$_deadline" 'test' ) 2>/dev/null; rc=$?
check "P1-20-D a completed rollback lets the watchdog fire (stall written)" test -e "$T/stall.log"
rm -f -- "$T/rollback-state" "$T/stall.log"
( abox_deploy_watchdog_loop "$T/wd" "$$" "$_deadline" 'test' ) 2>/dev/null; rc=$?
check "P1-20-E no rollback state fires (stall written)" test -e "$T/stall.log"
printf 'time: 2026-11-30T00:00:00+0000\npid: 999999\nreason: test\n' > "$T/rollback-state"
touch -d "@$((_now - 1000))" "$T/rollback-state"
rm -f -- "$T/stall.log"
( abox_deploy_watchdog_loop "$T/wd" "$$" "$_deadline" 'test' ) 2>/dev/null; rc=$?
check "P1-20-F a stale rollback fires (stall written)" test -e "$T/stall.log"
unset ABOX_DEPLOY_WATCHDOG_STALL_FILE ABOX_DEPLOY_ROLLBACK_STATE_FILE ABOX_FETCH_WATCHDOG_GRACE_SECONDS

echo "=== P2-3: fetch-budget and GitHub API messages ==="
export ABOX_LANG=ja
_now=$(date +%s)
export ABOX_FETCH_DEADLINE_EPOCH=$((_now - 10)) ABOX_FETCH_TOTAL_BUDGET_SECONDS=300
( abox_fetch_deadline_check 'test-label' ) 2> "$T/fb-err.txt"; rc=$?
check_rc "P2-3 expired budget fails (rc 1)" 1 "$rc"
check "P2-3 the expired message is routed through tprintf fb_budget_expired" grep -q 'tprintf:fb_budget_expired' "$T/fb-err.txt"
export ABOX_FETCH_DEADLINE_EPOCH=abc
( abox_fetch_deadline_check 'test-label' ) 2> "$T/fb-err2.txt"; rc=$?
check_rc "P2-3 invalid budget fails (rc 1)" 1 "$rc"
check "P2-3 the invalid message is routed through tprintf fb_budget_invalid" grep -q 'tprintf:fb_budget_invalid' "$T/fb-err2.txt"
unset ABOX_FETCH_DEADLINE_EPOCH ABOX_FETCH_TOTAL_BUDGET_SECONDS
: > "$MSGLOG"
abox_fetch_guard_start 'test-label' 5 2>/dev/null; rc=$?
check_rc "P2-3 guard start returns 0" 0 "$rc"
check "P2-3 the started message is routed through tprintf fb_segment_started" grep -q 'tprintf:fb_segment_started' "$MSGLOG"
abox_fetch_guard_stop 2>/dev/null; rc=$?
check_rc "P2-3 guard stop returns 0" 0 "$rc"
check "P2-3 the finished message is routed through tprintf fb_segment_finished" grep -q 'tprintf:fb_segment_finished' "$MSGLOG"
curl() {
    local _h='' _o='' _prev=''
    for _a in "$@"; do
        case "$_prev" in -D) _h="$_a" ;; -o) _o="$_a" ;; esac
        _prev="$_a"
    done
    printf '%s' "$CURL_HEADERS" > "$_h"
    printf '%s' "$CURL_BODY" > "$_o"
    printf '%s' "$CURL_CODE"
    return 0
}
export CURL_CODE=403 CURL_HEADERS='' CURL_BODY='{"message":"API rate limit exceeded"}'
( github_api_get 'https://api.github.com/repos/XTLS/Xray-core/releases/latest' ) > "$T/gh-out.txt" 2> "$T/gh-err.txt"; rc=$?
check_rc "P2-3 plain 403 returns 1" 1 "$rc"
check "P2-3 the 403 message is translated (Japanese)" grep -q '403 が返されました' "$T/gh-err.txt"
export CURL_CODE=429 CURL_HEADERS='HTTP/2 429
x-ratelimit-remaining: 0
' CURL_BODY='{"message":"rate limited"}'
( github_api_get 'https://api.github.com/repos/XTLS/Xray-core/releases/latest' ) > "$T/gh2-out.txt" 2> "$T/gh2-err.txt"; rc=$?
check_rc "P2-3 429 returns 1" 1 "$rc"
check "P2-3 the rate-limit hint is translated (Japanese)" grep -q 'レート制限を検出' "$T/gh2-err.txt"
unset -f curl
unset CURL_CODE CURL_HEADERS CURL_BODY

echo "=== P2-4: sig-gate diagnostics ==="
printf 'hello' > "$T/sg-file"
export ABOX_SIGNING_ENFORCE=0
( abox_verify_sig_gate "$T/sg-file" "$T/sg-file.sig" 'test desc' ) > /dev/null 2> "$T/sg-err.txt"; rc=$?
check_rc "P2-4 missing sig with enforcement off returns 0" 0 "$rc"
check "P2-4 the missing-sig warning is routed through tprintf sg_missing_sig" grep -q 'tprintf:sg_missing_sig' "$T/sg-err.txt"
export ABOX_SIGNING_ENFORCE=1
( abox_verify_sig_gate "$T/sg-file" "$T/sg-file.sig" 'test desc' ) > /dev/null 2> "$T/sg-err2.txt"; rc=$?
check_rc "P2-4 missing sig with enforcement on returns 1" 1 "$rc"
check "P2-4 the enforce-reject message is routed through tprintf sg_enforce_reject" grep -q 'tprintf:sg_enforce_reject' "$T/sg-err2.txt"
printf 'AAAA' > "$T/sg-file.sig"
export ABOX_SIGNING_ENFORCE=0
( abox_verify_sig_gate "$T/sg-file" "$T/sg-file.sig" 'test desc' ) > /dev/null 2> "$T/sg-err3.txt"; rc=$?
check_rc "P2-4 an invalid sig with enforcement off returns 0" 0 "$rc"
check "P2-4 the invalid-sig warning is routed through tprintf sg_invalid_sig" grep -q 'tprintf:sg_invalid_sig' "$T/sg-err3.txt"
export _OPENSSL_ED25519_OK=1 _OPENSSL_ED25519_PROBE_FAILED=0
_orig_ctypes=$(declare -f verify_ed25519_detached_ctypes)
_orig_has_ed25519=$(declare -f _openssl_has_ed25519)
verify_ed25519_detached_ctypes() { return 2; }
( abox_verify_sig_gate "$T/sg-file" "$T/sg-file.sig" 'test desc' ) > /dev/null 2> "$T/sg-err4.txt"; rc=$?
check "P2-4 no ctypes verifier is routed through tprintf sg_no_ctypes" grep -q 'tprintf:sg_no_ctypes' "$T/sg-err4.txt"
_openssl_has_ed25519() { _OPENSSL_ED25519_PROBE_FAILED=1; return 1; }
( abox_verify_sig_gate "$T/sg-file" "$T/sg-file.sig" 'test desc' ) > /dev/null 2> "$T/sg-err5.txt"; rc=$?
check "P2-4 a failed probe is routed through tprintf sg_probe_failed" grep -q 'tprintf:sg_probe_failed' "$T/sg-err5.txt"
eval "$_orig_has_ed25519"
verify_ed25519_detached_ctypes() { return 1; }
export _OPENSSL_ED25519_PROBE_FAILED=0
( abox_verify_sig_gate "$T/sg-file" "$T/sg-file.sig" 'test desc' ) > /dev/null 2> "$T/sg-err6.txt"; rc=$?
check "P2-4 a ctypes invalid sig is routed through tprintf sg_invalid_sig" grep -q 'tprintf:sg_invalid_sig' "$T/sg-err6.txt"
eval "$_orig_ctypes"
unset _OPENSSL_ED25519_OK _OPENSSL_ED25519_PROBE_FAILED ABOX_SIGNING_ENFORCE
export ABOX_CORE_MIRROR_BASE='http://mirror.example.com'
: > "$MSGLOG"
( core_latest_mirror_release_ref XTLS/Xray-core ) > /dev/null 2>&1; rc=$?
check_rc "P2-4 a plaintext mirror base is refused (rc 1)" 1 "$rc"
check "P2-4 the plaintext-mirror message is translated (Japanese)" grep -q '平文ミラー' "$MSGLOG"
unset ABOX_CORE_MIRROR_BASE
mirror_curl() {
    local _o='' _prev=''
    for _a in "$@"; do [[ "$_prev" == -o ]] && _o="$_a"; _prev="$_a"; done
    case "$_o" in
        *CORE-VERSIONS)
            case "${MIRROR_TS_MODE:-valid}" in
                missing) printf 'Xray=v1.2.3\n' > "$_o" ;;
                old) printf 'Xray=v1.2.3\nupdated_at_utc=2026-01-01T00:00:00Z\n' > "$_o" ;;
                *) printf 'Xray=v1.2.3\nupdated_at_utc=2026-01-01T00:00:00Z\n' > "$_o" ;;
            esac ;;
        *SHA256SUMS) ( cd "$(dirname "$_o")" && sha256sum CORE-VERSIONS > "$_o" ) ;;
        *.sig) printf 'dummy-sig' > "$_o" ;;
    esac
    return 0
}
curl() { mirror_curl "$@"; }
github_api_get() { return 2; }
core_update_policy() { printf 'auto-stable'; return 0; }
_orig_verify_detached=$(declare -f verify_ed25519_detached)
verify_ed25519_detached() { return 0; }
export ABOX_CORE_MIRROR_BASE='https://mirror.example.com' ABOX_SIGNING_ENFORCE=0 ABOX_SIGNING_MIN_TIMESTAMP_UTC=0 ABOX_XRAY_DEFAULT_VERSION=v1.2.3 ABOX_UPDATE_TRY_LATEST=0
: > "$MSGLOG"
( resolve_core_release_target XTLS/Xray-core; echo $? > "$T/rc-rc.txt"; printf '%s|%s\n' "$(core_resolved_version XTLS/Xray-core)" "$(core_resolved_source XTLS/Xray-core)" > "$T/rc-vars.txt" ) > /dev/null 2> "$T/rc-err.txt"; rc=$(cat "$T/rc-rc.txt")
check_rc "P2-4 resolve falls back to mirror (rc 0)" 0 "$rc"
check "P2-4 the mirror-fallback message is routed through tprintf rc_mirror_fallback" grep -q 'tprintf:rc_mirror_fallback' "$MSGLOG"
export MIRROR_TS_MODE=missing ABOX_SIGNING_ENFORCE=1
unset ABOX_SIGNING_MIN_TIMESTAMP_UTC
( core_latest_mirror_release_ref XTLS/Xray-core ) > /dev/null 2> "$T/ts-err.txt"; rc=$?
check_rc "P2-4 a missing timestamp with enforcement on returns 1" 1 "$rc"
check "P2-4 the missing-ts fatal is routed through tr_msg cm_ts_missing_fatal (Japanese)" grep -q 'リプレイ防止タイムスタンプが必要です' "$T/ts-err.txt"
export ABOX_SIGNING_ENFORCE=0
( core_latest_mirror_release_ref XTLS/Xray-core ) > /dev/null 2> "$T/ts-err2.txt"; rc=$?
check_rc "P2-4 a missing timestamp with enforcement off returns 0" 0 "$rc"
check "P2-4 the missing-ts warning is routed through tr_msg cm_ts_missing_warn (Japanese)" grep -q 'リプレイ防止チェックをスキップしました' "$T/ts-err2.txt"
export MIRROR_TS_MODE=old ABOX_SIGNING_MIN_TIMESTAMP_UTC='2026-06-01T00:00:00Z' ABOX_SIGNING_ENFORCE=1
( core_latest_mirror_release_ref XTLS/Xray-core ) > /dev/null 2> "$T/ts-err3.txt"; rc=$?
check_rc "P2-4 an old timestamp with enforcement on returns 1" 1 "$rc"
check "P2-4 the old-ts fatal is routed through tprintf cm_ts_old_fatal" grep -q 'tprintf:cm_ts_old_fatal' "$T/ts-err3.txt"
export ABOX_SIGNING_ENFORCE=0
( core_latest_mirror_release_ref XTLS/Xray-core ) > /dev/null 2> "$T/ts-err4.txt"; rc=$?
check_rc "P2-4 an old timestamp with enforcement off returns 0" 0 "$rc"
check "P2-4 the old-ts warning is routed through tprintf cm_ts_old_warn" grep -q 'tprintf:cm_ts_old_warn' "$T/ts-err4.txt"
unset -f curl mirror_curl github_api_get core_update_policy
eval "$_orig_verify_detached"
unset ABOX_CORE_MIRROR_BASE ABOX_SIGNING_ENFORCE ABOX_SIGNING_MIN_TIMESTAMP_UTC ABOX_XRAY_DEFAULT_VERSION ABOX_UPDATE_TRY_LATEST MIRROR_TS_MODE

echo "=== P2-5: geo messages ==="
abox_run_wait() { shift; "$@"; }
github_api_get() { printf '%s' '{"tag_name":"","assets":[{"name":"geoip.dat","browser_download_url":"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/v1.2.3/geoip.dat","digest":""}]}'; return 0; }
( fetch_geo_upstream_data geoip.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat' "$T/geo-tmp" ) > /dev/null 2> "$T/gd-err.txt"; rc=$?
check_rc "P2-5 missing release metadata returns 1" 1 "$rc"
check "P2-5 the metadata message is translated (Japanese)" grep -q 'メタデータ' "$T/gd-err.txt"
unset -f github_api_get
export ABOX_GEO_MIRROR_BASE='http://mirror.example.com'
( fetch_geo_mirror_data geoip.dat "$T/geo-tmp2" ) > /dev/null 2> "$T/gd-err2.txt"; rc=$?
check_rc "P2-5 a plaintext geo mirror base is refused (rc 1)" 1 "$rc"
check "P2-5 the plaintext geo mirror message is translated (Japanese)" grep -q '平文' "$T/gd-err2.txt"
unset ABOX_GEO_MIRROR_BASE
export ABOX_GEO_MIRROR_BASE='https://mirror.example.com'
# F-1 manifest gate: the signed sums must carry exactly one record
# each for geoip.dat, geosite.dat and geo-manifest.txt, and the
# manifest's per-asset hashes must agree with the sums. The stub
# therefore generates the manifest from the scenario's GEO_SUMS_SHA
# and hashes it into the sums it serves, so every scenario below
# passes the manifest gate and reaches the assertion it names.
# Fresh retrieved_at + a current 12-digit generation tag keep the
# freshness/rollback gates green (and exercise the generation-hint
# retry bundle, which the target-path-keyed stub serves identically).
export GEO_MANIFEST_TAG="$(date -u +%Y%m%d%H%M)"
export GEO_MANIFEST_RETRIEVED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export GEO_SITE_SHA='1111111111111111111111111111111111111111111111111111111111111111'
geo_manifest_content() {
    printf 'upstream_repo=Loyalsoldier/v2ray-rules-dat\nupstream_tag=%s\nretrieved_at_utc=%s\ngeoip.dat.sha256=%s\ngeosite.dat.sha256=%s\n' \
        "$GEO_MANIFEST_TAG" "$GEO_MANIFEST_RETRIEVED" "$GEO_SUMS_SHA" "$GEO_SITE_SHA"
}
curl() {
    local _o='' _u='' _prev='' _mh=''
    for _a in "$@"; do [[ "$_prev" == -o ]] && _o="$_a"; _prev="$_a"; done
    _u="${@: -1}"
    case "$_u" in
        *SHA256SUMS)
            _mh=$(geo_manifest_content | sha256sum | awk '{print $1}')
            printf '%s  geoip.dat\n%s  geosite.dat\n%s  geo-manifest.txt\n' "$GEO_SUMS_SHA" "$GEO_SITE_SHA" "$_mh" > "$_o" ;;
        *.sig) printf 'AAAA\n' > "$_o" ;;
        *geo-manifest.txt) geo_manifest_content > "$_o" ;;
        *releases/download/*) cp "$T/geo-small.bin" "$_o" ;;
        *) cp "$GEO_MIRROR_ASSET" "$_o" ;;
    esac
    return 0
}
export GEO_SUMS_SHA='0000000000000000000000000000000000000000000000000000000000000000' GEO_MIRROR_ASSET="$T/geo-small.bin"
( fetch_geo_mirror_data geoip.dat "$T/geo-tmp3" ) > /dev/null 2> "$T/gd-err3.txt"; rc=$?
check_rc "P2-5 a bad mirror sig returns 1" 1 "$rc"
check "P2-5 the sig-fail message is routed through tprintf gd_mirror_sig_fail" grep -q 'tprintf:gd_mirror_sig_fail' "$T/gd-err3.txt"
_orig_verify_detached2=$(declare -f verify_ed25519_detached)
verify_ed25519_detached() { return 0; }
( fetch_geo_mirror_data geoip.dat "$T/geo-tmp4" ) > /dev/null 2> "$T/gd-err4.txt"; rc=$?
check_rc "P2-5 a mirror sha mismatch returns 1" 1 "$rc"
check "P2-5 the mismatch message is routed through tprintf gd_mirror_sha_mismatch" grep -q 'tprintf:gd_mirror_sha_mismatch' "$T/gd-err4.txt"
head -c 100 /dev/zero > "$T/geo-small.bin"
head -c 600000 /dev/zero > "$T/geo-big.bin"
_small_sha=$(sha256sum "$T/geo-small.bin" | awk '{print $1}')
_big_sha=$(sha256sum "$T/geo-big.bin" | awk '{print $1}')
github_api_get() { printf '%s' "{\"tag_name\":\"v1.2.3\",\"assets\":[{\"name\":\"geoip.dat\",\"browser_download_url\":\"https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/v1.2.3/geoip.dat\",\"digest\":\"sha256:$_small_sha\"}]}"; return 0; }
export ABOX_GEO_MIRROR_RELEASE='geo-mirror-test' GEO_SUMS_SHA="$_small_sha" GEO_MIRROR_ASSET="$T/geo-small.bin"
: > "$MSGLOG"
( fetch_geo_data geoip.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat' "$T/geo-out.dat" ) > /dev/null 2> "$T/gd-err5.txt"; rc=$?
check_rc "P2-5 both legs failing validation dies (rc 1)" 1 "$rc"
check "P2-5 the upstream-invalid message is translated (Japanese)" grep -q 'アップストリームのペイロードは検証に失敗' "$MSGLOG"
check "P2-5 the mirror-invalid message is translated (Japanese)" grep -q 'ミラーのペイロードは検証に失敗' "$MSGLOG"
export GEO_SUMS_SHA="$_big_sha" GEO_MIRROR_ASSET="$T/geo-big.bin"
: > "$MSGLOG"
( fetch_geo_data geoip.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat' "$T/geo-out2.dat" ) > /dev/null 2> "$T/gd-err6.txt"; rc=$?
check_rc "P2-5 mirror recovery returns 0" 0 "$rc"
check "P2-5 the recovered message is routed through tprintf gd_mirror_recovered" grep -q 'tprintf:gd_mirror_recovered' "$MSGLOG"
check "P2-5 the started message is routed through tprintf gd_started" grep -q 'tprintf:gd_started' "$MSGLOG"
check "P2-5 the finished message is routed through tprintf gd_finished" grep -q 'tprintf:gd_finished' "$MSGLOG"
check "P2-5 the recovered file is the big payload" test "$(wc -c < "$T/geo-out2.dat" | tr -d ' ')" = 600000
unset -f curl github_api_get abox_run_wait geo_manifest_content
eval "$_orig_verify_detached2"
unset ABOX_GEO_MIRROR_BASE ABOX_GEO_MIRROR_RELEASE GEO_SUMS_SHA GEO_MIRROR_ASSET GEO_SITE_SHA GEO_MANIFEST_TAG GEO_MANIFEST_RETRIEVED ABOX_LANG

echo "=== static: the old English literals are gone from src/05-firewall.sh ==="
check_not_str "P2-3-static 'expired during' is gone" "$REPO_ROOT/src/05-firewall.sh" 'expired during'
check_not_str "P2-3-static 'fetch segment started at' is gone" "$REPO_ROOT/src/05-firewall.sh" 'fetch segment started at'
check_not_str "P2-3-static 'fetch segment finished in' is gone" "$REPO_ROOT/src/05-firewall.sh" 'fetch segment finished in'
check_not_str "P2-3-static 'GitHub API returned 403' is gone" "$REPO_ROOT/src/05-firewall.sh" 'GitHub API returned 403'
check_not_str "P2-3-static 'GitHub API rate limit detected' is gone" "$REPO_ROOT/src/05-firewall.sh" 'GitHub API rate limit detected'
check_not_str "P2-4-static 'missing signature for' is gone" "$REPO_ROOT/src/05-firewall.sh" 'missing signature for'
check_not_str "P2-4-static 'invalid Ed25519 signature for' is gone" "$REPO_ROOT/src/05-firewall.sh" 'invalid Ed25519 signature for'
check_not_str "P2-4-static 'capability probe failed' is gone" "$REPO_ROOT/src/05-firewall.sh" 'capability probe failed'
check_not_str "P2-4-static 'lacks Ed25519/rawin support' is gone" "$REPO_ROOT/src/05-firewall.sh" 'lacks Ed25519/rawin support'
check_not_str "P2-4-static 'signature enforcement is ON; rejecting' is gone" "$REPO_ROOT/src/05-firewall.sh" 'signature enforcement is ON; rejecting'
check_not_str "P2-4-static 'must use https://; refusing plaintext mirror' is gone" "$REPO_ROOT/src/05-firewall.sh" 'must use https://; refusing plaintext mirror'
check_not_str "P2-4-static 'No usable upstream candidate for' is gone" "$REPO_ROOT/src/05-firewall.sh" 'No usable upstream candidate for'
check_not_str "P2-4-static 'missing updated_at_utc' is gone" "$REPO_ROOT/src/05-firewall.sh" 'missing updated_at_utc'
check_not_str "P2-4-static 'is older than trust floor' is gone" "$REPO_ROOT/src/05-firewall.sh" 'is older than trust floor'
check_not_str "P2-5-static 'Geo Release metadata missing asset name or tag' is gone" "$REPO_ROOT/src/05-firewall.sh" 'Geo Release metadata missing asset name or tag'
check_not_str "P2-5-static 'geo mirror base must use https://' is gone" "$REPO_ROOT/src/05-firewall.sh" 'geo mirror base must use https://'
check_not_str "P2-5-static 'geo mirror SHA256SUMS signature verification failed' is gone" "$REPO_ROOT/src/05-firewall.sh" 'geo mirror SHA256SUMS signature verification failed'
check_not_str "P2-5-static 'geo mirror SHA-256 mismatch for' is gone" "$REPO_ROOT/src/05-firewall.sh" 'geo mirror SHA-256 mismatch for'
check_not_str "P2-5-static 'upstream payload failed validation' is gone" "$REPO_ROOT/src/05-firewall.sh" 'upstream payload failed validation'
check_not_str "P2-5-static 'mirror payload failed validation' is gone" "$REPO_ROOT/src/05-firewall.sh" 'mirror payload failed validation'
check_not_str "P2-5-static 'recovered from A-Box signed mirror' is gone" "$REPO_ROOT/src/05-firewall.sh" 'recovered from A-Box signed mirror'
check_not_str "P2-5-static 'download started at' is gone" "$REPO_ROOT/src/05-firewall.sh" 'download started at'
check_not_str "P2-5-static 'geo finished in' is gone" "$REPO_ROOT/src/05-firewall.sh" 'geo ${file_name}: finished in'

report
[[ "$FAIL" == 0 ]]
