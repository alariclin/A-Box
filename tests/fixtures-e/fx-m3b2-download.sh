#!/bin/bash
# M3-B2 fix verification: Q2-part2 download/version/signature P1-5..P1-16,
# P2-1 (part2: SHA256 line + runner-refresh warning) and P2-2 (mismatch).
# Asserts FIXED behaviour (mirror of M3 t19, expectations inverted).
# NOTE: this file must contain a literal ABOX_BUILD_EPOCH line: the
# P1-5 file-mode test reads the running script's own epoch via $0.
ABOX_BUILD_EPOCH=100
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/m3b2-harness4.sh"
export ABOX_DIR="$T/ddr"
mkdir -p "$ABOX_DIR"

validate_abox_script_file() { return 0; }
shortcut_ensure() { return 0; }
setup_user_guard() { return 0; }

echo "=== P1-5 file: an installed-epoch read failure must fail closed ==="
printf '#!/bin/bash\nABOX_BUILD_EPOCH=200\n' > "$ABOX_DIR/A-Box.sh"
chmod 700 "$ABOX_DIR/A-Box.sh"
confirm_yes_no() { printf 'CONFIRM\n' >> "$SPY"; return "${CONFIRM_YES_NO_RC:-1}"; }
install_binary_atomically() { printf 'INSTALL\n' >> "$SPY"; cp "$1" "$2"; return 0; }
: > "$SPY"
export AWK_FAIL_EPOCH_FILE="$ABOX_DIR/A-Box.sh"
( setup_shortcut ); rc=$?
check_rc "P1-5-file setup dies on the failed epoch read" 1 "$rc"
check "P1-5-file NO downgrade prompt was shown" test "$(grep -c '^CONFIRM$' "$SPY")" = 0
check "P1-5-file the older running script was NOT installed" test "$(grep -c '^INSTALL$' "$SPY")" = 0
unset AWK_FAIL_EPOCH_FILE
echo "--- control: working epoch read prompts and refuses ---"
printf '#!/bin/bash\nABOX_BUILD_EPOCH=200\n' > "$ABOX_DIR/A-Box.sh"
: > "$SPY"
( setup_shortcut ); rc=$?
check_rc "P1-5-file-control setup dies on refused downgrade (rc 1)" 1 "$rc"
check "P1-5-file-control the downgrade prompt WAS shown" test "$(grep -c '^CONFIRM$' "$SPY")" = 1
check "P1-5-file-control nothing was installed" test "$(grep -c '^INSTALL$' "$SPY")" = 0

echo "=== P1-5 pipe: an unreadable installed epoch must fail closed ==="
printf '#!/bin/bash\nABOX_BUILD_EPOCH=200\n' > "$ABOX_DIR/A-Box.sh"
: > "$SPY"
export AWK_FAIL_EPOCH_FILE="$ABOX_DIR/A-Box.sh"
cat > "$T/pipe-driver.sh" <<'DRIVER_EOF'
source "$HERE/m3b2-harness4.sh"
export ABOX_DIR="$PIPE_T/ddr"
validate_abox_script_file() { return 0; }
shortcut_ensure() { return 0; }
install_remote_abox_script_guarded() { printf 'REMOTE-GUARD-CALLED\n' >> "$SPY"; return 0; }
export ABOX_BUILD_EPOCH=100 SCRIPT_URL="https://example.com/install.sh"
( setup_shortcut ); echo "rc=$?"
cp "$SPY" "$PIPE_T/pipe-spy.log"; cp "$MSGLOG" "$PIPE_T/pipe-msg.log"
DRIVER_EOF
export PIPE_T="$T"
export HERE_EXPORT="$HERE"
bash -c 'HERE="$HERE_EXPORT" source "$1"' bash "$T/pipe-driver.sh" < /dev/null > "$T/pipe-out.txt" 2>&1
check "P1-5-pipe the remote-update branch was NOT taken" test "$(grep -c 'REMOTE-GUARD-CALLED' "$T/pipe-spy.log")" = 0
check "P1-5-pipe setup died (rc 1)" grep -q '^rc=1$' "$T/pipe-out.txt"
unset AWK_FAIL_EPOCH_FILE
bash -c 'HERE="$HERE_EXPORT" source "$1"' bash "$T/pipe-driver.sh" < /dev/null > "$T/pipe-out2.txt" 2>&1
check "P1-5-pipe-control keep-newer message shown" grep -q 'setup_shortcut_keep_newer' "$T/pipe-msg.log"
check "P1-5-pipe-control the remote branch was NOT taken" test "$(grep -c 'REMOTE-GUARD-CALLED' "$T/pipe-spy.log")" = 0
unset PIPE_T HERE_EXPORT

echo "=== P1-6: a failed sha256sum must refuse, not confirm an empty hash ==="
abox_run_wait() { shift; "$@"; }
curl() {
    local _o='' _prev=''
    for _a in "$@"; do [[ "$_prev" == -o ]] && _o="$_a"; _prev="$_a"; done
    printf '#!/bin/bash\nABOX_BUILD_EPOCH=100\n' > "$_o"
}
validate_ota_version_direction() { return 0; }
confirm_ota_script_hash() { printf '%s' "$1" > "$T/confirm-sha.txt"; return 0; }
sha256sum() { return 1; }
rm -f -- "$T/confirm-sha.txt"
( install_remote_abox_script_guarded 'https://example.com/install.sh' "$T/dest.sh" ) 2>/dev/null; rc=$?
check_rc "P1-6 install dies on the failed hash" 1 "$rc"
check "P1-6 confirmation was NOT asked" test ! -e "$T/confirm-sha.txt"
unset -f sha256sum
rm -f -- "$T/confirm-sha.txt"
( install_remote_abox_script_guarded 'https://example.com/install.sh' "$T/dest.sh" ) 2>/dev/null; rc=$?
check_rc "P1-6-control install returns 0" 0 "$rc"
check "P1-6-control confirmation got a real 64-hex hash" test "$(wc -c < "$T/confirm-sha.txt" | tr -d ' ')" = 64
unset -f abox_run_wait curl validate_ota_version_direction confirm_ota_script_hash

echo "=== P1-7: Hysteria must run from the exec-probed workdir, not the download path ==="
mkdir -p "$T/noexec" "$T/execbase"
if mount -t tmpfs -o noexec tmpfs "$T/noexec" 2>/dev/null; then
    cat > "$T/noexec/hysteria" <<HY_FAKE_EOF
#!/bin/sh
echo "\$0" > "$T/hy-record.txt"
printf '%b\n' 'LOGO-LINE-1' 'LOGO-LINE-2' 'LOGO-LINE-3' 'a powerful, lightning fast and censorship resistant proxy' 'Aperture Internet Laboratory <https://github.com/apernet>' '' 'Version:\t2.0.0' 'BuildDate:\tUnknown' 'BuildType:\tUnknown' 'Toolchain:\tUnknown' 'CommitHash:\tUnknown' 'Platform:\tUnknown' 'Architecture:\tUnknown' 'Libraries:\tquic-go=Unknown'
HY_FAKE_EOF

    chmod 700 "$T/noexec/hysteria"
    export TMPDIR="$T/execbase"
    rm -f -- "$T/hy-record.txt"
    ( validate_core_asset_binary_version hysteria_core "$T/noexec/hysteria" 'app/v2.0.0' ) 2>/dev/null; rc=$?
    check_rc "P1-7 validation succeeds from an exec workdir (rc 0)" 0 "$rc"
    check "P1-7 the binary ran from the workdir, not the download path" grep -Fq "$T/execbase" "$T/hy-record.txt"
    check_not_str "P1-7 the binary did NOT run from the noexec download path" "$T/hy-record.txt" "$T/noexec/hysteria"
    cat > "$T/execbase/hysteria" <<HY_FAKE2_EOF
#!/bin/sh
echo "\$0" > "$T/hy-record2.txt"
printf '%b\n' 'LOGO-LINE-1' 'LOGO-LINE-2' 'LOGO-LINE-3' 'a powerful, lightning fast and censorship resistant proxy' 'Aperture Internet Laboratory <https://github.com/apernet>' '' 'Version:\t2.0.0' 'BuildDate:\tUnknown' 'BuildType:\tUnknown' 'Toolchain:\tUnknown' 'CommitHash:\tUnknown' 'Platform:\tUnknown' 'Architecture:\tUnknown' 'Libraries:\tquic-go=Unknown'
HY_FAKE2_EOF

    chmod 700 "$T/execbase/hysteria"
    rm -f -- "$T/hy-record2.txt"
    ( validate_core_asset_binary_version hysteria_core "$T/execbase/hysteria" 'app/v2.0.0' ) 2>/dev/null; rc=$?
    check_rc "P1-7-control same asset on an exec fs validates (rc 0)" 0 "$rc"
    umount "$T/noexec" 2>/dev/null || true
    echo "--- workdir failure is reported as a version mismatch (rc 1) ---"
    _orig_mktemp_exec_dir=$(declare -f abox_mktemp_exec_dir)
    abox_mktemp_exec_dir() { return 1; }
    ( validate_core_asset_binary_version hysteria_core "$T/execbase/hysteria" 'app/v2.0.0' ) 2>/dev/null; rc=$?
    check_rc "P1-7 workdir failure returns 1" 1 "$rc"
    eval "$_orig_mktemp_exec_dir"
    unset TMPDIR
else
    echo "SKIP: P1-7 noexec mount unavailable in this environment (workdir-path proof below still runs)"
    cat > "$T/execbase/hysteria" <<HY_FAKE3_EOF
#!/bin/sh
echo "\$0" > "$T/hy-record.txt"
printf '%b\n' 'LOGO-LINE-1' 'LOGO-LINE-2' 'LOGO-LINE-3' 'a powerful, lightning fast and censorship resistant proxy' 'Aperture Internet Laboratory <https://github.com/apernet>' '' 'Version:\t2.0.0' 'BuildDate:\tUnknown' 'BuildType:\tUnknown' 'Toolchain:\tUnknown' 'CommitHash:\tUnknown' 'Platform:\tUnknown' 'Architecture:\tUnknown' 'Libraries:\tquic-go=Unknown'
HY_FAKE3_EOF

    chmod 700 "$T/execbase/hysteria"
    export TMPDIR="$T/execbase"
    rm -f -- "$T/hy-record.txt"
    ( validate_core_asset_binary_version hysteria_core "$T/execbase/hysteria" 'app/v2.0.0' ) 2>/dev/null; rc=$?
    check_rc "P1-7 validation succeeds (rc 0)" 0 "$rc"
    check "P1-7 the binary ran from the workdir, not the download path" grep -Fq "$T/execbase" "$T/hy-record.txt"
    check_not_str "P1-7 the binary did NOT run from the download path itself" "$T/hy-record.txt" "$T/execbase/hysteria"
    unset TMPDIR
fi

echo "=== P1-8: the signing timestamp must be a real calendar date ==="
export ABOX_SIGNING_MIN_TIMESTAMP_UTC=0
( abox_signing_timestamp_ok '2026-19-39T29:79:99Z' ); rc=$?
check_rc "P1-8 month 19 / day 39 / hour 29 is rejected" 1 "$rc"
( abox_signing_timestamp_ok '2026-02-29T12:00:00Z' ); rc=$?
check_rc "P1-8 2026-02-29 is rejected (2026 is not a leap year)" 1 "$rc"
( abox_signing_timestamp_ok '2026-01-01T24:00:00Z' ); rc=$?
check_rc "P1-8 hour 24 is rejected" 1 "$rc"
( abox_signing_timestamp_ok '2026-01-01T00:00:00Z' ); rc=$?
check_rc "P1-8 a valid timestamp passes" 0 "$rc"
( abox_signing_timestamp_ok '2024-02-29T12:00:00Z' ); rc=$?
check_rc "P1-8 2024-02-29 passes (leap year)" 0 "$rc"
( abox_signing_timestamp_ok '2026-01-01T00:00:00Z' ); rc=$?
check_rc "P1-8 control: valid timestamp passes" 0 "$rc"
export ABOX_SIGNING_MIN_TIMESTAMP_UTC='floor0'
( abox_signing_timestamp_ok '2026-01-01T00:00:00Z' ); rc=$?
check_rc "P1-8 floor 'floor0' (digits strip to 0 but is not the sentinel) is malformed" 1 "$rc"
export ABOX_SIGNING_MIN_TIMESTAMP_UTC='2026-06-01T00:00:00Z'
( abox_signing_timestamp_ok '2026-01-01T00:00:00Z' ); rc=$?
check_rc "P1-8 a timestamp older than the floor is rejected" 1 "$rc"
( abox_signing_timestamp_ok '2026-07-01T00:00:00Z' ); rc=$?
check_rc "P1-8 a timestamp newer than the floor passes" 0 "$rc"
export ABOX_SIGNING_MIN_TIMESTAMP_UTC='2026-13-01T00:00:00Z'
( abox_signing_timestamp_ok '2026-07-01T00:00:00Z' ); rc=$?
check_rc "P1-8 an invalid-month floor is malformed" 1 "$rc"
unset ABOX_SIGNING_MIN_TIMESTAMP_UTC

echo "=== P1-9: the mirror floor default must not abort under set -u ==="
mirror_curl() {
    local _o='' _u='' _prev=''
    for _a in "$@"; do [[ "$_prev" == -o ]] && _o="$_a"; _prev="$_a"; done
    _u="${@: -1}"
    case "$_o" in
        *CORE-VERSIONS) printf 'Xray=v1.2.3\nupdated_at_utc=not-a-date\n' > "$_o" ;;
        *SHA256SUMS) ( cd "$(dirname "$_o")" && sha256sum CORE-VERSIONS > "$_o" ) ;;
        *.sig) return 1 ;;
    esac
    return 0
}
curl() { mirror_curl "$@"; }
export ABOX_CORE_MIRROR_BASE='https://mirror.example.com' ABOX_SIGNING_ENFORCE=0
unset ABOX_SIGNING_MIN_TIMESTAMP_UTC
_before=$(ls -d /tmp/A-Box-core-mirror-meta.* 2>/dev/null | wc -l)
( core_latest_mirror_release_ref XTLS/Xray-core ) > "$T/p19-out.txt" 2> "$T/p19-err.txt"; rc=$?
_after=$(ls -d /tmp/A-Box-core-mirror-meta.* 2>/dev/null | wc -l)
check_rc "P1-9 mirror ref resolves with the floor unset (rc 0)" 0 "$rc"
check "P1-9 the returned tag is v1.2.3" grep -q '^v1.2.3$' "$T/p19-out.txt"
check_not_str "P1-9 no 'unbound variable' abort" "$T/p19-err.txt" 'unbound variable'
check "P1-9 no mirror workdir was leaked" test "$_before" = "$_after"
export ABOX_SIGNING_MIN_TIMESTAMP_UTC=0
( core_latest_mirror_release_ref XTLS/Xray-core ) > "$T/p19c-out.txt" 2> "$T/p19c-err.txt"; rc=$?
check_rc "P1-9-control floor=0 resolves (rc 0)" 0 "$rc"
check "P1-9-control the returned tag is v1.2.3" grep -q '^v1.2.3$' "$T/p19c-out.txt"
unset -f curl mirror_curl
unset ABOX_CORE_MIRROR_BASE ABOX_SIGNING_ENFORCE ABOX_SIGNING_MIN_TIMESTAMP_UTC

echo "=== P1-10: the mirror fetch must honour the fetch deadline ==="
: > "$SPY"
curl() {
    printf 'CURL:%s\n' "$*" >> "$SPY"
    local _o='' _prev=''
    for _a in "$@"; do [[ "$_prev" == -o ]] && _o="$_a"; _prev="$_a"; done
    case "$_o" in
        *CORE-VERSIONS) printf 'Xray=v1.2.3\nupdated_at_utc=2026-01-01T00:00:00Z\n' > "$_o" ;;
        *SHA256SUMS) ( cd "$(dirname "$_o")" && sha256sum CORE-VERSIONS > "$_o" ) ;;
        *.sig) return 1 ;;
    esac
    return 0
}
export ABOX_CORE_MIRROR_BASE='https://mirror.example.com' ABOX_SIGNING_ENFORCE=0 ABOX_SIGNING_MIN_TIMESTAMP_UTC=0
export ABOX_XRAY_DEFAULT_VERSION=v1.2.3 ABOX_SINGBOX_DEFAULT_VERSION=v1.2.3 ABOX_HYSTERIA_DEFAULT_VERSION=v1.2.3
export ABOX_FETCH_DEADLINE_EPOCH=1
( core_latest_mirror_release_ref XTLS/Xray-core ) > /dev/null 2>&1; rc=$?
check_rc "P1-10 an expired deadline makes the mirror fetch fail (rc 1)" 1 "$rc"
check "P1-10 NO curl call was made after the deadline expired" test "$(grep -c '^CURL:' "$SPY")" = 0
unset ABOX_FETCH_DEADLINE_EPOCH
echo "--- the mirror warning must reach the operator (no 2>/dev/null) ---"
github_api_get() { return 2; }
export ABOX_UPDATE_TRY_LATEST=0
core_update_policy() { printf 'auto-stable'; return 0; }
( resolve_core_release_target XTLS/Xray-core; echo $? > "$T/p110-rc.txt"; printf '%s|%s\n' "$(core_resolved_version XTLS/Xray-core)" "$(core_resolved_source XTLS/Xray-core)" > "$T/p110-vars.txt" ) > "$T/p110-out.txt" 2> "$T/p110-err.txt"; rc=$(cat "$T/p110-rc.txt")
check_rc "P1-10 resolve falls back to the mirror (rc 0)" 0 "$rc"
check "P1-10 resolve source is mirror-latest" grep -q 'v1.2.3|mirror-latest' "$T/p110-vars.txt"
check "P1-10 the mirror sig-gate WARNING reached stderr" grep -qi 'WARNING' "$T/p110-err.txt"
unset -f curl github_api_get core_update_policy
unset ABOX_CORE_MIRROR_BASE ABOX_SIGNING_ENFORCE ABOX_SIGNING_MIN_TIMESTAMP_UTC ABOX_UPDATE_TRY_LATEST

echo "--- GPT-review G2: the .sig fetches must use a freshly recomputed cap ---"
: > "$SPY"
curl() {
    printf 'CURL:%s\n' "$*" >> "$SPY"
    local _o='' _prev=''
    for _a in "$@"; do [[ "$_prev" == -o ]] && _o="$_a"; _prev="$_a"; done
    case "$_o" in
        *CORE-VERSIONS) printf 'Xray=v1.2.3\nupdated_at_utc=2026-01-01T00:00:00Z\n' > "$_o" ;;
        *SHA256SUMS) sleep 2; ( cd "$(dirname "$_o")" && sha256sum CORE-VERSIONS > "$_o" ) ;;
        *.sig) return 1 ;;
    esac
    return 0
}
export ABOX_CORE_MIRROR_BASE='https://mirror.example.com' ABOX_SIGNING_ENFORCE=0 ABOX_SIGNING_MIN_TIMESTAMP_UTC=0
# Deadline 1s out; the stubbed SHA256SUMS fetch sleeps 2s, so the
# deadline expires mid-fetch. The .sig fetches must not start after it.
export ABOX_FETCH_DEADLINE_EPOCH=$(( $(date +%s) + 1 ))
( core_latest_mirror_release_ref XTLS/Xray-core ) > /dev/null 2>&1; rc=$?
check_rc "G2 the mirror fetch fails once the deadline expires mid-fetch (rc 1)" 1 "$rc"
check "G2 only the two manifest fetches ran (no .sig)" test "$(grep -c '^CURL:' "$SPY")" = 2
check "G2 no .sig fetch started after the deadline expired" test "$(grep -c '\.sig' "$SPY")" = 0
unset ABOX_FETCH_DEADLINE_EPOCH
unset -f curl

echo "=== P1-11: GitHub download URLs must reject non-default ports / bad tails ==="
( valid_github_download_url XTLS/Xray-core 'https://github.com:8443/XTLS/Xray-core/releases/download/v1/a' v1 a ); rc=$?
check_rc "P1-11 a :8443 port is rejected" 1 "$rc"
( valid_github_download_url XTLS/Xray-core 'https://github.com/XTLS/Xray-core/releases/download/' ); rc=$?
check_rc "P1-11 an empty tail is rejected" 1 "$rc"
( valid_github_download_url XTLS/Xray-core 'https://github.com:443/XTLS/Xray-core/releases/download/v1/a' v1 a ); rc=$?
check_rc "P1-11 an explicit :443 is accepted" 0 "$rc"
( valid_github_download_url XTLS/Xray-core 'https://github.com/XTLS/Xray-core/releases/download/v1/a' v1 a ); rc=$?
check_rc "P1-11 a normal URL passes" 0 "$rc"

echo "=== P1-12: the version extractor is first-line only, with a right boundary ==="
echo "NOTE: core_version_from_output only extracts and prints; the caller compares."
_v=$(core_version_from_output 'Xray 1.2.3custom' 2>/dev/null); rc=$?
check_rc "P1-12 'Xray 1.2.3custom' extracts nothing (no right boundary)" 1 "$rc"
_v=$(core_version_from_output "$(printf 'Xray version\nSomeLib 1.2.3')" 2>/dev/null); rc=$?
check_rc "P1-12 a decoy on a LATER line is ignored (first line wins)" 1 "$rc"
_v=$(core_version_from_output "$(printf 'SomeLib 1.2.3\nXray 9.9.9')" 2>/dev/null); rc=$?
check_rc "P1-12 SCOPED: a foreign product name on line 1 is outside the extractor contract (first line is authoritative)" 0 "$rc"
check "P1-12 SCOPED: the extracted value is the first-line version 1.2.3" test "$_v" = '1.2.3'
_v=$(core_version_from_output 'Xray 1.2.4' 2>/dev/null); rc=$?
check_rc "P1-12 'Xray 1.2.4' extracts 1.2.4" 0 "$rc"
check "P1-12 the extracted value is 1.2.4" test "$_v" = '1.2.4'
_v=$(core_version_from_output 'Xray 1.2.3' 2>/dev/null); rc=$?
check_rc "P1-12 an exact version extracts" 0 "$rc"
check "P1-12 the extracted value is 1.2.3" test "$_v" = '1.2.3'
_v=$(core_version_from_output 'Xray 1.2.3 (custom build)' 2>/dev/null); rc=$?
check "P1-12 a trailing parenthetical extracts 1.2.3" test "$_v" = '1.2.3'
_v=$(core_version_from_output 'Xray 1.2.3-rc1' 2>/dev/null); rc=$?
check "P1-12 a prerelease suffix extracts 1.2.3-rc1" test "$_v" = '1.2.3-rc1'
_v=$(core_version_from_output 'sing-box version 1.2.3' 2>/dev/null); rc=$?
check "P1-12 sing-box format extracts 1.2.3" test "$_v" = '1.2.3'
# GPT-review G6: the REAL `hysteria version` output is a banner (logo,
# description, authors, blank line, then a `Version:` field); the version
# is NOT on line 1. The first-line-only rule must fall back to the field.
_hy_banner=$(printf 'LOGO-LINE-1\nLOGO-LINE-2\nLOGO-LINE-3\na powerful, lightning fast and censorship resistant proxy\nAperture Internet Laboratory <https://github.com/apernet>\n\nVersion:\t2.0.0\nBuildDate:\tUnknown\nBuildType:\tUnknown\nToolchain:\tUnknown\nCommitHash:\tUnknown\nPlatform:\tUnknown\nArchitecture:\tUnknown\nLibraries:\tquic-go=Unknown')
_v=$(core_version_from_output "$_hy_banner" 2>/dev/null); rc=$?
check_rc "G6 a real hysteria banner extracts from the Version: field" 0 "$rc"
check "G6 the extracted value is 2.0.0" test "$_v" = '2.0.0'
_v=$(core_version_from_output "$(printf 'Xray 1.2.3\nVersion:\t9.9.9\n')" 2>/dev/null); rc=$?
check_rc "G6-control the first line still wins over a later Version: field" 0 "$rc"
check "G6-control the extracted value is the first-line 1.2.3" test "$_v" = '1.2.3'
_v=$(core_version_from_output "$(printf 'Version:\tbad\n')" 2>/dev/null); rc=$?
check_rc "G6 an unparseable Version: field extracts nothing" 1 "$rc"

echo "=== P1-13: the stable-tag search must paginate ==="
python3 -c "import json; print(json.dumps([{'tag_name':'v0.0.0-pre','prerelease':True,'draft':False}]*100))" > "$T/prereleases.json"
github_api_get() {
    printf 'CALL:%s\n' "$1" >> "$SPY"
    case "$1" in
        *'page=2'*) printf '%s' "${GITHUB_API_JSON_P2:-$(cat "$T/prereleases.json")}" ;;
        *'page=3'*) printf '%s' "${GITHUB_API_JSON_P3:-$(cat "$T/prereleases.json")}" ;;
        *) printf '%s' "${GITHUB_API_JSON_P1:-$(cat "$T/prereleases.json")}" ;;
    esac
    return 0
}
: > "$SPY"
export GITHUB_API_JSON_P2='[{"tag_name":"v1.2.3","prerelease":false,"draft":false}]'
( core_latest_stable_release_ref XTLS/Xray-core ) > "$T/p113-out.txt" 2>/dev/null; rc=$?
check_rc "P1-13 a stable tag on page 2 is found (rc 0)" 0 "$rc"
check "P1-13 the returned tag is v1.2.3" grep -q '^v1.2.3$' "$T/p113-out.txt"
check "P1-13 exactly 2 pages were fetched" test "$(grep -c '^CALL:' "$SPY")" = 2
export GITHUB_API_JSON_P1='[{"tag_name":"v1.2.3","prerelease":false,"draft":false}]'
: > "$SPY"
( core_latest_stable_release_ref XTLS/Xray-core ) > "$T/p113b-out.txt" 2>/dev/null; rc=$?
check_rc "P1-13-control a stable tag on page 1 stops after 1 page" 0 "$rc"
check "P1-13-control the returned tag is v1.2.3" grep -q '^v1.2.3$' "$T/p113b-out.txt"
check "P1-13-control exactly 1 page was fetched" test "$(grep -c '^CALL:' "$SPY")" = 1
unset GITHUB_API_JSON_P1 GITHUB_API_JSON_P2 GITHUB_API_JSON_P3
: > "$SPY"
( core_latest_stable_release_ref XTLS/Xray-core ) > /dev/null 2>/dev/null; rc=$?
check_rc "P1-13 ten pages of prereleases hit the cap (rc 3)" 3 "$rc"
check "P1-13 the cap stopped after 10 pages" test "$(grep -c '^CALL:' "$SPY")" = 10
github_api_get() { printf '[]'; return 0; }
( core_latest_stable_release_ref XTLS/Xray-core ) > /dev/null 2>/dev/null; rc=$?
check_rc "P1-13 an empty list returns 3" 3 "$rc"
github_api_get() { printf '[{}]'; return 0; }
( core_latest_stable_release_ref XTLS/Xray-core ) > /dev/null 2>/dev/null; rc=$?
check_rc "P1-13 a tag-less record is a malformed response (rc 4)" 4 "$rc"
github_api_get() { printf '{"x":1}'; return 0; }
( core_latest_stable_release_ref XTLS/Xray-core ) > /dev/null 2>/dev/null; rc=$?
check_rc "P1-13 a non-array response is rc 4" 4 "$rc"
github_api_get() { return 1; }
( core_latest_stable_release_ref XTLS/Xray-core ) > /dev/null 2>/dev/null; rc=$?
check_rc "P1-13 an API failure is rc 2" 2 "$rc"
echo "--- GPT-review G7: the search must return the GLOBAL maximum ---"
# Page 1 is FULL (100 records) with a stable v1.9.9; page 2 holds v2.0.0.
# The first-qualifying-page rule returns v1.9.9 and misses the update.
python3 -c "import json; print(json.dumps([{'tag_name':'v1.9.9','prerelease':False,'draft':False}] + [{'tag_name':'v0.0.0-pre','prerelease':True,'draft':False}]*99))" > "$T/p1full.json"
github_api_get() {
    printf 'CALL:%s\n' "$1" >> "$SPY"
    case "$1" in
        *'page=2'*) printf '%s' '[{"tag_name":"v2.0.0","prerelease":false,"draft":false}]' ;;
        *) printf '%s' "$(cat "$T/p1full.json")" ;;
    esac
    return 0
}
: > "$SPY"
( core_latest_stable_release_ref XTLS/Xray-core ) > "$T/p113g-out.txt" 2>/dev/null; rc=$?
check_rc "G7 a higher stable tag on page 2 is returned (rc 0)" 0 "$rc"
check "G7 the returned tag is v2.0.0 (global max, not page-1 v1.9.9)" grep -q '^v2.0.0$' "$T/p113g-out.txt"
check "G7 both pages were fetched" test "$(grep -c '^CALL:' "$SPY")" = 2
echo "--- GPT-review G7b: a later-page API failure keeps the best candidate found ---"
github_api_get() {
    printf 'CALL:%s\n' "$1" >> "$SPY"
    case "$1" in
        *'page=2'*) return 1 ;;
        *) printf '%s' "$(cat "$T/p1full.json")" ;;
    esac
}
: > "$SPY"
( core_latest_stable_release_ref XTLS/Xray-core ) > "$T/p113h-out.txt" 2>/dev/null; rc=$?
check_rc "G7b a page-2 API failure still returns the page-1 candidate (rc 0)" 0 "$rc"
check "G7b the returned tag is v1.9.9 (best so far)" grep -q '^v1.9.9$' "$T/p113h-out.txt"
unset -f github_api_get

echo "=== P1-15: an unknown update policy must fail, not silently pin ==="
github_api_get() { printf '[{"tag_name":"v9.9.9","prerelease":false,"draft":false}]'; return 0; }
core_update_policy() { printf '%s' "$POLICY_UNDER_TEST"; return 0; }
export ABOX_UPDATE_TRY_LATEST=0 POLICY_UNDER_TEST='auto-stabel'
export ABOX_XRAY_DEFAULT_VERSION=v1.2.3
( resolve_core_release_target XTLS/Xray-core; echo $? > "$T/p115-rc.txt"; printf '%s|%s\n' "$(core_resolved_version XTLS/Xray-core)" "$(core_resolved_source XTLS/Xray-core)" > "$T/p115-vars.txt" ) > "$T/p115-out.txt" 2> "$T/p115-err.txt"; rc=$(cat "$T/p115-rc.txt")
check_rc "P1-15 a typo policy fails (rc 1)" 1 "$rc"
check "P1-15 the error names the bad policy" grep -q 'tprintf:rc_unknown_policy auto-stabel' "$MSGLOG"
check_not_str "P1-15 the typo policy did NOT silently fall back to pinned" "$T/p115-vars.txt" 'v1.2.3|pinned'
export POLICY_UNDER_TEST='auto-stable'
( resolve_core_release_target XTLS/Xray-core; echo $? > "$T/p115b-rc.txt"; printf '%s|%s\n' "$(core_resolved_version XTLS/Xray-core)" "$(core_resolved_source XTLS/Xray-core)" > "$T/p115b-vars.txt" ) > "$T/p115b-out.txt" 2> "$T/p115b-err.txt"; rc=$(cat "$T/p115b-rc.txt")
check_rc "P1-15-control auto-stable resolves (rc 0)" 0 "$rc"
check "P1-15-control source is upstream v9.9.9" grep -q 'v9.9.9|upstream' "$T/p115b-vars.txt"
export POLICY_UNDER_TEST='pinned'
( resolve_core_release_target XTLS/Xray-core; echo $? > "$T/p115c-rc.txt"; printf '%s|%s\n' "$(core_resolved_version XTLS/Xray-core)" "$(core_resolved_source XTLS/Xray-core)" > "$T/p115c-vars.txt" ) > "$T/p115c-out.txt" 2> "$T/p115c-err.txt"; rc=$(cat "$T/p115c-rc.txt")
check_rc "P1-15-control pinned resolves (rc 0)" 0 "$rc"
check "P1-15-control source is pinned v1.2.3" grep -q 'v1.2.3|pinned' "$T/p115c-vars.txt"
unset -f github_api_get core_update_policy
unset ABOX_UPDATE_TRY_LATEST POLICY_UNDER_TEST ABOX_XRAY_DEFAULT_VERSION

echo "=== P1-16: a failed xray probe must not override the resolved version ==="
if [[ -e /usr/local/bin/xray ]]; then
    echo "SKIP: P1-16 /usr/local/bin/xray already exists on this machine"
else
    export ABOX_XRAY_DEFAULT_VERSION=v2.0.0
    printf '#!/bin/sh\necho "Xray 1.2.3"\nexit 1\n' > /usr/local/bin/xray
    chmod 700 /usr/local/bin/xray
    trap 'rm -f /usr/local/bin/xray' EXIT
    _v=$(effective_xray_version 'app/v2.0.0' 'v2.0.0'); rc=$?
    check_rc "P1-16 probe-failure rc" 0 "$rc"
    check "P1-16 the failed probe does NOT override the resolved version" test "$_v" = 'v2.0.0'
    printf '#!/bin/sh\necho "Xray 1.2.3"\nexit 0\n' > /usr/local/bin/xray
    chmod 700 /usr/local/bin/xray
    _v=$(effective_xray_version 'app/v2.0.0' 'v2.0.0'); rc=$?
    check "P1-16-control a successful probe IS used" test "$_v" = 'v1.2.3'
    rm -f /usr/local/bin/xray
    _v=$(effective_xray_version 'app/v2.0.0' 'v2.0.0'); rc=$?
    check "P1-16-control no binary falls back to the default" test "$_v" = 'v2.0.0'
    trap - EXIT
    unset ABOX_XRAY_DEFAULT_VERSION
fi

echo "=== P2-1 (part2) + P2-2: SHA256 line, runner warning, mismatch ==="
export ABOX_LANG=ja
abox_run_wait() { shift; "$@"; }
curl() {
    local _o='' _prev=''
    for _a in "$@"; do [[ "$_prev" == -o ]] && _o="$_a"; _prev="$_a"; done
    printf '#!/bin/bash\nABOX_BUILD_EPOCH=100\n' > "$_o"
}
validate_ota_version_direction() { return 0; }
confirm_ota_script_hash() { return 0; }
: > "$MSGLOG"
( install_remote_abox_script_guarded 'https://example.com/install.sh' "$T/dest2.sh" ) 2>/dev/null; rc=$?
check_rc "P2-1 install returns 0" 0 "$rc"
check "P2-1 the SHA256 line is routed through tprintf ir_sha256" grep -q 'tprintf:ir_sha256' "$MSGLOG"
setup_user_guard() { return 1; }
: > "$MSGLOG"
( install_remote_abox_script_guarded 'https://example.com/install.sh' "$T/dest3.sh" ) 2>/dev/null; rc=$?
check_rc "P2-1 runner-warning install returns 0" 0 "$rc"
check "P2-1 the runner-refresh warning is translated (Japanese)" grep -q 'ユーザーガードランナー' "$MSGLOG"
setup_user_guard() { return 0; }
    cat > "$T/execbase/hysteria-bad" <<HY_BAD_EOF
#!/bin/sh
printf '%b\n' 'LOGO-LINE-1' 'LOGO-LINE-2' 'LOGO-LINE-3' 'a powerful, lightning fast and censorship resistant proxy' 'Aperture Internet Laboratory <https://github.com/apernet>' '' 'Version:\t9.9.9' 'BuildDate:\tUnknown' 'BuildType:\tUnknown' 'Toolchain:\tUnknown' 'CommitHash:\tUnknown' 'Platform:\tUnknown' 'Architecture:\tUnknown' 'Libraries:\tquic-go=Unknown'
HY_BAD_EOF

chmod 700 "$T/execbase/hysteria-bad"
export TMPDIR="$T/execbase"
( validate_core_asset_binary_version hysteria_core "$T/execbase/hysteria-bad" 'app/v2.0.0' ) > /dev/null 2> "$T/va-err.txt"; rc=$?
check_rc "P2-2 a version mismatch fails (rc 1)" 1 "$rc"
check "P2-2 the mismatch message is routed through tprintf va_version_mismatch" grep -q 'tprintf:va_version_mismatch' "$T/va-err.txt"
unset TMPDIR
unset -f abox_run_wait curl validate_ota_version_direction confirm_ota_script_hash
unset ABOX_LANG

echo "=== static: the old English literals are gone from src/05-firewall.sh ==="
check_not_str "P2-1-static 'Remote script SHA256:' is gone" "$REPO_ROOT/src/05-firewall.sh" 'Remote script SHA256:'
check_not_str "P2-1-static 'User-guard runner was not refreshed' is gone" "$REPO_ROOT/src/05-firewall.sh" 'User-guard runner was not refreshed'
check_not_str "P2-2-static 'Core binary version does not match selected Release tag' is gone" "$REPO_ROOT/src/05-firewall.sh" 'Core binary version does not match selected Release tag'
check "P1-15-static the unknown-policy key is wired" grep -q 'rc_unknown_policy' "$REPO_ROOT/src/05-firewall.sh"

report
[[ "$FAIL" == 0 ]]
