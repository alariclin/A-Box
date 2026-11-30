#!/bin/bash
# M3-B2 batch 9: P1-tonumber — jq 1.6 `tonumber` big-integer precision loss
# in core_latest_stable_tag_from_json (sort key). The fix sorts by
# (length, lexicographic) per component instead of tonumber, which is
# exact for digit strings of any length on every jq version.
# Needs a jq 1.6 binary: $M3B2_JQ16 or the b2 evidence copy. If it is
# absent, the 1.6 leg is SKIPPED with a clear marker (exit 0); the 1.7
# control leg still runs.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
source "$HERE/m3b2-harness.sh"

JQ16="${M3B2_JQ16:-$HOME/workspace/finalcheck/final-defects-20261130/b2/jq-1.6-linux64}"
BIG_JSON='[{"tag_name":"v9007199254740993.0.0","draft":false,"prerelease":false},{"tag_name":"v9007199254740992.0.0","draft":false,"prerelease":false}]'
BIG_JSON_REV='[{"tag_name":"v9007199254740992.0.0","draft":false,"prerelease":false},{"tag_name":"v9007199254740993.0.0","draft":false,"prerelease":false}]'

echo "=== P1-tonumber: jq 1.6 probe (M3) ==="
if [[ -x "$JQ16" ]]; then
    mkdir -p "$T/jq16bin" && cp -- "$JQ16" "$T/jq16bin/jq" && chmod +x "$T/jq16bin/jq"
    echo "jq 1.6 under test: $("$T/jq16bin/jq" --version)"
    out=$( ( PATH="$T/jq16bin:$PATH" core_latest_stable_tag_from_json XTLS/Xray-core "$BIG_JSON" ) 2>/dev/null ); rc=$?
    check_rc "P1-tonumber jq1.6 M3 probe returns 0" 0 "$rc"
    check "P1-tonumber jq1.6 M3 probe picks the larger tag" test "$out" = 'v9007199254740993.0.0'
    out=$( ( PATH="$T/jq16bin:$PATH" core_latest_stable_tag_from_json XTLS/Xray-core "$BIG_JSON_REV" ) 2>/dev/null ); rc=$?
    check "P1-tonumber jq1.6 reversed input still picks the larger tag" test "$out" = 'v9007199254740993.0.0'
    out=$( ( PATH="$T/jq16bin:$PATH" core_latest_stable_tag_from_json XTLS/Xray-core '[{"tag_name":"v1.2.3","draft":false,"prerelease":false},{"tag_name":"v1.10.0","draft":false,"prerelease":false},{"tag_name":"v1.9.9","draft":false,"prerelease":false}]' ) 2>/dev/null ); rc=$?
    check "P1-tonumber jq1.6 numeric order beats lexicographic (v1.10.0 > v1.9.9)" test "$out" = 'v1.10.0'
    out=$( ( PATH="$T/jq16bin:$PATH" core_latest_stable_tag_from_json HyNetworks/hysteria '[{"tag_name":"app/v1.2.3","draft":false,"prerelease":false},{"tag_name":"app/v1.10.0","draft":false,"prerelease":false}]' ) 2>/dev/null ); rc=$?
    check "P1-tonumber jq1.6 app/ prefix sorts numerically" test "$out" = 'app/v1.10.0'
    out=$( ( PATH="$T/jq16bin:$PATH" core_latest_stable_tag_from_json XTLS/Xray-core '[{"tag_name":"v2.0.0","draft":false,"prerelease":true},{"tag_name":"v1.0.0","draft":false,"prerelease":false}]' ) 2>/dev/null ); rc=$?
    check "P1-tonumber jq1.6 prereleases still filtered" test "$out" = 'v1.0.0'
else
    echo "SKIP: jq 1.6 binary not found at $JQ16 (set M3B2_JQ16); 1.6 leg not run"
fi

echo "=== P1-tonumber: system jq control (1.7) ==="
echo "system jq: $(jq --version)"
out=$(core_latest_stable_tag_from_json XTLS/Xray-core "$BIG_JSON" 2>/dev/null); rc=$?
check_rc "P1-tonumber system-jq M3 probe returns 0" 0 "$rc"
check "P1-tonumber system-jq M3 probe picks the larger tag" test "$out" = 'v9007199254740993.0.0'
out=$(core_latest_stable_tag_from_json XTLS/Xray-core '[{"tag_name":"v1.2.3","draft":false,"prerelease":false},{"tag_name":"v1.10.0","draft":false,"prerelease":false},{"tag_name":"v1.9.9","draft":false,"prerelease":false}]' 2>/dev/null)
check "P1-tonumber system-jq numeric order (v1.10.0 > v1.9.9)" test "$out" = 'v1.10.0'

echo "=== static: the version sort no longer uses tonumber ==="
check_not_str "P1-tonumber-static tonumber is gone from the version sort" "$REPO_ROOT/src/05-firewall.sh" '(.major | tonumber)'

report
[[ "$FAIL" == 0 ]]
