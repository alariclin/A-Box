#!/bin/bash
# M3c fixture harness 3 (Q2 part1, src/05-firewall.sh module-level functions).
# Sources src-05-firewall.sh (byte-identical to the 05 module inside
# m3/install-main.sh @ origin/main 6adfcae). Cross-module helpers are
# stubbed (faithful copies where the real body is short); functions
# defined IN 05 that need control (host_has_usable_ipv6,
# hy2_http01_port_still_needed) are overridden AFTER sourcing.
# Backends are real executables on a private PATH ($T/bin): ufw,
# firewall-cmd, nft, iptables/ip6tables (+ -save/-restore), so both plain
# calls and `command <bin>` resolve to the mocks. Runs under `set -u`, no `set -e`.
set -u
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
M3B2_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
M3="${M3:-$M3B2_DIR}"
T="$(mktemp -d /tmp/m3c-fix.XXXXXX)"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"
ABOX_FW_STATE="$ABOX_DIR/.firewall-native.rules"
export ABOX_DIR ABOX_FW_STATE T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
FW_MOCK_DIR="$T/fwmock"; mkdir -p "$FW_MOCK_DIR/restore-inputs"; : > "$FW_MOCK_DIR/calls.log"
UFW_DIR="$T/ufw"; mkdir -p "$UFW_DIR"; : > "$UFW_DIR/rules.txt"; : > "$UFW_DIR/calls.log"
FW_DIR="$T/fwd"; mkdir -p "$FW_DIR"; : > "$FW_DIR/calls.log"
BIN="$T/bin"; mkdir -p "$BIN"
export MSGLOG SPY FW_MOCK_DIR UFW_DIR FW_DIR BIN
cp "$M3B2_DIR/m3b2-mock-bin/mock-iptables.sh" "$BIN/iptables"
cp "$M3B2_DIR/m3b2-mock-bin/mock-iptables.sh" "$BIN/ip6tables"
cp "$M3B2_DIR/m3b2-mock-bin/mock-save.sh" "$BIN/iptables-save"
cp "$M3B2_DIR/m3b2-mock-bin/mock-save.sh" "$BIN/ip6tables-save"
cp "$M3B2_DIR/m3b2-mock-bin/mock-restore.sh" "$BIN/iptables-restore"
cp "$M3B2_DIR/m3b2-mock-bin/mock-restore.sh" "$BIN/ip6tables-restore"
cp "$M3B2_DIR/m3b2-mock-bin/ufw" "$BIN/ufw"
cp "$M3B2_DIR/m3b2-mock-bin/firewall-cmd" "$BIN/firewall-cmd"
cp "$M3B2_DIR/m3b2-mock-bin/nft" "$BIN/nft"
cp "$M3B2_DIR/m3b2-mock-bin/mock-ss.sh" "$BIN/ss"
chmod +x "$BIN/"*
export PATH="$BIN:$PATH"
RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[0;33m'; CYAN=$'\033[0;36m'; NC=$'\033[0m'
export RED GREEN YELLOW CYAN NC

msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
# M3-B2 (P2-6): use the REAL tr_msg table -- src/02-i18n.sh defines
# only tr_msg() and has no top-level side effects, so sourcing it
# here lets fixtures assert the actual translated message text
# instead of the key-echo stub above. No fixture depends on the stub.
source "$REPO_ROOT/src/02-i18n.sh"
# Real die() exits the script: callers that must observe the failure run
# the call in a subshell and capture its rc.
die() { printf 'DIE:%s\n' "$*" >> "$MSGLOG"; exit 1; }

# --- faithful copies of short cross-module helpers (install-main.sh) ---
valid_decimal_upto() {
    local input="${1:-}" max="${2:-}" normalized
    [[ "$input" =~ ^[0-9]+$ ]] || return 1
    [[ "$max" =~ ^[1-9][0-9]*$ ]] || return 1
    normalized="${input#"${input%%[!0]*}"}"
    [[ -n "$normalized" ]] || normalized='0'
    (( ${#normalized} < ${#max} )) && return 0
    (( ${#normalized} > ${#max} )) && return 1
    (( 10#$normalized <= 10#$max ))
}
valid_port() {
    local input="${1:-}" normalized
    valid_decimal_upto "$input" 65535 || return 1
    normalized="${input#"${input%%[!0]*}"}"
    [[ -n "$normalized" ]] || return 1
    (( 10#$normalized >= 1 ))
}
valid_canonical_port() {
    local input="${1:-}"
    valid_port "$input" || return 1
    [[ "$input" == "$((10#$input))" ]]
}
valid_port_range() {
    local input="${1:-}" start end
    if [[ "$input" =~ ^([0-9]+):([0-9]+)$ ]]; then start="${BASH_REMATCH[1]}"; end="${BASH_REMATCH[2]}";
    elif [[ "$input" =~ ^([0-9]+)-([0-9]+)$ ]]; then start="${BASH_REMATCH[1]}"; end="${BASH_REMATCH[2]}";
    else return 1; fi
    valid_port "$start" && valid_port "$end" && (( 10#$start <= 10#$end ))
}
valid_canonical_port_range() {
    local input="${1:-}" start end
    if [[ "$input" =~ ^([0-9]+):([0-9]+)$ ]]; then start="${BASH_REMATCH[1]}"; end="${BASH_REMATCH[2]}";
    elif [[ "$input" =~ ^([0-9]+)-([0-9]+)$ ]]; then start="${BASH_REMATCH[1]}"; end="${BASH_REMATCH[2]}";
    else return 1; fi
    valid_canonical_port "$start" && valid_canonical_port "$end" && (( 10#$start <= 10#$end ))
}
normalize_port_spec() {
    local input="${1:-}" start end
    if valid_port "$input"; then printf '%s\n' "$((10#$input))"; return 0; fi
    valid_port_range "$input" || return 1
    if [[ "$input" == *:* ]]; then start="${input%%:*}"; end="${input##*:}";
    else start="${input%%-*}"; end="${input##*-}"; fi
    printf '%s:%s\n' "$((10#$start))" "$((10#$end))"
}
port_spec_for_firewalld() {
    local spec
    spec=$(normalize_port_spec "${1:-}") || return 1
    printf '%s\n' "${spec/:/-}"
}
has_ipv6() { [[ "${HAS_IPV6:-0}" == 1 ]]; }
read_ip_pref() { printf '%s\n' "${IP_PREF:-dual}"; return 0; }
managed_service_pid() { local _v; _v="$(eval "printf '%s' \"\${MANAGED_PID_$1:-}\"")"; [[ -n "$_v" ]] && printf '%s\n' "$_v" && return 0; return 1; }
install_file_atomically() { cp -- "$1" "$2" && chmod "${3:-600}" -- "$2"; }
ss_whitelist_ipv6_precheck() {
    if host_has_usable_ipv6; then ip6tables_usable || return 1; fi
    return 0
}
_iptables_probe_w() { _IPT_W_CUR=''; }
_iptables_q() { local cmd="$1"; shift; "$cmd" "$@"; }
_iptables_do() { local cmd="$1"; shift; "$cmd" "$@"; }
remove_abox_firewall_persistence() { printf 'RM-PERSIST\n' >> "$SPY"; return "${RM_PERSIST_RC:-0}"; }
install_abox_firewall_persistence_service() { printf 'INSTALL-PERSIST-SVC\n' >> "$SPY"; return "${INSTALL_PERSIST_RC:-0}"; }
extract_abox_iptables_rules() { cat -- "$1"; return "${EXTRACT_RC:-0}"; }

# --- selective-failure wrappers (flags off by default; delegate otherwise) ---
sort() {
    if [[ -n "${SORT_FAIL:-}" ]]; then return 2; fi
    command sort "$@"
}
awk() {
    local _a
    for _a in "$@"; do
        if [[ -n "${AWK_FAIL_HY:-}" && "$_a" == *'hy_table'* ]]; then return 2; fi
        if [[ -n "${AWK_FAIL_CLEAN:-}" && "$_a" == *'sub(/^-A /,"-D ")'* ]]; then return 2; fi
        if [[ -n "${AWK_FAIL_INGRESS:-}" && "$_a" == *'substr($0'* ]]; then return 1; fi
        if [[ -n "${AWK_FAIL_HOLDER:-}" && "$_a" == p=[0-9]* ]]; then return 1; fi
        if [[ -n "${AWK_FAIL_NF:-}" && "$_a" == 'NF' ]]; then return 2; fi
        if [[ -n "${AWK_FAIL_EPOCH_FILE:-}" && "$_a" == "$AWK_FAIL_EPOCH_FILE" ]]; then return 1; fi
        if [[ -n "${AWK_FAIL_HOP:-}" && "$_a" == *'print ($4'* ]]; then return 1; fi
    done
    command awk "$@"
}
grep() {
    if [[ "${1:-}" == -q && "${2:-}" == '^\*' ]]; then
        if [[ -n "${GREP_FAIL_FILE:-}" && "${3:-}" == "$GREP_FAIL_FILE" ]]; then return 2; fi
        if [[ -n "${GREP_FAIL_TMP:-}" && "${3:-}" == "$ABOX_DIR/.iptables.v"* ]]; then return 2; fi
    fi
    command grep "$@"
}
sed() {
    local _a
    if [[ -n "${SED_FAIL_NORM:-}" ]]; then
        for _a in "$@"; do [[ "$_a" == *'-p[[:space:]]+tcp'* ]] && return 2; done
    fi
    command sed "$@"
}

# shellcheck disable=SC1091
source "$REPO_ROOT/src/05-firewall.sh"

# --- post-source overrides for 05-defined functions needing control ---
host_has_usable_ipv6() { [[ "${HOST_V6:-1}" == 1 ]]; }
hy2_http01_port_still_needed() { [[ "${HY2_HTTP01_NEEDED:-0}" == 1 ]]; }

fw_mock_init() { # fw_mock_init [v4policy] [v6policy]
    printf -- '-P INPUT %s\n' "${1:-ACCEPT}" > "$FW_MOCK_DIR/v4filter.txt"
    printf -- '-P PREROUTING ACCEPT\n' > "$FW_MOCK_DIR/v4nat.txt"
    printf -- '-P INPUT %s\n' "${2:-ACCEPT}" > "$FW_MOCK_DIR/v6filter.txt"
    printf -- '-P PREROUTING ACCEPT\n' > "$FW_MOCK_DIR/v6nat.txt"
    : > "$FW_MOCK_DIR/calls.log"
    rm -f "$FW_MOCK_DIR/"*s-count
    printf '0\n' > "$FW_MOCK_DIR/restore-count"
    rm -rf "$FW_MOCK_DIR/restore-inputs"; mkdir -p "$FW_MOCK_DIR/restore-inputs"
}
ufw_mock_init() { : > "$UFW_DIR/rules.txt"; : > "$UFW_DIR/calls.log"; : > "$UFW_DIR/mutations.log"; rm -f "$UFW_DIR/numbered-count"; }
fwd_mock_init() { rm -f "$FW_DIR"/*.runtime "$FW_DIR"/*.permanent "$FW_DIR/query-count"; : > "$FW_DIR/calls.log"; : > "$FW_DIR/mutations.log"; }
fw_rule() { # fw_rule <v4|v6> <rule-line> : append a -A line to the filter state
    if [[ "$1" == v6 ]]; then printf '%s\n' "$2" >> "$FW_MOCK_DIR/v6filter.txt"; else printf '%s\n' "$2" >> "$FW_MOCK_DIR/v4filter.txt"; fi
}
ufw_rule_add() { # ufw_rule_add <spec> <proto> <is6> <action> <comment>
    printf '%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" "$5" >> "$UFW_DIR/rules.txt"
}
fwd_port_add() { # fwd_port_add <zone> <runtime|permanent> <token>
    local _f="$FW_DIR/$1.$2"
    if [[ -s "$_f" ]]; then printf ' %s' "$3" >> "$_f"; else printf '%s' "$3" >> "$_f"; fi
}

PASS=0; FAIL=0
check() { # check <label> <command...>
    local _label="$1"; shift
    if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label"; fi
}
check_str() { # check_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (missing [$_str] in $_file)"; fi
}
check_not() { # check_not <name> <cmd...>  -- PASS when the command FAILS
    local _name="$1"; shift
    if "$@" >/dev/null 2>&1; then
        _fail "$_name (expected failure, got success)"
    else
        _pass "$_name"
    fi
}
check_not_str() { # check_not_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then FAIL=$((FAIL+1)); echo "FAIL: $_label (unexpected [$_str] in $_file)";
    else PASS=$((PASS+1)); echo "PASS: $_label"; fi
}
check_rc() { # check_rc <label> <want-rc> <got-rc>
    if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "PASS: $1 (rc=$3)";
    else FAIL=$((FAIL+1)); echo "FAIL: $1 (want rc=$2 got rc=$3)"; fi
}
report() { echo "RESULT: PASS=$PASS FAIL=$FAIL"; }
