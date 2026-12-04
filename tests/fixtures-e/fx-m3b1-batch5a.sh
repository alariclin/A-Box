#!/usr/bin/env bash
# M3-B1 Batch 5a fix verification (20261130): P0-4 P0-5 P0-6 P1-5 P1-6
# P1-7 P1-8 P1-9 P1-10 P1-11 P1-12 (preserve snapshot/restore, firewall
# snapshot gate, port occupancy). Asserts FIXED behaviour of the real
# 04-registry functions extracted from the built install.sh. Run via
# tests/fixtures-e/fx-run-all.sh or standalone after `bash build.sh`.
# Exits non-zero on any failure. Modelling mirrors the phase-1 repro
# fixtures (t08/t09/t10), except P1-7 uses core=xray + a stub xray
# binary: P1-8 rejects hysteria as an unknown core, so the t08
# hysteria validation-bypass premise no longer holds.
# Real system paths are created for the occupancy tests and removed
# afterwards; /usr/local/bin/xray is a stub binary created only when
# no real one exists, removed again in the trap.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/m3b1-batch5a.XXXXXX)"; chmod 755 "$T"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"; chmod 755 "$ABOX_DIR" "$T"
export ABOX_DIR T
MSGLOG="$T/msg.log"; : > "$MSGLOG"; SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
ABOX_PRESERVE_DIAG_DIR="$T/diag"; mkdir -p "$ABOX_PRESERVE_DIAG_DIR"
export ABOX_PRESERVE_DIAG_DIR
unset HY2_BASE_PORT
ALLOWPORT_FAIL=''; SAVE_FW_RC=0; SS_OUT=''; SS_RC=0; FW_SAFE_RC=0
export ALLOWPORT_FAIL SAVE_FW_RC SS_OUT SS_RC FW_SAFE_RC

# ---- stub xray binary (only when no real one exists) ----
FAKE_XRAY=0
if [[ -e /usr/local/bin/xray || -L /usr/local/bin/xray ]]; then
    fx_fail 'a real /usr/local/bin/xray exists; refusing to overwrite it'; exit 1
fi
cat > /usr/local/bin/xray <<'EOF_XRAY'
#!/bin/bash
# Stub xray: only `run -test -config <file>` is used by the restore;
# it validates the config as JSON via jq, like the real binary would.
if [[ "${1:-}" == run && "${2:-}" == -test && "${3:-}" == -config && -n "${4:-}" ]]; then
    jq empty -- "$4" >/dev/null 2>&1
else
    exit 0
fi
EOF_XRAY
chmod 755 /usr/local/bin/xray
FAKE_XRAY=1
# ---- real config dirs for the occupancy tests (only if absent) ----
SB_CREATED=0; XR_CREATED=0
[[ -e /etc/sing-box ]] || { mkdir -p /etc/sing-box; SB_CREATED=1; }
[[ -e /usr/local/etc/xray ]] || { mkdir -p /usr/local/etc/xray; XR_CREATED=1; }
trap 'command rm -rf -- "$T" 2>/dev/null; [[ "$FAKE_XRAY" == 1 ]] && command rm -f -- /usr/local/bin/xray; command rm -f -- /etc/sing-box/config.json /usr/local/etc/xray/config.json; [[ "$SB_CREATED" == 1 ]] && command rmdir -- /etc/sing-box 2>/dev/null; [[ "$XR_CREATED" == 1 ]] && command rmdir -- /usr/local/etc/xray 2>/dev/null; command rm -rf -- /tmp/A-Box-preserve.evil /tmp/victim-dir 2>/dev/null; true' EXIT

PASS=0; FAIL=0
ok() { # ok <label> <command...>
    local _label="$1"; shift
    if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label"; fi
}
ok_rc() { # ok_rc <label> <want> <got>
    if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "PASS: $1 (rc=$3)";
    else FAIL=$((FAIL+1)); echo "FAIL: $1 (want rc=$2 got rc=$3)"; fi
}
ok_str() { # ok_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (missing [$_str] in $_file)"; fi
}
ok_not_str() { # ok_not_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then FAIL=$((FAIL+1)); echo "FAIL: $_label (unexpected [$_str] in $_file)";
    else PASS=$((PASS+1)); echo "PASS: $_label"; fi
}

# REG-08 (20261203): restore only merges this run's own snapshot dir
# (genuine /tmp/A-Box-preserve.XXXXXX, mode 700, ownership marker
# matching ABOX_PRESERVE_TOKEN). Sections exercising the merge or
# firewall paths must build that shape (fx-ci-ap05 make_genuine /
# batch7 _p17_genuine form); a hand-made file+dir pair is refused at
# the owner gate before anything merges.
_b5a_genuine() { # $1 = preserve.json content
    B5AD=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
    chmod 700 "$B5AD"
    printf '%s' "$1" > "$B5AD/preserve.json"
    B5ATOK="b5a-token-$$-$RANDOM"
    printf '%s' "$B5ATOK" > "$B5AD/.abox-preserve-owner"; chmod 600 "$B5AD/.abox-preserve-owner"
    ABOX_PRESERVE_TOKEN="$B5ATOK"
    ABOX_PRESERVE_DIR="$B5AD"; ABOX_PRESERVE_FILE="$B5AD/preserve.json"
}
_b5a_reap() { # restore removes the genuine dir on success; reap on failure
    if [[ "${B5AD:-}" =~ ^/tmp/A-Box-preserve\.[A-Za-z0-9]{6}$ && -d "$B5AD" ]]; then
        command rm -rf -- "$B5AD"
    fi
    B5AD=''
}

# ---- extract the real 04 module from the built install.sh ----
S=$(grep -n '^managed_auxiliary_paths() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
E=$(grep -n '^save_firewall_rules() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
[[ -n "$S" && -n "$E" ]] || { fx_fail 'cannot locate 04 module range in install.sh'; exit 1; }
E=$((E - 1))
sed -n "${S},${E}p" "$INSTALL_SH" > "$T/mod04.sh"
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/mod04.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE: %s\n' "$*" >> "$MSGLOG"; exit 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }
normalize_fa_ar_digits() { printf '%s' "$1"; }
path_parent_chain_safe() { return 0; }
jsonc_strip_comments() { cat -- "$1"; }
install_file_atomically() { cp -- "$1" "$2" && chmod "${3:-600}" -- "$2"; }
firewall_state_file_safe() { return "${FW_SAFE_RC:-0}"; }
allowPort() {
    printf 'ALLOWPORT:%s/%s\n' "$2" "$1" >> "$SPY"
    case " ${ALLOWPORT_FAIL:-} " in *" $2:$1 "*) return 1 ;; *) return 0 ;; esac
}
save_firewall_rules() { printf 'SAVE-FW\n' >> "$SPY"; return "${SAVE_FW_RC:-0}"; }
ss() { printf '%s\n' "${SS_OUT:-}"; return "${SS_RC:-0}"; }

echo '=== P1-12: ss failure must not be reported as an empty observation ==='
command rm -f -- /etc/sing-box/config.json /usr/local/etc/xray/config.json
SS_OUT=''; SS_RC=1
: > "$MSGLOG"
print_port_occupancy > "$T/p112.out" 2>&1; _rc=$?
ok_rc 'P1-12 ss failure rc is 1' 1 "$_rc"
ok_str 'P1-12 ss failure message (dp_ports_ss_fail)' "$MSGLOG" 'tr_msg:dp_ports_ss_fail'
ok_not_str 'P1-12 no dp_ports_none on ss failure' "$MSGLOG" 'tr_msg:dp_ports_none'
# Control: ss succeeds with no listeners -> rc 0 + dp_ports_none.
SS_OUT=''; SS_RC=0
: > "$MSGLOG"
print_port_occupancy > "$T/p112b.out" 2>&1; _rc=$?
ok_rc 'P1-12 control: ss ok, no listeners, rc 0' 0 "$_rc"
ok_str 'P1-12 control: dp_ports_none when ss succeeds with no rows' "$MSGLOG" 'tr_msg:dp_ports_none'

echo '=== P1-11: occupancy transport follows settings.network / settings.udp / .network ==='
cat > /usr/local/etc/xray/config.json <<'EOF'
{"inbounds":[
 {"tag":"ss-tcp","protocol":"shadowsocks","port":8388,"settings":{"network":"tcp"}},
 {"tag":"socks-udp","protocol":"socks","port":1080,"settings":{"udp":true}}
]}
EOF
SS_OUT='udp UNCONN 0 0 0.0.0.0:8388 0.0.0.0:*
udp UNCONN 0 0 0.0.0.0:1080 0.0.0.0:*'
SS_RC=0
: > "$MSGLOG"
print_port_occupancy > "$T/p111.out" 2>&1; _rc=$?
ok_rc 'P1-11 print_port_occupancy rc' 0 "$_rc"
ok_str 'P1-11 config row for the TCP-only SS inbound printed' "$MSGLOG" '8388 -> shadowsocks [ss-tcp] (xray)'
ok_str 'P1-11 UDP/8388 listener shown as external (SS is TCP-only)' "$MSGLOG" '8388/udp'
ok_not_str 'P1-11 UDP/1080 listener suppressed (socks is tcp+udp)' "$MSGLOG" '1080/udp'
command rm -f -- /usr/local/etc/xray/config.json
# sing-box SS: .network=tcp -> udp shown; absent .network -> udp suppressed (tcp+udp).
cat > /etc/sing-box/config.json <<'EOF'
{"inbounds":[
 {"tag":"sb-ss-tcp","type":"shadowsocks","listen_port":8389,"network":"tcp"},
 {"tag":"sb-ss-def","type":"shadowsocks","listen_port":8390}
]}
EOF
SS_OUT='udp UNCONN 0 0 0.0.0.0:8389 0.0.0.0:*
udp UNCONN 0 0 0.0.0.0:8390 0.0.0.0:*'
SS_RC=0
: > "$MSGLOG"
print_port_occupancy > "$T/p111b.out" 2>&1; _rc=$?
ok_rc 'P1-11 sing-box print_port_occupancy rc' 0 "$_rc"
ok_str 'P1-11 sing-box SS .network=tcp: UDP/8389 shown as external' "$MSGLOG" '8389/udp'
ok_not_str 'P1-11 sing-box SS absent .network: UDP/8390 suppressed (tcp+udp)' "$MSGLOG" '8390/udp'
command rm -f -- /etc/sing-box/config.json

echo '=== P1-5: snapshot drop branch runs with the incoming drops ==='
ABOX_PRESERVE_STANDALONE=1
ABOX_PRESERVE_DROP_PORTS='tcp:8443'
cat > "$T/cfg5.json" <<'EOF'
{"inbounds":[
 {"tag":"trojan-landing","type":"trojan","listen_port":8443},
 {"tag":"tuic-in","type":"tuic","listen_port":8444}
]}
EOF
: > "$MSGLOG"
standalone_preserve_snapshot sing-box "$T/cfg5.json" > "$T/p15.out" 2>&1; _rc=$?
ok_rc 'P1-5 snapshot rc' 0 "$_rc"
_n5=$(jq 'length' "$ABOX_PRESERVE_FILE" 2>/dev/null || echo '?')
ok_rc 'P1-5 snapshot length is 1 (8443 dropped, 8444 kept)' 1 "$_n5"
if [[ "${ABOX_PRESERVE_DROP_PORTS:-}" == 'tcp:8443' ]]; then PASS=$((PASS+1)); echo 'PASS: P1-5 drops variable handed back for the restore (not wiped)';
else FAIL=$((FAIL+1)); echo "FAIL: P1-5 drops variable is [${ABOX_PRESERVE_DROP_PORTS:-}], expected tcp:8443"; fi
if jq -e '.[0].tag == "tuic-in"' "$ABOX_PRESERVE_FILE" >/dev/null 2>&1; then PASS=$((PASS+1)); echo 'PASS: P1-5 snapshot kept tuic-in only';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-5 snapshot content is not [tuic-in]'; fi
[[ -n "${ABOX_PRESERVE_DIR:-}" ]] && command rm -rf -- "$ABOX_PRESERVE_DIR"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_DROP_PORTS=''

echo '=== P1-6: a vanished named snapshot fails, it is not a silent success ==='
ABOX_PRESERVE_STANDALONE=1
mkdir -p "$T/p6dir"
printf '%s' '[{"tag":"trojan-landing","type":"trojan","listen_port":8443}]' > "$T/p6dir/preserve.json"
ABOX_PRESERVE_FILE="$T/p6dir/preserve.json"
ABOX_PRESERVE_DIR="$T/p6dir"
command rm -rf -- "$T/p6dir"  # simulate the reap: the named snapshot is gone
printf '%s' '{"inbounds":[]}' > "$T/cfg6.json"
: > "$MSGLOG"
standalone_preserve_restore sing-box "$T/cfg6.json" > "$T/p16.out" 2>&1; _rc=$?
ok_rc 'P1-6 restore rc is 1 (named snapshot vanished)' 1 "$_rc"
ok_str 'P1-6 failure message names the snapshot stage' "$MSGLOG" 'tprintf:dp_preserve_fail snapshot'
_n6=$(jq '.inbounds | length' "$T/cfg6.json" 2>/dev/null || echo '?')
ok_rc 'P1-6 config unchanged (0 inbounds)' 0 "$_n6"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''
# Control: no FILE recorded at all -> silent no-op rc 0.
printf '%s' '{"inbounds":[]}' > "$T/cfg6b.json"
standalone_preserve_restore sing-box "$T/cfg6b.json" > "$T/p16b.out" 2>&1; _rc=$?
ok_rc 'P1-6 control: no snapshot recorded, rc 0' 0 "$_rc"

echo '=== P1-7: IPv6 addresses compare by value, not spelling ==='
ABOX_PRESERVE_STANDALONE=1
_b5a_genuine '[{"tag":"trojan-landing","protocol":"trojan","listen":"0:0:0:0:0:0:0:1","port":8443}]'
printf '%s' '{"inbounds":[{"tag":"existing","protocol":"trojan","listen":"::1","port":8443}]}' > "$T/cfg7.json"
: > "$SPY"; : > "$MSGLOG"
ALLOWPORT_FAIL=''
standalone_preserve_restore xray "$T/cfg7.json" > "$T/p17.out" 2>&1; _rc=$?
ok_rc 'P1-7 restore rc' 0 "$_rc"
if jq -e '.inbounds | map(.tag) | index("trojan-landing") == null' "$T/cfg7.json" >/dev/null 2>&1; then
    PASS=$((PASS+1)); echo 'PASS: P1-7 same-address (::1 vs 0:0:0:0:0:0:0:1) inbound was skipped as a conflict'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P1-7 trojan-landing was added (conflict missed)'
fi
ok_not_str 'P1-7 no firewall opening for the skipped inbound' "$SPY" 'ALLOWPORT:tcp/8443'
# The skip must be a reported conflict, not a refused restore
# (dp_preserve_fail owner would also leave the inbound unadded).
ok_str 'P1-7 skip is reported as a conflict' "$MSGLOG" 'tprintf:dp_preserve_conflict trojan-landing'
_b5a_reap
# Control: a different IPv6 address on the same port is still added.
_b5a_genuine '[{"tag":"trojan-landing","protocol":"trojan","listen":"::2","port":8443}]'
printf '%s' '{"inbounds":[{"tag":"existing","protocol":"trojan","listen":"::1","port":8443}]}' > "$T/cfg7b.json"
: > "$SPY"
standalone_preserve_restore xray "$T/cfg7b.json" > "$T/p17b.out" 2>&1; _rc=$?
ok_rc 'P1-7 control: restore rc' 0 "$_rc"
if jq -e '.inbounds | map(.tag) | index("trojan-landing") != null' "$T/cfg7b.json" >/dev/null 2>&1; then
    PASS=$((PASS+1)); echo 'PASS: P1-7 control: different address (::2) inbound was added'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P1-7 control: trojan-landing was not added'
fi
ok_str 'P1-7 control: firewall opening for the added inbound' "$SPY" 'ALLOWPORT:tcp/8443'
_b5a_reap
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''

echo '=== P1-8: unknown core is rejected before publishing ==='
ABOX_PRESERVE_STANDALONE=1
printf '%s' '[{"tag":"weird-in","protocol":"not-a-real-protocol","port":9999}]' > "$T/preserve8.json"
ABOX_PRESERVE_FILE="$T/preserve8.json"
mkdir -p "$T/preserve8dir"; ABOX_PRESERVE_DIR="$T/preserve8dir"
printf '%s' '{"inbounds":[]}' > "$T/cfg8.json"
: > "$MSGLOG"
standalone_preserve_restore bogus-core "$T/cfg8.json" > "$T/p18.out" 2>&1; _rc=$?
ok_rc 'P1-8 restore rc is 1 for unknown core' 1 "$_rc"
ok_str 'P1-8 failure message names the core stage' "$MSGLOG" 'tprintf:dp_preserve_fail core'
if jq -e '.inbounds | length == 0' "$T/cfg8.json" >/dev/null 2>&1; then
    PASS=$((PASS+1)); echo 'PASS: P1-8 bogus inbound was not installed'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P1-8 config changed'
fi
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''

echo '=== P1-9: cleanup rm failure returns 1 and keeps the path ==='
P9D=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
printf 'SECRET' > "$P9D/preserve.json"
# RES-LEG1 (P0-4): cleanup only deletes a dir this operation
# created (ownership marker + token). Plant the proof so the
# rm-failure path below is reached; an unowned dir is refused
# before any rm (covered by the new P0-4c section).
P9TOK="p19-token-$$-$RANDOM"
printf '%s' "$P9TOK" > "$P9D/.abox-preserve-owner"; chmod 600 "$P9D/.abox-preserve-owner"
ABOX_PRESERVE_TOKEN="$P9TOK"
mkdir -p "$T/diag9"
ABOX_PRESERVE_DIR="$P9D"; ABOX_PRESERVE_FILE="$P9D/preserve.json"
ABOX_PRESERVE_DIAG_DIR="$T/diag9"
rm() {
    case "$*" in
        *"$P9D"*) printf 'RM-BLOCKED:%s\n' "$*" >> "$SPY"; return 1 ;;
        *) command rm "$@" ;;
    esac
}
: > "$SPY"; : > "$MSGLOG"
standalone_preserve_cleanup > "$T/p19.out" 2>&1; _rc=$?
ok_rc 'P1-9 cleanup rc is 1 although rm failed' 1 "$_rc"
ok_str 'P1-9 the rm was attempted and failed' "$SPY" 'RM-BLOCKED:'
if [[ -n "${ABOX_PRESERVE_DIR:-}" ]]; then PASS=$((PASS+1)); echo 'PASS: P1-9 path variable retained for retry';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-9 path variable was cleared (forgotten)'; fi
if [[ -d "$P9D" ]]; then PASS=$((PASS+1)); echo 'PASS: P1-9 plaintext dir still on disk with a record of where';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-9 dir was actually removed'; fi
unset -f rm
command rm -rf -- "$P9D"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''

echo '=== P1-10: two cleanups in the same second produce two diagnostics files ==='
ABOX_PRESERVE_DIAG_DIR="$T/diag10"
command rm -rf -- "$T/diag10"; mkdir -p "$T/diag10"
P10A=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
P10B=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
printf 'SECRET-ONE' > "$P10A/preserve.json"
printf 'SECRET-TWO' > "$P10B/preserve.json"
# RES-LEG1 (P0-4): each dir needs its own ownership proof; the
# token is set inside each subshell (a distinct token per dir, so
# a crossed token would refuse instead of deleting the sibling).
P10ATOK="p10a-token-$$-$RANDOM"
P10BTOK="p10b-token-$$-$RANDOM"
printf '%s' "$P10ATOK" > "$P10A/.abox-preserve-owner"; chmod 600 "$P10A/.abox-preserve-owner"
printf '%s' "$P10BTOK" > "$P10B/.abox-preserve-owner"; chmod 600 "$P10B/.abox-preserve-owner"
# M3-P1-10 (GPT arbitration, 20261130): the collision needs sibling
# subshells -- they share $$ and inherit the same counter copy -- plus
# a frozen timestamp, or the old code passes whenever the two calls
# straddle a second boundary. The date stub is scoped to this section.
date() { printf '20261130-120000\n'; }
( ABOX_PRESERVE_DIR="$P10A"; ABOX_PRESERVE_FILE="$P10A/preserve.json"; ABOX_PRESERVE_TOKEN="$P10ATOK"; standalone_preserve_cleanup >/dev/null 2>&1 ) &
( ABOX_PRESERVE_DIR="$P10B"; ABOX_PRESERVE_FILE="$P10B/preserve.json"; ABOX_PRESERVE_TOKEN="$P10BTOK"; standalone_preserve_cleanup >/dev/null 2>&1 ) &
wait
unset -f date
_n10=$(ls "$T/diag10" 2>/dev/null | wc -l | tr -d '[:space:]')
ok_rc 'P1-10 two diagnostics files (no overwrite)' 2 "$_n10"
if grep -rq 'SECRET-ONE' "$T/diag10" 2>/dev/null && grep -rq 'SECRET-TWO' "$T/diag10" 2>/dev/null; then
    PASS=$((PASS+1)); echo 'PASS: P1-10 both forensic copies survived'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P1-10 a forensic copy is missing'
fi
command rm -rf -- "$T/diag10" "$P10A" "$P10B"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''

echo '=== P0-4a: cleanup refuses a never-mktemp-created prefix-matching dir ==='
mkdir -p /tmp/A-Box-preserve.evil
printf 'EVIL-CONTENT' > /tmp/A-Box-preserve.evil/preserve.json
mkdir -p "$T/diag4a"
ABOX_PRESERVE_DIR=/tmp/A-Box-preserve.evil
ABOX_PRESERVE_FILE=/tmp/A-Box-preserve.evil/preserve.json
ABOX_PRESERVE_DIAG_DIR="$T/diag4a"
: > "$MSGLOG"
standalone_preserve_cleanup > "$T/p04a.out" 2>&1; _rc=$?
ok_rc 'P0-4a cleanup rc is 1 (refused)' 1 "$_rc"
if [[ -e /tmp/A-Box-preserve.evil ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4a evil dir survived';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4a evil dir was deleted'; fi
if grep -rq 'EVIL-CONTENT' "$T/diag4a" 2>/dev/null; then FAIL=$((FAIL+1)); echo 'FAIL: P0-4a its preserve.json was copied to diagnostics (treated as genuine)';
else PASS=$((PASS+1)); echo 'PASS: P0-4a no diagnostics copy of the evil dir'; fi
ok_str 'P0-4a refusal warning printed' "$MSGLOG" 'Refusing to remove non-preserve dir'
command rm -rf -- /tmp/A-Box-preserve.evil
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''

echo '=== P0-4b: restore refuses an arbitrary ABOX_PRESERVE_DIR (REG-08 owner gate) ==='
# Pre-REG-08 this section expected the restore to succeed and only
# the cleanup tail to refuse the victim dir. REG-08 (20261203)
# moved the refusal to the restore entry: foreign preserve state is
# not merged at all. The victim-survival assertions are unchanged;
# rc/install expectations follow the new, stricter semantics.
mkdir -p /tmp/victim-dir; printf 'VICTIM' > /tmp/victim-dir/marker.txt
mkdir -p "$T/diag4b"
printf '%s' '[{"tag":"trojan-landing","protocol":"trojan","port":8443}]' > "$T/preserve4b.json"
ABOX_PRESERVE_STANDALONE=1
ABOX_PRESERVE_FILE="$T/preserve4b.json"
ABOX_PRESERVE_DIR=/tmp/victim-dir
ABOX_PRESERVE_TOKEN=''
ABOX_PRESERVE_DIAG_DIR="$T/diag4b"
printf '%s' '{"inbounds":[]}' > "$T/cfg4b.json"
: > "$SPY"; : > "$MSGLOG"
ALLOWPORT_FAIL=''; SAVE_FW_RC=0
standalone_preserve_restore xray "$T/cfg4b.json" > "$T/p04b.out" 2>&1; _rc=$?
ok_rc 'P0-4b restore rc is 1 (foreign preserve state refused)' 1 "$_rc"
ok_str 'P0-4b refusal names the owner stage' "$MSGLOG" 'tprintf:dp_preserve_fail owner'
if jq -e '.inbounds | map(.tag) | index("trojan-landing") == null' "$T/cfg4b.json" >/dev/null 2>&1; then
    PASS=$((PASS+1)); echo 'PASS: P0-4b foreign inbound was not installed'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P0-4b restore installed the foreign inbound'
fi
ok_not_str 'P0-4b no firewall opening for the refused restore' "$SPY" 'ALLOWPORT:'
if [[ -e /tmp/victim-dir ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4b victim dir survived';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4b victim dir was deleted'; fi
if [[ -e "$T/preserve4b.json" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4b preserve file survived (not the genuine pair)';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4b preserve file was deleted'; fi
command rm -rf -- /tmp/victim-dir
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''; ABOX_PRESERVE_STANDALONE=0

echo '=== P0-5: firewall failure stops the loop and reports the recovery obligation ==='
mkdir -p "$T/diag5"
ABOX_PRESERVE_STANDALONE=1
_b5a_genuine '[{"tag":"trojan-landing","protocol":"trojan","port":8443},{"tag":"socks5-landing","protocol":"socks","port":1080,"settings":{}},{"tag":"trojan-landing-2","protocol":"trojan","port":9443}]'
ABOX_PRESERVE_DIAG_DIR="$T/diag5"
ALLOWPORT_FAIL='tcp:8443'; SAVE_FW_RC=0
: > "$SPY"; : > "$MSGLOG"
printf '%s' '{"inbounds":[]}' > "$T/cfg5.json"
standalone_preserve_restore xray "$T/cfg5.json" > "$T/p05.out" 2>&1; _rc=$?
ok_rc 'P0-5 restore rc is 1 (firewall failure)' 1 "$_rc"
ok_str 'P0-5 first allowPort (1080, sorted first) was attempted' "$SPY" 'ALLOWPORT:tcp/1080'
ok_str 'P0-5 failing allowPort (8443) was attempted' "$SPY" 'ALLOWPORT:tcp/8443'
ok_not_str 'P0-5 loop stopped: 9443 was never attempted after the failure' "$SPY" 'ALLOWPORT:tcp/9443'
ok_not_str 'P0-5 save_firewall_rules was skipped after the failure' "$SPY" 'SAVE-FW'
ok_str 'P0-5 recovery obligation names the opened port' "$MSGLOG" 'tprintf:dp_preserve_fw_undo tcp/1080'
_n5=$(jq '.inbounds | length' "$T/cfg5.json" 2>/dev/null || echo '?')
ok_rc 'P0-5 config was rolled back (0 inbounds)' 0 "$_n5"
_fw_calls=$(grep -c '^ALLOWPORT:' "$SPY")
ok_rc 'P0-5 exactly two firewall calls (1080 ok, 8443 failed, 9443 never tried)' 2 "$_fw_calls"
# The failure must be the firewall path, not an owner-gate refusal
# (which also returns rc 1 with an untouched config).
ok_not_str 'P0-5 failure is not an owner-gate refusal' "$MSGLOG" 'tprintf:dp_preserve_fail owner'
_b5a_reap
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''; ABOX_PRESERVE_STANDALONE=0; ALLOWPORT_FAIL=''
# P0-5c: all allowances succeed but save_firewall_rules fails -> same obligation.
ABOX_PRESERVE_STANDALONE=1
_b5a_genuine '[{"tag":"trojan-landing","protocol":"trojan","port":8443},{"tag":"socks5-landing","protocol":"socks","port":1080,"settings":{}}]'
ALLOWPORT_FAIL=''; SAVE_FW_RC=1
: > "$SPY"; : > "$MSGLOG"
printf '%s' '{"inbounds":[]}' > "$T/cfg5c.json"
standalone_preserve_restore xray "$T/cfg5c.json" > "$T/p05c.out" 2>&1; _rc=$?
ok_rc 'P0-5c restore rc is 1 (save failure)' 1 "$_rc"
ok_str 'P0-5c save was attempted' "$SPY" 'SAVE-FW'
ok_str 'P0-5c recovery obligation names both opened ports' "$MSGLOG" 'tprintf:dp_preserve_fw_undo tcp/1080 tcp/8443'
_n5c=$(jq '.inbounds | length' "$T/cfg5c.json" 2>/dev/null || echo '?')
ok_rc 'P0-5c config was rolled back (0 inbounds)' 0 "$_n5c"
ok_not_str 'P0-5c failure is not an owner-gate refusal' "$MSGLOG" 'tprintf:dp_preserve_fail owner'
_b5a_reap
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''; ABOX_PRESERVE_STANDALONE=0; SAVE_FW_RC=0

echo '=== P0-6: firewall_snapshot_is_abox_managed rejects malformed / non-owned ==='
FW_SAFE_RC=0
printf '%s\n' 'COMMIT' '*filter' ':INPUT ACCEPT [0:0]' '-A INPUT -m comment --comment "A-Box-443-tcp" -j ACCEPT' 'COMMIT' > "$T/snapA.txt"
firewall_snapshot_is_abox_managed "$T/snapA.txt" > "$T/p06a.out" 2>&1; _rc=$?
ok_rc 'P0-6a COMMIT-before-*filter rejected (rc 1)' 1 "$_rc"
printf '%s\n' '*filter' ':INPUT ACCEPT [0:0]' '-A INPUT -m comment --comment "A-Box-maintenance-note" -j ACCEPT' 'COMMIT' > "$T/snapB.txt"
firewall_snapshot_is_abox_managed "$T/snapB.txt" > "$T/p06b.out" 2>&1; _rc=$?
ok_rc 'P0-6b admin A-Box-maintenance-note rejected (rc 1)' 1 "$_rc"
printf '%s\n' '*filter' ':INPUT ACCEPT [0:0]' '-A INPUT -m comment --comment "A-Box-443-tcp" -j ACCEPT' 'COMMIT' > "$T/snapC.txt"
firewall_snapshot_is_abox_managed "$T/snapC.txt" > "$T/p06c.out" 2>&1; _rc=$?
ok_rc 'P0-6c valid control accepted (rc 0)' 0 "$_rc"
printf '%s\n' '*filter' ':INPUT ACCEPT [0:0]' '-A INPUT -j DROP' 'COMMIT' > "$T/snapD.txt"
firewall_snapshot_is_abox_managed "$T/snapD.txt" > "$T/p06d.out" 2>&1; _rc=$?
ok_rc 'P0-6d uncommented foreign rule rejected (rc 1)' 1 "$_rc"
printf '%s\n' '*filter' ':INPUT ACCEPT [0:0]' '-A INPUT -m comment --comment "A-Box-443-tcp" -j ACCEPT' > "$T/snapE.txt"
firewall_snapshot_is_abox_managed "$T/snapE.txt" > "$T/p06e.out" 2>&1; _rc=$?
ok_rc 'P0-6e un-COMMITted table rejected (rc 1)' 1 "$_rc"
printf '%s\n' '-A INPUT -m comment --comment "A-Box-443-tcp" -j ACCEPT' '*filter' ':INPUT ACCEPT [0:0]' 'COMMIT' > "$T/snapF.txt"
firewall_snapshot_is_abox_managed "$T/snapF.txt" > "$T/p06f.out" 2>&1; _rc=$?
ok_rc 'P0-6f rule before any *table rejected (rc 1)' 1 "$_rc"
printf '%s\n' '*filter' ':INPUT ACCEPT [0:0]' '-A INPUT -m comment --comment "A-Box-8443-tcp-WL" -j ACCEPT' '-A INPUT -m comment --comment "A-Box-HY2-HOP" -j ACCEPT' 'COMMIT' > "$T/snapG.txt"
firewall_snapshot_is_abox_managed "$T/snapG.txt" > "$T/p06g.out" 2>&1; _rc=$?
ok_rc 'P0-6g WL and HY2-HOP owned comments accepted (rc 0)' 0 "$_rc"
# M3-P0-6 (GPT arbitration, 20261130): a valid tag followed by extra
# words inside the quotes must NOT pass -- the loose `"?([ \t\r]|$)`
# tail let the space after the tag satisfy the terminator.
printf '%s\n' '*filter' ':INPUT ACCEPT [0:0]' '-A INPUT -m comment --comment "A-Box-443-tcp maintenance note" -j ACCEPT' 'COMMIT' > "$T/snapH.txt"
firewall_snapshot_is_abox_managed "$T/snapH.txt" > "$T/p06h.out" 2>&1; _rc=$?
ok_rc 'P0-6h "A-Box-443-tcp maintenance note" rejected (rc 1)' 1 "$_rc"

echo '=== P1-5b: a no-file restore clears the drop ports ==='
ABOX_PRESERVE_STANDALONE=1
ABOX_PRESERVE_DROP_PORTS='tcp:8443'
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''
printf '%s' '{"inbounds":[]}' > "$T/cfg15b.json"
standalone_preserve_restore sing-box "$T/cfg15b.json" > "$T/p15b.out" 2>&1; _rc=$?
ok_rc 'P1-5b no-file restore rc 0' 0 "$_rc"
if [[ -z "${ABOX_PRESERVE_DROP_PORTS:-}" ]]; then PASS=$((PASS+1)); echo 'PASS: P1-5b drop ports cleared on the no-file path';
else FAIL=$((FAIL+1)); echo "FAIL: P1-5b drop ports leaked into the next deploy: [${ABOX_PRESERVE_DROP_PORTS:-}]"; fi
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_DROP_PORTS=''

echo '=== P0-4b: a refused file pair must not delete the genuine dir ==='
ABOX_PRESERVE_STANDALONE=1
P04D=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
printf 'FOREIGN-CONTENT' > "$P04D/foreign-planted.txt"
# REG-08: the dir needs this run's ownership proof or the restore
# refuses at the owner gate and never reaches the tail under test.
P04TOK="p04-token-$$-$RANDOM"
printf '%s' "$P04TOK" > "$P04D/.abox-preserve-owner"; chmod 600 "$P04D/.abox-preserve-owner"
ABOX_PRESERVE_TOKEN="$P04TOK"
# Valid snapshot, but OUTSIDE the genuine dir: the file/dir pair is
# mismatched, so the tail must refuse the file AND keep the dir.
printf '%s' '[{"tag":"trojan-landing","protocol":"trojan","listen":"0:0:0:0:0:0:0:1","port":8443}]' > "$T/preserve04.json"
ABOX_PRESERVE_FILE="$T/preserve04.json"
ABOX_PRESERVE_DIR="$P04D"
printf '%s' '{"inbounds":[{"tag":"existing","protocol":"trojan","listen":"::1","port":8443}]}' > "$T/cfg04.json"
: > "$MSGLOG"
standalone_preserve_restore xray "$T/cfg04.json" > "$T/p04b.out" 2>&1; _rc=$?
ok_rc 'P0-4b restore rc (success path, rc 0)' 0 "$_rc"
# The merge must actually have run (conflict skip), not been
# refused at the owner gate with the dir merely left alone.
ok_str 'P0-4b merge ran: conflict skip reported' "$MSGLOG" 'tprintf:dp_preserve_conflict trojan-landing'
ok_str 'P0-4b the file refusal was reported' "$MSGLOG" 'Refusing to remove non-preserve snapshot file'
if [[ -f "$P04D/foreign-planted.txt" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4b foreign file inside the genuine dir survived';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4b foreign file was deleted as a side effect of the dir removal'; fi
if [[ -d "$P04D" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4b genuine dir survived the refused pair';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4b genuine dir was removed after the file refusal'; fi
# P1-9 (restore tail): a retained path keeps its handle for retry.
if [[ "${ABOX_PRESERVE_DIR:-}" == "$P04D" ]]; then PASS=$((PASS+1)); echo 'PASS: P1-9b dir variable retained for retry';
else FAIL=$((FAIL+1)); echo "FAIL: P1-9b dir variable was cleared (forgotten): [${ABOX_PRESERVE_DIR:-}]"; fi
if [[ "${ABOX_PRESERVE_FILE:-}" == "$T/preserve04.json" ]]; then PASS=$((PASS+1)); echo 'PASS: P1-9b file variable retained for retry';
else FAIL=$((FAIL+1)); echo "FAIL: P1-9b file variable was cleared (forgotten): [${ABOX_PRESERVE_FILE:-}]"; fi
command rm -rf -- "$P04D"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''

echo '=== P1-9c: snapshot returns 1 when the leading cleanup fails ==='
ABOX_PRESERVE_STANDALONE=1
mkdir -p /tmp/A-Box-preserve.evil9
printf 'EVIL-CONTENT' > /tmp/A-Box-preserve.evil9/preserve.json
ABOX_PRESERVE_DIR=/tmp/A-Box-preserve.evil9
ABOX_PRESERVE_FILE=/tmp/A-Box-preserve.evil9/preserve.json
printf '%s' '{"inbounds":[{"tag":"trojan-landing","type":"trojan","listen_port":8443}]}' > "$T/cfg19c.json"
: > "$MSGLOG"
standalone_preserve_snapshot sing-box "$T/cfg19c.json" > "$T/p19c.out" 2>&1; _rc=$?
ok_rc 'P1-9c snapshot rc is 1 (leading cleanup refused)' 1 "$_rc"
if [[ -e /tmp/A-Box-preserve.evil9 ]]; then PASS=$((PASS+1)); echo 'PASS: P1-9c refused dir survived (not orphaned)';
else FAIL=$((FAIL+1)); echo 'FAIL: P1-9c refused dir was deleted'; fi
if [[ "${ABOX_PRESERVE_DIR:-}" == /tmp/A-Box-preserve.evil9 ]]; then PASS=$((PASS+1)); echo 'PASS: P1-9c dir reference kept for retry';
else FAIL=$((FAIL+1)); echo "FAIL: P1-9c dir reference was overwritten (orphaned): [${ABOX_PRESERVE_DIR:-}]"; fi
command rm -rf -- /tmp/A-Box-preserve.evil9
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''

echo '=== P0-4c (RES-LEG1 follow-up): metadata similarity is not proof this operation created the dir ==='
# A lookalike dir (right mktemp name, root-owned, mode 0700) planted
# by another process passes _preserve_dir_is_genuine, so the old
# cleanup deleted it. The fix requires an ownership marker planted
# by the snapshot (a random token only this operation knows, mode
# 0600 root:root) matching ABOX_PRESERVE_TOKEN.
P4C1=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
printf 'LOOKALIKE' > "$P4C1/preserve.json"
mkdir -p "$T/diag4c1"
ABOX_PRESERVE_DIR="$P4C1"; ABOX_PRESERVE_FILE="$P4C1/preserve.json"; ABOX_PRESERVE_TOKEN=''
ABOX_PRESERVE_DIAG_DIR="$T/diag4c1"
: > "$MSGLOG"
standalone_preserve_cleanup > "$T/p04c1.out" 2>&1; _rc=$?
ok_rc 'P0-4c1 cleanup rc is 1 (genuine-pattern dir without a token is refused)' 1 "$_rc"
if [[ -d "$P4C1" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c1 lookalike dir survived';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c1 lookalike dir was deleted'; fi
if grep -rq 'LOOKALIKE' "$T/diag4c1" 2>/dev/null; then FAIL=$((FAIL+1)); echo 'FAIL: P0-4c1 its preserve.json was copied to diagnostics (treated as owned)';
else PASS=$((PASS+1)); echo 'PASS: P0-4c1 no diagnostics copy of the lookalike dir'; fi
ok_str 'P0-4c1 refusal warning printed' "$MSGLOG" 'Refusing to remove non-preserve dir'
command rm -rf -- "$P4C1"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''
# (c2) a forged marker with the WRONG token is refused too.
P4C2=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
printf 'FORGED' > "$P4C2/preserve.json"
printf '%s' "forged-token-$$-$RANDOM" > "$P4C2/.abox-preserve-owner"; chmod 600 "$P4C2/.abox-preserve-owner"
mkdir -p "$T/diag4c2"
ABOX_PRESERVE_DIR="$P4C2"; ABOX_PRESERVE_FILE="$P4C2/preserve.json"
ABOX_PRESERVE_TOKEN="real-token-$$-$RANDOM"
ABOX_PRESERVE_DIAG_DIR="$T/diag4c2"
: > "$MSGLOG"
standalone_preserve_cleanup > "$T/p04c2.out" 2>&1; _rc=$?
ok_rc 'P0-4c2 cleanup rc is 1 (forged wrong-token marker is refused)' 1 "$_rc"
if [[ -d "$P4C2" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c2 forged-marker dir survived';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c2 forged-marker dir was deleted'; fi
ok_str 'P0-4c2 refusal warning printed' "$MSGLOG" 'Refusing to remove non-preserve dir'
command rm -rf -- "$P4C2"
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''
# (c3) control: a dir WITH the matching token is still deleted.
P4C3=$(mktemp -d /tmp/A-Box-preserve.XXXXXX)
printf 'OWNED' > "$P4C3/preserve.json"
P4C3TOK="p4c3-token-$$-$RANDOM"
printf '%s' "$P4C3TOK" > "$P4C3/.abox-preserve-owner"; chmod 600 "$P4C3/.abox-preserve-owner"
mkdir -p "$T/diag4c3"
ABOX_PRESERVE_DIR="$P4C3"; ABOX_PRESERVE_FILE="$P4C3/preserve.json"; ABOX_PRESERVE_TOKEN="$P4C3TOK"
ABOX_PRESERVE_DIAG_DIR="$T/diag4c3"
: > "$MSGLOG"
standalone_preserve_cleanup > "$T/p04c3.out" 2>&1; _rc=$?
ok_rc 'P0-4c3 control: owned dir cleanup rc is 0' 0 "$_rc"
if [[ ! -e "$P4C3" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c3 control: owned dir removed';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c3 control: owned dir still on disk'; command rm -rf -- "$P4C3"; fi
if [[ -n "${ABOX_PRESERVE_DIAG_SAVED:-}" && -f "${ABOX_PRESERVE_DIAG_SAVED:-}" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c3 control: diagnostics copy still made for an owned dir';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c3 control: no diagnostics copy for the owned dir'; fi
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''
# (c4) the REAL snapshot plants the marker: a fresh snapshot must
# set the token, write a mode-600 marker with the same content,
# and its dir must then clean up normally.
ABOX_PRESERVE_STANDALONE=1
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''
ABOX_PRESERVE_DIAG_DIR="$T/diag4c4"; mkdir -p "$T/diag4c4"
printf '%s' '{"inbounds":[{"tag":"trojan-landing","protocol":"trojan","port":8443}]}' > "$T/cfg4c4.json"
: > "$MSGLOG"
standalone_preserve_snapshot xray "$T/cfg4c4.json" > "$T/p04c4.out" 2>&1; _rc=$?
ok_rc 'P0-4c4 snapshot rc is 0' 0 "$_rc"
if [[ -n "${ABOX_PRESERVE_TOKEN:-}" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c4 snapshot set a token';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c4 snapshot set no token'; fi
if [[ -f "${ABOX_PRESERVE_DIR:-}/.abox-preserve-owner" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c4 snapshot planted the ownership marker';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c4 no ownership marker in the snapshot dir'; fi
if [[ "$(stat -c %a "${ABOX_PRESERVE_DIR:-}/.abox-preserve-owner" 2>/dev/null || echo '?')" == 600 ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c4 marker is mode 600';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c4 marker mode is not 600'; fi
if [[ "$(cat "${ABOX_PRESERVE_DIR:-}/.abox-preserve-owner" 2>/dev/null || echo '?')" == "${ABOX_PRESERVE_TOKEN:-}" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c4 marker content equals the recorded token';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c4 marker content does not match the token'; fi
P4C4D="${ABOX_PRESERVE_DIR:-}"
standalone_preserve_cleanup > "$T/p04c4b.out" 2>&1; _rc=$?
ok_rc 'P0-4c4b snapshot dir cleanup rc is 0' 0 "$_rc"
if [[ -n "$P4C4D" && ! -e "$P4C4D" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c4b snapshot dir removed by cleanup';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-4c4b snapshot dir still on disk'; [[ -n "$P4C4D" ]] && command rm -rf -- "$P4C4D"; fi
if [[ -z "${ABOX_PRESERVE_TOKEN:-}" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-4c4b token cleared together with the dir';
else FAIL=$((FAIL+1)); echo "FAIL: P0-4c4b token leaked after cleanup: [${ABOX_PRESERVE_TOKEN:-}]"; fi
ABOX_PRESERVE_FILE=''; ABOX_PRESERVE_DIR=''; ABOX_PRESERVE_TOKEN=''; ABOX_PRESERVE_STANDALONE=0

echo '=== i18n: the two new keys resolve in the real tables ==='
fx_extract_i18n "$T/i18n.sh"
(
    # shellcheck disable=SC1091
    source "$T/i18n.sh"
    ABOX_LANG=en
    _e1=$(tr_msg dp_ports_ss_fail)
    _e2=$(tprintf dp_preserve_fw_undo "tcp/1080")
    ABOX_LANG=zh
    _z1=$(tr_msg dp_ports_ss_fail)
    _z2=$(tprintf dp_preserve_fw_undo "tcp/1080")
    [[ -n "$_e1" && "$_e1" != 'dp_ports_ss_fail' ]] && [[ "$_e2" == *'tcp/1080'* ]] && [[ -n "$_z1" && "$_z1" != 'dp_ports_ss_fail' ]] && [[ "$_z2" == *'tcp/1080'* ]]
) && { PASS=$((PASS+1)); echo 'PASS: i18n new keys resolve in en and zh'; } || { FAIL=$((FAIL+1)); echo 'FAIL: i18n new keys do not resolve'; }

echo "RESULT: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]]
