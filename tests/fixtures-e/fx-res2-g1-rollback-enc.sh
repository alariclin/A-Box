#!/usr/bin/env bash
# Group 1 (F-S1-02 observation 1, LIM-FS102-1): a failed RE-enable rolls
# the firewall back and deletes the still-live ENC rules.
#
# Mechanism (baseline src/07-core-deploy.sh _vless_enc_rollback_enable):
# rollback unconditionally calls remove_abox_native_firewall_rule for
# every port in $@. On a re-enable the snapshot it restores ALREADY
# contains the ENC inbounds (the pre-attempt config served ENC), so
# after the rollback the config still has vision-enc/xhttp-enc, xray
# still listens, VLESS_ENC stays '1' -- but the rules for 24139/20414
# are gone and ENC is unreachable from outside until the next
# successful enable. The fix: rollback must only remove a rule for a
# port whose ENC inbound is NOT in the restored config (i.e. a rule
# this attempt created); a port still served by the restored config
# keeps its rule.
#
# Method: drive the REAL _vless_enc_rollback_enable extracted from the
# built install.sh, with a recording remove_abox_native_firewall_rule
# stub and a real _vless_enc_restore_bak. FAILS on unfixed code
# (scenarios A and D remove pre-existing rules).
# Run: bash fx-res2-g1-rollback-enc.sh (via fx-run-all.sh).
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/res2-g1.XXXXXX)"; chmod 755 "$T"
trap 'command rm -rf -- "$T"' EXIT
export ABOX_ENV="$T/.env"
export XRAY_SLOT_CFG="$T/config.json"
VLESS_ENC_PORT='24139'; VLESS_ENC_XHTTP_PORT='20414'
export VLESS_ENC_PORT VLESS_ENC_XHTTP_PORT

for _fn in _vless_enc_rollback_enable _vless_enc_restore_bak jsonc_strip_comments; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done

msg() { printf '%s\n' "$*" >> "$T/msg.log"; }
tprintf() { printf '%s' "$*"; }
tr_msg() { printf '%s' "$1"; }
restart_service_soft() { return 0; }
env_set_value() { # minimal file-backed stub: $1=key $2=value
    local _k="$1" _v="$2" _f="${ABOX_ENV:-/etc/ddr/.env}"
    [[ -f "$_f" ]] || : > "$_f"
    grep -v "^${_k}=" "$_f" > "$_f.tmp" 2>/dev/null || true
    mv -- "$_f.tmp" "$_f"
    printf "%s='%s'\n" "$_k" "$_v" >> "$_f"
    return 0
}
remove_abox_native_firewall_rule() { # recording stub: $1=port $2=proto
    printf '%s/%s\n' "$1" "$2" >> "$T/removed.log"
    return 0
}

_pass=0; _fail=0
check() { # check <name> <test...>
    local _name="$1"; shift
    if "$@" >/dev/null 2>&1; then _pass=$(( _pass + 1 )); printf 'PASS: %s\n' "$_name";
    else _fail=$(( _fail + 1 )); printf 'FAIL: %s\n' "$_name"; fi
}

write_env() {
    printf "VLESS_ENC='%s'\nVLESS_ENC_PORT='24139'\nVLESS_ENC_XHTTP_PORT='20414'\n" "$1" > "$ABOX_ENV"
}
write_cfg() { printf '%s\n' "$1" > "$XRAY_SLOT_CFG"; }
CFG_ENC_BOTH='{"inbounds": [{"tag": "vision-enc", "protocol": "vless", "port": 24139}, {"tag": "xhttp-enc", "protocol": "vless", "port": 20414}]}'
CFG_ENC_VISION='{"inbounds": [{"tag": "vision-enc", "protocol": "vless", "port": 24139}]}'
CFG_NO_ENC='{"inbounds": []}'

# --- A: re-enable failure, vision-only. Restored config still serves
# vision-enc on 24139: the 24139 rule must survive the rollback.
write_env '1'; VLESS_ENC='1'
write_cfg "$CFG_ENC_VISION"
cp -- "$XRAY_SLOT_CFG" "$T/snap-A"
: > "$T/removed.log"
_vless_enc_rollback_enable "$T/snap-A" 24139
check "A: re-enable rollback keeps the still-live 24139 rule" test ! -s "$T/removed.log"
check "A: re-enable rollback keeps VLESS_ENC=1" test "$VLESS_ENC" = '1'
check "A: re-enable rollback keeps vision-enc in config" grep -q vision-enc "$XRAY_SLOT_CFG"

# --- B: first-enable failure. Restored config has no ENC inbound:
# the rule this attempt created MUST be removed.
write_env '1'; VLESS_ENC='1'
write_cfg "$CFG_ENC_VISION"          # live config as the attempt left it
printf '%s\n' "$CFG_NO_ENC" > "$T/snap-B"
: > "$T/removed.log"
_vless_enc_rollback_enable "$T/snap-B" 24139
check "B: first-enable rollback removes the rule this attempt created" grep -qx '24139/tcp' "$T/removed.log"
check "B: first-enable rollback clears VLESS_ENC to 0" test "$VLESS_ENC" = '0'
check "B: first-enable rollback restores a config without ENC" sh -c '! grep -q vision-enc "$0"' "$XRAY_SLOT_CFG"

# --- C: re-enable with a rotated port. Restored config serves
# vision-enc on 24139, but the attempt opened 24444: only the new
# port's rule may be removed.
write_env '1'; VLESS_ENC='1'
write_cfg "$CFG_ENC_VISION"
cp -- "$XRAY_SLOT_CFG" "$T/snap-C"
: > "$T/removed.log"
_vless_enc_rollback_enable "$T/snap-C" 24444
check "C: rotated-port rollback removes the new port rule" grep -qx '24444/tcp' "$T/removed.log"
check "C: rotated-port rollback keeps the old 24139 rule" sh -c '! grep -q "^24139/tcp$" "$0"' "$T/removed.log"

# --- D: re-enable failure, both legs. Neither pre-existing rule
# may be removed (the S1 observation: 24139 AND 20414 vanished).
write_env '1'; VLESS_ENC='1'
write_cfg "$CFG_ENC_BOTH"
cp -- "$XRAY_SLOT_CFG" "$T/snap-D"
: > "$T/removed.log"
_vless_enc_rollback_enable "$T/snap-D" 24139 20414
check "D: both-leg re-enable rollback keeps both still-live rules" test ! -s "$T/removed.log"
check "D: both-leg re-enable rollback keeps VLESS_ENC=1" test "$VLESS_ENC" = '1'

printf 'G1: %s passed, %s failed\n' "$_pass" "$_fail"
(( _fail == 0 ))
