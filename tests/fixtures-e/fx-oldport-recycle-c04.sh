#!/usr/bin/env bash
# C04 (CONF-04): every menu-18 standalone deployer that replaces an
# existing inbound on a new port must recycle the OLD port's firewall
# rules on the commit-success path (after save_firewall_rules), guarded
# by old_port != port. Two deployers already did (sing-box SOCKS5, Xray
# Trojan); six leaked the old port. Also exercises the real
# _recycle_port_rules_if_unused: shared port / corrupt config / missing
# config with unconfirmed service must keep the rules (fail closed).
# Fixture-first: the six deployer assertions FAIL on unmodified b27652a.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)" || exit 1
[[ -n "$TMP" && -d "$TMP" ]] || exit 1
trap 'rm -rf -- "$TMP"' EXIT
failures=0

# $1=func $2=old-port field regex $3=label
check_deployer() {
    local f="$1" field="$2" label="$3" cap save rec guard ens fi_line
    fx_extract_func "$INSTALL_SH" "$f" "$TMP/fn.sh" || { fx_fail "$label: extract $f"; failures=$((failures + 1)); return; }
    cap=$(grep -nE "old_port=.*$field" "$TMP/fn.sh" | head -1 | cut -d: -f1)
    save=$(grep -nF 'save_firewall_rules ||' "$TMP/fn.sh" | head -1 | cut -d: -f1)
    rec=$(grep -nF '_recycle_port_rules_if_unused "$old_port"' "$TMP/fn.sh" | head -1 | cut -d: -f1)
    guard=$(grep -nF '"$old_port" != "$port"' "$TMP/fn.sh" | head -1 | cut -d: -f1)
    ens=$(grep -nF 'ensure_service_running_soft' "$TMP/fn.sh" | head -1 | cut -d: -f1)
    fi_line=''
    [[ -n "$rec" ]] && fi_line=$(sed -n "$((rec + 1))p" "$TMP/fn.sh")
    # GPT-D: the guard must be the line directly above the recycle
    # call with `fi` directly below (recycle inside the guard, not
    # merely present somewhere), and recycle runs after ensure.
    if [[ -n "$cap" && -n "$save" && -n "$rec" && -n "$guard" && -n "$ens" && "$cap" -lt "$save" && "$save" -lt "$ens" && "$ens" -lt "$rec" && "$guard" -eq $((rec - 1)) && "$fi_line" == '    fi' ]]; then
        fx_pass "$label: cap@$cap<save@$save<ensure@$ens<recycle@$rec inside old!=port guard"
    else
        fx_fail "$label: cap=$cap save=$save ensure=$ens recycle=$rec guard=$guard fi=[$fi_line] (want cap<save<ensure<recycle, guard=recycle-1, fi after)"
        failures=$((failures + 1))
    fi
}

# Models (already correct before the fix -- must stay green).
check_deployer deploy_singbox_socks5_landing 'listen_port' 'model sb-socks5'
check_deployer deploy_xray_trojan_landing '\.port' 'model xray-trojan'
# The six CONF-04 deployers.
check_deployer deploy_singbox_trojan_landing 'listen_port' 'sb-trojan'
check_deployer deploy_singbox_tuic 'listen_port' 'sb-tuic'
check_deployer deploy_singbox_snell 'listen_port' 'sb-snell'
check_deployer deploy_singbox_anytls 'listen_port' 'sb-anytls'
check_deployer deploy_singbox_shadowtls 'listen_port' 'sb-shadowtls'
check_deployer deploy_socks5_landing '\.port' 'xray-socks5'

# --- Behavioral: real _recycle_port_rules_if_unused, stubbed edges ---
fx_extract_func "$INSTALL_SH" _recycle_port_rules_if_unused "$TMP/recycle.sh" || exit 1
fx_extract_func "$INSTALL_SH" jsonc_strip_comments "$TMP/strip.sh" || exit 1
LOG="$TMP/remove.log"
remove_abox_native_firewall_rule() { printf '%s %s\n' "$1" "$2" >> "$LOG"; }
save_firewall_rules() { return 0; }
_singbox_confirmed_stopped() { [[ "${SB_STOPPED:-1}" == '1' ]]; }
_hysteria_listens_on_port() { return 1; }
# shellcheck disable=SC1091
source "$TMP/strip.sh"
# shellcheck disable=SC1091
source "$TMP/recycle.sh"

expect_remove() { # $1=label $2=want(yes/no)
    if [[ "$2" == 'yes' ]]; then
        if grep -qx '24443 tcp' "$LOG" && grep -qx '24443 udp' "$LOG"; then
            fx_pass "$1: old port tcp+udp removed"
        else
            fx_fail "$1: expected tcp+udp removal, log: $(cat "$LOG" 2>/dev/null | tr '\n' ';')"
            failures=$((failures + 1))
        fi
    else
        if [[ ! -s "$LOG" ]]; then
            fx_pass "$1: rules kept"
        else
            fx_fail "$1: expected no removal, log: $(cat "$LOG" | tr '\n' ';')"
            failures=$((failures + 1))
        fi
    fi
    : > "$LOG"
}

# New config no longer uses 24443 -> recycle.
printf '%s' '{"inbounds":[{"type":"tuic","tag":"tuic-in","listen_port":24444}]}' > "$TMP/sb.json"
_recycle_port_rules_if_unused 24443 "$TMP/sb.json"
expect_remove 'free old port' yes
# Shared: another inbound still on 24443 -> keep.
printf '%s' '{"inbounds":[{"type":"tuic","tag":"tuic-in","listen_port":24444},{"type":"trojan","tag":"trojan-landing","listen_port":24443}]}' > "$TMP/sb.json"
_recycle_port_rules_if_unused 24443 "$TMP/sb.json"
expect_remove 'shared old port' no
# Corrupt config -> fail closed, keep.
printf '%s' '{"inbounds":[broken' > "$TMP/sb.json"
_recycle_port_rules_if_unused 24443 "$TMP/sb.json"
expect_remove 'corrupt config' no
# Missing config + service confirmed stopped -> recycle.
SB_STOPPED=1 _recycle_port_rules_if_unused 24443 "$TMP/absent.json"
expect_remove 'missing cfg, stopped' yes
# Missing config + service not confirmed stopped -> keep.
SB_STOPPED=0 _recycle_port_rules_if_unused 24443 "$TMP/absent.json"
expect_remove 'missing cfg, running/unknown' no

if (( failures == 0 )); then printf 'ALL PASS\n'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
