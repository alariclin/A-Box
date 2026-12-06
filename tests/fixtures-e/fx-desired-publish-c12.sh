#!/usr/bin/env bash
# C12 (CONF-12): _xrc_publish_desired_config must also run best-effort
# after a successful Xray config commit (.env sync done), not only on
# inbound removal -- otherwise .xray-desired-config.json stays a stale
# snapshot and auto-recovery degrades to historical backups.
# Fixture-first: all five assertions FAIL on unmodified b27652a.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)" || exit 1
[[ -n "$TMP" && -d "$TMP" ]] || exit 1
trap 'rm -rf -- "$TMP"' EXIT
failures=0

# $1=func $2=anchor that must precede the publish $3=label
check_publish() {
    local f="$1" anchor="$2" label="$3" a p pub_line above
    fx_extract_func "$INSTALL_SH" "$f" "$TMP/fn.sh" || { fx_fail "$label: extract $f"; failures=$((failures + 1)); return; }
    a=$(grep -nF "$anchor" "$TMP/fn.sh" | head -1 | cut -d: -f1)
    p=$(grep -nF '_xrc_publish_desired_config >/dev/null 2>&1 || true' "$TMP/fn.sh" | head -1 | cut -d: -f1)
    pub_line=''
    [[ -n "$p" ]] && pub_line=$(sed -n "${p}p" "$TMP/fn.sh")
    above=''
    [[ -n "$p" && "$p" -gt 5 ]] && above=$(sed -n "$((p - 5)),$((p - 1))p" "$TMP/fn.sh")
    # GPT-D: publish must be a top-level statement on the success
    # path (exactly 4-space indent, no failure-branch opener in the
    # lines above), not merely textually after the anchor.
    if [[ -n "$a" && -n "$p" && "$a" -lt "$p" && "$pub_line" == '    _xrc_publish_desired_config >/dev/null 2>&1 || true' && "$above" != *'|| {'* ]]; then
        fx_pass "$label: best-effort publish@$p after $anchor@$a on success path"
    else
        fx_fail "$label: anchor=$a publish=$p line=[$pub_line] (want anchor<publish, top-level, not in failure branch)"
        failures=$((failures + 1))
    fi
}

check_publish deploy_xray 'write_env xray' 'deploy_xray'
check_publish deploy_xray_trojan_landing 'env_set_trojan_port' 'xray-trojan'
check_publish deploy_socks5_landing 'set_desired_state RUNNING' 'xray-socks5'
check_publish vless_enc_enable "env_set_value VLESS_ENC_XHTTP_PORT" 'vless_enc_enable'
check_publish vless_enc_disable "env_set_value VLESS_ENC '0'" 'vless_enc_disable'

if (( failures == 0 )); then printf 'ALL PASS\n'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
