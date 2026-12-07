#!/usr/bin/env bash
# B6 (finaldef-b6-20261130): temp Argo tunnel domain refresh after restart.
# Extracts the REAL functions from the built install.sh (never a hand
# copy) and runs them against stubbed surroundings (fake systemctl pids,
# fake curl, fake unit logs in the real cloudflared box format, fake
# sing-box config uuid via the stubbed _argo_config_uuid).
#
# Each check asserts the FIXED behaviour, so this fixture FAILS on the
# 6cd3537 baseline (no refresh functions at all -- that absence IS the
# repro for the new P1) and PASSES once the fix lands. Run the repro
# with INSTALL_SH=<6cd3537 install.sh>.
#
# Log format is the real one from S1 (2026-11-30): the domain line is
# timestamped at line start, e.g.
#   2026-11-30T11:02:14Z INF |  https://census-chemical-neo-laboratory.trycloudflare.com  |
# and the domains/uuid/ports replay the S1 baseline deploy verbatim.
#
# Timing note: test G exercises the true 530 retry path once (one unit
# loops the origin probe to its 60s deadline, the other fails fast on
# curl rc 3); total fixture runtime is ~2 min. ABOX_ARGO_CAPTURE_TRIES
# is set to 2 so capture-failure paths cost ~2s instead of 90s.
set -u
source "$(dirname "$0")/fx-lib.sh"

export ABOX_LANG=en
TMP="$(mktemp -d)"
chmod 755 "$TMP"
mkdir -p "$TMP/ddr/standalone-links.d" "$TMP/bin" "$TMP/units"
export ABOX_DIR="$TMP/ddr"
export ARGO_STATE_FILE="$TMP/ddr/.argo-state"
export ABOX_CF_VERSION_FILE="$TMP/ddr/.abox-cloudflared-version"
export ABOX_ARGO_CAPTURE_TRIES=2
export INIT_SYS=systemd
export ARGO_UUID='44b1eebc-ebdc-4f16-a037-43db10e95826'
UUID="$ARGO_UUID"
OLD_VMESS='feet-thanksgiving-stanley-solving.trycloudflare.com'
OLD_VLESS='addressing-ham-retail-strike.trycloudflare.com'
NEW_VMESS='census-chemical-neo-laboratory.trycloudflare.com'
NEW_VLESS='emissions-concerning-golden-streaming.trycloudflare.com'

failures=0
ok()   { printf 'ok: %s\n' "$*"; }
bad()  { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }

# _argo_state_write does `mkdir -p /etc/ddr` (hardcoded); it needs a
# writable /etc. Skip (not fail) where that is impossible.
mkdir -p /etc/ddr 2>/dev/null || { echo 'SKIP: /etc/ddr not writable (non-root); state-write path needs root'; exit 0; }

# ---- fake cloudflared processes: real /proc/<pid> start epochs ----
sleep 600 & SLEEP_VM=$!
sleep 600 & SLEEP_VL=$!
trap 'rm -rf -- "$TMP"; kill $SLEEP_VM $SLEEP_VL 2>/dev/null || true' EXIT
T0_VM=$(stat -c %Y "/proc/$SLEEP_VM")
T0_VL=$(stat -c %Y "/proc/$SLEEP_VL")

# ---- fake curl: reads a curl -K - config on stdin, prints the code ----
cat > "$TMP/bin/curl" <<'EOF_CURL'
#!/usr/bin/env bash
# B6 fake curl: url = "https://<domain><path>" on stdin -> HTTP code
# on stdout, exit 0. Domains in B6_LIVE_DOMAINS answer 101, domains in
# B6_CURL_RC3 exit 3 (probe treats rc 3 as a permanent local error and
# fails fast), everything else answers 530 (dead origin, S1 repro).
cfg=$(cat)
host=$(printf '%s' "$cfg" | sed -n 's/.*https:\/\/\([^/"]*\).*/\1/p' | head -1)
for d in ${B6_CURL_RC3:-}; do [[ "$host" == "$d" ]] && exit 3; done
for d in ${B6_LIVE_DOMAINS:-}; do [[ "$host" == "$d" ]] && { printf '101'; exit 0; }; done
printf '530'
exit 0
EOF_CURL
chmod +x "$TMP/bin/curl"
export PATH="$TMP/bin:$PATH"

ts() { date -u -d "@$1" '+%Y-%m-%dT%H:%M:%SZ'; }
# mklog <file> <old-domain> <old-epoch> <new-domain> <new-epoch>:
# real cloudflared box lines (old run, then new run) + a fresh
# 'Registered tunnel connection' line at the new epoch.
mklog() {
    local f="$1" od="$2" oe="$3" nd="$4" ne="$5"
    {
        printf '%s INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |\n' "$(ts "$oe")"
        printf '%s INF |  https://%s                               |\n' "$(ts "$oe")" "$od"
        printf '%s INF Registered tunnel connection connIndex=0 location=sin01 ip=203.0.113.1\n' "$(ts "$oe")"
        printf '%s INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |\n' "$(ts "$ne")"
        printf '%s INF |  https://%s                               |\n' "$(ts "$ne")" "$nd"
        printf '%s INF Registered tunnel connection connIndex=0 location=sin01 ip=203.0.113.1\n' "$(ts "$ne")"
    } > "$f"
}
# mklog_stale <file> <old-domain> <old-epoch>: only the previous run.
mklog_stale() {
    local f="$1" od="$2" oe="$3"
    {
        printf '%s INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |\n' "$(ts "$oe")"
        printf '%s INF |  https://%s                               |\n' "$(ts "$oe")" "$od"
        printf '%s INF Registered tunnel connection connIndex=0 location=sin01 ip=203.0.113.1\n' "$(ts "$oe")"
    } > "$f"
}
mkstate() { # $1=mode $2=uuid $3=vmess_domain $4=vless_domain
    printf 'mode=%s\nuuid=%s\nvmess_port=44790\nvless_port=35343\nvmess_domain=%s\nvless_domain=%s\n' "$1" "$2" "$3" "$4" > "$ARGO_STATE_FILE"
}

# ---- extract real code from the built install.sh ----
fx_extract_until "$INSTALL_SH" '^CLOUDFLARED_VERSION=' '^_cf_trusted_sha256\(\) {' "$TMP/consts.sh" || exit 1
{
for _f in _cf_state_dir_prepare _cf_state_lock_file \
    _cf_lock_acquire _cf_lock_release _argo_state_get _argo_state_write \
    install_file_atomically path_parent_chain_safe path_is_mountpoint \
    _abox_sync_file _argo_line_fresh argo_capture_domain \
    argo_wait_temp_ready argo_origin_probe argo_unit_active \
    register_standalone_link jsonc_strip_comments argo_links_for; do
    fx_extract_func "$INSTALL_SH" "$_f" "$TMP/fn-$_f.sh" || exit 1
    cat "$TMP/fn-$_f.sh"
done
# New B6 helpers: absent on the 6cd3537 baseline (that absence IS the
# repro); extract opportunistically, never fatal here.
for _f in _argo_unit_start_epoch _argo_build_links _argo_refresh_log_path \
    _argo_refresh_log _argo_refresh_verify_unit _argo_link_domain \
    _argo_refresh_temp_domains_locked argo_refresh_temp_domains; do
    if fx_extract_func "$INSTALL_SH" "$_f" "$TMP/fn-$_f.sh" 2>/dev/null; then
        cat "$TMP/fn-$_f.sh"
    fi
done
} > "$TMP/b6.sh"
fx_extract_i18n "$TMP/i18n.sh" || exit 1
fx_extract_colors "$TMP/colors.sh" || exit 1
# shellcheck disable=SC1091
source "$TMP/colors.sh"
source "$TMP/i18n.sh"
source "$TMP/consts.sh"
source "$TMP/b6.sh"
# shellcheck disable=SC1091
source <(fx_msg_stub)
generate_qr() { return 0; }

# systemctl stub: MainPID answers the fake sleeps' pids; is-active
# answers rc 0 unless B6_UNIT_DOWN names the unit (or 'all').
systemctl() {
    case "$*" in
        *MainPID*argo-vmess*) printf '%s' "$SLEEP_VM" ;;
        *MainPID*argo-vless*) printf '%s' "$SLEEP_VL" ;;
        *is-active*argo-vmess*) [[ "${B6_UNIT_DOWN:-}" != *vmess* && "${B6_UNIT_DOWN:-}" != all ]] ;;
        *is-active*argo-vless*) [[ "${B6_UNIT_DOWN:-}" != *vless* && "${B6_UNIT_DOWN:-}" != all ]] ;;
        *) return 0 ;;
    esac
}
# _argo_config_uuid stub for the integration tests: the live ws config
# uuid is $B6_CFG_UUID (default: the state uuid). The REAL reader is
# tested separately below (path-redirected to a temp config).
_argo_config_uuid() { printf '%s' "${B6_CFG_UUID:-$UUID}"; }
# register_standalone_link refuses a non-root-owned dir; on a non-root
# harness the fixture dir is not root-owned, so use a faithful copy
# (same logic minus the uid-0 gate) there. On root it stays real.
if [[ $EUID -ne 0 ]]; then
    register_standalone_link() {
        local _key="$1" _title="$2"; shift 2
        local _dir="${ABOX_DIR:-/etc/ddr}/standalone-links.d" _tmp
        mkdir -p "$_dir" 2>/dev/null || return 0
        [[ -d "$_dir" && ! -L "$_dir" ]] || return 0
        chmod 700 "$_dir" 2>/dev/null || return 0
        _tmp=$(mktemp "$_dir/.tmp.XXXXXX" 2>/dev/null) || return 0
        { printf '%s\n' "$_title"; printf '%s\n' "$@"; } > "$_tmp" 2>/dev/null || { rm -f -- "$_tmp"; return 0; }
        chmod 600 "$_tmp" 2>/dev/null || true
        mv -f -- "$_tmp" "$_dir/${_key}.link" 2>/dev/null || rm -f -- "$_tmp"
        return 0
    }
fi
export B6_CFG_UUID="$UUID"
export B6_LIVE_DOMAINS=''
export B6_CURL_RC3=''
export B6_UNIT_DOWN=''

# ---- A. presence (repro on the 6cd3537 baseline) ----
[[ $(type -t argo_refresh_temp_domains) == function ]] && ok 'A1 refresh function present' || bad 'A1 argo_refresh_temp_domains missing (baseline repro: no refresh at all)'
grep -Fq 'argo-refresh-temp-domains) prepare_argo_refresh' "$INSTALL_SH" && ok 'A2 refresh CLI dispatch present' || bad 'A2 refresh CLI dispatch missing'
grep -Fq '_b6_drift' "$INSTALL_SH" && ok 'A3 probe drift check present' || bad 'A3 probe drift check missing'
grep -Fq '_ARGO_REFRESH_QUIET=1 bash "$SCRIPT_DIR/A-Box.sh" argo-refresh-temp-domains' "$INSTALL_SH" && ok 'A3b probe refresh call present' || bad 'A3b probe refresh call missing'
[[ $(grep -c 'argo_refresh_temp_domains || true' "$INSTALL_SH") -ge 3 ]] && ok 'A4 upa(2x)+protocol-switch refresh calls present' || bad 'A4 expected >=3 refresh call sites (upa x2 + protocol switch)'
for _k in argo_links_refreshed argo_refresh_deferred; do
    [[ $(grep -cE "^_TR_MSG\['(zh|en|ru|fa|zh-tw|ja):${_k}'\]=" "$INSTALL_SH") -eq 6 ]] && ok "A5 i18n $_k in all 6 languages" || bad "A5 i18n $_k missing a language"
done
grep -Fq "grep -q '^mode=temp\$' \"\$SCRIPT_DIR/.argo-state\"" "$INSTALL_SH" && ok 'A6 probe drift check is temp-mode only' || bad 'A6 probe drift check temp-mode guard missing'
if [[ $(type -t argo_refresh_temp_domains) != function ]]; then
    printf 'REPRO: refresh functions absent on this build; runtime checks cannot run\n' >&2
    printf 'failures=%s\n' "$failures"
    exit 1
fi

# ---- B. anchored capture rejects stale lines, accepts fresh ones ----
mklog "$TMP/ddr/argo-vmess.log" "$OLD_VMESS" $((T0_VM - 120)) "$NEW_VMESS" $((T0_VM + 1))
[[ $(argo_capture_domain "$TMP/ddr/argo-vmess.log" $((T0_VM - 15))) == "$NEW_VMESS" ]] && ok 'B1 capture with process-start anchor returns the NEW domain' || bad 'B1 anchored capture must return the new domain, not the stale old one'
if argo_capture_domain "$TMP/ddr/argo-vmess.log" $((T0_VM + 300)) >/dev/null 2>&1; then bad 'B2 capture with a future anchor must fail'; else ok 'B2 capture with a future anchor fails (no line is that fresh)'; fi
mklog_stale "$TMP/ddr/stale-only.log" "$OLD_VMESS" $(($(date +%s) - 400))
if argo_capture_domain "$TMP/ddr/stale-only.log" >/dev/null 2>&1; then bad 'B3 default-anchor capture must reject a 400s-old line'; else ok 'B3 default-anchor capture rejects a 400s-old line'; fi
mklog_stale "$TMP/ddr/fresh-only.log" "$OLD_VMESS" $(($(date +%s) - 10))
[[ $(argo_capture_domain "$TMP/ddr/fresh-only.log") == "$OLD_VMESS" ]] && ok 'B4 default-anchor capture still accepts a 10s-old line (deploy behaviour unchanged)' || bad 'B4 default-anchor capture must accept a fresh line'

# ---- C. stale logs only -> rc 1, state and links untouched ----
mkstate temp "$UUID" "$OLD_VMESS" "$OLD_VLESS"
mklog_stale "$TMP/ddr/argo-vmess.log" "$OLD_VMESS" $((T0_VM - 120))
mklog_stale "$TMP/ddr/argo-vless.log" "$OLD_VLESS" $((T0_VL - 120))
rm -f -- "$TMP/ddr/standalone-links.d/argo.link" "$TMP/ddr/argo-refresh.log"
_state_before=$(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}')
if argo_refresh_temp_domains >/dev/null 2>&1; then _rc=0; else _rc=$?; fi
[[ $_rc == 1 ]] && ok 'C1 stale-log refresh returns rc 1' || bad "C1 stale-log refresh must return rc 1 (got $_rc)"
[[ $(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}') == "$_state_before" ]] && ok 'C2 stale-log refresh leaves state untouched' || bad 'C2 stale-log refresh must not touch state'
[[ ! -e "$TMP/ddr/standalone-links.d/argo.link" ]] && ok 'C3 stale-log refresh writes no link file' || bad 'C3 stale-log refresh must not write a link file'
grep -q 'FAIL' "$TMP/ddr/argo-refresh.log" 2>/dev/null && ok 'C4 stale-log refresh logs FAIL' || bad 'C4 stale-log refresh must log FAIL'

# ---- D. happy path: restart re-allocates both domains -> state+links updated ----
mkstate temp "$UUID" "$OLD_VMESS" "$OLD_VLESS"
mklog "$TMP/ddr/argo-vmess.log" "$OLD_VMESS" $((T0_VM - 120)) "$NEW_VMESS" $((T0_VM + 1))
mklog "$TMP/ddr/argo-vless.log" "$OLD_VLESS" $((T0_VL - 120)) "$NEW_VLESS" $((T0_VL + 1))
export B6_LIVE_DOMAINS="$NEW_VMESS $NEW_VLESS"
rm -f -- "$TMP/ddr/standalone-links.d/argo.link" "$TMP/ddr/argo-refresh.log"
_built=$(_argo_build_links "$NEW_VMESS" "$NEW_VLESS" "$UUID")
if argo_refresh_temp_domains >/dev/null 2>&1; then ok 'D1 refresh returns rc 0'; else bad 'D1 refresh must return rc 0'; fi
[[ $(_argo_state_get vmess_domain) == "$NEW_VMESS" && $(_argo_state_get vless_domain) == "$NEW_VLESS" ]] && ok 'D2 state now carries the NEW domains' || bad 'D2 state must carry the new domains'
[[ $(sed -n '2p' -- "$TMP/ddr/standalone-links.d/argo.link" 2>/dev/null) == "${_built%%$'\n'*}" && $(sed -n '3p' -- "$TMP/ddr/standalone-links.d/argo.link" 2>/dev/null) == "${_built#*$'\n'}" ]] && ok 'D3 link file lines 2/3 are the new client links' || bad 'D3 link file must carry the new client links'
grep -q "OK uuid=${UUID} vmess=${OLD_VMESS}->${NEW_VMESS} vless=${OLD_VLESS}->${NEW_VLESS}" "$TMP/ddr/argo-refresh.log" 2>/dev/null && ok 'D4 refresh logs the old->new mapping' || bad 'D4 refresh must log the old->new mapping'
# D5: second run is a silent no-op (already current).
_log_lines_before=$(wc -l < "$TMP/ddr/argo-refresh.log")
_state_before=$(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}')
if argo_refresh_temp_domains >/dev/null 2>&1; then ok 'D5 second refresh returns rc 0'; else bad 'D5 second refresh must return rc 0'; fi
[[ $(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}') == "$_state_before" && $(wc -l < "$TMP/ddr/argo-refresh.log") == "$_log_lines_before" ]] && ok 'D5b second refresh is a silent no-op (no state write, no log line)' || bad 'D5b second refresh must not rewrite state or log'

# ---- E. fixed mode is never touched ----
mkstate fixed "$UUID" "$OLD_VMESS" "$OLD_VLESS"
mklog "$TMP/ddr/argo-vmess.log" "$OLD_VMESS" $((T0_VM - 120)) "$NEW_VMESS" $((T0_VM + 1))
mklog "$TMP/ddr/argo-vless.log" "$OLD_VLESS" $((T0_VL - 120)) "$NEW_VLESS" $((T0_VL + 1))
_state_before=$(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}')
argo_refresh_temp_domains >/dev/null 2>&1; _rc=$?
[[ $_rc == 2 ]] && ok 'E1 fixed-mode refresh returns rc 2 (nothing to do)' || bad "E1 fixed-mode refresh must return rc 2 (got $_rc)"
[[ $(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}') == "$_state_before" ]] && ok 'E2 fixed-mode refresh leaves state untouched' || bad 'E2 fixed-mode refresh must not touch state'

# ---- F. live-config uuid mismatch -> rc 2 (redeploy in flight) ----
mkstate temp "$UUID" "$OLD_VMESS" "$OLD_VLESS"
export B6_CFG_UUID='11111111-2222-3333-4444-555555555555'
_state_before=$(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}')
argo_refresh_temp_domains >/dev/null 2>&1; _rc=$?
[[ $_rc == 2 ]] && ok 'F1 uuid-mismatch refresh returns rc 2' || bad "F1 uuid-mismatch refresh must return rc 2 (got $_rc)"
[[ $(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}') == "$_state_before" ]] && ok 'F2 uuid-mismatch refresh leaves state untouched' || bad 'F2 uuid-mismatch refresh must not touch state'
export B6_CFG_UUID="$UUID"

# ---- G. new domains unverifiable by origin probe -> rc 1, state untouched ----
# vmess new domain answers 530 (the S1 repro: probe loops to the 60s
# deadline once); vless new domain makes curl exit 3 (probe fails fast).
# Both verifications fail, so the refresh must not publish anything.
mkstate temp "$UUID" "$OLD_VMESS" "$OLD_VLESS"
export B6_LIVE_DOMAINS=''
export B6_CURL_RC3="$NEW_VLESS"
_state_before=$(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}')
argo_refresh_temp_domains >/dev/null 2>&1; _rc=$?
[[ $_rc == 1 ]] && ok 'G1 unverified-origin refresh returns rc 1' || bad "G1 unverified-origin refresh must return rc 1 (got $_rc)"
[[ $(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}') == "$_state_before" ]] && ok 'G2 unverified-origin refresh leaves state untouched' || bad 'G2 unverified-origin refresh must not touch state'
export B6_CURL_RC3=''
export B6_LIVE_DOMAINS="$NEW_VMESS $NEW_VLESS"

# ---- H. _argo_build_links and argo_links_for never drift apart ----
_built=$(_argo_build_links "$NEW_VMESS" "$NEW_VLESS" "$UUID")
_for_out=$(ARGO_UUID="$UUID" argo_links_for "$NEW_VMESS" "$NEW_VLESS" 2>/dev/null)
_for_first_two=$(printf '%s\n' "$_for_out" | sed -n '1,2p' | sed 's/^VMess: //; s/^VLESS: //')
[[ "$_for_first_two" == "$_built" ]] && ok 'H1 argo_links_for first two lines equal _argo_build_links output' || bad 'H1 argo_links_for must print exactly the _argo_build_links links'

# ---- I. real _argo_config_uuid reader (path-redirected to a temp config) ----
# The real config (argo_deploy_ws) carries one user per ws inbound whose
# uuid equals the path uuid; the guard (B6-GPT6) requires both.
{
    printf '{\n  "inbounds": [\n    {"tag": "vmess-ws-in", "transport": {"path": "/%s-vmess"}, "users": [{"uuid": "%s"}]},\n    {"tag": "vless-ws-in", "transport": {"path": "/%s-vless"}, "users": [{"uuid": "%s"}]}\n  ]\n}\n' "$UUID" "$UUID" "$UUID" "$UUID" > "$TMP/sb-config.json"
    fx_extract_func "$INSTALL_SH" '_argo_config_uuid' "$TMP/fn-config-uuid.sh" || exit 1
    sed "s|/etc/sing-box/config.json|$TMP/sb-config.json|g" "$TMP/fn-config-uuid.sh" > "$TMP/fn-config-uuid-redir.sh"
    fx_extract_func "$INSTALL_SH" 'jsonc_strip_comments' "$TMP/fn-jsonc.sh" || exit 1
} 2>/dev/null
if ( source "$TMP/fn-jsonc.sh"; source "$TMP/fn-config-uuid-redir.sh"; [[ $(_argo_config_uuid) == "$UUID" ]] ); then
    ok 'I1 real _argo_config_uuid reads the uuid from live ws paths'
else
    bad 'I1 real _argo_config_uuid must read the uuid from live ws paths'
fi
{
    printf '{\n  "inbounds": [\n    {"tag": "vmess-ws-in", "transport": {"path": "/11111111-2222-3333-4444-555555555555-vmess"}, "users": [{"uuid": "11111111-2222-3333-4444-555555555555"}]},\n    {"tag": "vless-ws-in", "transport": {"path": "/22222222-3333-4444-5555-666666666666-vless"}, "users": [{"uuid": "22222222-3333-4444-5555-666666666666"}]}\n  ]\n}\n' > "$TMP/sb-config-bad.json"
    sed "s|/etc/sing-box/config.json|$TMP/sb-config-bad.json|g" "$TMP/fn-config-uuid.sh" > "$TMP/fn-config-uuid-bad.sh"
} 2>/dev/null
if ( source "$TMP/fn-jsonc.sh"; source "$TMP/fn-config-uuid-bad.sh"; _argo_config_uuid >/dev/null 2>&1 ); then
    bad 'I2 _argo_config_uuid must fail when the two ws paths disagree'
else
    ok 'I2 _argo_config_uuid fails when the two ws paths disagree'
fi
# I3: only the vmess inbound survives (vless deleted) -> guard must fail.
{
    printf '{\n  "inbounds": [\n    {"tag": "vmess-ws-in", "transport": {"path": "/%s-vmess"}, "users": [{"uuid": "%s"}]}\n  ]\n}\n' "$UUID" "$UUID" > "$TMP/sb-config-one.json"
    sed "s|/etc/sing-box/config.json|$TMP/sb-config-one.json|g" "$TMP/fn-config-uuid.sh" > "$TMP/fn-config-uuid-one.sh"
} 2>/dev/null
if ( source "$TMP/fn-jsonc.sh"; source "$TMP/fn-config-uuid-one.sh"; _argo_config_uuid >/dev/null 2>&1 ); then
    bad 'I3 _argo_config_uuid must fail when only one ws inbound remains'
else
    ok 'I3 _argo_config_uuid fails when only one ws inbound remains'
fi
# I4: paths carry the state uuid but a user uuid already changed -> fail.
{
    printf '{\n  "inbounds": [\n    {"tag": "vmess-ws-in", "transport": {"path": "/%s-vmess"}, "users": [{"uuid": "%s"}]},\n    {"tag": "vless-ws-in", "transport": {"path": "/%s-vless"}, "users": [{"uuid": "99999999-8888-7777-6666-555555555555"}]}\n  ]\n}\n' "$UUID" "$UUID" "$UUID" > "$TMP/sb-config-userbad.json"
    sed "s|/etc/sing-box/config.json|$TMP/sb-config-userbad.json|g" "$TMP/fn-config-uuid.sh" > "$TMP/fn-config-uuid-userbad.sh"
} 2>/dev/null
if ( source "$TMP/fn-jsonc.sh"; source "$TMP/fn-config-uuid-userbad.sh"; _argo_config_uuid >/dev/null 2>&1 ); then
    bad 'I4 _argo_config_uuid must fail when a ws user uuid differs from the path uuid'
else
    ok 'I4 _argo_config_uuid fails when a ws user uuid differs from the path uuid'
fi

# ---- J. Q4-1 PTY isolation: fixed lock release keeps fd 2 on the pty ----
if command -v script >/dev/null 2>&1; then
    # Quoted heredoc on purpose: the body contains backticks (in the
    # NOTE comment) and $()/$*/$? that must reach the driver file
    # literally. An unquoted heredoc runs `script` from the backticks
    # as a command substitution while writing the file: a bare
    # interactive `script` spawns, the heredoc never finishes, the
    # driver stays 0 bytes and the suite hangs at J. TMP arrives as
    # $1 so the quoted body needs no expansion at all.
    cat > "$TMP/pty-driver.sh" <<'EOF_PTY'
#!/usr/bin/env bash
set -u
_D="$1"
export ABOX_CF_VERSION_FILE="$_D/ddr/.abox-cloudflared-version"
source "$_D/colors.sh"
source "$_D/i18n.sh"
source "$_D/consts.sh"
source "$_D/b6.sh"
msg() { printf '%s\n' "$*"; }
die() { printf 'DIE: %s\n' "$*" >&2; exit 1; }
_cf_lock_acquire && _cf_lock_release
printf 'FD2=%s\n' "$(readlink /proc/self/fd/2)"
# NOTE: read -p prints the prompt only when stdin IS a terminal, so
# stdin must stay on the pty here (no </dev/null); the harness pipes
# one newline into `script`, which forwards it to the pty.
read -r -p 'PROMPT-MARK:' _x || true
printf 'READ-DONE rc=%s\n' "$?"
EOF_PTY
    chmod +x "$TMP/pty-driver.sh"
    # Delayed newline: keep stdin open while `script` sets up the pty,
    # then deliver the line the driver's read is waiting for. A bare
    # `printf '\n' |` races script's setup (newline + immediate EOF
    # can be lost before the master is ready) and the read then blocks
    # forever. timeout bounds any PTY stall so the suite cannot hang.
    _pty_out=$({ sleep 1; printf '\n'; } | timeout 20 script -qec "bash $TMP/pty-driver.sh $TMP" /dev/null 2>&1) || true
    printf '%s\n' "$_pty_out" | grep -q 'PROMPT-MARK:' && ok 'J1 read -p prompt appears on the pty after lock release' || bad 'J1 read -p prompt must appear after lock release'
    printf '%s\n' "$_pty_out" | grep -q 'FD2=/dev/pts/' && ok 'J2 fd 2 still points at the pty after lock release' || bad 'J2 fd 2 must still point at the pty after lock release'
    printf '%s\n' "$_pty_out" | grep -q 'FD2=/dev/null' && bad 'J3 fd 2 must NOT be /dev/null after lock release' || ok 'J3 fd 2 is not /dev/null after lock release'
else
    printf 'SKIP: J1-J3 (no `script` binary for a PTY check)\n'
fi

# ---- K. 28118 / 19224 same-family audit (static, on the built script) ----
if awk '/<<.EOF_PROBE./,/^EOF_PROBE$/' "$INSTALL_SH" | grep -Fq 'exec 12>&9 9>&10 2>/dev/null'; then
    ok 'K1 28118 fd-swap lives inside the socket_probe heredoc (independent probe process, not the main shell)'
else
    bad 'K1 28118 fd-swap line not found inside the socket_probe heredoc'
fi
if awk '/^show_status_report\(\) \{/{f=1; next} f && /^\}/{f=0} f && /exec \{_status_stderr_saved\}>&2/{s=1} f && /exec 2>&\$\{_status_stderr_saved\}/{r=1} END{exit !(s && r)}' "$INSTALL_SH"; then
    ok 'K2 19224 show_status_report has the stderr save/restore pair'
else
    bad 'K2 19224 show_status_report must save and restore stderr around the lock'
fi

# ---- L. GPT1/GPT2: OpenRC pid read + stat-field start epoch ----
# L1: the stat-field start epoch matches ps exactly (the /proc dir
# mtime was observed 1s late).
_ps_start=$(date -d "$(ps -o lstart= -p "$SLEEP_VM")" +%s 2>/dev/null || echo '')
_ep_vm=$(_argo_unit_start_epoch argo-vmess 2>/dev/null || echo '')
if [[ -n "$_ps_start" && -n "$_ep_vm" ]]; then
    _diff=$(( _ep_vm - _ps_start )); _diff=${_diff#-}
    [[ $_diff -le 1 ]] && ok "L1 _argo_unit_start_epoch matches ps lstart (diff ${_diff}s)" || bad "L1 start epoch must match ps lstart (epoch $_ep_vm vs ps $_ps_start)"
else
    bad 'L1 start epoch / ps lstart unavailable for comparison'
fi
# L2: OpenRC path reads the pidfile (B6-GPT1: $(< file ...) is always
# empty; cat is the read). Only when /run is writable here.
if : > /run/b6-pidfile-probe 2>/dev/null; then
    rm -f /run/b6-pidfile-probe
    printf '%s\n' "$SLEEP_VM" > /run/argo-vmess.pid
    INIT_SYS=openrc
    _ep_orc=$(_argo_unit_start_epoch argo-vmess 2>/dev/null || echo '')
    INIT_SYS=systemd
    rm -f /run/argo-vmess.pid
    if [[ -n "$_ep_orc" ]]; then
        _diff=$(( _ep_orc - _ps_start )); _diff=${_diff#-}
        [[ $_diff -le 1 ]] && ok "L2 OpenRC pidfile read returns the live start epoch (diff ${_diff}s)" || bad "L2 OpenRC pidfile read must return the live start epoch (got $_ep_orc, ps $_ps_start)"
    else
        bad 'L2 OpenRC pidfile read must not return empty (GPT1: $(<file) reads nothing)'
    fi
else
    printf 'SKIP: L2 (/run not writable here; OpenRC pidfile path needs root)\n'
fi

# ---- M. GPT3: a unit restarted during verify voids the commit ----
mkstate temp "$UUID" "$OLD_VMESS" "$OLD_VLESS"
mklog "$TMP/ddr/argo-vmess.log" "$OLD_VMESS" $((T0_VM - 120)) "$NEW_VMESS" $((T0_VM + 1))
mklog "$TMP/ddr/argo-vless.log" "$OLD_VLESS" $((T0_VL - 120)) "$NEW_VLESS" $((T0_VL + 1))
export B6_LIVE_DOMAINS="$NEW_VMESS $NEW_VLESS"
rm -f -- "$TMP/ddr/standalone-links.d/argo.link" "$TMP/ddr/argo-refresh.log"
_state_before=$(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}')
# Counting stub: the two verify calls see the real start epochs; the
# generation re-check calls (3rd+) see a restarted process (+1000s).
printf '0' > "$TMP/epoch-calls"
_argo_unit_start_epoch() {
    local _c _base
    _c=$(cat "$TMP/epoch-calls" 2>/dev/null || echo 0); _c=$(( _c + 1 )); printf '%s' "$_c" > "$TMP/epoch-calls"
    case "$1" in argo-vmess) _base=$T0_VM ;; *) _base=$T0_VL ;; esac
    if (( _c <= 2 )); then printf '%s' "$_base"; else printf '%s' "$(( _base + 1000 ))"; fi
}
argo_refresh_temp_domains >/dev/null 2>&1; _rc=$?
[[ $_rc == 1 ]] && ok 'M1 generation-changed refresh returns rc 1' || bad "M1 generation-changed refresh must return rc 1 (got $_rc)"
[[ $(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}') == "$_state_before" ]] && ok 'M2 generation-changed refresh leaves state untouched' || bad 'M2 generation-changed refresh must not touch state'
grep -q 'generation-changed' "$TMP/ddr/argo-refresh.log" 2>/dev/null && ok 'M3 generation-changed refresh logs the reason' || bad 'M3 generation-changed refresh must log generation-changed'
# Restore the real start-epoch function for the sections below.
# NOTE: this file is over-wide (fx_extract_func's end anchor needs a
# bare '() {' line, but _argo_unit_start_epoch is followed by commented
# function headers, so the file also holds the real _argo_config_uuid
# and _argo_refresh_verify_unit): re-sourcing it clobbers the stub
# _argo_config_uuid above. Re-stub it right away.
source "$TMP/fn-_argo_unit_start_epoch.sh"
_argo_config_uuid() { printf '%s' "${B6_CFG_UUID:-$UUID}"; }

# ---- N. GPT4: drifted-but-unverified must not read as "current" ----
# vmess live domain is unchanged (OLD, answers 101); vless drifted to
# NEW but its probe fails fast -> rc 1, not a silent rc 0.
mkstate temp "$UUID" "$OLD_VMESS" "$OLD_VLESS"
mklog "$TMP/ddr/argo-vmess.log" "$OLD_VMESS" $((T0_VM - 120)) "$OLD_VMESS" $((T0_VM + 1))
mklog "$TMP/ddr/argo-vless.log" "$OLD_VLESS" $((T0_VL - 120)) "$NEW_VLESS" $((T0_VL + 1))
export B6_LIVE_DOMAINS="$OLD_VMESS"
export B6_CURL_RC3="$NEW_VLESS"
rm -f -- "$TMP/ddr/standalone-links.d/argo.link" "$TMP/ddr/argo-refresh.log"
_state_before=$(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}')
argo_refresh_temp_domains >/dev/null 2>&1; _rc=$?
[[ $_rc == 1 ]] && ok 'N1 drifted-but-unverified refresh returns rc 1 (not silent 0)' || bad "N1 drifted-but-unverified refresh must return rc 1 (got $_rc)"
[[ $(sha256sum "$ARGO_STATE_FILE" | awk '{print $1}') == "$_state_before" ]] && ok 'N2 drifted-but-unverified refresh leaves state untouched' || bad 'N2 drifted-but-unverified refresh must not touch state'
grep -q 'FAIL.*unverified' "$TMP/ddr/argo-refresh.log" 2>/dev/null && ok 'N3 drifted-but-unverified refresh logs FAIL/unverified' || bad 'N3 drifted-but-unverified refresh must log FAIL/unverified'
export B6_CURL_RC3=''
export B6_LIVE_DOMAINS="$NEW_VMESS $NEW_VLESS"

# ---- O. GPT5: an unverified leg falls back to the PUBLISHED link ----
# Links already carry NEW (a previous run wrote links but failed the
# state write); state still holds OLD. vmess probe fails, vless
# verifies: the refresh must NOT republish the dead OLD vmess domain.
mkstate temp "$UUID" "$OLD_VMESS" "$OLD_VLESS"
mklog "$TMP/ddr/argo-vmess.log" "$OLD_VMESS" $((T0_VM - 120)) "$NEW_VMESS" $((T0_VM + 1))
mklog "$TMP/ddr/argo-vless.log" "$OLD_VLESS" $((T0_VL - 120)) "$NEW_VLESS" $((T0_VL + 1))
_built=$(_argo_build_links "$NEW_VMESS" "$NEW_VLESS" "$UUID")
{ printf '%s\n' 'Argo (CDN)'; printf '%s\n' "${_built%%$'\n'*}"; printf '%s\n' "${_built#*$'\n'}"; } > "$TMP/ddr/standalone-links.d/argo.link"
export B6_LIVE_DOMAINS="$NEW_VLESS"
export B6_CURL_RC3="$NEW_VMESS"
rm -f -- "$TMP/ddr/argo-refresh.log"
argo_refresh_temp_domains >/dev/null 2>&1; _rc=$?
[[ $_rc == 0 ]] && ok 'O1 link-fallback refresh returns rc 0 (partial success)' || bad "O1 link-fallback refresh must return rc 0 (got $_rc)"
[[ $(_argo_state_get vmess_domain) == "$NEW_VMESS" && $(_argo_state_get vless_domain) == "$NEW_VLESS" ]] && ok 'O2 state catches up to the published NEW domains (no regression to OLD)' || bad 'O2 state must carry NEW domains, not regress vmess to the stale state domain'
[[ $(sed -n '2p' -- "$TMP/ddr/standalone-links.d/argo.link" 2>/dev/null) == "${_built%%$'\n'*}" && $(sed -n '3p' -- "$TMP/ddr/standalone-links.d/argo.link" 2>/dev/null) == "${_built#*$'\n'}" ]] && ok 'O3 link file still carries the NEW links (not regressed)' || bad 'O3 link file must not regress to the OLD vmess link'
grep -q ' vmess-unverified' "$TMP/ddr/argo-refresh.log" 2>/dev/null && ok 'O4 partial-success log notes vmess-unverified' || bad 'O4 log must note vmess-unverified'
export B6_CURL_RC3=''
export B6_LIVE_DOMAINS="$NEW_VMESS $NEW_VLESS"

# ---- P. GPT8: the probe refresh is gated on no pending fault ----
if grep -Fq '[[ -z "${failed_srv:-}" ]]' "$INSTALL_SH"; then
    ok 'P1 probe drift refresh is gated on empty failed_srv'
else
    bad 'P1 probe drift refresh must be gated on empty failed_srv (fault handling first)'
fi
_failed_line=$(grep -n "failed_srv=''" "$INSTALL_SH" | head -1 | cut -d: -f1)
_drift_line=$(grep -n '_b6_drift=0' "$INSTALL_SH" | head -1 | cut -d: -f1)
if [[ -n "$_failed_line" && -n "$_drift_line" && $_failed_line -lt $_drift_line ]]; then
    ok 'P2 failed_srv is assigned before the probe drift block (gate reads a live value)'
else
    bad 'P2 failed_srv must be assigned before the probe drift block'
fi

# ---- Q. GPT9: only the allocation banner names a domain ----
{
    printf '%s INF |  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |\n' "$(ts $((T0_VM + 1)))"
    printf '%s INF |  https://%s                               |\n' "$(ts $((T0_VM + 1)))" "$NEW_VMESS"
    printf '%s ERR failed to dial zzz-other.trycloudflare.com: connection refused\n' "$(ts $((T0_VM + 2)))"
} > "$TMP/ddr/banner-mixed.log"
[[ $(argo_capture_domain "$TMP/ddr/banner-mixed.log" $((T0_VM - 5))) == "$NEW_VMESS" ]] && ok 'Q1 capture ignores a non-banner trycloudflare mention and returns the banner domain' || bad 'Q1 capture must return the banner domain, not a diagnostic mention'
if grep -Fq "grep -aoE 'https://[a-z0-9-]+\\.trycloudflare\\.com'" "$INSTALL_SH"; then
    ok 'Q2 probe drift grep matches only the https:// allocation banner'
else
    bad 'Q2 probe drift grep must match only the https:// allocation banner'
fi

# ---- R. GPT7: 5s grace rejects a previous-generation banner ----
mklog_stale "$TMP/ddr/prev-gen.log" "$OLD_VMESS" $((T0_VM - 10))
if argo_capture_domain "$TMP/ddr/prev-gen.log" $((T0_VM - 5)) >/dev/null 2>&1; then
    bad 'R1 a banner 10s before process start must be rejected (previous generation)'
else
    ok 'R1 a banner 10s before process start is rejected (previous generation)'
fi
mklog_stale "$TMP/ddr/cur-gen.log" "$NEW_VMESS" $((T0_VM + 1))
[[ $(argo_capture_domain "$TMP/ddr/cur-gen.log" $((T0_VM - 5))) == "$NEW_VMESS" ]] && ok 'R2 a banner 1s after process start is accepted' || bad 'R2 a banner 1s after process start must be accepted'


printf 'failures=%s\n' "$failures"
exit "$(( failures > 0 ? 1 : 0 ))"
