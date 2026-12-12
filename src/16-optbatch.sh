# ABOX-MODULE-BEGIN 16-optbatch hy2-quota/alerts/sni-patrol/version-floor/trial/audit/autoupdate
#   Optimization batch 1 (2026-12-11, user approved all seven):
#   Hy2 per-user traffic read-only reconciliation, outbound alerts,
#   Reality SNI patrol with verified failover, core version floor,
#   trial-run high-risk changes with timed auto-rollback, read-only
#   security audit + certificate inventory, opt-in automatic security
#   updates (never auto-reboot). State lives in independent files
#   under /etc/ddr (0600), never in .env (strict allowlist).
# ABOX-MODULE-END
# OPTBATCH-BEGIN

opt_state_dir() { printf '%s' "${ABOX_OPT_STATE_DIR:-/etc/ddr/optbatch}"; }
opt_notify_file() { printf '%s' "${ABOX_NOTIFY_FILE:-/etc/ddr/.notify.json}"; }
opt_hy2_stats_port() { printf '%s' "${ABOX_HY2_STATS_PORT:-29173}"; }

opt_ensure_state_dir() {
    local _d; _d=$(opt_state_dir)
    [[ ! -L "$_d" ]] || return 1
    mkdir -p -- "$_d" 2>/dev/null || return 1
    chmod 700 "$_d" 2>/dev/null || return 1
}

# Atomic 0600 write from stdin. Refuses symlinks.
opt_write_state() {
    local _f="$1" _tmp
    opt_ensure_state_dir || return 1
    [[ ! -L "$_f" ]] || return 1
    _tmp=$(mktemp "$(dirname -- "$_f")/.opt.XXXXXX") || return 1
    if ! cat > "$_tmp"; then rm -f -- "$_tmp"; return 1; fi
    chmod 600 "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_f"
}

# ---------- 4. core version floor ----------
# Rollback / pin must never land on a known-dangerous core build.
# Floors are minimum safe versions, not targets: newer always passes.
core_version_floor() {
    case "$1" in
        xray) printf '26.10.31' ;;
        sing-box|singbox) printf '1.12.0' ;;
        hysteria|hy2) printf '2.9.2' ;;
        shadowsocks|ssserver|ss) printf '1.23.0' ;;
        *) return 1 ;;
    esac
}

# rc 0 = at/above floor, 1 = below floor, 2 = unparseable/unknown core.
core_version_floor_ok() {
    local _core="$1" _ver="$2" _floor _cmp
    _floor=$(core_version_floor "$_core") || return 2
    [[ -n "$_ver" ]] || return 2
    _cmp=$(core_version_compare "$_ver" "$_floor" 2>/dev/null) || return 2
    [[ "$_cmp" == '-1' ]] && return 1
    return 0
}

# ---------- 1. Hy2 traffic stats (read-only reconciliation) ----------
# Official Hysteria 2 exposes a Traffic Stats HTTP API when the config
# carries a trafficStats block. It binds loopback only and requires a
# secret. Phase 1 is read-only: reconcile per-user usage against the
# registry quota and warn; it never kicks or blocks (hard quota comes
# only after the numbers are proven on real deployments).
hy2_stats_secret() {
    local _f _s=''
    _f="$(opt_state_dir)/hy2-stats-secret"
    if [[ -f "$_f" && ! -L "$_f" ]]; then
        _s=$(cat -- "$_f" 2>/dev/null)
    fi
    if [[ ! "$_s" =~ ^[0-9a-f]{32,}$ ]]; then
        opt_ensure_state_dir || return 1
        _s=$(openssl rand -hex 24 2>/dev/null) || return 1
        printf '%s' "$_s" | opt_write_state "$_f" || return 1
    fi
    printf '%s' "$_s"
}

# YAML block for build_hysteria_config (loopback + secret).
hy2_stats_yaml_block() {
    local _secret; _secret=$(hy2_stats_secret) || return 1
    printf 'trafficStats:\n  listen: 127.0.0.1:%s\n  secret: "%s"\n' \
        "$(opt_hy2_stats_port)" "$_secret"
}

# Ensure an existing deployed config gains the block (idempotent).
# Returns 0 unchanged-or-added; caller restarts when rc=3 (changed).
hy2_stats_ensure_config() {
    local _cfg="${1:-/etc/hysteria/config.yaml}" _tmp _block
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    grep -q '^trafficStats:' "$_cfg" 2>/dev/null && return 0
    _block=$(hy2_stats_yaml_block) || return 1
    _tmp=$(mktemp "$(dirname -- "$_cfg")/.hy2cfg.XXXXXX") || return 1
    # Neon3: a config without a trailing newline would glue
    # trafficStats: onto its last line (invalid YAML / silently
    # nested key). Insert the missing newline first.
    if ! { cat -- "$_cfg"
           if [[ -s "$_cfg" && -n "$(tail -c 1 -- "$_cfg" 2>/dev/null)" ]]; then
               printf '\n'
           fi
           printf '%s\n' "$_block"; } > "$_tmp"; then
        rm -f -- "$_tmp"; return 1
    fi
    # The service runs as abox-hysteria and reads this config as
    # root:abox-hysteria 0640 (prepare_abox_runtime_read_file); a
    # 0600 root:root replacement would lock it out on restart.
    # Preserve the live owner/mode via chown/chmod_like, then
    # normalize to root:abox-hysteria 0640 when running as root
    # with the runtime group present (also heals a config a prior
    # 0600 rewrite already broke).
    _abox_chown_like "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
    _abox_chmod_like "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
    if (( EUID == 0 )) && getent group abox-hysteria >/dev/null 2>&1; then
        chown root:abox-hysteria "$_tmp" || { rm -f -- "$_tmp"; return 1; }
        chmod 640 "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    fi
    mv -f -- "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
    return 3
}

# Snapshot: {"name":{"up":rx,"down":tx}} -- server tx is user download.
# Never clears counters (read-only). ABOX_HY2_STATS_FIXTURE overrides
# the HTTP fetch for fixtures.
hy2_stats_snapshot() {
    local _raw=''
    if [[ -n "${ABOX_HY2_STATS_FIXTURE:-}" ]]; then
        _raw=$(cat -- "$ABOX_HY2_STATS_FIXTURE" 2>/dev/null) || return 1
    else
        local _secret; _secret=$(hy2_stats_secret) || return 1
        # Neon3: the stats secret must not ride curl's argv (visible
        # in ps to every local user); pass it via --config stdin.
        # The secret is hex by construction (hy2_stats_secret), so it
        # cannot break out of the quoted config value.
        [[ "$_secret" =~ ^[0-9a-f]{32,}$ ]] || return 1
        _raw=$(printf 'header = "Authorization: %s"\n' "$_secret" \
            | curl -fsS --max-time 5 --config - \
            "http://127.0.0.1:$(opt_hy2_stats_port)/traffic" 2>/dev/null) || return 1
    fi
    printf '%s' "$_raw" | jq -ce '
        to_entries | map({key: .key, value: {
            up: ((.value.rx // 0) | tonumber),
            down: ((.value.tx // 0) | tonumber)}}) | from_entries' 2>/dev/null
}

# Neon3: Hysteria's /traffic counters are in-memory and reset to 0
# on every restart, so raw counters alone under-report usage after a
# restart (quota warnings silently clear). Persist per-user
# cumulative totals plus the last raw reading in the optbatch state
# dir: delta = raw-last when raw>=last, else raw (restart reset).
# Traffic between the last reconcile and a restart is unobservable
# and lost; that bound is inherent to the stats API. First sight of
# a user baselines cumulative=raw. Cumulative totals are monthly
# (per-entry YYYY-MM stamp, reset on month change; see below).
# Prints cumulative stats in the hy2_stats_snapshot shape; rc 1 =
# persistence unavailable (caller falls back to raw counters, the
# pre-Neon3 behaviour).
hy2_traffic_cumulative() {
    local _raw="$1" _f _prev='{}' _merged _fd='' _month
    _month=$(date +%Y-%m)
    [[ "$_month" =~ ^[0-9]{4}-[0-9]{2}$ ]] || return 1
    opt_ensure_state_dir || return 1
    _f="$(opt_state_dir)/hy2-traffic.json"
    # Serialize menu vs guard-tick reconciles: two concurrent merges
    # reading the same last-raw would double-count the delta.
    exec {_fd}>>"$(opt_state_dir)/.hy2-traffic.lock" || return 1
    if ! _abox_flock_wait 5 "$_fd"; then
        eval "exec ${_fd}>&-" 2>/dev/null || true
        return 1
    fi
    if [[ -f "$_f" && ! -L "$_f" ]] && jq -e 'type == "object"' "$_f" >/dev/null 2>&1; then
        _prev=$(cat -- "$_f" 2>/dev/null)
    fi
    # Quotas are monthly: an entry stamped with an older YYYY-MM
    # resets its cumulative to zero (last_* kept, so only the delta
    # since the previous reconcile counts toward the new month;
    # traffic between that reconcile and the month boundary is
    # attributed to the new month -- the same unobservable-window
    # bound as a restart). Legacy entries without a month adopt the
    # current month without resetting.
    _merged=$(jq -cn --argjson raw "$_raw" --argjson prev "$_prev" --arg month "$_month" '
        ($prev | map_values(
            if (.month // $month) != $month
            then .up = 0 | .down = 0 | .month = $month
            else .month = $month end)) as $base
        | reduce ($raw | to_entries[]) as $e ($base;
            .[$e.key] = {
                up:   ((.[$e.key].up   // 0) + (if $e.value.up   >= (.[$e.key].last_up   // 0)
                                                 then $e.value.up   - (.[$e.key].last_up   // 0)
                                                 else $e.value.up end)),
                down: ((.[$e.key].down // 0) + (if $e.value.down >= (.[$e.key].last_down // 0)
                                                 then $e.value.down - (.[$e.key].last_down // 0)
                                                 else $e.value.down end)),
                last_up: $e.value.up,
                last_down: $e.value.down,
                month: $month
            })' 2>/dev/null)
    if [[ -z "$_merged" ]] || ! printf '%s' "$_merged" | opt_write_state "$_f"; then
        eval "exec ${_fd}>&-" 2>/dev/null || true
        return 1
    fi
    eval "exec ${_fd}>&-" 2>/dev/null || true
    printf '%s' "$_merged" | jq -ce \
        'map_values({up: .up, down: .down})' 2>/dev/null
}

# Reconcile registry quotas vs live counters. Prints one line per user;
# warns (and notifies, deduped) at >=80% and >=100%. Read-only.
hy2_quota_reconcile() {
    local _stats _reg _users_dir="${ABOX_USERS_DIR:-${USERS_DIR:-/etc/ddr/users.d}}"
    _stats=$(hy2_stats_snapshot) || { msg "${YELLOW}$(tr_msg opt_hy2_stats_unavail)${NC}"; return 1; }
    local _cum=''
    _cum=$(hy2_traffic_cumulative "$_stats") && [[ -n "$_cum" ]] && _stats="$_cum"
    local _found=0
    for _reg in "$_users_dir"/*.json; do
        [[ -f "$_reg" ]] || continue
        [[ "$(jq -r '.core // ""' "$_reg" 2>/dev/null)" == 'hy2' ]] || continue
        _found=1
        local _line
        while IFS=$'\t' read -r _name _quota _used _pct; do
            [[ -n "$_name" ]] || continue
            msg "$(tprintf opt_hy2_quota_line "$_name" "$_used" "$_quota" "$_pct")"
            if [[ "$_pct" =~ ^[0-9]+$ ]] && (( _pct >= 80 )); then
                # Neon3: dedupe per threshold bucket, not per exact
                # percent -- 81% then 82% is the same warning, while
                # crossing 100% must notify again.
                local _bucket=80
                (( _pct >= 100 )) && _bucket=100
                opt_notify_once "hy2quota-${_name}-${_bucket}" 86400 \
                    "$(tr_msg opt_alert_quota_title)" \
                    "$(tprintf opt_hy2_quota_line "$_name" "$_used" "$_quota" "$_pct")" || true
            fi
        done < <(jq -r --argjson stats "$_stats" '
            .users[]? | (.login // .name) as $n
            | (($stats[$n].up // 0) + ($stats[$n].down // 0)) as $bytes
            | [ $n,
                (.quota_gb // 0),
                (($bytes / 1073741824 * 100 | floor) / 100),
                (if (.quota_gb // 0) > 0
                 then (($bytes / (.quota_gb * 1073741824) * 100) | floor)
                 else "-" end)
              ] | @tsv' "$_reg" 2>/dev/null)
    done
    (( _found == 1 )) || msg "$(tr_msg opt_hy2_no_registry)"
    msg "$(tr_msg opt_hy2_readonly_note)"
    return 0
}

# ---------- 2. outbound alerts (notify only, never manage) ----------
# Config /etc/ddr/.notify.json (0600): any of
#   {"telegram":{"bot_token":"...","chat_id":"..."},
#    "ntfy_url":"https://ntfy.sh/topic",
#    "webhook_url":"https://...",
#    "email":"you@example.com"}
# Messages carry event facts only -- never node credentials or links.
opt_notify_configured() {
    local _f; _f=$(opt_notify_file)
    [[ -f "$_f" && ! -L "$_f" ]] || return 1
    jq -e '(.telegram.bot_token // "") != "" or (.ntfy_url // "") != ""
           or (.webhook_url // "") != "" or (.email // "") != ""' \
        "$_f" >/dev/null 2>&1
}

opt_notify_send() {
    local _title="$1" _body="$2" _f _rc=1
    _f=$(opt_notify_file)
    opt_notify_configured || return 1
    local _host; _host=$(hostname 2>/dev/null || printf 'vps')
    local _text="[A-Box ${_host}] ${_title}
${_body}"
    local _tg_token _tg_chat _ntfy _hook _email
    _tg_token=$(jq -r '.telegram.bot_token // ""' "$_f" 2>/dev/null)
    _tg_chat=$(jq -r '.telegram.chat_id // ""' "$_f" 2>/dev/null)
    _ntfy=$(jq -r '.ntfy_url // ""' "$_f" 2>/dev/null)
    _hook=$(jq -r '.webhook_url // ""' "$_f" 2>/dev/null)
    _email=$(jq -r '.email // ""' "$_f" 2>/dev/null)
    # Neon3: secret-bearing URLs (Telegram bot token, ntfy topic,
    # webhook URL) must not ride curl's argv -- ps shows argv to
    # every local user. They go through --config stdin instead.
    # Values are validated to a charset that cannot break out of
    # the quoted config string (no quote/backslash/control chars),
    # so a crafted notify config cannot inject curl options.
    if [[ "$_tg_token" =~ ^[0-9]+:[A-Za-z0-9_-]+$ && -n "$_tg_chat" ]]; then
        printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$_tg_token" \
            | curl -fsS --max-time 10 -X POST --config - \
            --data-urlencode "chat_id=${_tg_chat}" \
            --data-urlencode "text=${_text}" >/dev/null 2>&1 && _rc=0
    fi
    if [[ "$_ntfy" == https://* && "$_ntfy" != *['"\\']* && "$_ntfy" != *[[:cntrl:]]* ]]; then
        printf 'url = "%s"\n' "$_ntfy" \
            | curl -fsS --max-time 10 --config - -H "Title: A-Box ${_title}" \
            -d "$_body" >/dev/null 2>&1 && _rc=0
    fi
    if [[ "$_hook" == https://* && "$_hook" != *['"\\']* && "$_hook" != *[[:cntrl:]]* ]]; then
        local _payload
        _payload=$(jq -cn --arg t "$_title" --arg b "$_body" --arg h "$_host" \
            '{source:"a-box",host:$h,title:$t,body:$b}') || _payload=''
        [[ -n "$_payload" ]] && printf 'url = "%s"\n' "$_hook" \
            | curl -fsS --max-time 10 -X POST --config - \
            -H 'Content-Type: application/json' -d "$_payload" \
            >/dev/null 2>&1 && _rc=0
    fi
    if [[ "$_email" == *@* ]] && command -v sendmail >/dev/null 2>&1; then
        printf 'To: %s\nSubject: [A-Box] %s\n\n%s\n' "$_email" "$_title" "$_body" \
            | sendmail -t >/dev/null 2>&1 && _rc=0
    fi
    return $_rc
}

# Deduped notify: same key at most once per TTL seconds.
opt_notify_once() {
    local _key="$1" _ttl="$2" _title="$3" _body="$4"
    opt_notify_configured || return 1
    opt_ensure_state_dir || return 1
    local _f="$(opt_state_dir)/notify-dedupe.json" _now _last
    _now=$(date +%s)
    [[ -f "$_f" && ! -L "$_f" ]] || printf '{}' | opt_write_state "$_f" || return 1
    _last=$(jq -r --arg k "$_key" '.[$k] // 0' "$_f" 2>/dev/null)
    [[ "$_last" =~ ^[0-9]+$ ]] || _last=0
    (( _now - _last >= _ttl )) || return 0
    opt_notify_send "$_title" "$_body" || return 1
    local _tmp; _tmp=$(mktemp) || return 1
    if jq --arg k "$_key" --argjson now "$_now" '.[$k] = $now' "$_f" > "$_tmp" 2>/dev/null; then
        opt_write_state "$_f" < "$_tmp" || true
    fi
    rm -f -- "$_tmp"
    return 0
}

opt_notify_menu() {
    local _f; _f=$(opt_notify_file)
    msg "${BOLD}${GREEN}$(tr_msg opt_notify_title)${NC}"
    msg "$(tr_msg opt_notify_explain)"
    if opt_notify_configured; then
        msg "$(tprintf opt_notify_current "$(jq -rc 'keys_unsorted | join(",")' "$_f" 2>/dev/null)")"
    else
        msg "$(tr_msg opt_notify_none)"
    fi
    msg "${CYAN}1.${NC} Telegram  ${CYAN}2.${NC} ntfy  ${CYAN}3.${NC} Webhook  ${CYAN}4.${NC} Email"
    msg "${CYAN}5.${NC} $(tr_msg opt_notify_test)  ${CYAN}6.${NC} $(tr_msg opt_notify_clear)"
    msg "${CYAN}0.${NC} $(tr_msg back_to_parent)"
    local _choice; read -r -p "$(tr_msg select_prompt) [0-6]: " _choice || return 0
    _choice=$(normalize_fa_ar_digits "${_choice:-}")
    local _cur='{}'
    [[ -f "$_f" && ! -L "$_f" ]] && _cur=$(cat -- "$_f" 2>/dev/null)
    jq -e . >/dev/null 2>&1 <<<"$_cur" || _cur='{}'
    case "$_choice" in
        1)
            local _tok _chat
            read -r -p "$(tr_msg opt_notify_tg_token): " _tok || return 0
            read -r -p "$(tr_msg opt_notify_tg_chat): " _chat || return 0
            [[ -n "$_tok" && -n "$_chat" ]] || { msg "${RED}$(tr_msg invalid_input)${NC}"; return 0; }
            jq --arg t "$_tok" --arg c "$_chat" \
                '.telegram = {bot_token:$t, chat_id:$c}' <<<"$_cur" \
                | opt_write_state "$_f" && msg "${GREEN}$(tr_msg opt_saved)${NC}"
            ;;
        2|3)
            local _url _key='ntfy_url'
            [[ "$_choice" == 3 ]] && _key='webhook_url'
            read -r -p "URL (https://...): " _url || return 0
            [[ "$_url" == https://* ]] || { msg "${RED}$(tr_msg invalid_input)${NC}"; return 0; }
            jq --arg k "$_key" --arg u "$_url" '.[$k] = $u' <<<"$_cur" \
                | opt_write_state "$_f" && msg "${GREEN}$(tr_msg opt_saved)${NC}"
            ;;
        4)
            local _em; read -r -p "Email: " _em || return 0
            [[ "$_em" == *@*.* ]] || { msg "${RED}$(tr_msg invalid_input)${NC}"; return 0; }
            jq --arg e "$_em" '.email = $e' <<<"$_cur" \
                | opt_write_state "$_f" && msg "${GREEN}$(tr_msg opt_saved)${NC}"
            ;;
        5) opt_notify_send "$(tr_msg opt_notify_test)" "$(tr_msg opt_notify_test_body)" \
               && msg "${GREEN}$(tr_msg opt_notify_test_ok)${NC}" \
               || msg "${RED}$(tr_msg opt_notify_test_fail)${NC}" ;;
        6) rm -f -- "$_f"; msg "${GREEN}$(tr_msg opt_notify_cleared)${NC}" ;;
        ""|0) return 0 ;;
        *) msg "${RED}$(tr_msg invalid_input): $_choice${NC}" ;;
    esac
}

# ---------- 6. read-only security audit + certificate inventory ----------
# Reports facts only; never changes anything, never reads key material.
opt_cert_inventory() {
    local _now _found=0
    _now=$(date +%s)
    msg "${BOLD}${GREEN}$(tr_msg opt_cert_title)${NC}"
    local _roots=(
        /etc/hysteria/server.crt /etc/sing-box/hy2.crt
        /etc/sing-box/tuic.crt
    )
    local _f
    for _f in "${_roots[@]}" /etc/sing-box/tuic-*.crt \
              /etc/hysteria/acme/*.crt \
              /etc/ddr/wallos-caddy/data/caddy/certificates/*/*/*.crt; do
        [[ -f "$_f" && ! -L "$_f" ]] || continue
        _found=1
        local _end _epoch _days _san
        _end=$(openssl x509 -in "$_f" -noout -enddate 2>/dev/null | cut -d= -f2-)
        # BusyBox date -d rejects the openssl date format; the
        # shared helper rewrites it to ISO first (src/07).
        _epoch=$(_abox_openssl_date_to_epoch "$_end" 2>/dev/null || printf '')
        _san=$(openssl x509 -in "$_f" -noout -ext subjectAltName 2>/dev/null \
               | tail -n 1 | tr -d ' ' | cut -c1-80)
        if [[ "$_epoch" =~ ^[0-9]+$ ]]; then
            _days=$(( (_epoch - _now) / 86400 ))
            msg "$(tprintf opt_cert_line "$_f" "${_san:-}" "$_days")"
            if (( _days < 14 )); then
                opt_notify_once "cert-${_f}" 86400 \
                    "$(tr_msg opt_alert_cert_title)" \
                    "$(tprintf opt_cert_line "$_f" "${_san:-}" "$_days")" || true
            fi
        else
            msg "$(tprintf opt_cert_line "$_f" "${_san:-}" '?')"
        fi
    done
    (( _found == 1 )) || msg "$(tr_msg opt_cert_none)"
}

opt_security_audit() {
    msg "${BOLD}${GREEN}$(tr_msg opt_audit_title)${NC}"
    msg "$(tr_msg opt_audit_readonly)"
    # sshd effective values
    if command -v sshd >/dev/null 2>&1; then
        local _sshd
        _sshd=$(sshd -T 2>/dev/null | grep -E '^(port|passwordauthentication|permitrootlogin|maxauthtries|pubkeyauthentication) ' | tr '\n' ';')
        msg "$(tprintf opt_audit_sshd "${_sshd:-?}")"
    fi
    # fail2ban
    if command -v fail2ban-client >/dev/null 2>&1; then
        msg "$(tprintf opt_audit_f2b "$(fail2ban-client status 2>/dev/null | grep -i 'jail list' | cut -d: -f2- | tr -d ' \t')")"
    else
        msg "$(tprintf opt_audit_f2b "$(tr_msg opt_audit_absent)")"
    fi
    # listening ports (summary count + list, capped)
    if command -v ss >/dev/null 2>&1; then
        local _ports
        _ports=$(ss -tulnH 2>/dev/null | awk '{print $5}' | sed 's/.*://' | sort -un | head -n 40 | tr '\n' ' ')
        msg "$(tprintf opt_audit_ports "${_ports:-?}")"
    fi
    # disk + reboot pending + pending security updates (count only)
    msg "$(tprintf opt_audit_disk "$(df -h / 2>/dev/null | awk 'NR==2{print $5" used, "$4" free"}')")"
    if [[ -e /var/run/reboot-required ]]; then
        msg "${YELLOW}$(tr_msg opt_audit_reboot_pending)${NC}"
    fi
    # core versions vs floor
    local _core _path _ver
    for _core in xray sing-box hysteria shadowsocks; do
        _path=$(core_path_for_name "$_core" 2>/dev/null) || continue
        [[ -x "$_path" ]] || continue
        _ver=$(core_binary_version "$_path" 2>/dev/null || printf '')
        if core_version_floor_ok "$_core" "$_ver"; then
            msg "$(tprintf opt_audit_core_ok "$_core" "${_ver:-?}")"
        else
            msg "${RED}$(tprintf opt_audit_core_below "$_core" "${_ver:-?}" "$(core_version_floor "$_core")")${NC}"
        fi
    done
    opt_cert_inventory
}

# ---------- 3. Reality SNI patrol with verified failover ----------
# Hourly (state-gated from the 5-minute guard tick). A target must fail
# 3 consecutive patrols before any switch; the replacement must probe
# tier A/B/C first; the switch itself reuses _nsni_apply (validated,
# restarted, rolled back on failure). Cooldown 6h after a switch.
opt_reality_patrol() {
    local _force="${1:-}"
    opt_ensure_state_dir || return 1
    local _state="$(opt_state_dir)/sni-patrol.json" _now
    _now=$(date +%s)
    [[ -f "$_state" && ! -L "$_state" ]] || printf '{}' | opt_write_state "$_state" || return 1
    local _last; _last=$(jq -r '.last_check // 0' "$_state" 2>/dev/null)
    [[ "$_last" =~ ^[0-9]+$ ]] || _last=0
    if [[ "$_force" != 'force' ]] && (( _now - _last < 3600 )); then return 0; fi
    # enumerate reality inbounds: core, tag, kind, cfg, sni
    local _rows=()
    local _xcfg="${ABOX_XRAY_CFG:-/usr/local/etc/xray/config.json}"
    local _scfg="${ABOX_SINGBOX_CFG:-/etc/sing-box/config.json}"
    # Both cores accept JSONC comments that jq rejects; read through
    # jsonc_strip_comments like every other config reader, or a
    # commented config silently enumerates zero patrol targets.
    if [[ -f "$_xcfg" ]] && command -v jq >/dev/null 2>&1; then
        while IFS=$'\t' read -r _tag _sni; do
            [[ -n "$_tag" && -n "$_sni" ]] && _rows+=("xray"$'\t'"$_tag"$'\t'"reality-xray"$'\t'"$_xcfg"$'\t'"$_sni")
        done < <(jsonc_strip_comments "$_xcfg" 2>/dev/null | jq -r '.inbounds[]? | select(.streamSettings.realitySettings)
                        | [.tag, (.streamSettings.realitySettings.serverNames[0] // "")] | @tsv' \
                    2>/dev/null)
    fi
    if [[ -f "$_scfg" ]] && command -v jq >/dev/null 2>&1; then
        while IFS=$'\t' read -r _tag _sni; do
            [[ -n "$_tag" && -n "$_sni" ]] && _rows+=("sing-box"$'\t'"$_tag"$'\t'"reality-sb"$'\t'"$_scfg"$'\t'"$_sni")
        done < <(jsonc_strip_comments "$_scfg" 2>/dev/null | jq -r '.inbounds[]? | select(.tls.reality.enabled == true)
                        | [.tag, (.tls.server_name // .tls.reality.handshake.server // "")] | @tsv' \
                    2>/dev/null)
    fi
    local _row _core _tag _kind _cfg _sni _tier _fails _cool
    for _row in "${_rows[@]}"; do
        IFS=$'\t' read -r _core _tag _kind _cfg _sni <<<"$_row"
        _tier=$(sni_probe_candidate_tier "$_sni" 2>/dev/null || printf 'N')
        _fails=$(jq -r --arg k "${_core}/${_tag}" '.fails[$k] // 0' "$_state" 2>/dev/null)
        [[ "$_fails" =~ ^[0-9]+$ ]] || _fails=0
        case "$_tier" in
            A|B|C) _fails=0 ;;
            *) _fails=$(( _fails + 1 )) ;;
        esac
        local _tmp; _tmp=$(mktemp) || return 1
        jq --arg k "${_core}/${_tag}" --argjson f "$_fails" --argjson now "$_now" \
            '.fails[$k] = $f | .last_check = $now' "$_state" > "$_tmp" 2>/dev/null \
            && opt_write_state "$_state" < "$_tmp"
        rm -f -- "$_tmp"
        msg "$(tprintf opt_patrol_line "$_core" "$_tag" "$_sni" "$_tier" "$_fails")"
        (( _fails >= 3 )) || continue
        _cool=$(jq -r '.last_switch // 0' "$_state" 2>/dev/null)
        [[ "$_cool" =~ ^[0-9]+$ ]] || _cool=0
        (( _now - _cool >= 21600 )) || continue
        local _cand=''
        _cand=$(sni_load_last_successful 2>/dev/null || printf '')
        if [[ -z "$_cand" || "$_cand" == "$_sni" ]]; then
            msg "${YELLOW}$(tprintf opt_patrol_no_candidate "$_sni")${NC}"
            opt_notify_once "sni-dead-${_core}-${_tag}" 21600 \
                "$(tr_msg opt_alert_sni_title)" \
                "$(tprintf opt_patrol_no_candidate "$_sni")" || true
            continue
        fi
        local _ctier; _ctier=$(sni_probe_candidate_tier "$_cand" 2>/dev/null || printf 'N')
        case "$_ctier" in A|B|C) ;; *)
            msg "${YELLOW}$(tprintf opt_patrol_candidate_bad "$_cand" "$_ctier")${NC}"
            continue ;;
        esac
        if _nsni_apply "$_core" "$_tag" "$_kind" "$_cfg" "$_sni" "$_cand"; then
            msg "${GREEN}$(tprintf opt_patrol_switched "$_sni" "$_cand")${NC}"
            opt_notify_once "sni-switch-${_core}-${_tag}-${_now}" 0 \
                "$(tr_msg opt_alert_sni_title)" \
                "$(tprintf opt_patrol_switched "$_sni" "$_cand")" || true
            _tmp=$(mktemp) || return 1
            jq --arg k "${_core}/${_tag}" --argjson now "$_now" \
                '.fails[$k] = 0 | .last_switch = $now' "$_state" > "$_tmp" 2>/dev/null \
                && opt_write_state "$_state" < "$_tmp"
            rm -f -- "$_tmp"
        else
            msg "${RED}$(tprintf opt_patrol_switch_fail "$_sni" "$_cand")${NC}"
        fi
    done
    return 0
}

# ---------- 5. trial-run high-risk changes, timed auto-rollback ----------
# A trial snapshots the target file, applies the change, and records a
# deadline. Confirming (menu, from a NEW session) keeps it; if the
# deadline passes unconfirmed, the guard tick restores the snapshot.
# This is the anti-lockout net for SSH / port / routing changes.
opt_trial_file() { printf '%s' "$(opt_state_dir)/trial.json"; }

# $1=label $2=file-to-snapshot $3=minutes (default 10)
opt_trial_begin() {
    local _label="$1" _file="$2" _mins="${3:-10}"
    [[ -f "$_file" && ! -L "$_file" ]] || return 1
    [[ "$_mins" =~ ^[0-9]+$ ]] && (( _mins >= 1 && _mins <= 120 )) || return 1
    opt_ensure_state_dir || return 1
    # Neon3: single slot. A second begin while a trial is still
    # unconfirmed would overwrite the snapshot with the already-
    # changed file and move the deadline -- the original could
    # never be restored (anti-lockout net destroyed by re-trigger).
    # An expired trial is rolled back first (opt_trial_check), so a
    # dead guard tick cannot wedge the slot forever; a live
    # unconfirmed trial refuses the new begin.
    opt_trial_check || return 1
    if [[ -e "$(opt_trial_file)" || -L "$(opt_trial_file)" ]]; then
        msg "${RED}$(tr_msg opt_trial_already_pending)${NC}" >&2
        return 1
    fi
    local _snap="$(opt_state_dir)/trial-snapshot"
    cp -a -- "$_file" "$_snap" || return 1
    chmod 600 "$_snap" || return 1
    local _mode; _mode=$(stat -c %a "$_file" 2>/dev/null || printf '600')
    jq -cn --arg lbl "$_label" --arg file "$_file" --arg mode "$_mode" \
        --argjson deadline "$(( $(date +%s) + _mins * 60 ))" \
        '{label:$lbl,file:$file,mode:$mode,deadline:$deadline}' \
        | opt_write_state "$(opt_trial_file)"
}

opt_trial_confirm() {
    local _f; _f=$(opt_trial_file)
    [[ -f "$_f" ]] || { msg "$(tr_msg opt_trial_none)"; return 0; }
    local _label; _label=$(jq -r '.label // ""' "$_f" 2>/dev/null)
    rm -f -- "$_f" "$(opt_state_dir)/trial-snapshot"
    msg "${GREEN}$(tprintf opt_trial_confirmed "$_label")${NC}"
}

# Reload sshd across init systems: systemd (ssh|sshd unit),
# OpenRC (rc-service sshd|ssh, e.g. Alpine), SysV service fallback.
_opt_sshd_reload() {
    systemctl reload ssh 2>/dev/null \
        || systemctl reload sshd 2>/dev/null \
        || rc-service sshd reload 2>/dev/null \
        || rc-service ssh reload 2>/dev/null \
        || service ssh reload 2>/dev/null \
        || service sshd reload 2>/dev/null
}

# Called from the guard tick: restore on expired unconfirmed trial.
opt_trial_check() {
    local _f; _f=$(opt_trial_file)
    [[ -f "$_f" && ! -L "$_f" ]] || return 0
    local _deadline _file _mode _label _now
    _deadline=$(jq -r '.deadline // 0' "$_f" 2>/dev/null)
    _file=$(jq -r '.file // ""' "$_f" 2>/dev/null)
    _mode=$(jq -r '.mode // "600"' "$_f" 2>/dev/null)
    _label=$(jq -r '.label // ""' "$_f" 2>/dev/null)
    _now=$(date +%s)
    [[ "$_deadline" =~ ^[0-9]+$ && -n "$_file" ]] || return 0
    (( _now >= _deadline )) || return 0
    local _snap="$(opt_state_dir)/trial-snapshot"
    if [[ -f "$_snap" && ! -L "$_file" ]]; then
        local _tmp; _tmp=$(mktemp "$(dirname -- "$_file")/.trial.XXXXXX") || return 1
        if cat -- "$_snap" > "$_tmp" && chmod "$_mode" "$_tmp" && mv -f -- "$_tmp" "$_file"; then
            # SSH drop-in trials need a reload to take effect again.
            if [[ "$_file" == /etc/ssh/* \
                  || "$_file" == "${ABOX_SSHD_CONFIG_D:-/etc/ssh/sshd_config.d}/"* ]] \
               && command -v sshd >/dev/null 2>&1; then
                sshd -t 2>/dev/null && { _opt_sshd_reload || true; }
            fi
            opt_notify_once "trial-rollback-${_deadline}" 0 \
                "$(tr_msg opt_alert_trial_title)" \
                "$(tprintf opt_trial_rolled_back "$_label")" || true
        else
            rm -f -- "$_tmp"; return 1
        fi
    fi
    rm -f -- "$_f" "$_snap"
    return 0
}

# SSH key-only with trial net: verify key login material exists first,
# snapshot sshd drop-in dir file, apply, 10-minute confirm window.
# The drop-in uses a 00- prefix: sshd takes the FIRST obtained value
# for most options and reads sshd_config.d in lexical order, so a
# 99- file loses to cloud-init/50- drop-ins that enable passwords.
# A legacy 99-a-box-key-only.conf is left in place: it is part of
# the pre-trial state a rollback must preserve.
opt_ssh_key_only_trial() {
    local _dropdir="${ABOX_SSHD_CONFIG_D:-/etc/ssh/sshd_config.d}"
    local _drop="$_dropdir/00-a-box-key-only.conf"
    local _keys='' _home='' _cand
    local -a _homes=(/root "${HOME:-/root}")
    # Run via sudo, HOME is /root and the login user's keys live in
    # their own home; check SUDO_USER's authorized_keys too.
    if [[ "${SUDO_USER:-}" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]]; then
        _home=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
        [[ "$_home" == /* ]] && _homes+=("$_home")
    fi
    for _home in "${_homes[@]}"; do
        for _cand in "$_home/.ssh/authorized_keys" "$_home/.ssh/authorized_keys2"; do
            [[ -s "$_cand" ]] && { _keys="$_cand"; break 2; }
        done
    done
    [[ -n "$_keys" ]] || { msg "${RED}$(tr_msg opt_trial_no_key)${NC}"; return 1; }
    [[ ! -L "$_dropdir" ]] || return 1
    mkdir -p -- "$_dropdir" || return 1
    [[ ! -L "$_drop" ]] || return 1
    if [[ ! -f "$_drop" ]]; then
        # noclobber create: never truncate through a planted symlink.
        ( umask 077; set -C; : > "$_drop" ) 2>/dev/null || return 1
        chmod 600 "$_drop" || return 1
    fi
    opt_trial_begin 'ssh-key-only' "$_drop" 10 || return 1
    local _tmp
    _tmp=$(mktemp "$_dropdir/.a-box-key-only.XXXXXX") || { opt_trial_check_now || true; return 1; }
    if ! printf '# Managed by A-Box (trial: confirm within 10 minutes)\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' \
            > "$_tmp" || ! chmod 600 "$_tmp" || ! mv -f -- "$_tmp" "$_drop"; then
        rm -f -- "$_tmp"
        opt_trial_check_now || true
        return 1
    fi
    # sshd -t only proves the config parses; sshd -T proves the
    # effective values actually disable password/keyboard-interactive
    # auth (an earlier drop-in or main-config setting could win).
    local _eff=''
    _eff=$(sshd -T 2>/dev/null) || _eff=''
    if ! sshd -t 2>/dev/null \
       || ! grep -qi '^passwordauthentication no$' <<<"$_eff" \
       || ! grep -qi '^kbdinteractiveauthentication no$' <<<"$_eff"; then
        opt_trial_check_now || true
        msg "${RED}$(tr_msg opt_trial_sshd_bad)${NC}"; return 1
    fi
    if ! _opt_sshd_reload; then
        opt_trial_check_now || true
        msg "${RED}$(tr_msg opt_trial_sshd_bad)${NC}"; return 1
    fi
    msg "${YELLOW}$(tr_msg opt_trial_ssh_applied)${NC}"
}

# Force-expire the current trial (immediate rollback).
opt_trial_check_now() {
    local _f; _f=$(opt_trial_file)
    [[ -f "$_f" ]] || return 0
    local _tmp; _tmp=$(mktemp) || return 1
    jq '.deadline = 0' "$_f" > "$_tmp" 2>/dev/null && opt_write_state "$_f" < "$_tmp"
    rm -f -- "$_tmp"
    opt_trial_check
}

# ---------- 7. automatic security updates (opt-in, never reboot) ----------
opt_autoupdate_status() {
    case "${release:-}" in
        debian|ubuntu)
            [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]] \
                && grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null ;;
        centos|fedora)
            systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1 ;;
        alpine)
            [[ -f "${ABOX_AUTOUPDATE_PERIODIC_FILE:-/etc/periodic/daily/abox-apk-upgrade}" ]] ;;
        *) return 1 ;;
    esac
}

opt_autoupdate_enable() {
    init_system_environment >/dev/null 2>&1 || true
    case "${release:-}" in
        debian|ubuntu)
            install_optional_package unattended-upgrades || return 1
            cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF_AU'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF_AU
            cat > /etc/apt/apt.conf.d/52a-box-no-reboot <<'EOF_AU2'
// Managed by A-Box: security updates only, never auto-reboot.
Unattended-Upgrade::Automatic-Reboot "false";
EOF_AU2
            ;;
        centos|fedora)
            # Neon3: init_system_environment normalizes fedora to
            # centos, but keep the explicit case so a release value
            # of fedora (direct callers, future normalization
            # changes) takes the same dnf-automatic path instead of
            # "unsupported".
            install_optional_package dnf-automatic || return 1
            if [[ -f /etc/dnf/automatic.conf ]]; then
                sed -i 's/^upgrade_type.*/upgrade_type = security/' /etc/dnf/automatic.conf
                sed -i 's/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf
                sed -i 's/^reboot.*/reboot = never/' /etc/dnf/automatic.conf
            fi
            systemctl enable --now dnf-automatic.timer >/dev/null 2>&1 || return 1
            ;;
        alpine)
            local _periodic="${ABOX_AUTOUPDATE_PERIODIC_FILE:-/etc/periodic/daily/abox-apk-upgrade}"
            mkdir -p "$(dirname -- "$_periodic")" || return 1
            cat > "$_periodic" <<'EOF_APK'
#!/bin/sh
# Managed by A-Box: daily security upgrade, never reboot.
apk update >/dev/null 2>&1 && apk upgrade --available >/dev/null 2>&1
EOF_APK
            chmod 755 "$_periodic" || { rm -f -- "$_periodic"; return 1; }
            # Neon3: /etc/periodic only runs when a cron daemon is
            # actually running. Writing the script and claiming
            # success with crond stopped/disabled is a silent no-op;
            # enable+start the OpenRC cron unit (BusyBox crond by
            # default, cronie/dcron when installed) and roll the
            # script back when no scheduler can be verified.
            local _cron_unit='crond'
            if declare -F openrc_cron_service_name >/dev/null 2>&1; then
                _cron_unit=$(openrc_cron_service_name alpine)
            fi
            if command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
                if ! rc-update add "$_cron_unit" default >/dev/null 2>&1 \
                   || ! { rc-service "$_cron_unit" status >/dev/null 2>&1 \
                          || rc-service "$_cron_unit" start >/dev/null 2>&1 9>&- 10>&-; } \
                   || ! rc-service "$_cron_unit" status >/dev/null 2>&1; then
                    rm -f -- "$_periodic"
                    msg "${RED}$(tr_msg opt_autoupdate_crond_missing)${NC}" >&2
                    return 1
                fi
            elif command -v pgrep >/dev/null 2>&1 \
                 && { pgrep -x crond >/dev/null 2>&1 || pgrep -x cronie >/dev/null 2>&1 \
                      || pgrep -x dcron >/dev/null 2>&1; }; then
                : # a cron daemon is running without OpenRC tooling
            else
                rm -f -- "$_periodic"
                msg "${RED}$(tr_msg opt_autoupdate_crond_missing)${NC}" >&2
                return 1
            fi
            ;;
        *) msg "${RED}$(tr_msg opt_autoupdate_unsupported)${NC}"; return 1 ;;
    esac
    msg "${GREEN}$(tr_msg opt_autoupdate_on)${NC}"
}

opt_autoupdate_disable() {
    case "${release:-}" in
        debian|ubuntu) rm -f /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/52a-box-no-reboot ;;
        centos|fedora) systemctl disable --now dnf-automatic.timer >/dev/null 2>&1 || true ;;
        alpine) rm -f -- "${ABOX_AUTOUPDATE_PERIODIC_FILE:-/etc/periodic/daily/abox-apk-upgrade}" ;;
    esac
    msg "${GREEN}$(tr_msg opt_autoupdate_off)${NC}"
}

# ---------- periodic checks hung off the existing guard tick ----------
# Best-effort only: never fails the tick, never blocks quota work.
opt_periodic_checks() {
    opt_trial_check >/dev/null 2>&1 || true
    # reboot-required notice (daily dedupe)
    if [[ -e /var/run/reboot-required ]]; then
        opt_notify_once 'reboot-required' 86400 \
            "$(tr_msg opt_alert_reboot_title)" \
            "$(tr_msg opt_audit_reboot_pending)" >/dev/null 2>&1 || true
    fi
    # certificate expiry <14d (daily dedupe inside inventory)
    opt_cert_inventory >/dev/null 2>&1 || true
    # Hy2 quota warnings (read-only; daily dedupe inside reconcile)
    hy2_quota_reconcile >/dev/null 2>&1 || true
    # Reality patrol (hourly state gate inside)
    opt_reality_patrol >/dev/null 2>&1 || true
    return 0
}

# ---------- toolbox submenu ----------
diag_menu() {
    while true; do
        clear
        msg "${CYAN}1.${NC} $(tr_msg tb_diag_export)"
        msg "${CYAN}2.${NC} $(tr_msg opt_menu_audit)"
        msg "${CYAN}0.${NC} $(tr_msg back_to_parent)"
        local _c; read -r -p "$(tr_msg select_prompt) [0-2]: " _c || return 0
        _c=$(normalize_fa_ar_digits "${_c:-}")
        case "$_c" in
            1) export_diagnostic_bundle ;;
            2) opt_security_audit; pause_return ;;
            ""|0) return 0 ;;
            *) msg "${RED}$(tr_msg invalid_input): $_c${NC}"; sleep 1 ;;
        esac
    done
}
ssh_settings_menu() {
    while true; do
        clear
        msg "${CYAN}1.${NC} $(tr_msg ssh_key_only_item)"
        msg "${CYAN}2.${NC} $(tr_msg opt_menu_ssh_trial)"
        msg "${CYAN}3.${NC} $(tr_msg opt_menu_trial_confirm)"
        msg "${CYAN}0.${NC} $(tr_msg back_to_parent)"
        local _c; read -r -p "$(tr_msg select_prompt) [0-3]: " _c || return 0
        _c=$(normalize_fa_ar_digits "${_c:-}")
        case "$_c" in
            1) ssh_key_only_guide; pause_return ;;
            2) opt_ssh_key_only_trial || true; pause_return ;;
            3) opt_trial_confirm; pause_return ;;
            ""|0) return 0 ;;
            *) msg "${RED}$(tr_msg invalid_input): $_c${NC}"; sleep 1 ;;
        esac
    done
}

optbatch_menu() {
    while true; do
        clear
        msg "${BOLD}${GREEN}$(tr_msg opt_menu_title)${NC}"
        msg "${CYAN}1.${NC} $(tr_msg opt_menu_hy2_quota)"
        msg "${CYAN}2.${NC} $(tr_msg opt_menu_notify)"
        msg "${CYAN}3.${NC} $(tr_msg opt_menu_patrol)"
        msg "${CYAN}4.${NC} $(tr_msg opt_menu_audit)"
        msg "${CYAN}5.${NC} $(tr_msg opt_menu_ssh_trial)"
        msg "${CYAN}6.${NC} $(tr_msg opt_menu_trial_confirm)"
        if opt_autoupdate_status; then
            msg "${CYAN}7.${NC} $(tr_msg opt_menu_autoupdate_on)"
        else
            msg "${CYAN}7.${NC} $(tr_msg opt_menu_autoupdate_off)"
        fi
        msg "${CYAN}0.${NC} $(tr_msg back_to_parent)"
        local _choice; read -r -p "$(tr_msg select_prompt) [0-7]: " _choice || return 0
        _choice=$(normalize_fa_ar_digits "${_choice:-}")
        case "$_choice" in
            1)
                local _rc=0
                hy2_stats_ensure_config; _rc=$?
                if (( _rc == 3 )); then
                    msg "${YELLOW}$(tr_msg opt_hy2_stats_added)${NC}"
                    restart_service_soft hysteria >/dev/null 2>&1 || true
                    sleep 2
                fi
                hy2_quota_reconcile || true
                pause_return ;;
            2) opt_notify_menu; pause_return ;;
            3) opt_reality_patrol force || true; pause_return ;;
            4) opt_security_audit; pause_return ;;
            5) opt_ssh_key_only_trial || true; pause_return ;;
            6) opt_trial_confirm; pause_return ;;
            7)
                init_system_environment >/dev/null 2>&1 || true
                if opt_autoupdate_status; then opt_autoupdate_disable; else opt_autoupdate_enable || true; fi
                pause_return ;;
            ""|0) return 0 ;;
            *) msg "${RED}$(tr_msg invalid_input): $_choice${NC}"; sleep 1 ;;
        esac
    done
}
_TR_MSG['zh:tb_diag_export']='导出脱敏诊断包'
_TR_MSG['en:tb_diag_export']='Export redacted diagnostics'
_TR_MSG['zh-tw:tb_diag_export']='導出脫敏診斷包'
_TR_MSG['ru:tb_diag_export']='Экспорт обезличенной диагностики'
_TR_MSG['fa:tb_diag_export']='خروجی تشخیص عیب‌یابی پالایش‌شده'
_TR_MSG['ja:tb_diag_export']='匿名化診断パッケージのエクスポート'
_TR_MSG['zh:opt_menu_title']='安全与告警（正优化）'
_TR_MSG['en:opt_menu_title']='Safety & alerts (optimizations)'
_TR_MSG['zh-tw:opt_menu_title']='安全與警示（優化）'
_TR_MSG['ru:opt_menu_title']='Безопасность и оповещения (оптимизация)'
_TR_MSG['fa:opt_menu_title']='ایمنی و هشدارها (بهینه‌سازی‌ها)'
_TR_MSG['ja:opt_menu_title']='安全性とアラート（最適化）'
_TR_MSG['zh:opt_menu_hy2_quota']='看每个用户用了多少流量'
_TR_MSG['en:opt_menu_hy2_quota']='See how much traffic each user used'
_TR_MSG['zh-tw:opt_menu_hy2_quota']='看每個使用者用了多少流量'
_TR_MSG['ru:opt_menu_hy2_quota']='Посмотреть, сколько трафика использовал каждый пользователь'
_TR_MSG['fa:opt_menu_hy2_quota']='ببینید هر کاربر چه مقدار داده مصرف کرده است'
_TR_MSG['ja:opt_menu_hy2_quota']='各ユーザーのデータ通信量を確認する'
_TR_MSG['zh:opt_menu_notify']='出问题发消息提醒我（流量到80%等）'
_TR_MSG['en:opt_menu_notify']='Message me when something is wrong (e.g. traffic at 80%)'
_TR_MSG['zh-tw:opt_menu_notify']='出問題發訊息提醒我（流量到80%等）'
_TR_MSG['ru:opt_menu_notify']='Уведомлять о проблемах (например, трафик на 80%)'
_TR_MSG['fa:opt_menu_notify']='اگر مشکلی پیش آمد پیام بفرستید (مثلاً مصرف داده به ۸۰ درصد رسید)'
_TR_MSG['ja:opt_menu_notify']='問題が発生したら通知する（通信量80％など）'
_TR_MSG['zh:opt_menu_patrol']='Reality 借的网站失效自动换一个（立即检查）'
_TR_MSG['en:opt_menu_patrol']='Reality borrowed site down: auto-switch (check now)'
_TR_MSG['zh-tw:opt_menu_patrol']='Reality 借的網站失效自動換一個（立即檢查）'
_TR_MSG['ru:opt_menu_patrol']='Reality: сайт недоступен — автозамена (проверить сейчас)'
_TR_MSG['fa:opt_menu_patrol']='Reality: وب‌سایت قرضی از کار افتاد، خودکار عوض کن (بررسی فوری)'
_TR_MSG['ja:opt_menu_patrol']='Reality：借りているサイトが落ちたら自動切替（今すぐ確認）'
_TR_MSG['zh:opt_menu_audit']='检查服务器安不安全、证书还剩几天'
_TR_MSG['en:opt_menu_audit']='Check server safety and certificate days left'
_TR_MSG['zh-tw:opt_menu_audit']='檢查伺服器安不安全、憑證還剩幾天'
_TR_MSG['ru:opt_menu_audit']='Проверить безопасность сервера и срок сертификата'
_TR_MSG['fa:opt_menu_audit']='بررسی امنیت سرور و روزهای باقی‌مانده گواهی'
_TR_MSG['ja:opt_menu_audit']='サーバーの安全性と証明書の残り日数を確認'
_TR_MSG['zh:opt_menu_ssh_trial']='改设置先试10分钟，不行自动恢复（SSH只用密钥）'
_TR_MSG['en:opt_menu_ssh_trial']='Try for 10 minutes first, auto-revert if it fails (SSH key only)'
_TR_MSG['zh-tw:opt_menu_ssh_trial']='改設定先試10分鐘，不行自動恢復（SSH只用金鑰）'
_TR_MSG['ru:opt_menu_ssh_trial']='Сначала проба 10 минут, при неудаче автовосстановление (SSH только ключ)'
_TR_MSG['fa:opt_menu_ssh_trial']='اول ۱۰ دقیقه آزمایشی، اگر نشد خودکار برگردد (SSH فقط کلید)'
_TR_MSG['ja:opt_menu_ssh_trial']='まず10分試して、だめなら自動復旧（SSHは鍵のみ）'
_TR_MSG['zh:opt_menu_trial_confirm']='确认试运行没问题（新窗口能登再确认）'
_TR_MSG['en:opt_menu_trial_confirm']='Confirm the trial works (log in from a new window first)'
_TR_MSG['zh-tw:opt_menu_trial_confirm']='確認試運行沒問題（新視窗能登再確認）'
_TR_MSG['ru:opt_menu_trial_confirm']='Подтвердить пробу (сначала вход в новом окне)'
_TR_MSG['fa:opt_menu_trial_confirm']='تأیید آزمایشی درست است (اول از پنجره جدید وارد شوید)'
_TR_MSG['ja:opt_menu_trial_confirm']='試行に問題なしを確認（新しいウィンドウでログイン後）'
_TR_MSG['zh:opt_menu_autoupdate_on']='系统自动打安全补丁：开（点此关闭，永不自动重启）'
_TR_MSG['en:opt_menu_autoupdate_on']='Auto security patches: ON (tap to disable, never auto-reboots)'
_TR_MSG['zh-tw:opt_menu_autoupdate_on']='系統自動打安全補丁：開（點此關閉，永不自動重啟）'
_TR_MSG['ru:opt_menu_autoupdate_on']='Автопатчи безопасности: ВКЛ (нажмите, чтобы выключить)'
_TR_MSG['fa:opt_menu_autoupdate_on']='وصله امنیتی خودکار: روشن (برای خاموش کردن بزنید)'
_TR_MSG['ja:opt_menu_autoupdate_on']='セキュリティパッチ自動適用：オン（タップでオフ）'
_TR_MSG['zh:opt_menu_autoupdate_off']='系统自动打安全补丁：关（点此开启，永不自动重启）'
_TR_MSG['en:opt_menu_autoupdate_off']='Auto security patches: OFF (tap to enable, never auto-reboots)'
_TR_MSG['zh-tw:opt_menu_autoupdate_off']='系統自動打安全補丁：關（點此開啟，永不自動重啟）'
_TR_MSG['ru:opt_menu_autoupdate_off']='Автопатчи безопасности: ВЫКЛ (нажмите, чтобы включить)'
_TR_MSG['fa:opt_menu_autoupdate_off']='وصله امنیتی خودکار: خاموش (برای روشن کردن بزنید)'
_TR_MSG['ja:opt_menu_autoupdate_off']='セキュリティパッチ自動適用：オフ（タップでオン）'
_TR_MSG['zh:opt_hy2_stats_unavail']='读不到 Hysteria 2 流量统计（服务没跑或统计接口没开）。'
_TR_MSG['en:opt_hy2_stats_unavail']='Cannot read Hysteria 2 traffic stats (service down or stats API not enabled).'
_TR_MSG['zh-tw:opt_hy2_stats_unavail']='無法讀取 Hysteria 2 的流量統計資料（服務中斷或未啟用統計 API）。'
_TR_MSG['ru:opt_hy2_stats_unavail']='Не удаётся получить статистику трафика Hysteria 2 (сервис не работает или API статистики не включен).'
_TR_MSG['fa:opt_hy2_stats_unavail']='نمی‌توان آمار ترافیک Hysteria 2 را بخواند (سرویس از کار افتاده یا API آمار فعال نیست).'
_TR_MSG['ja:opt_hy2_stats_unavail']='「Hysteria 2」のトラフィック統計を読み取れません（サービスが停止しているか、統計APIが有効になっていません）。'
_TR_MSG['zh:opt_hy2_no_registry']='没有 Hysteria 2 多用户记录。'
_TR_MSG['en:opt_hy2_no_registry']='No Hysteria 2 multi-user registry found.'
_TR_MSG['zh-tw:opt_hy2_no_registry']='沒有 Hysteria 2 多使用者記錄。'
_TR_MSG['ru:opt_hy2_no_registry']='Реестр Hysteria 2 для нескольких пользователей не найден.'
_TR_MSG['fa:opt_hy2_no_registry']='هیچ رجیستری چندکاربره Hysteria 2 یافت نشد.'
_TR_MSG['ja:opt_hy2_no_registry']='Hysteria 2 のマルチユーザーレジストリが見つかりませんでした。'
_TR_MSG['zh:opt_hy2_quota_line']='用户 %s：已用 %s GB / 限额 %s GB（%s%%）'
_TR_MSG['en:opt_hy2_quota_line']='User %s: used %s GB / quota %s GB (%s%%)'
_TR_MSG['zh-tw:opt_hy2_quota_line']='使用者 %s：已使用 %s GB / 配額 %s GB (%s%%)'
_TR_MSG['ru:opt_hy2_quota_line']='Пользователь %s: использовано %s ГБ / квота %s ГБ (%s%%)'
_TR_MSG['fa:opt_hy2_quota_line']='کاربر %s: مصرف %s گیگابایت / سهمیه %s گیگابایت (%s%%)'
_TR_MSG['ja:opt_hy2_quota_line']='ユーザー %s：使用量 %s GB / 割り当て量 %s GB (%s%%)'
_TR_MSG['zh:opt_hy2_readonly_note']='只读对账：只提醒不踢人、不停用；限额硬执行等数字验准后再开。'
_TR_MSG['en:opt_hy2_readonly_note']='Read-only reconciliation: warns only, never kicks or disables; hard quota waits until the numbers are proven.'
_TR_MSG['zh-tw:opt_hy2_readonly_note']='唯讀對帳：僅發出警告，絕不強制踢出或停用；硬配額會等待直至數據得到證實。'
_TR_MSG['ru:opt_hy2_readonly_note']='Сверка в режиме «только для чтения»: только выдает предупреждения, никогда не исключает и не блокирует; жесткая квота ожидает, пока данные не будут подтверждены.'
_TR_MSG['fa:opt_hy2_readonly_note']='سازگارسازی فقط-خواندنی: تنها هشدار می‌دهد، هرگز قطع یا غیرفعال نمی‌کند؛ سهمیه سخت تا زمانی که اعداد اثبات شوند صبر می‌کند.'
_TR_MSG['ja:opt_hy2_readonly_note']='読み取り専用の調整：警告のみを行い、強制終了や無効化は決して行わない。ハードクォータは、数値が確認されるまで待機する。'
_TR_MSG['zh:opt_hy2_stats_added']='已给 Hysteria 2 配置加上本机流量统计接口，正在重启生效。'
_TR_MSG['en:opt_hy2_stats_added']='Added the loopback traffic-stats API to the Hysteria 2 config; restarting to apply.'
_TR_MSG['zh-tw:opt_hy2_stats_added']='已將迴路流量統計 API 新增至 Hysteria 2 設定中；正在重新啟動以套用設定。'
_TR_MSG['ru:opt_hy2_stats_added']='В конфигурацию Hysteria 2 добавлен API статистики трафика loopback; выполняется перезапуск для применения изменений.'
_TR_MSG['fa:opt_hy2_stats_added']='API آمار ترافیک لوپ‌بک را به پیکربندی Hysteria 2 اضافه کردم؛ برای اعمال تغییرات در حال راه‌اندازی مجدد است.'
_TR_MSG['ja:opt_hy2_stats_added']='Hysteria 2 の設定にループバックのトラフィック統計 API を追加しました。適用するために再起動します。'
_TR_MSG['zh:opt_notify_title']='出站告警'
_TR_MSG['en:opt_notify_title']='Outbound alerts'
_TR_MSG['zh-tw:opt_notify_title']='外發警示'
_TR_MSG['ru:opt_notify_title']='Исходящие оповещения'
_TR_MSG['fa:opt_notify_title']='هشدارهای خروجی'
_TR_MSG['ja:opt_notify_title']='送信アラート'
_TR_MSG['zh:opt_notify_explain']='出事时主动通知你（服务异常、证书快到期、流量到 80%、需要重启）。只通知，不远程管理；消息不带节点密码和链接。'
_TR_MSG['en:opt_notify_explain']='Get notified on trouble (service issues, certificate expiring, traffic at 80%, reboot needed). Notify-only, no remote management; messages never carry node passwords or links.'
_TR_MSG['zh-tw:opt_notify_explain']='當發生異常狀況時（服務問題、憑證即將過期、流量達 80%、需重新啟動）會收到通知。僅提供通知功能，不包含遠端管理；訊息中絕不會包含節點密碼或連結。'
_TR_MSG['ru:opt_notify_explain']='Получайте уведомления о сбоях (проблемы с обслуживанием, истечение срока действия сертификата, загрузка на уровне 80 %, необходимость перезагрузки). Только уведомления, без удаленного управления; сообщения никогда не содержат паролей узлов или ссылок.'
_TR_MSG['fa:opt_notify_explain']='برای مشکلات اعلان دریافت کنید (مسائل سرویس، انقضای گواهی، ترافیک ۸۰٪، نیاز به راه‌اندازی مجدد). فقط اعلان، بدون مدیریت از راه دور؛ پیام‌ها هرگز حاوی رمزهای عبور گره یا لینک‌ها نیستند.'
_TR_MSG['ja:opt_notify_explain']='トラブル（サービス障害、証明書の有効期限切れ、トラフィックが80%に達した場合、再起動が必要な場合など）が発生した際に通知を受け取れます。通知のみであり、リモート管理機能はありません。メッセージにはノードのパスワードやリンクは一切含まれません。'
_TR_MSG['zh:opt_notify_current']='当前已设置渠道：%s'
_TR_MSG['en:opt_notify_current']='Configured channels: %s'
_TR_MSG['zh-tw:opt_notify_current']='已設定的頻道：%s'
_TR_MSG['ru:opt_notify_current']='Настроенные каналы: %s'
_TR_MSG['fa:opt_notify_current']='کانال‌های پیکربندی‌شده: %s'
_TR_MSG['ja:opt_notify_current']='設定済みのチャンネル：%s'
_TR_MSG['zh:opt_notify_none']='还没设置任何告警渠道。'
_TR_MSG['en:opt_notify_none']='No alert channel configured yet.'
_TR_MSG['zh-tw:opt_notify_none']='尚未設定任何警示頻道。'
_TR_MSG['ru:opt_notify_none']='Канал оповещений пока не настроен.'
_TR_MSG['fa:opt_notify_none']='هنوز هیچ کانال هشداری پیکربندی نشده است.'
_TR_MSG['ja:opt_notify_none']='まだアラートチャネルは設定されていません。'
_TR_MSG['zh:opt_notify_test']='发送测试告警'
_TR_MSG['en:opt_notify_test']='Send a test alert'
_TR_MSG['zh-tw:opt_notify_test']='發送測試警報'
_TR_MSG['ru:opt_notify_test']='Отправить тестовое оповещение'
_TR_MSG['fa:opt_notify_test']='ارسال یک هشدار آزمایشی'
_TR_MSG['ja:opt_notify_test']='テストアラートを送信する'
_TR_MSG['zh:opt_notify_test_body']='这是一条 A-Box 测试告警，收到说明渠道通了。'
_TR_MSG['en:opt_notify_test_body']='This is an A-Box test alert; receiving it means the channel works.'
_TR_MSG['zh-tw:opt_notify_test_body']='這是 A-Box 測試警示；收到此訊息表示該頻道運作正常。'
_TR_MSG['ru:opt_notify_test_body']='Это тестовое оповещение A-Box; его получение означает, что канал работает.'
_TR_MSG['fa:opt_notify_test_body']='این یک هشدار تست A-Box است؛ دریافت آن به معنای کارکرد کانال است.'
_TR_MSG['ja:opt_notify_test_body']='これはA-Boxのテストアラートです。このアラートを受信したということは、チャンネルが正常に動作していることを意味します。'
_TR_MSG['zh:opt_notify_test_ok']='测试告警已发送。'
_TR_MSG['en:opt_notify_test_ok']='Test alert sent.'
_TR_MSG['zh-tw:opt_notify_test_ok']='已發送測試警報。'
_TR_MSG['ru:opt_notify_test_ok']='Отправлено тестовое оповещение.'
_TR_MSG['fa:opt_notify_test_ok']='هشدار آزمون ارسال شد.'
_TR_MSG['ja:opt_notify_test_ok']='テストアラートを送信しました。'
_TR_MSG['zh:opt_notify_test_fail']='测试告警发送失败，请检查设置。'
_TR_MSG['en:opt_notify_test_fail']='Test alert failed; check the settings.'
_TR_MSG['zh-tw:opt_notify_test_fail']='測試警示失敗；請檢查設定。'
_TR_MSG['ru:opt_notify_test_fail']='Тестовое оповещение не прошло; проверьте настройки.'
_TR_MSG['fa:opt_notify_test_fail']='هشدار تست ناموفق بود؛ تنظیمات را بررسی کنید.'
_TR_MSG['ja:opt_notify_test_fail']='テストアラートが失敗しました。設定を確認してください。'
_TR_MSG['zh:opt_notify_clear']='清除全部告警设置'
_TR_MSG['en:opt_notify_clear']='Clear all alert settings'
_TR_MSG['zh-tw:opt_notify_clear']='清除所有警示設定'
_TR_MSG['ru:opt_notify_clear']='Сбросить все настройки оповещений'
_TR_MSG['fa:opt_notify_clear']='تمامی تنظیمات هشدار را پاک کنید'
_TR_MSG['ja:opt_notify_clear']='すべてのアラート設定をクリアする'
_TR_MSG['zh:opt_notify_cleared']='告警设置已清除。'
_TR_MSG['en:opt_notify_cleared']='Alert settings cleared.'
_TR_MSG['zh-tw:opt_notify_cleared']='警示設定已清除。'
_TR_MSG['ru:opt_notify_cleared']='Настройки оповещений сброшены.'
_TR_MSG['fa:opt_notify_cleared']='تنظیمات هشدار پاک شد.'
_TR_MSG['ja:opt_notify_cleared']='アラート設定がリセットされました。'
_TR_MSG['zh:opt_notify_tg_token']='Telegram 机器人 token'
_TR_MSG['en:opt_notify_tg_token']='Telegram bot token'
_TR_MSG['zh-tw:opt_notify_tg_token']='Telegram 機器人代幣'
_TR_MSG['ru:opt_notify_tg_token']='Токен бота в Telegram'
_TR_MSG['fa:opt_notify_tg_token']='توکن ربات تلگرام'
_TR_MSG['ja:opt_notify_tg_token']='Telegramボットのトークン'
_TR_MSG['zh:opt_notify_tg_chat']='Telegram chat_id'
_TR_MSG['en:opt_notify_tg_chat']='Telegram chat_id'
_TR_MSG['zh-tw:opt_notify_tg_chat']='Telegram 聊天室 ID'
_TR_MSG['ru:opt_notify_tg_chat']='ID чата в Telegram'
_TR_MSG['fa:opt_notify_tg_chat']='تلگرام چت_id'
_TR_MSG['ja:opt_notify_tg_chat']='TelegramのチャットID'
_TR_MSG['zh:opt_saved']='已保存。'
_TR_MSG['en:opt_saved']='Saved.'
_TR_MSG['zh-tw:opt_saved']='已儲存。'
_TR_MSG['ru:opt_saved']='Сохранено.'
_TR_MSG['fa:opt_saved']='ذخیره شد'
_TR_MSG['ja:opt_saved']='保存されました。'
_TR_MSG['zh:opt_cert_title']='证书清单'
_TR_MSG['en:opt_cert_title']='Certificate inventory'
_TR_MSG['zh-tw:opt_cert_title']='憑證清單'
_TR_MSG['ru:opt_cert_title']='Перечень сертификатов'
_TR_MSG['fa:opt_cert_title']='موجودی گواهی‌نامه‌ها'
_TR_MSG['ja:opt_cert_title']='証明書の一覧'
_TR_MSG['zh:opt_cert_line']='%s（%s）剩余 %s 天'
_TR_MSG['en:opt_cert_line']='%s (%s) %s days left'
_TR_MSG['zh-tw:opt_cert_line']='%s（%s）剩餘 %s 天'
_TR_MSG['ru:opt_cert_line']='%s (%s) осталось %s дней'
_TR_MSG['fa:opt_cert_line']='%s (%s) %s روز باقی مانده'
_TR_MSG['ja:opt_cert_line']='%s (%s) %s日残っています'
_TR_MSG['zh:opt_cert_none']='没找到 A-Box 管理的证书。'
_TR_MSG['en:opt_cert_none']='No A-Box managed certificates found.'
_TR_MSG['zh-tw:opt_cert_none']='未找到任何由 A-Box 管理的憑證。'
_TR_MSG['ru:opt_cert_none']='Сертификаты, управляемые A-Box, не найдены.'
_TR_MSG['fa:opt_cert_none']='هیچ گواهی مدیریت‌شده‌ای از A-Box یافت نشد.'
_TR_MSG['ja:opt_cert_none']='A-Boxで管理されている証明書は見つかりませんでした。'
_TR_MSG['zh:opt_audit_title']='只读安全审计'
_TR_MSG['en:opt_audit_title']='Read-only security audit'
_TR_MSG['zh-tw:opt_audit_title']='唯讀安全稽核'
_TR_MSG['ru:opt_audit_title']='Аудит безопасности в режиме «только для чтения»'
_TR_MSG['fa:opt_audit_title']='بازرسی امنیتی فقط-خواندنی'
_TR_MSG['ja:opt_audit_title']='読み取り専用のセキュリティ監査'
_TR_MSG['zh:opt_audit_readonly']='只看不改：下面是当前真实状态。'
_TR_MSG['en:opt_audit_readonly']='Look, do not touch: current real state below.'
_TR_MSG['zh-tw:opt_audit_readonly']='請看，請勿觸摸：以下為當前實際狀況。'
_TR_MSG['ru:opt_audit_readonly']='Смотрите, не трогайте: текущее реальное состояние приведено ниже.'
_TR_MSG['fa:opt_audit_readonly']='ببین، دست نزن: وضعیت فعلی در زیر.'
_TR_MSG['ja:opt_audit_readonly']='「見るだけ、触らないで」：現在の実際の状況は以下の通りです。'
_TR_MSG['zh:opt_audit_sshd']='SSH 实际设置：%s'
_TR_MSG['en:opt_audit_sshd']='Effective SSH settings: %s'
_TR_MSG['zh-tw:opt_audit_sshd']='有效的 SSH 設定：%s'
_TR_MSG['ru:opt_audit_sshd']='Эффективные настройки SSH: %s'
_TR_MSG['fa:opt_audit_sshd']='تنظیمات مؤثر SSH: %s'
_TR_MSG['ja:opt_audit_sshd']='有効なSSH設定：%s'
_TR_MSG['zh:opt_audit_f2b']='Fail2Ban 监狱：%s'
_TR_MSG['en:opt_audit_f2b']='Fail2Ban jails: %s'
_TR_MSG['zh-tw:opt_audit_f2b']='Fail2Ban 封禁清單：%s'
_TR_MSG['ru:opt_audit_f2b']='Блокировки Fail2Ban: %s'
_TR_MSG['fa:opt_audit_f2b']='زندان‌های Fail2Ban: %s'
_TR_MSG['ja:opt_audit_f2b']='Fail2Banのブロックリスト：%s'
_TR_MSG['zh:opt_audit_absent']='未安装'
_TR_MSG['en:opt_audit_absent']='not installed'
_TR_MSG['zh-tw:opt_audit_absent']='尚未安裝'
_TR_MSG['ru:opt_audit_absent']='не установлено'
_TR_MSG['fa:opt_audit_absent']='نصب نشده'
_TR_MSG['ja:opt_audit_absent']='インストールされていません'
_TR_MSG['zh:opt_audit_ports']='监听端口：%s'
_TR_MSG['en:opt_audit_ports']='Listening ports: %s'
_TR_MSG['zh-tw:opt_audit_ports']='監聽埠：%s'
_TR_MSG['ru:opt_audit_ports']='Порты прослушивания: %s'
_TR_MSG['fa:opt_audit_ports']='پورت‌های شنود: %s'
_TR_MSG['ja:opt_audit_ports']='リスニングポート：%s'
_TR_MSG['zh:opt_audit_disk']='根分区：%s'
_TR_MSG['en:opt_audit_disk']='Root filesystem: %s'
_TR_MSG['zh-tw:opt_audit_disk']='根檔案系統：%s'
_TR_MSG['ru:opt_audit_disk']='Корневая файловая система: %s'
_TR_MSG['fa:opt_audit_disk']='نظام فایل ریشه: %s'
_TR_MSG['ja:opt_audit_disk']='ルートファイルシステム: %s'
_TR_MSG['zh:opt_audit_reboot_pending']='系统有更新需要重启（不会自动重启，找个方便时间手动重启）。'
_TR_MSG['en:opt_audit_reboot_pending']='A system update needs a reboot (never automatic; reboot manually when convenient).'
_TR_MSG['zh-tw:opt_audit_reboot_pending']='系統更新後需要重新開機（絕不會自動執行；請在方便時手動重新開機）。'
_TR_MSG['ru:opt_audit_reboot_pending']='Для обновления системы требуется перезагрузка (она никогда не выполняется автоматически; перезагрузите систему вручную, когда вам будет удобно).'
_TR_MSG['fa:opt_audit_reboot_pending']='برای به‌روزرسانی سیستم نیاز به راه‌اندازی مجدد است (هرگز به‌صورت خودکار انجام نمی‌شود؛ در صورت امکان به‌صورت دستی راه‌اندازی مجدد را انجام دهید).'
_TR_MSG['ja:opt_audit_reboot_pending']='システムの更新には再起動が必要です（自動で行われることはありません。都合の良い時に手動で再起動してください）。'
_TR_MSG['zh:opt_audit_core_ok']='核心 %s 版本 %s（在安全下限之上）'
_TR_MSG['en:opt_audit_core_ok']='Core %s version %s (above the safety floor)'
_TR_MSG['zh-tw:opt_audit_core_ok']='核心 %s 版本 %s（高於安全下限）'
_TR_MSG['ru:opt_audit_core_ok']='Базовая версия %s %s (выше минимального безопасного уровня)'
_TR_MSG['fa:opt_audit_core_ok']='هسته %s نسخه %s (بالاتر از کف ایمنی)'
_TR_MSG['ja:opt_audit_core_ok']='コア %s バージョン %s（セーフティフロアを上回る）'
_TR_MSG['zh:opt_audit_core_below']='核心 %s 版本 %s 低于安全下限 %s，请升级，不要回退到这个版本。'
_TR_MSG['en:opt_audit_core_below']='Core %s version %s is below the safety floor %s; upgrade, do not roll back to it.'
_TR_MSG['zh-tw:opt_audit_core_below']='核心 %s 版本 %s 低於安全下限 %s；請進行升級，切勿回滾至該版本。'
_TR_MSG['ru:opt_audit_core_below']='Версия ядра %s %s ниже минимального безопасного уровня %s; выполните обновление, не возвращайтесь к этой версии.'
_TR_MSG['fa:opt_audit_core_below']='نسخهٔ اصلی %s نسخهٔ %s زیر حداقل ایمنی %s است؛ ارتقا دهید، به آن بازنگردید.'
_TR_MSG['ja:opt_audit_core_below']='Core %s のバージョン %s は、安全基準 %s を下回っています。アップグレードを行ってください。このバージョンへのロールバックは行わないでください。'
_TR_MSG['zh:opt_patrol_line']='巡检 %s/%s 目标 %s：等级 %s，连续失败 %s 次'
_TR_MSG['en:opt_patrol_line']='Patrol %s/%s target %s: tier %s, %s consecutive failures'
_TR_MSG['zh-tw:opt_patrol_line']='巡邏 %s/%s 目標 %s：等級 %s，連續 %s 次失敗'
_TR_MSG['ru:opt_patrol_line']='Патруль %s/%s, цель %s: уровень %s, %s последовательных неудач'
_TR_MSG['fa:opt_patrol_line']='گشت %s/%s هدف %s: سطح %s، %s شکست‌های متوالی'
_TR_MSG['ja:opt_patrol_line']='パトロール %s/%s ターゲット %s：ティア %s、%s 回連続の失敗'
_TR_MSG['zh:opt_patrol_no_candidate']='Reality 目标 %s 连续巡检失败，且没有已验证的备用目标可换，请进 SNI 优选手动换。'
_TR_MSG['en:opt_patrol_no_candidate']='Reality target %s keeps failing patrol and no verified backup target is available; pick one manually in SNI selection.'
_TR_MSG['zh-tw:opt_patrol_no_candidate']='Reality 目標 %s 持續巡檢失敗，且沒有已驗證的備用目標可換，請進 SNI 優選手動換。'
_TR_MSG['ru:opt_patrol_no_candidate']='Цель Reality %s постоянно не проходит патрульную проверку, и проверенной запасной цели нет; выберите её вручную в меню выбора SNI.'
_TR_MSG['fa:opt_patrol_no_candidate']='هدف Reality %s همچنان در گشت‌زنی شکست می‌خورد و هیچ هدف پشتیبان تأییدشده‌ای در دسترس نیست؛ یکی را به‌صورت دستی در انتخاب SNI انتخاب کنید.'
_TR_MSG['ja:opt_patrol_no_candidate']='Reality ターゲット %s はパトロールに繰り返し失敗しており、検証済みのバックアップターゲットも利用できません。SNI 選択画面で手動で1つ選択してください。'
_TR_MSG['zh:opt_patrol_candidate_bad']='备用目标 %s 巡检等级 %s 不合格，未切换。'
_TR_MSG['en:opt_patrol_candidate_bad']='Backup target %s probes tier %s, not good enough; not switching.'
_TR_MSG['zh-tw:opt_patrol_candidate_bad']='備份目標 %s 偵測到層級 %s，表現未達標；不會進行切換。'
_TR_MSG['ru:opt_patrol_candidate_bad']='Цель резервного копирования %s проверяет уровень %s, что недостаточно; переключение не происходит.'
_TR_MSG['fa:opt_patrol_candidate_bad']='هدف پشتیبان %s لایه %s را بررسی می‌کند، کافی نیست؛ سوئیچ نمی‌کند.'
_TR_MSG['ja:opt_patrol_candidate_bad']='バックアップ先 %s がティア %s を検出しましたが、不十分です。切り替えを行いません。'
_TR_MSG['zh:opt_patrol_switched']='Reality 目标已从 %s 自动切换到已验证的 %s，客户端链接里的 sni 需要同步更新。'
_TR_MSG['en:opt_patrol_switched']='Reality target auto-switched from %s to verified %s; update the sni in client links to match.'
_TR_MSG['zh-tw:opt_patrol_switched']='Reality 目標已從 %s 自動切換到已驗證的 %s，客戶端連結裡的 sni 需要同步更新。'
_TR_MSG['ru:opt_patrol_switched']='Цель Reality автоматически переключена с %s на проверенную %s; обновите sni в клиентских ссылках.'
_TR_MSG['fa:opt_patrol_switched']='هدف Reality به‌طور خودکار از %s به %s تأییدشده سوئیچ شد؛ sni در لینک‌های کلاینت را برای مطابقت به‌روزرسانی کنید.'
_TR_MSG['ja:opt_patrol_switched']='Reality ターゲットが %s から検証済みの %s に自動切り替えられました。これに合わせて、クライアントリンクの SNI を更新してください。'
_TR_MSG['zh:opt_patrol_switch_fail']='Reality 目标从 %s 切换到 %s 失败，已保持原样。'
_TR_MSG['en:opt_patrol_switch_fail']='Switching Reality target from %s to %s failed; original kept.'
_TR_MSG['zh-tw:opt_patrol_switch_fail']='Reality 目標從 %s 切換至 %s 失敗，已保持原樣。'
_TR_MSG['ru:opt_patrol_switch_fail']='Не удалось сменить цель Reality с %s на %s; сохранена исходная цель.'
_TR_MSG['fa:opt_patrol_switch_fail']='تغییر هدف Reality از %s به %s ناموفق بود؛ هدف اصلی حفظ شد.'
_TR_MSG['ja:opt_patrol_switch_fail']='Reality ターゲットを %s から %s へ切り替えることに失敗しました。元のターゲットが維持されました。'
_TR_MSG['zh:opt_trial_none']='当前没有待确认的试运行变更。'
_TR_MSG['en:opt_trial_none']='No trial change awaiting confirmation.'
_TR_MSG['zh-tw:opt_trial_none']='尚無待確認的試用變更。'
_TR_MSG['ru:opt_trial_none']='Изменения в версии не требуют подтверждения.'
_TR_MSG['fa:opt_trial_none']='هیچ تغییر دادرسی در انتظار تأیید نیست.'
_TR_MSG['ja:opt_trial_none']='確認待ちの試験的な変更はありません。'
_TR_MSG['zh:opt_trial_already_pending']='已有一个试运行变更待确认，先确认或等它自动恢复，再开始新的试运行。'
_TR_MSG['en:opt_trial_already_pending']='A trial change is already awaiting confirmation; confirm it or let it auto-revert before starting a new trial.'
_TR_MSG['zh-tw:opt_trial_already_pending']='已有一個試運行變更待確認，先確認或等它自動恢復，再開始新的試運行。'
_TR_MSG['ru:opt_trial_already_pending']='Пробное изменение уже ожидает подтверждения; подтвердите его или дождитесь автовосстановления перед новой пробой.'
_TR_MSG['fa:opt_trial_already_pending']='یک تغییر آزمایشی در انتظار تأیید است؛ پیش از شروع آزمایشی جدید آن را تأیید کنید یا منتظر بازگشت خودکار بمانید.'
_TR_MSG['ja:opt_trial_already_pending']='確認待ちの試行変更が既にあります。新しい試行を始める前に確認するか、自動復旧を待ってください。'
_TR_MSG['zh:opt_trial_confirmed']='试运行变更已确认保留：%s'
_TR_MSG['en:opt_trial_confirmed']='Trial change confirmed and kept: %s'
_TR_MSG['zh-tw:opt_trial_confirmed']='試行變更已確認並保留：%s'
_TR_MSG['ru:opt_trial_confirmed']='Изменение в пробной версии подтверждено и сохранено: %s'
_TR_MSG['fa:opt_trial_confirmed']='تغییر آزمایشی تأیید و حفظ شد: %s'
_TR_MSG['ja:opt_trial_confirmed']='試行の変更が確認され、そのまま維持されました：%s'
_TR_MSG['zh:opt_trial_rolled_back']='试运行变更 %s 超时没确认，已自动恢复原样。'
_TR_MSG['en:opt_trial_rolled_back']='Trial change %s was not confirmed in time and has been reverted automatically.'
_TR_MSG['zh-tw:opt_trial_rolled_back']='試行變更 %s 未及時確認，已自動還原。'
_TR_MSG['ru:opt_trial_rolled_back']='Пробное изменение %s не было своевременно подтверждено и было автоматически отменено.'
_TR_MSG['fa:opt_trial_rolled_back']='تغییر آزمایشی %s به‌موقع تأیید نشد و به‌طور خودکار لغو شد.'
_TR_MSG['ja:opt_trial_rolled_back']='変更の試行 %s は期限内に確認されなかったため、自動的に元に戻されました。'
_TR_MSG['zh:opt_trial_no_key']='没找到 SSH 公钥，先把公钥装好再开只用密钥登录，免得把自己锁在门外。'
_TR_MSG['en:opt_trial_no_key']='No SSH public key found; install your key first so key-only login does not lock you out.'
_TR_MSG['zh-tw:opt_trial_no_key']='未找到 SSH 公鑰；請先安裝您的金鑰，以免因僅使用金鑰登入而無法登入。'
_TR_MSG['ru:opt_trial_no_key']='Открытый ключ SSH не найден; сначала установите свой ключ, чтобы не оказаться заблокированным при входе в систему только с помощью ключа.'
_TR_MSG['fa:opt_trial_no_key']='هیچ کلید عمومی SSH یافت نشد؛ ابتدا کلید خود را نصب کنید تا ورود تنها با کلید شما را قفل نکند.'
_TR_MSG['ja:opt_trial_no_key']='SSHの公開鍵が見つかりませんでした。鍵のみによるログインでアクセスできなくなるのを防ぐため、まず鍵をインストールしてください。'
_TR_MSG['zh:opt_trial_sshd_bad']='SSH 配置校验没过，已自动恢复原样。'
_TR_MSG['en:opt_trial_sshd_bad']='SSH config validation failed; original restored automatically.'
_TR_MSG['zh-tw:opt_trial_sshd_bad']='SSH 設定驗證失敗；已自動還原原始設定。'
_TR_MSG['ru:opt_trial_sshd_bad']='Проверка конфигурации SSH завершилась с ошибкой; исходная конфигурация была восстановлена автоматически.'
_TR_MSG['fa:opt_trial_sshd_bad']='اعتبارسنجی پیکربندی SSH ناموفق بود؛ نسخهٔ اصلی به‌طور خودکار بازیابی شد.'
_TR_MSG['ja:opt_trial_sshd_bad']='SSH設定の検証に失敗しました。元の設定が自動的に復元されました。'
_TR_MSG['zh:opt_trial_ssh_applied']='已切换为只用密钥登录（试运行 10 分钟）。请新开一个 SSH 会话确认能登，然后回来选确认；不确认会自动恢复密码登录。'
_TR_MSG['en:opt_trial_ssh_applied']='Key-only SSH login applied as a 10-minute trial. Open a fresh SSH session to confirm you can log in, then confirm here; otherwise password login is restored automatically.'
_TR_MSG['zh-tw:opt_trial_ssh_applied']='已啟用「僅使用金鑰」的 SSH 登入功能，作為為期 10 分鐘的試用。請開啟一個新的 SSH 連線以確認您能成功登入，然後在此處確認；否則系統將自動恢復密碼登入。'
_TR_MSG['ru:opt_trial_ssh_applied']='Вход в SSH только с помощью ключа активирован в качестве 10-минутной пробной версии. Откройте новый сеанс SSH, чтобы убедиться, что вы можете войти в систему, а затем подтвердите это здесь; в противном случае вход с помощью пароля будет восстановлен автоматически.'
_TR_MSG['fa:opt_trial_ssh_applied']='ورود SSH تنها با کلید به مدت ۱۰ دقیقه اعمال شد. یک جلسه SSH جدید باز کنید تا مطمئن شوید می‌توانید وارد شوید، سپس اینجا را تأیید کنید؛ در غیر این صورت ورود با رمز عبور به‌طور خودکار بازیابی می‌شود.'
_TR_MSG['ja:opt_trial_ssh_applied']='鍵のみによるSSHログインが10分間の試用として適用されました。新しいSSHセッションを開いてログインできることを確認し、ここで確認を行ってください。確認を行わない場合、自動的にパスワードログインに戻ります。'
_TR_MSG['zh:opt_autoupdate_on']='系统自动安全更新已开启（只装安全更新，永不自动重启，需要重启时会告警）。'
_TR_MSG['en:opt_autoupdate_on']='Automatic security updates enabled (security only, never auto-reboots; you will be alerted when a reboot is needed).'
_TR_MSG['zh-tw:opt_autoupdate_on']='已啟用自動安全性更新（僅限安全性更新，絕不會自動重新啟動；當需要重新啟動時，系統會通知您）。'
_TR_MSG['ru:opt_autoupdate_on']='Включены автоматические обновления безопасности (только обновления безопасности, автоматическая перезагрузка не производится; при необходимости перезагрузки вы получите соответствующее уведомление).'
_TR_MSG['fa:opt_autoupdate_on']='به‌روزرسانی‌های امنیتی خودکار فعال است (فقط امنیت، هرگز راه‌اندازی مجدد خودکار انجام نمی‌شود؛ هنگام نیاز به راه‌اندازی مجدد به شما اطلاع داده خواهد شد).'
_TR_MSG['ja:opt_autoupdate_on']='セキュリティ更新プログラムの自動適用が有効になっています（セキュリティ関連のみ。自動再起動は行われません。再起動が必要な場合は通知されます）。'
_TR_MSG['zh:opt_autoupdate_off']='系统自动安全更新已关闭。'
_TR_MSG['en:opt_autoupdate_off']='Automatic security updates disabled.'
_TR_MSG['zh-tw:opt_autoupdate_off']='已停用自動安全性更新。'
_TR_MSG['ru:opt_autoupdate_off']='Автоматические обновления безопасности отключены.'
_TR_MSG['fa:opt_autoupdate_off']='به‌روزرسانی‌های امنیتی خودکار غیرفعال شده‌اند.'
_TR_MSG['ja:opt_autoupdate_off']='セキュリティの自動更新が無効になっています。'
_TR_MSG['zh:opt_autoupdate_unsupported']='当前系统不支持自动安全更新设置。'
_TR_MSG['en:opt_autoupdate_unsupported']='Automatic security updates are not supported on this system.'
_TR_MSG['zh-tw:opt_autoupdate_unsupported']='此系統不支援自動安全性更新。'
_TR_MSG['ru:opt_autoupdate_unsupported']='В этой системе не поддерживаются автоматические обновления безопасности.'
_TR_MSG['fa:opt_autoupdate_unsupported']='به‌روزرسانی‌های امنیتی خودکار در این سیستم پشتیبانی نمی‌شوند.'
_TR_MSG['ja:opt_autoupdate_unsupported']='このシステムでは、セキュリティ更新プログラムの自動配信はサポートされていません。'
_TR_MSG['zh:opt_autoupdate_crond_missing']='定时服务（crond）没在运行，自动安全更新无法生效，已取消开启。'
_TR_MSG['en:opt_autoupdate_crond_missing']='The cron daemon (crond) is not running, so automatic security updates would never run; not enabled.'
_TR_MSG['zh-tw:opt_autoupdate_crond_missing']='定時服務（crond）未在運行，自動安全更新無法生效，已取消開啟。'
_TR_MSG['ru:opt_autoupdate_crond_missing']='Демон cron (crond) не работает, автоматические обновления безопасности не будут выполняться; не включено.'
_TR_MSG['fa:opt_autoupdate_crond_missing']='سرویس زمان‌بندی (crond) در حال اجرا نیست، به‌روزرسانی امنیتی خودکار اجرا نمی‌شود؛ فعال نشد.'
_TR_MSG['ja:opt_autoupdate_crond_missing']='cron デーモン（crond）が動作していないため、自動セキュリティ更新は実行されません。有効化しませんでした。'
_TR_MSG['zh:opt_alert_quota_title']='流量接近限额'
_TR_MSG['en:opt_alert_quota_title']='Traffic nearing quota'
_TR_MSG['zh-tw:opt_alert_quota_title']='流量即將達到配額'
_TR_MSG['ru:opt_alert_quota_title']='Трафик приближается к квоте'
_TR_MSG['fa:opt_alert_quota_title']='ترافیک نزدیک به سهمیه'
_TR_MSG['ja:opt_alert_quota_title']='交通量が上限に近づいている'
_TR_MSG['zh:opt_alert_cert_title']='证书快到期'
_TR_MSG['en:opt_alert_cert_title']='Certificate expiring soon'
_TR_MSG['zh-tw:opt_alert_cert_title']='憑證即將過期'
_TR_MSG['ru:opt_alert_cert_title']='Срок действия сертификата скоро истекает'
_TR_MSG['fa:opt_alert_cert_title']='گواهی به‌زودی منقضی می‌شود'
_TR_MSG['ja:opt_alert_cert_title']='まもなく有効期限が切れる証明書'
_TR_MSG['zh:opt_alert_reboot_title']='系统需要重启'
_TR_MSG['en:opt_alert_reboot_title']='System reboot needed'
_TR_MSG['zh-tw:opt_alert_reboot_title']='系統需要重新啟動'
_TR_MSG['ru:opt_alert_reboot_title']='Требуется перезагрузка системы'
_TR_MSG['fa:opt_alert_reboot_title']='راه‌اندازی مجدد سیستم لازم است'
_TR_MSG['ja:opt_alert_reboot_title']='システムの再起動が必要です'
_TR_MSG['zh:opt_alert_sni_title']='Reality 目标巡检'
_TR_MSG['en:opt_alert_sni_title']='Reality target patrol'
_TR_MSG['zh-tw:opt_alert_sni_title']='Reality 目標巡檢'
_TR_MSG['ru:opt_alert_sni_title']='Патруль цели Reality'
_TR_MSG['fa:opt_alert_sni_title']='گشت هدف Reality'
_TR_MSG['ja:opt_alert_sni_title']='Reality ターゲット巡回'
_TR_MSG['zh:opt_alert_trial_title']='试运行自动恢复'
_TR_MSG['en:opt_alert_trial_title']='Trial change auto-reverted'
_TR_MSG['zh-tw:opt_alert_trial_title']='試行變更已自動還原'
_TR_MSG['ru:opt_alert_trial_title']='Изменение в пробной версии было автоматически отменено'
_TR_MSG['fa:opt_alert_trial_title']='تغییر آزمایشی به حالت قبلی بازگشت'
_TR_MSG['ja:opt_alert_trial_title']='試行による変更が自動的に元に戻されました'
# OPTBATCH-END
