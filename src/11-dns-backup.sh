# ABOX-MODULE-BEGIN 11-dns-backup DNS providers, swap/zram, backup
#   Source: install.sh lines 50471-57376 @ baseline 800a419bab03e7448533eb99072b3f07c8abba18
#   NOTE: this header is stripped by build.sh; it is NOT part of install.sh.
# ABOX-MODULE-END
# DNS provider list: tag|name|v4|v6
# v4/v6 auto-pairing: selecting a v4 auto-suggests its paired v6 for dual-stack mode
_dns_provider_list() {
    printf '%s\n' \
        'cf-main|Cloudflare|1.1.1.1|2606:4700:4700::1111' \
        "cf-alt|$(tr_msg _dns_provider_list_cloudflare_alt)|1.0.0.1|2606:4700:4700::1001" \
        'google-main|Google|8.8.8.8|2001:4860:4860::8888' \
        "google-alt|$(tr_msg _dns_provider_list_google_alt)|8.8.4.4|2001:4860:4860::8844" \
        'quad9|Quad9|9.9.9.9|2620:fe::fe' \
        'opendns|OpenDNS|208.67.222.222|2620:119:35::35' \
        'alidns|AliDNS|223.5.5.5|2400:3200::1' \
        'dnspod|DNSPod|119.29.29.29|2402:4e00::' \
        'cf-family|Cloudflare Family|1.1.1.2|2606:4700:4700::1112' \
        "quad9-sec|$(tr_msg _dns_provider_list_quad9_sec)|9.9.9.11|2620:fe::11"
}

# Get current DNS from resolv.conf or state file
# Validate a whitespace-separated address group token by token and print
# the valid tokens space-joined (empty if none). Groups must survive
# intact: earlier code deleted spaces, fusing "1.1.1.1 8.8.8.8" into
# "1.1.1.18.8.8.8" and then dropping the whole group.
_dns_valid_v4_group() {
    local -a parts=()
    local tok='' out=''
    local -a line_parts=()
    while IFS=$' \t\n' read -ra line_parts; do
        parts+=("${line_parts[@]}")
    done <<< "$1"
    for tok in "${parts[@]}"; do
        if [[ "$tok" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            local -a oct=()
            local o='' ok=1
            IFS='.' read -ra oct <<< "$tok"
            for o in "${oct[@]}"; do (( 10#$o <= 255 )) || ok=0; done
            (( ok )) && out+="${out:+ }$tok"
        fi
    done
    printf '%s' "$out"
}

_dns_valid_v6_group() {
    local -a parts=()
    local tok='' orig='' out=''
    local -a line_parts=()
    while IFS=$' \t\n' read -ra line_parts; do
        parts+=("${line_parts[@]}")
    done <<< "$1"
    for tok in "${parts[@]}"; do
        orig="$tok"
        tok="${tok%%%*}"
        [[ "$tok" == *:* ]] || continue
        [[ "$tok" == *:::* ]] && continue
        local n=0 t="$tok"
        while [[ "$t" == *::* ]]; do t="${t#*::}"; n=$((n + 1)); done
        local -a groups=()
        local ok=1 g=''
        if (( n == 1 )); then
            local left="${tok%%::*}" right="${tok#*::}"
            # F8: a stray single colon at either edge of the :: split
            # is malformed (IFS splitting would silently drop it).
            [[ "$left" != :* && "$left" != *: && "$right" != :* && "$right" != *: ]] || continue
            local -a lg=() rg=()
            [[ -n "$left" ]] && IFS=':' read -ra lg <<< "$left"
            [[ -n "$right" ]] && IFS=':' read -ra rg <<< "$right"
            groups=("${lg[@]}" "${rg[@]}")
        elif (( n == 0 )); then
            # F8: without ::, a leading or trailing colon is malformed
            # (IFS splitting drops the trailing empty field).
            [[ "$tok" != :* && "$tok" != *: ]] || continue
            IFS=':' read -ra groups <<< "$tok"
        else
            continue
        fi
        # R47-M1: an IPv4 tail (e.g. 64:ff9b::8.8.8.8) is legal and
        # occupies two groups. Validate it as IPv4 and count it
        # double; the hex loop below skips it (it is the last field).
        local _tail=0 _last=''
        if (( ${#groups[@]} > 0 )); then
            _last="${groups[${#groups[@]}-1]}"
            if [[ "$_last" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
                [[ -n "$(_dns_valid_v4_group "$_last")" ]] || continue
                _tail=1
            fi
        fi
        if (( n == 1 )); then
            (( ${#groups[@]} + _tail <= 7 )) || continue
        else
            (( ${#groups[@]} + _tail == 8 )) || continue
        fi
        local _gi=0
        for g in "${groups[@]}"; do
            if (( _tail == 1 && _gi == ${#groups[@]} - 1 )); then _gi=$(( _gi + 1 )); continue; fi
            [[ "$g" =~ ^[0-9a-fA-F]{1,4}$ ]] || ok=0
            _gi=$(( _gi + 1 ))
        done
        # R7C12-03: output the ORIGINAL token, scope included; the
        # stripped form is only for validation. Callers write the
        # output back, and a stripped fe80::1%eth0 breaks link-local DNS.
        (( ok )) && out+="${out:+ }$orig"
    done
    printf '%s' "$out"
}

# H-25(1): true (rc 0) when the recorded DNS state says DoH is active.
# In that state 127.0.0.1 is the dnscrypt-proxy listener on :5353, not a
# :53 resolver, so callers must never treat it as a plain v4 server.
_dns_state_mode_doh() {
    [[ -f "$DNS_STATE_FILE" ]] || return 1
    grep -qE '(^|;)[ \t]*mode=doh([; \t]|$)' "$DNS_STATE_FILE" 2>/dev/null
}

# G8-7: true (rc 0) when the A-Box resolved drop-in says DoT is active.
# DoT state is NOT recorded in $DNS_STATE_FILE (only mode=doh is), so
# the live drop-in is the source of truth, mirroring the DNSOverTLS=yes
# probe in 08-argo-traffic.sh.
# R-N24: systemd honours the LAST DNSOverTLS= assignment, so the
# verdict comes from the last assignment line (any value), not from
# any yes line anywhere in the file.
# q11-N2: the last value is a systemd boolean, not the literal word
# `yes`: `true`/`1`/`on` (any case) enable DoT exactly like `yes`, so
# only the literal-yes test misjudged a live DoT setup as off. The
# accepted set is the common boolean true-spellings; `opportunistic`
# stays false on purpose (R-N24): this probe detects A-Box strict-DoT
# mode (a TLS name must be recoverable), not opportunistic TLS.
_dns_state_mode_dot() {
    local _dropin='/etc/systemd/resolved.conf.d/99-abox-dns.conf' _last _val
    [[ -f "$_dropin" && ! -L "$_dropin" ]] || return 1
    _last=$(grep -E '^[[:space:]]*DNSOverTLS=[^[:space:]]+[[:space:]]*$' "$_dropin" 2>/dev/null | tail -1 || true)
    [[ "$_last" =~ ^[[:space:]]*DNSOverTLS=([^[:space:]]+)[[:space:]]*$ ]] || return 1
    _val="${BASH_REMATCH[1]}"
    case "${_val,,}" in
        yes|true|1|on) return 0 ;;
        *) return 1 ;;
    esac
}

# G8-7: the TLS authentication hostname of the current DoT setup, parsed
# from the first server#name entry of the drop-in's DNS= lines. Fails
# (rc 1) when there is no usable name: a dot apply without one is
# refused by apply_host_dns, so callers must fail closed instead of
# applying as plain and silently dismantling DoT.
# R-N25: DNS= is a list, not a single assignment: an empty DNS=
# clears the list and later DNS= lines append (systemd-resolved
# semantics). Every DNS= line is folded in order instead of reading
# only the first one, so a drop-in that starts with an empty DNS=
# still yields the name from the later lines.
# q11-N4: only DNS= lines under [Resolve] count. systemd ignores any
# other section, so an empty DNS= under [Other] (or a DNS= before the
# first section header) must not clear the [Resolve] server list.
# The file is read line by line with the current section tracked;
# section headers are matched exactly (`[Resolve]`, case-sensitive).
_dns_dot_tls_name() {
    local _dropin='/etc/systemd/resolved.conf.d/99-abox-dns.conf' _line _tok _name _val _section=''
    local -a _servers=() _chunk=()
    [[ -f "$_dropin" && ! -L "$_dropin" ]] || return 1
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        if [[ "$_line" =~ ^[[:space:]]*\[([^][]*)\][[:space:]]*$ ]]; then
            _section="${BASH_REMATCH[1]}"
            continue
        fi
        [[ "$_section" == 'Resolve' ]] || continue
        [[ "$_line" =~ ^[[:space:]]*DNS= ]] || continue
        _val="${_line#*=}"
        _val="${_val#"${_val%%[![:space:]]*}"}"
        _val="${_val%"${_val##*[![:space:]]}"}"
        if [[ -z "$_val" ]]; then _servers=(); continue; fi
        IFS=$' \t\n' read -ra _chunk <<< "$_val" || true
        _servers+=("${_chunk[@]}")
    done < "$_dropin"
    [[ "${#_servers[@]}" -gt 0 ]] || return 1
    for _tok in "${_servers[@]}"; do
        case "$_tok" in
            *'#'*)
                _name=${_tok#*#}
                if valid_domain "$_name"; then printf '%s' "$_name"; return 0; fi
                ;;
        esac
    done
    return 1
}

_dns_current_v4() {
    local cur='' out='' _doh=0 _tok='' _filtered=''
    # H-25(1): when DoH is active, 127.0.0.1 is the dnscrypt-proxy
    # listener on :5353. The sole-loopback fallback below must not hand
    # it back as a plain :53 server, or the tri-mode wizard rewrites
    # resolved to 127.0.0.1:53 (nothing listens there).
    _dns_state_mode_doh && _doh=1
    if [[ -r /etc/resolv.conf ]]; then
        cur=$(awk '/^[ \t]*nameserver[ \t]+/ && $2 !~ /:/ && $2 !~ /^127\./ {print $2}' /etc/resolv.conf 2>/dev/null || true)
        out=$(_dns_valid_v4_group "$cur")
        [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
        if (( _doh == 0 )); then
                # Sole-loopback fallback (R1-12-F9): if only 127.* nameservers
                # exist (e.g. Unbound), return them instead of empty; empty
                # makes the caller fall back to IPv6-only and rewrite away v4.
                cur=$(awk '/^[ \t]*nameserver[ \t]+/ && $2 !~ /:/ && $2 !~ /^127\.0\.0\.(53|54)$/ {print $2}' /etc/resolv.conf 2>/dev/null || true)
                out=$(_dns_valid_v4_group "$cur")
                [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
        fi
    fi
    if [[ -r /run/systemd/resolve/resolv.conf ]]; then
        cur=$(awk '/^[ \t]*nameserver[ \t]+/ && $2 !~ /:/ && $2 !~ /^127\./ {print $2}' /run/systemd/resolve/resolv.conf 2>/dev/null || true)
        out=$(_dns_valid_v4_group "$cur")
        [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
        if (( _doh == 0 )); then
                # Sole-loopback fallback (R1-12-F9): if only 127.* nameservers
                # exist (e.g. Unbound), return them instead of empty; empty
                # makes the caller fall back to IPv6-only and rewrite away v4.
                cur=$(awk '/^[ \t]*nameserver[ \t]+/ && $2 !~ /:/ && $2 !~ /^127\.0\.0\.(53|54)$/ {print $2}' /run/systemd/resolve/resolv.conf 2>/dev/null || true)
                out=$(_dns_valid_v4_group "$cur")
                [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
        fi
    fi
    if [[ -f "$DNS_STATE_FILE" ]]; then
        if grep -qE '(^|;)[ \t]*v4=' "$DNS_STATE_FILE" 2>/dev/null; then
            cur=$(awk -F';' '{for(i=1;i<=NF;i++){if($i ~ /^[ \t]*v4=/){sub(/^[ \t]*v4=/, "", $i); gsub(/["'"'"'\r\t]/, "", $i); print $i; exit}}}' "$DNS_STATE_FILE" 2>/dev/null || true)
            out=$(_dns_valid_v4_group "$cur")
            # H-25(1): in DoH mode a recorded 127.0.0.1 is the :5353
            # proxy, not a :53 server; drop that token.
            if (( _doh == 1 )); then
                _filtered=''
                while IFS= read -r _tok; do [[ "$_tok" == '127.0.0.1' ]] || _filtered+="${_filtered:+ }$_tok"; done <<< "$(printf '%s' "$out" | tr ' ' '\n')"
                out="$_filtered"
            fi
            printf '%s' "$out"; return 0
        fi
    fi
    if [[ -f "$ABOX_ENV" ]]; then
        cur=$(awk -F= '/^DNS_V4=/ {val=$2; sub(/#.*$/, "", val); gsub(/["'"'"'\r\t]/, "", val); a=val} END {print a}' "$ABOX_ENV" 2>/dev/null || true)
        out=$(_dns_valid_v4_group "$cur")
        # H-25(1): same recorded-loopback filter as above.
        if (( _doh == 1 )); then
            _filtered=''
            while IFS= read -r _tok; do [[ "$_tok" == '127.0.0.1' ]] || _filtered+="${_filtered:+ }$_tok"; done <<< "$(printf '%s' "$out" | tr ' ' '\n')"
            out="$_filtered"
        fi
        [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
    fi
    return 0
}

_dns_current_v6() {
    local cur='' out=''
    if [[ -r /etc/resolv.conf ]]; then
        cur=$(awk '/^[ \t]*nameserver[ \t]+/ {
            addr = $2
            sub(/%.*/, "", addr)
            if (addr ~ /:/)
                print $2
        }' /etc/resolv.conf 2>/dev/null || true)
        out=$(_dns_valid_v6_group "$cur")
        [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
    fi
    if [[ -r /run/systemd/resolve/resolv.conf ]]; then
        cur=$(awk '/^[ \t]*nameserver[ \t]+/ {
            addr = $2
            sub(/%.*/, "", addr)
            if (addr ~ /:/)
                print $2
        }' /run/systemd/resolve/resolv.conf 2>/dev/null || true)
        out=$(_dns_valid_v6_group "$cur")
        [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
    fi
    if [[ -f "$DNS_STATE_FILE" ]]; then
        if grep -qE '(^|;)[ \t]*v6=' "$DNS_STATE_FILE" 2>/dev/null; then
            cur=$(awk -F';' '{for(i=1;i<=NF;i++){if($i ~ /^[ \t]*v6=/){sub(/^[ \t]*v6=/, "", $i); gsub(/["'"'"'\r\t]/, "", $i); print $i; exit}}}' "$DNS_STATE_FILE" 2>/dev/null || true)
            out=$(_dns_valid_v6_group "$cur")
            printf '%s' "$out"; return 0
        fi
    fi
    if [[ -f "$ABOX_ENV" ]]; then
        cur=$(awk -F= '/^DNS_V6=/ {val=$2; sub(/#.*$/, "", val); gsub(/["'"'"'\r\t]/, "", val); a=val} END {print a}' "$ABOX_ENV" 2>/dev/null || true)
        out=$(_dns_valid_v6_group "$cur")
        [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
    fi
    return 0
}

# Tri-mode DNS setup wizard: v4-only / v6-only / dual-stack
# Dual-stack auto-pairs v6 from v4 selection; single mode leaves the other unchanged
# Normalize Persian (۰-۹) and Arabic-Indic (٠-٩) digits to ASCII before
# any numeric match: the fa menu numbers its options in Persian digits,
# but the case/regex below only matches ASCII. Byte-wise tr cannot do
# this (multibyte UTF-8), so use explicit substitutions.
normalize_fa_ar_digits() {
    local v="$1"
    v=${v//۰/0}; v=${v//۱/1}; v=${v//۲/2}; v=${v//۳/3}; v=${v//۴/4}
    v=${v//۵/5}; v=${v//۶/6}; v=${v//۷/7}; v=${v//۸/8}; v=${v//۹/9}
    v=${v//٠/0}; v=${v//١/1}; v=${v//٢/2}; v=${v//٣/3}; v=${v//٤/4}
    v=${v//٥/5}; v=${v//٦/6}; v=${v//٧/7}; v=${v//٨/8}; v=${v//٩/9}
    printf '%s' "$v"
}

dns_setup_tri_mode() {
    local mode='' choice='' v4='' v6='' v6_auto='' input _apply_mode='plain' _tls_name=''
    local -a providers=()
    while IFS= read -r line; do providers+=("$line"); done < <(_dns_provider_list)

    clear
    msg "${CYAN}======================================================================${NC}"
    case "${ABOX_LANG:-zh}" in
        en) msg "${BOLD}${GREEN}DNS Setup: IPv4 / IPv6 / Dual-stack${NC}" ;;
        ru) msg "${BOLD}${GREEN}Настройка DNS: IPv4 / IPv6 / Dual-stack${NC}" ;;
        fa) msg "${BOLD}${GREEN}تنظیم DNS: IPv4 / IPv6 / دوگانه${NC}" ;;
        zh-tw) msg "${BOLD}${GREEN}DNS 設定：IPv4 / IPv6 / 雙棧${NC}" ;;
        ja) msg "${BOLD}${GREEN}DNS 設定: IPv4 / IPv6 / デュアルスタック${NC}" ;;
        *) msg "${BOLD}${GREEN}DNS 设置：IPv4 / IPv6 / 双栈${NC}" ;;
    esac
    msg "${CYAN}======================================================================${NC}"
    msg "$(tprintf dns_current "${YELLOW}$(_dns_current_v4)${NC}" "${YELLOW}$(_dns_current_v6)${NC}")"
    msg ""
    case "${ABOX_LANG:-zh}" in
        en) msg "${CYAN}1.${NC} IPv4 only (IPv6 unchanged)"; msg "${CYAN}2.${NC} IPv6 only (IPv4 unchanged)"; msg "${CYAN}3.${NC} Dual-stack (both)"; msg "${CYAN}0.${NC} Back" ;;
        ru) msg "${CYAN}1.${NC} Только IPv4 (IPv6 без изменений)"; msg "${CYAN}2.${NC} Только IPv6 (IPv4 без изменений)"; msg "${CYAN}3.${NC} Dual-stack (оба)"; msg "${CYAN}0.${NC} Назад" ;;
        fa) msg "${CYAN}۱.${NC} فقط IPv4"; msg "${CYAN}۲.${NC} فقط IPv6"; msg "${CYAN}۳.${NC} دوگانه"; msg "${CYAN}۰.${NC} بازگشت" ;;
        zh-tw) msg "${CYAN}1.${NC} 僅 IPv4（IPv6 不變）"; msg "${CYAN}2.${NC} 僅 IPv6（IPv4 不變）"; msg "${CYAN}3.${NC} 雙棧（兩者都設）"; msg "${CYAN}0.${NC} 返回" ;;
        ja) msg "${CYAN}1.${NC} IPv4 のみ (IPv6 は変更なし)"; msg "${CYAN}2.${NC} IPv6 のみ (IPv4 は変更なし)"; msg "${CYAN}3.${NC} デュアルスタック (両方)"; msg "${CYAN}0.${NC} 戻る" ;;
        *) msg "${CYAN}1.${NC} 仅 IPv4（IPv6 不变）"; msg "${CYAN}2.${NC} 仅 IPv6（IPv4 不变）"; msg "${CYAN}3.${NC} 双栈（两者都设）"; msg "${CYAN}0.${NC} 返回" ;;
    esac
    read -r -p "$(tr_msg dns_select_mode)" mode
    mode=$(normalize_fa_ar_digits "$mode")
    case "$mode" in
        1|2|3) ;;
        *) return 0 ;;
    esac

    # Provider list
    msg ""
    msg "${CYAN}--------------------------------------------------------------------------------${NC}"
    local idx=1
    for p in "${providers[@]}"; do
        IFS='|' read -r tag name pv4 pv6 <<< "$p"
        printf "  ${CYAN}%d.${NC} %-14s ${GREEN}%s${NC} / ${CYAN}%s${NC}\n" "$idx" "$name" "$pv4" "$pv6"
        idx=$((idx+1))
    done
    case "${ABOX_LANG:-zh}" in
        *) msg "${CYAN}0.${NC} $(tr_msg pm_manual)" ;;
    esac
    msg "${CYAN}--------------------------------------------------------------------------------${NC}"

    read -r -p "$(tr_msg dns_select_provider)" choice
    choice=$(normalize_fa_ar_digits "$choice")
    if [[ "$choice" == "0" ]]; then
        # Manual input
        if [[ "$mode" == "1" || "$mode" == "3" ]]; then
            read -r -p "$(tr_msg dns_manual_v4)" v4
            valid_ipv4_cidr "$v4" && [[ "$v4" != */* ]] || { msg "${RED}$(tr_msg dns_invalid_v4)${NC}"; pause_return; return 1; }
        fi
        if [[ "$mode" == "2" || "$mode" == "3" ]]; then
            read -r -p "$(tr_msg dns_manual_v6)" v6
            valid_ipv6_cidr "$v6" && [[ "$v6" != */* ]] || { msg "${RED}$(tr_msg dns_invalid_v6)${NC}"; pause_return; return 1; }
        fi
    elif [[ "$choice" =~ ^([1-9]|10)$ ]]; then
        IFS='|' read -r tag name pv4 pv6 <<< "${providers[$((choice-1))]}"
        case "$mode" in
            1) v4="$pv4" ;;
            2) v6="$pv6" ;;
            3)
                v4="$pv4"
                v6_auto="$pv6"
                # Show auto-paired v6, allow override
                case "${ABOX_LANG:-zh}" in
                    *) msg "$(tprintf pm_paired "${GREEN}$v4${NC}" "${CYAN}$v6_auto${NC}")" ;;
                esac
                read -r -p "$(tprintf dns_v6_override "$v6_auto")" input
                if [[ -n "$input" ]]; then
                    valid_ipv6_cidr "$input" && [[ "$input" != */* ]] || { msg "${RED}$(tr_msg dns_invalid_v6)${NC}"; pause_return; return 1; }
                    v6="$input"
                else
                    v6="$v6_auto"
                fi
                ;;
        esac
    else
        return 0
    fi

    # For single mode, preserve the unchanged side from current config
    if [[ "$mode" == "1" ]]; then
        v6="$(_dns_current_v6)"
    elif [[ "$mode" == "2" ]]; then
        v4="$(_dns_current_v4)"
        # H-25(1): in DoH mode the v4 side is the proxy at
        # 127.0.0.1:5353; "IPv6 only (IPv4 unchanged)" must keep that
        # endpoint, or resolved would be rewritten to 127.0.0.1:53
        # (nothing listens there). The liveness probe in
        # resolved_global_dns_check fails the apply if the proxy is
        # actually dead, so keeping :5353 cannot mask a dead proxy.
        # 06f-X1: applying that endpoint as plain tears the proxy
        # down first (apply_host_dns runs dns_disable_doh for any
        # non-doh mode), so the probe that follows can never pass.
        # Apply as doh instead: the teardown is skipped, the probe
        # still runs, and a dead proxy still fails the apply and
        # rolls back; the state file records mode=doh.
        if _dns_state_mode_doh; then v4='127.0.0.1:5353'; _apply_mode='doh';
        # G8-7: mirror the DoH carve-out for DoT. On a DoT host the v4
        # side is a TLS-authenticated resolver; applying as plain would
        # write DNSOverTLS=no and drop the TLS name. Apply as dot with
        # the current TLS name instead; if the name cannot be recovered
        # from the drop-in, refuse rather than silently dismantle DoT.
        elif _dns_state_mode_dot; then
            _tls_name=$(_dns_dot_tls_name) || { msg "${RED}$(tr_msg dns_dot_tls_name_unread)${NC}"; pause_return; return 1; }
            _apply_mode='dot'
        fi
    fi

    # Safety: refuse to apply if both are empty (would break DNS)
    if [[ -z "$v4" && -z "$v6" ]]; then
        msg "${RED}$(tr_msg dns_none_valid)${NC}"
        pause_return
        return 1
    fi
    msg ""
    msg "$(tprintf dns_apply "${GREEN}${v4:-none}${NC}" "${CYAN}${v6:-none}${NC}")"
    apply_host_dns "$_apply_mode" "$v4" "$v6" "$_tls_name"
    pause_return
}

dns_menu() {
    # Submenu loop: sub-functions return here; 0/Enter goes back to the parent menu.
    # M-21(1): switching away from DoH (plain/DoT items below) tears down
    # dnscrypt-proxy and the abox-listen.conf socket drop-in inside
    # apply_host_dns (dns_disable_doh); the menu itself does not stop the
    # proxy, so every switch-out path shares the one teardown.
    while true; do
    # Recover from any interrupted DNS snapshot swap on menu entry.
    # Total loss must NOT be swallowed (see the recovery function's own
    # comment): surface it, pause, and return to the parent menu
    # instead of entering the DNS menu with no rollback snapshot.
    if ! dns_snapshot_recover_pending_swap; then
        pause_return
        return 1
    fi
    clear
    local c v4 v6 prompt
    msg "${CYAN}======================================================================${NC}"
    msg "${BOLD}${GREEN}VPS host DNS${NC}"
    msg "Backend: ${YELLOW}$(dns_backend_detect)${NC}"
    if [[ -r /etc/resolv.conf ]]; then grep -E '^(nameserver|search|options)' /etc/resolv.conf 2>/dev/null | head -8 || true; fi
    case "${ABOX_LANG:-zh}" in
        en)
            msg "${CYAN}1.${NC} Auto-benchmark DNS (plain)"
            msg "${CYAN}2.${NC} Auto-benchmark DNS over TLS (DoT)"
            msg "${CYAN}3.${NC} Auto-benchmark DNS over HTTPS (DoH)"
            msg "${CYAN}4.${NC} Custom plain DNS"
            msg "${CYAN}5.${NC} DNS over TLS (presets / custom)"
            msg "${CYAN}6.${NC} DNS over HTTPS via dnscrypt-proxy (Cloudflare)"
            msg "${CYAN}7.${NC} Cloudflare DNS (unencrypted preset)"
            msg "${CYAN}8.${NC} Quad9 DNS (unencrypted preset)"
            msg "${CYAN}9.${NC} Restore the previous DNS snapshot"
            msg "${CYAN}10.${NC} DNS tri-mode setup (v4/v6/dual)"
            ;;
        ru)
            msg "${CYAN}1.${NC} Автоподбор DNS (без шифрования)"
            msg "${CYAN}2.${NC} Автоподбор DNS over TLS (DoT)"
            msg "${CYAN}3.${NC} Автоподбор DNS over HTTPS (DoH)"
            msg "${CYAN}4.${NC} Пользовательский DNS без шифрования"
            msg "${CYAN}5.${NC} DNS over TLS (пресеты / свой)"
            msg "${CYAN}6.${NC} DNS over HTTPS через dnscrypt-proxy (Cloudflare)"
            msg "${CYAN}7.${NC} Cloudflare DNS (предустановленный, без шифрования)"
            msg "${CYAN}8.${NC} Quad9 DNS (предустановленный, без шифрования)"
            msg "${CYAN}9.${NC} Восстановить предыдущую конфигурацию"
            msg "${CYAN}10.${NC} Настройка DNS (v4/v6/dual)"
            ;;
        fa)
            msg "${CYAN}1.${NC} انتخاب خودکار DNS (ساده)"
            msg "${CYAN}2.${NC} انتخاب خودکار DNS روی TLS (DoT)"
            msg "${CYAN}3.${NC} انتخاب خودکار DNS روی HTTPS (DoH)"
            msg "${CYAN}4.${NC} DNS ساده سفارشی"
            msg "${CYAN}5.${NC} DNS روی TLS (پیش‌فرض / سفارشی)"
            msg "${CYAN}6.${NC} DNS روی HTTPS با dnscrypt-proxy (Cloudflare)"
            msg "${CYAN}7.${NC} DNS Cloudflare (پیش‌تنظیم، بدون رمزنگاری)"
            msg "${CYAN}8.${NC} DNS Quad9 (پیش‌تنظیم، بدون رمزنگاری)"
            msg "${CYAN}9.${NC} بازگردانی تنظیمات قبلی DNS"
            msg "${CYAN}10.${NC} تنظیم DNS سه‌حالته (v4/v6/dual)"
            ;;
        zh-tw)
            msg "${CYAN}1.${NC} 自動實測優選 DNS（明文）"
            msg "${CYAN}2.${NC} 自動實測優選 DoT"
            msg "${CYAN}3.${NC} 自動實測優選 DoH"
            msg "${CYAN}4.${NC} 自定義明文 DNS（可選 IPv6）"
            msg "${CYAN}5.${NC} 隱私 DNS DoT（預置 / 自定義）"
            msg "${CYAN}6.${NC} 隱私 DNS DoH（dnscrypt-proxy 本地轉發，Cloudflare）"
            msg "${CYAN}7.${NC} Cloudflare DNS（明文、預設組態）"
            msg "${CYAN}8.${NC} Quad9 DNS（明文、預設組態）"
            msg "${CYAN}9.${NC} 回滾到上次 DNS 修改前快照"
            msg "${CYAN}10.${NC} DNS 三模式設定（v4/v6/雙棧）"
            ;;
        ja)
            msg "${CYAN}1.${NC} DNS 自動ベンチマーク（平文）"
            msg "${CYAN}2.${NC} DoT 自動ベンチマーク"
            msg "${CYAN}3.${NC} DoH 自動ベンチマーク"
            msg "${CYAN}4.${NC} カスタム平文 DNS（IPv6 は任意）"
            msg "${CYAN}5.${NC} プライバシー保護 DNS over TLS（DoT、プリセット / カスタム）"
            msg "${CYAN}6.${NC} プライバシー保護 DNS over HTTPS（DoH、dnscrypt-proxy ローカル転送、Cloudflare）"
            msg "${CYAN}7.${NC} Cloudflare DNS（プリセット・暗号化なし）"
            msg "${CYAN}8.${NC} Quad9 DNS（プリセット・暗号化なし）"
            msg "${CYAN}9.${NC} 前回の DNS 変更前のスナップショットにロールバック"
            msg "${CYAN}10.${NC} DNS 三モード設定 (v4/v6/デュアル)"
            ;;
        *)
            msg "${CYAN}1.${NC} 自动实测优选 DNS（明文）"
            msg "${CYAN}2.${NC} 自动实测优选 DoT"
            msg "${CYAN}3.${NC} 自动实测优选 DoH"
            msg "${CYAN}4.${NC} 自定义明文 DNS（可选 IPv6）"
            msg "${CYAN}5.${NC} 隐私 DNS DoT（预置 / 自定义）"
            msg "${CYAN}6.${NC} 隐私 DNS DoH（dnscrypt-proxy 本地转发，Cloudflare）"
            msg "${CYAN}7.${NC} Cloudflare DNS（明文预置）"
            msg "${CYAN}8.${NC} Quad9 DNS（明文预置）"
            msg "${CYAN}9.${NC} 回滚到上次 DNS 修改前快照"
            msg "${CYAN}10.${NC} DNS 三模式设置（v4/v6/双栈）"
            ;;
    esac
    msg "${CYAN}0.${NC} $(tr_msg dns_menu_back)"
    case "${ABOX_LANG:-zh}" in en) prompt='Select [0-10]: ' ;; ru) prompt='Выберите [0–10]: ' ;; fa) prompt='انتخاب [۰ تا ۱۰]: ' ;; ja) prompt='選択してください [0-10]: ' ;; zh-tw) prompt='請選擇 [0-10]：' ;; *) prompt='请选择 [0-10]：' ;; esac
    read -r -p "$prompt" c || return 0
    c=$(normalize_fa_ar_digits "${c:-}")
    case "$c" in
        1) dns_auto_prefer ;;
        2) dns_dot_prefer ;;
        3) dns_doh_prefer ;;
        4)
            read -r -p 'IPv4 DNS: ' v4
            valid_ipv4_cidr "$v4" && [[ "$v4" != */* ]] || { msg "${RED}Invalid IPv4 DNS${NC}"; pause_return; continue; }
            read -r -p 'IPv6 DNS (optional): ' v6
            [[ -z "$v6" ]] || { valid_ipv6_cidr "$v6" && [[ "$v6" != */* ]]; } || { msg "${RED}Invalid IPv6 DNS${NC}"; pause_return; continue; }
            apply_host_dns plain "$v4" "$v6"; pause_return ;;
        5)
            local dot_preset dot_preset_prompt dot_custom_word
            case "${ABOX_LANG:-zh}" in
                en) dot_preset_prompt='DoT provider [1-4]: '; dot_custom_word='Custom' ;;
                ru) dot_preset_prompt='Провайдер DoT [1-4]: '; dot_custom_word='Свой' ;;
                fa) dot_preset_prompt='ارائه‌دهنده DoT [1-4]: '; dot_custom_word='سفارشی' ;;
                zh-tw) dot_preset_prompt='DoT 服務商 [1-4]：'; dot_custom_word='自定義' ;;
                ja) dot_preset_prompt='DoT プロバイダ [1-4]: '; dot_custom_word='カスタム' ;;
                *) dot_preset_prompt='DoT 服务商 [1-4]：'; dot_custom_word='自定义' ;;
            esac
            msg "${CYAN}1.${NC} Cloudflare (1.1.1.1)"
            msg "${CYAN}2.${NC} Google (8.8.8.8)"
            msg "${CYAN}3.${NC} Quad9 (9.9.9.9)"
            msg "${CYAN}4.${NC} $dot_custom_word"
            read -r -p "$dot_preset_prompt" dot_preset
            dot_preset=$(normalize_fa_ar_digits "$dot_preset")
            case "$dot_preset" in
                1) apply_host_dns dot '1.1.1.1' '2606:4700:4700::1111' 'cloudflare-dns.com'; pause_return ;;
                2) apply_host_dns dot '8.8.8.8' '2001:4860:4860::8888' 'dns.google'; pause_return ;;
                3) apply_host_dns dot '9.9.9.9' '2620:fe::fe' 'dns.quad9.net'; pause_return ;;
                4)
            local dot_name dot_ipv4_prompt dot_ipv6_prompt dot_host_prompt dot_host_error
            case "${ABOX_LANG:-zh}" in
                en) dot_ipv4_prompt='DoT resolver IPv4: '; dot_ipv6_prompt='DoT resolver IPv6 (optional): '; dot_host_prompt='TLS authentication hostname (e.g. dns.google): '; dot_host_error='Invalid DoT TLS hostname.' ;;
                ru) dot_ipv4_prompt='IPv4-адрес DNS для DoT: '; dot_ipv6_prompt='IPv6-адрес DNS для DoT (необязательно): '; dot_host_prompt='Имя TLS-аутентификации (например, dns.google): '; dot_host_error='Недопустимое имя TLS для DoT.' ;;
                fa) dot_ipv4_prompt='نشانی IPv4 برای DNS روی TLS: '; dot_ipv6_prompt='نشانی IPv6 (اختیاری): '; dot_host_prompt='نام TLS (مثلاً dns.google): '; dot_host_error='نام TLS برای DoT نامعتبر است.' ;;
                zh-tw) dot_ipv4_prompt='DoT 解析器 IPv4 地址：'; dot_ipv6_prompt='DoT 解析器 IPv6 地址（可選）：'; dot_host_prompt='TLS 認證主機名（例如 dns.google）：'; dot_host_error='DoT TLS 主機名無效。' ;;
                ja)
                    dot_ipv4_prompt='DoT リゾルバーの IPv4 アドレス: '; dot_ipv6_prompt='DoT リゾルバーの IPv6 アドレス（任意）: '; dot_host_prompt='TLS 認証ホスト名（例: dns.google）: '; dot_host_error='DoT の TLS ホスト名が無効です。' ;;
                *) dot_ipv4_prompt='DoT 解析器 IPv4 地址：'; dot_ipv6_prompt='DoT 解析器 IPv6 地址（可选）：'; dot_host_prompt='TLS 认证主机名（例如 dns.google）：'; dot_host_error='DoT TLS 主机名无效。' ;;
            esac
            read -r -p "$dot_ipv4_prompt" v4
            valid_ipv4_cidr "$v4" && [[ "$v4" != */* ]] || { msg "${RED}Invalid IPv4 DNS${NC}"; pause_return; continue; }
            read -r -p "$dot_ipv6_prompt" v6
            [[ -z "$v6" ]] || { valid_ipv6_cidr "$v6" && [[ "$v6" != */* ]]; } || { msg "${RED}Invalid IPv6 DNS${NC}"; pause_return; continue; }
            read -r -p "$dot_host_prompt" dot_name
            valid_domain "$dot_name" || { msg "${RED}$dot_host_error${NC}"; pause_return; continue; }
            apply_host_dns dot "$v4" "$v6" "$dot_name"; pause_return ;;
                *) msg "${RED}$(tr_msg invalid_input): $dot_preset${NC}"; pause_return; return 1 ;;
            esac ;;
        7) if host_has_usable_ipv6 2>/dev/null; then apply_host_dns plain '1.1.1.1' '2606:4700:4700::1111'; else apply_host_dns plain '1.1.1.1' ''; fi; pause_return ;;
        8) if host_has_usable_ipv6 2>/dev/null; then apply_host_dns plain '9.9.9.9' '2620:fe::fe'; else apply_host_dns plain '9.9.9.9' ''; fi; pause_return ;;
        6) dns_enable_doh; pause_return ;;
        9) if [[ -f "$DNS_BACKUP_DIR/COMPLETE" ]]; then if restore_dns_snapshot "$DNS_BACKUP_DIR"; then msg "${GREEN}DNS restored.${NC}"; else msg "${RED}DNS rollback failed.${NC}"; fi; else msg "${YELLOW}No DNS snapshot exists.${NC}"; fi; pause_return ;;
        10) dns_setup_tri_mode ;;
        # 0/Enter goes back (header contract, cf. R16-F16-03):
        # empty input returns instead of "invalid input".
        "" ) return 0 ;;
        0) return 0 ;;
        *) msg "${RED}$(tr_msg invalid_input): $c${NC}"; sleep 1 ;;
    esac
    done
}
tune_vps() {
    # Submenu loop: sub-functions return here; 0/Enter goes back to the parent menu.
    while true; do
    clear
    local prompt
    case "${ABOX_LANG:-zh}" in
        en)
            msg "${BOLD}${GREEN}VPS one-click optimization${NC}"
            msg "${CYAN}1.${NC} Apply supported BBR/FQ and system tuning"
            msg "${CYAN}2.${NC} Restore the previous tuning snapshot"
            msg "${CYAN}0.${NC} Back"
            ;;
        ru)
            msg "${BOLD}${GREEN}Оптимизация VPS${NC}"
            msg "${CYAN}1.${NC} Применить поддерживаемые BBR/FQ и системные настройки"
            msg "${CYAN}2.${NC} Восстановить предыдущий снимок настроек"
            msg "${CYAN}0.${NC} Назад"
            ;;
        fa)
            msg "${BOLD}${GREEN}بهینه‌سازی VPS${NC}"
            msg "${CYAN}1.${NC} اعمال تنظیمات پشتیبانی‌شده BBR/FQ"
            msg "${CYAN}2.${NC} بازگردانی وضعیت قبلی"
            msg "${CYAN}0.${NC} بازگشت"
            ;;
        zh-tw)
            msg "${BOLD}${GREEN}VPS 一鍵最佳化${NC}"
            msg "${CYAN}1.${NC} 應用當前核心支援的 BBR/FQ 與系統調優（可回滾）"
            msg "${CYAN}2.${NC} 恢復調優前快照"
            msg "${CYAN}0.${NC} 返回"
            ;;
        ja)
            msg "${BOLD}${GREEN}VPS ワンクリック最適化${NC}"
            msg "${CYAN}1.${NC} 現在のカーネルがサポートする BBR/FQ とシステム最適化を適用（ロールバック可能）"
            msg "${CYAN}2.${NC} 最適化前のスナップショットを復元"
            msg "${CYAN}0.${NC} 戻る"
            ;;
        *)
            msg "${BOLD}${GREEN}VPS 一键优化${NC}"
            msg "${CYAN}1.${NC} 应用当前内核支持的 BBR/FQ 与系统调优（可回滚）"
            msg "${CYAN}2.${NC} 恢复调优前快照"
            msg "${CYAN}0.${NC} 返回"
            ;;
    esac
    if opt_autoupdate_status; then msg "${CYAN}3.${NC} $(tr_msg opt_menu_autoupdate_on)"; else msg "${CYAN}3.${NC} $(tr_msg opt_menu_autoupdate_off)"; fi
    local c
    case "${ABOX_LANG:-zh}" in en) prompt='Select [0-3]: ' ;; ru) prompt='Выберите [0–3]: ' ;; fa) prompt='انتخاب [۰ تا ۳]: ' ;; ja) prompt='選択してください [0-3]: ' ;; zh-tw) prompt='請選擇 [0-3]：' ;; *) prompt='请选择 [0-3]：' ;; esac
    read -r -p "$prompt" c || return 0
    c=$(normalize_fa_ar_digits "${c:-}")
    case "$c" in
        1) apply_vps_tune; pause_return ;;
        2) restore_vps_tune; pause_return ;;
        3) init_system_environment >/dev/null 2>&1 || true; if opt_autoupdate_status; then opt_autoupdate_disable; else opt_autoupdate_enable || true; fi; pause_return ;;
        # 0/Enter goes back (header contract, cf. R16-F16-03):
        # empty input returns instead of "invalid input".
        "" ) return 0 ;;
        0) return 0 ;;
        *) msg "${RED}$(tr_msg invalid_input): $c${NC}"; sleep 1 ;;
    esac
    done
}
sha256_in_allowlist() {
    local sha="${1,,}" allowlist="${2:-}"
    [[ "$sha" =~ ^[a-f0-9]{64}$ && -n "$allowlist" ]] || return 1
    awk -v want="$sha" 'BEGIN {
        found=0
        while ((getline line) > 0) {
            gsub(/[,; \t\r]+/, "\n", line)
            count=split(line, values, /\n/)
            for (i=1; i<=count; i++) {
                value=tolower(values[i])
                if (value == want) { found=1; exit }
            }
        }
        exit(found ? 0 : 1)
    }' <<< "$allowlist"
}

canonical_path() {
    local input="${1:-}"
    [[ -n "$input" ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -I - "$input" <<'PY_CANONICAL_PATH'
import os
import sys
print(os.path.realpath(sys.argv[1]))
PY_CANONICAL_PATH
}

create_backup_manifest() {
    local tree="${1:-}" output="${2:-}"
    [[ -d "$tree/root" && -d "$tree/meta" && -n "$output" ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -I - "$tree" "$output" <<'PY_BACKUP_MANIFEST'
import hashlib
import os
import stat
import sys
import tempfile
from pathlib import Path

base = Path(sys.argv[1]).resolve(strict=True)
out = Path(sys.argv[2])
try:
    out_relative = out.resolve(strict=False).relative_to(base)
except (OSError, ValueError):
    raise SystemExit(1)

def _walk_fail(err):
    raise SystemExit(1)


entries = []
for top_name in ("root", "meta"):
    top = base / top_name
    if not top.is_dir() or top.is_symlink():
        raise SystemExit(1)
    for current, dirs, files in os.walk(top, topdown=True, followlinks=False, onerror=_walk_fail):
        current_path = Path(current)
        for name in list(dirs):
            candidate = current_path / name
            try:
                mode = candidate.lstat().st_mode
            except OSError:
                raise SystemExit(1)
            if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                raise SystemExit(1)
        for name in files:
            candidate = current_path / name
            relative = candidate.relative_to(base)
            # R8C13-N01: a newline in a relative path splits one
            # record into two lines; refuse instead of writing
            # an invalid manifest while reporting success.
            if '\n' in relative.as_posix() or '\r' in relative.as_posix():
                raise SystemExit(1)
            if relative == out_relative:
                continue
            try:
                mode = candidate.lstat().st_mode
            except OSError:
                raise SystemExit(1)
            if not stat.S_ISREG(mode):
                raise SystemExit(1)
            entries.append((relative.as_posix(), candidate))

entries.sort(key=lambda item: item[0].encode("utf-8"))
out.parent.mkdir(parents=False, exist_ok=True)
tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=str(out.parent))
tmp = Path(tmp_name)
try:
    with os.fdopen(tmp_fd, "w", encoding="utf-8", newline="\n") as handle:
        for relative, candidate in entries:
            digest = hashlib.sha256()
            with candidate.open("rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
            handle.write(f"{digest.hexdigest()}  {relative}\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, out)
except Exception:
    try:
        tmp.unlink()
    except OSError:
        pass
    raise SystemExit(1)
PY_BACKUP_MANIFEST
}

confirm_remote_script_hash() {
    local label="$1" url="$2" sha="$3"
    # Refuse without an explicit pin. Interactive confirm alone is not a trust root.
    if [[ -z "${ABOX_REMOTE_SHA256_ALLOWLIST:-}" ]]; then
        msg "${RED}[!] Refusing to run third-party remote script without ABOX_REMOTE_SHA256_ALLOWLIST.${NC}"
        msg "${YELLOW}[*] Set ABOX_REMOTE_SHA256_ALLOWLIST to a comma/space-separated list of expected SHA256 digests, then retry.${NC}"
        msg "${YELLOW}[*] Displayed digest for pinning: ${sha}${NC}"
        return 1
    fi
    if ! sha256_in_allowlist "$sha" "$ABOX_REMOTE_SHA256_ALLOWLIST"; then
        die "Remote script SHA256 is not in ABOX_REMOTE_SHA256_ALLOWLIST: ${label}"
    fi
    msg "${GREEN}[*] Remote script SHA256 matched ABOX_REMOTE_SHA256_ALLOWLIST.${NC}"
    case "${ABOX_LANG:-zh}" in
        en)
        msg "${YELLOW}[!] This is third-party code outside A-Box control even after digest pin.${NC}"
        msg "${YELLOW}[!] Source: ${url}${NC}"
        confirm_yes_no 'Execute this digest-pinned third-party script? [y/n] (Enter = No): '
            ;;
        ru)
        msg "${YELLOW}[!] Это код третьей стороны вне контроля A-Box, даже после digest pin.${NC}"
        msg "${YELLOW}[!] Источник: ${url}${NC}"
        confirm_yes_no 'Выполнить этот сторонний скрипт с фиксированным digest? [y/n] (Enter = No): '
            ;;
        fa)
        msg "${YELLOW}[!] این کد سوم‌طرفانه خارج از کنترل A-Box است حتی پس از digest pin.${NC}"
        msg "${YELLOW}[!] منبع: ${url}${NC}"
        confirm_yes_no 'این اسکریپت سوم‌طرف با digest ثابت اجرا شود؟ [y/n] (Enter = No): '
            ;;
        ja)
            msg "${YELLOW}[!] ダイジェストを固定していても、これは A-Box の管理外にあるサードパーティーコードです。${NC}"
            msg "${YELLOW}[!] ソース: ${url}${NC}"
            confirm_yes_no 'ダイジェストを固定したこのサードパーティースクリプトを実行しますか？[y/n] (Enter = No): '
            ;;
        zh-tw)
        msg "${YELLOW}[!] 即使摘要已釘扎，仍是 A-Box 無法控制的第三方程式碼。${NC}"
        msg "${YELLOW}[!] 來源：${url}${NC}"
        confirm_yes_no '確認執行此已釘扎摘要的第三方指令碼？[y/n] (Enter = No): '
            ;;
        *)
        msg "${YELLOW}[!] 即使摘要已钉扎，仍是 A-Box 无法控制的第三方代码。${NC}"
        msg "${YELLOW}[!] 来源：${url}${NC}"
        confirm_yes_no '确认执行此已钉扎摘要的第三方脚本？[y/n] (Enter = No): '
            ;;
    esac
}

# SYD-B E0 companion: the main script shadows clear() so a dumb/unknown
# TERM never emits ncurses junk into its own logs, but third-party children
# launched via env -i used to get the raw TERM. sudo turns dumb into
# unknown, and under unknown whiptail/newt cannot initialise at all (W4
# tb3: Check.Place exits via *)exit 1 with zero output). Normalise the
# TERM handed to children: unusable values become xterm, a usable caller
# TERM passes through untouched.
_abox_child_term() {
    case "${TERM:-}" in
        ''|dumb|unknown) printf '%s\n' 'xterm' ;;
        *) printf '%s\n' "$TERM" ;;
    esac
}

sni_normalize_candidate_file() {
    local source="${1:-}" output="${2:-}" bytes line domain rows=0
    local -A seen=()
    [[ -n "$source" && -n "$output" && -f "$source" && ! -L "$source" ]] || return 1
    bytes=$(wc -c < "$source" 2>/dev/null | tr -d ' ') || return 1
    [[ "$bytes" =~ ^[0-9]+$ ]] || return 1
    (( bytes > 0 && bytes <= ABOX_SNI_CANDIDATE_MAX_BYTES )) || return 1
    : > "$output" || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        domain="${line,,}"
        [[ ${#domain} -le 253 && "$domain" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || return 1
        if [[ -z "${seen[$domain]+x}" ]]; then
            seen["$domain"]=1
            rows=$((rows + 1))
            (( rows <= ABOX_SNI_CANDIDATE_MAX_ROWS )) || return 1
            printf '%s\n' "$domain" >> "$output" || return 1
        fi
    done < "$source"
    (( rows >= ABOX_SNI_CANDIDATE_MIN_ROWS && rows <= ABOX_SNI_CANDIDATE_MAX_ROWS ))
}

sni_store_candidate_cache() {
    local source="${1:-}" cache="${ABOX_DIR}/A-Box-sni-candidates.txt"
    [[ $EUID -eq 0 && -d "$ABOX_DIR" && ! -L "$ABOX_DIR" ]] || return 1
    [[ -f "$source" && ! -L "$source" ]] || return 1
    path_owned_by_root "$ABOX_DIR" || return 1
    path_mode_has_no_group_other_write "$ABOX_DIR" || return 1
    [[ ! -L "$cache" && ( ! -e "$cache" || -f "$cache" ) ]] || return 1
    path_parent_chain_safe "$cache" || return 1
    install_file_atomically "$source" "$cache" 600 || return 1
    path_owned_by_root "$cache" && path_mode_has_no_group_other_write "$cache"
}

# SNI leg: age of a seed file in whole days (empty when unstatable).
sni_seed_age_days() {
    local path="${1:-}" now mtime
    [[ -n "$path" && -f "$path" ]] || { printf '\n'; return 0; }
    now=$(date +%s 2>/dev/null || printf '0')
    mtime=$(stat -c %Y "$path" 2>/dev/null || stat -f %m "$path" 2>/dev/null || printf '0')
    [[ "$now" =~ ^[0-9]+$ && "$mtime" =~ ^[0-9]+$ && "$now" -ge "$mtime" ]] || { printf '\n'; return 0; }
    printf '%s\n' $(( (now - mtime) / 86400 ))
}

# SNI leg: warn (never fail) when a seed file is older than 90 days.
# A stale seed still works (runtime probing drops dead hosts) but silently
# wastes probe budget, so the age is surfaced instead of hidden.
sni_seed_freshness_warning() {
    local path="${1:-}" age
    age=$(sni_seed_age_days "$path")
    [[ -n "$age" ]] || return 0
    if (( age > 90 )); then
        printf '%s\n' "[SNI] Candidate seed ${path} is ${age} days old (>90 days); review data/sni-candidates.txt for dead hosts." >&2
    fi
    return 0
}

# SNI leg ⑤: record where the seed came from (download/cache/bundled/override)
# and its age in days, for the selector's failure/exhaustion reporting.
# Never fails: an unknown age is reported as unknown, not as an error.
sni_note_seed_origin() {
    local origin="${1:-unknown}" path="${2:-}"
    SNI_SEED_ORIGIN="$origin"
    SNI_SEED_AGE_DAYS=$(sni_seed_age_days "$path")
    if [[ "$origin" == 'cache' || "$origin" == 'bundled' ]]; then
        sni_seed_freshness_warning "$path"
    fi
    return 0
}

# SNI leg ⑤: last successfully APPLIED SNI, persisted only after a deploy
# commits (never on mere nomination). Format: sni<TAB>port<TAB>YYYY-MM-DD.
# A previously saved Amazon target gets exactly the same treatment as any
# other saved target: reverify under the current policy, use only if it qualifies.
sni_save_last_successful() {
    local sni="${1:-}" port="${2:-}" file tmp
    valid_sni "$sni" || return 1
    [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
    [[ -n "${ABOX_DIR:-}" && -d "$ABOX_DIR" && ! -L "$ABOX_DIR" ]] || return 1
    file="${ABOX_DIR}/A-Box-sni-last-successful"
    [[ ! -L "$file" && ( ! -e "$file" || -f "$file" ) ]] || return 1
    tmp=$(umask 077; mktemp "${ABOX_DIR}/.sni-last.XXXXXX") || return 1
    printf '%s\t%s\t%s\n' "$sni" "$port" "$(date +%F 2>/dev/null || printf 'unknown')" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -f -- "$tmp" "$file" || { rm -f -- "$tmp"; return 1; }
    [[ $EUID -eq 0 ]] && chown root:root "$file" 2>/dev/null || true
    return 0
}

# Prints "sni<TAB>port<TAB>date" for the last successfully applied SNI, or returns 1.
sni_load_last_successful() {
    local file sni port sdate
    [[ -n "${ABOX_DIR:-}" ]] || return 1
    file="${ABOX_DIR}/A-Box-sni-last-successful"
    [[ -f "$file" && ! -L "$file" ]] || return 1
    IFS=$'\t' read -r sni port sdate < "$file" || return 1
    valid_sni "$sni" || return 1
    [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
    printf '%s\t%s\t%s\n' "$sni" "$port" "${sdate:-unknown}"
}

# SNI leg, mainland verification (the biggest design gap): VPS-side probing
# can never prove a mainland client can reach this VPS with a given SNI.
# These helpers guide + record a mainland check; an SNI without a mainland
# record is only ever labelled "VPS-side verified", never "mainland reachable".
# Sydney cannot test the mainland path: that gap is stated, never papered over.
sni_mainland_verify_guide() {
    local sni="${1:-}" port="${2:-443}" ip="${3:-<server-ip>}"
    printf '%s\n' '[SNI mainland check] VPS-side probing cannot prove mainland reachability.' >&2
    printf '%s\n' "[SNI mainland check] From a mainland network, run both steps for SNI ${sni} (port ${port}, VPS ${ip}):" >&2
    printf '%s\n' "[SNI mainland check]   1. Ordinary TLS: curl -vk --resolve ${sni}:${port}:${ip} https://${sni}:${port}/ --max-time 10" >&2
    printf '%s\n' '[SNI mainland check]      Expect HTTP 200/3xx via the Reality dest fallback; a timeout/reset means the path is blocked.' >&2
    printf '%s\n' '[SNI mainland check]   2. Real Reality client: import the issued link for this SNI/port and connect; confirm traffic flows.' >&2
    printf '%s\n' '[SNI mainland check] Then record the result with sni_record_mainland_result (or the Toolbox SNI records view). Until recorded, this SNI is "VPS-side verified" only.' >&2
    return 0
}

# Interactive mainland record: prompts for the two mainland checks and appends
# one TSV line (date<TAB>sni<TAB>port<TAB>tls_ok<TAB>reality_ok) to
# $ABOX_DIR/A-Box-sni-mainland.tsv. EOF/cancel records nothing.
sni_record_mainland_result() {
    local sni="${1:-}" port="${2:-}" file tls_ans='' rt_ans='' tls_ok=0 rt_ok=0
    valid_sni "$sni" || return 1
    [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
    [[ -n "${ABOX_DIR:-}" && -d "$ABOX_DIR" && ! -L "$ABOX_DIR" ]] || return 1
    read -r -p '[SNI mainland] Ordinary TLS access from the mainland OK? [y/n] (Enter = No): ' tls_ans || return 1
    read -r -p '[SNI mainland] Real Reality client connection OK? [y/n] (Enter = No): ' rt_ans || return 1
    is_yes "$tls_ans" && tls_ok=1
    is_yes "$rt_ans" && rt_ok=1
    file="${ABOX_DIR}/A-Box-sni-mainland.tsv"
    [[ ! -L "$file" && ( ! -e "$file" || -f "$file" ) ]] || return 1
    printf '%s\t%s\t%s\t%s\t%s\n' "$(date +%F 2>/dev/null || printf 'unknown')" "$sni" "$port" "$tls_ok" "$rt_ok" >> "$file" || return 1
    chmod 600 "$file" 2>/dev/null || true
    printf '%s\n' "[SNI mainland] Recorded: ${sni}:${port} tls_ok=${tls_ok} reality_ok=${rt_ok}." >&2
    return 0
}

# Prints the latest mainland record, or states plainly that none exists.
sni_mainland_status() {
    local file line
    [[ -n "${ABOX_DIR:-}" ]] || { printf '%s\n' '[SNI mainland] No mainland client test recorded; SNI is VPS-side verified only.' >&2; return 1; }
    file="${ABOX_DIR}/A-Box-sni-mainland.tsv"
    [[ -s "$file" && ! -L "$file" ]] || { printf '%s\n' '[SNI mainland] No mainland client test recorded; SNI is VPS-side verified only.' >&2; return 1; }
    line=$(tail -n 1 "$file" 2>/dev/null || true)
    [[ -n "$line" ]] || { printf '%s\n' '[SNI mainland] No mainland client test recorded; SNI is VPS-side verified only.' >&2; return 1; }
    printf '%s\n' "[SNI mainland] Latest record: ${line}" >&2
    return 0
}

sni_load_candidate_seed() {
    local output="${1:-}" override="${ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE:-}"
    local url="${ABOX_SNI_CANDIDATE_URL:-$ABOX_SNI_CANDIDATE_URL_DEFAULT}"
    local downloaded normalized cache local_seed script_dir download_ok=0 _curl_rc=0
    [[ -n "$output" && -f "$output" && ! -L "$output" ]] || return 1
    downloaded=$(umask 077; mktemp /tmp/A-Box-sni-download.XXXXXX) || return 1
    normalized=$(umask 077; mktemp /tmp/A-Box-sni-normalized.XXXXXX) || { rm -f -- "$downloaded"; return 1; }
    cache="${ABOX_DIR}/A-Box-sni-candidates.txt"

    if [[ -n "$override" ]]; then
        if sni_normalize_candidate_file "$override" "$normalized"; then
            cat -- "$normalized" > "$output" || { rm -f -- "$downloaded" "$normalized"; return 1; }
            sni_note_seed_origin 'override' "$override"
            rm -f -- "$downloaded" "$normalized"
            return 0
        fi
        rm -f -- "$downloaded" "$normalized"
        return 1
    fi

    # This endpoint is data-only. Never execute downloaded content; accept HTTPS only.
    if [[ "$url" == https://* && "$url" != *$'\n'* && "$url" != *$'\r'* ]]; then
        # --proto-redir pins redirects to HTTPS. The head -c cap truncates
        # in flight, so an unknown-length response cannot fill the disk even
        # on curl versions whose --max-filesize only bites once the size is
        # known (a version gate would disable downloads on every distro
        # shipping curl < 8.4). Do not fall back to wget: it has no portable
        # hard output-size cap and would defeat this guard.
        if command -v curl >/dev/null 2>&1; then
            curl -fLsS --proto =https --proto-redir =https --connect-timeout 8 --max-time 35 --max-filesize "$ABOX_SNI_CANDIDATE_MAX_BYTES" "$url" 2>/dev/null | head -c $((ABOX_SNI_CANDIDATE_MAX_BYTES + 1)) > "$downloaded" 2>/dev/null
            _curl_rc=${PIPESTATUS[0]}
            if (( _curl_rc == 0 )) && [[ -f "$downloaded" ]] && (( $(wc -c < "$downloaded" 2>/dev/null || echo 0) <= ABOX_SNI_CANDIDATE_MAX_BYTES )); then
                download_ok=1
            fi
        fi
    fi
    if (( download_ok == 1 )) && sni_normalize_candidate_file "$downloaded" "$normalized"; then
        if cat -- "$normalized" > "$output"; then
            sni_note_seed_origin 'download' "$downloaded"
            if [[ $EUID -eq 0 && -d "$ABOX_DIR" && ! -L "$ABOX_DIR" ]]; then
                if ! sni_store_candidate_cache "$normalized"; then
                    msg "${YELLOW}[!] $(tr_msg sni_load_candidate_seed_cache_update_failed)${NC}"
                fi
            fi
            rm -f -- "$downloaded" "$normalized"
            return 0
        fi
    fi

    # Network failure or invalid data: prefer a previously validated local cache.
    if [[ -f "$cache" && ! -L "$cache" ]] && \
        { [[ $EUID -ne 0 ]] || { path_owned_by_root "$cache" && path_mode_has_no_group_other_write "$cache" && path_parent_chain_safe "$cache"; }; } && \
        sni_normalize_candidate_file "$cache" "$normalized"; then
        cat -- "$normalized" > "$output" || { rm -f -- "$downloaded" "$normalized"; return 1; }
        sni_note_seed_origin 'cache' "$cache"
        msg "${YELLOW}[!] $(tr_msg sni_load_candidate_seed_use_cached)${NC}"
        [[ -n "${SNI_SEED_AGE_DAYS:-}" ]] && printf '%s\n' "[SNI] Cached candidate seed is ${SNI_SEED_AGE_DAYS} days old." >&2
        rm -f -- "$downloaded" "$normalized"
        return 0
    fi

    # Support a source checkout/zip with data/ beside the script (e.g. first CI run).
    script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd -P) || script_dir=''
    local_seed="${script_dir:+$script_dir/data/sni-candidates.txt}"
    if [[ -n "$local_seed" && -f "$local_seed" && ! -L "$local_seed" ]] && sni_normalize_candidate_file "$local_seed" "$normalized"; then
        cat -- "$normalized" > "$output" || { rm -f -- "$downloaded" "$normalized"; return 1; }
        sni_note_seed_origin 'bundled' "$local_seed"
        msg "${YELLOW}[!] $(tr_msg sni_load_candidate_seed_use_bundled)${NC}"
        rm -f -- "$downloaded" "$normalized"
        return 0
    fi
    rm -f -- "$downloaded" "$normalized"
    return 1
}

remove_sni_candidate_cache() {
    local cache="${ABOX_DIR}/A-Box-sni-candidates.txt"
    [[ -e "$cache" || -L "$cache" ]] || return 0
    [[ -f "$cache" && ! -L "$cache" ]] || return 1
    path_owned_by_root "$cache" || return 1
    path_mode_has_no_group_other_write "$cache" || return 1
    path_tree_has_mountpoint "$cache" && return 1
    rm -f -- "$cache" || return 1
    [[ ! -e "$cache" && ! -L "$cache" ]]
}

sni_resolve_public_ip() {
    local domain="${1:-}" ip any=0 chosen='' resolved=''
    valid_domain "$domain" || return 1
    resolved=$(resolve_domain_addresses "$domain") || return 1
    resolved=$(awk '!seen[$0]++' <<< "$resolved")
    [[ -n "$resolved" ]] || return 1
    while IFS= read -r ip; do
        [[ -n "$ip" ]] || continue
        any=1
        valid_public_ip "$ip" || return 1
        [[ -n "$chosen" ]] || chosen="$ip"
    done <<< "$resolved"
    (( any == 1 )) && [[ -n "$chosen" ]] || return 1
    printf '%s\n' "$chosen"
}

write_sni_candidate_library() {
    local profile="${1:-full}" out="$2" raw generated tmp append_tmp out_tmp max_count
    [[ -n "$out" ]] || die 'SNI candidate output path missing.'
    path_parent_chain_safe "$out" || die 'SNI candidate output path is unsafe.'
    [[ ! -L "$out" && ( ! -e "$out" || -f "$out" ) ]] || die 'SNI candidate output target is unsafe.'
    raw=$(umask 077; mktemp /tmp/A-Box-sni-lib.XXXXXX) || die 'SNI library temporary file creation failed.'
    generated=$(umask 077; mktemp /tmp/A-Box-sni-lib-generated.XXXXXX) || { rm -f "$raw"; die 'SNI generated library temporary file creation failed.'; }
    tmp=$(umask 077; mktemp /tmp/A-Box-sni-lib-filtered.XXXXXX) || { rm -f "$raw" "$generated"; die 'SNI library filtered temporary file creation failed.'; }

    sni_load_candidate_seed "$raw" || { rm -f -- "$raw" "$generated" "$tmp"; die 'SNI candidate data is unavailable or failed validation; upload data/sni-candidates.txt or restore the validated cache.'; }


    # Generate conservative subdomain variants for strong apexes. Invalid/nonexistent hosts are filtered by TLS probing.
    awk 'NF && $0 !~ /^#/ {print tolower($0)}' "$raw" | \
        sed -E 's#^https?://##; s#/.*$##; s/:443$//; s/[[:space:]]//g' | \
        grep -E '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' | \
        awk '!seen[$0]++' > "$generated"

    append_tmp=$(umask 077; mktemp /tmp/A-Box-sni-lib-append.XXXXXX) || { rm -f "$raw" "$generated" "$tmp"; die 'SNI candidate append temporary file creation failed.'; }
    # D10: match strong apexes by table lookup, not one giant
    # alternation regex: mawk 1.3.3 (Debian 10 buster) rejects regexes
    # over its implementation size limit, which aborted the whole
    # script via die (self-test printed no marker). Table lookup is
    # exact-match, identical semantics, and portable across mawk/gawk.
    # SNI leg: the generation prefixes below are the only ones manufactured
    # here. Infrastructure prefixes (api/status/cdn/assets/static/...) are
    # deliberately NOT generated: the auto-select pool discards them, so
    # generating them would only waste toolbox-radar probe budget. One rule
    # for both paths: a host the pool would discard is never manufactured.
    if ! awk -F. 'BEGIN {
        n = split("apache mozilla docker kubernetes linuxfoundation cncf python rust-lang golang go oracle ibm redhat ubuntu debian nginx postgresql mongodb elastic hashicorp terraform confluent digitalocean linode vultr hetzner scaleway ietf w3 rfc-editor openssl curl gnu kernel freebsd openbsd netbsd eclipse jetbrains npmjs nodejs typescriptlang redis sqlite mysql archive stackoverflow stackexchange nasa stanford mit berkeley ethz epfl", _strong, " ")
        for (i = 1; i <= n; i++) strong[_strong[i]] = 1
    }
    NF>=2 {
        base=$(NF-1); apex=base "." $NF
        if (base in strong) print apex
    }' "$generated" | awk '!seen[$0]++' | while IFS= read -r apex; do
        for p in www docs doc developer developers blog repo packages pkg files raw resources community learn training security; do
            printf '%s.%s\n' "$p" "$apex"
        done
        printf '%s\n' "$apex"
    done > "$append_tmp"; then
        rm -f "$raw" "$generated" "$tmp" "$append_tmp"
        die 'SNI candidate variant generation failed.'
    fi
    cat "$append_tmp" >> "$generated" || { rm -f "$raw" "$generated" "$tmp" "$append_tmp"; die 'SNI candidate merge failed.'; }
    rm -f "$append_tmp"

    if ! awk 'NF && $0 !~ /^#/ {print tolower($0)}' "$generated" | \
        sed -E 's#^https?://##; s#/.*$##; s/:443$//; s/[[:space:]]//g' | \
        grep -E '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' | \
        grep -Ev '(^|\.)(doubleclick|googlesyndication|googleadservices|facebook|tiktok|tracking|track|ads|analytics|telemetry)\.' | \
        grep -Ev '^(api|status|cdn|assets|static|img|images|auth|login|mail|smtp|metrics|telemetry|edge|mobile|support|help|download|downloads|registry|acme-v02)\.' | \
        awk '!seen[$0]++' > "$tmp"; then
        rm -f "$raw" "$generated" "$tmp" "$append_tmp"
        die 'SNI candidate filtering failed.'
    fi
    [[ -s "$tmp" ]] || { rm -f "$raw" "$generated" "$tmp" "$append_tmp"; die 'SNI candidate filtering produced an empty library.'; }

    if [[ "$profile" == 'mini' ]]; then
        max_count="${ABOX_SNI_MINI_MAX:-$ABOX_SNI_DEFAULT_MAX}"
    else
        max_count="${ABOX_SNI_FULL_MAX:-$ABOX_SNI_DEFAULT_MAX}"
    fi
    if ! [[ "$max_count" =~ ^[0-9]+$ ]]; then
        max_count="$ABOX_SNI_DEFAULT_MAX"
    fi
    # Clamp by digit length before any arithmetic: values beyond int64
    # wrap negative in (( )) and would pass the clamp, while awk would
    # then treat the raw huge string as unbounded (NR<=n always true).
    local _mc="$max_count"
    while [[ "$_mc" == 0?* && ${#_mc} -gt 1 ]]; do _mc="${_mc#0}"; done
    # shellcheck disable=SC2071
    if [[ "$_mc" == '0' ]] || [[ ${#_mc} -gt ${#ABOX_SNI_HARD_MAX} ]] || { [[ ${#_mc} -eq ${#ABOX_SNI_HARD_MAX} ]] && [[ "$_mc" > "$ABOX_SNI_HARD_MAX" ]]; }; then
        max_count="$ABOX_SNI_HARD_MAX"
    else
        max_count="$_mc"
    fi
    out_tmp=$(mktemp "${out}.A-Box-new.XXXXXX") || { rm -f "$raw" "$generated" "$tmp"; die 'SNI candidate output temporary file creation failed.'; }
    if ! awk -v n="$max_count" 'NR<=n {print}' "$tmp" > "$out_tmp"; then
        rm -f "$raw" "$generated" "$tmp" "$out_tmp"
        die 'SNI candidate output generation failed.'
    fi
    [[ -s "$out_tmp" ]] || { rm -f "$raw" "$generated" "$tmp" "$out_tmp"; die 'SNI candidate output is empty.'; }
    chmod 600 "$out_tmp" || { rm -f "$raw" "$generated" "$tmp" "$out_tmp"; die 'SNI candidate output permissions failed.'; }
    [[ $EUID -eq 0 ]] && chown root:root "$out_tmp" || true
    mv -f -- "$out_tmp" "$out" || { rm -f "$raw" "$generated" "$tmp" "$out_tmp"; die 'SNI candidate atomic commit failed.'; }
    rm -f "$raw" "$generated" "$tmp"
}

sni_domain_penalty() {
    local domain="${1,,}" penalty=0
    case "$domain" in
        www.apple.com|www.icloud.com) penalty=$((penalty + 1800)) ;;
        www.nike.com|www.adidas.com|www.google.com|www.youtube.com|www.netflix.com) penalty=$((penalty + 500)) ;;
        *.google.com|*.gstatic.com|*.googleapis.com|*.youtube.com|*.facebook.com|*.instagram.com|*.twitter.com|*.x.com|*.tiktok.com|*.telegram.org|*.whatsapp.com|*.wikipedia.org|*.wikimedia.org|*.openai.com|*.anthropic.com|*.huggingface.co|*.torproject.org|*.nist.gov|*.cisa.gov|*.github.com|*.apple.com|*.icloud.com|apple.com|icloud.com|github.com|*.doubleclick.net|*.googlesyndication.com|*.googleadservices.com) penalty=$((penalty + 2400)) ;;
    esac
    case "$domain" in
        # 2026-10-17: microsoft/bing removed from the -220 preferred tier.
        # [无法核实] 2026-11-29: the earlier citations for this rule (an Xray
        # issue thread, a 2026-09-30 blog post, claimed RKN SNI-consistency
        # checks) could not be verified against a primary source, so none
        # of them is cited here as an official finding. The rule stands as
        # a per-hostname, dated, revocable scoring rule: microsoft/apple-
        # class targets are heavily abused in the wild and earn no
        # preference here.
        # amazon stays neutral (penalty 0): no preference, no privilege.
        *.apache.org|*.ietf.org|*.rfc-editor.org|*.w3.org|*.unicode.org|*.icann.org|*.iana.org|*.iso.org|*.itu.int|*.nginx.org|*.openssl.org|*.curl.se|*.kernel.org|*.debian.org|*.ubuntu.com|*.linuxfoundation.org|*.cncf.io) penalty=$((penalty - 220)) ;;
        # B-09: Pure CDN hostnames must not be rewarded in stage 1 (stage 2 assigns +500 -> R tier).
        *.cloudflare.com|*.akamai.com|*.fastly.com) penalty=$((penalty + 400)) ;;
        docs.*|developer.*|developers.*|learn.*|support.*|download.*|downloads.*|packages.*|repo.*|registry.*|resources.*|community.*|help.*|security.*|*.mozilla.org|*.confluent.io|*.python.org|*.rust-lang.org|*.nodejs.org|*.postgresql.org|*.sqlite.org|*.eclipse.org|*.gnu.org|*.git-scm.com|*.cmake.org|*.llvm.org|*.mariadb.org|*.mysql.com) penalty=$((penalty - 120)) ;;
        *.samsung.com|*.lenovo.com|*.dell.com|*.intel.com|*.amd.com|*.nvidia.com|*.cisco.com|*.huawei.com|*.ericsson.com|*.nokia.com|*.siemens.com|*.un.org|*.who.int|*.unesco.org|*.cern.ch|*.esa.int|*.mit.edu|*.stanford.edu|*.berkeley.edu|*.cam.ac.uk|*.ox.ac.uk|*.ethz.ch|*.epfl.ch|*.crossref.org|*.orcid.org|*.openstreetmap.org) penalty=$((penalty - 60)) ;;
    esac
    printf '%s\n' "$penalty"
}

asn_lookup_ip() {
    local ip="${1:-}" cache_dir="${2:-}" cache_file body asn='' country='' org='' uid gid mode http_code
    [[ -n "$ip" && "$ip" != 'N/A' ]] || { printf 'asn=unknown\tcountry=unknown\torg=unknown'; return 0; }
    [[ -n "$cache_dir" && -d "$cache_dir" && ! -L "$cache_dir" ]] || return 1
    uid=$(stat -c %u "$cache_dir" 2>/dev/null) || return 1
    gid=$(stat -c %g "$cache_dir" 2>/dev/null) || return 1
    mode=$(stat -c %a "$cache_dir" 2>/dev/null) || return 1
    # C-05: stat -c %a outputs "700" (no leading 0), not "0700".
    [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^0?700$ ]] || return 1
    cache_file="$cache_dir/$(printf '%s' "$ip" | tr -c 'A-Za-z0-9_.:-' '_')"
    # Cache first: a 429 short-circuit must not shadow already-known
    # ASN/org (including CDN marks) for cached IPs.
    if [[ -s "$cache_file" ]]; then
        cat "$cache_file"
        return 0
    fi
    # Global short-circuit after ipinfo.io rate-limit (429) for this SNI run.
    # G8-16: the marker skips ONLY the ipinfo attempt, never the ip-api
    # fallback below: a rate-limited ipinfo must not blind every later
    # uncached IP when the backup source can still answer.
    if [[ ! -f "$cache_dir/.rate_limited" ]]; then
        body=$(curl -sS -w $'\n%{http_code}' --connect-timeout 2 -m 4 "https://ipinfo.io/${ip}/json" 2>/dev/null || true)
        http_code=${body##*$'\n'}
        body=${body%$'\n'*}
        if [[ "$http_code" == '429' ]]; then
            # SNI leg: a 429 is locality-unknown, not a TLS failure and not
            # evidence for an A or B tier. Mark it and fall through to the
            # backup source below instead of giving up here.
            : > "$cache_dir/.rate_limited" 2>/dev/null || true
        fi
        if [[ "$http_code" == '200' && -n "$body" ]] && command -v jq >/dev/null 2>&1; then
            org=$(jq -r '.org // "unknown"' <<< "$body" 2>/dev/null | tr '\t\n\r' '   ' | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//')
            country=$(jq -r '.country // "unknown"' <<< "$body" 2>/dev/null | tr '\t\n\r' '   ' | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//')
            asn=$(sed -nE 's/^(AS[0-9]+).*/\1/p' <<< "$org")
        fi
    fi
    if [[ -z "${asn:-}" || "$asn" == 'unknown' ]]; then
        # SNI leg: backup ASN source (ip-api.com free endpoint, no key;
        # free tier is HTTP-only). Only consulted when ipinfo gave nothing
        # usable, so a 429 no longer means A/B tiers vanish for the day.
        local _ipapi_body='' _ipapi_as='' _ipapi_cc='' _ipapi_org=''
        _ipapi_body=$(curl -sS --connect-timeout 2 -m 4 "http://ip-api.com/json/${ip}?fields=status,as,countryCode,org" 2>/dev/null || true)
        if [[ -n "$_ipapi_body" ]]; then
            if command -v jq >/dev/null 2>&1; then
                [[ "$(jq -r '.status // "fail"' <<< "$_ipapi_body" 2>/dev/null)" == 'success' ]] || _ipapi_body=''
                _ipapi_as=$(jq -r '.as // ""' <<< "$_ipapi_body" 2>/dev/null || true)
                _ipapi_cc=$(jq -r '.countryCode // ""' <<< "$_ipapi_body" 2>/dev/null || true)
                _ipapi_org=$(jq -r '.org // ""' <<< "$_ipapi_body" 2>/dev/null || true)
            else
                grep -q '"status"[[:space:]]*:[[:space:]]*"success"' <<< "$_ipapi_body" || _ipapi_body=''
                _ipapi_as=$(sed -nE 's/.*"as"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' <<< "$_ipapi_body")
                _ipapi_cc=$(sed -nE 's/.*"countryCode"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' <<< "$_ipapi_body")
                _ipapi_org=$(sed -nE 's/.*"org"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' <<< "$_ipapi_body")
            fi
            if [[ -n "$_ipapi_as" ]]; then
                asn=$(sed -nE 's/^(AS[0-9]+).*/\1/p' <<< "$_ipapi_as")
                [[ -n "$_ipapi_cc" ]] && country="$_ipapi_cc"
                [[ -n "$_ipapi_org" ]] && org="$_ipapi_org"
            fi
        fi
    fi
    [[ -n "$asn" ]] || asn='unknown'
    [[ -n "$country" ]] || country='unknown'
    [[ -n "$org" ]] || org='unknown'
    printf 'asn=%s\tcountry=%s\torg=%s' "$asn" "$country" "$org" | tee "$cache_file" 2>/dev/null || true
}


sni_org_cdn_penalty() {
    local domain="${1,,}" org="${2,,}" penalty=0
    # This is a risk label, not a site-quality bonus. Do not cancel CDN risk
    # with a negative preference for a familiar brand/domain.
    # R48-M1: the old case matched unbounded substrings on "$org $domain",
    # so an unrelated org such as METANET AG scored as Meta (1000) and
    # was graded R / excluded from auto-select (which only takes A/B/C).
    # Match vendor names as whole words in the org (non-alphanumerics
    # are word separators) and as whole labels in the domain instead.
    # Penalties and branch precedence are unchanged.
    local _ow=" ${org//[^a-z0-9]/ } " _dw=" ${domain//./ } "
    case "$_ow $_dw" in
        *" cloudflare "*|*" cloudfront "*|*" fastly "*|*" akamai "*|*" edgecast "*|*" stackpath "*|*" bunny "*|*" cdn77 "*) penalty=500 ;;
        *" google "*|*" facebook "*|*" meta "*|*" telegram "*|*" twitter "*|*" openai "*|*" anthropic "*|*" huggingface "*|*" apple "*|*" icloud "*) penalty=1000 ;;
        *" amazon "*|*" aws "*) penalty=220 ;;
        *" microsoft "*|*" verizon "*) penalty=180 ;;
    esac
    printf '%s\n' "$penalty"
}

sni_domain_public_dns() {
    sni_resolve_public_ip "${1:-}" >/dev/null
}

sni_raw_score() {
    local app="$1" start="$2" total="$3" penalty="$4"
    # Preserve signed scores. Clamping negative values to 0 made many preferred
    # domains tie at zero and then appear alphabetically instead of by score.
    awk -v app="$app" -v start="$start" -v total="$total" -v p="$penalty" \
        'BEGIN { printf "%d\n", int(app*1000 + start*220 + total*60 + p) }'
}

sni_adjust_score() {
    local score="$1" adjustment="$2"
    # Lower is better; keep ASN/country/CDN adjustments signed and sortable.
    awk -v s="$score" -v a="$adjustment" \
        'BEGIN { printf "%d\n", int(s) + int(a) }'
}

sni_probe_domain() {
    local domain="$1" raw="$2" timeout_s="${3:-6}" metrics code _t_connect t_app t_start t_total http_version remote_ip penalty score target_ip resolve_entry curl_args=()
    [[ "$domain" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || return 0
    [[ "$timeout_s" =~ ^[0-9]+$ ]] || return 0
    timeout_s=$((10#$timeout_s))
    (( timeout_s > 300 )) && timeout_s=300
    # Resolve once, reject non-public answers, and pin curl to the accepted IP.
    # This avoids mixing validation for one address with a request to another.
    target_ip=$(sni_resolve_public_ip "$domain") || return 0
    if [[ "$target_ip" == *:* ]]; then resolve_entry="${domain}:443:[${target_ip}]"; else resolve_entry="${domain}:443:${target_ip}"; fi
    if [[ "${ABOX_CURL_TLS13_SUPPORTED:-0}" == '1' ]]; then curl_args+=(--tlsv1.3); fi
    if [[ "${ABOX_CURL_HTTP2_SUPPORTED:-0}" == '1' ]]; then curl_args+=(--http2); fi
    metrics=$(curl --noproxy '*' --resolve "$resolve_entry" -sSI "${curl_args[@]}" \
        --connect-timeout "$timeout_s" --max-time "$((timeout_s + 4))" \
        -o /dev/null \
        -w '%{http_code}\t%{time_connect}\t%{time_appconnect}\t%{time_starttransfer}\t%{time_total}\t%{http_version}\t%{remote_ip}' \
        "https://${domain}/" 2>/dev/null) || return 0
    IFS=$'\t' read -r code _t_connect t_app t_start t_total http_version remote_ip <<< "$metrics"
    [[ "$remote_ip" == "$target_ip" ]] || return 0
    # R3-08: the time fields must be strict decimals. `^[0-9.]+$`
    # accepts "0.030.1", and awk's numeric conversion silently takes
    # the leading prefix (0.030), so a malformed measurement became
    # usable raw evidence. Validate every time the row emits.
    [[ "$t_app" =~ ^[0-9]+(\.[0-9]+)?$ ]] || return 0
    [[ "$t_start" =~ ^[0-9]+(\.[0-9]+)?$ ]] || return 0
    [[ "$t_total" =~ ^[0-9]+(\.[0-9]+)?$ ]] || return 0
    awk -v v="$t_app" 'BEGIN{exit !(v>0)}' || return 0
    penalty=$(sni_domain_penalty "$domain")
    [[ "$http_version" == '2' || "$http_version" == '3' ]] || penalty=$((penalty + 350))
    [[ "$code" =~ ^(2|3|4)[0-9][0-9]$ ]] || penalty=$((penalty + 120))
    score=$(sni_raw_score "$t_app" "$t_start" "$t_total" "$penalty")
    printf '%s\t%s\tapp=%ss\tttfb=%ss\ttotal=%ss\thttp=%s\tcode=%s\tip=%s\n' "$score" "$domain" "$t_app" "$t_start" "$t_total" "$http_version" "$code" "$remote_ip" >> "$raw"
}

sni_san_matches_domain() {
    local domain="${1,,}" sanext="${2:-}" name suffix rest
    valid_domain "$domain" || return 1
    # Parse DNS SAN names as values, not as a regular expression assembled
    # from user-controlled domain text. Wildcards match exactly one label.
    while IFS= read -r name; do
        [[ -n "$name" ]] || continue
        name="${name,,}"
        [[ "$name" == "$domain" ]] && return 0
        case "$name" in
            \*.*)
                suffix="${name#*.}"
                [[ "$domain" == *.* ]] || continue
                rest="${domain#*.}"
                [[ "$rest" == "$suffix" ]] && return 0
                ;;
        esac
    done < <(printf '%s\n' "$sanext" | awk '{ while (match($0, /DNS:[^, \t\r]+/)) { item=substr($0,RSTART,RLENGTH); sub(/^DNS:/,"",item); print item; $0=substr($0,RSTART+RLENGTH) } }')
    return 1
}

sni_openssl_check() {
    local domain="$1" timeout_s="${2:-5}" target_ip="${3:-}" connect_target out cert sanext alpn='none' tls13=0 san=0
    command -v openssl >/dev/null 2>&1 || { printf 'tls13=unknown\talpn=unknown\tsan=unknown'; return 0; }
    valid_public_ip "$target_ip" || { printf 'tls13=0\talpn=none\tsan=0'; return 0; }
    if [[ "$target_ip" == *:* ]]; then connect_target="[${target_ip}]:443"; else connect_target="${target_ip}:443"; fi
    out=$(printf '' | timeout "$timeout_s" openssl s_client -connect "$connect_target" -servername "$domain" -alpn 'h2,http/1.1' -tls1_3 -showcerts 2>/dev/null | tr -d '\000') || out=''
    if [[ -n "$out" ]]; then
        grep -qiE 'Protocol *: *TLSv1\.3|New, TLSv1\.3' <<< "$out" && tls13=1
        alpn=$(awk -F': ' '/ALPN protocol/{print $2; exit}' <<< "$out")
        [[ -n "$alpn" ]] || alpn='none'
        cert=$(awk 'BEGIN{p=0}/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{exit}' <<< "$out")
        if [[ -n "$cert" ]]; then
            sanext=$(printf '%s\n' "$cert" | openssl x509 -noout -ext subjectAltName 2>/dev/null || true)
            sni_san_matches_domain "$domain" "$sanext" && san=1
        fi
    fi
    printf 'tls13=%s\talpn=%s\tsan=%s' "$tls13" "$alpn" "$san"
}

sni_verify_raw_report() {
    local raw_sorted="$1" verified="$2" verify_limit="${3:-240}" timeout_s="${4:-5}" line score domain c3 c4 c5 c6 c7 c8 check tls13 alpn san add adj n=0
    local asn_cache vps_ip vps_meta vps_asn vps_country target_ip target_meta target_asn target_country target_org asn_match same_country cdn_penalty progress_every=20
    : > "$verified" || return 1
    asn_cache=$(mktemp -d /tmp/A-Box-asn-cache.XXXXXX) || die 'SNI ASN cache directory creation failed; refusing to use a shared temporary directory.'
    # R48-L1: the three `|| return 1` exits below run before the
    # explicit cleanup at the end; a RETURN trap guarantees the cache
    # directory is removed on every exit path (same pattern as the
    # _jq_cfg trap in routing_apply_live).
    # L10-fix: a RETURN trap is a single global slot. The trap above
    # stayed installed after this function returned and refired on
    # every later function return with $asn_cache already unbound
    # (fatal under set -u; it killed $(sni_auto_select_default) and
    # emptied the default SNI). Save the caller's trap and restore it
    # from inside the action, else clear the slot, so the cleanup
    # fires exactly once (same pattern as the jq() shim).
    local _asn_caller_trap=''
    _asn_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap 'rm -rf -- "$asn_cache" 2>/dev/null || true; if [[ -n "${_asn_caller_trap:-}" ]]; then eval "$_asn_caller_trap"; else trap - RETURN; fi; true' RETURN
    vps_ip=$(get_public_ip 2>/dev/null || true)
    vps_meta=$(asn_lookup_ip "$vps_ip" "$asn_cache")
    vps_asn=$(awk -F'\t|=' '{for(i=1;i<=NF;i++) if($i=="asn"){print $(i+1); exit}}' <<< "$vps_meta")
    vps_country=$(awk -F'\t|=' '{for(i=1;i<=NF;i++) if($i=="country"){print $(i+1); exit}}' <<< "$vps_meta")
    [[ -n "$vps_asn" ]] || vps_asn='unknown'
    [[ -n "$vps_country" ]] || vps_country='unknown'
    msg "${YELLOW}[*] Stage 2: OpenSSL verification + ASN/topology scoring. VPS ${vps_ip:-N/A} ${vps_asn}/${vps_country}${NC}" >&2
    while IFS=$'\t' read -r score domain c3 c4 c5 c6 c7 c8; do
        n=$((n + 1))
        (( n > verify_limit )) && break
        if (( n == 1 || n % progress_every == 0 )); then
            printf '\r[*] Stage 2 progress: %d/%d verified' "$n" "$verify_limit" >&2
        fi
        # Extract and validate the stage-1 connected IP before stage-2 TLS.
        # Do not perform a second DNS lookup or invoke OpenSSL with an unset IP.
        target_ip="${c8#ip=}"
        if valid_public_ip "$target_ip"; then
            # R3-13: a failed TLS helper must not leave a passing-looking
            # check string behind. On any non-zero exit the row is forced
            # to unknown grades, so it lands in tier U and is skipped by
            # auto-select instead of being consumed as verified.
            if check=$(sni_openssl_check "$domain" "$timeout_s" "$target_ip"); then
                :
            else
                check=$'tls13=unknown\talpn=unknown\tsan=unknown'
            fi
            tls13=$(awk -F'\t|=' '{for(i=1;i<=NF;i++) if($i=="tls13"){print $(i+1); exit}}' <<< "$check")
            alpn=$(awk -F'\t|=' '{for(i=1;i<=NF;i++) if($i=="alpn"){print $(i+1); exit}}' <<< "$check")
            san=$(awk -F'\t|=' '{for(i=1;i<=NF;i++) if($i=="san"){print $(i+1); exit}}' <<< "$check")
        else
            target_ip='N/A'
            check=$'tls13=0\talpn=none\tsan=0'
            tls13=0
            alpn='none'
            san=0
        fi
        target_meta=$(asn_lookup_ip "$target_ip" "$asn_cache")
        target_asn=$(awk -F'\t|=' '{for(i=1;i<=NF;i++) if($i=="asn"){print $(i+1); exit}}' <<< "$target_meta")
        target_country=$(awk -F'\t|=' '{for(i=1;i<=NF;i++) if($i=="country"){print $(i+1); exit}}' <<< "$target_meta")
        target_org=$(awk -F'\t|=' '{for(i=1;i<=NF;i++) if($i=="org"){print $(i+1); exit}}' <<< "$target_meta")
        [[ -n "$target_asn" ]] || target_asn='unknown'
        [[ -n "$target_country" ]] || target_country='unknown'
        [[ -n "$target_org" ]] || target_org='unknown'
        asn_match=0
        same_country=0
        [[ "$vps_asn" != 'unknown' && "$target_asn" == "$vps_asn" ]] && asn_match=1
        [[ "$vps_country" != 'unknown' && "$target_country" == "$vps_country" ]] && same_country=1
        add=0
        [[ "$tls13" == '1' ]] || add=$((add + 6000))
        [[ "$san" == '1' ]] || add=$((add + 6000))
        [[ "$alpn" == 'h2' ]] || add=$((add + 700))
        cdn_penalty=$(sni_org_cdn_penalty "$domain" "$target_org")
        add=$((add + cdn_penalty))
        [[ "$same_country" == '1' ]] && add=$((add - 250))
        # L13 (2026-11-27): same-ASN no longer adjusts the numeric score.
        # The old -1500 bonus dwarfed measured latency (tens of points
        # for a ~30 ms handshake), so every same-ASN candidate outranked
        # every other candidate regardless of measured TLS/SAN/ALPN
        # behaviour -- tb9/tb10 both topped out as an AS16509 sweep.
        # Same-ASN is now only a tie-break at sort time (see below):
        # measured conditions rank first, and asn_match only orders rows
        # whose adjusted scores are exactly equal. asn_match is still
        # recorded per row and still feeds the A/B/C fit tier (unchanged).
        adj=$(sni_adjust_score "$score" "$add")
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\tasn=%s\tcountry=%s\tasnmatch=%s\tsamecountry=%s\torg=%s\tcdnpenalty=%s\n' \
            "$adj" "$domain" "$c3" "$c4" "$c5" "$c6" "$c7" "$c8" "$check" "$target_asn" "$target_country" "$asn_match" "$same_country" "$target_org" "$cdn_penalty" >> "$verified" || return 1
    done < "$raw_sorted" || return 1
    printf '\r[*] Stage 2 progress: %d/%d verified\n' "$(( n > verify_limit ? verify_limit : n ))" "$verify_limit" >&2
    # SNI leg: if the VPS ASN/country itself is unknown (ipinfo 429, or both
    # ASN sources down), A/B tiers are unavailable this run by construction
    # (they need asn_match/same_country == 1). Record it so the selector can
    # say so instead of silently grading everything C.
    if [[ -f "$asn_cache/.rate_limited" || "$vps_asn" == 'unknown' ]]; then
        ABOX_SNI_ASN_LOCALITY_UNKNOWN=1
    fi
    # L13: sort by measured score first; same-ASN, then same-country,
    # only break exact score ties; domain last for determinism.
    # L13b (2026-11-27): the verified file has 17 tab-separated fields,
    # not 15: the 9th printf argument ($check) is itself three fields
    # (tls13/alpn/san), so asnmatch= is field 14 and samecountry= is
    # field 15 (org= 16, cdnpenalty= 17). Do NOT "correct" these keys
    # to -k12/-k13: those are the asn=/country= strings, not the 0/1
    # tie-break flags -- a k12/k13 sort orders by ASN string and breaks
    # both tie-breaks (fixture-l13b.sh: T2/T2-rev/T2c FAIL, 3 failures).
    # The 17-column shape is also stated in the M-7 comment below and is
    # what sni_render_ranked_report reads ($12 = asn=).
    LC_ALL=C sort -t $'\t' -k1,1n -k14,14r -k15,15r -k2,2 "$verified" -o "$verified" || return 1
    rm -rf "$asn_cache" 2>/dev/null || true
}

# M-7: pad Stage-1 (8-column) rows to the 17-column verified shape so a
# Stage-2 fallback keeps its Stage-1 score instead of misgrading as D.
# Rows that already carry 17 columns pass through unchanged; the
# tls13/alpn/san markers read as tier U (unverified), never A/B/C.
_sni_pad_unverified_rows() { # $1 = 8-col raw_sorted, $2 = out file
    local _in="$1" _out="$2"
    [[ -f "$_in" && -s "$_in" && -n "$_out" ]] || return 1
    awk -F'\t' 'NF == 8 { print $0 "\ttls13=unknown\talpn=unknown\tsan=unknown\tasn=unknown\tcountry=unknown\tasnmatch=0\tsamecountry=0\torg=unknown\tcdnpenalty=0"; next } { print }' "$_in" > "$_out" 2>/dev/null || return 1
    [[ -s "$_out" ]] || return 1
}

sni_report_fit_tier() {
    local tls13="${1#tls13=}" alpn="${2#alpn=}" san="${3#san=}" \
        asn_match="${4#asnmatch=}" same_country="${5#samecountry=}" \
        cdn_penalty="${6#cdnpenalty=}"
    [[ "$cdn_penalty" =~ ^-?[0-9]+$ ]] || cdn_penalty=0
    if [[ "$tls13" == 'unknown' || "$alpn" == 'unknown' || "$san" == 'unknown' ]]; then
        # M-7: Stage 2 never ran for this row (fallback padding, or
        # openssl unavailable): it is unverified, not a failure.
        # Grade U (visible, never a safe fit) instead of the hard D
        # the check below would give. U is skipped by auto-select and
        # by the saved-target reverify, so no unverified SNI is
        # ever adopted on this path. (R would mislabel: its messages
        # claim the protocol checks passed.)
        printf 'U\n'
    elif [[ "$tls13" != '1' || "$alpn" != 'h2' || "$san" != '1' ]]; then
        printf 'D\n'
    elif (( cdn_penalty >= 300 )); then
        # Keep risky targets visible for analysis, but do not label them a safe fit.
        printf 'R\n'
    elif [[ "$asn_match" == '1' ]]; then
        printf 'A\n'
    elif [[ "$same_country" == '1' ]]; then
        printf 'B\n'
    else
        printf 'C\n'
    fi
}

sni_build_diverse_candidate_pool() {
    local input="${1:-}" output="${2:-}"
    [[ -f "$input" && ! -L "$input" && -n "$output" ]] || return 1
    awk '
        function root_domain(host, labels, n, suffix) {
            n = split(host, labels, /[.]/)
            if (n < 2) return host
            suffix = labels[n-1] "." labels[n]
            if (multi_suffix[suffix]) {
                if (n < 3) return host
                return labels[n-2] "." suffix
            }
            return suffix
        }
        BEGIN {
            # Compact Public Suffix List subset for common multi-label country suffixes.
            # Unknown suffixes use the conventional final-two-label heuristic.
            n = split("ac.uk co.uk gov.uk ltd.uk me.uk net.uk nhs.uk org.uk plc.uk police.uk sch.uk com.au edu.au gov.au id.au net.au org.au asn.au co.nz net.nz org.nz govt.nz ac.nz school.nz ac.jp co.jp go.jp ne.jp or.jp co.kr go.kr ne.kr or.kr re.kr com.cn edu.cn gov.cn net.cn org.cn com.hk edu.hk gov.hk idv.hk net.hk org.hk com.sg edu.sg gov.sg net.sg org.sg com.tw edu.tw gov.tw idv.tw net.tw org.tw com.br edu.br gov.br net.br org.br com.mx edu.mx gob.mx net.mx org.mx com.tr edu.tr gov.tr net.tr org.tr com.ar edu.ar gov.ar net.ar org.ar com.co net.co org.co com.pe net.pe org.pe com.ve net.ve org.ve com.ec net.ec org.ec com.pl com.ua gov.ua net.ua org.ua co.za gov.za net.za org.za com.my edu.my gov.my net.my org.my com.ph edu.ph gov.ph net.ph org.ph com.vn edu.vn gov.vn net.vn org.vn ac.id co.id go.id or.id sch.id web.id ac.th co.th go.th net.th or.th com.pk edu.pk gov.pk net.pk org.pk com.bd edu.bd gov.bd net.bd org.bd com.ng edu.ng gov.ng net.ng org.ng com.eg edu.eg gov.eg net.eg org.eg com.sa edu.sa gov.sa net.sa org.sa ac.il co.il gov.il net.il org.il co.ke go.ke or.ke com.ps net.ps org.ps com.do net.do org.do com.pr net.pr org.pr com.py net.py org.py com.uy net.uy org.uy com.bo net.bo org.bo com.gt net.gt org.gt com.pa net.pa org.pa com.cy net.cy org.cy com.ro net.ro org.ro com.gr net.gr org.gr com.pt net.pt org.pt com.es org.es", suffixes, /[ ]+/)
            for (i = 1; i <= n; i++) multi_suffix[suffixes[i]] = 1
        }
        {
            line = tolower($0)
            gsub(/^[ \t\r]+/, "", line)
            gsub(/[ \t\r]+$/, "", line)
            if (line == "" || line ~ /^#/) next
            # Portable ERE: avoid {n,m} intervals (mawk does not support them).
            if (line !~ /^([a-z0-9]([a-z0-9-]*[a-z0-9])?[.])+[a-z][a-z]+$/) next
            # SNI leg ⑤: microsoft/bing stay discarded (dead weight: the seed
            # no longer contains them). amazon.com is NOT discarded anymore:
            # with the global fallback gone, Amazon is one candidate among
            # others and is admitted or rejected by probing like any host.
            if (line ~ /(^|[.])microsoft[.]com$/ || line ~ /(^|[.])bing[.]com$/) next
            if (line ~ /^(api|status|cdn|assets|static|img|images|auth|login|mail|smtp|metrics|telemetry|edge|mobile|support|help|download|downloads|registry|acme-v02)[.]/) next
            count = split(line, labels, /[.]/)
            suffix = labels[count-1] "." labels[count]
            # Permit www.example.co.uk while still rejecting deeper, less predictable hosts.
            if (count > 3 && !(count == 4 && multi_suffix[suffix])) next
            key = root_domain(line)
            if (!seen[key]++) print line
        }
    ' "$input" > "$output"
}

# SNI leg ⑤ (GPT-arbitrated, 2026-11-29): the one selector for deploy and
# DNS/restore. Order: (1) explicit operator choice, (2) library in disjoint
# rotating batches, (3) reverify the last successfully applied target,
# (4) fail explicitly, distinguishing failure from exhaustion. There is no
# built-in substitute name anywhere in this path: a fresh install with no
# library, no cache and no history reports exactly that and returns nonzero.
# Env (documented, no TTY needed):
#   ABOX_SNI_EXPLICIT=<hostname>  explicit SNI, probed with the same A/B/C policy
#   ABOX_SNI_ROTATE_OFFSET=<n>    rotate the first batch start (default: epoch % total)
#   ABOX_SNI_MAX_BATCHES=<n>      disjoint batches to try (default 3)
#   ABOX_SNI_BATCH_SIZE=<n>       candidates per batch (default 16)
#   ABOX_SNI_PROBE_BUDGET_S=<n>   wall-clock budget for batch probing (default 300)
#   ABOX_SNI_EXCLUDE=<a,b,...>    names never selected (FAIL-1 swap retries
#                                 exclude every dest that failed Reality
#                                 handshake verification; explicit SNI is
#                                 unaffected, it is never swapped)
# Prints the selected SNI on stdout; diagnostics go to stderr. Returns 0 on
# selection, 1 otherwise. Never writes config, restarts a service, or emits a link.
# R3-14/L11 forwarding EXIT trap (see the L11 comment inside
# sni_auto_select_default). In a subshell the RETURN trap cannot reinstall
# the caller's EXIT trap directly: at RETURN time the caller may have
# redirected the function's stdout to a file, so a `-p /dev/stdout` test
# cannot tell a command-substitution subshell (capture) from a plain
# subshell. The RETURN trap therefore installs _sni_auto_fwd_exit (via
# _sni_auto_install_fwd_exit), which decides at SHELL-EXIT time, when the
# redirection is undone and stdout is the capture pipe again for $( )
# but still a file/terminal for a plain subshell. The saved trap text is
# pushed onto _SNI_AUTO_EXIT_STACK (index baked into the installed trap
# body) so sequential calls in one shell nest correctly: a forwarder
# whose saved text is itself an earlier forwarder chains by index.
_sni_auto_fwd_exit() {
    # $1 = stack index, $2 = rc, $3+ = the exiting shell's "$@" at
    # fire time. The saved action runs with the shell's own positional
    # parameters restored (R3-14 (7a)): before the eval, `set --`
    # replaces this forwarder's params with the shell's, so an action
    # reading "$1" sees the shell's $1, not the stack index. A nested
    # forwarder (saved text is itself an earlier forwarder) gets the
    # rc plus the shell's params, %q-quoted. The consumed stack entry
    # is popped (R3-14 (7d)) so repeated calls cannot replay it.
    local _idx="${1:-}" _rc="${2:-$?}" _t='' _c='' _e='' _p=''
    trap - EXIT
    [[ -n "$_idx" ]] || return 0
    _t="${_SNI_AUTO_EXIT_STACK[$_idx]:-}"
    [[ -n "$_t" ]] || return 0
    unset "_SNI_AUTO_EXIT_STACK[$_idx]"
    # F-S1-01: a subshell must never execute a saved caller EXIT action.
    # The action belongs to an ancestor shell that is still alive: in
    # the self-test's `( )` block the saved action is the main shell's
    # `rm -rf $tmp`, and running it at subshell exit deletes state the
    # main shell still uses (SELF_TEST_FAILED=124 cascade). The R3-14
    # gate could not tell an inherited trap from a locally-owned one:
    # a backgrounded run inherits SIGINT ignored, which `trap -p`
    # reports as the non-empty `trap -- '' SIGINT`, so the gate opened
    # and the forwarder fired. Only the owner shell itself, exiting
    # (BASHPID == $$), may run the saved action. This is the single
    # enforcement point for the forwarder, the radar's direct call,
    # and nested chains alike. The `${BASHPID:-}` form is deliberate:
    # a bare `$BASHPID` aborts under `set -u` if some caller ever
    # unsets it (verified: `bash -u` exits 127); unset reads as
    # "not the owner", which fails closed (skips the action).
    # Trade-off (GPT r1, accepted): a forwarder installed for a
    # subshell that genuinely owns its EXIT action (R3-14's intended
    # case) is suppressed too. No caller in the tree does this -- the
    # radar's callers are main-shell only, the selector's are
    # main-shell or $( ) -- so the blanket rule stands.
    [[ "${BASHPID:-}" == "$$" ]] || return 0
    # A command-substitution subshell exits with stdout a pipe: the
    # caller's EXIT action must not run there (its output would pollute
    # the capture, and a cleanup action would delete the caller's temp
    # state while the caller is still using it).
    [[ ! -p /dev/stdout ]] || return 0
    _c="${_t#trap -- }"
    _c="${_c% *}"
    # Chain explicitly through a nested forwarder with the rc preserved;
    # other actions run exactly as saved (R3-15 double-eval pattern).
    # The saved text keeps its shell quoting (trap -p prints
    # `trap -- '_sni_auto_fwd_exit 1' EXIT`), so the case must match
    # the quoted form too.
    case "$_c" in
        _sni_auto_fwd_exit\ *|"'_sni_auto_fwd_exit"\ *)
            _c="$_c $_rc"
            for _p in "${@:3}"; do _c="$_c $(printf '%q' "$_p")"; done
            ;;
    esac
    # Restore the exiting shell's positional parameters for the saved
    # action, then set $? to the original exit code. A bare
    # `(exit "$_rc")` would terminate this handler early under `set -e`
    # when the code is nonzero, before the caller cleanup runs, so
    # errexit is suspended around the whole handler body and restored
    # only AFTER the eval (R4-22(c)): restoring it before the eval
    # overwrites $? with 0 (errexit was on) or 1 (off), so a saved
    # action inspecting $? saw 0/1 instead of the original code.
    set -- "${@:3}"
    case "$-" in *e*) _e=1; set +e;; esac
    (exit "$_rc")
    eval "eval $_c" || true
    [[ -n "$_e" ]] && set -e
}
_sni_auto_install_fwd_exit() {
    # $1 = _SNI_AUTO_EXIT_STACK index of the saved caller EXIT trap.
    # $? and "$@" stay literal until fire time, so the forwarder
    # receives the exiting shell's own exit code and parameters.
    trap "_sni_auto_fwd_exit $1 \"\$?\" \"\$@\"" EXIT
}
# _sni_auto_restore_exit_trap (R3-14 (8)): reinstall the selector's
# saved caller EXIT trap in the main shell only. No locals: it reads
# the selector's locals via dynamic scoping, so it must be called only
# from inside sni_auto_select_default (RETURN/INT/TERM handlers).
# Main shell (BASHPID == $$): eval the saved trap directly.
# F-S1-01: in a subshell, NEVER reinstall the saved action and NEVER
# install the forwarder. The action belongs to an ancestor shell that
# is still alive, so running it at subshell exit deletes/rolls back
# state the ancestor still uses. The old R3-14 gate (install the
# forwarder when the caller also has a RETURN/INT/TERM trap) could not
# hold this path: a trap cannot be told apart from an inherited one.
# A backgrounded run inherits SIGINT ignored, which `trap -p`
# reports as the non-empty `trap -- '' SIGINT`, so the gate opened on
# every backgrounded `--self-test` and the forwarder deleted the
# self-test temp dir (F-S1-01). An inherited RETURN trap opens the
# gate the same way: `trap -p RETURN` inside a function called in a
# `( )` subshell DOES show the inherited trap (it reads empty only in
# the main shell, so the RETURN leg is dead there but live in
# subshells).
# The EXIT slot therefore stays cleared in a subshell; the enforcement
# point is _sni_auto_fwd_exit, which runs a saved action only when
# BASHPID == $$. The forwarder installer below stays for the radar
# twin, whose direct call is covered by the same guard.
_sni_auto_restore_exit_trap() {
    [[ -n "${_sni_auto_caller_exit_trap:-}" ]] || return 0
    if [[ "${BASHPID:-}" == "$$" ]]; then
        eval "$_sni_auto_caller_exit_trap"
    fi
    # Subshell: leave EXIT cleared (see F-S1-01 note above).
}
# _sni_radar_restore_exit_trap (R3-14 (8), radar twin): same logic
# with the radar's saved traps. The radar saves no RETURN trap, so
# the gate is INT/TERM only. Called from the radar's INT/TERM
# handlers; reads the radar's locals via dynamic scoping.
_sni_radar_restore_exit_trap() {
    [[ -n "${_sni_radar_caller_exit_trap:-}" ]] || return 0
    if [[ "${BASHPID:-}" == "$$" ]]; then
        eval "$_sni_radar_caller_exit_trap"
    elif [[ -n "${_sni_radar_caller_int_trap:-}" || -n "${_sni_radar_caller_term_trap:-}" ]]; then
        _SNI_AUTO_EXIT_STACK_N=${_SNI_AUTO_EXIT_STACK_N:-0}
        _SNI_AUTO_EXIT_STACK_N=$((_SNI_AUTO_EXIT_STACK_N + 1))
        _SNI_AUTO_EXIT_STACK[_SNI_AUTO_EXIT_STACK_N]="$_sni_radar_caller_exit_trap"
        _sni_auto_install_fwd_exit "$_SNI_AUTO_EXIT_STACK_N"
    fi
}
# Audit 20261203 SNI-02 (cleanup half): TERM alone cannot stop a
# worker subshell promptly -- bash defers TERM (and TERM traps) while
# waiting for a foreground child, and the probe's curl child never
# receives the signal at all (verified: a worker subshell with TERM
# reset to default, waiting on a sleep child, is still alive 0.5 s
# after a plain kill; a TERM trap is deferred the same way). So the
# cleanup traps send TERM first (a worker between children, or one
# that exec'd its child, exits cleanly on it), then SIGKILL any
# worker still alive after a short grace -- SIGKILL cannot be
# deferred. The orphaned curl child of a killed worker is bounded by
# its own --max-time and exits on its own; it launches no new probe.
_sni_kill_probe_pids() {
    local _pid=''
    (( $# )) || return 0
    kill "$@" 2>/dev/null || true
    sleep 0.2 2>/dev/null || true
    for _pid in "$@"; do
        kill -0 "$_pid" 2>/dev/null && kill -9 "$_pid" 2>/dev/null || true
    done
}

sni_auto_select_default() {
    local workdir seed pool candidates raw raw_sorted verified rotated
    local total selected='' tier explicit='' saved_sni='' saved_port='' saved_date='' saved_line=''
    local batch=0 batch_start=0 batch_count=0 probed_roots=0 offset=0 max_batches=3 batch_size=16 budget_s=300 start_s=0 now_s=0
    local timeout_s=2 verify_limit=6 lib_ok=0 lib_note='' saved_note='no saved target'
    local score domain app ttfb total_time http code ip tls13 alpn san asn country asnmatch samecountry org cdnpenalty
    local _dns_rc=0 _tier='' _saved='' running=0 launched=0
    ABOX_SNI_ASN_LOCALITY_UNKNOWN=0
    ABOX_SNI_EXPLICIT_FAILED=0
    SNI_SEED_ORIGIN='unknown'
    SNI_SEED_AGE_DAYS=''
    start_s=$(date +%s 2>/dev/null || printf '0')
    [[ "$start_s" =~ ^[0-9]+$ ]] || start_s=0

    # (1) Explicit operator choice first: same A/B/C policy, no silent swap.
    explicit="${ABOX_SNI_EXPLICIT:-}"
    if [[ -n "$explicit" ]]; then
        if ! valid_sni "$explicit"; then
            printf '%s\n' "[SNI auto] Explicit SNI '${explicit}' is not a valid hostname; refusing to substitute another name." >&2
            ABOX_SNI_EXPLICIT_FAILED=1
            return 1
        fi
        if ! command -v curl >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
            printf '%s\n' "[SNI auto] Explicit SNI '${explicit}' cannot be probed (curl/openssl missing); refusing to substitute another name." >&2
            ABOX_SNI_EXPLICIT_FAILED=1
            return 1
        fi
        sni_dns_resolvable "$explicit"; _dns_rc=$?
        if (( _dns_rc == 1 )); then
            printf '%s\n' "[SNI auto] Explicit SNI '${explicit}' does not resolve; refusing to substitute another name." >&2
            ABOX_SNI_EXPLICIT_FAILED=1
            return 1
        fi
        _tier=$(sni_probe_candidate_tier "$explicit" 2>/dev/null || printf 'N')
        case "$_tier" in
            A|B|C)
                printf '%s\n' "[SNI auto] Explicit SNI ${explicit} verified (tier ${_tier})." >&2
                printf '%s\n' "$explicit"
                return 0
                ;;
            *)
                printf '%s\n' "[SNI auto] Explicit SNI '${explicit}' failed verification (tier ${_tier}: D=protocol/SAN, R=CDN-risk, N=untestable); refusing to substitute another name." >&2
                ABOX_SNI_EXPLICIT_FAILED=1
                return 1
                ;;
        esac
    fi

    workdir=$(mktemp -d /tmp/A-Box-sni-auto.XXXXXX) || workdir=''
    [[ -n "$workdir" ]] && chmod 700 "$workdir" 2>/dev/null || true
    # M-7: save/restore traps (L10-fix pattern). Every return path
    # below already removes $workdir; the RETURN trap guarantees the
    # probe jobs are killed and the workdir reaped even on a return
    # taken before the explicit cleanup, and restores the caller's
    # traps so nothing persists after this function returns. The EXIT
    # trap covers die()/exit inside a callee (e.g. sni_verify_raw_report).
    local _sni_auto_caller_trap='' _sni_auto_caller_exit_trap='' _sni_auto_caller_int_trap='' _sni_auto_caller_term_trap='' _sni_auto_term_trap='' _sni_auto_int_trap=''
    local -a _sni_auto_pids=()
    _sni_auto_caller_exit_trap=$(trap -p EXIT 2>/dev/null || true)
    _sni_auto_caller_int_trap=$(trap -p INT 2>/dev/null || true)
    _sni_auto_caller_term_trap=$(trap -p TERM 2>/dev/null || true)
    _sni_auto_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    # L11: restore the caller's EXIT trap only when the restored trap
    # cannot pollute a capture. In a command-substitution subshell
    # (BASHPID != $$, e.g. $(sni_auto_select_default) in
    # pre_install_setup), re-installing it makes
    # deployment_transaction_exit_abort fire at subshell exit; its
    # rollback msg goes to stdout (msg has no >&2) and pollutes the
    # captured SNI, so valid_sni fails although a candidate verified --
    # 11 consecutive main-menu failures vs 5 §7 passes (no transaction
    # trap there). A re-installed EXIT trap in a subshell can only fire
    # at subshell exit, never usefully, so skipping the restore there
    # loses nothing; the main shell keeps its transaction protection.
    # R3-14: the gate must NOT be BASHPID == $$ alone. A plain
    # subshell (BASHPID != $$, stdout a file/terminal, e.g. a caller
    # that runs the selector directly inside `( )`) is not a capture:
    # its EXIT trap is the caller's real cleanup and skipping the
    # restore silently loses it. But the capture case cannot be told
    # from a plain subshell at RETURN time: the caller may have
    # redirected the function's stdout to a file, so `-p /dev/stdout`
    # sees a file in BOTH cases (fx-sni-20261129 runs the selector
    # inside $( ) with stdout to a file; restoring there fired the
    # fixture's own EXIT cleanup at subshell exit and deleted its
    # temp dir). So in a subshell the RETURN trap does NOT reinstall
    # the caller's EXIT trap: it installs a FORWARDING EXIT trap
    # (_sni_auto_fwd_exit, via _sni_auto_install_fwd_exit) that
    # decides at SHELL-EXIT time, when the function's redirection is
    # undone and stdout is the capture pipe again for $( ) but still
    # a file/terminal for a plain subshell. The saved text is pushed
    # onto _SNI_AUTO_EXIT_STACK (index embedded in the forwarder) so
    # sequential calls in one shell nest correctly: each forwarder
    # runs the text saved by its own call, which may itself be an
    # earlier forwarder. The main shell restores exactly (no capture
    # possible there). Same hazard class as die()'s H-17 owner gate
    # (a rollback hook must never run in a non-owner child shell);
    # here the gate is the trap-agnostic main-shell check, since any
    # stdout-printing caller EXIT trap would pollute the capture the
    # same way.
    # R3-14 gate (self-test regression): in a subshell the forwarder
    # is installed ONLY when the caller also has a RETURN, INT or
    # TERM trap set in this shell. A subshell whose caller manages
    # its lifecycle with a full trap suite (R3-14's parent:
    # EXIT+INT+TERM+RETURN, all set inside that subshell) owns its
    # EXIT trap and must keep it. A subshell that merely inherited a
    # lone EXIT trap from an ancestor -- the self-test's SNI section
    # subshell inheriting the top-level `rm -rf $tmp` cleanup -- must
    # NOT fire it at section exit, or the main shell's temp state is
    # deleted while the main shell is still using it. With only an
    # EXIT trap inherited the old L11 behaviour (leave it cleared)
    # is kept. For a $( ) capture the forwarder's pipe check is the
    # backstop even when the gate holds (a deploy transaction sets
    # INT/TERM too).
    # F-S1-01 (2026-12-01): the gate above did NOT hold in practice
    # and is no longer the enforcement point. The forwarder is no
    # longer installed in a subshell at all
    # (_sni_auto_restore_exit_trap), and _sni_auto_fwd_exit runs a
    # saved action only when BASHPID == $$. The gate's defect: trap
    # presence cannot prove ownership. A backgrounded run inherits
    # SIGINT ignored, which `trap -p` reports as the non-empty
    # `trap -- '' SIGINT`, so the gate opened on every backgrounded
    # `--self-test` and the forwarder deleted the temp dir at the
    # `( )` block's exit (first failing case: (a)). An inherited
    # RETURN trap opens it the same way (`trap -p RETURN` inside a
    # function called in a `( )` subshell shows the inherited trap;
    # it reads empty only in the main shell). Note the trigger needs
    # the whole script backgrounded: backgrounding only the `( )`
    # block leaves the selector's `$(trap -p INT)` capture empty
    # even though a direct `trap -p INT` in the same shell shows the
    # pseudo-trap. The R3-14 "subshell owns its EXIT trap" case has
    # no caller in the tree (the selector is called in the main
    # shell or in $( ) only, plus the self-test `( )` block), so
    # dropping subshell forwarding loses no real behaviour. See
    # fx-sni-20261129 T15.
    # AP-04 (CI gate): re-save the caller RETURN trap adjacent to the
    # trap below. The save at the top of this function is correct, but
    # the R3-14 comment above pushes it past the gate's 15-line window;
    # no RETURN trap changes in between, so this re-captures the same value.
    _sni_auto_caller_trap=$(trap -p RETURN 2>/dev/null || true)
    trap 'trap - RETURN EXIT INT TERM; (( ${#_sni_auto_pids[@]} )) && _sni_kill_probe_pids "${_sni_auto_pids[@]}" || true; rm -rf -- "${workdir:-}" 2>/dev/null || true; if [[ -n "${_sni_auto_caller_trap:-}" ]]; then eval "$_sni_auto_caller_trap"; fi; _sni_auto_restore_exit_trap; if [[ -n "${_sni_auto_caller_int_trap:-}" ]]; then eval "$_sni_auto_caller_int_trap"; fi; if [[ -n "${_sni_auto_caller_term_trap:-}" ]]; then eval "$_sni_auto_caller_term_trap"; fi; true' RETURN
    # R3-15 (confirmed part): the EXIT trap must EXECUTE the saved caller
    # EXIT action, not merely reinstall it. A trap reinstalled during
    # exit never re-fires, so on die()/exit inside a callee (e.g. the
    # ASN-cache mktemp failure in sni_verify_raw_report) the owner's
    # rollback never ran (journal=0). Strip the `trap -- '...' EXIT`
    # wrapper and double-eval the quoted command, the same pattern as
    # deployment_transaction_exit_abort. The RETURN trap's main-shell
    # reinstall and the INT/TERM traps are unchanged.
    # GPT review: preserve the incoming exit status for the saved
    # action -- the cleanup commands above clobber $? to 0, so an
    # owner trap that decides on $? (deployment_transaction_exit_abort
    # captures `local code=$?` at entry) would see success on a
    # failed exit. Capture $? first and restore it with (exit "$rc"),
    # the same idiom deployment_transaction_exit_abort uses.
    # F-S1-01: run the saved caller EXIT action only when this shell
    # is the owner shell exiting (BASHPID == $$, e.g. die()/exit in
    # the main shell -- the R3-15 case above). In a subshell the
    # action belongs to an ancestor that is still alive and must not
    # run here. The selector's own workdir/pid cleanup above always
    # runs; only the caller's action is gated.
    trap '_sni_auto_rc=$?; trap - RETURN EXIT INT TERM; (( ${#_sni_auto_pids[@]} )) && _sni_kill_probe_pids "${_sni_auto_pids[@]}" || true; rm -rf -- "${workdir:-}" 2>/dev/null || true; if [[ -n "${_sni_auto_caller_exit_trap:-}" ]] && [[ "${BASHPID:-}" == "$$" ]]; then _sni_auto_old_cmd="${_sni_auto_caller_exit_trap#trap -- }"; _sni_auto_old_cmd="${_sni_auto_old_cmd% *}"; (exit "$_sni_auto_rc"); eval "eval $_sni_auto_old_cmd" || true; fi' EXIT
    trap 'trap - RETURN EXIT INT TERM; (( ${#_sni_auto_pids[@]} )) && _sni_kill_probe_pids "${_sni_auto_pids[@]}" || true; rm -rf -- "${workdir:-}" 2>/dev/null || true; _sni_auto_restore_exit_trap; exit 130' INT
    trap 'trap - RETURN EXIT INT TERM; (( ${#_sni_auto_pids[@]} )) && _sni_kill_probe_pids "${_sni_auto_pids[@]}" || true; rm -rf -- "${workdir:-}" 2>/dev/null || true; _sni_auto_restore_exit_trap; exit 143' TERM
    # R3-14 (3): save the TERM/INT trap text now (our own handlers,
    # installed above) so the probe loop can block TERM/INT across
    # fork+register and restore them right after the append.
    _sni_auto_term_trap=$(trap -p TERM 2>/dev/null || true)
    _sni_auto_int_trap=$(trap -p INT 2>/dev/null || true)

    seed="$workdir/seed.txt"
    pool="$workdir/pool.txt"
    candidates="$workdir/candidates.txt"
    raw="$workdir/results.raw.tsv"
    raw_sorted="$workdir/results.sorted.tsv"
    verified="$workdir/results.verified.tsv"
    rotated="$workdir/rotated.txt"

    # (2) Library in disjoint rotating batches. A missing library is not
    # fatal yet: the saved-target step below still gets its chance.
    if [[ -z "$workdir" ]]; then
        lib_note='candidate library unavailable (workdir creation failed)'
    elif ! command -v curl >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
        lib_note='candidate library unavailable (curl/openssl missing)'
    else
        : > "$seed"
        if sni_load_candidate_seed "$seed" >&2; then
            # Use a registrable-domain-aware pool; unrelated multi-label country domains
            # must not collapse to a shared suffix such as "co.uk" or "com.au".
            if sni_build_diverse_candidate_pool "$seed" "$pool" && [[ -s "$pool" ]]; then
                lib_ok=1
            else
                lib_note='candidate pool empty after registrable-domain deduplication'
            fi
        else
            lib_note='candidate library unavailable (fetch failed and no usable cache/bundled copy)'
        fi
    fi

    if (( lib_ok == 1 )); then
        total=$(wc -l < "$pool" | tr -d ' ')
        [[ "$total" =~ ^[0-9]+$ ]] || total=0
        if (( total > 0 )); then
            # Rotate the starting position so a retry does not replay batch 1.
            if [[ "${ABOX_SNI_ROTATE_OFFSET:-}" =~ ^[0-9]+$ ]]; then
                offset=$(( 10#${ABOX_SNI_ROTATE_OFFSET} % total ))
            else
                offset=$(( $(date +%s 2>/dev/null || printf '0') % total ))
            fi
            awk -v off="$offset" 'NR<=off {buf[NR]=$0; next} {print} END {for (i=1;i<=off;i++) print buf[i]}' "$pool" > "$rotated" || : > "$rotated"
            [[ -s "$rotated" ]] || cp -f "$pool" "$rotated"
            [[ "${ABOX_SNI_MAX_BATCHES:-3}" =~ ^[0-9]+$ ]] && (( 10#${ABOX_SNI_MAX_BATCHES:-3} >= 1 && 10#${ABOX_SNI_MAX_BATCHES:-3} <= 16 )) && max_batches=$((10#${ABOX_SNI_MAX_BATCHES:-3}))
            [[ "${ABOX_SNI_BATCH_SIZE:-16}" =~ ^[0-9]+$ ]] && (( 10#${ABOX_SNI_BATCH_SIZE:-16} >= 1 && 10#${ABOX_SNI_BATCH_SIZE:-16} <= 64 )) && batch_size=$((10#${ABOX_SNI_BATCH_SIZE:-16}))
            [[ "${ABOX_SNI_PROBE_BUDGET_S:-300}" =~ ^[0-9]+$ ]] && (( 10#${ABOX_SNI_PROBE_BUDGET_S:-300} >= 10 && 10#${ABOX_SNI_PROBE_BUDGET_S:-300} <= 3600 )) && budget_s=$((10#${ABOX_SNI_PROBE_BUDGET_S:-300}))
            ABOX_CURL_TLS13_SUPPORTED=0
            ABOX_CURL_HTTP2_SUPPORTED=0
            { curl --help all 2>/dev/null || curl --help 2>/dev/null; } | grep -F -- '--tlsv1.3' >/dev/null && ABOX_CURL_TLS13_SUPPORTED=1
            curl --version 2>/dev/null | grep -qw 'HTTP2' && ABOX_CURL_HTTP2_SUPPORTED=1
            while (( batch < max_batches )); do
                # G8-14: do not start a new batch once the budget is
                # spent (the old code only checked after a batch ran).
                now_s=$(date +%s 2>/dev/null || printf '0')
                [[ "$now_s" =~ ^[0-9]+$ ]] || now_s=0
                (( now_s - start_s >= budget_s )) && break
                batch_start=$(( batch * batch_size + 1 ))
                (( batch_start > total )) && break
                awk -v s="$batch_start" -v n="$batch_size" 'NR>=s && NR<s+n' "$rotated" > "$candidates"
                [[ -s "$candidates" ]] || break
                batch_count=$(wc -l < "$candidates" | tr -d ' ')
                [[ "$batch_count" =~ ^[0-9]+$ ]] || batch_count=0
                : > "$raw"
                running=0
                launched=0
                while IFS= read -r domain; do
                    # G8-14: enforce the budget at launch granularity,
                    # not only at batch end: no new probe starts once
                    # the budget is spent. Probes already in flight
                    # still finish (bounded by their own timeout), so
                    # the run can overshoot by at most one in-flight
                    # wave; it can no longer run a whole extra batch.
                    now_s=$(date +%s 2>/dev/null || printf '0')
                    [[ "$now_s" =~ ^[0-9]+$ ]] || now_s=0
                    (( now_s - start_s >= budget_s )) && break
                    # Detach probe subshells from the terminal stdin so stray keystrokes
                    # during the long run cannot be consumed by them.
                    # R3-14: record every probe PID. The batch/final `wait`
                    # below and the cleanup traps must wait for/kill ONLY
                    # these jobs: a bare `wait` (or `kill $(jobs -rp)`)
                    # also waits for/kills caller-owned jobs (e.g. a
                    # latch job the caller started before calling us),
                    # which hangs the selector until the latch finishes
                    # and lets our cleanup kill the caller's job.
                    # R3-14 (3): block TERM/INT across fork+register so
                    # a signal in that window cannot leave the
                    # just-started probe unregistered (orphan). The
                    # saved trap text is restored right after the
                    # append; a signal arriving in the window is
                    # ignored, not deferred.
                    trap '' TERM INT
                    # Audit 20261203 SNI-02: same worker trap reset as
                    # run_builtin_sni_radar -- the worker subshell
                    # resets TERM/INT to default first, so the cleanup
                    # traps' plain `kill` (TERM) can stop it.
                    ( trap - TERM INT; sni_probe_domain "$domain" "$raw" "$timeout_s" ) </dev/null &
                    _sni_auto_pids+=("$!")
                    [[ -n "$_sni_auto_term_trap" ]] && eval "$_sni_auto_term_trap"
                    [[ -n "$_sni_auto_int_trap" ]] && eval "$_sni_auto_int_trap"
                    running=$((running + 1))
                    launched=$((launched + 1))
                    if (( running >= 8 )); then
                        (( ${#_sni_auto_pids[@]} )) && wait "${_sni_auto_pids[@]}" 2>/dev/null || true
                        _sni_auto_pids=()
                        running=0
                    fi
                done < "$candidates"
                (( ${#_sni_auto_pids[@]} )) && wait "${_sni_auto_pids[@]}" 2>/dev/null || true
                _sni_auto_pids=()
                # G8-14: count only probes actually launched (the
                # dispatch loop may have stopped early on budget).
                probed_roots=$((probed_roots + launched))
                if [[ -s "$raw" ]]; then
                    LC_ALL=C sort -t $'\t' -k1,1n -k2,2 "$raw" > "$raw_sorted" || { batch=$((batch + 1)); continue; }
                    # Deep verification is intentionally bounded to keep the install wizard usable.
                    if ! sni_verify_raw_report "$raw_sorted" "$verified" "$verify_limit" 3 >&2; then
                        # M-7: same fallback as run_builtin_sni_radar: keep the Stage-1
                        # rows (padded to 17 columns) instead of discarding them. The
                        # padded rows grade U, never A/B/C, so the tier loop below still
                        # finds nothing in this batch.
                        _sni_pad_unverified_rows "$raw_sorted" "$verified" || { batch=$((batch + 1)); continue; }
                    fi
                    while IFS=$'\t' read -r score domain app ttfb total_time http code ip tls13 alpn san asn country asnmatch samecountry org cdnpenalty; do
                        [[ -n "$domain" ]] || continue
                        case ",${ABOX_SNI_EXCLUDE:-}," in *",$domain,"*) continue ;; esac
                        tier=$(sni_report_fit_tier "$tls13" "$alpn" "$san" "$asnmatch" "$samecountry" "$cdnpenalty")
                        case "$tier" in
                            A|B|C)
                                selected="$domain"
                                break 2
                                ;;
                        esac
                    done < "$verified"
                fi
                batch=$((batch + 1))
                now_s=$(date +%s 2>/dev/null || printf '0')
                [[ "$now_s" =~ ^[0-9]+$ ]] || now_s=0
                (( now_s - start_s >= budget_s )) && break
            done
        else
            lib_note='candidate pool empty after registrable-domain deduplication'
        fi
    fi

    if valid_sni "$selected"; then
        [[ -n "$workdir" ]] && rm -rf -- "$workdir"
        printf '[SNI auto] %s\n' "$(tprintf sni_auto_select_default_chosen "$selected")" >&2
        if [[ "${ABOX_SNI_ASN_LOCALITY_UNKNOWN:-0}" == '1' ]]; then
            printf '%s\n' '[SNI auto] ASN/country locality unknown this run (ipinfo.io rate-limited or ASN sources unreachable); A/B tiers were unavailable, selection is C-tier by measured TLS/SAN/ALPN.' >&2
        fi
        printf '%s\n' '[SNI auto] VPS-side verified only; no mainland client test recorded for this SNI yet.' >&2
        printf '%s\n' "$selected"
        return 0
    fi

    # (3) Reverify the last successfully applied target, if any. It is
    # probed afresh under the current policy (the probe is against the
    # target's own 443, not the saved inbound port) and used only on A/B/C.
    # A previously saved Amazon target gets exactly the same treatment.
    if _saved=$(sni_load_last_successful 2>/dev/null); then
        IFS=$'\t' read -r saved_sni saved_port saved_date <<< "$_saved"
        case ",${ABOX_SNI_EXCLUDE:-}," in *",$saved_sni,"*) saved_sni='' ;; esac
        if valid_sni "$saved_sni"; then
            _tier=$(sni_probe_candidate_tier "$saved_sni" 2>/dev/null || printf 'N')
            case "$_tier" in
                A|B|C)
                    [[ -n "$workdir" ]] && rm -rf -- "$workdir"
                    printf '%s\n' "[SNI auto] Saved target ${saved_sni} (applied ${saved_date}, port ${saved_port}) reverified (tier ${_tier})." >&2
                    printf '%s\n' '[SNI auto] VPS-side verified only; no mainland client test recorded for this SNI yet.' >&2
                    printf '%s\n' "$saved_sni"
                    return 0
                    ;;
                *)
                    saved_note="saved target ${saved_sni} failed revalidation (tier ${_tier})"
                    ;;
            esac
        fi
    fi

    # (4) Fail explicitly: distinguish failure from exhaustion, and never
    # imply more was probed than was, or substitute another built-in name.
    [[ -n "$workdir" ]] && rm -rf -- "$workdir"
    if (( lib_ok == 0 )) && [[ "$saved_note" == 'no saved target' ]]; then
        printf '%s\n' '[SNI auto] Candidate library unavailable; no candidates tested; no saved target.' >&2
    elif (( lib_ok == 0 )); then
        printf '%s\n' "[SNI auto] ${lib_note}; no candidates tested; ${saved_note}." >&2
    else
        printf '%s\n' "[SNI auto] No qualified candidate this round: ${probed_roots} of ${total} roots probed in ${batch} batch(es); ${saved_note}." >&2
        if [[ -n "${SNI_SEED_ORIGIN:-}" && "$SNI_SEED_ORIGIN" != 'unknown' ]]; then
            printf '%s\n' "[SNI auto] Seed source: ${SNI_SEED_ORIGIN}${SNI_SEED_AGE_DAYS:+, ${SNI_SEED_AGE_DAYS} days old}." >&2
        fi
    fi
    if [[ "${ABOX_SNI_ASN_LOCALITY_UNKNOWN:-0}" == '1' ]]; then
        printf '%s\n' '[SNI auto] ASN/country locality unknown this run (ipinfo.io rate-limited or ASN sources unreachable); A/B tiers were unavailable.' >&2
    fi
    return 1
}

# Deploy-time SNI choice: Enter keeps the automatic selection;
# a typed domain is validated and used instead. Prompts go to
# stderr so the result can be captured with $(...).
sni_prompt_or_auto() {
    local _in='' _tier='' _answer='' _dns_rc=0 _label="${1:-Trojan-Reality}"
    # FAIL-1: record whether the operator typed the SNI (explicit, never
    # auto-swapped after a failed Reality verification) or accepted the
    # auto selection. Callers that need the flag must not capture this
    # function in $(...) -- the subshell would lose it.
    ABOX_SNI_PROMPT_EXPLICIT=0
    while true; do
        printf '%s' "$(tr_msg sni_custom_prompt)" >&2
        read -r _in || _in=''
        _in=$(printf '%s' "$_in" | tr -d '[:space:]')
        # Empty input, or an unparseable typed value, keeps the legacy
        # behaviour: fall back to the verified auto-select.
        if [[ -z "$_in" ]] || ! valid_sni "$_in"; then
            [[ -n "$_in" ]] && printf '%s\n' "$(tr_msg sni_custom_invalid)" >&2
            [[ -n "${ABOX_SNI_EXPLICIT:-}" ]] && ABOX_SNI_PROMPT_EXPLICIT=1
            sni_auto_select_default 2>/dev/null || { printf '%s\n' '[SNI auto] No verified SNI candidate is available; refusing to substitute an unverified fallback.' >&2; return 1; }
            return 0
        fi
        # F-NEW-03: a typed domain that does not resolve can never
        # complete a Reality handshake, so it is refused outright and
        # the user is re-prompted (Enter still falls back to auto-select).
        sni_dns_resolvable "$_in"; _dns_rc=$?
        if (( _dns_rc == 1 )); then
            printf '%s\n' "${RED}[SNI custom] $(tprintf sni_unresolvable "$_in")$NC" >&2
            continue
        fi
        _tier=$(sni_probe_candidate_tier "$_in" 2>/dev/null || printf 'N')
        case "$_tier" in
            A|B|C)
                printf '%s\n' "${GREEN}[SNI custom] $(tprintf sni_ok_tier "$_tier")$NC" >&2
                ABOX_SNI_PROMPT_EXPLICIT=1
                printf '%s' "$_in"
                return 0
                ;;
            R)
                printf '%s\n' "${YELLOW}[SNI custom] $(tr_msg sni_risky)$NC" >&2
                ;;
            D)
                printf '%s\n' "${YELLOW}[SNI custom] $(tr_msg sni_fail)$NC" >&2
                ;;
            *)
                printf '%s\n' "${YELLOW}[SNI custom] $(tr_msg sni_untestable)$NC" >&2
                ;;
        esac
        # R/D/N: loud warning above; explicit second confirmation, default refuse.
        read -r -p "$(tprintf continue_or_reset "$_label")" _answer || continue
        is_yes "$_answer" && { ABOX_SNI_PROMPT_EXPLICIT=1; printf '%s' "$_in"; return 0; }
    done
}


# FAIL-1 (full-coverage 2026-12-04): end-to-end Reality verification.
# The auto-SNI selector grades TLS/SAN/ALPN only; a dest can pass every
# tier check yet fail the Reality handshake verification on the client
# (S2: blog.visualstudio.com, "reality verification failed" twice, deploy
# reported success, node unusable). Every Reality deploy therefore runs
# a real handshake through the just-deployed inbound before it may
# report success: a temporary client of the same core connects to the
# local inbound with the deployed credentials and fetches a deterministic
# external target through it. Handshake failure on an auto-selected SNI
# swaps in the next qualified candidate (ABOX_SNI_EXCLUDE), rewrites the
# config, restarts the core and re-verifies, at most 3 candidates total.
# An explicitly specified SNI is never swapped. Network/probe failures
# are reported as unverified, never as success and never as an SNI fault.
#
# reality_probe_classify <client-log> <http-code>: pure classifier.
# Prints verified | handshake-failed | network. An HTTP response through
# the proxy proves the handshake; the cores' own verification-failure
# log lines prove the dest is unverifiable; anything else is network /
# inconclusive (target unreachable, DNS, egress), which must not be
# blamed on the SNI.
reality_probe_classify() {
    local _log="${1:-}" _code="${2:-000}"
    if [[ "$_code" =~ ^[0-9]{3}$ && "$_code" != '000' ]]; then
        printf 'verified\n'; return 0
    fi
    if [[ -n "$_log" && -f "$_log" ]] && grep -qiE 'reality verification failed|received real certificate|REALITY[^ ]* (handshake )?(verification )?(failed|invalid)|invalid SNI' "$_log" 2>/dev/null; then
        printf 'handshake-failed\n'; return 0
    fi
    printf 'network\n'; return 0
}

# _reality_probe_listener_owned <pid> <port>: 0 iff the loopback LISTEN
# socket on <port> is owned by <pid> itself (checked via
# /proc/net/tcp{,6} inode -> /proc/<pid>/fd). The probe port is picked
# free then released before the client binds it, so a foreign process can
# win the race and answer the evidence curl itself; readiness (connect
# succeeds + client alive) cannot tell the two apart. 1 = foreign/no
# listener, 2 = cannot tell (no python3//proc). Callers fail closed.
_reality_probe_listener_owned() {
    local _pid="${1:-}" _port="${2:-}"
    [[ "$_pid" =~ ^[0-9]+$ && "$_port" =~ ^[0-9]+$ ]] || return 2
    command -v python3 >/dev/null 2>&1 || return 2
    python3 -I - "$_pid" "$_port" <<'PY_OWNER' 2>/dev/null
import os, sys
pid, port = int(sys.argv[1]), int(sys.argv[2])
inodes = set()
for path in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        lines = open(path).read().splitlines()[1:]
    except OSError:
        continue
    for line in lines:
        f = line.split()
        if len(f) < 10 or f[3] != "0A":  # LISTEN
            continue
        try:
            if int(f[1].rsplit(":", 1)[1], 16) == port:
                inodes.add(f[9])
        except (ValueError, IndexError):
            continue
if not inodes:
    sys.exit(1)
# The cores are single-process listeners; a child process holding the
# socket is not the client and must not pass as its owner.
for owner in (pid,):
    try:
        fds = os.listdir(f"/proc/{owner}/fd")
    except OSError:
        continue
    for fd in fds:
        try:
            link = os.readlink(f"/proc/{owner}/fd/{fd}")
        except OSError:
            continue
        if link.startswith("socket:[") and link[8:-1] in inodes:
            sys.exit(0)
sys.exit(1)
PY_OWNER
}

# Restore caller traps saved by reality_e2e_probe (dynamic scope).
_reality_probe_restore_traps() {
    if [[ -n "${_rv_caller_exit_trap:-}" ]]; then eval "$_rv_caller_exit_trap"; else trap - EXIT; fi
    if [[ -n "${_rv_caller_int_trap:-}" ]]; then eval "$_rv_caller_int_trap"; else trap - INT; fi
    if [[ -n "${_rv_caller_term_trap:-}" ]]; then eval "$_rv_caller_term_trap"; else trap - TERM; fi
}

# reality_e2e_probe <core> <proto> <port> <sni> <pbk> <sid> <credential> <transport>
#   core: xray|sing-box   proto: vless|trojan|anytls   transport: tcp|xhttp
# Returns 0 verified, 2 handshake-failed (confirmed on a second fresh
# client), 3 network/inconclusive, 4 probe unavailable on this host.
# Bounded: client start wait <=5s, each target curl --max-time 8s, at
# most 3 targets; the success path stops at the first target.
reality_e2e_probe() {
    local _core="$1" _proto="$2" _port="$3" _sni="$4" _pbk="$5" _sid="$6" _cred="$7" _transport="${8:-tcp}"
    local _bin='' _dir='' _cfg='' _log='' _sport='' _pid='' _tries=0 _target='' _code='' _class=''
    local -a _targets=()
    case "$_core" in
        xray) _bin="${ABOX_REALITY_PROBE_XRAY_BIN:-/usr/local/bin/xray}" ;;
        sing-box) _bin="${ABOX_REALITY_PROBE_SB_BIN:-/usr/local/bin/sing-box}" ;;
        *) return 4 ;;
    esac
    [[ -x "$_bin" ]] || return 4
    command -v curl >/dev/null 2>&1 || return 4
    command -v jq >/dev/null 2>&1 || return 4
    valid_sni "$_sni" || return 4
    [[ "$_port" =~ ^[0-9]{1,5}$ ]] && (( 10#$_port >= 1 && 10#$_port <= 65535 )) || return 4
    [[ -n "$_pbk" && -n "$_sid" && -n "$_cred" ]] || return 4
    if [[ -n "${ABOX_REALITY_PROBE_TARGETS:-}" ]]; then
        read -r -a _targets <<< "$ABOX_REALITY_PROBE_TARGETS"
        # Bounded evidence cost: an operator-supplied list never extends
        # the probe past the first 3 targets (8s curl cap each).
        (( ${#_targets[@]} > 3 )) && _targets=("${_targets[@]:0:3}")
    else
        _targets=('https://www.gstatic.com/generate_204' 'http://cp.cloudflare.com/generate_204' 'http://www.msftconnecttest.com/connecttest.txt')
    fi
    _dir=$(mktemp -d /tmp/A-Box-reality-probe.XXXXXX) || return 4
    chmod 700 "$_dir" 2>/dev/null || { rm -rf -- "$_dir"; return 4; }
    # Signal/exit cleanup: if the deploy shell alone is TERM'd (or dies)
    # while the temporary client runs, the unauthenticated loopback
    # SOCKS/mixed inbound and the credential directory must not outlive
    # it. Same save/restore pattern as sni_auto_select_default: caller
    # traps are restored on normal return; INT/TERM clean up, restore
    # the caller EXIT trap and exit 130/143; EXIT cleans up and runs
    # the caller action only in the owner shell. Globals carry pid/dir
    # so the EXIT trap works even after locals leave scope.
    local _rv_caller_exit_trap='' _rv_caller_int_trap='' _rv_caller_term_trap=''
    _rv_caller_exit_trap=$(trap -p EXIT 2>/dev/null || true)
    _rv_caller_int_trap=$(trap -p INT 2>/dev/null || true)
    _rv_caller_term_trap=$(trap -p TERM 2>/dev/null || true)
    ABOX_RV_PROBE_DIR="$_dir"; ABOX_RV_PROBE_PID=''
    trap '_rv_rc=$?; trap - EXIT INT TERM; [[ -n "${ABOX_RV_PROBE_PID:-}" ]] && kill "$ABOX_RV_PROBE_PID" 2>/dev/null; [[ -n "${ABOX_RV_PROBE_DIR:-}" ]] && rm -rf -- "$ABOX_RV_PROBE_DIR"; if [[ -n "${_rv_caller_exit_trap:-}" && "${BASHPID:-}" == "$$" ]]; then _rv_old_cmd="${_rv_caller_exit_trap#trap -- }"; _rv_old_cmd="${_rv_old_cmd% *}"; (exit "$_rv_rc"); eval "eval $_rv_old_cmd" || true; fi' EXIT
    trap 'trap - EXIT INT TERM; [[ -n "${ABOX_RV_PROBE_PID:-}" ]] && kill "$ABOX_RV_PROBE_PID" 2>/dev/null; [[ -n "${ABOX_RV_PROBE_DIR:-}" ]] && rm -rf -- "$ABOX_RV_PROBE_DIR"; if [[ -n "${_rv_caller_exit_trap:-}" && "${BASHPID:-}" == "$$" ]]; then eval "$_rv_caller_exit_trap"; fi; exit 130' INT
    trap 'trap - EXIT INT TERM; [[ -n "${ABOX_RV_PROBE_PID:-}" ]] && kill "$ABOX_RV_PROBE_PID" 2>/dev/null; [[ -n "${ABOX_RV_PROBE_DIR:-}" ]] && rm -rf -- "$ABOX_RV_PROBE_DIR"; if [[ -n "${_rv_caller_exit_trap:-}" && "${BASHPID:-}" == "$$" ]]; then eval "$_rv_caller_exit_trap"; fi; exit 143' TERM
    _cfg="$_dir/client.json"; _log="$_dir/client.log"
    # Free loopback port for the temporary client's SOCKS inbound.
    if command -v python3 >/dev/null 2>&1; then
        _sport=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || true)
    fi
    [[ "$_sport" =~ ^[0-9]+$ ]] || _sport=$(( 20000 + (RANDOM % 20000) ))
    if [[ "$_core" == 'xray' ]]; then
        jq -n --argjson sport "$_sport" --argjson port "$_port" --arg proto "$_proto" \
            --arg transport "$_transport" --arg sni "$_sni" \
            --rawfile pbk <(printf '%s' "$_pbk") --rawfile sid <(printf '%s' "$_sid") \
            --rawfile cred <(printf '%s' "$_cred") '
            {log:{loglevel:"warning"},
             inbounds:[{tag:"probe-in",listen:"127.0.0.1",port:$sport,protocol:"socks",settings:{udp:false}}],
             outbounds:[(
               (if $proto == "trojan"
                then {tag:"probe-out",protocol:"trojan",settings:{servers:[{address:"127.0.0.1",port:$port,password:$cred}]}}
                else {tag:"probe-out",protocol:"vless",settings:{vnext:[{address:"127.0.0.1",port:$port,users:[({id:$cred,encryption:"none"} + (if $transport == "tcp" then {flow:"xtls-rprx-vision"} else {} end))]}]}}
                end)
               + {streamSettings:({network:$transport,security:"reality",
                    realitySettings:{serverName:$sni,fingerprint:"chrome",publicKey:$pbk,shortId:$sid,spiderX:"/"}}
                   + (if $transport == "xhttp" then {xhttpSettings:{mode:"auto",path:"/xhttp"}} else {} end))}
             )]}' > "$_cfg" 2>/dev/null || { _reality_probe_restore_traps; rm -rf -- "$_dir"; ABOX_RV_PROBE_DIR=''; return 4; }
    else
        jq -n --argjson sport "$_sport" --argjson port "$_port" --arg proto "$_proto" \
            --arg sni "$_sni" \
            --rawfile pbk <(printf '%s' "$_pbk") --rawfile sid <(printf '%s' "$_sid") \
            --rawfile cred <(printf '%s' "$_cred") '
            {log:{level:"warn",timestamp:true},
             inbounds:[{tag:"probe-in",type:"mixed",listen:"127.0.0.1",listen_port:$sport}],
             outbounds:[(
               (if $proto == "trojan"
                then {tag:"probe-out",type:"trojan",server:"127.0.0.1",server_port:$port,password:$cred}
                elif $proto == "anytls"
                then {tag:"probe-out",type:"anytls",server:"127.0.0.1",server_port:$port,password:$cred}
                else {tag:"probe-out",type:"vless",server:"127.0.0.1",server_port:$port,uuid:$cred,flow:"xtls-rprx-vision"}
                end)
               + {tls:{enabled:true,server_name:$sni,
                    utls:{enabled:true,fingerprint:"chrome"},
                    reality:{enabled:true,public_key:$pbk,short_id:$sid}}}
             )]}' > "$_cfg" 2>/dev/null || { _reality_probe_restore_traps; rm -rf -- "$_dir"; ABOX_RV_PROBE_DIR=''; return 4; }
    fi
    chmod 600 "$_cfg" 2>/dev/null || true
    # One probe round: fresh client, try targets in order. Sets _class.
    # Runs in the current shell (no subshell) so _pid cleanup is exact;
    # the client is killed by PID, never by pattern.
    _reality_probe_round() {
        : > "$_log" 2>/dev/null || return 4
        # Clear proxy env: the probe client must dial the loopback
        # inbound directly, never through an operator-shell proxy.
        if [[ "$_core" == 'xray' ]]; then
            XRAY_LOCATION_ASSET="${XRAY_LOCATION_ASSET:-/usr/local/share/xray}" env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY "$_bin" run -config "$_cfg" >"$_log" 2>&1 9>&- 10>&- &
        else
            env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY "$_bin" run -c "$_cfg" >"$_log" 2>&1 9>&- 10>&- &
        fi
        _pid=$!
        ABOX_RV_PROBE_PID="$_pid"
        _tries=0
        while (( _tries < 20 )); do
            kill -0 "$_pid" 2>/dev/null || break
            # Wait until the SOCKS listener accepts TCP (<=5s).
            if command -v python3 >/dev/null 2>&1; then
                python3 -I -c 'import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(("127.0.0.1",int(sys.argv[1])))==0 else 1)' "$_sport" 2>/dev/null && break
            elif (( _tries >= 4 )); then
                break
            fi
            sleep 0.25; _tries=$((_tries + 1))
        done
        if ! kill -0 "$_pid" 2>/dev/null; then
            _class='network'; _pid=''; ABOX_RV_PROBE_PID=''; return 0
        fi
        # The listener answering on $_sport must be this client, not a
        # foreign process that won the bind race: a foreign SOCKS could
        # fetch the target directly and fake a verified handshake.
        if ! _reality_probe_listener_owned "$_pid" "$_sport"; then
            kill "$_pid" 2>/dev/null || true
            wait "$_pid" 2>/dev/null || true
            _class='network'; _pid=''; ABOX_RV_PROBE_PID=''; return 0
        fi
        _class='network'
        for _target in "${_targets[@]}"; do
            # Evidence curl isolation: -q ignores ~/.curlrc (a noproxy
            # line there bypasses even an explicit --socks5-hostname),
            # --noproxy '' plus cleared proxy/NO_PROXY env remove the
            # environment bypass. The request must go through the
            # temporary client or not at all.
            # D6: record time_total alongside the status code. A
            # verified-but-slow first connection (>2s) is the sniffing
            # stall signature; warn without changing the classification.
            local _probe_out='' _time_total=''
            _probe_out=$(env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY -u no_proxy curl -q -sS -o /dev/null -w '%{http_code} %{time_total}' --noproxy '' --connect-timeout 5 --max-time 8 \
                --socks5-hostname "127.0.0.1:${_sport}" "$_target" 2>/dev/null || printf '000 0')
            _code="${_probe_out%% *}"; _time_total="${_probe_out##* }"
            [[ "$_code" =~ ^[0-9]{3}$ ]] || _code='000'
            if [[ "$_time_total" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
                ABOX_RV_PROBE_TIME_TOTAL="$_time_total"
                if awk -v t="$_time_total" 'BEGIN { exit !(t > 2) }'; then
                    msg "${YELLOW}[!] $(tprintf reality_probe_slow "$_time_total")${NC}" >&2
                fi
            fi
            _class=$(reality_probe_classify "$_log" "$_code")
            [[ "$_class" == 'network' ]] || break
        done
        kill "$_pid" 2>/dev/null || true
        _tries=0
        while (( _tries < 20 )) && kill -0 "$_pid" 2>/dev/null; do sleep 0.1; _tries=$((_tries + 1)); done
        kill -9 "$_pid" 2>/dev/null || true
        wait "$_pid" 2>/dev/null || true
        _pid=''; ABOX_RV_PROBE_PID=''
        return 0
    }
    _reality_probe_round
    if [[ "$_class" == 'handshake-failed' ]]; then
        # Confirm on a second fresh client before blaming the dest:
        # a transient dest flap must not burn a candidate.
        _reality_probe_round
    fi
    _reality_probe_restore_traps
    rm -rf -- "$_dir"
    ABOX_RV_PROBE_DIR=''; ABOX_RV_PROBE_PID=''
    case "$_class" in
        verified) return 0 ;;
        handshake-failed) return 2 ;;
        *) return 3 ;;
    esac
}

# _reality_apply_config_permissions <core> <cfg> <orig-uid> <orig-gid> <orig-mode>
# D1 (verify leg, S2 Run D): a rewritten live config must stay readable
# by the service user. The normal deploy path ends in
# prepare_abox_runtime_permissions (0640 root:runtime-group); the SNI
# swap path installed 0600 root:root instead, so sing-box FATALed on
# "permission denied" and crash-looped with the whole stack down.
# Canonical live paths therefore go through that same prepare step;
# any other path (self-test/fixture copies) keeps the exact
# owner/group/mode the file had before the rewrite.
_reality_apply_config_permissions() {
    local _core="$1" _cfg="$2" _uid="${3:-}" _gid="${4:-}" _mode="${5:-}"
    case "$_core:$_cfg" in
        xray:/usr/local/etc/xray/config.json|sing-box:/etc/sing-box/config.json)
            if declare -F prepare_abox_runtime_permissions >/dev/null 2>&1; then
                prepare_abox_runtime_permissions "$_core"
                return $?
            fi
            ;;
    esac
    [[ "$_mode" =~ ^[0-7]{3,4}$ ]] || _mode=600
    if (( EUID == 0 )) && [[ "$_uid" =~ ^[0-9]+$ && "$_gid" =~ ^[0-9]+$ ]]; then
        chown "$_uid:$_gid" -- "$_cfg" 2>/dev/null || return 1
    fi
    chmod "$_mode" -- "$_cfg" 2>/dev/null || return 1
    return 0
}

# reality_rewrite_config_sni <core> <cfg> <new-sni> <tag...>
# Rewrite the Reality dest/SNI of the named inbounds in the live config,
# validate with the core's own checker, install atomically, then
# re-apply the runtime permissions the service user needs (D1).
# Returns 1 (config untouched) when no named Reality inbound exists or
# validation fails. Restart is the caller's job.
reality_rewrite_config_sni() {
    local _core="$1" _cfg="$2" _sni="$3"; shift 3
    local _dir='' _tmp='' _count='' _tags_json='' _tag=''
    local _orig_uid='' _orig_gid='' _orig_mode=''
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    valid_sni "$_sni" || return 1
    (( $# >= 1 )) || return 1
    command -v jq >/dev/null 2>&1 || return 1
    # D3: tags travel as a JSON array via --argjson, not jq --args /
    # $ARGS.positional (jq 1.6+ only; Debian 10 ships jq 1.5, where
    # --args is an unknown option and every swap silently failed).
    # Tags are internal constants; anything outside a conservative
    # charset is refused instead of being escaped by hand.
    for _tag in "$@"; do
        [[ "$_tag" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
        _tags_json="${_tags_json:+$_tags_json,}\"$_tag\""
    done
    _tags_json="[$_tags_json]"
    _orig_uid=$(stat -c %u -- "$_cfg" 2>/dev/null || true)
    _orig_gid=$(stat -c %g -- "$_cfg" 2>/dev/null || true)
    _orig_mode=$(stat -c %a -- "$_cfg" 2>/dev/null || true)
    _dir=$(dirname -- "$_cfg")
    _tmp=$(mktemp "$_dir/.A-Box-reality-sni.XXXXXX") || return 1
    chmod 600 "$_tmp" 2>/dev/null || true
    if [[ "$_core" == 'xray' ]]; then
        _count=$(jq -r --argjson tags "$_tags_json" '[.inbounds[]? | select((.tag as $t | $tags | index($t)) and .streamSettings.realitySettings)] | length' < "$_cfg" 2>/dev/null || printf '0')
        if [[ ! "$_count" =~ ^[1-9][0-9]*$ ]]; then rm -f -- "$_tmp"; return 1; fi
        jq --arg s "$_sni" --argjson tags "$_tags_json" '
            .inbounds |= map(
              if (.tag as $t | $tags | index($t)) and .streamSettings.realitySettings
              then .streamSettings.realitySettings |= (.serverNames = [$s] | .target = ($s + ":443") | del(.dest))
              else . end)' < "$_cfg" > "$_tmp" 2>/dev/null || { rm -f -- "$_tmp"; return 1; }
        if [[ -x "${ABOX_REALITY_PROBE_XRAY_BIN:-/usr/local/bin/xray}" ]]; then
            XRAY_LOCATION_ASSET="${XRAY_LOCATION_ASSET:-/usr/local/share/xray}" "${ABOX_REALITY_PROBE_XRAY_BIN:-/usr/local/bin/xray}" run -test -config "$_tmp" >/dev/null 2>&1 || { rm -f -- "$_tmp"; return 1; }
        fi
    elif [[ "$_core" == 'sing-box' ]]; then
        _count=$(jq -r --argjson tags "$_tags_json" '[.inbounds[]? | select((.tag as $t | $tags | index($t)) and .tls.reality)] | length' < "$_cfg" 2>/dev/null || printf '0')
        if [[ ! "$_count" =~ ^[1-9][0-9]*$ ]]; then rm -f -- "$_tmp"; return 1; fi
        jq --arg s "$_sni" --argjson tags "$_tags_json" '
            .inbounds |= map(
              if (.tag as $t | $tags | index($t)) and .tls.reality
              then .tls.server_name = $s | .tls.reality.handshake.server = $s | .tls.reality.handshake.server_port = 443
              else . end)' < "$_cfg" > "$_tmp" 2>/dev/null || { rm -f -- "$_tmp"; return 1; }
        if [[ -x "${ABOX_REALITY_PROBE_SB_BIN:-/usr/local/bin/sing-box}" ]]; then
            "${ABOX_REALITY_PROBE_SB_BIN:-/usr/local/bin/sing-box}" check -c "$_tmp" >/dev/null 2>&1 || { rm -f -- "$_tmp"; return 1; }
        fi
    else
        rm -f -- "$_tmp"; return 1
    fi
    if declare -F install_file_atomically >/dev/null 2>&1; then
        install_file_atomically "$_tmp" "$_cfg" 600 || { rm -f -- "$_tmp"; return 1; }
        rm -f -- "$_tmp"
    else
        mv -f -- "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
        chmod 600 "$_cfg" 2>/dev/null || true
    fi
    # D1: the atomic install pins root:root 0600; without this step the
    # service user cannot read its own config and crash-loops. A
    # permission failure fails the rewrite so the caller's rollback
    # restores the old config instead of committing an unreadable one.
    if declare -F _reality_apply_config_permissions >/dev/null 2>&1; then
        _reality_apply_config_permissions "$_core" "$_cfg" "$_orig_uid" "$_orig_gid" "$_orig_mode" || return 1
    else
        # Extraction-fixture fallback (helper not sourced): preserve
        # the pre-rewrite owner/group/mode exactly.
        [[ "$_orig_mode" =~ ^[0-7]{3,4}$ ]] || _orig_mode=600
        if (( EUID == 0 )) && [[ "$_orig_uid" =~ ^[0-9]+$ && "$_orig_gid" =~ ^[0-9]+$ ]]; then
            chown "$_orig_uid:$_orig_gid" -- "$_cfg" 2>/dev/null || return 1
        fi
        chmod "$_orig_mode" -- "$_cfg" 2>/dev/null || return 1
    fi
    return 0
}

# reality_verify_deploy <core> <proto> <port> <sni> <pbk> <sid> <credential>
#                       <transport> <explicit:0|1> <rewrite-fn> [origin]
# Shared wall-clock deadline: ABOX_REALITY_VERIFY_DEADLINE_EPOCH (set by
# reality_verify_xray_pair across both inbounds) or, standalone, now +
# ABOX_REALITY_VERIFY_BUDGET_S (default 600). Candidate re-selection is
# capped by the remaining budget minus a probe/restart reserve, so the
# whole verification tail is bounded instead of each of up to two
# re-selections per inbound spending a full 300s selector budget.
# Verify the deployed Reality inbound end to end. On handshake failure
# with an auto-selected SNI, swap candidates (<=3 total): pick the next
# qualified SNI excluding every tried name, call <rewrite-fn> <new> <old>
# (rewrites config, restarts the core, updates caller state), re-verify.
# Explicit SNI is never swapped. Sets ABOX_REALITY_FINAL_SNI and
# ABOX_REALITY_VERIFY_STATE (verified|handshake-failed|unverified).
# Returns 0 only when verified; the caller must not report full success
# or persist the SNI as last-successful on a nonzero return.
reality_verify_deploy() {
    local _core="$1" _proto="$2" _port="$3" _sni="$4" _pbk="$5" _sid="$6" _cred="$7" _transport="$8" _explicit="$9" _rewrite_fn="${10}" _origin="${11:-}"
    local _attempt=1 _rc=0 _tried='' _new='' _deadline=0 _now=0 _remaining=0 _sel_budget=0 _own_deadline=0
    ABOX_REALITY_FINAL_SNI="$_sni"
    ABOX_REALITY_VERIFY_STATE='unverified'
    if [[ "${ABOX_REALITY_VERIFY_DEADLINE_EPOCH:-}" =~ ^[0-9]+$ ]]; then
        _deadline=$((10#${ABOX_REALITY_VERIFY_DEADLINE_EPOCH}))
    else
        _now=$(date +%s 2>/dev/null || printf '0'); [[ "$_now" =~ ^[0-9]+$ ]] || _now=0
        _remaining=600
        if [[ "${ABOX_REALITY_VERIFY_BUDGET_S:-}" =~ ^[0-9]+$ ]] && (( 10#${ABOX_REALITY_VERIFY_BUDGET_S} >= 10 && 10#${ABOX_REALITY_VERIFY_BUDGET_S} <= 3600 )); then
            _remaining=$((10#${ABOX_REALITY_VERIFY_BUDGET_S}))
        fi
        _deadline=$((_now + _remaining)); _own_deadline=1
    fi
    while (( _attempt <= 3 )); do
        _now=$(date +%s 2>/dev/null || printf '0'); [[ "$_now" =~ ^[0-9]+$ ]] || _now=0
        if (( _deadline > 0 && _now >= _deadline )); then
            ABOX_REALITY_VERIFY_STATE='unverified'
            msg "${RED}$(tprintf reality_e2e_deadline "$_sni")${NC}" >&2
            (( _own_deadline == 1 )) && ABOX_REALITY_VERIFY_DEADLINE_EPOCH=''
            return 1
        fi
        reality_e2e_probe "$_core" "$_proto" "$_port" "$_sni" "$_pbk" "$_sid" "$_cred" "$_transport"
        _rc=$?
        ABOX_REALITY_FINAL_SNI="$_sni"
        case "$_rc" in
            0)
                ABOX_REALITY_VERIFY_STATE='verified'
                msg "${GREEN}$(tprintf reality_e2e_verified "$_sni")${NC}"
                (( _own_deadline == 1 )) && ABOX_REALITY_VERIFY_DEADLINE_EPOCH=''
                return 0
                ;;
            4)
                ABOX_REALITY_VERIFY_STATE='unverified'
                msg "${RED}$(tprintf reality_e2e_unverified_probe "$_sni")${NC}" >&2
                return 1
                ;;
            3)
                ABOX_REALITY_VERIFY_STATE='unverified'
                msg "${RED}$(tprintf reality_e2e_unverified_network "$_sni")${NC}" >&2
                return 1
                ;;
            2)
                ABOX_REALITY_VERIFY_STATE='handshake-failed'
                if [[ "$_explicit" == '1' ]]; then
                    msg "${RED}$(tprintf reality_e2e_explicit_not_ready "$_sni")${NC}" >&2
                    return 1
                fi
                if (( _attempt >= 3 )); then
                    msg "${RED}$(tprintf reality_e2e_not_ready "$_sni")${NC}" >&2
                    return 1
                fi
                _tried="${_tried:+$_tried,}$_sni"
                if [[ "${ABOX_RV_GLOBAL_TRIED_SET:-0}" == '1' ]]; then
                    case ",${ABOX_RV_GLOBAL_TRIED:-}," in
                        *",$_sni,"*) ;;
                        *) ABOX_RV_GLOBAL_TRIED="${ABOX_RV_GLOBAL_TRIED:+$ABOX_RV_GLOBAL_TRIED,}$_sni" ;;
                    esac
                    _tried="$ABOX_RV_GLOBAL_TRIED"
                fi
                # Cap re-selection by the shared deadline: reserve 30s
                # for the restart + re-probe; under 40s remaining there
                # is no honest room for another candidate cycle (the
                # selector itself ignores budgets under 10s).
                _now=$(date +%s 2>/dev/null || printf '0'); [[ "$_now" =~ ^[0-9]+$ ]] || _now=0
                _remaining=$((_deadline - _now))
                if (( _remaining < 40 )); then
                    ABOX_REALITY_VERIFY_STATE='handshake-failed'
                    msg "${RED}$(tprintf reality_e2e_deadline "$_sni")${NC}" >&2
                    (( _own_deadline == 1 )) && ABOX_REALITY_VERIFY_DEADLINE_EPOCH=''
                    return 1
                fi
                _sel_budget=$((_remaining - 30))
                (( _sel_budget > 300 )) && _sel_budget=300
                _new=$(ABOX_SNI_EXCLUDE="$_tried" ABOX_SNI_PROBE_BUDGET_S="$_sel_budget" sni_auto_select_default 2>/dev/null) || _new=''
                if ! valid_sni "$_new" || [[ "$_new" == "$_sni" ]]; then
                    msg "${RED}$(tprintf reality_e2e_no_candidate "$_sni")${NC}" >&2
                    return 1
                fi
                msg "${YELLOW}$(tprintf reality_e2e_swap "$_sni" "$_new")${NC}"
                if ! "$_rewrite_fn" "$_new" "$_sni" "$_origin"; then
                    msg "${RED}$(tprintf reality_e2e_not_ready "$_new")${NC}" >&2
                    ABOX_REALITY_FINAL_SNI="$_new"
                    return 1
                fi
                _sni="$_new"
                _attempt=$((_attempt + 1))
                ;;
            *)
                ABOX_REALITY_VERIFY_STATE='unverified'
                msg "${RED}$(tprintf reality_e2e_unverified_network "$_sni")${NC}" >&2
                return 1
                ;;
        esac
    done
    (( _own_deadline == 1 )) && ABOX_REALITY_VERIFY_DEADLINE_EPOCH=''
    return 1
}

# _reality_rewrite_with_rollback <core> <cfg> <new-sni> <svc> <tag...>
# Transactional SNI rewrite: back up the live config, install the new
# SNI, restart; on restart failure restore the old config byte-for-byte
# and restart again, so disk config, .env and issued links never fork
# (new SNI on disk vs old SNI in .env/links). Caller state is updated
# by the callbacks only after this returns 0.
_reality_rewrite_with_rollback() {
    local _core="$1" _cfg="$2" _new="$3" _svc="$4"; shift 4
    local _dir='' _bak=''
    local _orig_uid='' _orig_gid='' _orig_mode=''
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    _orig_uid=$(stat -c %u -- "$_cfg" 2>/dev/null || true)
    _orig_gid=$(stat -c %g -- "$_cfg" 2>/dev/null || true)
    _orig_mode=$(stat -c %a -- "$_cfg" 2>/dev/null || true)
    _dir=$(dirname -- "$_cfg")
    _bak=$(mktemp "$_dir/.A-Box-reality-bak.XXXXXX") || return 1
    chmod 600 "$_bak" 2>/dev/null || true
    cp -f -- "$_cfg" "$_bak" 2>/dev/null || { rm -f -- "$_bak"; return 1; }
    chmod 600 "$_bak" 2>/dev/null || true
    if ! reality_rewrite_config_sni "$_core" "$_cfg" "$_new" "$@"; then
        rm -f -- "$_bak"; return 1
    fi
    # D1: a swap only counts when the service is really up afterwards.
    # restart_service_soft samples is-active once, 2s after restart; a
    # core that FATALs on startup (unreadable config, bad dest) can
    # pass that sample and then crash-loop. routing_service_stable
    # requires repeated active samples with a flat restart counter.
    if restart_service_soft "$_svc" \
        && { ! declare -F routing_service_stable >/dev/null 2>&1 || routing_service_stable "$_svc"; }; then
        rm -f -- "$_bak"; return 0
    fi
    # Restart failed (or did not stay up) on the new SNI: roll the disk
    # config back to the old SNI (the one .env/links still carry) and
    # try to bring the service back on it. A failed restore is
    # reported loudly: disk and .env may then disagree and need
    # operator attention.
    if declare -F install_file_atomically >/dev/null 2>&1; then
        install_file_atomically "$_bak" "$_cfg" 600 || {
            msg "${RED}$(tprintf reality_e2e_rollback_fail "$_cfg")${NC}" >&2
            rm -f -- "$_bak"; return 1
        }
    else
        mv -f -- "$_bak" "$_cfg" || {
            msg "${RED}$(tprintf reality_e2e_rollback_fail "$_cfg")${NC}" >&2
            return 1
        }
        chmod 600 "$_cfg" 2>/dev/null || true
        _bak=''
    fi
    [[ -n "$_bak" ]] && rm -f -- "$_bak"
    # D1: the restored config needs the same runtime permissions as
    # the rewritten one, or the rollback itself leaves the service
    # unable to read its config.
    if declare -F _reality_apply_config_permissions >/dev/null 2>&1; then
        if ! _reality_apply_config_permissions "$_core" "$_cfg" "$_orig_uid" "$_orig_gid" "$_orig_mode"; then
            msg "${RED}$(tprintf reality_e2e_rollback_fail "$_cfg")${NC}" >&2
            return 1
        fi
    else
        [[ "$_orig_mode" =~ ^[0-7]{3,4}$ ]] || _orig_mode=600
        if (( EUID == 0 )) && [[ "$_orig_uid" =~ ^[0-9]+$ && "$_orig_gid" =~ ^[0-9]+$ ]]; then
            chown "$_orig_uid:$_orig_gid" -- "$_cfg" 2>/dev/null || {
                msg "${RED}$(tprintf reality_e2e_rollback_fail "$_cfg")${NC}" >&2
                return 1
            }
        fi
        chmod "$_orig_mode" -- "$_cfg" 2>/dev/null || {
            msg "${RED}$(tprintf reality_e2e_rollback_fail "$_cfg")${NC}" >&2
            return 1
        }
    fi
    if ! restart_service_soft "$_svc" \
        || { declare -F routing_service_stable >/dev/null 2>&1 && ! routing_service_stable "$_svc"; }; then
        msg "${RED}$(tprintf reality_e2e_rollback_fail "$_cfg")${NC}" >&2
    fi
    return 1
}

# FAIL-1 rewrite callbacks for reality_verify_deploy. Each rewrites only
# the auto-selected inbounds that carried the failed SNI: an explicitly
# specified sibling inbound is never clobbered even when it shares the
# failed name (per-inbound ABOX_VISION_SNI_EXPLICIT /
# ABOX_XHTTP_SNI_EXPLICIT recorded at prompt time, not inferred from
# name equality). The standalone callback reads $cfg/$tag/$sni from the
# deploy function's locals (bash dynamic scoping) plus _RV_CORE/_RV_SVC
# set by the caller. $3 is the origin inbound group (vision|xhttp|tag).
_reality_rewrite_main_xray() {
    local _new="$1" _old="$2" _origin="${3:-}"
    local -a _tags=()
    local _vision=0 _xhttp=0
    if [[ "${VISION_SNI:-}" == "$_old" && "${ABOX_VISION_SNI_EXPLICIT:-0}" != '1' ]]; then
        _tags+=(vision vision-enc); _vision=1
    fi
    if [[ "${XHTTP_SNI:-}" == "$_old" && "${ABOX_XHTTP_SNI_EXPLICIT:-0}" != '1' ]]; then
        _tags+=(xhttp xhttp-enc); _xhttp=1
    fi
    (( ${#_tags[@]} >= 1 )) || return 1
    _reality_rewrite_with_rollback xray "${XRAY_SLOT_CFG:-/usr/local/etc/xray/config.json}" "$_new" xray "${_tags[@]}" || return 1
    (( _vision == 1 )) && VISION_SNI="$_new"
    (( _xhttp == 1 )) && XHTTP_SNI="$_new"
    if (( _vision == 1 )) && [[ "${VLESS_SNI:-}" == "$_old" ]]; then VLESS_SNI="$_new"; fi
    ABOX_AUTO_SNI_SELECTED="$_new"
    return 0
}

_reality_rewrite_main_singbox() {
    local _new="$1" _old="$2"
    [[ "${VISION_SNI:-}" == "$_old" ]] || return 1
    [[ "${ABOX_VISION_SNI_EXPLICIT:-0}" != '1' ]] || return 1
    _reality_rewrite_with_rollback sing-box /etc/sing-box/config.json "$_new" sing-box vision || return 1
    VISION_SNI="$_new"
    [[ "${VLESS_SNI:-}" == "$_old" ]] && VLESS_SNI="$_new"
    ABOX_AUTO_SNI_SELECTED="$_new"
    return 0
}

_reality_rewrite_standalone() {
    local _new="$1" _old="$2"
    [[ "${sni:-}" == "$_old" ]] || return 1
    _reality_rewrite_with_rollback "${_RV_CORE:?}" "${cfg:?}" "$_new" "${_RV_SVC:?}" "${tag:?}" || return 1
    sni="$_new"
    return 0
}

# reality_verify_xray_pair <vision-port> <xhttp-port> <pbk> <sid> <uuid>
#                          <has-vision:0|1> <has-xhttp:0|1>
# Verify the Xray Vision/XHTTP Reality inbounds as one unit under a
# shared deadline. A candidate swap on a shared auto name rewrites both
# inbounds, which invalidates any earlier verified result for the
# sibling: an inbound counts as verified only for the exact SNI it was
# last probed on, and any inbound whose current SNI differs from its
# verified SNI is re-verified (bounded rounds). Per-inbound explicit
# flags are passed through on every round -- an explicit inbound is
# never auto-swapped, including in re-verification position. Sets
# ABOX_RV_VISION_STATE / ABOX_RV_XHTTP_STATE; returns 0 iff every
# present inbound is verified on its final SNI. Only then may the
# caller record last-successful.
reality_verify_xray_pair() {
    local _vport="$1" _xport="$2" _pbk="$3" _sid="$4" _uuid="$5" _has_v="$6" _has_x="$7"
    local _v_verified_sni='' _x_verified_sni='' _rounds=0 _failed=0 _now=0 _budget=600
    ABOX_RV_VISION_STATE='none'; ABOX_RV_XHTTP_STATE='none'
    if [[ "${ABOX_REALITY_VERIFY_BUDGET_S:-}" =~ ^[0-9]+$ ]] && (( 10#${ABOX_REALITY_VERIFY_BUDGET_S} >= 10 && 10#${ABOX_REALITY_VERIFY_BUDGET_S} <= 3600 )); then
        _budget=$((10#${ABOX_REALITY_VERIFY_BUDGET_S}))
    fi
    _now=$(date +%s 2>/dev/null || printf '0'); [[ "$_now" =~ ^[0-9]+$ ]] || _now=0
    ABOX_REALITY_VERIFY_DEADLINE_EPOCH=$((_now + _budget))
    # Names that handshake-failed for either inbound are excluded for
    # both: without this the pair ping-pongs (Vision B->C, XHTTP C->B).
    ABOX_RV_GLOBAL_TRIED=''; ABOX_RV_GLOBAL_TRIED_SET=1
    while (( _rounds < 8 )); do
        local _pending_v=0 _pending_x=0
        if [[ "$_has_v" == '1' && "$_v_verified_sni" != "${VISION_SNI:-}" ]]; then _pending_v=1; fi
        if [[ "$_has_x" == '1' && "$_x_verified_sni" != "${XHTTP_SNI:-}" ]]; then _pending_x=1; fi
        (( _pending_v == 0 && _pending_x == 0 )) && break
        if (( _pending_v == 1 )); then
            _rounds=$((_rounds + 1))
            if reality_verify_deploy xray vless "$_vport" "${VISION_SNI:-}" "$_pbk" "$_sid" "$_uuid" tcp "${ABOX_VISION_SNI_EXPLICIT:-0}" _reality_rewrite_main_xray vision; then
                _v_verified_sni="${VISION_SNI:-}"
            else
                _v_verified_sni=''
            fi
            ABOX_RV_VISION_STATE="$ABOX_REALITY_VERIFY_STATE"
            # A failed inbound is final for this deploy (its own retry
            # loop already ran); do not loop on it. A sibling swap may
            # still change its name -- that is handled below by only
            # re-pending verified inbounds whose name moved.
            if [[ "$ABOX_RV_VISION_STATE" != 'verified' ]]; then
                # Park at the current name so we do not loop; if a
                # sibling swap later moves this inbound, the name
                # mismatch re-pends it for a fresh probe.
                _v_verified_sni="${VISION_SNI:-}"
            fi
            continue
        fi
        if (( _pending_x == 1 )); then
            _rounds=$((_rounds + 1))
            if reality_verify_deploy xray vless "$_xport" "${XHTTP_SNI:-}" "$_pbk" "$_sid" "$_uuid" xhttp "${ABOX_XHTTP_SNI_EXPLICIT:-0}" _reality_rewrite_main_xray xhttp; then
                _x_verified_sni="${XHTTP_SNI:-}"
            else
                _x_verified_sni=''
            fi
            ABOX_RV_XHTTP_STATE="$ABOX_REALITY_VERIFY_STATE"
            if [[ "$ABOX_RV_XHTTP_STATE" != 'verified' ]]; then
                _x_verified_sni="${XHTTP_SNI:-}"
            fi
            continue
        fi
    done
    ABOX_REALITY_VERIFY_DEADLINE_EPOCH=''
    ABOX_RV_GLOBAL_TRIED=''; ABOX_RV_GLOBAL_TRIED_SET=0
    # Final truth check: verified state must match the final SNI.
    if [[ "$_has_v" == '1' && "$ABOX_RV_VISION_STATE" == 'verified' && "$_v_verified_sni" != "${VISION_SNI:-}" ]]; then
        ABOX_RV_VISION_STATE='unverified'; _failed=1
    fi
    if [[ "$_has_x" == '1' && "$ABOX_RV_XHTTP_STATE" == 'verified' && "$_x_verified_sni" != "${XHTTP_SNI:-}" ]]; then
        ABOX_RV_XHTTP_STATE='unverified'; _failed=1
    fi
    if [[ "$_has_v" == '1' && "$ABOX_RV_VISION_STATE" != 'verified' ]]; then _failed=1; fi
    if [[ "$_has_x" == '1' && "$ABOX_RV_XHTTP_STATE" != 'verified' ]]; then _failed=1; fi
    (( _failed == 0 ))
}

# FAIL-1: is this deployed SNI operator-specified (never auto-swapped)?
# $1 = deployed SNI. Explicit when ABOX_SNI_EXPLICIT names it, when the
# quick path took it from the manual prompt (ABOX_SNI_MANUAL), or when it
# differs from the auto selection (wizard-typed / rebuild default).
reality_sni_is_explicit() {
    local _sni="${1:-}"
    [[ -n "${ABOX_SNI_EXPLICIT:-}" && "$_sni" == "$ABOX_SNI_EXPLICIT" ]] && return 0
    [[ "${ABOX_SNI_MANUAL:-0}" == '1' ]] && return 0
    [[ "$_sni" != "${ABOX_AUTO_SNI_SELECTED:-}" ]] && return 0
    return 1
}

sni_render_ranked_report() {
    local report_file="${1:-}" requested_limit="${2:-100}" display_dir selected_file
    local row score domain app ttfb total http code ip tls13 alpn san asn country asnmatch samecountry org cdnpenalty tier
    local bucket count color heading rank local_bucket_file display_file _sni_run
    [[ -s "$report_file" ]] || { msg "${YELLOW}[!] $(tr_msg sni_render_ranked_report_no_records)${NC}"; return 1; }
    valid_decimal_upto "$requested_limit" 200 || requested_limit=100
    (( 10#$requested_limit >= 1 )) || requested_limit=100
    display_dir=$(mktemp -d /tmp/A-Box-sni-display.XXXXXX) || return 1
    selected_file="$display_dir/selected.tsv"
    head -n "$requested_limit" "$report_file" > "$selected_file" || { rm -rf -- "$display_dir"; return 1; }
    for bucket in A R B C D U; do : > "$display_dir/$bucket.tsv"; done
    while IFS= read -r row; do
        IFS=$'\t' read -r score domain app ttfb total http code ip tls13 alpn san asn country asnmatch samecountry org cdnpenalty <<< "$row"
        [[ "$score" =~ ^-?[0-9]+$ && -n "$domain" ]] || continue
        tier=$(sni_report_fit_tier "$tls13" "$alpn" "$san" "$asnmatch" "$samecountry" "$cdnpenalty")
        printf '%s\n' "$row" >> "$display_dir/$tier.tsv"
    done < "$selected_file"
    msg "${CYAN}$(tprintf sni_show_first "$requested_limit")${NC}"
    for bucket in A R B C D U; do
        local_bucket_file="$display_dir/$bucket.tsv"
        count=$(wc -l < "$local_bucket_file" | tr -d ' ')
        (( count > 0 )) || continue
        case "$bucket" in
            A) color="$GREEN"; heading="$(tr_msg sni_tier_A)" ;;
            R) color="$YELLOW"; heading="$(tr_msg sni_tier_R)" ;;
            B) color="$CYAN"; heading="$(tr_msg sni_tier_B)" ;;
            C) color="$BLUE"; heading="$(tr_msg sni_tier_C)" ;;
            D) color="$RED"; heading="$(tr_msg sni_tier_D)" ;;
            U) color="$YELLOW"; heading="$(tr_msg sni_untestable)" ;;
        esac
        msg "${color}[${heading}｜${count} $(tr_msg sni_count_unit)]${NC}"
        rank=0
        # L13 (2026-11-27): group, do not dedupe. Consecutive rows sharing
        # one ASN are highly correlated candidates, not independent picks
        # (tb9/tb10: an AS16509 sweep filled the A tier). Dedup would hide
        # valid candidates and diverge the display from the saved TSV, so
        # every row is still printed; a run of >=2 same-ASN rows only gets
        # one header line naming the group. Runs are computed with one awk
        # pass that tags the first row of each run with run=<len>; the
        # print loop reads it as an 18th field (empty on other rows).
        display_file="$display_dir/$bucket.display.tsv"
        awk -F'\t' '
            { lines[NR] = $0; a[NR] = $12; sub(/^asn=/, "", a[NR]); n = NR }
            END {
                for (i = 1; i <= n; i++) {
                    if (a[i] != "" && a[i] != "unknown" && (i == 1 || a[i] != a[i-1])) {
                        len = 1
                        for (j = i + 1; j <= n && a[j] == a[i]; j++) len++
                        if (len >= 2) { print lines[i] "\trun=" len; continue }
                    }
                    print lines[i]
                }
            }
        ' "$local_bucket_file" > "$display_file" || { rm -rf -- "$display_dir"; return 1; }
        while IFS= read -r row; do
            IFS=$'\t' read -r score domain app ttfb total http code ip tls13 alpn san asn country asnmatch samecountry org cdnpenalty _sni_run <<< "$row"
            if [[ "$_sni_run" =~ ^run=([0-9]+)$ ]]; then
                printf '%s[ASN %s x%s - same-ASN group; ranked by measured score, not independent picks]%s\n' \
                    "$color" "${asn#asn=}" "${BASH_REMATCH[1]}" "$NC"
            fi
            rank=$((rank + 1))
            printf '%s%3d. [score=%s] %-38s app=%-10s ttfb=%-10s total=%-10s HTTP/%s code=%s %s %s %s ASN=%s country=%s sameASN=%s sameRegion=%s cdnRisk=%s IP=%s%s\n' \
                "$color" "$rank" "$score" "$domain" "${app#app=}" "${ttfb#ttfb=}" "${total#total=}" \
                "${http#http=}" "${code#code=}" "$tls13" "$alpn" "$san" "${asn#asn=}" \
                "${country#country=}" "${asnmatch#asnmatch=}" "${samecountry#samecountry=}" \
                "${cdnpenalty#cdnpenalty=}" "${ip#ip=}" "$NC"
        done < "$display_file"
    done
    rm -rf -- "$display_dir"
    return 0
}

# Audit 20261203 SNI-01: wait for one of OUR probe jobs to finish, in a
# way that works on bash 4.4/5.0 as well as 5.1+. PID-scoped `wait -n`
# needs bash 5.1; on older bash the arguments are silently ignored and
# the wait returns on ANY job, so a caller-owned job could satisfy it
# and the old unconditional `running - 1` freed a slot nobody vacated
# (concurrency bound exceeded, progress math wrong). This helper waits
# with a bare `wait -n` (any job) and reports how many of OUR pids
# actually finished, via a kill -0 prune; the caller decrements its
# slot count by exactly that number. Relies on bash dynamic scoping:
# _sni_radar_pids and _sni_radar_finished are the caller's locals.
_sni_radar_wait_one() {
    # Audit 20261203 SNI-01 (re-review): the old helper blocked in
    # `wait -n` BEFORE pruning. A bare `wait -n` returns on ANY job,
    # so (a) a caller-owned job satisfying the wait left `running`
    # unchanged and the next loop iteration launched another probe
    # with no slot freed (over the probe limit), and (b) when every
    # tracked probe had already finished, the helper blocked on the
    # caller job -- potentially forever if that job is a latch
    # released only after the radar returns. Prune FIRST: a tracked
    # probe that already finished frees its slot with no wait at
    # all. Otherwise loop wait+prune until a TRACKED probe actually
    # finished (a caller job finishing frees nothing, so wait again).
    # `wait -n` with no jobs returns 127: break then (a probe
    # finished between the prune and the wait and was reaped
    # elsewhere). The loop is bounded by the probes' own timeouts
    # (curl --max-time), so it cannot spin forever.
    local -a _alive=()
    local _rp='' _wrc=0 _before=0
    for _rp in "${_sni_radar_pids[@]}"; do
        command kill -0 "$_rp" 2>/dev/null && _alive+=("$_rp")
    done
    _sni_radar_finished=$(( ${#_sni_radar_pids[@]} - ${#_alive[@]} ))
    _sni_radar_pids=("${_alive[@]}")
    while (( _sni_radar_finished == 0 && ${#_sni_radar_pids[@]} > 0 )); do
        _wrc=0; wait -n 2>/dev/null || _wrc=$?
        _alive=()
        for _rp in "${_sni_radar_pids[@]}"; do
            command kill -0 "$_rp" 2>/dev/null && _alive+=("$_rp")
        done
        _before=${#_sni_radar_pids[@]}
        _sni_radar_pids=("${_alive[@]}")
        _sni_radar_finished=$(( _sni_radar_finished + _before - ${#_alive[@]} ))
        (( _wrc == 127 )) && break
    done
}

run_builtin_sni_radar() {
    local profile="${1:-full}" title="${2:-Local SNI selection}" workdir candidates raw raw_sorted report total concurrency timeout_s running=0 domain topn verify_limit processed=0 valid_count=0 progress_every
    workdir=$(mktemp -d /tmp/A-Box-sni-radar.XXXXXX) || die "$(tr_msg sn_tmp_fail)"
    # M-7: save/restore EXIT/INT/TERM traps (L10-fix pattern). die()
    # exits mid-function and background probes survive Ctrl-C unless
    # the probe jobs are killed and the workdir reaped here. Each body
    # clears the traps first so cleanup fires exactly once, then the
    # EXIT body dispatches the caller's EXIT action through
    # _sni_auto_fwd_exit (EXECUTE, not reinstall -- a trap reinstalled
    # during exit never re-fires, so reinstallation would lose the
    # caller cleanup); INT/TERM exit 130/143 after cleanup.
    # R3-15同形 (follow-up check 1, 20261130): the EXIT trap below used
    # to re-install the caller's EXIT trap with eval -- but a trap
    # re-installed DURING exit never re-fires, so a die() mid-radar
    # lost the caller's EXIT cleanup (fixture fx-b3-radar-exit.sh
    # reproduces: caller marker 0 times). The EXIT trap now pushes the
    # saved caller trap onto _SNI_AUTO_EXIT_STACK and EXECUTES it
    # through _sni_auto_fwd_exit (R3-15 double-eval), like
    # sni_auto_select_default. INT/TERM are unaffected: they reinstall
    # before calling exit, so the reinstalled trap fires at exit.
    local _sni_radar_caller_exit_trap='' _sni_radar_caller_int_trap='' _sni_radar_caller_term_trap='' _sni_radar_term_trap='' _sni_radar_int_trap='' _sni_radar_exit_rc=0 _sni_radar_finished=0
    local -a _sni_radar_pids=()
    _sni_radar_caller_exit_trap=$(trap -p EXIT 2>/dev/null || true)
    _sni_radar_caller_int_trap=$(trap -p INT 2>/dev/null || true)
    _sni_radar_caller_term_trap=$(trap -p TERM 2>/dev/null || true)
    trap '_sni_radar_exit_rc=$?; trap - EXIT INT TERM; (( ${#_sni_radar_pids[@]} )) && _sni_kill_probe_pids "${_sni_radar_pids[@]}" || true; rm -rf -- "${workdir:-}" 2>/dev/null || true; if [[ -n "${_sni_radar_caller_exit_trap:-}" ]]; then _SNI_AUTO_EXIT_STACK_N=${_SNI_AUTO_EXIT_STACK_N:-0}; _SNI_AUTO_EXIT_STACK_N=$((_SNI_AUTO_EXIT_STACK_N + 1)); _SNI_AUTO_EXIT_STACK[_SNI_AUTO_EXIT_STACK_N]="$_sni_radar_caller_exit_trap"; _sni_auto_fwd_exit "$_SNI_AUTO_EXIT_STACK_N" "$_sni_radar_exit_rc" "$@"; fi' EXIT
    trap 'trap - EXIT INT TERM; (( ${#_sni_radar_pids[@]} )) && _sni_kill_probe_pids "${_sni_radar_pids[@]}" || true; rm -rf -- "${workdir:-}" 2>/dev/null || true; _sni_radar_restore_exit_trap; exit 130' INT
    trap 'trap - EXIT INT TERM; (( ${#_sni_radar_pids[@]} )) && _sni_kill_probe_pids "${_sni_radar_pids[@]}" || true; rm -rf -- "${workdir:-}" 2>/dev/null || true; _sni_radar_restore_exit_trap; exit 143' TERM
    # R3-14 (3): save the TERM/INT trap text now (our own handlers,
    # installed above) so the probe loop can block TERM/INT across
    # fork+register and restore them right after the append.
    _sni_radar_term_trap=$(trap -p TERM 2>/dev/null || true)
    _sni_radar_int_trap=$(trap -p INT 2>/dev/null || true)
    candidates="$workdir/candidates.txt"
    raw="$workdir/results.raw.tsv"
    raw_sorted="$workdir/results.raw.sorted.tsv"
    report="$workdir/results.tsv"
    write_sni_candidate_library "$profile" "$candidates"
    if { curl --help all 2>/dev/null || curl --help 2>/dev/null; } | grep -F -- '--tlsv1.3' >/dev/null; then
        ABOX_CURL_TLS13_SUPPORTED=1
    else
        ABOX_CURL_TLS13_SUPPORTED=0
    fi
    if curl --version 2>/dev/null | grep -qw 'HTTP2'; then
        ABOX_CURL_HTTP2_SUPPORTED=1
    else
        ABOX_CURL_HTTP2_SUPPORTED=0
    fi
    total=$(wc -l < "$candidates" | tr -d ' ')
    if [[ "$profile" == 'mini' ]]; then
        # Mini mode uses the same candidate library as full mode. It reduces concurrency and verification depth only.
        # Mini defaults (2026-10-19): 5-version A/B test on 2 VPS showed
        # concurrency=32/timeout=3 is ~25% faster than 8/5 with identical
        # valid counts and 9/10 top-pick overlap. Env overrides still work.
        concurrency="${ABOX_SNI_MINI_CONCURRENCY:-32}"
        timeout_s="${ABOX_SNI_MINI_TIMEOUT:-3}"
        topn="${ABOX_SNI_MINI_TOPN:-60}"
        verify_limit="${ABOX_SNI_MINI_VERIFY:-60}"
    else
        concurrency="${ABOX_SNI_FULL_CONCURRENCY:-36}"
        timeout_s="${ABOX_SNI_FULL_TIMEOUT:-6}"
        topn="${ABOX_SNI_FULL_TOPN:-100}"
        verify_limit="${ABOX_SNI_FULL_VERIFY:-120}"
    fi
    valid_decimal_upto "$concurrency" 256 || die "$(tr_msg sn_concurrency_range)"
    (( 10#$concurrency >= 1 )) || die "$(tr_msg sn_concurrency_min)"
    valid_decimal_upto "$timeout_s" 60 || die "$(tr_msg sn_timeout_range)"
    (( 10#$timeout_s >= 1 )) || die "$(tr_msg sn_timeout_min)"
    valid_decimal_upto "$verify_limit" 2048 || die "$(tr_msg sn_verify_range)"
    (( 10#$verify_limit >= 1 )) || die "$(tr_msg sn_verify_min)"
    valid_decimal_upto "$topn" 200 || die "$(tr_msg sn_topn_range)"
    (( 10#$topn >= 1 )) || die "$(tr_msg sn_topn_min)"
    # R12-08: validation reads these as decimal but the stored strings
    # keep leading zeros, which later arithmetic re-reads as octal
    # (08 errors, 010 means 8). Canonicalise all four now.
    concurrency=$((10#$concurrency))
    timeout_s=$((10#$timeout_s))
    verify_limit=$((10#$verify_limit))
    topn=$((10#$topn))
    progress_every=$(( concurrency * 2 ))
    (( progress_every < 20 )) && progress_every=20
    msg "${CYAN}======================================================================${NC}"
    msg "${BOLD}${GREEN}${title}${NC}"
    msg "${CYAN}======================================================================${NC}"
    msg "${YELLOW}$(tprintf sn_lib_line "$total" "$profile" "$concurrency" "$verify_limit" "$topn")${NC}"
    msg "${YELLOW}$(tr_msg sn_stage_line)${NC}"
    msg "${YELLOW}$(tr_msg sn_asn_line)${NC}"
    msg "${YELLOW}$(tr_msg sn_internal_line)${NC}"
    msg "${YELLOW}$(tr_msg sn_progress_line)${NC}"
    : > "$raw"
    while IFS= read -r domain; do
        # R3-14 (3): block TERM/INT across fork+register (see the
        # selector loop), so a signal in that window cannot kill the
        # parent before the worker PID is registered.
        trap '' TERM INT
        # Audit 20261203 SNI-02: the worker subshell resets TERM/INT
        # to default FIRST thing. Without this it inherited the
        # ignored dispositions above, so the cleanup traps' plain
        # `kill` (TERM) could not stop it and it kept probing until
        # its own curl timeout. The parent's ignore still protects
        # the fork+register window; only the worker's own
        # dispositions are reset.
        ( trap - TERM INT; sni_probe_domain "$domain" "$raw" "$timeout_s" ) </dev/null &
        _sni_radar_pids+=("$!")
        [[ -n "$_sni_radar_term_trap" ]] && eval "$_sni_radar_term_trap"
        [[ -n "$_sni_radar_int_trap" ]] && eval "$_sni_radar_int_trap"
        running=$((running + 1))
        processed=$((processed + 1))
        if (( running >= concurrency )); then
            # PERF (2026-11-25): work-conserving worker pool. The old code
            # waited for the WHOLE batch here, so one 3 s straggler idled
            # the other (concurrency-1) slots until the batch drained.
            # `wait -n` reaps one finished probe and the loop launches the
            # next domain at once, keeping all slots busy. Bounded
            # concurrency is unchanged (mini 32 / full 36 defaults);
            # `wait -n` needs bash 4.3+ and the script requires 4.4+.
            # The wait is scoped by _sni_radar_wait_one (SNI-01): a bare
            # `wait -n` returns on ANY job, so the slot count is
            # decremented only by the number of OUR pids that actually
            # finished -- a caller-owned job satisfying the wait frees
            # no slot. Prune the reaped PIDs afterwards: a reaped PID
            # can be reused by an unrelated process, and the RETURN/EXIT
            # trap must not signal it (R3-14 (2)).
            if (( ${#_sni_radar_pids[@]} )); then
                _sni_radar_wait_one
                running=$((running - _sni_radar_finished))
            fi
            valid_count=$(wc -l < "$raw" 2>/dev/null | tr -d ' ')
            printf '\r[*] Stage 1 progress: %d/%d tested | valid=%s' "$(( processed - running ))" "$total" "${valid_count:-0}" >&2
        elif (( processed % progress_every == 0 )); then
            valid_count=$(wc -l < "$raw" 2>/dev/null | tr -d ' ')
            printf '\r[*] Stage 1 progress: %d/%d queued | valid=%s' "$processed" "$total" "${valid_count:-0}" >&2
        fi
    done < "$candidates"
    (( ${#_sni_radar_pids[@]} )) && wait "${_sni_radar_pids[@]}" 2>/dev/null || true
    _sni_radar_pids=()
    valid_count=$(wc -l < "$raw" 2>/dev/null | tr -d ' ')
    printf '\r[*] Stage 1 progress: %d/%d tested | valid=%s\n' "$processed" "$total" "${valid_count:-0}" >&2
    if [[ ! -s "$raw" ]]; then
        rm -rf "$workdir"
        die "$(tr_msg sn_no_results)"
    fi
    LC_ALL=C sort -t $'\t' -k1,1n -k2,2 "$raw" > "$raw_sorted"
    if ! sni_verify_raw_report "$raw_sorted" "$report" "$verify_limit" "$timeout_s"; then
        _sni_pad_unverified_rows "$raw_sorted" "$report" || cp -f "$raw_sorted" "$report"
    fi
    if [[ ! -s "$report" ]]; then
        _sni_pad_unverified_rows "$raw_sorted" "$report" || cp -f "$raw_sorted" "$report"
    fi
    ensure_abox_dir_owned "$ABOX_DIR" || die "$(tr_msg sn_dir_untrusted)"
    local saved_report="$ABOX_DIR/A-Box-sni-${profile}.tsv"
    install_file_atomically "$report" "$saved_report" 600 || die "$(tr_msg sn_persist_fail)"
    [[ -s "$saved_report" && ! -L "$saved_report" ]] || die "$(tr_msg sn_persist_verify)"
    path_owned_by_root "$saved_report" || die "$(tr_msg sn_owner_verify)"
    path_mode_has_no_group_other_write "$saved_report" || die "$(tr_msg sn_perm_verify)"
    msg "${BLUE}--------------------------------------------------------------------------------${NC}"
    msg "${YELLOW}[ $(tr_msg sn_top_title) ]${NC}"
    sni_render_ranked_report "$report" "$topn" || msg "${YELLOW}[!] $(tr_msg sn_render_fail)${NC}"
    msg "${BLUE}--------------------------------------------------------------------------------${NC}"
    msg "${GREEN}$(tprintf sn_saved "${ABOX_DIR}/A-Box-sni-${profile}.tsv")${NC}"
    msg "${YELLOW}$(tr_msg sn_grade_note)${NC}"
    # SNI leg: mainland verification status. These rows are VPS-side only
    # until a mainland client test is recorded for the chosen SNI.
    sni_mainland_status || true
    rm -rf "$workdir"
    # M-7: normal exit already reaped the workdir above; restore the
    # caller's traps so a later script exit does not re-run this cleanup.
    if [[ -n "$_sni_radar_caller_exit_trap" ]]; then eval "$_sni_radar_caller_exit_trap"; else trap - EXIT; fi
    if [[ -n "$_sni_radar_caller_int_trap" ]]; then eval "$_sni_radar_caller_int_trap"; else trap - INT; fi
    if [[ -n "$_sni_radar_caller_term_trap" ]]; then eval "$_sni_radar_caller_term_trap"; else trap - TERM; fi
    # Drain keystrokes typed during the long run; otherwise pause_return would
    # consume them instantly and the ranked results would flash by.
    while read -r -t 0 _ 2>/dev/null; do
        read -r -t 0.1 _ 2>/dev/null || break
    done
    pause_return
}

show_sni_preference_records() {
    clear
    local files=() f profile topn="${ABOX_SNI_RECORDS_TOPN:-100}" shown=0 mtime
    msg "${CYAN}======================================================================${NC}"
    case "${ABOX_LANG:-zh}" in
        *)
            msg "${BOLD}${GREEN}$(tr_msg sr_title)${NC}"
            ;;
    esac
    valid_decimal_upto "$topn" 200 || topn=100
    (( 10#$topn >= 1 )) || topn=100
    msg "${CYAN}======================================================================${NC}"
    for f in "$ABOX_DIR/A-Box-sni-full.tsv" "$ABOX_DIR/A-Box-sni-mini.tsv"; do
        [[ -s "$f" ]] && files+=("$f")
    done
    if (( ${#files[@]} == 0 )); then
        case "${ABOX_LANG:-zh}" in
            en)
            msg "${YELLOW}[!] No SNI selection record found. Run Toolbox option 9 or 10 first.${NC}"
                ;;
            ru)
            msg "${YELLOW}[!] Не найдена запись предпочтений SNI. Сначала запустите опцию 9 или 10 в Toolbox.${NC}"
                ;;
            fa)
            msg "${YELLOW}[!] رکورد ترجیح SNI یافت نشد. ابتدا گزینه 9 یا 10 جعبه‌ابزار را اجرا کنید.${NC}"
                ;;
            ja)
                msg "${YELLOW}[!] SNI の優先設定レコードが見つかりません。先に Toolbox のオプション 9 または 10 を実行してください。${NC}"
                ;;
            zh-tw)
            msg "${YELLOW}[!] 未發現 SNI 優選記錄。請先執行工具箱 9 或 10。${NC}"
                ;;
            *)
            msg "${YELLOW}[!] 未发现 SNI 优选记录。请先运行工具箱 9 或 10。${NC}"
                ;;
        esac
        pause_return
        return 0
    fi
    for f in "${files[@]}"; do
        profile="${f##*/A-Box-sni-}"
        profile="${profile%.tsv}"
        mtime=$(date -r "$f" '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || echo 'unknown')
        msg "${BLUE}--------------------------------------------------------------------------------${NC}"
        case "${ABOX_LANG:-zh}" in
            *)
                msg "${YELLOW}$(tprintf sr_saved "$profile" "$f" "$mtime")${NC}"
                ;;
        esac
        sni_render_ranked_report "$f" "$topn" || msg "${YELLOW}[!] $(tr_msg show_sni_preference_records_unreadable)${NC}"
        shown=1
    done
    msg "${BLUE}--------------------------------------------------------------------------------${NC}"
    # SNI leg: show the mainland verification state alongside the VPS-side rows.
    sni_mainland_status || true
    if [[ "$shown" == '1' ]]; then
        msg "${YELLOW}Use only domains with tls13=1 and san=1. Prefer asnmatch=1/samecountry=1 when available.${NC}"
    fi
    pause_return
}

run_local_sni_benchmark() {
    if confirm_yes_no "$(tr_msg confirm_local_sni_full)"; then
        run_builtin_sni_radar 'full' "$(tr_msg run_local_sni_benchmark_title)"
    fi
}

run_local_sni_mini_benchmark() {
    if confirm_yes_no "$(tr_msg confirm_local_sni_mini)"; then
        run_builtin_sni_radar 'mini' "$(tr_msg run_local_sni_mini_benchmark_title)"
    fi
}



swapfile_active_state() {
    # Return 0=active, 1=definitely inactive, 2=query failure.
    # A query failure must never be interpreted as inactivity before a
    # destructive swapfile operation.
    local output='' line
    # N-08: use swapon when available (util-linux syntax); fall back to
    # /proc/swaps when swapon is missing (BusyBox swapon lacks --show).
    if command -v swapon >/dev/null 2>&1; then
        if ! output=$(swapon --show=NAME --noheadings 2>/dev/null); then
            # BusyBox swapon lacks --show: fall back to /proc/swaps
            # instead of reporting query failure (which callers treat
            # as "not active" before destructive operations).
            if [[ -r /proc/swaps ]]; then
                output=$(awk 'NR>1 {print $1}' /proc/swaps 2>/dev/null) || return 2
            else
                return 2
            fi
        fi
    elif [[ -r /proc/swaps ]]; then
        output=$(awk 'NR>1 {print $1}' /proc/swaps 2>/dev/null) || return 2
    else
        return 2
    fi
    while IFS= read -r line; do
        [[ "$line" == '/swapfile' ]] && return 0
    done <<< "$output"
    return 1
}

rollback_new_swap_activation_only() {
    # Used only before /etc/fstab has been modified. Never edits /etc/fstab.
    # This makes early setup failures independent of the generic rollback path,
    # which may remove A-Box swap entries from fstab.
    swapfile_active_state
    case $? in
        0) swapoff /swapfile >/dev/null 2>&1 || return 1 ;;
        1) ;;
        *) return 1 ;;
    esac
    if [[ -e /swapfile || -L /swapfile ]]; then
        rm -f -- /swapfile || return 1
    fi
    [[ ! -e /swapfile && ! -L /swapfile ]]
}

rollback_abox_new_swap() {
    local fstab_backup="${1:-}" rollback_tmp=''
    # R48-L2: _orig_mode must stay local; a bare assignment would
    # clobber a caller's same-named local via dynamic scoping.
    local _orig_mode=''
    if [[ -n "$fstab_backup" && -f "$fstab_backup" && ! -L "$fstab_backup" ]]; then
        if ! cp -a "$fstab_backup" /etc/fstab; then
            msg "${RED}[!] $(tr_msg rollback_abox_new_swap_fstab_unrecoverable)${NC}" >&2
            return 1
        fi
    else
        rollback_tmp=$(mktemp /etc/.fstab.A-Box-swap-rollback.XXXXXX) || return 1
        if ! awk '
          $0 == "# A-Box swap BEGIN" {
            if (skip) { print "A-Box swap: nested BEGIN" > "/dev/stderr"; exit 2 }
            skip=1; begin_seen=1; next
          }
          $0 == "# A-Box swap END" {
            if (!skip) { print "A-Box swap: END without BEGIN" > "/dev/stderr"; exit 2 }
            skip=0; end_seen=1; next
          }
          skip {next}
          {print}
          END {
            if (skip || (begin_seen && !end_seen) || (!begin_seen && end_seen)) {
              print "A-Box swap: unbalanced BEGIN/END markers; refusing to rewrite /etc/fstab" > "/dev/stderr"
              exit 2
            }
          }
        ' /etc/fstab > "$rollback_tmp"; then
            rm -f "$rollback_tmp"
            return 1
        fi
        # R6C13-01: preserve the original fstab mode
        # explicitly. BusyBox chmod lacks --reference;
        # falling back to 644 would loosen a 0600 fstab
        # holding CIFS credentials. Abort if unpreservable.
        _orig_mode=$(stat -c %a /etc/fstab 2>/dev/null) || { rm -f "$rollback_tmp";
            return 1
        }
        chmod "$_orig_mode" "$rollback_tmp" || { rm -f "$rollback_tmp";
            return 1
        }
        _abox_chown_like "$rollback_tmp" /etc/fstab 2>/dev/null || true
        mv -f "$rollback_tmp" /etc/fstab || { rm -f "$rollback_tmp"; return 1; }
    fi
    swapfile_active_state
    case $? in
        0) swapoff /swapfile >/dev/null 2>&1 || return 1 ;;
        1) ;;
        *) return 1 ;;
    esac
    rm -f /swapfile "$ABOX_DIR/.swapfile.managed"
    [[ ! -e /swapfile && ! -e "$ABOX_DIR/.swapfile.managed" ]]
}

fstab_path_is_safe() {
    [[ -f /etc/fstab && ! -L /etc/fstab ]] || return 1
    path_owned_by_root /etc/fstab || return 1
    path_mode_has_no_group_other_write /etc/fstab || return 1
}

setup_swap_2g() {
    local fstab_tmp='' fstab_backup='' free_kib=0 created_by_abox=0 last_byte="" _swap_nocow=0
    # R48-L2: _orig_mode must stay local (see rollback_abox_new_swap).
    local _orig_mode=''
    clear
    msg "${CYAN}======================================================================${NC}"
    msg "${BOLD}${GREEN}$(tr_msg setup_swap_2g_title)${NC}"
    msg "${CYAN}======================================================================${NC}"
    fstab_path_is_safe || die "$(tr_msg setup_swap_2g_fstab_not_safe)"
    [[ ! -L /swapfile ]] || die "$(tr_msg setup_swap_2g_no_symlink_swapfile)"
    if [[ -e /swapfile && ! -f /swapfile ]]; then die "$(tr_msg setup_swap_2g_swapfile_not_regular)"; fi
    if [[ -f /swapfile ]]; then
        [[ "$(stat -c %u:%g /swapfile 2>/dev/null || echo -1:-1)" == 0:0 ]] || die "$(tr_msg setup_swap_2g_swapfile_not_root_owned)"
        [[ "$(stat -c %a /swapfile 2>/dev/null || echo 999)" =~ ^0?600$ ]] || die "$(tr_msg setup_swap_2g_swapfile_perm_not_0600)"
        msg "${YELLOW}$(tr_msg swap_exists)${NC}"
    else
        free_kib=$(df -Pk / | awk 'NR==2{print $4}')
        [[ "$free_kib" =~ ^[0-9]+$ && "$free_kib" -ge 2300000 ]] || die "$(tprintf setup_swap_2g_root_free_low "${free_kib:-unknown}")"
        # R5C13-02: Btrfs COW swapfiles are rejected by swapon;
        # set NOCOW on the empty file before any extents exist.
        if [[ "$(stat -f -c %T / 2>/dev/null || echo unknown)" == "btrfs" ]]; then
            _swap_nocow=1
        fi
        if (( _swap_nocow == 1 )); then
            (umask 077 && : > /swapfile) || die "$(tr_msg setup_swap_2g_swap_file_create_failed)"
            chattr +C /swapfile 2>/dev/null || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_btrfs_nocow_failed)"; }
        fi
        if ! (umask 077 && fallocate -l 2G /swapfile 2>/dev/null); then
            rm -f /swapfile
            if (( _swap_nocow == 1 )); then
                (umask 077 && : > /swapfile) || die "$(tr_msg setup_swap_2g_swap_file_create_failed)"
                chattr +C /swapfile 2>/dev/null || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_btrfs_nocow_failed)"; }
            fi
            (umask 077 && dd if=/dev/zero of=/swapfile bs=1M count=2048) || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_swap_file_create_failed)"; }
        fi
        created_by_abox=1
        chmod 600 /swapfile || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_swap_file_chmod_failed)"; }
        chown root:root /swapfile || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_swap_file_chown_failed)"; }
        mkswap /swapfile >/dev/null || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_mkswap_failed)"; }
    fi
    swapfile_active_state
    case $? in
        0) ;;
        1) if ! swapon /swapfile; then
            if (( created_by_abox == 1 )); then
                # M-32(1): a fallocate-built file can be rejected
                # by swapon; rebuild it with dd and retry once
                # instead of dying on the first failure. The
                # Btrfs NOCOW setup is re-applied: a COW file is
                # rejected the same way, so the rebuild must be
                # NOCOW again when the original was.
                rm -f -- /swapfile
                if (( _swap_nocow == 1 )); then
                    (umask 077 && : > /swapfile) || die "$(tr_msg setup_swap_2g_swap_file_create_failed)"
                    chattr +C /swapfile 2>/dev/null || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_btrfs_nocow_failed)"; }
                fi
                (umask 077 && dd if=/dev/zero of=/swapfile bs=1M count=2048) || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_swap_file_create_failed)"; }
                chmod 600 /swapfile || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_swap_file_chmod_failed)"; }
                chown root:root /swapfile || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_swap_file_chown_failed)"; }
                mkswap /swapfile >/dev/null || { rm -f /swapfile; die "$(tr_msg setup_swap_2g_mkswap_failed)"; }
                swapon /swapfile || { rm -f -- /swapfile; die "$(tr_msg setup_swap_2g_swapon_failed_no_fstab)"; }
            else
                die "$(tr_msg setup_swap_2g_swapon_failed_no_fstab)"
            fi
        fi ;;
        *) # Audit 20261203 SWAP-01: the active-state query failed
            # before any activation attempt, so a file this call just
            # created is definitely not active. Remove it before
            # dying: otherwise the retry takes the existing-file
            # branch with created_by_abox=0 and skips persistence +
            # ownership, leaving a 2 GiB orphan with no fstab entry
            # and no marker. (A pre-existing file is not ours to
            # remove, so it is left alone.)
            if (( created_by_abox == 1 )); then rm -f -- /swapfile; fi
            die "$(tr_msg setup_swap_2g_swap_active_unknown)" ;;
    esac
    if (( created_by_abox == 1 )); then
        if ! fstab_backup=$(mktemp /etc/.fstab.A-Box-setup-backup.XXXXXX); then
            if ! rollback_new_swap_activation_only; then
                die "$(tr_msg setup_swap_2g_fstab_backup_failed_swap_stuck)"
            fi
            die "$(tr_msg setup_swap_2g_fstab_backup_create_failed_rolled_back)"
        fi
        if ! cp -a /etc/fstab "$fstab_backup"; then
            rm -f -- "$fstab_backup" || true
            if ! rollback_new_swap_activation_only; then
                die "$(tr_msg setup_swap_2g_fstab_backup_unreliable_swap_stuck)"
            fi
            die "$(tr_msg setup_swap_2g_fstab_backup_failed_rolled_back)"
        fi
        if ! grep -qE '^[[:space:]]*/swapfile[[:space:]]+[^[:space:]]+[[:space:]]+swap([[:space:]]|$)' /etc/fstab 2>/dev/null; then
            if ! fstab_tmp=$(mktemp /etc/.fstab.A-Box.XXXXXX); then
                if ! rollback_abox_new_swap "$fstab_backup"; then
                    msg "${RED}[!] $(tprintf setup_swap_2g_rollback_incomplete_keep_backup "${fstab_backup}")${NC}" >&2
                    die "$(tr_msg setup_swap_2g_fstab_tmp_create_failed_swap_stuck)"
                fi
                rm -f "$fstab_backup" || true
                die "$(tr_msg setup_swap_2g_fstab_tmp_create_failed_rolled_back)"
            fi
            if ! cat /etc/fstab > "$fstab_tmp"; then
                rm -f "$fstab_tmp"
                if ! rollback_abox_new_swap "$fstab_backup"; then
                    msg "${RED}[!] $(tprintf setup_swap_2g_rollback_incomplete_keep_backup "${fstab_backup}")${NC}" >&2
                    die "$(tr_msg setup_swap_2g_fstab_write_failed_swap_stuck)"
                fi
                rm -f "$fstab_backup" || true
                die "$(tr_msg setup_swap_2g_fstab_write_failed_rolled_back)"
            fi
            # Trailing-newline guard: without it the BEGIN marker glues
            # onto a newline-less last line, and the later removal (which
            # looks for a standalone END marker) refuses to run.
            # A failed tail must stop here: its empty output is
            # indistinguishable from "already ends with newline", and
            # skipping the newline would glue the BEGIN marker on.
            if ! last_byte=$(tail -c 1 "$fstab_tmp" 2>/dev/null); then
                rm -f "$fstab_tmp"
                if ! rollback_abox_new_swap "$fstab_backup"; then
                    msg "${RED}[!] $(tprintf setup_swap_2g_rollback_incomplete_keep_backup "${fstab_backup}")${NC}" >&2
                    die "$(tr_msg setup_swap_2g_fstab_write_failed_swap_stuck)"
                fi
                rm -f "$fstab_backup" || true
                die "$(tr_msg setup_swap_2g_fstab_write_failed_rolled_back)"
            fi
            if [[ -s "$fstab_tmp" ]] && [[ -n "$last_byte" ]]; then
                printf '\n' >> "$fstab_tmp" || {
                    rm -f "$fstab_tmp"
                    if ! rollback_abox_new_swap "$fstab_backup"; then
                        msg "${RED}[!] $(tprintf setup_swap_2g_rollback_incomplete_keep_backup "${fstab_backup}")${NC}" >&2
                        die "$(tr_msg setup_swap_2g_fstab_write_failed_swap_stuck)"
                    fi
                    rm -f "$fstab_backup" || true
                    die "$(tr_msg setup_swap_2g_fstab_write_failed_rolled_back)"
                }
            fi
            if ! printf '%s\n' '# A-Box swap BEGIN' '/swapfile none swap sw 0 0' '# A-Box swap END' >> "$fstab_tmp"; then
                rm -f "$fstab_tmp"
                if ! rollback_abox_new_swap "$fstab_backup"; then
                    msg "${RED}[!] $(tprintf setup_swap_2g_rollback_incomplete_keep_backup "${fstab_backup}")${NC}" >&2
                    die "$(tr_msg setup_swap_2g_fstab_write_failed_swap_stuck)"
                fi
                rm -f "$fstab_backup" || true
                die "$(tr_msg setup_swap_2g_fstab_write_failed_rolled_back)"
            fi
            # R6C13-01: preserve the original fstab mode
            # explicitly. BusyBox chmod lacks --reference;
            # falling back to 644 would loosen a 0600 fstab
            # holding CIFS credentials. Abort if unpreservable.
            _orig_mode=$(stat -c %a /etc/fstab 2>/dev/null) || { rm -f "$fstab_tmp";
                if ! rollback_abox_new_swap "$fstab_backup"; then
                    msg "${RED}[!] $(tprintf setup_swap_2g_rollback_incomplete_keep_backup "${fstab_backup}")${NC}" >&2
                    die "$(tr_msg setup_swap_2g_fstab_perm_failed_swap_stuck)"
                fi
                rm -f "$fstab_backup" || true
                die "$(tr_msg setup_swap_2g_fstab_perm_failed_rolled_back)"
            }
            chmod "$_orig_mode" "$fstab_tmp" || { rm -f "$fstab_tmp";
                if ! rollback_abox_new_swap "$fstab_backup"; then
                    msg "${RED}[!] $(tprintf setup_swap_2g_rollback_incomplete_keep_backup "${fstab_backup}")${NC}" >&2
                    die "$(tr_msg setup_swap_2g_fstab_perm_failed_swap_stuck)"
                fi
                rm -f "$fstab_backup" || true
                die "$(tr_msg setup_swap_2g_fstab_perm_failed_rolled_back)"
            }
            _abox_chown_like "$fstab_tmp" /etc/fstab 2>/dev/null || true
            if ! mv -f "$fstab_tmp" /etc/fstab; then
                rm -f "$fstab_tmp"
                if ! rollback_abox_new_swap "$fstab_backup"; then
                    msg "${RED}[!] $(tprintf setup_swap_2g_rollback_incomplete_keep_backup "${fstab_backup}")${NC}" >&2
                    die "$(tr_msg setup_swap_2g_fstab_commit_failed_swap_stuck)"
                fi
                rm -f "$fstab_backup" || true
                die "$(tr_msg setup_swap_2g_fstab_commit_failed_rolled_back)"
            fi
        fi
        if grep -q '# A-Box swap BEGIN' /etc/fstab 2>/dev/null; then
            if ! write_file_atomically_from_stdin "$ABOX_DIR/.swapfile.managed" 600 <<'EOF_SWAP_MARK'
A-Box managed swap v1
EOF_SWAP_MARK
            then
                if ! rollback_abox_new_swap "$fstab_backup"; then
                    msg "${RED}[!] $(tprintf setup_swap_2g_ownership_marker_write_failed_incomplete "${fstab_backup}")${NC}" >&2
                    die "$(tr_msg setup_swap_2g_ownership_marker_write_failed_check)"
                fi
                rm -f "$fstab_backup" || true
                die "$(tr_msg setup_swap_2g_ownership_marker_write_failed_rolled_back)"
            fi
        else
            msg "${YELLOW}[!] $(tr_msg setup_swap_2g_fstab_unmarked_entry_skip)${NC}"
        fi
        rm -f "$fstab_backup" || die "$(tr_msg setup_swap_2g_tmp_backup_cleanup_failed)"
    elif ! grep -qE '^[[:space:]]*/swapfile[[:space:]]+[^[:space:]]+[[:space:]]+swap([[:space:]]|$)' /etc/fstab 2>/dev/null; then
        msg "${YELLOW}[!] $(tr_msg setup_swap_2g_existing_swapfile_not_abox)${NC}"
    fi
    swapon --show || true
    msg "${GREEN}$(tr_msg swap_done)${NC}"
    pause_return
}

# --- zram compressed swap -------------------------------------------
# Helper: /usr/local/sbin/abox-zram (start|stop|status); its config
# /etc/ddr/zram.conf pins SIZE_MB/ALGO so a boot-time start reproduces
# exactly what setup created. zram runs at swap priority 100, above
# the disk swapfile, so the kernel prefers it automatically.
abox_zram_write_helper() {
    write_file_atomically_from_stdin /usr/local/sbin/abox-zram 755 <<'EOF_ZRAM_HELPER'
#!/bin/bash
# A-Box zram swap helper: start|stop|status
set -u
CONF=/etc/ddr/zram.conf
SIZE_MB=512
ALGO=zstd
# H-08: never source the config file: only two whitelisted key=value
# lines are accepted; anything else fails closed instead of running
# as shell code (the helper runs as root, even for `status`).
if [[ -f "$CONF" ]]; then
    # 06g-M2: take grep's exit code explicitly. rc 0 means an illegal
    # line was found and rc 2 means the config could not be read; only
    # rc 1 (every line matched the whitelist) may continue. The old
    # `&& exit 1` fired on rc 0 only, so an unreadable config silently
    # kept the SIZE_MB=512/ALGO=zstd defaults.
    grep -qvE '^(SIZE_MB=[0-9]+|ALGO=(zstd|lz4|lzo-rle|lzo))$' "$CONF" 2>/dev/null; _conf_rc=$?
    (( _conf_rc == 1 )) || exit 1
    _conf_size=$(grep -E '^SIZE_MB=[0-9]+$' "$CONF" 2>/dev/null | tail -1 | cut -d= -f2)
    _conf_algo=$(grep -E '^ALGO=(zstd|lz4|lzo-rle|lzo)$' "$CONF" 2>/dev/null | tail -1 | cut -d= -f2)
    [[ -n "$_conf_size" ]] && SIZE_MB="$_conf_size"
    [[ -n "$_conf_algo" ]] && ALGO="$_conf_algo"
fi
# Boot-cycle identity: a recorded device number is only meaningful
# within the boot that created it. Another manager may own the same
# number after a reboot, so the state file is bound to the boot id.
_abox_boot_id() {
    local _id
    # G8-11: a failed or empty read must fail (rc 1), never be masked
    # into an empty string with rc 0: an empty BOOT in the state file
    # can never be stopped (stop refuses it), so callers must know
    # the id is unproven instead of recording it as if it were real.
    _id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || return 1
    [[ -n "$_id" ]] || return 1
    printf '%s' "$_id"
}
zram_active_devs() {
    local out
    if ! out=$(swapon --show=NAME --noheadings 2>/dev/null); then
        # BusyBox/Alpine swapon lacks --show: fall back to /proc/swaps.
        # 06g-M3: a failed read must fail (return 1), never be masked by
        # `|| true` into an empty list: the state-write cleanup path
        # treats an empty list as "device down" (exit 1) and its caller
        # then deletes the helper and config -- the only stop tool --
        # while the device is still active. A failure here lets the
        # cleanup fall back to the conservative `active_now="$dev"`.
        [[ -r /proc/swaps ]] || return 1
        out=$(awk 'NR>1{print $1}' /proc/swaps 2>/dev/null) || return 1
    fi
    printf '%s\n' "$out" | grep -E '^/dev/zram[0-9]+$' || true
}
# Reset a device we sized but failed to bring up: zramctl when present,
# else the sysfs reset attribute (the same mechanism zramctl uses).
_reset_dev() {
    if command -v zramctl >/dev/null 2>&1; then zramctl --reset "$1" >/dev/null 2>&1 || true;
    elif [[ -e "/sys/block/${1#/dev/}/reset" ]]; then echo 1 > "/sys/block/${1#/dev/}/reset" 2>/dev/null || true; fi
}
# 06g-M1: serialize start/stop under one flock (/run lock inode, so no
# stale file can survive a reboot): without it two concurrent starts
# each hot_add / zramctl --find a different device, swapon both, then
# each overwrite the single state file -- the first writer's device is
# left running with no record, and a later stop only stops the recorded
# one. The wait is bounded (30 s, 0.2 s retry, so any flock works);
# after acquiring, the normal active/state re-check below claims the
# already-running device instead of creating a second one. `status`
# is read-only and takes no lock.
if [[ "${1:-}" == start || "${1:-}" == stop ]]; then
    exec 9>/run/A-Box-zram.lock || exit 1
    _zram_lock_i=0
    while ! flock -n 9 2>/dev/null; do
        _zram_lock_i=$((_zram_lock_i + 1))
        if (( _zram_lock_i >= 150 )); then echo "abox-zram: timed out waiting for the zram lock" >&2; exit 1; fi
        sleep 0.2
    done
fi
case "${1:-}" in
    start)
        active_devs=$(zram_active_devs) || exit 1
        if [[ -n "$active_devs" ]]; then
            # Claim success only if OUR recorded device from THIS boot
            # is active. A stale record (previous boot) or a foreign
            # device must not be claimed.
            sdev=$(sed -n 's/^DEV=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
            sboot=$(sed -n 's/^BOOT=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
            if [[ "$sdev" =~ ^/dev/zram[0-9]+$ && -n "$sboot" && "$sboot" == "$(_abox_boot_id)" ]] && printf '%s\n' "$active_devs" | grep -qxF "$sdev"; then
                exit 0
            fi
            # Audit 20261203 ZRAM-01: a zram swap is active but it is
            # not our recorded device for this boot (foreign /
            # distro-managed, or a stale record). The old code fell
            # through and allocated a SECOND device alongside it,
            # installing a second manager for the next boot. Refuse
            # instead: never allocate next to a swap we do not own.
            echo "abox-zram: a zram swap is already active but is not A-Box's recorded device for this boot; refusing to allocate a second device" >&2
            exit 1
        fi
        modprobe zram 2>/dev/null || true
        [[ -e /sys/class/zram-control ]] || exit 1
        dev=''
        actual_algo="$ALGO"
        if command -v zramctl >/dev/null 2>&1; then
            dev=$(zramctl --find --size "${SIZE_MB}M" --algorithm "$ALGO" 2>/dev/null) || dev=''
            if [[ -n "$dev" ]]; then
                # L-05: verify the algorithm the kernel actually
                # applied (same readback as the hot_add branch):
                # never record the request as fact unverified.
                _zctl_algo=$(sed -n 's/.*\[\([^]]*\)\].*/\1/p' "/sys/block/${dev#/dev/}/comp_algorithm" 2>/dev/null | head -1)
                if [[ -z "$_zctl_algo" ]]; then
                    _zctl_algo=$(tr -d '[:space:]' < "/sys/block/${dev#/dev/}/comp_algorithm" 2>/dev/null || true)
                fi
                if [[ "$_zctl_algo" != "$ALGO" ]]; then _reset_dev "$dev"; exit 1; fi
                actual_algo="$_zctl_algo"
            fi
        fi
        if [[ -z "$dev" ]]; then
            id=$(cat /sys/class/zram-control/hot_add 2>/dev/null) || exit 1
            [[ "$id" =~ ^[0-9]+$ ]] || exit 1
            dev="/dev/zram${id}"
            echo "$ALGO" > "/sys/block/zram${id}/comp_algorithm" 2>/dev/null || { _reset_dev "$dev"; exit 1; }
            # Read back what the kernel actually runs: the file marks
            # the current algorithm in brackets ([zstd] lzo), or holds
            # it plain. A mismatch means the requested algorithm is not
            # in effect — fail instead of reporting the request as fact.
            actual_algo=$(sed -n 's/.*\[\([^]]*\)\].*/\1/p' "/sys/block/zram${id}/comp_algorithm" 2>/dev/null | head -1)
            if [[ -z "$actual_algo" ]]; then
                actual_algo=$(tr -d '[:space:]' < "/sys/block/zram${id}/comp_algorithm" 2>/dev/null || true)
            fi
            if [[ "$actual_algo" != "$ALGO" ]]; then _reset_dev "$dev"; exit 1; fi
            echo "${SIZE_MB}M" > "/sys/block/zram${id}/disksize" || { _reset_dev "$dev"; exit 1; }
        fi
        mkswap "$dev" >/dev/null 2>&1 || { _reset_dev "$dev"; exit 1; }
        swapon -p 100 "$dev" || { swapoff "$dev" 2>/dev/null || true; _reset_dev "$dev"; exit 1; }
        # G8-11: never record a device with an unprovable boot id. A
        # state file with an empty BOOT can never be stopped (stop
        # refuses it), so a boot-id read failure at start would strand
        # a live swap with no stop tool. Bring the device back down
        # instead of writing the record. R-N23: the id is read ONCE
        # and reused -- a second, independent read could fail while
        # the first succeeded, leaving _boot_id empty and the state
        # file with an unprovable BOOT=.
        _boot_id=$(_abox_boot_id) || {
            swapoff "$dev" 2>/dev/null || true
            _reset_dev "$dev"
            echo "abox-zram: cannot read boot id; not recording an unprovable device" >&2
            exit 1
        }
        # Record which device this helper activated, bound to this
        # boot: stop only ever swaps off our own device, never a
        # foreign zram swap (distro zram-generator / zram-tools setups
        # share the box, and device numbers are reused across reboots).
        printf 'DEV=%s\nBOOT=%s\nALGO=%s\n' "$dev" "$_boot_id" "$actual_algo" > /etc/ddr/zram.state 2>/dev/null || {
            # The swap is up but its record is not: only report plain
            # failure once the device is really down. If cleanup cannot
            # bring it down, exit 2 so the caller keeps the helper and
            # config instead of deleting the only stop tool.
            swapoff "$dev" 2>/dev/null || true
            _reset_dev "$dev"
            active_now=$(zram_active_devs) || active_now="$dev"
            if printf '%s\n' "$active_now" | grep -qxF "$dev"; then
                echo "abox-zram: failed to record and failed to stop $dev; leaving helper and config for manual recovery" >&2
                exit 2
            fi
            exit 1
        }
        ;;
    stop)
        if [[ -f /etc/ddr/zram.state ]]; then
            sdev=$(sed -n 's/^DEV=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
            sboot=$(sed -n 's/^BOOT=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
            if [[ "$sdev" =~ ^/dev/zram[0-9]+$ && -n "$sboot" && "$sboot" == "$(_abox_boot_id)" ]]; then
                # R49-M2a: only swapoff when the device is actually
                # active. After a swapoff-success/reset-failure partial
                # stop, an unconditional swapoff dies on the already-off
                # device before the reset is ever retried. On a read
                # failure assume active (06g-M3 idiom): skipping swapoff
                # for an active device would leave it swapped on.
                _active_now=$(zram_active_devs 2>/dev/null) || _active_now="$sdev"
                if printf '%s\n' "$_active_now" | grep -qxF "$sdev"; then
                    swapoff "$sdev" 2>/dev/null || exit 1
                fi
                # 06h1-M1: a failed reset must fail the stop: the
                # device stays sized and the state file must be kept
                # (teardown deletes helper/config, and the state is
                # the only stop proof). Only when no reset mechanism
                # exists at all is the missing reset not a failure.
                if command -v zramctl >/dev/null 2>&1; then
                    zramctl --reset "$sdev" >/dev/null 2>&1 || exit 1
                elif [[ -e "/sys/block/${sdev#/dev/}/reset" ]]; then
                    echo 1 > "/sys/block/${sdev#/dev/}/reset" 2>/dev/null || exit 1
                fi
                rm -f /etc/ddr/zram.state
            else
                echo "abox-zram: stale or unproven device record in /etc/ddr/zram.state (boot mismatch, missing boot id, or malformed device); refusing to stop, state kept for inspection" >&2
                exit 1
            fi
        else
            # No state file: refuse to stop. The recorded device is the
            # only proof a zram swap is ours; stopping every active zram
            # swap here could kill distro/user swaps. Legacy installs
            # without state must be stopped by hand.
            echo "abox-zram: no /etc/ddr/zram.state; refusing to stop zram swaps not proven to be A-Box's" >&2
            exit 1
        fi
        ;;
    status)
        zram_active_devs
        ;;
    *) echo "usage: abox-zram start|stop|status" >&2; exit 2 ;;
esac
EOF_ZRAM_HELPER
}
# Stop the zram swap and remove its persistence (unit/init script,
# helper, config). Best-effort; used by the toolbox remover, the
# virgin reset and the full uninstaller.
abox_zram_teardown() {
    local stop_rc=0 persist_rc=0
    if [[ -x /usr/local/sbin/abox-zram ]]; then /usr/local/sbin/abox-zram stop >/dev/null 2>&1 || stop_rc=1;
    elif [[ -f /etc/ddr/zram.state ]]; then
        # No helper to stop with, but a state record claims a device
        # may still be active: deleting the record would strand it
        # with no stop tool left. This is a stop failure, not success.
        stop_rc=1
    fi
    local _init=''
    _init=$(effective_init_system)
    if [[ "$_init" == 'systemd' ]]; then
        local _zram_present=0 _zram_load='' _zram_p
        # R21 F-RESET-ZRAM: skip only proven absence; masks and boot-link remnants count.
        for _zram_p in /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system/abox-zram.service \
            /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system/*.{wants,requires,upholds}/abox-zram.service; do
            if [[ -e "$_zram_p" || -L "$_zram_p" ]]; then
                _zram_present=1
                break
            fi
        done
        if (( _zram_present == 0 )); then
            # Probe errors do not establish absence: use normal cleanup.
            if ! _zram_load=$(systemctl show -p LoadState --value abox-zram.service 2>/dev/null) ||
                [[ "$_zram_load" != 'not-found' ]]; then
                _zram_present=1
            fi
        fi
        if (( _zram_present != 0 )); then
            # H-13 (systemd same-type): `systemctl disable` on a unit
            # with no unit file exits 1 ("Unit file ... does not
            # exist"), the same spurious-failure class as the OpenRC
            # `del` above. Do not let its rc decide the outcome:
            # remove the unit file and any enablement symlinks, then
            # decide by what remains.
            systemctl disable abox-zram.service >/dev/null 2>&1 || true
            # 06h1-M2: delete and re-verify across the same five roots
            # the probe above covers: a unit (or enablement link) left
            # under /run or /usr/lib would otherwise survive with
            # persist_rc == 0 and execute the deleted helper on next boot.
            rm -f /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system/abox-zram.service /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system/*.{wants,requires,upholds}/abox-zram.service 2>/dev/null || persist_rc=1
            for _zram_p in /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system/abox-zram.service /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system/*.{wants,requires,upholds}/abox-zram.service; do
                if [[ -e "$_zram_p" || -L "$_zram_p" ]]; then
                    persist_rc=1
                    break
                fi
            done
            systemctl daemon-reload >/dev/null 2>&1 || persist_rc=1
        fi
    elif [[ "$_init" == 'openrc' ]]; then
        # R21 F-RESET-ZRAM: a missing script is harmless only without runlevel remnants.
        if [[ -e /etc/init.d/abox-zram || -L /etc/init.d/abox-zram ]]; then
            if [[ -L /etc/runlevels/default/abox-zram ]]; then
                rc-update del abox-zram default >/dev/null 2>&1 || persist_rc=1
            fi
            rm -f /etc/init.d/abox-zram 2>/dev/null || persist_rc=1
        fi
        local _zram_link
        for _zram_link in /etc/runlevels/*/abox-zram; do
            if [[ -e "$_zram_link" || -L "$_zram_link" ]]; then
                rm -f -- "$_zram_link" 2>/dev/null || persist_rc=1
            fi
        done
        for _zram_link in /etc/runlevels/*/abox-zram; do
            if [[ -e "$_zram_link" || -L "$_zram_link" ]]; then
                persist_rc=1
                break
            fi
        done
    fi
    # R5C13-04: a persistence failure must not be swallowed while
    # the helper is deleted (that orphans a still-enabled boot unit).
    if (( persist_rc != 0 )); then
        msg "${YELLOW}[!] $(tr_msg abox_zram_teardown_persist_remove_failed)${NC}" >&2
        return 1
    fi
    if (( stop_rc == 0 )); then
        local _rm_rc=0 _left=0 _p
        rm -f /usr/local/sbin/abox-zram /etc/ddr/zram.conf /etc/ddr/zram.state 2>/dev/null || _rm_rc=$?
        for _p in /usr/local/sbin/abox-zram /etc/ddr/zram.conf /etc/ddr/zram.state; do
            if [[ -e "$_p" || -L "$_p" ]]; then
                msg "${YELLOW}[!] $(tprintf abox_zram_teardown_path_remains "${_p}")${NC}" >&2
                _left=1
            fi
        done
        if (( _rm_rc != 0 || _left != 0 )); then
            if (( _left == 0 )); then
                msg "${YELLOW}[!] $(tr_msg abox_zram_teardown_helper_remove_failed)${NC}" >&2
            fi
            return 1
        fi
        return 0
    fi
    # R1-13-F4: stop failed but persistence is gone. If no zram
    # device is actually active, the failure is a stale record
    # (previous boot), not a stranded swap: clean up instead of
    # pinning the helper/config forever. If a device IS active,
    # keep the helper so it can still be stopped.
    local _any_active=0
    if [[ -r /proc/swaps ]]; then
        # R14-F13-04: distinguish grep rc 1 (confirmed no active
        # device) from any other failure (query error): an error must
        # fail closed like the unreadable-/proc/swaps branch above,
        # never drop into the stale-cleanup branch.
        local _grep_rc=0
        grep -qE '^/dev/zram[0-9]+[[:space:]]' /proc/swaps 2>/dev/null; _grep_rc=$?
        case "$_grep_rc" in
            0) _any_active=1 ;;
            1) : ;; # confirmed stopped: stale cleanup may proceed
            *) _any_active=1 ;; # query error: keep helper/config
        esac
    else
        # Cannot verify: fail closed, keep helper/config.
        _any_active=1
    fi
    if (( _any_active == 0 )); then
        # R49-M2b: a swap-inactive record is not necessarily stale. A
        # stop that failed at the reset leaves the device swapped off
        # but unreset, and the state file belongs to THIS boot: deleting
        # the helper/config/state then strands the device with no stop
        # tool. Only a record from another boot (or no record at all)
        # is stale enough to clean up. An unreadable boot id cannot
        # prove staleness either, so keep the files then too.
        local _sboot='' _cur_boot=''
        _sboot=$(sed -n 's/^BOOT=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
        _cur_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
        if [[ -n "$_sboot" && ( -z "$_cur_boot" || "$_sboot" == "$_cur_boot" ) ]]; then
            msg "${YELLOW}[!] $(tr_msg abox_zram_teardown_stop_failed)${NC}" >&2
            return 1
        fi
        local _rm_rc=0 _left=0 _p
        rm -f /usr/local/sbin/abox-zram /etc/ddr/zram.conf /etc/ddr/zram.state 2>/dev/null || _rm_rc=$?
        for _p in /usr/local/sbin/abox-zram /etc/ddr/zram.conf /etc/ddr/zram.state; do
            if [[ -e "$_p" || -L "$_p" ]]; then
                msg "${YELLOW}[!] $(tprintf abox_zram_teardown_path_remains "${_p}")${NC}" >&2
                _left=1
            fi
        done
        if (( _rm_rc != 0 || _left != 0 )); then
            if (( _left == 0 )); then
                msg "${YELLOW}[!] $(tr_msg abox_zram_teardown_helper_remove_failed)${NC}" >&2
            fi
            return 1
        fi
        msg "${YELLOW}[!] $(tr_msg abox_zram_teardown_stale_stopped)${NC}" >&2
        return 0
    fi
    msg "${YELLOW}[!] $(tr_msg abox_zram_teardown_stop_failed)${NC}" >&2
    return 1
}


setup_zram_swap() {
    clear
    msg "${CYAN}======================================================================${NC}"
    msg "${BOLD}${GREEN}$(tr_msg setup_zram_swap_title)${NC}"
    msg "${CYAN}======================================================================${NC}"
    local _swapon_out _zram_already=0 _active_dev='' algo='' size_mb=512 _zram_state_dev='' _zram_state_boot='' _zram_cur_boot=''
    if ! _swapon_out=$(swapon --show=NAME --noheadings 2>/dev/null); then
        # BusyBox/Alpine swapon lacks --show: fall back to /proc/swaps.
        if [[ -r /proc/swaps ]]; then
            _swapon_out=$(awk 'NR>1{print $1}' /proc/swaps 2>/dev/null || true)
        else
            msg "${RED}$(tr_msg setup_zram_swap_status_query_fail)${NC}"
            pause_return
            return 0
        fi
    fi
    # G8-12 (A): an already-running device is not proof that autostart
    # persistence is in place: the unit or its enablement may be
    # missing or broken. Do not return here; record the fact and fall
    # through to the shared persistence phase below (device creation
    # is skipped, the running device is never disturbed).
    if printf '%s\n' "$_swapon_out" | grep -qE '^/dev/zram[0-9]+$'; then
        _active_dev=$(printf '%s\n' "$_swapon_out" | grep -m1 -E '^/dev/zram[0-9]+$' || true)
        # Audit 20261203 ZRAM-01: only OUR recorded device from this
        # boot enters the persistence-repair branch. A foreign
        # (distro-managed) device, or a stale record from a previous
        # boot, must not be adopted: installing the unit+helper+config
        # for it would make the helper allocate a second device at
        # the next boot. Refuse instead, with the device named, and
        # install nothing.
        _zram_state_dev=$(sed -n 's/^DEV=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
        _zram_state_boot=$(sed -n 's/^BOOT=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
        _zram_cur_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
        # Audit 20261203 ZRAM-01 (re-review): _active_dev is only the
        # FIRST zram device, so a foreign device sorting first made
        # the repair branch refuse even when OUR device was also
        # active. Check MEMBERSHIP instead: our recorded device
        # present anywhere in the swapon listing, for this boot.
        # _active_dev is kept for the refusal message below.
        if [[ -n "$_zram_state_dev" && -n "$_zram_state_boot" && -n "$_zram_cur_boot" && "$_zram_state_boot" == "$_zram_cur_boot" ]] && printf '%s\n' "$_swapon_out" | grep -qFx -- "$_zram_state_dev"; then
            _zram_already=1
            msg "${YELLOW}$(tr_msg setup_zram_swap_already_running)${NC}"
        else
            msg "${RED}[!] A zram swap is already active ($_active_dev) but it is not A-Box's recorded device for this boot (distro-managed or stale record). A-Box will not install a second zram manager alongside it; stop the foreign device first, then retry.${NC}"
            pause_return
            return 0
        fi
    fi
    if (( _zram_already == 0 )); then
    modprobe zram 2>/dev/null || true
    if [[ ! -e /sys/class/zram-control ]]; then
        msg "${RED}$(tr_msg setup_zram_swap_no_kernel_support)${NC}"
        pause_return
        return 0
    fi
    local supported='' cand='' _probe_id='' _probe_dev=''
    if [[ -r /sys/block/zram0/comp_algorithm ]]; then
        supported=$(tr -d '[]' < /sys/block/zram0/comp_algorithm)
        for cand in zstd lz4 lzo-rle lzo; do
            if [[ " $supported " == *" $cand "* ]]; then algo="$cand"; break; fi
        done
    fi
    if [[ -z "$algo" ]]; then
        # L-05: no pre-built zram0 (module loaded with num_devices=0
        # or zram0 hot-removed): probe the algorithm list on a freshly
        # hot-added device instead of blindly falling back to lz4,
        # which may not exist on a slim cloud kernel.
        _probe_id=$(cat /sys/class/zram-control/hot_add 2>/dev/null || true)
        if [[ "$_probe_id" =~ ^[0-9]+$ ]]; then
            _probe_dev="/dev/zram${_probe_id}"
            if [[ -r "/sys/block/zram${_probe_id}/comp_algorithm" ]]; then
                supported=$(tr -d '[]' < "/sys/block/zram${_probe_id}/comp_algorithm")
                for cand in zstd lz4 lzo-rle lzo; do
                    if [[ " $supported " == *" $cand "* ]]; then algo="$cand"; break; fi
                done
            fi
            # Release the probe device: reset it, then hot-remove it
            # when the kernel offers that attribute, so setup leaves
            # no claimed device behind.
            if command -v zramctl >/dev/null 2>&1; then
                zramctl --reset "$_probe_dev" >/dev/null 2>&1 || true
            elif [[ -e "/sys/block/zram${_probe_id}/reset" ]]; then
                echo 1 > "/sys/block/zram${_probe_id}/reset" 2>/dev/null || true
            fi
            if [[ -e /sys/class/zram-control/hot_remove ]]; then
                echo "$_probe_id" > /sys/class/zram-control/hot_remove 2>/dev/null || true
            fi
        fi
    fi
    [[ -n "$algo" ]] || algo='lz4'
    local mem_kb=0
    mem_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0)
    [[ "$mem_kb" =~ ^[0-9]+$ ]] || mem_kb=0
    size_mb=$(( mem_kb / 1024 / 2 ))
    (( size_mb < 256 )) && size_mb=256
    (( size_mb > 2048 )) && size_mb=2048
    # R49-M1: the config is overwritten below, then the helper write
    # may fail. Save the pre-existing config first so a failed
    # re-install restores it instead of deleting it (the old helper
    # and boot unit survive, and would fall back to defaults).
    local _zram_conf_bak=''
    if [[ -f /etc/ddr/zram.conf && ! -L /etc/ddr/zram.conf ]]; then
        _zram_conf_bak=$(mktemp /tmp/A-Box-zram-conf.XXXXXX) || _zram_conf_bak=''
        [[ -n "$_zram_conf_bak" ]] && cp -a /etc/ddr/zram.conf "$_zram_conf_bak" 2>/dev/null || _zram_conf_bak=''
        # Audit 20261203 ZRAM-03 (a): a live config with no backup
        # must not be overwritten. Abort BEFORE the write instead of
        # destroying the only copy and hoping the helper write
        # succeeds (the old code overwrote, then deleted the new
        # config too on helper-write failure).
        if [[ -z "$_zram_conf_bak" ]]; then
            msg "${RED}[!] Could not back up the existing zram config; not overwriting it. Check /tmp is writable and retry.${NC}"
            pause_return
            return 0
        fi
    fi
    if ! write_file_atomically_from_stdin /etc/ddr/zram.conf 600 <<EOF_ZRAM_CONF
SIZE_MB=${size_mb}
ALGO=${algo}
EOF_ZRAM_CONF
    then
        [[ -n "$_zram_conf_bak" ]] && rm -f "$_zram_conf_bak"
        msg "${RED}$(tr_msg setup_zram_swap_config_write_fail)${NC}"
        pause_return
        return 0
    fi
    if ! abox_zram_write_helper; then
        if [[ -n "$_zram_conf_bak" ]]; then
            # Audit 20261203 ZRAM-03 (b): a failed restore must not
            # destroy both sides. Restore the previous config when
            # possible; if the restore itself fails, keep BOTH the
            # (new) config and the backup for manual recovery. The
            # config is never deleted here either (same R10C13-02
            # rule as the start-failure path below: a retry
            # overwrites; a first-time failure leaves inert files).
            # Audit 20261203 ZRAM-03 (re-review): `cp -a` truncates
            # the destination BEFORE copying, so a mid-copy failure
            # left the live config partial -- only the backup
            # survived, not "both" as the comment above claimed.
            # Copy to a temp file in /etc/ddr first, then atomic
            # `mv` over the live config; on any failure remove only
            # the temp and keep the backup + the untouched live config.
            local _zram_conf_tmp=''
            _zram_conf_tmp=$(mktemp /etc/ddr/.zram.conf.XXXXXX 2>/dev/null) || _zram_conf_tmp=''
            if [[ -n "$_zram_conf_tmp" ]] && cp -a "$_zram_conf_bak" "$_zram_conf_tmp" 2>/dev/null && mv -f -- "$_zram_conf_tmp" /etc/ddr/zram.conf 2>/dev/null; then
                rm -f "$_zram_conf_bak"
            else
                [[ -n "$_zram_conf_tmp" ]] && rm -f -- "$_zram_conf_tmp"
                msg "${RED}[!] Could not restore the previous zram config; the backup is kept at ${_zram_conf_bak} for manual recovery.${NC}"
            fi
        fi
        msg "${RED}$(tr_msg setup_zram_swap_helper_write_fail)${NC}"
        pause_return
        return 0
    fi
    [[ -n "$_zram_conf_bak" ]] && rm -f "$_zram_conf_bak"
    local _zram_start_rc=0
    /usr/local/sbin/abox-zram start || _zram_start_rc=$?
    if (( _zram_start_rc != 0 )); then
        # Helper exit 2 means cleanup failed and the swap may still be
        # active: keep the helper and config so it can still be stopped.
        # (Plain 1 means failed with the device confirmed down.)
        if (( _zram_start_rc == 2 )); then
            msg "${RED}$(tr_msg setup_zram_swap_enable_cleanup_fail)${NC}"
        else
            # R10C13-02: do not delete helper/config on failure:
            # a pre-existing boot unit points at the helper, and
            # deleting it would orphan that unit. Keep them (a
            # retry overwrites; a first-time failure leaves inert files).
            msg "${RED}$(tr_msg setup_zram_swap_enable_fail)${NC}"
        fi
        pause_return
        return 0
    fi
    else
        # G8-12 (A): the device is already running, so there is nothing
        # to create -- but the helper and config the boot unit depends
        # on may still be missing. Ensure both exist (never overwriting
        # a present config) and derive the summary figures from the
        # running device, then fall through to the shared persistence
        # phase below.
        local _active_num='' _disksize='' _size_known=0 _conf_size='' _conf_algo=''
        local _state_dev='' _state_boot='' _state_algo='' _cur_boot=''
        _active_num=${_active_dev#/dev/zram}
        # R-N33: prefer the ACTIVE device's sysfs algorithm. The state
        # record is only a fallback when it names this same device in
        # this same boot; a stale record (old boot/device) must never
        # seed the new config with the wrong algorithm.
        if [[ "$_active_num" =~ ^[0-9]+$ && -r "/sys/block/zram${_active_num}/comp_algorithm" ]]; then
            algo=$(sed -n 's/.*\[\([^]]*\)\].*/\1/p' "/sys/block/zram${_active_num}/comp_algorithm" 2>/dev/null | head -1)
            if [[ -z "$algo" ]]; then
                algo=$(tr -d '[:space:]' < "/sys/block/zram${_active_num}/comp_algorithm" 2>/dev/null || true)
            fi
        fi
        if [[ -z "$algo" ]]; then
            _state_dev=$(sed -n 's/^DEV=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
            _state_boot=$(sed -n 's/^BOOT=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
            _state_algo=$(sed -n 's/^ALGO=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
            # H-7/2: read the boot id inline. _abox_boot_id exists only
            # inside the EOF_ZRAM_HELPER heredoc (the standalone
            # abox-zram helper); MAIN never sources it, so calling it
            # here always failed silent (rc 127 swallowed by || true)
            # and the state-record fallback never fired. The -n guard
            # below keeps G8-11's intent (an empty read must not match).
            _cur_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
            if [[ "$_state_dev" == "$_active_dev" && -n "$_state_boot" && -n "$_cur_boot" && "$_state_boot" == "$_cur_boot" ]]; then
                algo="$_state_algo"
            fi
        fi
        if [[ "$_active_num" =~ ^[0-9]+$ && -r "/sys/block/zram${_active_num}/disksize" ]]; then
            _disksize=$(tr -d '[:space:]' < "/sys/block/zram${_active_num}/disksize" 2>/dev/null || true)
            if [[ "$_disksize" =~ ^[0-9]+$ ]]; then
                size_mb=$(( _disksize / 1024 / 1024 ))
                (( size_mb < 1 )) && size_mb=1
                _size_known=1
            fi
        fi
        if (( _size_known == 0 )) || [[ -z "$algo" ]]; then
            _conf_size=$(grep -E '^SIZE_MB=[0-9]+$' /etc/ddr/zram.conf 2>/dev/null | tail -1 | cut -d= -f2)
            _conf_algo=$(grep -E '^ALGO=(zstd|lz4|lzo-rle|lzo)$' /etc/ddr/zram.conf 2>/dev/null | tail -1 | cut -d= -f2)
            if (( _size_known == 0 )) && [[ -n "$_conf_size" ]]; then size_mb="$_conf_size"; fi
            if [[ -z "$algo" ]] && [[ -n "$_conf_algo" ]]; then algo="$_conf_algo"; fi
        fi
        [[ -n "$algo" ]] || algo='zstd'
        if [[ ! -f /etc/ddr/zram.conf ]]; then
            if ! write_file_atomically_from_stdin /etc/ddr/zram.conf 600 <<EOF_ZRAM_CONF
SIZE_MB=${size_mb}
ALGO=${algo}
EOF_ZRAM_CONF
            then
                msg "${RED}$(tr_msg setup_zram_swap_config_write_fail)${NC}"
                pause_return
                return 0
            fi
        fi
        if [[ -d /usr/local/sbin/abox-zram ]]; then
            # R-N32: a same-name directory passes -x (searchable), so
            # the plain -x gate below would skip the helper write and
            # still report autostart enabled -- while the helper can
            # never execute. Fail loudly instead of entering the
            # persistence success path.
            msg "${RED}$(tr_msg setup_zram_swap_helper_is_dir)${NC}"
            pause_return
            return 0
        fi
        if [[ ! -f /usr/local/sbin/abox-zram || ! -x /usr/local/sbin/abox-zram ]]; then
            if ! abox_zram_write_helper; then
                msg "${RED}$(tr_msg setup_zram_swap_helper_write_fail)${NC}"
                pause_return
                return 0
            fi
        fi
    fi
    local init=''
    init=$(effective_init_system)
    case "$init" in
        systemd)
            # 06h1-M3: a failed unit write must not be swallowed: do
            # not enable a unit that was never written, and do not
            # print the success summary (same shape as the config /
            # helper write-failure paths above).
            if ! write_file_atomically_from_stdin /etc/systemd/system/abox-zram.service 644 <<'EOF_ZRAM_UNIT'
[Unit]
Description=A-Box zram compressed swap
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/abox-zram start
ExecStop=/usr/local/sbin/abox-zram stop

[Install]
WantedBy=multi-user.target
EOF_ZRAM_UNIT
            then
                msg "${RED}$(tr_msg setup_zram_swap_unit_write_fail)${NC}"
                # R49-M3: the device was just started by this run;
                # without persistence a re-run hits the "already
                # running" early return and can never write the unit.
                # Roll it back so a retry starts clean. The helper
                # stops only our recorded device from this boot.
                # (G8-12: only when this run started the device; an
                # already-running device predates this run and is
                # never stopped here.)
                if (( _zram_already == 0 )) && ! /usr/local/sbin/abox-zram stop >/dev/null 2>&1; then
                    msg "${YELLOW}[!] $(tr_msg remove_zram_swap_stop_failed)${NC}" >&2
                fi
                pause_return
                return 0
            fi
            systemctl daemon-reload >/dev/null 2>&1 || true
            # G8-12 (B): an enable failure is a setup failure, not a
            # warning: the "enabled" summary below must not print. The
            # device stays up for this session (a re-run repairs
            # persistence via the already-running path), so no rollback
            # here.
            if ! systemctl enable abox-zram.service >/dev/null 2>&1; then
                msg "${YELLOW}[!] $(tr_msg setup_zram_swap_autostart_systemd_fail)${NC}"
                pause_return
                return 0
            fi
            ;;
        openrc)
            if ! write_file_atomically_from_stdin /etc/init.d/abox-zram 755 <<'EOF_ZRAM_RC'
#!/sbin/openrc-run
description="A-Box zram compressed swap"
depend() {
    need localmount
    before swap
}
start() {
    ebegin "Starting A-Box zram swap"
    /usr/local/sbin/abox-zram start
    eend $?
}
stop() {
    ebegin "Stopping A-Box zram swap"
    /usr/local/sbin/abox-zram stop
    eend $?
}
EOF_ZRAM_RC
            then
                msg "${RED}$(tr_msg setup_zram_swap_unit_write_fail)${NC}"
                # R49-M3: the device was just started by this run;
                # without persistence a re-run hits the "already
                # running" early return and can never write the unit.
                # Roll it back so a retry starts clean. The helper
                # stops only our recorded device from this boot.
                # (G8-12: only when this run started the device; an
                # already-running device predates this run and is
                # never stopped here.)
                if (( _zram_already == 0 )) && ! /usr/local/sbin/abox-zram stop >/dev/null 2>&1; then
                    msg "${YELLOW}[!] $(tr_msg remove_zram_swap_stop_failed)${NC}" >&2
                fi
                pause_return
                return 0
            fi
            # G8-12 (B): same as the systemd enable failure -- a
            # failed rc-update means persistence is unproven, so the
            # "enabled" summary below must not print. The device stays
            # up for this session; a re-run repairs persistence.
            if ! rc-update add abox-zram default >/dev/null 2>&1; then
                msg "${YELLOW}[!] $(tr_msg setup_zram_swap_autostart_openrc_fail)${NC}"
                pause_return
                return 0
            fi
            ;;
        *)
            # G8-12 (B): same shape as an enable failure -- persistence
            # is unproven, so the "enabled" summary must not print.
            msg "${YELLOW}[!] $(tr_msg setup_zram_swap_init_unknown)${NC}"
            pause_return
            return 0
            ;;
    esac
    local _actual_algo=''
    _actual_algo=$(sed -n 's/^ALGO=//p' /etc/ddr/zram.state 2>/dev/null | head -1)
    msg "${GREEN}$(tprintf setup_zram_swap_enabled_summary "${size_mb}" "${_actual_algo:-$algo}")${NC}"
    swapon --show || true
    pause_return
}

remove_zram_swap() {
    # W5-OBS-3: abox_zram_teardown returns 0 for a no-op cleanup, so
    # with no A-Box zram at all this used to print "zram 已移除" for
    # nothing removed. Probe for any A-Box zram trace first (helper,
    # state/conf, unit or enablement link, init script, or an actually
    # active zram device) and say so explicitly when there is none --
    # mirroring the disk-swap "没有 A-Box 创建的磁盘 Swap 文件。" path.
    # The teardown itself is untouched: idempotent cleanup callers
    # (uninstall, reset) still rely on its no-op success.
    local _rz_any=0 _rz_p
    for _rz_p in /usr/local/sbin/abox-zram /etc/ddr/zram.conf /etc/ddr/zram.state /etc/init.d/abox-zram; do
        [[ -e "$_rz_p" || -L "$_rz_p" ]] && _rz_any=1
    done
    for _rz_p in /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system/abox-zram.service \
        /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system/*.{wants,requires,upholds}/abox-zram.service; do
        [[ -e "$_rz_p" || -L "$_rz_p" ]] && _rz_any=1
    done
    if grep -qE '^/dev/zram[0-9]+[[:space:]]' /proc/swaps 2>/dev/null; then _rz_any=1; fi
    if (( _rz_any == 0 )); then
        msg "${YELLOW}$(tr_msg swap_menu_no_zram)${NC}"
        swapon --show || true
        pause_return
        return 0
    fi
    if abox_zram_teardown; then
        msg "${GREEN}$(tr_msg remove_zram_swap_removed)${NC}"
    else
        msg "${RED}$(tr_msg remove_zram_swap_stop_failed)${NC}"
    fi
    swapon --show || true
    pause_return
}

swap_status_show() {
    msg "${BOLD}${GREEN}$(tr_msg swap_status_show_title)${NC}"
    swapon --show || true
    if command -v zramctl >/dev/null 2>&1; then zramctl || true; fi
    free -m | grep -iE '^(Mem|Swap|内存|交换)' || free -m || true
    pause_return
}

swap_menu() {
    local choice=''
    while true; do
        clear
        msg "${CYAN}======================================================================${NC}"
        msg "${BOLD}${GREEN}$(tr_msg swap_menu_title)${NC}"
        msg "${CYAN}======================================================================${NC}"
        msg " ${CYAN}1.${NC}  $(tr_msg swap_opt_1)"
        msg " ${CYAN}2.${NC}  $(tr_msg swap_opt_2)"
        msg " ${CYAN}3.${NC}  $(tr_msg swap_opt_3)"
        msg " ${CYAN}4.${NC}  $(tr_msg swap_opt_4)"
        msg " ${CYAN}5.${NC}  $(tr_msg swap_opt_5)"
        msg " ${CYAN}0.${NC}  $(tr_msg swap_opt_0)"
        read -r -p "$(tr_msg swap_select_0_5)" choice || return 0
        choice=$(normalize_fa_ar_digits "$choice")
        case "$choice" in
            1) setup_zram_swap ;;
            2) setup_swap_2g ;;
            3) swap_status_show ;;
            4) remove_zram_swap ;;
            5)
                if [[ -f "$ABOX_DIR/.swapfile.managed" ]]; then
                    if remove_abox_swap; then msg "${GREEN}$(tr_msg swap_menu_disk_removed)${NC}"; else msg "${RED}$(tr_msg swap_menu_remove_failed)${NC}"; fi
                else
                    msg "${YELLOW}$(tr_msg swap_menu_no_disk_swap)${NC}"
                fi
                pause_return
                ;;
            0) return 0 ;;
            *) msg "${RED}$(tr_msg invalid_input)${NC}"; sleep 1 ;;
        esac
    done
}


# BUG-28: hoisted from remove_abox_swap(). $1 = fstab backup path.
__abox_restore_fstab_from_swap_backup() {
    local backup="$1"
    if cp -a "$backup" /etc/fstab; then
        return 0
    fi
    msg "${RED}[!] $(tprintf __abox_restore_fstab_from_swap_backup_failed "${backup}")${NC}" >&2
    return 1
}
remove_abox_swap() {
    [[ -f "$ABOX_DIR/.swapfile.managed" && ! -L "$ABOX_DIR/.swapfile.managed" ]] || return 0
    grep -Fxq 'A-Box managed swap v1' "$ABOX_DIR/.swapfile.managed" 2>/dev/null || return 1
    fstab_path_is_safe || return 1
    local tmp backup swap_active=0 swap_state=1
    # R48-L2: _orig_mode must stay local (see rollback_abox_new_swap).
    local _orig_mode=''
    if [[ -f /swapfile && ! -L /swapfile ]]; then
        swapfile_active_state
        swap_state=$?
        case "$swap_state" in
            0) swap_active=1 ;;
            1) ;;
            *) return 1 ;;
        esac
    fi
    tmp=$(mktemp /etc/.fstab.A-Box-remove.XXXXXX) || return 1
    backup=$(mktemp /etc/.fstab.A-Box-backup.XXXXXX) || { rm -f "$tmp"; return 1; }
    cp -a /etc/fstab "$backup" || { rm -f "$tmp" "$backup"; return 1; }
    awk '
      $0 == "# A-Box swap BEGIN" {
        if (skip) { print "A-Box swap: nested BEGIN" > "/dev/stderr"; exit 2 }
        skip=1; begin_seen=1; next
      }
      $0 == "# A-Box swap END" {
        if (!skip) { print "A-Box swap: END without BEGIN" > "/dev/stderr"; exit 2 }
        skip=0; end_seen=1; next
      }
      skip {next}
      {print}
      END {
        if (skip || (begin_seen && !end_seen) || (!begin_seen && end_seen)) {
          print "A-Box swap: unbalanced BEGIN/END markers; refusing to rewrite /etc/fstab" > "/dev/stderr"
          exit 2
        }
      }
    ' /etc/fstab > "$tmp" || { rm -f "$tmp" "$backup"; return 1; }
    # R49-M4: the awk above strips only the managed block; a /swapfile
    # entry outside it (foreign line, or markers removed by hand)
    # survives the rewrite. Deleting /swapfile then leaves a live
    # fstab reference to a missing file. Refuse while the file still
    # exists; when it is already gone, proceed (retry path: clean the
    # residual marker only).
    if grep -qE '^[[:space:]]*/swapfile[[:space:]]+[^[:space:]]+[[:space:]]+swap([[:space:]]|$)' "$tmp" 2>/dev/null && [[ -f /swapfile && ! -L /swapfile ]]; then
        msg "${RED}[!] /etc/fstab still contains a /swapfile swap entry outside the A-Box managed block; refusing to delete /swapfile. Remove the foreign entry first, then retry.${NC}" >&2
        rm -f "$tmp" "$backup"
        return 1
    fi
    # R6C13-01: preserve the original fstab mode
    # explicitly. BusyBox chmod lacks --reference;
    # falling back to 644 would loosen a 0600 fstab
    # holding CIFS credentials. Abort if unpreservable.
    _orig_mode=$(stat -c %a /etc/fstab 2>/dev/null) || { rm -f "$tmp";
        rm -f "$backup"; return 1
    }
    chmod "$_orig_mode" "$tmp" || { rm -f "$tmp";
        rm -f "$backup"; return 1
    }
    _abox_chown_like "$tmp" /etc/fstab 2>/dev/null || true
    mv -f "$tmp" /etc/fstab || { rm -f "$tmp" "$backup"; return 1; }


    if (( swap_active == 1 )); then
        if ! swapoff /swapfile; then
            __abox_restore_fstab_from_swap_backup "$backup" || return 1
            rm -f "$backup" || true
            return 1
        fi
    fi
    if [[ -f /swapfile && ! -L /swapfile ]]; then
        if ! rm -f /swapfile; then
            # R1-13-F2: a failed restore must not be swallowed
            # with the backup deleted and fstab claimed restored.
            if ! __abox_restore_fstab_from_swap_backup "$backup"; then
                msg "${RED}[!] $(tprintf remove_abox_swap_delete_and_restore_failed "${backup}")${NC}" >&2
                return 1
            fi
            if (( swap_active == 1 )); then
                # The swap was active before we turned it off: bring it
                # back, or the failed removal leaves it inactive.
                swapon /swapfile 2>/dev/null || msg "${RED}[!] $(tr_msg remove_abox_swap_delete_and_reactivate_failed)${NC}" >&2
            fi
            msg "${YELLOW}[!] $(tr_msg remove_abox_swap_delete_failed_kept)${NC}" >&2
            rm -f "$backup" || true
            return 1
        fi
    fi
    if ! rm -f "$ABOX_DIR/.swapfile.managed"; then
        # Do NOT restore the old fstab here: /swapfile is already deleted
        # and the managed block is already stripped, so restoring would
        # resurrect a reference to a deleted file. Keep the marker so a
        # later uninstall can finish the cleanup, and say so loudly.
        msg "${YELLOW}[!] $(tr_msg remove_abox_swap_marker_remove_failed)${NC}" >&2
        rm -f "$backup" || true
        return 1
    fi
    rm -f "$backup" || return 1
}

redact_secrets_stream() {
    # Return contract (D2): 0 = redacted output written; 2 = the whole
    # document was suppressed (python3 unavailable: unconditional
    # whole-document suppression, fixed OMITTED notice only);
    # any other non-zero value = redaction error, output unusable.
    if command -v python3 >/dev/null 2>&1; then
        python3 -I - 3<&0 <<'PY_REDACT'
import json
import os
import re
import sys

text = os.fdopen(3, "r", encoding="utf-8", errors="replace").read()
secret = re.compile(
    r"(?:^|[_-])(uuid|private.?key|public.?key|short.?ids?|fingerprint|password|passwd|pass|pre[_-]?shared[_-]?key|token|secret|api.?key|authorization|cookie|ss_pass|hy2_pass|hy2_obfs|key|username|user)(?:$|[_-])",
    re.I,
)
link = re.compile(r"(?i)\b(?:vless|hysteria2|hy2|ss|trojan|tuic|anytls|socks5|vmess)://\S+")
pem_span = re.compile(r"-----BEGIN [^-]*KEY-----.*?-----END [^-]*KEY-----", re.S)
url_userinfo = re.compile(r"(?i)(\b(?:https?|ftp)://)[^\s/@]+@")
# R12B-N1: a JSONC comment gap (whitespace plus /* */ or // comments) that
# may sit between a sensitive key and its separator, or between the
# separator and its value. Shared by the two key heads below, by both
# key->value regexes, and by the authorization/cookie prefix groups; a
# comment in the gap is KEPT (it sits inside group 1 of the substitution).
# Noncapturing throughout, so group numbering of the replacements is
# unchanged. \Z (not $) marks the real end of string for a // comment.
_COMMENT_GAP = (
    r"(?:[ \t\r\n]|/\*(?:[^*]|\*+[^*/])*\*+/|//[^\n]*(?:\n|\Z))*"
)

# R12B-C3: stop-head for the tempered authorization value below: the
# assignments the downstream passes actually redact (the inline key table
# plus authorization/proxy-authorization/cookie/set-cookie, whose own rules
# run after authorization). A delimiter stops the auth value only when one
# of these follows; otherwise the delimiter stays part of the redacted
# value (P6). No capturing groups, so replacement \1 stays the prefix.
_AUTH_STOP_HEAD = (
    r"""["']?\b(?:uuid|private.?key|public.?key|short.?ids?|fingerprint"""
    r"""|password|passwd|pass|pre[_-]?shared[_-]?key|token|secret|api.?key"""
    r"""|authorization|proxy-authorization|cookie|set-cookie"""
    r"""|ss_pass|hy2_pass|hy2_obfs|user|socks_user|socks_pass)\b["']?\s*[:=]"""
)

# R12B-C3: tempered authorization value. Ordinary characters are
# [^\s,;}] (the text path's charset); a delimiter (, ; }) is consumed
# only when NO sensitive assignment follows it (negative lookahead over
# an optional comment gap + the stop-head above). Fixes the JSON-path
# `Bearer abcd,token:` leak without splitting a delimiter tail that has
# no following key (P6), which the plain mirror would have exposed.
_AUTH_QUOTED_TAIL = (
    r"""(?:"(?:\\[^\r\n]|[^"\\\r\n])*(?:"|\\?(?=\r?\n|\Z))"""
    r"""|(?!(?:'(?:''|[^'\r\n])*')[ \t]*[:=])'(?:\\[^\r\n]|''|[^'\\\r\n])*(?:'|\\?(?=\r?\n|\Z)))(?![ \t]*[:=])"""
)

# R16-A (N02): repeatable quoted segment for EXTRA segments after the first one.
# Closed dq/sq, or unterminated whose FIRST content char is not `}` (a leftover JSON
# closing-quote + `}` must never be eaten as a fake segment). The guard `(?![ \t]*:)`
# (applied at each use) keeps quoted KEYs such as `"safe":` out of the value.
_AUTH_QUOTED_TAIL_REPEAT = (
    r"""(?:"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|"(?:(?:\\[^\r\n]|[^"\\\r\n}])(?:\\[^\r\n]|[^"\\\r\n])*\\?|\\)(?=\r?\n|\Z)|'(?:(?:\\[^\r\n]|[^'\\\r\n}])(?:\\[^\r\n]|[^'\\\r\n])*\\?|\\)(?=\r?\n|\Z)|"}[ \t]*(?:(?:\\[^\r\n]|[^"\\\r\n \t])(?:\\[^\r\n]|[^"\\\r\n])*\\?|\\)(?=\r?\n|\Z)|'}[ \t]*(?:(?:\\[^\r\n]|[^'\\\r\n \t])(?:\\[^\r\n]|[^'\\\r\n])*\\?|\\)(?=\r?\n|\Z))"""
)

# R16-A (N02): extra quoted segments after a value (bridge of bare chars, then one
# or more separator + quoted segment, each guarded against quoted keys). No END
# lookahead: it would drop S2 in `"S1" "S2" "safe": "v"` (guard already rejects keys).
_AUTH_EXTRA = (
    r"""(?:[^ \t\r\n,;:}"'\\]*"""
    r"""(?:[ \t]*,?[ \t]*(?!(?:"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:''|[^'\r\n])*')[ \t]*[:=])""" + _AUTH_QUOTED_TAIL_REPEAT + r"""(?![ \t]*[:=]))+)?"""
)

# R16-A (W-01): precise quoted-key head (escape-aware dq, doubled-apostrophe sq).
_QUOTED_KEY_HEAD = (
    r"""(?:"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:''|[^'\r\n])*')[ \t]*[:=]"""
)

# R16-A (W-01 b): tempered plain branch; stops before a quoted key-head too
# (not only sensitive HEADs), so `, "safe":` survives the auth rule itself.
_AUTH_PLAIN = (
    r"""(?:[^\s,;}]|[,;}](?!""" + _COMMENT_GAP + r"""(?:""" + _AUTH_STOP_HEAD
    + r"""|""" + _QUOTED_KEY_HEAD + r""")))+"""
)

_AUTH_VALUE = (
    r"(?:[^\s,;}]*[ \t]*:[ \t]+" + _AUTH_QUOTED_TAIL + _AUTH_EXTRA
    + r"|" + _AUTH_PLAIN + _AUTH_EXTRA + r")"
)

# 06h2-H01: generic (non-Bearer/Basic) scheme value. The bare
# _AUTH_VALUE above only swallows the scheme word: its plain branch
# stops at the first space, so the bare token after "Negotiate "
# survived verbatim. A generic value is scheme + whitespace + one
# credential blob (the blob keeps the tempered rules: comma-separated
# Digest params are consumed in full, a following sensitive key-head
# stops it). A lone scheme with no token still redacts (the tail is
# optional). Shared by inline_authorization and the text-path copy.
#
# Digest params (RFC 7616: username/realm/nonce/uri/response/cnonce/
# opaque are quoted-string, qop/nc/algorithm are tokens) are a closed
# name set, so the param tail names them explicitly: a following
# unrelated "key=value" field (e.g. version=2) is never swallowed,
# and a following "key: value" field is never touched at all (the
# tail requires "=").
_AUTH_DIGEST_PARAM = (
    r"(?:[ \t]*,?[ \t]*"
    r"(?:username|realm|nonce|uri|response|cnonce|opaque|qop|nc|algorithm|charset|stale|userhash)"
    r"[ \t]*=[ \t]*"
    r"(?:\"(?:\\[^\r\n]|[^\"\\\r\n])*\"|'(?:''|[^'\r\n])*'|[^\s,;}]+))+"
)

_AUTH_GENERIC_VALUE = (
    r"[^\s,;}]+(?:[ \t]+" + _AUTH_VALUE + r"(?:" + _AUTH_DIGEST_PARAM + r")?)?"
)

inline_authorization = re.compile(
    r"(?i)(\b(?:authorization|proxy-authorization)" + _COMMENT_GAP + r"[:=]" + _COMMENT_GAP + r")"
    r"(?:Bearer\s+" + _AUTH_VALUE + r"|Basic\s+" + _AUTH_VALUE + r"|" + _AUTH_GENERIC_VALUE + r")"
)
inline_cookie = re.compile(r"(?i)(\b(?:cookie|set-cookie)" + _COMMENT_GAP + r"[:=]" + _COMMENT_GAP + r")[^\r\n]+")

# R11-C (R5-1): tempered-greedy unquoted value. A plain [^\r\n}"]+ tail
# swallows a following "key: value" on the same line, so re.sub never
# re-scans the consumed key and its quoted value leaks. The unquoted
# branch now stops before a following secret key-head (after an
# optional , or ; separator), while still consuming a plain comma tail
# in full (F13-2: "abcd,efgh" stays one redacted value). The two rules
# keep their own key tables (inline has \b and no authorization|cookie;
# text has both and no \b); only the constructor is shared.
_INLINE_KEY_HEAD = (
    r"""[\"']?\b(?:uuid|private.?key|public.?key|short.?ids?|fingerprint"""
    r"""|password|passwd|pass|pre[_-]?shared[_-]?key|token|secret|api.?key"""
    r"""|ss_pass|hy2_pass|hy2_obfs|key|username|user|socks_user|socks_pass)\b[\"']?""" + _COMMENT_GAP + r"""[:=]"""
)
_TEXT_KEY_HEAD = (
    r"""[\"']?(?:uuid|private.?key|public.?key|short.?ids?|fingerprint"""
    r"""|password|passwd|pass|pre[_-]?shared[_-]?key|token|secret|api.?key"""
    r"""|authorization|cookie|ss_pass|hy2_pass|hy2_obfs|key|username|user|socks_user|socks_pass)[\"']?""" + _COMMENT_GAP + r"""[:=]"""
)


def _unquoted_value(head):
    # (?:(?!STOP)ATOM)+; STOP = optional separator prefix + key-head.
    return (
        r"""(?:(?!(?:[,;][^\S\r\n]*|[ \t]+)?(?:"""
        + head
        + r"""|""" + _QUOTED_KEY_HEAD + r"""))[^\r\n}\"])+"""
    )

# M-08(1): spliced quoted values. A sensitive value may be written as
# adjacent quoted/bare segments ('aa'bbCCdd'): the primary value regex
# only matches the first segment and the tail leaks verbatim. Consume
# immediately-adjacent extra segments, but never a following sensitive
# key-head or quoted key (guarded per character, like _unquoted_value),
# and never across a delimiter. A trailing lone quote (the end of a
# spliced run) is consumed only when a delimiter or end of text follows.
def _spliced_tail(head):
    return (
        r"""(?:(?!(?:"""
        + head
        + r"""|"""
        + _QUOTED_KEY_HEAD
        + r"""))(?:\"(?:\\[\s\S]|[^\"\\])*\"|\"(?:\\[\s\S]|[^\"\\])*|'(?:[^']|'')*'|(?:(?!(?:"""
        + head
        + r"""|"""
        + _QUOTED_KEY_HEAD
        + r"""))[^ \t\r\n,;}\]"'{[])+|['"](?=[\s,;}\]]|\Z)))*"""
    )

inline_secret_assignment = re.compile(
    r"(?i)(" + _INLINE_KEY_HEAD + _COMMENT_GAP + r")(?:(?:!{1,2}[A-Za-z0-9_-]+|&[A-Za-z0-9_-]+)[ \t]+)*(\"(?:\\[\s\S]|[^\"\\])*\"|'(?:[^']|'')*'|\"(?:\\[\s\S]|[^\"\\])*|"
    + _unquoted_value(_INLINE_KEY_HEAD)
    + r")" + _spliced_tail(_INLINE_KEY_HEAD)
)


def redact_text(value):
    _check_key_gaps(value, _INLINE_KEY_CANDIDATE)
    value, _suppress = redact_userpass_mappings(value)
    if _suppress:
        raise _SuppressDocument()
    value = pem_span.sub("***REDACTED-PEM***", value)
    value = redact_block_scalars(value)
    value = link.sub("***CLIENT_LINK_REDACTED***", value)
    value = url_userinfo.sub(r"\1***REDACTED***@", value)
    value = inline_authorization.sub(r"\1***REDACTED***", value)
    value = inline_cookie.sub(r"\1***REDACTED***", value)
    # 06h2-H02: a JSON string may carry a VLESS client id ("id: ...")
    # that the dict walk never sees as a key. The text path already
    # runs _redact_id_text; the walk string branch did not, so the id
    # survived verbatim. Same position as the text path (after the
    # authorization/cookie rules, before the key-assignment rule).
    value = _redact_id_text(value)
    value = inline_secret_assignment.sub(r'\1"***REDACTED***"', value)
    return value


_block_scalar_key = r"(?:uuid|private.?key|public.?key|short.?ids?|fingerprint|password|passwd|pass|pre[_-]?shared[_-]?key|token|secret|api.?key|authorization|cookie|ss_pass|hy2_pass|hy2_obfs|key|username|user|socks_user|socks_pass)"
_block_scalar_re = re.compile(
    r"(?i)^(\s*[\"']?" + _block_scalar_key + r"[\"']?\s*:\s*(?:(?:!{1,2}[A-Za-z0-9_-]+|&[A-Za-z0-9_-]+)[ \t]+)*)[|>](?:[1-9][+-]?|[+-][1-9]?)?\s*(#.*)?$"
)


# R14-F13-02 (plain scalars): a sensitive key with an unquoted value
# may continue on the following more-indented lines, which same-line
# regexes never see. Those continuation lines are part of the value,
# not a new key: a sibling key sits at the same or a lower indent, and
# a nested mapping under the key has no value on the key line (so it
# never matches: the value group below requires a first value char).
_plain_scalar_re = re.compile(
    r"(?i)^(\s*[\"']?" + _block_scalar_key + r"[\"']?\s*:\s*(?:(?:!{1,2}[A-Za-z0-9_-]+|&[A-Za-z0-9_-]+)[ \t]+)*)([^\"'\[\]{|>&*!#\s][^\r\n]*)$"
)


def redact_block_scalars(text):
    # A sensitive key with | or > puts the secret on the following
    # more-indented lines, which same-line regexes never see (R12C13-01).
    # The same holds for an unquoted plain scalar (R14-F13-02): its
    # continuation lines are redacted here; the value on the key line
    # itself is redacted by the same-line regexes that run after this
    # function. Blank lines inside a block carry no secret and pass
    # through.
    lines = text.split("\n")
    out = []
    block_indent = None
    plain_indent = None
    for line in lines:
        if block_indent is not None:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if stripped == "" or indent > block_indent:
                out.append(" " * indent + "***REDACTED***" if stripped != "" else line)
                continue
            block_indent = None
        if plain_indent is not None:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if stripped == "" or indent > plain_indent:
                out.append(" " * indent + "***REDACTED***" if stripped != "" else line)
                continue
            plain_indent = None
        m = _block_scalar_re.match(line)
        if m:
            out.append(m.group(1) + "***REDACTED***")
            block_indent = len(line) - len(line.lstrip())
            plain_indent = None
        elif _plain_scalar_re.match(line):
            out.append(line)
            plain_indent = len(line) - len(line.lstrip())
        else:
            out.append(line)
    return "\n".join(out)



class _SuppressDocument(Exception):
    pass


_SUPPRESS_NOTICE = "[ABOX REDACTED DOCUMENT OMITTED: this document contains PEM material, a YAML block scalar, a cross-line value, an unsupported credential mapping, or a sensitive array that the redactor cannot verify; it was suppressed in full and no original content is included.]"
_USERPASS_HEADER = re.compile(r"(?i)^(\s*[\"']?)userpass[\"']?\s*:\s*(.*)$")


def _quoted_closed(value, quote):
    i = 0
    while i < len(value):
        c = value[i]
        if quote == '"' and c == "\\":
            i += 2
            continue
        if c == quote:
            if quote == "'" and i + 1 < len(value) and value[i + 1] == "'":
                i += 2
                continue
            return True
        i += 1
    return False


def redact_userpass_mappings(text):
    # HY2 userpass mappings (R12-02): a `userpass:` header with a
    # mapping value hides every credential in its indented subtree,
    # which the generic scalar regexes never see (they only match
    # `pass:` inside the header line and swallow the first entry).
    # Replace the header with a redacted marker and discard the
    # subtree; blank and comment-only lines do not terminate it.
    # Returns (new_text, suppress): suppress is True when the value
    # is a flow mapping, anchor/alias/tag, or unclosed quote that
    # cannot be verified line by line — the caller must suppress
    # the whole document (D2) instead of guessing.
    lines = text.split("\n")
    out = []
    header_indent = None
    for line in lines:
        if header_indent is not None:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if stripped == "" or stripped.startswith("#") or indent > header_indent:
                continue
            header_indent = None
        m = _USERPASS_HEADER.match(line)
        if not m:
            out.append(line)
            continue
        indent = len(line) - len(line.lstrip())
        rest = m.group(2).strip()
        if rest == "" or rest.startswith("#"):
            out.append(" " * indent + 'userpass: "***REDACTED***"')
        elif rest[0] in "{[":
            return text, True
        elif rest[0] in "|>":
            out.append(" " * indent + 'userpass: "***REDACTED***"')
        elif rest[0] in "&*!":
            return text, True
        elif rest[0] in "\"'":
            if _quoted_closed(rest[1:], rest[0]):
                out.append(" " * indent + 'userpass: "***REDACTED***"')
            else:
                return text, True
        else:
            out.append(" " * indent + 'userpass: "***REDACTED***"')
        header_indent = indent
    return "\n".join(out), False


# A-05b-FIX: UUID regex for "id" key check (Xray clients[].id holds UUIDs).
uuid_val = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")


# R7-F13-3: complete-scalar id matcher for the text branch. Xray accepts
# any short string as a VLESS client id (mapped to UUIDv5), so a non-UUID
# string id is a credential too. A bare integer id is a numeric field,
# not a credential, and is kept; a quoted "123" is a string and is
# redacted. The key spelling is unchanged (\bid\b): a `client-id` key
# tail was already matched (and redacted) by the old rule, so narrowing
# the key boundary would regress it.
# R11E-R7-2: comment-aware id matcher. The old `_id_scalar_re` required
# the value immediately after the separator, so a JSONC comment (`/* */`
# or `//` to end of line) sitting between the `id` key and its value was
# itself consumed as the bare scalar and the real credential survived.
# This scanner consumes the whole key-to-value gap (whitespace plus any
# number of JSONC comments, on either side of `:`/`=`), then redacts
# only the real scalar. A comment gap that never yields a verifiable
# value (unterminated block comment, or a structural character / EOF
# right after the comment) raises _SuppressDocument (D2): the document
# is suppressed rather than released with an unverified id value. A
# bare integer id is still a numeric field, not a credential, and is
# kept; a quoted "123" is a string and is redacted. The key boundary
# is unchanged (\\bid\\b): a `client-id` key tail is still matched.
_ID_KEY_RE = re.compile(r"(?i)\bid\b[\"']?")
# (M01: the old _BARE_ID_RE `[^\s,}\]]+` is replaced by _bare_id_end below.)


def _skip_id_gap(text, pos):
    # Skip whitespace and JSONC comments starting at pos. Returns
    # (new_pos, saw_comment). Raises _SuppressDocument on an
    # unterminated block comment or a line comment with no line end.
    saw_comment = False
    n = len(text)
    while pos < n:
        c = text[pos]
        if c in " \t\r\n":
            pos += 1
            continue
        if text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end == -1:
                raise _SuppressDocument()
            saw_comment = True
            pos = end + 2
            continue
        if text.startswith("//", pos):
            end = text.find("\n", pos + 2)
            if end == -1:
                raise _SuppressDocument()
            saw_comment = True
            pos = end + 1
            continue
        break
    return pos, saw_comment


# R12B-N1: sensitive-key candidates for the malformed-gap guard. The key
# word + optional quotes, WITHOUT the separator: an unterminated comment
# between key and separator prevents the full head from matching at all,
# so the guard must start from the key alone. Kept in sync with the two
# key heads above (the inline candidate also covers
# authorization/proxy-authorization/cookie/set-cookie, which redact_text()
# must guard even though _INLINE_KEY_HEAD excludes them).
_TEXT_KEY_CANDIDATE = (
    r"""["']?(?:uuid|private.?key|public.?key|short.?ids?|fingerprint"""
    r"""|password|passwd|pass|pre[_-]?shared[_-]?key|token|secret|api.?key"""
    r"""|authorization|cookie|ss_pass|hy2_pass|hy2_obfs|key|username|user|socks_user|socks_pass)["']?"""
)
_INLINE_KEY_CANDIDATE = (
    r"""["']?\b(?:uuid|private.?key|public.?key|short.?ids?|fingerprint"""
    r"""|password|passwd|pass|pre[_-]?shared[_-]?key|token|secret|api.?key"""
    r"""|authorization|proxy-authorization|cookie|set-cookie"""
    r"""|ss_pass|hy2_pass|hy2_obfs|key|username|user|socks_user|socks_pass)\b["']?"""
)


def _check_key_gaps(text, key_re):
    # Fail closed (R12B-N1): a JSONC comment in a sensitive-key gap that
    # never closes (or a // comment with no line end) cannot be verified
    # by the regexes below; suppress the document rather than risk the
    # real value surviving past the comment. Starts from a KEY CANDIDATE
    # (no separator required) and skips the gap after the key, then again
    # after the separator when one follows. Raises _SuppressDocument.
    for _m in re.finditer(r"(?i)" + key_re, text):
        _pos, _saw = _skip_id_gap(text, _m.end())
        if _pos < len(text) and text[_pos] in ":=":
            _skip_id_gap(text, _pos + 1)


# R12B-C2: stop-head for the tempered bare-id scan below, derived from the
# shared _TEXT_KEY_HEAD (plus `id` itself, so a following id field stays
# visible to this scanner). No copying of the key table.
_BARE_ID_STOP_RE = re.compile(
    r"(?i)(?:" + _TEXT_KEY_HEAD + r"|" + r"""["']?id["']?\s*[:=]""" + r")"
)


def _bare_id_end(text, pos):
    # M01 (06h2-M01): a bare id scalar is the WHOLE scalar, not the first
    # whitespace-delimited token. Extend to end of line, or to the first
    # `,`, `}`, `]` (or a `;` that starts a following sensitive key, the
    # R12B-C2 rule), or to a following sensitive-key head after whitespace
    # (`id: alpha beta token: xyz` leaves `token:` for its own redaction).
    # Trailing blanks before the boundary are trimmed from the value.
    # The old _BARE_ID_RE (`[^\s,}\]]+`) stopped at the first blank, so
    # `id: alpha beta` leaked `beta` and `id: 123 beta` was judged (and
    # kept whole) by its first token `123` alone.
    n = len(text)
    end = pos
    i = pos
    while i < n:
        c = text[i]
        # R50-H1: no backslash in the terminator set. The old
        # literal kept a literal backslash (an unrecognised
        # escape in a plain string), so an id value starting with a
        # backslash ended at pos and was skipped whole, and a
        # mid-value backslash leaked the tail after it.
        if c in ",}]\r\n":
            break
        if c == ";":
            if _bare_id_stops(text, i):
                break
            i += 1
            end = i
            continue
        if i > pos and text[i - 1] in " \t" and _BARE_ID_STOP_RE.match(text, i):
            break
        i += 1
        if c not in " \t":
            end = i
    return end


def _bare_id_stops(text, pos):
    # At a ';' inside a bare id value, stop only when a sensitive key-head
    # follows (after optional whitespace / JSONC comments, skipped with the
    # existing gap semantics). An unterminated comment in that gap is
    # treated as "no stop": the comment and everything after it is then
    # consumed into the id value and redacted, so nothing survives.
    try:
        _p2, _saw = _skip_id_gap(text, pos + 1)
    except _SuppressDocument:
        return False
    return _BARE_ID_STOP_RE.match(text, _p2) is not None


def _redact_id_text(text):
    out = []
    cursor = 0
    for m in _ID_KEY_RE.finditer(text):
        if m.start() < cursor:
            continue
        pos = m.end()
        pos, saw_comment = _skip_id_gap(text, pos)
        if pos >= len(text) or text[pos] not in ":=":
            continue
        pos += 1
        pos, saw_comment2 = _skip_id_gap(text, pos)
        saw_comment = saw_comment or saw_comment2
        if pos >= len(text):
            if saw_comment:
                raise _SuppressDocument()
            continue
        c = text[pos]
        if c == '"':
            j = pos + 1
            closed = False
            while j < len(text):
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                raise _SuppressDocument()
            val_end = j
            val_text = text[pos:val_end]
            keep = False
        elif c == "'":
            j = pos + 1
            closed = False
            while j < len(text):
                if text.startswith("''", j):
                    j += 2
                    continue
                if text[j] == "'":
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                raise _SuppressDocument()
            val_end = j
            val_text = text[pos:val_end]
            keep = False
        else:
            # M01 (06h2-M01): complete-scalar boundary (see _bare_id_end):
            # the old _BARE_ID_RE stopped at the first blank, leaking the
            # rest (`id: alpha beta` kept `beta`) and judging `123 beta`
            # by its first token alone (kept whole as an "integer").
            val_end = _bare_id_end(text, pos)
            if val_end <= pos:
                if saw_comment:
                    raise _SuppressDocument()
                if pos >= len(text) or text[pos] != ";":
                    continue
                # Empty value before a `;`-led key (`id: ;token: ...`):
                # the old code redacted the empty span; keep that shape.
            val_text = text[pos:val_end]
            keep = re.fullmatch(r"-?\d+", val_text) is not None
        out.append(text[cursor:m.start()])
        if keep:
            out.append(text[m.start():val_end])
        else:
            out.append(text[m.start():pos])
            out.append('"***REDACTED***"')
        cursor = val_end
    out.append(text[cursor:])
    return "".join(out)



def walk(value, in_clients=False):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            lk = str(key).lower()
            if lk == "userpass":
                # G8-15: redact the WHOLE userpass subtree, not just
                # its values: the mapping keys ARE the usernames, so
                # keeping them leaks the same credential class the
                # `username`/`user` keys redact -- and the text path
                # (redact_userpass_mappings) already redacts the
                # whole subtree.
                result[key] = "***REDACTED***"
            elif secret.search(str(key)) or (lk == "id" and isinstance(item, str) and (uuid_val.match(item) or in_clients)):
                result[key] = "***REDACTED***"
            elif lk == "clients" and isinstance(item, list):
                result[key] = [walk(element, True) for element in item]
            else:
                result[key] = walk(item, in_clients)
        return result
    if isinstance(value, list):
        return [walk(item, in_clients) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


try:
    parsed = json.loads(text)
except Exception:
    try:
        _check_key_gaps(text, _TEXT_KEY_CANDIDATE)
    except _SuppressDocument:
        sys.stdout.write(_SUPPRESS_NOTICE + "\n")
        raise SystemExit(2)
    text, _suppress = redact_userpass_mappings(text)
    if _suppress:
        sys.stdout.write(_SUPPRESS_NOTICE + "\n")
        raise SystemExit(2)
    text = pem_span.sub("***REDACTED-PEM***", text)
    text = redact_block_scalars(text)
    text = url_userinfo.sub(r"\1***REDACTED***@", text)
    text = re.sub(
        r"(?im)^(UUID|PUBLIC_KEY|SHORT_ID|HY2_CERT_SHA256_FP|HY2_CERT_PUBKEY_SHA256_B64|SS_PASS|HY2_PASS|HY2_OBFS|HY2_ACME_DNS_CF_API_TOKEN|SOCKS_USER|SOCKS_PASS)=.*$",
        r"\1=***REDACTED***",
        text,
    )
    text = re.sub(
        r"(?i)(\b(?:authorization|proxy-authorization)" + _COMMENT_GAP + r":" + _COMMENT_GAP + r")(?:bearer\s+(?:[^\s,;}]*[ \t]*:[ \t]+" + _AUTH_QUOTED_TAIL + _AUTH_EXTRA + r"|[^\s,;}]+" + _AUTH_EXTRA + r")|basic\s+(?:[^\s,;}]*[ \t]*:[ \t]+" + _AUTH_QUOTED_TAIL + _AUTH_EXTRA + r"|[^\s,;}]+" + _AUTH_EXTRA + r")|" + _AUTH_GENERIC_VALUE + r")",
        r'\1***REDACTED***',
        text,
    )
    text = re.sub(
        r"(?i)(\b(?:cookie|set-cookie)" + _COMMENT_GAP + r":" + _COMMENT_GAP + r")[^\r\n]+",
        r'\1***REDACTED***',
        text,
    )
    try:
        text = _redact_id_text(text)
    except _SuppressDocument:
        sys.stdout.write(_SUPPRESS_NOTICE + "\n")
        raise SystemExit(2)
    text = re.sub(
        r"(?i)([\"']?(?:uuid|private.?key|public.?key|short.?ids?|fingerprint|password|passwd|pass|pre[_-]?shared[_-]?key|token|secret|api.?key|authorization|cookie|ss_pass|hy2_pass|hy2_obfs|key|username|user|socks_user|socks_pass)[\"']?\s*[:=]\s*\[)[^\]]*",
        r'\1***REDACTED***',
        text,
    )
    # R27-F13-02: the second double-quote alternative below redacts a
    # value whose closing quote never arrives (truncated input); without
    # it the value passes through verbatim with rc=0. It consumes to the
    # next quote or end of text (fail-closed: once the quote is unclosed
    # the value boundary is unknowable, so nothing after it is trusted).
    text = re.sub(
        r"(?i)(" + _TEXT_KEY_HEAD + _COMMENT_GAP + r")(?:(?:!{1,2}[A-Za-z0-9_-]+|&[A-Za-z0-9_-]+)[ \t]+)*(\"(?:\\[\s\S]|[^\"\\])*\"|\"(?:\\[\s\S]|[^\"\\])*|'(?:[^']|'')*'|"
        + _unquoted_value(_TEXT_KEY_HEAD)
        + r")" + _spliced_tail(_TEXT_KEY_HEAD),
        r'\1"***REDACTED***"',
        text,
    )
    sys.stdout.write(link.sub("***CLIENT_LINK_REDACTED***", text))
else:
    try:
        redacted = walk(parsed)
    except _SuppressDocument:
        sys.stdout.write(_SUPPRESS_NOTICE + "\n")
        raise SystemExit(2)
    json.dump(redacted, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
PY_REDACT
    else
        # No Python, no verified redactor (Scheme A, R19): suppress the
        # whole document unconditionally. Do not read stdin, do not
        # buffer input, do not scan, do not run sed. The fixed notice
        # below is the whole output; a failed notice write is rc=1
        # (never masked as 2).
        if printf '%s\n' '[ABOX REDACTED DOCUMENT OMITTED: python3 is unavailable; diagnostic redaction cannot be verified. This document was suppressed in full and no original content is included.]'; then
            return 2
        else
            return 1
        fi
    fi
}

# Status of the last write_redacted_file call (D2): redacted | omitted |
# absent | failed. Callers (export_diagnostic_bundle) record it in the
# bundle's omissions manifest; a suppressed document must never be
# reported as a redacted one.
WRITE_REDACTED_FILE_STATUS=''
write_redacted_file() {
    local src="$1" dst="$2" _rc
    WRITE_REDACTED_FILE_STATUS='failed'
    [[ -r "$src" ]] || { WRITE_REDACTED_FILE_STATUS='absent'; return 0; }
    mkdir -p "$(dirname "$dst")" || return 1
    redact_secrets_stream < "$src" > "$dst" 2>/dev/null; _rc=$?
    if [[ "$_rc" == 2 ]]; then
        # Whole document suppressed (python3 unavailable: unconditional
        # whole-document suppression): the notice-only file is kept
        # (it says so), but it is an omission, not a redacted copy.
        [[ -s "$dst" ]] || { rm -f -- "$dst"; return 1; }
        WRITE_REDACTED_FILE_STATUS='omitted'
        return 0
    fi
    [[ "$_rc" == 0 ]] || { rm -f -- "$dst"; return 1; }
    [[ -s "$dst" ]] || { rm -f -- "$dst"; return 1; }
    WRITE_REDACTED_FILE_STATUS='redacted'
}

# Append one per-file collection outcome to the diagnostic bundle's
# omissions manifest and bump the matching _diag_n_* counter (D2).
# $1 manifest file, $2 bundle-relative path, $3 status
# (generated|redacted|omitted|absent|failed), $4 reason.
_diagnostic_record() {
    printf '%s: %s (%s)\n' "$2" "$3" "$4" >> "$1"
    case "$3" in
        generated) _diag_n_generated=$(( ${_diag_n_generated:-0} + 1)) ;;
        redacted) _diag_n_redacted=$(( ${_diag_n_redacted:-0} + 1)) ;;
        omitted) _diag_n_omitted=$(( ${_diag_n_omitted:-0} + 1)) ;;
        absent) _diag_n_absent=$(( ${_diag_n_absent:-0} + 1)) ;;
        failed) _diag_n_failed=$(( ${_diag_n_failed:-0} + 1)) ;;
    esac
}

validate_abox_cron_file() {
    local file="$1"
    [[ -f "$file" && ! -L "$file" ]] || return 1
    python3 -I - "$file" "${ABOX_DIR:-/etc/ddr}" <<'PY_ABOX_CRON'
import sys
import re
from pathlib import Path
# G8-8: the allowlist is written in /etc/ddr spellings, but the generator
# installs $ABOX_DIR spellings. Fold the current $ABOX_DIR back to
# /etc/ddr before the allowlist check (mirroring
# _abox_cron_normalize_line), so a relocated host's own PROBE line
# validates instead of failing the whole collection/backup.
_abox_dir = sys.argv[2] if len(sys.argv) > 2 else '/etc/ddr'
def _norm(_l):
    # R-N31: fold only at a directory boundary (next char '/' or end
    # of line). A bare substring fold corrupts /etc/ddr/... lines
    # when ABOX_DIR is a proper prefix of /etc/ddr (e.g. /etc/dd
    # turned /etc/ddr/socket_probe.sh into /etc/ddrr/...).
    if _abox_dir and _abox_dir != '/etc/ddr' and _abox_dir != '/':
        return re.sub(re.escape(_abox_dir) + r'(?=/|$)', '/etc/ddr', _l)
    return _l
lines=[_norm(_l) for _l in Path(sys.argv[1]).read_text(encoding='utf-8',errors='strict').splitlines()]
# A-06-FIX: Accept BOTH formats (writes only produce new format).
# Old format must still validate for backward compat (existing hosts + v3 backups).
allowed={
 'PROBE':{
  '* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1',
  '* * * * * /usr/bin/flock -n /run/A-Box-probe-cron.lock /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1',
 },
 'GEO':{
  '0 3 * * 1 /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1',
  '17 3 * * * /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1',
  '17 3 * * * /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1',
  '0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1',
 },
 'TRAFFIC':{
  '* * * * * /bin/bash /etc/ddr/traffic_monitor.sh >/dev/null 2>&1',
 },
 'USERGUARD':{
  '*/5 * * * * /bin/bash /etc/ddr/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1',
 },
}
i=0; seen=set()
bare=set()
for _v in allowed.values(): bare.update(_v)
while i < len(lines):
    if not lines[i]: i+=1; continue
    if lines[i] in bare: i+=1; continue
    if not (lines[i].startswith('# A-Box ') and lines[i].endswith(' BEGIN')): raise SystemExit(1)
    name=lines[i][8:-6]
    if name not in allowed or name in seen or i+2 >= len(lines): raise SystemExit(1)
    if lines[i+1] not in allowed[name] or lines[i+2] != f'# A-Box {name} END': raise SystemExit(1)
    seen.add(name); i+=3
PY_ABOX_CRON
}

collect_abox_cron() {
    local all err extracted
    all=$(umask 077; mktemp /tmp/A-Box-cron-all.XXXXXX) || return 1
    err=$(umask 077; mktemp /tmp/A-Box-cron-err.XXXXXX) || { rm -f "$all"; return 1; }
    extracted=$(umask 077; mktemp /tmp/A-Box-cron-extract.XXXXXX) || { rm -f "$all" "$err"; return 1; }
    if LC_ALL=C crontab -l > "$all" 2> "$err"; then :
    elif grep -Eqi "no crontab|no crontab for|can't open '[^']*': No such file" "$err"; then : > "$all"
    else rm -f "$all" "$err" "$extracted"; return 1
    fi
    awk '
      function norm_line(s,   t, old) { t=s; do { old=t; sub(/[ \t]+$/, "", t); if (length(t) >= 1 && substr(t, length(t), 1) == "\r") t=substr(t, 1, length(t)-1); if (length(t) >= 2 && substr(t, length(t)-1, 2) == "\\r") t=substr(t, 1, length(t)-2); } while (t != old); gsub(/[ \t]+/, " ", t); sub(/^ /, "", t); sub(/ $/, "", t); return t }
      function bare_line_owner(n) {
        if (n == "* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1" || n == "* * * * * /usr/bin/flock -n /run/A-Box-probe-cron.lock /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1") return "PROBE"
        if (n == "0 3 * * 1 /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1" || n == "0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1") return "GEO"
        if (n == "* * * * * /bin/bash /etc/ddr/traffic_monitor.sh >/dev/null 2>&1") return "TRAFFIC"
        if (n == "*/5 * * * * /bin/bash /etc/ddr/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1") return "USERGUARD"
        return ""
      }
      /^# A-Box (PROBE|GEO|TRAFFIC|USERGUARD) BEGIN$/ {inblock=1}
      inblock {print}
      /^# A-Box (PROBE|GEO|TRAFFIC|USERGUARD) END$/ {inblock=0}
      !inblock && bare_line_owner(norm_line($0)) != "" {
          # R50-M1: print the same normalised line the recognition
          # used. The old block re-normalised $0 (spaces only), so a
          # bare task ending in a literal backslash-r was recognised
          # but printed with it intact, and the validator (exact
          # allowlist) then failed the whole collection.
          print norm_line($0)
      }
      END {if (inblock) exit 1}
    ' "$all" > "$extracted" || { rm -f "$all" "$err" "$extracted"; return 1; }
    validate_abox_cron_file "$extracted" || { rm -f "$all" "$err" "$extracted"; return 1; }
    local cat_rc=0
    cat "$extracted" || cat_rc=$?
    rm -f "$all" "$err" "$extracted"
    return "$cat_rc"
}

read_crontab_to_file() {
    local out="$1" err
    [[ -n "$out" ]] || return 1
    err=$(umask 077; mktemp /tmp/A-Box-crontab-error.XXXXXX) || return 1
    if LC_ALL=C crontab -l > "$out" 2> "$err"; then
        rm -f -- "$err"
        return 0
    elif grep -Eqi "no crontab|no crontab for|can't open '[^']*': No such file" "$err"; then
        # S5 (R51-M2 follow-up): the truncation must not be silent -- a
        # failed `: >` (e.g. the file vanishing between the two opens)
        # used to fall through to `return 0` and report an empty
        # crontab, the same masking R51-M2 fixed in
        # capture_abox_iptables_snapshot.
        : > "$out" || return 1
        rm -f -- "$err"
        return 0
    fi
    rm -f -- "$err"
    return 1
}

strip_abox_cron_blocks_from_file() {
    local input="$1" output="$2" name="${3:-}"
    [[ -f "$input" && ! -L "$input" && -n "$output" ]] || return 1
    # Audit 20261203 CRON-02 (a): the awk bare_line_owner used to
    # match only literal /etc/ddr paths, while the bash
    # _abox_cron_bare_line_owner normalizes $ABOX_DIR -> /etc/ddr
    # first -- so a bare entry under a relocated ABOX_DIR survived
    # the merge strip and the merge appended the expected marked
    # entry alongside it. The awk now folds $ABOX_DIR to /etc/ddr
    # (same rule as _abox_cron_normalize_line) before comparing.
    awk -v wanted="$name" -v abox_dir="${ABOX_DIR:-}" '
      function norm_line(s,   t, old) { t=s; do { old=t; sub(/[ \t]+$/, "", t); if (length(t) >= 1 && substr(t, length(t), 1) == "\r") t=substr(t, 1, length(t)-1); if (length(t) >= 2 && substr(t, length(t)-1, 2) == "\\r") t=substr(t, 1, length(t)-2); } while (t != old); gsub(/[ \t]+/, " ", t); sub(/^ /, "", t); sub(/ $/, "", t); return t }
      function norm_abox_dir(s,   out, pos, pre, rest) {
        if (abox_dir == "" || abox_dir == "/etc/ddr" || abox_dir == "/") return s
        out = ""
        while ((pos = index(s, abox_dir)) > 0) {
          pre = substr(s, 1, pos - 1)
          rest = substr(s, pos + length(abox_dir))
          out = out pre
          if (rest == "" || substr(rest, 1, 1) == "/") { out = out "/etc/ddr"; s = rest }
          else { out = out abox_dir; s = rest }
        }
        return out s
      }
      function bare_line_owner(n) {
        n = norm_abox_dir(n)
        if (n == "* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1" || n == "* * * * * /usr/bin/flock -n /run/A-Box-probe-cron.lock /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1") return "PROBE"
        if (n == "0 3 * * 1 /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1" || n == "0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1") return "GEO"
        if (n == "* * * * * /bin/bash /etc/ddr/traffic_monitor.sh >/dev/null 2>&1") return "TRAFFIC"
        if (n == "*/5 * * * * /bin/bash /etc/ddr/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1") return "USERGUARD"
        return ""
      }
      BEGIN { skip=0; seen_wanted=0; open_name=""; depth=0 }
      {
        if (wanted != "" && $0 ~ /^# A-Box [^ ]+ BEGIN$/) {
          if (depth > 0) exit 1
          depth++; stack[depth]=$3
          if ($3 == wanted) { if (skip) exit 1; skip=1; seen_wanted=seen_wanted+1; next }
          if (skip) next
          print; next
      }
        if (wanted != "" && $0 ~ /^# A-Box [^ ]+ END$/) {
          if (depth == 0 || stack[depth] != $3) exit 1
          depth--
          if ($3 == wanted) { if (!skip) exit 1; skip=0; next }
          if (skip) next
          print; next
      }
        if (wanted == "" && $0 ~ /^# A-Box (PROBE|GEO|TRAFFIC|USERGUARD) BEGIN$/) { if (skip) exit 1; skip=1; open_name=$3; next }
        if (wanted == "" && $0 ~ /^# A-Box (PROBE|GEO|TRAFFIC|USERGUARD) END$/) { if (!skip || $3 != open_name) exit 1; skip=0; open_name=""; next }
        if (skip) next
        if (wanted == "" && bare_line_owner(norm_line($0)) != "") next
        if (wanted != "" && bare_line_owner(norm_line($0)) == wanted) next
        print
      }
      END { if (skip) exit 1; if (depth > 0) exit 1; if (wanted != "" && seen_wanted > 1) exit 1 }
    ' "$input" > "$output" || return 1
}

commit_crontab_if_unchanged() {
    local snapshot="$1" candidate="$2" live rc=0
    # R15C13-01 (A-Box side): refuse outside a session. Every legitimate
    # caller runs under enter_runtime, which sets ABOX_RUNTIME_LOCK_MODE;
    # without it, this read-modify-write could silently lose a concurrent
    # change. rc 2 is the existing "aborted, do not overwrite" signal.
    if [[ -z "${ABOX_RUNTIME_LOCK_MODE:-}" ]]; then
        printf '%s\n' 'A-Box cron update refused: no A-Box runtime lock held; refusing to modify crontab outside a session.' >&2
        return 2
    fi
    [[ -f "$snapshot" && ! -L "$snapshot" && -f "$candidate" && ! -L "$candidate" ]] || return 1
    live=$(mktemp) || return 1
    if ! read_crontab_to_file "$live"; then rm -f -- "$live"; return 1; fi
    if ! cmp -s -- "$snapshot" "$live"; then
        rm -f -- "$live"
        printf '%s\n' 'A-Box cron update aborted: crontab changed concurrently; no overwrite was attempted.' >&2
        return 2
    fi
    # Re-read immediately before installing: the first comparison only
    # covers changes up to the first read, not the install itself.
    if ! read_crontab_to_file "$live"; then rm -f -- "$live"; return 1; fi
    if ! cmp -s -- "$snapshot" "$live"; then
        rm -f -- "$live"
        printf '%s\n' 'A-Box cron update aborted: crontab changed concurrently; no overwrite was attempted.' >&2
        return 2
    fi
    rm -f -- "$live"
    crontab "$candidate" >/dev/null 2>&1 || rc=1
    if (( rc == 0 )); then
        # Verify the install: a write interleaving after ours is
        # detectable (installed content differs from the candidate).
        # A write landing between the last check and the install cannot
        # be detected through the crontab CLI, which offers no
        # compare-and-swap; that residual window is inherent to crontab.
        live=$(mktemp) || return 1
        if ! read_crontab_to_file "$live"; then rm -f -- "$live"; return 1; fi
        if ! cmp -s -- "$candidate" "$live"; then
            rm -f -- "$live"
            printf '%s\n' 'A-Box cron update verification failed: crontab changed during install; installed content differs from the candidate.' >&2
            return 1
        fi
        rm -f -- "$live"
    fi
    return "$rc"
}

install_abox_cron_block() {
    local name="$1" line="$2" current tmp
    [[ -n "$name" && -n "$line" ]] || return 1
    # M-08(3): fail closed on a newline or '%' in the cron line:
    # cron treats '%' as a newline, so either would smuggle extra
    # commands past the single-line block format.
    case "$line" in
        *$'\n'*|*%*) return 1 ;;
    esac
    current=$(mktemp) || die "$(tr_msg install_abox_cron_block_current_tmp_failed)"
    tmp=$(mktemp) || { rm -f -- "$current"; die "$(tr_msg install_abox_cron_block_tmp_failed)"; }
    if ! read_crontab_to_file "$current"; then
        rm -f -- "$current" "$tmp"
        die "$(tr_msg install_abox_cron_block_read_failed)"
    fi
    if ! strip_abox_cron_blocks_from_file "$current" "$tmp" "$name"; then
        rm -f -- "$current" "$tmp"
        die "$(tprintf install_abox_cron_block_bad_format "${name}")"
    fi
    {
        printf '%s\n' "# A-Box ${name} BEGIN"
        printf '%s\n' "$line"
        printf '%s\n' "# A-Box ${name} END"
    } >> "$tmp" || { rm -f -- "$current" "$tmp"; die "$(tr_msg install_abox_cron_block_tmp_write_failed)"; }
    local commit_rc=0
    commit_crontab_if_unchanged "$current" "$tmp" || commit_rc=$?
    if (( commit_rc != 0 )); then
        rm -f -- "$current" "$tmp"
        if (( commit_rc == 2 )); then die "$(tr_msg install_abox_cron_block_concurrent_change)"; fi
        die "$(tr_msg install_abox_cron_block_commit_failed)"
    fi
    rm -f -- "$current" "$tmp"
}

remove_abox_cron_block() {
    local name="$1" current tmp rc=0
    [[ -n "$name" ]] || return 1
    current=$(mktemp) || die "$(tr_msg remove_abox_cron_block_current_tmp_failed)"
    tmp=$(mktemp) || { rm -f -- "$current"; die "$(tr_msg remove_abox_cron_block_tmp_failed)"; }
    if ! read_crontab_to_file "$current"; then
        rm -f -- "$current" "$tmp"
        return 1
    fi
    if ! strip_abox_cron_blocks_from_file "$current" "$tmp" "$name"; then
        rm -f -- "$current" "$tmp"
        return 1
    fi
    commit_crontab_if_unchanged "$current" "$tmp" || rc=$?
    rm -f -- "$current" "$tmp"
    return "$rc"
}

# SYD-B4 D13: full-clear residual report. Lines that still reference a
# known managed script after stripping are unknown variants, not silent
# keeps; report them on stderr. Report only, never fail the clear, and
# never report user scripts (unknown basenames are not matched).
# SYD-B7: backslash-continued split paths are a line-scanner limit,
# accepted as-is; the regex is not stretched to cover them.
report_unrecognized_abox_cron_lines() {
    local file="$1" line _abox_report_re='(^|[[:space:]\"'"'"';&|(`=])/etc/ddr/(socket_probe|geo_update|traffic_monitor|user-guard-runner)\.sh([[:space:]"'"'"';<>&|)`]|$)'
    local _abox_report_skip_re='^['' '$'\t'']*((([*0-9,/-]+|(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC|SUN|MON|TUE|WED|THU|FRI|SAT)(-(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC|SUN|MON|TUE|WED|THU|FRI|SAT))?(,(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC|SUN|MON|TUE|WED|THU|FRI|SAT)(-(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC|SUN|MON|TUE|WED|THU|FRI|SAT))?)*)['' '$'\t'']+){5}|@[a-z]+['' '$'\t'']+)?[A-Za-z_][A-Za-z0-9_]*=((\\?/etc/ddr/(socket_probe|geo_update|traffic_monitor|user-guard-runner)\.sh|"\\?/etc/ddr/(socket_probe|geo_update|traffic_monitor|user-guard-runner)\.sh"|'"'"'\\?/etc/ddr/(socket_probe|geo_update|traffic_monitor|user-guard-runner)\.sh\\?'"'"')(['' '$'\t'']+#.*|['' '$'\t'']*)|\\?/etc/ddr/(socket_probe|geo_update|traffic_monitor|user-guard-runner)\.sh\\['' '$'\t'']*)$'
    [[ -f "$file" && ! -L "$file" ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ $_abox_report_re ]] || continue
        # SYD-B12: skip only when the whole line is a single assignment:
        # prefix is empty, exactly 5 schedule-validated fields, or exactly
        # 1 @-field; schedule fields must match cron-field syntax (digits,
        # *, /, -, comma, or JAN-DEC/SUN-SAT names); anything else after
        # the assignment must still be reported: a missed execution
        # reference is worse than report noise, so on doubt, report.
        # The value is an unquoted, double-quoted, or single-quoted path
        # (quotes must pair; the double-quoted closing quote must not be
        # backslash-escaped). A trailing backslash pairs only with a blank
        # tail (B7 continuation limit), never with a comment tail (an
        # escaped space is not a comment start). Single-quoted trailing
        # backslash stays allowed: inside single quotes a backslash is
        # literal, so the closing quote is real. The tail is empty or
        # whitespace plus a #-comment (a # glued to the value is NOT a
        # comment).
        # SYD-B14: skip blanks are literal ASCII space (0x20) + TAB
        # (0x09) embedded as real bytes via single-quote concatenation.
        # Never [[:blank:]]: it expands with locale (U+2003 etc. under
        # UTF-8 locales count as blank, GPT B13 review P2). Never
        # [ \t]: bash ERE reads it as {space, backslash, t}, not tab.
        # Never pin LC_ALL=C here: it would also narrow the entry
        # regex [[:space:]] match (under-match direction change).
        if [[ "$line" =~ $_abox_report_skip_re ]]; then continue; fi
        printf '%s\n' "[!] $(tprintf report_unrecognized_abox_cron_lines_residual "$line")" >&2
    done < "$file"
    # D14: unknown A-Box blocks survive a full clear by design (never
    # deleted); report them so a kept block is never silent.
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^#\ A-Box\ ([A-Z0-9_-]+)\ BEGIN$ ]] || continue
        case "${BASH_REMATCH[1]}" in
            PROBE|GEO|TRAFFIC|USERGUARD) ;;
            *) printf '%s\n' "[!] A-Box cron residual: unknown block ${BASH_REMATCH[1]} kept" >&2 ;;
        esac
    done < "$file"
    return 0
}

remove_all_abox_cron_blocks() {
    local current tmp rc=0
    current=$(mktemp) || die "$(tr_msg remove_all_abox_cron_blocks_current_tmp_failed)"
    tmp=$(mktemp) || { rm -f -- "$current"; die "$(tr_msg remove_all_abox_cron_blocks_tmp_failed)"; }
    if ! read_crontab_to_file "$current"; then
        rm -f -- "$current" "$tmp"
        return 1
    fi
    if ! strip_abox_cron_blocks_from_file "$current" "$tmp"; then
        rm -f -- "$current" "$tmp"
        return 1
    fi
    report_unrecognized_abox_cron_lines "$tmp" || true
    commit_crontab_if_unchanged "$current" "$tmp" || rc=$?
    rm -f -- "$current" "$tmp"
    return "$rc"
}

service_enabled_state_value() {
    local srv="$1" state output rc
    if [[ "${INIT_SYS:-}" == systemd ]] && systemd_available; then
        output=$(systemctl show -p UnitFileState --value "$srv" 2>/dev/null) || return 1
        state="$output"
        case "$state" in
            enabled|enabled-runtime|indirect|disabled) printf '%s\n' "$state" ;;
            *) return 1 ;;
        esac
        return 0
    elif [[ "${INIT_SYS:-}" == openrc ]]; then
        command -v rc-update >/dev/null 2>&1 || return 1
        output=$(rc-update show default 2>/dev/null) || return 1
        if grep -Eq "(^|[[:space:]])${srv//[^a-zA-Z0-9_.@+-]/}([[:space:]]|$)" <<< "$output"; then
            printf '1\n'
        else
            printf '0\n'
        fi
        return 0
    fi
    return 1
}

# 2mb residual: list the unit(s) whose [Install] Also= names $1.
# Best-effort discovery for the indirect-restore warning: the Also=
# source link lives outside A-Box control, so a restore that lands on
# disabled (snapshot was indirect) names the candidate source(s) it
# can still find, or nothing when the source unit itself is gone.
# Prints one unit name per line; never fails the caller (rc 0 even
# when nothing is found). Search roots are overridable for tests via
# ABOX_SYSTEMD_UNIT_DIRS (space-separated).
managed_service_also_sources() {
    local srv="$1" root='' f='' base=''
    local -a roots=()
    if [[ -n "${ABOX_SYSTEMD_UNIT_DIRS:-}" ]]; then
        read -r -a roots <<< "$ABOX_SYSTEMD_UNIT_DIRS"
    else
        roots=(/etc/systemd/system /run/systemd/system /usr/lib/systemd/system /lib/systemd/system)
    fi
    for root in "${roots[@]}"; do
        [[ -d "$root" ]] || continue
        while IFS= read -r -d '' f; do
            awk -v srv="$srv" '
                /^\[Install\]/ { in_install = 1; next }
                /^\[/ { in_install = 0 }
                in_install && /^[[:space:]]*Also=/ {
                    sub(/^[[:space:]]*Also=/, "")
                    n = split($0, toks, /[[:space:]]+/)
                    for (i = 1; i <= n; i++) {
                        if (toks[i] == srv || toks[i] == srv ".service") { print FILENAME; exit }
                    }
                }' "$f"
        done < <(find "$root" -type f \( -name '*.service' -o -path '*.service.d/*.conf' \) -print0 2>/dev/null)
    done | while IFS= read -r f; do
        if [[ "$f" == *.service.d/* ]]; then
            base=$(basename "$(dirname "$f")")
            base=${base%.d}
        else
            base=$(basename "$f")
        fi
        printf '%s\n' "${base%.service}"
    done | sort -u
    return 0
}

managed_service_state_value() {
    local srv="$1" active=0 enabled_state enabled=0 output active_state rc
    if [[ "${INIT_SYS:-}" == systemd ]] && systemd_available; then
        output=$(systemctl show -p ActiveState --value "$srv" 2>/dev/null) || return 1
        active_state="$output"
        case "$active_state" in
            active) active=1 ;;
            inactive|failed|dead|exited) active=0 ;;
            # R26-H-NF-05: transitional states are not "active": a
            # crash-looping unit sits in activating for long stretches,
            # and returning 1 here kills every auto-backup (and the
            # redeploy it gates). Map them to 0; a genuinely unknown
            # state still fails closed below.
            # R27-F13-03: reloading is not a stopped state: the unit is
            # still running while it reloads, so it maps to 1. Only
            # activating (not yet up) and deactivating (on its way down)
            # map to 0.
            reloading) active=1 ;;
            activating|deactivating) active=0 ;;
            *) return 1 ;;
        esac
        enabled_state=$(service_enabled_state_value "$srv") || return 1
        case "$enabled_state" in
            enabled) enabled=enabled ;;
            indirect) enabled=indirect ;;
            enabled-runtime) enabled=enabled-runtime ;;
            disabled) enabled=disabled ;;
            *) return 1 ;;
        esac
    elif [[ "${INIT_SYS:-}" == openrc ]] && command -v rc-service >/dev/null 2>&1; then
        rc-service "$srv" status >/dev/null 2>&1
        rc=$?
        case "$rc" in
            0) active=1 ;;
            3|16|32) active=0 ;;
            *) return 1 ;;
        esac
        enabled_state=$(service_enabled_state_value "$srv") || return 1
        case "$enabled_state" in
            1) enabled=enabled ;;
            0) enabled=disabled ;;
            *) return 1 ;;
        esac
    else
        return 1
    fi
    printf '%s|%s|%s\n' "$srv" "$active" "$enabled"
}

capture_managed_service_state() {
    local out="$1" srv _owns_rc=0
    : > "$out" || return 1
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        # Audit 20261203 BKR-01: abox_owns_service is three-state
        # (0 owned / 1 not owned / >=2 query error, e.g. grep rc 2
        # on an unreadable unit file). The old `|| continue`
        # treated a query error as "not owned", so the service was
        # silently omitted and the empty state was later admitted
        # as a VERIFIED empty pre-state. Fail closed on >=2, like
        # R52-01 and the merge loop already do.
        abox_owns_service "$srv"; _owns_rc=$?
        if (( _owns_rc >= 2 )); then return 1; fi
        (( _owns_rc == 0 )) || continue
        managed_service_state_value "$srv" >> "$out" || return 1
    done
    # SYD-B2 E13/E14: the strict restore gate requires (mode & 077) == 0.
    # Without this chmod the file inherits the menu's umask (typically
    # 022 -> 644) and tar preserves 644, so every restore fails at the
    # service-state gate and stopped services are never restarted.
    chmod 600 "$out" || return 1
}


append_managed_service_state_entry() {
    local source="$1" dest="$2" srv="$3" line
    [[ -r "$source" && -f "$source" && ! -L "$source" ]] || return 1
    line=$(awk -F'|' -v target="$srv" '$1 == target {print; found=1; exit} END {if (!found) exit 1}' "$source") || return 1
    printf '%s\n' "$line" >> "$dest"
}

_apply_managed_service_state_file() {
    local state_file="${1:-}" expected_file="${2:-}" changed_file="${3:-}" observed_file="${4:-}" before_observed_file="${5:-}" line srv active enabled extra seen_srvs="|"
    [[ -r "$state_file" && -f "$state_file" && ! -L "$state_file" ]] || return 1
    [[ "$(stat -c %u:%g "$state_file" 2>/dev/null || true)" == 0:0 ]] || return 1
    local mode
    mode=$(stat -c %a "$state_file" 2>/dev/null) || return 1
    [[ "$mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#077) == 0 )) || return 1
    if [[ -n "$expected_file" ]]; then
        validate_services_state_file "$expected_file" || return 1
        [[ "$(stat -c %u:%g "$expected_file" 2>/dev/null || true)" == 0:0 ]] || return 1
        mode=$(stat -c %a "$expected_file" 2>/dev/null) || return 1
        [[ "$mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#077) == 0 )) || return 1
        [[ "$(awk -F'|' '{print $1}' "$state_file" | sort)" == "$(awk -F'|' '{print $1}' "$expected_file" | sort)" ]] || return 1
    fi

    # Preflight the complete expected post-state before changing any service.
    # A mismatch means another actor changed shared service state; never overwrite
    # that state with an A-Box rollback snapshot.
    if [[ -n "$expected_file" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ -z "$line" ]] && continue
            IFS='|' read -r srv _ _ extra <<< "$line"
            [[ -z "${extra:-}" ]] || return 1
            local expected_line current_state
            expected_line="$line"
            current_state=$(managed_service_state_value "$srv") || return 2
            [[ "$current_state" == "$expected_line" ]] || return 2
        done < "$expected_file"
    fi

    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" ]] && continue
        IFS='|' read -r srv active enabled extra <<< "$line"
        [[ -z "${extra:-}" ]] || return 1
        case "$srv" in
            xray|sing-box|hysteria|shadowsocks|xray-latest) ;;
            *) return 1 ;;
        esac
        [[ "$active" =~ ^[01]$ && "$enabled" =~ ^(enabled|enabled-runtime|indirect|disabled)$ ]] || return 1
        case "$seen_srvs" in *"|$srv|"*) return 1 ;; esac
        seen_srvs+="$srv|"
        abox_owns_service "$srv" || return 1

        # R1-13-F5/R3C13-03: observe the applier's own before-state
        # for every service (not only when a preflight file is given), so
        # change tracking below does not depend on the preflight path.
        local current_state_before
        current_state_before=$(managed_service_state_value "$srv") || return 1
        if [[ -n "$expected_file" ]]; then
            local expected_state_before
            expected_state_before=$(awk -F'|' -v target="$srv" '$1 == target {print; found=1; exit} END {if (!found) exit 1}' "$expected_file") || return 2
            [[ "$current_state_before" == "$expected_state_before" ]] || return 2
        fi

        # 07a-M1: record the applier's own before-state (observed just
        # before this service is changed) so rollback restores the
        # state the applier actually saw, not the wrapper's
        # pre-capture, which may already be stale. A failed journal
        # append returns the distinct status 3, like the observed /
        # changed appends below.
        if [[ -n "$before_observed_file" ]]; then
            printf '%s\n' "$current_state_before" >> "$before_observed_file" || return 3
        fi

        # Apply with a failure flag instead of immediate returns, so a
        # partial mutation (e.g. enable ok, start failed) is still
        # recorded below as an applier change to roll back.
        local apply_rc=0 post_state
        if [[ "${INIT_SYS:-}" == systemd ]]; then
            systemctl daemon-reload >/dev/null 2>&1 || apply_rc=1
            if (( apply_rc == 0 )); then
                case "$enabled" in
                    enabled) systemctl enable "$srv" >/dev/null 2>&1 || apply_rc=1 ;;
                    enabled-runtime) systemctl disable "$srv" >/dev/null 2>&1 || apply_rc=1; if (( apply_rc == 0 )); then systemctl enable --runtime "$srv" >/dev/null 2>&1 || apply_rc=1; fi; if (( apply_rc == 0 )); then [[ "$(systemctl is-enabled "$srv" 2>/dev/null)" == enabled-runtime ]] || apply_rc=1; fi ;;
                    disabled) systemctl disable "$srv" >/dev/null 2>&1 || apply_rc=1; if (( apply_rc == 0 )); then systemctl disable --runtime "$srv" >/dev/null 2>&1 || apply_rc=1; fi; if (( apply_rc == 0 )); then [[ "$(systemctl is-enabled "$srv" 2>/dev/null)" == disabled ]] || apply_rc=1; fi ;;
                    indirect)
                        # R9C13-03: snapshot state is indirect (enabled only
                        # via another unit's Also=/wants link). Never create
                        # a direct enablement: drop one only if it appeared
                        # after the snapshot; otherwise leave enablement
                        # alone (post-state check below accepts indirect or
                        # disabled, i.e. "not directly enabled").
                        # R50-M2: a runtime-only direct enablement
                        # (enabled-runtime) is direct enablement too:
                        # drop it with disable --runtime, or the
                        # post-state check below (indirect or disabled)
                        # fails the restore.
                        if [[ "$(systemctl show -p UnitFileState --value "$srv" 2>/dev/null)" == enabled ]]; then
                            systemctl disable "$srv" >/dev/null 2>&1 || apply_rc=1
                        elif [[ "$(systemctl show -p UnitFileState --value "$srv" 2>/dev/null)" == enabled-runtime ]]; then
                            systemctl disable --runtime "$srv" >/dev/null 2>&1 || apply_rc=1
                        fi ;;
                esac
            fi
            if (( apply_rc == 0 )); then
                if [[ "$active" == 1 ]]; then
                    systemctl start "$srv" >/dev/null 2>&1 || systemctl restart "$srv" >/dev/null 2>&1 || apply_rc=1
                else
                    systemctl stop "$srv" >/dev/null 2>&1 || apply_rc=1
                fi
            fi
        elif [[ "${INIT_SYS:-}" == openrc ]]; then
            if (( apply_rc == 0 )); then
                if [[ "$enabled" == enabled ]]; then
                    rc-update add "$srv" default >/dev/null 2>&1 || apply_rc=1
                elif rc-update show default 2>/dev/null | grep -Eq "(^|[[:space:]])${srv}([[:space:]]|$)"; then
                    rc-update del "$srv" default >/dev/null 2>&1 || apply_rc=1
                fi
            fi
            if (( apply_rc == 0 )); then
                if [[ "$active" == 1 ]]; then
                    rc-service "$srv" start >/dev/null 2>&1 9>&- 10>&- || rc-service "$srv" restart >/dev/null 2>&1 9>&- 10>&- || apply_rc=1
                else
                    rc-service "$srv" stop >/dev/null 2>&1 || apply_rc=1
                fi
            fi
        else
            apply_rc=1
        fi
        # Record only an observable change by this applier: compare the
        # post-attempt state with the applier's own before-state. A
        # preflight failure (return 2 above) never reaches here, so a
        # service the applier never touched is never recorded.
        post_state=$(managed_service_state_value "$srv" 2>/dev/null) || post_state=''
        # R12-06/R12-07: record the applier's own observation BEFORE
        # the apply_rc return and the target-state verification below,
        # so a failed command can still leave a usable post-state for
        # rollback. A failed post-state query means "possibly
        # changed", never "unchanged": record the service as changed.
        # A failed journal append returns the distinct status 3, so
        # the caller can tell a journal failure from an ordinary
        # apply failure and must not take the empty-journal path.
        if [[ -n "$observed_file" && -n "$post_state" ]]; then
            printf '%s\n' "$post_state" >> "$observed_file" || return 3
        fi
        if [[ -n "$changed_file" ]]; then
            if [[ -n "$post_state" ]]; then
                if [[ "$post_state" != "$current_state_before" ]]; then
                    printf '%s\n' "$srv" >> "$changed_file" || return 3
                fi
            else
                printf '%s\n' "$srv" >> "$changed_file" || return 3
            fi
        fi
        (( apply_rc == 0 )) || return 1
        local restored_srv restored_active restored_enabled restored_extra
        IFS='|' read -r restored_srv restored_active restored_enabled restored_extra <<< "$post_state"
        if [[ "$enabled" == indirect ]]; then
            # R9C13-03: indirect restores to "not directly enabled". The
            # Also= source link is outside A-Box control: if it survives,
            # post-state is indirect; if it is gone, disabled. Both are
            # accepted; a direct enablement is never accepted.
            [[ -z "${restored_extra:-}" && "$restored_srv" == "$srv" && "$restored_active" == "$active" && ( "$restored_enabled" == indirect || "$restored_enabled" == disabled ) ]] || return 1
            # 2mb residual: indirect restored as disabled means the Also=
            # source link is gone (boot policy silently differs from the
            # snapshot). Never re-enable directly and never recreate the
            # foreign link — warn loudly, naming the candidate Also=
            # source(s) still discoverable, so the operator can act.
            if [[ "$restored_enabled" == disabled ]]; then
                local _also_sources=''
                _also_sources=$(managed_service_also_sources "$srv" 2>/dev/null | tr '\n' ' ' || true)
                _also_sources=${_also_sources% }
                msg "${YELLOW}[!] ${srv}: snapshot was indirect but restore left it disabled — the Also= source link is gone, so ${srv} will no longer start at boot via that link. Also= source candidate(s): ${_also_sources:-unknown}. Re-enable the source unit, or enable ${srv} directly, if boot-start is still wanted.${NC}" || true
            fi
        else
            [[ -z "${restored_extra:-}" && "$restored_srv" == "$srv" && "$restored_active" == "$active" && "$restored_enabled" == "$enabled" ]] || return 1
        fi
    done < "$state_file"
}

restore_managed_service_state() {
    local state_file="${1:-}" expected_file="${2:-}" tx_dir before_file post_file changed_file observed_file before_observed_file line srv before after rc=0
    [[ -r "$state_file" && -f "$state_file" && ! -L "$state_file" ]] || return 1
    # G8-4: an empty state file records no service to apply. Restore
    # flows gate on validate_extracted_backup_content first, which admits
    # an empty file only for a tree with no managed service (a fresh host
    # or a converted legacy archive whose services are config-only); the
    # R1-06c strictness of validate_services_state_file still applies to
    # every non-empty file. Journal callers pass non-empty snapshots, or
    # an empty journal meaning "nothing changed" -- also a correct no-op.
    if [[ ! -s "$state_file" ]]; then return 0; fi
    validate_services_state_file "$state_file" || return 1
    tx_dir=$(mktemp -d /run/A-Box-service-restore.XXXXXX) || return 1
    chmod 700 "$tx_dir" || { rm -rf -- "$tx_dir"; return 1; }
    before_file="$tx_dir/before.state"; post_file="$tx_dir/post.state"
    : > "$before_file" || { rm -rf -- "$tx_dir"; return 1; }
    while IFS='|' read -r srv _active _enabled extra || [[ -n "$srv" ]]; do
        [[ -n "$srv" ]] || continue
        [[ -z "${extra:-}" ]] || { rm -rf -- "$tx_dir"; return 1; }
        before=$(managed_service_state_value "$srv" 2>/dev/null) || { rm -rf -- "$tx_dir"; return 1; }
        printf '%s\n' "$before" >> "$before_file" || { rm -rf -- "$tx_dir"; return 1; }
    done < "$state_file"
    chmod 600 "$before_file" || { rm -rf -- "$tx_dir"; return 1; }
    changed_file="$tx_dir/changed.services"
    : > "$changed_file" || { rm -rf -- "$tx_dir"; return 1; }
    chmod 600 "$changed_file" || { rm -rf -- "$tx_dir"; return 1; }
    observed_file="$tx_dir/observed.state"
    : > "$observed_file" || { rm -rf -- "$tx_dir"; return 1; }
    chmod 600 "$observed_file" || { rm -rf -- "$tx_dir"; return 1; }
    before_observed_file="$tx_dir/before-observed.state"
    : > "$before_observed_file" || { rm -rf -- "$tx_dir"; return 1; }
    chmod 600 "$before_observed_file" || { rm -rf -- "$tx_dir"; return 1; }

    if _apply_managed_service_state_file "$state_file" "$expected_file" "$changed_file" "$observed_file" "$before_observed_file"; then
        rm -rf -- "$tx_dir" || return 1
        return 0
    else
        rc=$?
    fi

    if (( rc == 3 )); then
        # R12-06: the applier could not record its change journal
        # (changed/observed append failed), so the journal may be
        # incomplete. Never take the empty-journal shortcut below:
        # preserve the transaction for operator recovery and do not
        # attempt a rollback against an unverified journal.
        printf '%s\n' "A-Box service restore failed; service-change journal could not be recorded, recovery state preserved at $tx_dir" >&2
        return 1
    fi

    # Roll back ONLY services this restore itself changed (as recorded
    # by the applier). A service the applier never touched is never
    # rolled back, no matter what shape its live state has: F5's admin
    # enable-only and R3C13-03's admin stop both produce states that the
    # old shape matcher mistook for applier work.
    if [[ ! -s "$changed_file" ]]; then
        # The applier changed nothing (typically a preflight-only
        # conflict): there is nothing to roll back. Outside changes
        # observed here are left untouched.
        rm -rf -- "$tx_dir" || return 1
        return "$rc"
    fi

    # Capture the exact observable intermediate state for the rollback
    # preflight and for reporting outside changes; if any query fails,
    # preserve the recovery snapshot instead of guessing.
    : > "$post_file" || { printf '%s\n' "A-Box service restore failed; recovery state preserved at $tx_dir" >&2; return 1; }
    while IFS='|' read -r srv _active _enabled extra || [[ -n "$srv" ]]; do
        [[ -n "$srv" ]] || continue
        after=$(managed_service_state_value "$srv" 2>/dev/null) || { printf '%s\n' "A-Box service restore failed; state query unavailable, recovery state preserved at $tx_dir" >&2; return 1; }
        printf '%s\n' "$after" >> "$post_file" || { printf '%s\n' "A-Box service restore failed; recovery state preserved at $tx_dir" >&2; return 1; }
    done < "$state_file"
    chmod 600 "$post_file" || { printf '%s\n' "A-Box service restore failed; recovery state preserved at $tx_dir" >&2; return 1; }


    # Roll back the recorded services only, to their pre-restore
    # values; the rollback applier's own preflight (current == post)
    # guards against rolling back over a newer outside change.
    local rb_before rb_post excluded=''
    rb_before="$tx_dir/rollback-before.state"; rb_post="$tx_dir/rollback-post.state"
    : > "$rb_before" || { printf '%s\n' "A-Box service restore rollback incomplete or conflicted; recovery state preserved at $tx_dir" >&2; return 1; }
    : > "$rb_post" || { printf '%s\n' "A-Box service restore rollback incomplete or conflicted; recovery state preserved at $tx_dir" >&2; return 1; }
    while IFS='|' read -r srv _active _enabled extra || [[ -n "$srv" ]]; do
        [[ -n "$srv" ]] || continue
        local b_line p_line
        b_line=$(awk -F'|' -v target="$srv" '$1 == target {print; exit}' "$before_file") || b_line=''
        if grep -qxF "$srv" "$changed_file" 2>/dev/null; then
            # R12-07: the rollback expectation comes ONLY from the
            # applier's own observation. A later live query must never
            # be adopted as the expected post-state. A changed service
            # with no (or no unique) observation has an unknown
            # post-state: preserve the transaction, do not roll back.
            local obs_count
            obs_count=$(grep -c "^${srv}|" "$observed_file" 2>/dev/null || true)
            if [[ "$obs_count" != 1 ]]; then
                printf '%s\n' "A-Box service restore failed; no recorded post-state for changed service $srv, recovery state preserved at $tx_dir" >&2
                return 1
            fi
            p_line=$(awk -F'|' -v target="$srv" '$1 == target {print; exit}' "$observed_file") || p_line=''
            # 07a-M1: the rollback baseline is the applier's own
            # before-state, recorded just before this service was
            # changed -- not the wrapper's pre-capture in before_file,
            # which may already be stale. A changed service with no
            # (or no unique) before-state has an unknown baseline:
            # preserve the transaction, do not roll back.
            local bo_count bo_line
            bo_count=$(grep -c "^${srv}|" "$before_observed_file" 2>/dev/null || true)
            if [[ "$bo_count" != 1 ]]; then
                printf '%s\n' "A-Box service restore failed; no recorded before-state for changed service $srv, recovery state preserved at $tx_dir" >&2
                return 1
            fi
            bo_line=$(awk -F'|' -v target="$srv" '$1 == target {print; exit}' "$before_observed_file") || bo_line=''
            printf '%s\n' "$bo_line" >> "$rb_before" || { printf '%s\n' "A-Box service restore rollback incomplete or conflicted; recovery state preserved at $tx_dir" >&2; return 1; }
            printf '%s\n' "$p_line" >> "$rb_post" || { printf '%s\n' "A-Box service restore rollback incomplete or conflicted; recovery state preserved at $tx_dir" >&2; return 1; }
        else
            # Not changed by this restore: compare the live
            # re-capture against before-state only to REPORT outside
            # changes. These diagnostic values never authorise a
            # rollback.
            p_line=$(awk -F'|' -v target="$srv" '$1 == target {print; exit}' "$post_file") || p_line=''
            if [[ "$p_line" != "$b_line" ]]; then
                # Not changed by this restore but moved by an outside actor
                # during the failure: leave it and report it.
                excluded+="$srv "
            fi
        fi
    done < "$state_file"
    chmod 600 "$rb_before" "$rb_post" || { printf '%s\n' "A-Box service restore rollback incomplete or conflicted; recovery state preserved at $tx_dir" >&2; return 1; }
    if [[ -s "$rb_before" ]]; then
        if ! _apply_managed_service_state_file "$rb_before" "$rb_post"; then
            printf '%s\n' "A-Box service restore rollback incomplete or conflicted; recovery state preserved at $tx_dir" >&2
            return 1
        fi
    fi
    if [[ -n "$excluded" ]]; then
        printf '%s\n' "A-Box service restore rollback partial: services changed by an outside actor during restore were left untouched: ${excluded% }; recovery state preserved at $tx_dir" >&2
        return 1
    fi
    rm -rf -- "$tx_dir" || return 1
    return "$rc"
}

extract_abox_iptables_rules() {
    local snapshot="$1" mode="${2:-all}" include_input="${3:-0}"
    [[ "$include_input" == 0 || "$include_input" == 1 ]] || return 1
    awk -v mode="$mode" -v include_input="$include_input" '''
      /^\*/ {table=$0; input_policy=""; input_seen=0; next} /^COMMIT$/ {next}
      include_input && table=="*filter" && $1==":INPUT" {
        if (++input_seen > 1 ||
            $0 !~ /^:INPUT[ \t]+(ACCEPT|DROP)([ \t]+\[[0-9]+:[0-9]+\])?[ \t]*$/) {
          bad=1
          exit 1
        }
        input_policy=$2
        next
      }
      /^-A / {
        base=($0 ~ /-m comment --comment "?A-Box-[0-9]+(:[0-9]+)?-(tcp|udp)(:A-Box-tmp-[0-9]+-[0-9]+)?"?([ \t\r]|$)/)
        wl=($0 ~ /-m comment --comment "?A-Box-[0-9]+-(tcp|udp)-WL6?(:A-Box-tmp-[0-9]+-[0-9]+)?"?([ \t\r]|$)/)
        drop=($0 ~ /-m comment --comment "?A-Box-[0-9]+-(tcp|udp)-DROP6?(:A-Box-tmp-[0-9]+-[0-9]+)?"?([ \t\r]|$)/)
        hop=($0 ~ /-m comment --comment "?A-Box-HY2-HOP"?([ \t\r]|$)/)
        owned=(base || wl || drop || hop)
        special=(wl || drop || hop)
        if ((mode=="all" && owned) || special) {
          gsub(/:A-Box-tmp-[0-9]+-[0-9]+/, "")
          _k = table SUBSEP $0
          if (_k in seen) next
          seen[_k] = 1
          if (table!=emitted) {if (emitted!="") print "COMMIT"; print table; if (include_input && table=="*filter" && input_policy!="") print ":INPUT " input_policy " [0:0]"; emitted=table}
          print
        }
      }
      END {if (bad) exit 1; if (emitted!="") print "COMMIT"}
    ''' "$snapshot"
}

capture_abox_iptables_snapshot() {
    local out="$1" family="${2:-4}" cmd all
    [[ "$family" == 6 ]] && cmd=ip6tables-save || cmd=iptables-save
    if ! command -v "$cmd" >/dev/null 2>&1; then
        [[ "$family" == 6 ]] && ! host_has_usable_ipv6 || return 1
        : > "$out" || return 1
        return 0
    fi
    all=$(mktemp) || return 1
    if ! "$cmd" > "$all" 2>/dev/null; then
        rm -f "$all"
        if [[ "$family" == 6 ]] && ! host_has_usable_ipv6; then
            : > "$out" || return 1
            return 0
        fi
        return 1
    fi
    extract_abox_iptables_rules "$all" all > "$out" || { rm -f "$all"; return 1; }
    # Q3-1: anchor each owned rule to its live neighbours at capture
    # time, so a later restore can put a DROP back before a wide
    # foreign ACCEPT added after the snapshot (which the old
    # append-at-end restore left shadowed). The anchors ride as `#`
    # comment lines, so extract_abox_iptables_rules and every other
    # snapshot consumer keep ignoring them; a snapshot without
    # anchors restores exactly as before. Anchor computation must
    # never fail the capture: any failure keeps the anchor-less
    # snapshot. The python step reads the FULL save ($all) for
    # neighbour order and the extracted file ($out) for the owned
    # set; predecessor = the immediately preceding live rule (or
    # HEAD when the owned rule led its chain), successor = the next
    # FOREIGN live rule after it (owned neighbours are the same
    # block, not bounds). Rule texts are base64 (no spaces) so the
    # anchor line stays field-parseable; the two trailing fields are
    # the pred/succ occurrence numbers among identical-text rules
    # in the chain (claim 3; old 7-field anchors read as 0).
    local _anchored=''
    if _anchored=$(mktemp 2>/dev/null) && python3 -I - "$all" "$out" > "$_anchored" 2>/dev/null <<'PY_ABOX_ANCHOR' && [[ -s "$_anchored" ]]; then
import base64, re, sys
full_path, ext_path = sys.argv[1], sys.argv[2]
tmp_re = re.compile(r':A-Box-tmp-[0-9]+-[0-9]+')
def strip(line):
    return tmp_re.sub('', line)
def b64(s):
    return base64.b64encode(s.encode()).decode()
live = {}
table = ''
for raw in open(full_path, errors='replace'):
    line = raw.rstrip('\n').rstrip('\r')
    if line.startswith('*'):
        table = line[1:]
    elif line == 'COMMIT':
        table = ''
    elif line.startswith('-A '):
        chain = line[3:].split(' ', 1)[0]
        live.setdefault((table, chain), []).append(strip(line))
ext_lines = open(ext_path, errors='replace').read().splitlines()
owned = set([ln for ln in ext_lines if ln.startswith('-A ')])
used = {}
table = ''
out = []
for line in ext_lines:
    if line.startswith('*'):
        table = line[1:]
        out.append(line)
    elif line == 'COMMIT':
        table = ''
        out.append(line)
    elif line.startswith('-A '):
        chain = line[3:].split(' ', 1)[0]
        key = (table, chain)
        rules = live.get(key, [])
        start = used.get(key, 0)
        idx = -1
        for j in range(start, len(rules)):
            if rules[j] == line:
                idx = j
                break
        if idx >= 0:
            used[key] = idx + 1
            if idx > 0:
                pred = b64(rules[idx - 1])
                # GPT focused review (sol, 20261204) claim 3: rule
                # text alone is ambiguous when the same foreign rule
                # occurs twice in a chain -- record the anchor's
                # occurrence number among identical-text rules, so
                # restore resolves the Nth live occurrence, not the
                # first match. HEAD needs no occurrence.
                pred_occ = rules[:idx - 1].count(rules[idx - 1])
            else:
                pred = 'HEAD'
                pred_occ = 0
            succ = '-'
            succ_occ = 0
            succ2 = '-'
            succ2_occ = 0
            for j in range(idx + 1, len(rules)):
                if rules[j] not in owned:
                    succ = b64(rules[j])
                    succ_occ = rules[:j].count(rules[j])
                    # Re-review claim 3: if the recorded successor
                    # disappears, the deny-floor bound widens to the
                    # chain end and a pre-existing deny after it is
                    # misread as new. Record a backup foreign
                    # successor (the next foreign rule after succ)
                    # with its occurrence; it bounds the interval
                    # when succ is gone. '-' means no foreign rule
                    # followed succ at capture (or succ itself was
                    # '-', i.e. a captured tail).
                    for k in range(j + 1, len(rules)):
                        if rules[k] not in owned:
                            succ2 = b64(rules[k])
                            succ2_occ = rules[:k].count(rules[k])
                            break
                    break
            # Re-review round 4 claim 1: a sole surviving
            # predecessor-text rule may be a LATER duplicate that
            # sat after the successor at capture, not the
            # predecessor itself. Record whether the predecessor
            # text occurs again after the primary successor, so
            # restore does not mistake that later copy for the
            # predecessor and clear a valid successor. HEAD has
            # no predecessor text; no successor means no
            # after-successor position to check.
            postdup = 0
            if idx > 0 and succ != '-':
                for j2 in range(j + 1, len(rules)):
                    if rules[j2] == rules[idx - 1]:
                        postdup = 1
                        break
            out.append('# ABOX-ANCHOR %s %s %s %s %s %d %d %s %d %d' % (table, chain, b64(line), pred, succ, pred_occ, succ_occ, succ2, succ2_occ, postdup))
        out.append(line)
    else:
        out.append(line)
sys.stdout.write('\n'.join(out) + ('\n' if out else ''))
PY_ABOX_ANCHOR
        mv -f -- "$_anchored" "$out" 2>/dev/null || rm -f -- "$_anchored"
    else
        rm -f -- "${_anchored:-}" 2>/dev/null || true
    fi
    rm -f "$all"
    return 0
}

restore_abox_iptables_snapshot() {
    local snapshot="$1" family="${2:-4}" mode="${3:-all}" ipt tmp
    local _table='' _chain='' _rest='' _args='' _line='' _live_out='' _pair='' _p=''
    local -a _snap_tables=() _snap_chains=() _snap_rules=() _pairs=() _live=() _argv=() _new_live=() _a_f=()
    local -A _anch=()
    local _i=0 _j=0 _k=0 _m=0 _pos=-1 _ins=0 _found=0 _seen=0 _follow=-1 _at=0
    local _a_table='' _a_chain='' _a_b64='' _a_pend_pred='' _a_pend_succ='' _a_pend_pocc='' _a_pend_socc='' _a_pend_succ2='' _a_pend_socc2='' _a_pend_postdup='' _anch_b64='' _anch_val='' _anch_pred='' _anch_succ='' _anch_pocc=0 _anch_socc=0 _anch_succ2='' _anch_socc2=0 _anch_postdup=0 _anch_dec='' _anch_placed=0 _a_dummy='' _anch_pred_hit=0 _pred_idx=-1 _succ_idx=-1 _succ2_idx=-1 _deny_floor=-1 _anch_unsafe=0 _is_acc=0 _is_foreign=0 _occ_n=0 _occ_want=0 _occ_first=-1 _occ_total=0 _idx_found=-1 _succ_bound=0 _p_ins=-1 _block_follow=-1 _b_b64='' _b_val='' _b_p='' _b_s='' _b_po='' _b_so='' _b_s2='' _b_s2o='' _deq='' _line_deq='' _succ_text='' _succ2_text='' _succ_total=0 _succ2_total=0 _retain=0 _own_deny_idx=-1 _clamp_ok=1
    [[ "$family" == 6 ]] && ! host_has_usable_ipv6 && return 0
    [[ -s "$snapshot" ]] || return 0
    if [[ "$family" == 6 ]]; then ipt=ip6tables; else ipt=iptables; fi
    tmp=$(mktemp) || return 1
    extract_abox_iptables_rules "$snapshot" "$mode" > "$tmp" || { rm -f "$tmp"; return 1; }
    # GPT-B1 (residuals-20261202 gpt1): the old `iptables-restore -w
    # --noflush` appended every missing rule to the END of its chain,
    # so a restored ACCEPT landed after a DROP that the snapshot
    # places after it, and the ACCEPT was shadowed while the restore
    # reported success (the post-restore check only verified presence
    # + count). Restore each missing rule at its snapshot position
    # instead: walk the snapshot rules in order per (table, chain)
    # against the live listing, and `iptables -I <chain> <n>` each
    # missing rule directly after its nearest preceding snapshot rule
    # already live (chain head when there is none). Rules already
    # live are anchors, never duplicated. A failed insert fails
    # closed (the caller verifies and records it); a partial insert
    # is possible, exactly as a partial iptables-restore was.
    # Inline: this function is extracted alone by fixtures, so no
    # helper defined elsewhere in this file may be used here.
    if grep -q '^\*' "$tmp"; then
        command -v "$ipt" >/dev/null 2>&1 || { rm -f "$tmp"; return 1; }
        while IFS= read -r _line || [[ -n "$_line" ]]; do
            case "$_line" in
                \**) _table="${_line#\*}" ;;
                COMMIT) _table='' ;;
                -A\ *)
                    [[ -n "$_table" ]] || { rm -f "$tmp"; return 1; }
                    _rest="${_line#-A }"
                    _chain="${_rest%% *}"
                    _snap_tables+=("$_table")
                    _snap_chains+=("$_chain")
                    _snap_rules+=("$_line")
                    ;;
            esac
        done < "$tmp"
        # Q3-1: read the `# ABOX-ANCHOR` lines from the RAW snapshot
        # (extract drops `#` lines, so they are not in $tmp). Key is
        # table|chain|base64(rule); value is "<pred> <succ> <pocc>
        # <socc> <succ2> <socc2> <postdup>". postdup is 1 when the
        # predecessor text also occurred after the primary successor
        # at capture (re-review round 4 claim 1); old anchors
        # without it read as 0. The key cannot collide: extract
        # dedups owned rules by (table, rule text), so within one
        # (table, chain) snapshot rule texts are unique (re-review
        # round 2 claim 3 falsified on this ground -- identical
        # owned rules collapse to one snapshot rule, so no
        # occurrence-keyed map is needed). A pending anchor attaches
        # to the next -A line; a table header or COMMIT clears it. A
        # snapshot without anchors leaves the map empty and restores
        # exactly as before. Old 7-field anchors (no occurrence
        # fields) read as occurrence 0, i.e. first match, exactly as
        # before; old 9-field anchors read succ2 as '-', i.e. no
        # backup bound, exactly as before.
        _a_pend_pred=''; _a_pend_succ=''; _a_pend_pocc=''; _a_pend_socc=''; _a_pend_succ2=''; _a_pend_socc2=''; _a_pend_postdup=''; _a_b64=''
        while IFS= read -r _line || [[ -n "$_line" ]]; do
            case "$_line" in
                \#\ ABOX-ANCHOR\ *)
                    _a_f=()
                    read -ra _a_f <<< "$_line" || { _a_pend_pred=''; _a_pend_succ=''; _a_pend_pocc=''; _a_pend_socc=''; _a_pend_succ2=''; _a_pend_socc2=''; _a_pend_postdup=''; }
                    _a_table="${_a_f[2]:-}"; _a_chain="${_a_f[3]:-}"; _a_b64="${_a_f[4]:-}"
                    _a_pend_pred="${_a_f[5]:-}"; _a_pend_succ="${_a_f[6]:-}"
                    _a_pend_pocc="${_a_f[7]:-0}"; _a_pend_socc="${_a_f[8]:-0}"
                    _a_pend_succ2="${_a_f[9]:--}"; _a_pend_socc2="${_a_f[10]:-0}"
                    _a_pend_postdup="${_a_f[11]:-0}"
                    ;;
                -A\ *)
                    if [[ -n "$_a_pend_pred" && -n "$_a_pend_succ" && -n "$_a_b64" ]]; then
                        _anch["${_a_table}|${_a_chain}|${_a_b64}"]="$_a_pend_pred $_a_pend_succ ${_a_pend_pocc:-0} ${_a_pend_socc:-0} ${_a_pend_succ2:--} ${_a_pend_socc2:-0} ${_a_pend_postdup:-0}"
                    fi
                    _a_pend_pred=''; _a_pend_succ=''; _a_pend_pocc=''; _a_pend_socc=''; _a_pend_succ2=''; _a_pend_socc2=''; _a_pend_postdup=''; _a_b64=''
                    ;;
                *) _a_pend_pred=''; _a_pend_succ=''; _a_pend_pocc=''; _a_pend_socc=''; _a_pend_succ2=''; _a_pend_socc2=''; _a_pend_postdup=''; _a_b64='' ;;
            esac
        done < "$snapshot"
        for (( _i=0; _i<${#_snap_rules[@]}; _i++ )); do
            _pair="${_snap_tables[$_i]}|${_snap_chains[$_i]}"
            _seen=0
            for _p in "${_pairs[@]}"; do
                [[ "$_p" == "$_pair" ]] && _seen=1 && break
            done
            (( _seen == 0 )) && _pairs+=("$_pair")
        done
        for _pair in "${_pairs[@]}"; do
            _table="${_pair%%|*}"; _chain="${_pair#*|}"
            _live_out=$("$ipt" -t "$_table" -S "$_chain" 2>/dev/null) || { rm -f "$tmp"; return 1; }
            _live=()
            while IFS= read -r _line || [[ -n "$_line" ]]; do
                case "$_line" in -A\ *) _live+=("$_line") ;; esac
            done <<< "$_live_out"
            _pos=-1
            for (( _i=0; _i<${#_snap_rules[@]}; _i++ )); do
                [[ "${_snap_tables[$_i]}" == "$_table" && "${_snap_chains[$_i]}" == "$_chain" ]] || continue
                _line="${_snap_rules[$_i]}"
                _found=0
                for (( _j=0; _j<${#_live[@]}; _j++ )); do
                    if [[ "${_live[$_j]}" == "$_line" ]]; then _pos="$_j"; _found=1; break; fi
                done
                (( _found == 1 )) && continue
                # Q3-1: anchor-first positioning. The capture-time
                # neighbours bound the snapshot position: insert
                # right after a live predecessor anchor, or right
                # before a live foreign-successor anchor. That
                # reproduces the captured order against foreign
                # rules added later -- a DROP lands before a wide
                # ACCEPT that arrived after the snapshot instead of
                # being appended behind it and shadowed. Guards:
                # a HEAD predecessor only ever places a DROP at
                # chain position 1 (a DROP first is fail-closed; an
                # ACCEPT there would be the FW-01 bypass, so an
                # ACCEPT with a HEAD predecessor falls through to
                # the successor/owned logic below); an anchor whose
                # rule is no longer live, or undecodable, or
                # missing (old snapshot, no base64) falls through
                # to the existing owned-anchor logic, then append.
                # A predecessor anchor only moves _pos, so the
                # existing _pos branch below does the insert; a
                # HEAD/successor placement sets _ins/_at directly.
                # GPT focused review (sol, 20261204) claims 1-3:
                #  1. A predecessor anchor must not lift an ACCEPT
                #     over a foreign DROP/REJECT added after the
                #     snapshot inside the (pred, succ) interval
                #     (FW-01 class). A DROP keeps pred placement:
                #     a DROP before a new foreign rule is the Q3-1
                #     intent. The deny floor below is the highest
                #     live index of such a deny; an ACCEPT may only
                #     be placed strictly after it.
                #  2. A successor placement must respect a surviving
                #     owned successor from the same captured block:
                #     insert before the earlier of succ and the
                #     nearest following live owned rule, so a HEAD
                #     ACCEPT is not left behind its own DROP.
                #  3. Anchor lookup resolves the recorded
                #     occurrence among identical-text live rules,
                #     not the first match.
                # GPT focused re-review (sol, 20261204) claims 1-4:
                #  1. A deleted duplicate predecessor falls back to
                #     the sole surviving identical live rule.
                #  2. The succ clamp only follows an owned rule from
                #     the same captured block (shared succ anchor),
                #     not any following owned rule.
                #  3. A lost recorded successor is bounded by a
                #     backup foreign successor, not the chain end.
                #  4. "-j DROP"/"-j ACCEPT" inside a quoted comment
                #     is not a jump target; classify dequoted text.
                # GPT focused re-review round 2 (sol, 20261204):
                #  1. A backup bound at or before the predecessor
                #     must fall back to the chain end.
                #  2. The sole-survivor fallback applies only when
                #     no successor is usable (a live successor
                #     preserves the foreign rules between the
                #     duplicates).
                #  3. FALSIFIED (not fixed): text-keyed anchor lookup
                #     cannot collapse -- extract dedups owned rules
                #     by (table, rule text), so snapshot rule texts
                #     are unique per (table, chain). Identical owned
                #     rules collapse to one snapshot rule; see R7.
                #  4. Dequoting is escape-aware: a \" inside a
                #     comment must not manufacture a deny target.
                _anch_placed=0; _anch_pred_hit=0; _anch_unsafe=0
                _pred_idx=-1; _succ_idx=-1; _succ2_idx=-1; _deny_floor=-1
                _occ_total=0; _occ_first=-1
                _succ_text=''; _succ2_text=''; _succ_total=0; _succ2_total=0
                _retain=0
                _is_acc=0
                # Re-review claim 4: a "-j DROP" / "-j ACCEPT" inside
                # a quoted --comment is not a jump target. Strip
                # double-quoted segments before classifying the jump,
                # both here and in the deny-floor scan below. The
                # pattern is escape-aware (re-review round 2 claim
                # 4): a \" inside a comment must not end the quoted
                # segment early and manufacture a deny target.
                _line_deq=$(printf '%s' "$_line" | sed 's/"\(\\.\|[^"\\]\)*"//g' 2>/dev/null || printf '%s' "$_line")
                [[ "$_line_deq" == *' -j ACCEPT' || "$_line_deq" == *' -j ACCEPT '* ]] && _is_acc=1
                # Nearest following live owned rule (same table|
                # chain): the existing _follow fallback below (the
                # succ clamp now uses the same-block _block_follow
                # instead, re-review claim 2).
                _follow=-1
                for (( _m=_i+1; _m<${#_snap_rules[@]}; _m++ )); do
                    [[ "${_snap_tables[$_m]}" == "$_table" && "${_snap_chains[$_m]}" == "$_chain" ]] || continue
                    for (( _j=0; _j<${#_live[@]}; _j++ )); do
                        if [[ "${_live[$_j]}" == "${_snap_rules[$_m]}" ]]; then _follow="$_j"; break; fi
                    done
                    (( _follow >= 0 )) && break
                done
                if command -v base64 >/dev/null 2>&1; then
                    _anch_b64=$(printf '%s' "$_line" | base64 2>/dev/null | tr -d '\n' || true)
                    _anch_val="${_anch["$_table|$_chain|$_anch_b64"]:-}"
                    if [[ -n "$_anch_val" ]]; then
                        read -r _anch_pred _anch_succ _anch_pocc _anch_socc _anch_succ2 _anch_socc2 _anch_postdup <<< "$_anch_val" || true
                        _anch_pocc="${_anch_pocc:-0}"; _anch_socc="${_anch_socc:-0}"
                        _anch_succ2="${_anch_succ2:--}"; _anch_socc2="${_anch_socc2:-0}"
                        _anch_postdup="${_anch_postdup:-0}"
                        [[ "$_anch_pocc" =~ ^[0-9]+$ ]] || _anch_pocc=0
                        [[ "$_anch_socc" =~ ^[0-9]+$ ]] || _anch_socc=0
                        [[ "$_anch_socc2" =~ ^[0-9]+$ ]] || _anch_socc2=0
                        [[ "$_anch_postdup" == 1 ]] || _anch_postdup=0
                        # Resolve the recorded occurrences (claim 3).
                        if [[ "$_anch_pred" != '-' && "$_anch_pred" != 'HEAD' ]]; then
                            _anch_dec=$(printf '%s' "$_anch_pred" | base64 -d 2>/dev/null || true)
                            if [[ -n "$_anch_dec" ]]; then
                                _occ_n=0; _occ_want="$_anch_pocc"; _idx_found=-1; _occ_first=-1; _occ_total=0
                                for (( _j=0; _j<${#_live[@]}; _j++ )); do
                                    if [[ "${_live[$_j]}" == "$_anch_dec" ]]; then
                                        (( _occ_total == 0 )) && _occ_first="$_j"
                                        _occ_total=$(( _occ_total + 1 ))
                                        if (( _occ_n == _occ_want )); then _idx_found="$_j"; break; fi
                                        _occ_n=$(( _occ_n + 1 ))
                                    fi
                                done
                                _pred_idx="$_idx_found"
                            fi
                        fi
                        if [[ "$_anch_succ" != '-' ]]; then
                            _anch_dec=$(printf '%s' "$_anch_succ" | base64 -d 2>/dev/null || true)
                            if [[ -n "$_anch_dec" ]]; then
                                _succ_text="$_anch_dec"
                                _occ_n=0; _occ_want="$_anch_socc"; _idx_found=-1
                                for (( _j=0; _j<${#_live[@]}; _j++ )); do
                                    if [[ "${_live[$_j]}" == "$_anch_dec" ]]; then
                                        if (( _occ_n == _occ_want )); then _idx_found="$_j"; break; fi
                                        _occ_n=$(( _occ_n + 1 ))
                                    fi
                                done
                                _succ_idx="$_idx_found"
                            fi
                        fi
                        # Re-review claim 3: resolve the backup
                        # successor; it bounds the deny floor when
                        # the recorded successor disappeared.
                        if [[ "$_anch_succ2" != '-' ]]; then
                            _anch_dec=$(printf '%s' "$_anch_succ2" | base64 -d 2>/dev/null || true)
                            if [[ -n "$_anch_dec" ]]; then
                                _succ2_text="$_anch_dec"
                                _occ_n=0; _occ_want="$_anch_socc2"; _idx_found=-1
                                for (( _j=0; _j<${#_live[@]}; _j++ )); do
                                    if [[ "${_live[$_j]}" == "$_anch_dec" ]]; then
                                        if (( _occ_n == _occ_want )); then _idx_found="$_j"; break; fi
                                        _occ_n=$(( _occ_n + 1 ))
                                    fi
                                done
                                _succ2_idx="$_idx_found"
                            fi
                        fi
                        # Re-review round 5 claim 1: the postdup
                        # retention trusts the resolved successor
                        # pair to be the ORIGINALS. If a successor
                        # text occurs more than once live, the
                        # recorded occurrence may resolve to a NEW
                        # copy prepended before the original (the
                        # original still after the survivor) --
                        # retaining it would place the ACCEPT ahead
                        # of a new DROP. Count the live occurrences
                        # of each successor text; retention requires
                        # exactly one of each (fail-closed otherwise).
                        _succ_total=0; _succ2_total=0
                        for (( _j=0; _j<${#_live[@]}; _j++ )); do
                            [[ -n "$_succ_text" && "${_live[$_j]}" == "$_succ_text" ]] && _succ_total=$(( _succ_total + 1 ))
                            [[ -n "$_succ2_text" && "${_live[$_j]}" == "$_succ2_text" ]] && _succ2_total=$(( _succ2_total + 1 ))
                        done
                        # Re-review round 2 claim 2: the sole-survivor
                        # predecessor fallback (re-review claim 1)
                        # applies only when no successor is usable.
                        # A surviving copy may be the EARLIER
                        # duplicate, and the fallback would jump the
                        # rule ahead of a foreign allow that sat
                        # between the duplicates. A live successor
                        # places the rule before it instead, which
                        # preserves every foreign rule in between.
                        # Re-review round 3 claim 1: a successor that
                        # moved to or before the survivor no longer
                        # brackets the captured position -- it must
                        # not suppress the fallback or bound the
                        # floor. Treat it as unusable and recover
                        # the predecessor instead.
                        # Re-review round 4 claim 1: EXCEPT when the
                        # capture recorded a later duplicate of the
                        # predecessor text after the successor
                        # (postdup) and both successors still resolve
                        # in capture order before the sole survivor.
                        # Then the survivor is that later copy, the
                        # successor never moved, and it must be
                        # retained -- clearing it would drop the
                        # restored ACCEPT behind the successor DROP.
                        if (( _pred_idx < 0 && _occ_total == 1 && _succ_idx >= 0 && _succ_idx <= _occ_first )); then
                            # Re-review round 6: the postdup
                            # retention is split by target. An ACCEPT
                            # placed early is fail-OPEN, so it keeps
                            # both guards -- the successor pair must
                            # be unique (round 5) AND no non-anchor
                            # foreign DROP/REJECT may sit after the
                            # primary successor (round 6 claim 1: a
                            # unique REPLACEMENT pair, originals
                            # deleted, still passes the uniqueness
                            # check and would jump the ACCEPT over a
                            # DROP that preceded it at capture). A
                            # DROP/REJECT placed early is fail-CLOSED,
                            # so neither guard applies to it (round 6
                            # claim 2: the uniqueness requirement
                            # alone moved an owned DROP behind a
                            # foreign ACCEPT). Either ACCEPT failure
                            # falls back to the survivor/chain-end
                            # path below.
                            _retain=0
                            if (( _anch_postdup == 1 && _succ2_idx >= 0 && _succ_idx < _succ2_idx && _succ2_idx < _occ_first )); then
                                if (( _is_acc == 1 )); then
                                    _retain=1
                                    (( _succ_total == 1 && _succ2_total == 1 )) || _retain=0
                                    if (( _retain == 1 )); then
                                        for (( _j=_succ_idx+1; _j<${#_live[@]}; _j++ )); do
                                            [[ "${_live[$_j]}" == "$_succ_text" || "${_live[$_j]}" == "$_succ2_text" ]] && continue
                                            _deq=$(printf '%s' "${_live[$_j]}" | sed 's/"\(\\.\|[^"\\]\)*"//g' 2>/dev/null || printf '%s' "${_live[$_j]}")
                                            [[ "$_deq" == *' -j DROP' || "$_deq" == *' -j DROP '* || "$_deq" == *' -j REJECT' || "$_deq" == *' -j REJECT '* ]] || continue
                                            # A deny here vetoes
                                            # retention unless it is
                                            # an owned rule that comes
                                            # AFTER this rule in the
                                            # snapshot (round 7 claim
                                            # 1: an owned DROP/REJECT
                                            # that preceded this rule
                                            # at capture must stay
                                            # ahead of it; a later
                                            # owned rule does not
                                            # veto). Foreign denies
                                            # always veto.
                                            _is_foreign=1
                                            for (( _k=0; _k<${#_snap_rules[@]}; _k++ )); do
                                                if [[ "${_snap_tables[$_k]}" == "$_table" && "${_snap_chains[$_k]}" == "$_chain" && "${_snap_rules[$_k]}" == "${_live[$_j]}" ]]; then
                                                    if (( _k >= _i )); then _is_foreign=0; fi
                                                    break
                                                fi
                                            done
                                            (( _is_foreign == 0 )) && continue
                                            _retain=0; break
                                        done
                                    fi
                                else
                                    # DROP/REJECT (round 7 claim 2):
                                    # the placement anchor is the
                                    # primary successor, so IT must be
                                    # unambiguous -- a duplicated
                                    # successor lets the retained
                                    # insertion jump ahead of a rule
                                    # that updates state the DROP
                                    # tests (e.g. recent --set before
                                    # a recent --rcheck DROP). The
                                    # backup successor only bounds the
                                    # floor, which a DROP does not
                                    # use, so its duplication is still
                                    # tolerated (round 6 claim 2).
                                    (( _succ_total == 1 )) && _retain=1 || _retain=0
                                fi
                            fi
                            if (( _retain == 1 )); then
                                : # retain the unmoved successor
                            else
                                _succ_idx=-1; _pred_idx="$_occ_first"
                            fi
                        elif (( _pred_idx < 0 && _occ_total == 1 && _succ_idx < 0 )); then
                            _pred_idx="$_occ_first"
                        fi
                        # Deny floor for an ACCEPT (claim 1): the
                        # highest live index of a foreign DROP/REJECT
                        # strictly inside (pred, succ-bound]. Foreign
                        # = not in this chain's snapshot rules. At
                        # capture no foreign rule sat between pred and
                        # succ, so any such deny is new and the
                        # ACCEPT must land after it. The bound is the
                        # live successor; when it disappeared, the
                        # backup successor (re-review claim 3) -- a
                        # pre-existing deny at or after it was never
                        # inside the interval; only when no reliable
                        # bound survives does the interval widen to
                        # the chain end (fail-closed).
                        if (( _is_acc == 1 )); then
                            # Re-review round 2 claim 1: a backup bound
                            # at or before a resolved predecessor means
                            # the successor was moved ahead of the
                            # interval -- the bound no longer bounds
                            # anything, so use the chain end instead.
                            # Same root cause for the primary successor
                            # (round 3 claim 1): a successor reordered
                            # to or before the predecessor cannot bound
                            # the interval either -- fall through to the
                            # backup successor or the chain end.
                            if (( _succ_idx >= 0 && _succ_idx > _pred_idx )); then _succ_bound="$_succ_idx"; elif (( _succ2_idx >= 0 && _succ2_idx > _pred_idx )); then _succ_bound="$_succ2_idx"; else _succ_bound=${#_live[@]}; fi
                            for (( _j=0; _j<_succ_bound; _j++ )); do
                                (( _j > _pred_idx )) || continue
                                _deq=$(printf '%s' "${_live[$_j]}" | sed 's/"\(\\.\|[^"\\]\)*"//g' 2>/dev/null || printf '%s' "${_live[$_j]}")
                                [[ "$_deq" == *' -j DROP' || "$_deq" == *' -j DROP '* || "$_deq" == *' -j REJECT' || "$_deq" == *' -j REJECT '* ]] || continue
                                _is_foreign=1
                                for (( _k=0; _k<${#_snap_rules[@]}; _k++ )); do
                                    if [[ "${_snap_tables[$_k]}" == "$_table" && "${_snap_chains[$_k]}" == "$_chain" && "${_snap_rules[$_k]}" == "${_live[$_j]}" ]]; then _is_foreign=0; break; fi
                                done
                                (( _is_foreign == 1 )) && _deny_floor="$_j"
                            done
                            (( _deny_floor > _pred_idx )) && _anch_unsafe=1
                        fi
                        if (( _pred_idx >= 0 )); then
                            if (( _is_acc == 0 || _deny_floor <= _pred_idx )); then
                                _pos="$_pred_idx"; _anch_pred_hit=1
                            fi
                        elif [[ "$_anch_pred" == 'HEAD' && ( "$_line" == *' -j DROP' || "$_line" == *' -j DROP '* ) ]]; then
                            _ins=1; _at=0; _anch_placed=1
                        fi
                        if (( _anch_placed == 0 && _anch_pred_hit == 0 )) && (( _succ_idx >= 0 )); then
                            # Re-review claim 2: the succ clamp must
                            # only follow an owned rule from the SAME
                            # captured block -- a following owned rule
                            # sharing this rule's (succ, socc) anchor.
                            # A later owned rule that moved to the
                            # head belongs to another block; clamping
                            # to it would pull a DROP ahead of an
                            # earlier foreign allow. The _follow
                            # fallback below is left unchanged.
                            _block_follow=-1
                            for (( _m=_i+1; _m<${#_snap_rules[@]}; _m++ )); do
                                [[ "${_snap_tables[$_m]}" == "$_table" && "${_snap_chains[$_m]}" == "$_chain" ]] || continue
                                _b_b64=$(printf '%s' "${_snap_rules[$_m]}" | base64 2>/dev/null | tr -d '\n' || true)
                                _b_val="${_anch["$_table|$_chain|$_b_b64"]:-}"
                                [[ -n "$_b_val" ]] || break
                                read -r _b_p _b_s _b_po _b_so _b_s2 _b_s2o <<< "$_b_val" || true
                                _b_so="${_b_so:-0}"
                                [[ "$_b_so" =~ ^[0-9]+$ ]] || _b_so=0
                                [[ "$_b_s" == "$_anch_succ" && "$_b_so" == "$_anch_socc" ]] || break
                                for (( _j=0; _j<${#_live[@]}; _j++ )); do
                                    if [[ "${_live[$_j]}" == "${_snap_rules[$_m]}" ]]; then _block_follow="$_j"; break; fi
                                done
                                (( _block_follow >= 0 )) && break
                            done
                            _p_ins="$_succ_idx"
                            if (( _block_follow >= 0 && _block_follow < _p_ins )); then _p_ins="$_block_follow"; fi
                            if (( _is_acc == 0 || _p_ins > _deny_floor )); then
                                _ins=$(( _p_ins + 1 )); _at="$_p_ins"; _anch_placed=1
                            fi
                        fi
                    fi
                fi
                if (( _anch_placed == 0 )); then
                # Audit 20261203 FW-01: the snapshot holds only OWNED
                # rules, so it cannot anchor a foreign rule. The old
                # code inserted a rule with no live owned predecessor
                # at chain position 1 (_pos=-1 -> _ins=1), ahead of
                # EVERY live rule -- an owned ACCEPT then bypassed a
                # foreign DENY (fail2ban jump, admin DROP) that used
                # to precede it, silently changing policy. Anchor
                # instead: after the nearest preceding live owned
                # rule; else immediately before the nearest FOLLOWING
                # live owned rule (keeps snapshot order among owned
                # rules, the GPT-B1 fix); else append at the end
                # (a foreign DENY before it still applies -- the
                # fail-closed direction for an owned ACCEPT).
                # (_follow was computed above, before the anchor
                # block, so the succ path could use it as well.)
                if (( _pos >= 0 )); then
                    _ins=$(( _pos + 2 )); _at=$(( _pos + 1 ))
                elif (( _follow >= 0 )); then
                    _ins=$(( _follow + 1 )); _at="$_follow"
                else
                    _ins=$(( ${#_live[@]} + 1 )); _at=${#_live[@]}
                fi
                # GPT claim 1/2 follow-through: when the anchor
                # interval held a new foreign deny that no anchor
                # placement could clear (_anch_unsafe), the _follow
                # point above is the same unsafe spot. Guard the
                # fallback with the same floor; otherwise append
                # (fail-closed for an ACCEPT). A _pos at or after
                # the floor is safe (the insert lands past it).
                if (( _is_acc == 1 && _anch_unsafe == 1 )); then
                    if (( _pos >= 0 && _pos >= _deny_floor )); then
                        _ins=$(( _pos + 2 )); _at=$(( _pos + 1 ))
                    elif (( _follow >= 0 && _follow > _deny_floor )); then
                        _ins=$(( _follow + 1 )); _at="$_follow"
                    else
                        _ins=$(( ${#_live[@]} + 1 )); _at=${#_live[@]}
                    fi
                fi
                # Round 8 claim 1: the deny floor above counts
                # only FOREIGN denies, so a vetoed retention could
                # still land this rule ahead of a live OWNED deny
                # that preceded it at capture (the survivor
                # fallback only looks at the predecessor). Carry
                # the highest live index of such a deny as a lower
                # bound for the insertion.
                # Round 8 claim 2 (DROP only): the fallback must
                # not cross an unambiguous backup successor -- it
                # was after this rule at capture, so landing past
                # it can put a state-dependent DROP below the rule
                # that updates its state (e.g. recent --set before
                # a recent --rcheck DROP). The backup successor
                # must be unique for the bound to be trusted.
                _own_deny_idx=-1
                for (( _j=0; _j<${#_live[@]}; _j++ )); do
                    _deq=$(printf '%s' "${_live[$_j]}" | sed 's/"\(\\.\|[^"\\]\)*"//g' 2>/dev/null || printf '%s' "${_live[$_j]}")
                    [[ "$_deq" == *' -j DROP' || "$_deq" == *' -j DROP '* || "$_deq" == *' -j REJECT' || "$_deq" == *' -j REJECT '* ]] || continue
                    for (( _k=0; _k<${#_snap_rules[@]}; _k++ )); do
                        if [[ "${_snap_tables[$_k]}" == "$_table" && "${_snap_chains[$_k]}" == "$_chain" && "${_snap_rules[$_k]}" == "${_live[$_j]}" ]]; then
                            if (( _k < _i )); then _own_deny_idx="$_j"; fi
                            break
                        fi
                    done
                done
                if (( _own_deny_idx >= 0 && _at <= _own_deny_idx )); then
                    # Round 9: for a DROP/REJECT, the clamp must
                    # not move the rule past a foreign ACCEPT --
                    # that would let the ACCEPT shadow the DROP
                    # (the Q3-1 failure). The owned deny text may
                    # occur twice live (an extra copy appended
                    # after the snapshot), and the highest copy
                    # can sit behind a new ACCEPT. Keep the
                    # original fallback index in that case; the
                    # clamp is unchanged for ACCEPTs.
                    _clamp_ok=1
                    if (( _is_acc == 0 )); then
                        for (( _j=_at; _j<=_own_deny_idx; _j++ )); do
                            _deq=$(printf '%s' "${_live[$_j]}" | sed 's/"\(\\.\|[^"\\]\)*"//g' 2>/dev/null || printf '%s' "${_live[$_j]}")
                            # Foreign-ness: owned rules stay inside
                            # our own set.
                            _is_foreign=1
                            for (( _k=0; _k<${#_snap_rules[@]}; _k++ )); do
                                if [[ "${_snap_tables[$_k]}" == "$_table" && "${_snap_chains[$_k]}" == "$_chain" && "${_snap_rules[$_k]}" == "${_live[$_j]}" ]]; then _is_foreign=0; break; fi
                            done
                            (( _is_foreign == 1 )) || continue
                            # A foreign ACCEPT is a barrier (round 9).
                            if [[ "$_deq" == *' -j ACCEPT' || "$_deq" == *' -j ACCEPT '* ]]; then _clamp_ok=0; break; fi
                            # A foreign jump/goto is a barrier unless
                            # it is a core builtin target (round
                            # 10/11). -g (goto) can only target a
                            # user-defined chain, so every -g is a
                            # barrier (round 11 claim 1). -j to
                            # NFQUEUE/QUEUE hands the verdict to
                            # userspace (round 11 claim 2), and
                            # extension targets such as TRIGGER may
                            # be a user chain on a system without the
                            # extension (round 11 claim 1), so they
                            # are not exempted. The option token must
                            # be matched as a standalone token (round
                            # 11 claim 3): an unquoted comment operand
                            # such as "note-g" must not be mistaken
                            # for -g.
                            if [[ "$_deq" =~ (^|[[:space:]])-([jg])[[:space:]]+([^[:space:]]+) ]]; then
                                if [[ "${BASH_REMATCH[2]}" == 'g' ]]; then _clamp_ok=0; break; fi
                                case "${BASH_REMATCH[3]}" in
                                    ACCEPT|DROP|REJECT|RETURN|LOG|ULOG|NFLOG|MARK|CONNMARK|DSCP|TOS|TTL|TCPMSS|SET|MASQUERADE|SNAT|DNAT|REDIRECT|NOTRACK|CT|AUDIT|CHECKSUM|ECN|TCPOPTSTRIP|SECMARK|CONNSECMARK) ;;
                                    *) _clamp_ok=0; break ;;
                                esac
                            fi
                        done
                    fi
                    if (( _clamp_ok == 1 )); then _at=$(( _own_deny_idx + 1 )); _ins=$(( _at + 1 )); fi
                fi
                if (( _is_acc == 0 && _succ2_idx >= 0 && _succ2_total == 1 && _at > _succ2_idx )); then _at="$_succ2_idx"; _ins=$(( _at + 1 )); fi
                fi
                _rest="${_line#-A }"
                _args="${_rest#* }"
                _args=${_args//\"/}
                read -r -a _argv <<< "$_args" || true
                if ! "$ipt" -w -t "$_table" -I "$_chain" "$_ins" "${_argv[@]}" >/dev/null 2>&1; then
                    if ! "$ipt" -t "$_table" -I "$_chain" "$_ins" "${_argv[@]}" >/dev/null 2>&1; then
                        rm -f "$tmp"; return 1
                    fi
                fi
                _new_live=()
                for (( _k=0; _k<${#_live[@]}; _k++ )); do
                    (( _k == _at )) && _new_live+=("$_line")
                    _new_live+=("${_live[$_k]}")
                done
                (( _at >= ${#_live[@]} )) && _new_live+=("$_line")
                _live=( "${_new_live[@]}" )
                _pos="$_at"
            done
        done
    fi
    rm -f "$tmp"
}

backup_sidecar_safe() {
    local file="$1" uid gid mode
    [[ -f "$file" && ! -L "$file" ]] || return 1
    uid=$(stat -c %u "$file" 2>/dev/null) || return 1
    gid=$(stat -c %g "$file" 2>/dev/null) || return 1
    mode=$(stat -c %a "$file" 2>/dev/null) || return 1
    [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 8#077) == 0 ))
}

write_private_sidecar() {
    local dest="$1" value="$2" dir tmp
    [[ "$dest" == /* ]] || return 1
    path_parent_chain_safe "$dest" || return 1
    dir=$(dirname "$dest")
    [[ -d "$dir" && ! -L "$dir" ]] || return 1
    [[ "$(stat -c %u:%g "$dir" 2>/dev/null || true)" == 0:0 ]] || { msg "${RED}[!] Output directory must be owned by root (root-owned output directory required; non-root home directories are not supported).${NC}" >&2; return 1; }
    if ! path_mode_has_no_group_other_write "$dir"; then
        # H-27: allow a sticky directory owned by root (e.g. /tmp,
        # mode 1777): only root can unlink or rename another user's
        # files there, so the group/other write bits cannot be used
        # to swap the sidecar out from under root. Ownership 0:0 was
        # already verified above.
        [[ "$(stat -c %a "$dir" 2>/dev/null || true)" =~ ^1[0-7]{3}$ ]] || return 1
    fi
    [[ ! -L "$dest" ]] || return 1
    # A directory dest would make mv install the tmp file INSIDE it and
    # still report success, with no credential file at the target.
    [[ ! -d "$dest" ]] || return 1
    if [[ -e "$dest" ]] && path_is_mountpoint "$dest"; then return 1; fi
    tmp=$(umask 077; mktemp "$dir/.A-Box-sidecar.XXXXXX") || return 1
    printf '%s\n' "$value" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    chown root:root "$tmp" || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" || { rm -f -- "$tmp"; return 1; }
    # H-27: re-check immediately before publish: in a sticky dir
    # another user could plant a symlink at $dest after the early
    # check above.
    [[ ! -L "$dest" ]] || { rm -f -- "$tmp"; return 1; }
    # N-8 (H-27 follow-up): re-check the directory case too -- a directory
    # planted at $dest after the entry check would make mv install the
    # tmp file INSIDE it and still report success.
    [[ ! -d "$dest" ]] || { rm -f -- "$tmp"; return 1; }
    # 07a-M2: the re-check above still leaves a window before mv, so
    # publish with -T as well: a directory appearing in that window
    # must fail loudly instead of swallowing the tmp file inside it.
    _abox_mv_replace "$tmp" "$dest" || { rm -f -- "$tmp"; return 1; }
}

ensure_backup_auth_key() {
    local key tmp
    if [[ -e "$ABOX_BACKUP_KEY" || -L "$ABOX_BACKUP_KEY" ]]; then
        backup_sidecar_safe "$ABOX_BACKUP_KEY" || return 1
        IFS= read -r key < "$ABOX_BACKUP_KEY" || return 1
        [[ "$key" =~ ^[A-Fa-f0-9]{64}$ ]]
        return
    fi
    ensure_abox_dir_owned "$ABOX_DIR" || return 1
    tmp=$(umask 077; mktemp "$ABOX_DIR/.backup-hmac-key.XXXXXX") || return 1
    key=$(openssl rand -hex 32 2>/dev/null) || { rm -f -- "$tmp"; return 1; }
    [[ "$key" =~ ^[A-Fa-f0-9]{64}$ ]] || { rm -f -- "$tmp"; return 1; }
    printf '%s\n' "$key" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    chown root:root "$tmp" || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -f -- "$tmp" "$ABOX_BACKUP_KEY" || { rm -f -- "$tmp"; return 1; }
}

backup_checksum_write() {
    local archive="$1" hash
    [[ -f "$archive" && ! -L "$archive" ]] || return 1
    hash=$(sha256sum < "$archive" 2>/dev/null | awk '{print $1}')
    [[ "$hash" =~ ^[A-Fa-f0-9]{64}$ ]] || return 1
    write_private_sidecar "${archive}.sha256" "$hash  $(basename "$archive")"
}

backup_checksum_verify() {
    local archive="$1" sidecar="${2:-${1}.sha256}" expected actual extra
    [[ -f "$archive" && ! -L "$archive" ]] || return 1
    backup_sidecar_safe "$sidecar" || return 2
    read -r expected extra < "$sidecar" || return 1
    [[ "$expected" =~ ^[A-Fa-f0-9]{64}$ ]] || return 1
    actual=$(sha256sum < "$archive" 2>/dev/null | awk '{print $1}')
    [[ "${actual,,}" == "${expected,,}" ]]
}

backup_hmac_sha256() {
    # $1 = hex key, $2 = file. The key travels via the environment,
    # never argv: `openssl -macopt hexkey:...` exposes it in `ps`.
    ABOX_HMAC_KEY="$1" ABOX_HMAC_FILE="$2" python3 -I - <<'PY_ABOX_HMAC'
import hashlib, hmac, os, sys
try:
    key = bytes.fromhex(os.environ["ABOX_HMAC_KEY"])
except Exception:
    sys.exit(1)
digest = hmac.new(key, digestmod=hashlib.sha256)
with open(os.environ["ABOX_HMAC_FILE"], "rb") as handle:
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
print(digest.hexdigest())
PY_ABOX_HMAC
}

backup_auth_write() {
    local archive="$1" key mac
    ensure_backup_auth_key || return 1
    IFS= read -r key < "$ABOX_BACKUP_KEY" || return 1
    mac=$(backup_hmac_sha256 "$key" "$archive" 2>/dev/null)
    [[ "$mac" =~ ^[A-Fa-f0-9]{64}$ ]] || return 1
    write_private_sidecar "${archive}.hmac" "$mac  $(basename "$archive")"
}

backup_auth_verify() {
    local archive="$1" sidecar="${2:-${1}.hmac}" key expected actual extra
    [[ -f "$archive" && ! -L "$archive" ]] || return 1
    backup_sidecar_safe "$ABOX_BACKUP_KEY" || return 2
    backup_sidecar_safe "$sidecar" || return 2
    IFS= read -r key < "$ABOX_BACKUP_KEY" || return 1
    read -r expected extra < "$sidecar" || return 1
    [[ "$key" =~ ^[A-Fa-f0-9]{64}$ && "$expected" =~ ^[A-Fa-f0-9]{64}$ ]] || return 1
    actual=$(backup_hmac_sha256 "$key" "$archive" 2>/dev/null)
    [[ "${actual,,}" == "${expected,,}" ]]
}

backup_auth_verify_with_key_file() {
    local archive="$1" sidecar="$2" key_file="$3" key expected actual extra
    [[ -f "$archive" && ! -L "$archive" ]] || return 1
    backup_sidecar_safe "$sidecar" || return 1
    backup_sidecar_safe "$key_file" || return 1
    IFS= read -r key < "$key_file" || return 1
    read -r expected extra < "$sidecar" || return 1
    [[ "$key" =~ ^[A-Fa-f0-9]{64}$ && "$expected" =~ ^[A-Fa-f0-9]{64}$ ]] || return 1
    actual=$(backup_hmac_sha256 "$key" "$archive" 2>/dev/null)
    [[ "${actual,,}" == "${expected,,}" ]]
}

backup_key_fingerprint() {
    local key_file="$1" key
    backup_sidecar_safe "$key_file" || return 1
    IFS= read -r key < "$key_file" || return 1
    [[ "$key" =~ ^[A-Fa-f0-9]{64}$ ]] || return 1
    printf '%s' "${key,,}" | sha256sum | awk '{print $1}'
}

install_recovery_backup_key() {
    local key_file="$1" tmp key
    [[ ! -e "$ABOX_BACKUP_KEY" && ! -L "$ABOX_BACKUP_KEY" ]] || return 1
    backup_sidecar_safe "$key_file" || return 1
    IFS= read -r key < "$key_file" || return 1
    [[ "$key" =~ ^[A-Fa-f0-9]{64}$ ]] || return 1
    ensure_abox_dir_owned "$ABOX_DIR" || return 1
    tmp=$(umask 077; mktemp "$ABOX_DIR/.backup-hmac-import.XXXXXX") || return 1
    printf '%s\n' "$key" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    chown root:root "$tmp" || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" || { rm -f -- "$tmp"; return 1; }
    mv -f -- "$tmp" "$ABOX_BACKUP_KEY" || { rm -f -- "$tmp"; return 1; }
}

prepare_backup_auth_for_manual_restore() {
    local archive="$1" rc fingerprint answer
    # A-05a: Prefer the separated key in /root/A-Box-backup-keys/; fall back to
    # the archive-adjacent sidecar only if the separated key is absent.
    # (Sidecar-first defeated the separation trust model.)
    local hmac="${archive}.hmac" recovery="/root/A-Box-backup-keys/$(basename "$archive").key"
    # A-05a: Only fall back to sidecar if separated key is entirely absent
    # (not merely unreadable). A present-but-broken separated key must fail closed.
    if [[ ! -e "$recovery" && ! -L "$recovery" ]]; then
        recovery="${archive}.key"
    fi
    if backup_auth_verify "$archive" "$hmac"; then return 0; else rc=$?; fi
    # Never replace an existing trust key automatically. A mismatch may mean
    # the user selected a foreign or malicious backup.
    if [[ -e "$ABOX_BACKUP_KEY" || -L "$ABOX_BACKUP_KEY" ]]; then
        return "$rc"
    fi
    backup_auth_verify_with_key_file "$archive" "$hmac" "$recovery" || return 1
    fingerprint=$(backup_key_fingerprint "$recovery") || return 1
    if [[ -n "${ABOX_BACKUP_KEY_SHA256_ALLOWLIST:-}" ]]; then
        sha256_in_allowlist "$fingerprint" "$ABOX_BACKUP_KEY_SHA256_ALLOWLIST" || return 1
    else
        [[ -t 0 ]] || return 1
        msg "${YELLOW}[!] $(tprintf prepare_backup_auth_for_manual_restore_key_needed "${fingerprint}")${NC}"
        msg "${YELLOW}[!] $(tr_msg prepare_backup_auth_for_manual_restore_key_warning)${NC}"
        # R14-F13-03: a failed read must refuse, even when it already
        # stored the phrase (a phrase with no trailing newline, then
        # EOF/Ctrl-D): only a successful read plus the exact phrase
        # counts as confirmation (mirrors confirm_yes_no, R8-F3-1).
        read -r -p "$(tr_msg prepare_backup_auth_for_manual_restore_import_prompt)" answer || return 130
        [[ "$answer" == 'IMPORT-RECOVERY-KEY' ]] || return 130
    fi
    install_recovery_backup_key "$recovery" || return 1
    backup_auth_verify "$archive" "$hmac"
}


export_backup_recovery_key() {
    local dest="${1:-}" key fingerprint
    # F2 (final round): failures return 1 instead of die()-ing the
    # whole script -- from the backup menu an empty destination path
    # kicked the user out entirely. The CLI dispatch exits with this
    # function's status, so rc 1 is preserved there.
    [[ $EUID -eq 0 ]] || { printf '%s\n' "${RED}[!] $(tr_msg export_backup_recovery_key_need_root)${NC}" >&2; return 1; }
    [[ -n "$dest" ]] || { printf '%s\n' "${RED}[!] $(tr_msg export_backup_recovery_key_usage)${NC}" >&2; return 1; }
    [[ "$dest" == /* ]] || { printf '%s\n' "${RED}[!] $(tr_msg export_backup_recovery_key_dest_not_absolute)${NC}" >&2; return 1; }
    [[ ! -e "$dest" && ! -L "$dest" ]] || { printf '%s\n' "${RED}[!] $(tprintf export_backup_recovery_key_dest_exists "$dest")${NC}" >&2; return 1; }
    ensure_backup_auth_key || { printf '%s\n' "${RED}[!] $(tr_msg export_backup_recovery_key_auth_key_fail)${NC}" >&2; return 1; }
    IFS= read -r key < "$ABOX_BACKUP_KEY" || { printf '%s\n' "${RED}[!] $(tr_msg export_backup_recovery_key_read_fail)${NC}" >&2; return 1; }
    [[ "$key" =~ ^[A-Fa-f0-9]{64}$ ]] || { printf '%s\n' "${RED}[!] $(tr_msg export_backup_recovery_key_format_invalid)${NC}" >&2; return 1; }
    write_private_sidecar "$dest" "$key" || { printf '%s\n' "${RED}[!] $(tr_msg export_backup_recovery_key_export_fail)${NC}" >&2; return 1; }
    fingerprint=$(backup_key_fingerprint "$dest") || { printf '%s\n' "${RED}[!] $(tr_msg export_backup_recovery_key_fingerprint_fail)${NC}" >&2; return 1; }
    msg "${GREEN}[*] Recovery key exported:${NC} $dest"
    msg "${GREEN}[*] Key fingerprint (SHA256):${NC} $fingerprint"
    msg "${YELLOW}[!] Store this key separately from backup archives. Anyone holding both can authenticate modified archives.${NC}"
}

validate_legacy_backup_archive() {
    local archive="$1"
    [[ -s "$archive" ]] || return 1
    python3 -I - "$archive" <<'PY_LEGACY_VALIDATE'
import posixpath, stat, sys, tarfile
import resource
# R51-M1: bound this process's address space. tarfile reads PAX/GNU
# longname extension headers whole into memory before yielding the
# next member, so the member/size/total caps cannot bound them (a
# 100 MB header peaked at 612 MB RSS in trial; the extractor peaked
# at 912 MB). A 512 MiB cap fails closed (MemoryError -> non-zero
# exit) on a crafted giant header while leaving ~30x headroom over
# legitimate archives (baseline VSZ ~17 MB, legit RSS ~12 MB).
try:
    _hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    if _hard != resource.RLIM_INFINITY:
        _cap = min(512 * 1024 * 1024, _hard)
    else:
        _cap = 512 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (_cap, _hard))
except Exception:
    raise SystemExit(1)
fn=sys.argv[1]; max_members=10000; max_file=512*1024*1024; max_total=1024*1024*1024
allowed_prefixes=(
 'root/etc/ddr','root/usr/local/bin/sb','root/usr/local/bin/xray','root/usr/local/bin/sing-box','root/usr/local/bin/hysteria',
 'root/usr/local/etc/xray','root/usr/local/share/xray','root/etc/sing-box','root/etc/hysteria','root/etc/logrotate.d/A-Box',
 'root/etc/fail2ban/filter.d/A-Box.conf','root/etc/fail2ban/jail.d/A-Box.local','root/etc/systemd/system/xray.service',
 'root/etc/systemd/system/sing-box.service','root/etc/systemd/system/hysteria.service','root/etc/init.d/xray','root/etc/init.d/sing-box',
 'root/etc/init.d/hysteria','meta/metadata.txt','meta/cron.abox.txt','meta/iptables.snapshot','meta/ip6tables.snapshot')
def allowed(n):
 if n in {'root','root/etc','root/usr','root/usr/local','root/usr/local/bin','root/usr/local/etc','root/usr/local/share','root/etc/logrotate.d','root/etc/fail2ban','root/etc/fail2ban/filter.d','root/etc/fail2ban/jail.d','root/etc/systemd','root/etc/systemd/system','root/etc/init.d','root/etc/ddr','meta'}: return True
 prefix='root/etc/ddr/'
 if n.startswith(prefix):
  rel=n[len(prefix):]
  if '/' in rel or not rel: return False
  exact={'.env','.firewall-native.rules','.lang','.desired_state','.traffic-pair-state','.traffic-block-state','.A-Box-owner','.public_ip.cache','.backup-hmac.key','.runtime.lock','.managed-core-files.tsv','.hy2-hop-history.tsv','.ip-pref','.dns-state','.timezone-state','.fast-mode','.mirror-prefer','.extra-uuids','A-Box.sh','socket_probe.sh','geo_update.sh','traffic_monitor.sh','firewall_restore.sh','iptables.v4','iptables.v6','A-Box-sni-full.tsv','A-Box-sni-mini.tsv'}
  return rel in exact or rel.startswith('.deps.v')
 return any(n==x or n.startswith(x+'/') for x in allowed_prefixes if x!='root/etc/ddr')
try: tf=tarfile.open(fn,'r:gz')
except Exception: raise SystemExit(1)
seen=set(); total=0; _count=0
for m in tf:
 _count+=1
 if _count>max_members: raise SystemExit(1)
 raw=m.name
 while raw.startswith('./'): raw=raw[2:]
 n=posixpath.normpath(raw)
 if raw in ('','.'): continue
 if n in ('','.'): raise SystemExit(1)
 if raw.startswith('/') or n=='..' or n.startswith('../') or not allowed(n): raise SystemExit(1)
 if n in seen and not m.isdir(): raise SystemExit(1)
 seen.add(n)
 if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev(): raise SystemExit(1)
 if not (m.isfile() or m.isdir()) or m.uid!=0 or m.gid!=0: raise SystemExit(1)
 mode=m.mode & 0o7777
 # R-01: Allow sticky (0o1000) for acme dir 1770; reject only setuid/setgid (0o6000).
 if mode & 0o6000 or mode & 0o022: raise SystemExit(1)
 if m.isfile():
  if m.size<0 or m.size>max_file: raise SystemExit(1)
  total+=m.size
  if total>max_total: raise SystemExit(1)
if 'root/etc/ddr' not in seen or 'meta/metadata.txt' not in seen: raise SystemExit(1)
if 'meta/manifest.version' in seen: raise SystemExit(1)
PY_LEGACY_VALIDATE
}

convert_legacy_backup_archive() {
    local selected="$1" out_dir="${2:-$(dirname -- "$1")}" work root out answer unit srv path
    # H-27: absolutize out_dir (callers may pass a relative OUTPUT_DIR,
    # and path_parent_chain_safe below rejects relative paths outright).
    # realpath -m never requires the path to exist; on failure keep the
    # original value (no regression: the later checks fail as before).
    # N-2 (H-27 follow-up): reject a symlinked raw input BEFORE realpath
    # resolves it -- otherwise a symlink to a real directory (or a dangling
    # symlink, which realpath -m happily resolves to a path that is then
    # created) would pass the ! -L gate below, which only ever sees the
    # resolved target. A symlink input is refused outright.
    [[ ! -L "$out_dir" ]] || die 'Legacy conversion output directory must not be a symbolic link.'
    # G2: BusyBox realpath has no -m/-- and still prints the resolved
    # path to stdout while failing (rc=1); the old $(realpath ... ||
    # printf) shape then concatenated the partial output with the
    # fallback, doubling the path with an embedded newline. Only use
    # the realpath output when it succeeds; on failure keep the
    # original value (the partial output is discarded by the overwrite).
    out_dir=$(realpath -m -- "$out_dir" 2>/dev/null) || out_dir="$out_dir"
    [[ -f "$selected" && ! -L "$selected" ]] || die 'Legacy backup path is invalid.'
    # R6C14-01: private root-only copy BEFORE any validation; every
    # later read uses the copy, so a swap of $selected afterwards
    # cannot smuggle unvalidated content into the conversion.
    work=$(mktemp -d /tmp/A-Box-legacy-import.XXXXXX) || die 'Legacy conversion temp directory failed.'
    chmod 700 "$work"
    local _c_input="$work/.legacy-input.tar.gz"
    python3 -I - "$selected" "$_c_input" <<'PY_LEGACY_COPY' || { rm -rf "$work"; die 'Legacy backup copy failed.'; }
import os, stat, sys
src, dst = sys.argv[1], sys.argv[2]
# J03 (07b-01): cap the private copy BEFORE it can fill /tmp. fstat the
# already-open source: a sparse (or oversized) input is refused without
# reading a byte; the running total is capped too, so growth mid-copy
# (swap/append after open) aborts instead of writing unboundedly.
# Default 2 GiB: validate_legacy_backup_archive caps the EXTRACTED total
# at 1 GiB, and a gzip of 1 GiB of incompressible data is ~1 GiB plus
# small overhead, so 2x leaves generous headroom. ABOX_LEGACY_COPY_MAX_BYTES
# overrides it (operator tuning for small /tmp); a non-numeric or
# non-positive value falls back to the default (fail-closed, no breakage).
try:
    max_copy = int(os.environ.get("ABOX_LEGACY_COPY_MAX_BYTES", "") or "2147483648")
    if max_copy <= 0:
        raise ValueError
except ValueError:
    max_copy = 2147483648
# O_NOFOLLOW on both ends: a symlink at open time fails, and a swap
# after open cannot redirect an already-open fd.
sfd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
try:
    _st = os.fstat(sfd)
    if not stat.S_ISREG(_st.st_mode) or _st.st_size > max_copy:
        raise SystemExit(1)
    dfd = os.open(dst, os.O_WRONLY | os.O_TRUNC | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        total = 0
        while True:
            chunk = os.read(sfd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_copy:
                raise SystemExit(1)
            view = memoryview(chunk)
            while view:
                view = view[os.write(dfd, view):]
    finally:
        os.close(dfd)
finally:
    os.close(sfd)
PY_LEGACY_COPY
    if [[ -f "${selected}.sha256" && ! -L "${selected}.sha256" ]]; then
        backup_checksum_verify "$_c_input" "${selected}.sha256" || { rm -rf "$work"; die 'Legacy backup SHA256 verification failed.'; }
    else
        [[ -t 0 ]] || { rm -rf "$work"; die "$(tr_msg legacy_backup_no_checksum_noninteractive)"; }
        confirm_yes_no 'Legacy backup has no trusted checksum. Import anyway? [y/n] (Enter = No): ' || { rm -rf "$work"; return 130; }
    fi
    validate_legacy_backup_archive "$_c_input" || { rm -rf "$work"; die 'Legacy backup archive safety validation failed.'; }
    python3 -I - "$_c_input" "$work" <<'PY_LEGACY_EXTRACT' || { rm -rf "$work"; die 'Legacy backup extraction failed.'; }
import os, pathlib, tarfile, sys
import resource
# R51-M1: bound this process's address space. tarfile reads PAX/GNU
# longname extension headers whole into memory before yielding the
# next member, so the member/size/total caps cannot bound them (a
# 100 MB header peaked at 612 MB RSS in trial; the extractor peaked
# at 912 MB). A 512 MiB cap fails closed (MemoryError -> non-zero
# exit) on a crafted giant header while leaving ~30x headroom over
# legitimate archives (baseline VSZ ~17 MB, legit RSS ~12 MB).
try:
    _hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    if _hard != resource.RLIM_INFINITY:
        _cap = min(512 * 1024 * 1024, _hard)
    else:
        _cap = 512 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (_cap, _hard))
except Exception:
    raise SystemExit(1)
src,dst=sys.argv[1:]; base=pathlib.Path(dst).resolve()
max_members=10000; max_file=512*1024*1024; max_total=1024*1024*1024
_count=0; total=0
with tarfile.open(src,'r:gz') as tf:
 for m in tf:
  _count+=1
  if _count>max_members: raise SystemExit(1)
  name=m.name
  while name.startswith('./'): name=name[2:]
  if not name or name=='.': continue
  target=(base/name).resolve()
  if target == base or base not in target.parents: raise SystemExit(1)
  if m.isdir(): target.mkdir(parents=True,exist_ok=True); os.chmod(target,m.mode & 0o777)
  elif m.isfile():
   if m.size<0 or m.size>max_file: raise SystemExit(1)
   total+=m.size
   if total>max_total: raise SystemExit(1)
   target.parent.mkdir(parents=True,exist_ok=True)
   f=tf.extractfile(m)
   if f is None: raise SystemExit(1)
   with open(target,'wb') as out:
    while True:
     chunk=f.read(1024*1024)
     if not chunk: break
     out.write(chunk)
   os.chmod(target,m.mode & 0o777)
  else: raise SystemExit(1)
PY_LEGACY_EXTRACT
    root="$work/root"
    rm -rf -- "$root$ABOX_DIR/backups" "$root$ABOX_DIR/diagnostics" "$root$ABOX_DIR/preflight"
    rm -f -- "$root$ABOX_DIR/A-Box.sh" "$root$ABOX_DIR/.backup-hmac.key" "$root$ABOX_DIR/.runtime.lock" \
        "$root$ABOX_DIR/socket_probe.sh" "$root$ABOX_DIR/geo_update.sh" "$root$ABOX_DIR/traffic_monitor.sh" "$root$ABOX_DIR/firewall_restore.sh" \
        "$root$ABOX_DIR/iptables.v4" "$root$ABOX_DIR/iptables.v6" "$root$ABOX_DIR/.managed-core-files.tsv" "$root$ABOX_DIR/.public_ip.cache"
    find "$root$ABOX_DIR" -maxdepth 1 -type f -name '.deps.v*' -delete 2>/dev/null || true
    install -d -m 700 "$root$ABOX_DIR" "$work/meta" || { rm -rf "$work"; die 'Legacy conversion directory normalization failed.'; }
    printf '%s\n' 'A-Box managed directory v1' > "$root$ABOX_DIR/.A-Box-owner"
    chmod 600 "$root$ABOX_DIR/.A-Box-owner"
    # A-04 fix: Never trust executable binaries, OpenRC scripts, or arbitrary systemd directives
    # inside an unauthenticated legacy archive. Strip all binaries/units/auxiliary executables;
    # only import validated state/config/certs, and require binaries/units to be re-deployed cleanly.
    rm -rf -- "$root/usr/local/bin" "$root/etc/systemd" "$root/etc/init.d" "$root/etc/conf.d" \
        "$root/etc/fail2ban" "$root/etc/logrotate.d" "$root/etc/sysctl.d" \
        "$root/etc/security" "$root/etc/modules-load.d"
    if [[ -f "$root$ABOX_DIR/.env" ]]; then
        chown root:root "$root$ABOX_DIR/.env" && chmod 600 "$root$ABOX_DIR/.env"
        load_abox_env "$root$ABOX_DIR/.env" || { rm -rf "$work"; die 'Legacy .env failed strict semantic validation.'; }
    else
        rm -rf "$work"; die 'Legacy backup is missing /etc/ddr/.env.'
    fi
    local _legacy_cfg_dir
    for _legacy_cfg_dir in "$root/usr/local/etc/xray" "$root/etc/sing-box" "$root/etc/hysteria"; do
        if [[ -d "$_legacy_cfg_dir" && ! -L "$_legacy_cfg_dir" ]]; then
            find "$_legacy_cfg_dir" -type d -exec chmod 700 {} + 2>/dev/null || true
            find "$_legacy_cfg_dir" -type f -exec chmod 600 {} + 2>/dev/null || true
        fi
    done
    printf 'iptables\n' > "$work/meta/firewall.backend"
    : > "$work/meta/services.state" || {
        rm -rf -- "$work"
        die 'Legacy services.state initialization failed.'
    }
    chmod 600 "$work/meta/services.state" || {
        rm -rf -- "$work"
        die 'Legacy services.state permission setup failed.'
    }
    : > "$work/meta/managed-paths.txt"
    [[ -f "$work/meta/cron.abox.txt" ]] || : > "$work/meta/cron.abox.txt"
    validate_abox_cron_file "$work/meta/cron.abox.txt" || { rm -rf "$work"; die 'Legacy cron block is not compatible with the strict importer.'; }
    [[ -f "$work/meta/iptables.snapshot" ]] || : > "$work/meta/iptables.snapshot"
    [[ -f "$work/meta/ip6tables.snapshot" ]] || : > "$work/meta/ip6tables.snapshot"
    printf 'iptables\n' > "$work/meta/firewall.backend"
    { managed_auxiliary_paths; printf '%s\n' \
        /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray /etc/systemd/system/xray.service /etc/init.d/xray /etc/conf.d/xray \
        /usr/local/bin/sing-box /etc/sing-box /etc/systemd/system/sing-box.service /etc/init.d/sing-box /etc/conf.d/sing-box \
        /usr/local/bin/hysteria /etc/hysteria /etc/systemd/system/hysteria.service /etc/init.d/hysteria /etc/conf.d/hysteria; } | \
        while IFS= read -r path; do [[ -e "$root$path" ]] && printf '%s\n' "$path"; done | awk 'NF && !seen[$0]++' > "$work/meta/managed-paths.txt"
    local legacy_aux_paths=''
    legacy_aux_paths=$(managed_auxiliary_paths) || { rm -rf "$work"; die 'Legacy auxiliary path enumeration failed.'; }
    while IFS= read -r path; do
        [[ -e "$root$path" ]] || continue
        auxiliary_content_is_abox_managed "$root$path" "$path" || { rm -rf "$work"; die "Legacy auxiliary path fingerprint rejected: $path"; }
        if ! grep -Fxq '# Managed by A-Box' "$root$path" 2>/dev/null; then
            if head -n 1 "$root$path" | grep -q '^#!'; then sed -i '1a# Managed by A-Box' "$root$path"; else sed -i '1i# Managed by A-Box' "$root$path"; fi
        fi
    done <<< "$legacy_aux_paths"
    printf '%s\n' 'A-Box backup manifest v3' > "$work/meta/manifest.version"
    printf '\nConverted by %s from legacy archive: %s\n' "$ABOX_BUILD" "$(basename "$selected")" >> "$work/meta/metadata.txt"
    # H-21 (Carbon R3): migrate a legacy .shortcut BEFORE the manifest
    # is created, so the manifest hashes the migrated bytes and the
    # converted backup validates downstream instead of deadlocking.
    shortcut_migrate_legacy_file "$root$ABOX_DIR/.shortcut" || true
    create_backup_manifest "$work" "$work/meta/manifest.sha256" || { rm -rf "$work"; die 'Converted manifest creation failed.'; }
    # G8-4: the converter used to ship whatever it staged after only a
    # structural check (validate_backup_archive), so an archive whose
    # services.state could never pass restore-time content validation
    # was published as if valid. Gate publication on the same
    # restore-mode content validation a restore runs, and fail loudly
    # here instead of shipping an unrestorable archive.
    validate_extracted_backup_content "$root" restore || { rm -rf "$work"; die 'Converted backup failed restore-mode content validation.'; }
    if [[ -e "$out_dir" || -L "$out_dir" ]]; then
        [[ -d "$out_dir" && ! -L "$out_dir" ]] || { rm -rf "$work"; die 'Legacy conversion output directory is not a safe directory.'; }
    else
        install -d -m 700 "$out_dir" || { rm -rf "$work"; die 'Legacy conversion output directory failed.'; }
    fi
    # R1-14-F02: out_dir itself is not enough; its ancestors must not
    # be links either (a swapped ancestor would redirect the output).
    path_parent_chain_safe "$out_dir" || { rm -rf "$work"; die 'Legacy conversion output directory is not a safe directory.'; }
    out="$out_dir/$(basename "${selected%.tar.gz}")-v3-imported.tar.gz"
    [[ ! -e "$out" && ! -L "$out" ]] || { rm -rf "$work"; die "Converted backup already exists: $out"; }
    # R1-14-F02 + R2C14-02: never tar directly to $out (a swap between
    # the existence check and tar would follow the link), and never
    # let $out appear before its sidecars. Build in a private 600 temp
    # file under umask 077, validate it, write both sidecars for the
    # FINAL name, then publish the archive last via a hardlink (ln
    # fails loudly if $out appeared in any form and never follows one).
    local _c_tmp _c_hash _c_key _c_mac
    _c_tmp=$(umask 077; mktemp "$out_dir/.A-Box-convert.XXXXXX") || { rm -rf "$work"; die 'Converted backup temp file failed.'; }
    ( umask 077; tar -C "$work" -czf "$_c_tmp" root meta ) || { rm -rf "$work"; rm -f "$_c_tmp"; die 'Converted backup archive creation failed.'; }
    chmod 600 "$_c_tmp"
    validate_backup_archive "$_c_tmp" || { rm -rf "$work"; rm -f "$_c_tmp"; die 'Converted backup failed v3 structure validation.'; }
    _c_hash=$(sha256sum < "$_c_tmp" 2>/dev/null | awk '{print $1}')
    [[ "$_c_hash" =~ ^[A-Fa-f0-9]{64}$ ]] || { rm -rf "$work"; rm -f "$_c_tmp"; die 'Converted backup authentication failed.'; }
    write_private_sidecar "${out}.sha256" "$_c_hash  $(basename "$out")" || { rm -rf "$work"; rm -f "$_c_tmp" "${out}.sha256"; die 'Converted backup checksum sidecar write failed.'; }
    ensure_backup_auth_key || { rm -rf "$work"; rm -f "$_c_tmp" "${out}.sha256"; die 'Converted backup authentication failed.'; }
    IFS= read -r _c_key < "$ABOX_BACKUP_KEY" || { rm -rf "$work"; rm -f "$_c_tmp" "${out}.sha256"; die 'Converted backup authentication failed.'; }
    _c_mac=$(backup_hmac_sha256 "$_c_key" "$_c_tmp" 2>/dev/null)
    [[ "$_c_mac" =~ ^[A-Fa-f0-9]{64}$ ]] || { rm -rf "$work"; rm -f "$_c_tmp" "${out}.sha256"; die 'Converted backup authentication failed.'; }
    write_private_sidecar "${out}.hmac" "$_c_mac  $(basename "$out")" || { rm -rf "$work"; rm -f "$_c_tmp" "${out}.sha256" "${out}.hmac"; die 'Converted backup HMAC sidecar write failed.'; }
    # Archive appears last, only when both sidecars already exist.
    # 07b-02: -T: a directory appearing at $out during the long
    # package/validate/sidecar window must fail loudly instead of
    # having the archive hardlinked INSIDE it (and reported success).
    ln -T -- "$_c_tmp" "$out" || { rm -rf "$work"; rm -f "$_c_tmp" "${out}.sha256" "${out}.hmac"; die 'Converted backup already exists.'; }
    rm -f -- "$_c_tmp"
    [[ -f "$out" && ! -L "$out" && "$(sha256sum < "$out" 2>/dev/null | awk '{print $1}')" == "${_c_hash,,}" ]] || { rm -rf "$work"; rm -f "$out" "${out}.sha256" "${out}.hmac"; die 'Converted backup authentication failed.'; }
    rm -rf "$work"
    msg "${GREEN}[*] Legacy backup converted safely:${NC} $out"
    msg "${YELLOW}[*] Services are imported as stopped; review configuration before starting them.${NC}"
}


validate_backup_archive() {
    # R11C14-02: the expected archive root follows the config dir:
    # backups stage $root$ABOX_DIR, so a non-default ABOX_DIR yields
    # root/opt/abox, not root/etc/ddr. Callers may pass the config
    # dir explicitly; default is the current ABOX_DIR.
    local archive="$1" _cfg_dir="${2:-$ABOX_DIR}"
    [[ -s "$archive" ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    # UID/GID numbers stored in a backup are source-host metadata. The archive
    # is authenticated separately; restore-time ownership is normalized to the
    # target host's dedicated runtime accounts before any service starts.
    python3 -I - "$archive" "$_cfg_dir" <<'PY_VALIDATE'
import posixpath,stat,sys,tarfile
import resource
# R51-M1: bound this process's address space. tarfile reads PAX/GNU
# longname extension headers whole into memory before yielding the
# next member, so the member/size/total caps cannot bound them (a
# 100 MB header peaked at 612 MB RSS in trial; the extractor peaked
# at 912 MB). A 512 MiB cap fails closed (MemoryError -> non-zero
# exit) on a crafted giant header while leaving ~30x headroom over
# legitimate archives (baseline VSZ ~17 MB, legit RSS ~12 MB).
try:
    _hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    if _hard != resource.RLIM_INFINITY:
        _cap = min(512 * 1024 * 1024, _hard)
    else:
        _cap = 512 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (_cap, _hard))
except Exception:
    raise SystemExit(1)
fn=sys.argv[1]
_cfg=sys.argv[2].rstrip('/') if len(sys.argv) > 2 else '/etc/ddr'
REQ_ROOT='root' + _cfg if _cfg.startswith('/') else 'root/' + _cfg
MAX_MEMBERS=10000
MAX_FILE=512*1024*1024
MAX_TOTAL=1024*1024*1024
SB_DIR='root/etc/sing-box'
SS_DIR='root/etc/shadowsocks'
HY_DIR='root/etc/hysteria'
HY_ACME=HY_DIR + '/acme'
XRAY_DIR='root/usr/local/etc/xray'
XRAY_CFG='root/usr/local/etc/xray/config.json'
XL_DIR='root/etc/ddr/xray-latest'
# FIX2 (20261204): auto-recovery desired-state copy of the live xray
# config, under $ABOX_DIR (REQ_ROOT), not under the xray config dir.
DDR_XRAY_DESIRED=REQ_ROOT + '/.xray-desired-config.json'
sb_gid=None
ss_gid=None
hy_uid=None
hy_gid=None
xray_gid=None
xl_gid=None
try: tf=tarfile.open(fn,'r:gz')
except Exception: raise SystemExit(1)
seen=set(); total=0; _count=0; root_member=None
for m in tf:
    _count+=1
    if _count>MAX_MEMBERS: raise SystemExit(1)
    raw=m.name
    if '\x00' in raw or raw.startswith('/'): raise SystemExit(1)
    while raw.startswith('./'): raw=raw[2:]
    n=posixpath.normpath(raw)
    if n==REQ_ROOT: root_member=m
    if n in ('','.'): raise SystemExit(1)
    if n=='..' or n.startswith('../') or n.split('/',1)[0] not in ('root','meta'): raise SystemExit(1)
    if n in seen and not m.isdir(): raise SystemExit(1)
    seen.add(n)
    # Backup contents are copied regular files/directories only.  Reject all
    # links and special members to avoid re-rooting and extraction ambiguity.
    if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev(): raise SystemExit(1)
    if not (m.isfile() or m.isdir()): raise SystemExit(1)
    mode=m.mode & 0o7777
    # R-01: Allow sticky (0o1000) for acme dir 1770; reject only setuid/setgid (0o6000).
    # The sticky bit is validated per-branch (ACME dir allows 0o770/0o1770).
    if mode & 0o6000 or mode & 0o002: raise SystemExit(1)
    in_sb = n == SB_DIR or n.startswith(SB_DIR + '/')
    in_ss = n == SS_DIR or n.startswith(SS_DIR + '/')
    in_hy = n == HY_DIR or n.startswith(HY_DIR + '/')
    in_hy_acme = n == HY_ACME or n.startswith(HY_ACME + '/')
    in_xray = n == XRAY_DIR or n.startswith(XRAY_DIR + '/')
    in_xray_cfg = (n == XRAY_CFG)
    in_xl = n == XL_DIR or n.startswith(XL_DIR + '/')
    in_ddr_xray_desired = (n == DDR_XRAY_DESIRED)
    if in_xray_cfg:
        # Boundary 1: Xray config.json is root:abox-xray 0640 (gid != 0).
        # Allow non-root group with consistent gid, mode must not be group/other-writable.
        if m.uid != 0 or not m.isfile(): raise SystemExit(1)
        if m.gid == 0:
            if mode & 0o077: raise SystemExit(1)
        else:
            if mode & 0o027: raise SystemExit(1)
            if xray_gid is None: xray_gid=m.gid
            elif m.gid != xray_gid: raise SystemExit(1)
    elif in_xray:
        # Xray config dir is root:abox-xray 0750 (gid != 0) or legacy root:root (no group/other write).
        if m.uid != 0: raise SystemExit(1)
        if m.gid == 0:
            if n == XRAY_DIR:
                if mode & 0o022: raise SystemExit(1)
            else:
                if mode & 0o077: raise SystemExit(1)
        else:
            if mode & 0o027: raise SystemExit(1)
            if xray_gid is None: xray_gid=m.gid
            elif m.gid != xray_gid: raise SystemExit(1)
        if n == XRAY_DIR and not ((m.gid != 0 and mode == 0o750) or (m.gid == 0 and (mode & 0o022) == 0)): raise SystemExit(1)
    elif in_sb:
        # sing-box config data may be group-readable by its dedicated runtime
        # service account. Preserve root:root compatibility, but when a non-root
        # group is present it must be internally consistent within this archive.
        # FIX3 (20261204): same class as in_xray / in_xl -- a gid==0
        # DIRECTORY only needs no write bits (mode & 0o022), matching
        # the live root:root 0755 default; the 0o077 bar applies to
        # FILES only. The old dir=file rule rejected every backup on
        # a host whose /etc/sing-box was never normalized to 0750.
        if m.uid != 0: raise SystemExit(1)
        if m.gid == 0:
            if m.isdir():
                if mode & 0o022: raise SystemExit(1)
            else:
                if mode & 0o077: raise SystemExit(1)
        else:
            if mode & 0o020: raise SystemExit(1)
            if sb_gid is None: sb_gid=m.gid
            elif m.gid != sb_gid: raise SystemExit(1)
        if n == SB_DIR and not ((m.gid != 0 and mode == 0o750) or (m.gid == 0 and (mode & 0o022) == 0)): raise SystemExit(1)
    elif in_ss:
        # Native shadowsocks-rust config tree mirrors the sing-box
        # shape (dir root:abox-shadowsocks 0750, config group-readable).
        if m.uid != 0: raise SystemExit(1)
        if m.gid == 0:
            if m.isdir():
                if mode & 0o022: raise SystemExit(1)
            else:
                if mode & 0o077: raise SystemExit(1)
        else:
            if mode & 0o020: raise SystemExit(1)
            if ss_gid is None: ss_gid=m.gid
            elif m.gid != ss_gid: raise SystemExit(1)
        if n == SS_DIR and not ((m.gid != 0 and mode == 0o750) or (m.gid == 0 and (mode & 0o022) == 0)): raise SystemExit(1)
    elif in_hy_acme:
        # Hysteria ACME state is runtime-owned to allow non-root renewal. The
        # source UID/GID are portable metadata, but must remain internally
        # consistent so a modified member cannot introduce an unrelated identity.
        if n == HY_ACME:
            if m.uid != 0 or not m.isdir(): raise SystemExit(1)
            if m.gid != 0:
                if hy_gid is None: hy_gid=m.gid
                elif m.gid != hy_gid: raise SystemExit(1)
                if hy_uid is None: hy_uid=0
            # R-01: Allow 1770 (sticky) for acme dir as well as 770.
            if not ((m.gid != 0 and mode in (0o770, 0o1770)) or
                    (m.gid == 0 and (mode & 0o077) == 0)): raise SystemExit(1)
        else:
            if m.gid != 0:
                if hy_gid is None: hy_gid=m.gid
                elif m.gid != hy_gid: raise SystemExit(1)
            if m.uid != 0:
                if hy_uid in (None,0): hy_uid=m.uid
                elif m.uid != hy_uid: raise SystemExit(1)
                if hy_gid in (None,0): hy_gid=m.gid
                elif m.gid != hy_gid: raise SystemExit(1)
            elif m.gid != 0 and hy_uid is None:
                hy_uid=0
            if mode & 0o020: raise SystemExit(1)
    elif in_hy:
        # Hysteria's top-level config tree is group-readable by its dedicated
        # runtime account; source group numbers are portable but must be consistent.
        # FIX3 (20261204): same class as in_sb above -- a gid==0 DIRECTORY
        # only needs no write bits (mode & 0o022); the 0o077 bar applies
        # to FILES only.
        if m.uid != 0: raise SystemExit(1)
        if m.gid == 0:
            if m.isdir():
                if mode & 0o022: raise SystemExit(1)
            else:
                if mode & 0o077: raise SystemExit(1)
        else:
            if mode & 0o020: raise SystemExit(1)
            if hy_gid is None: hy_gid=m.gid
            elif m.gid != hy_gid: raise SystemExit(1)
        if n == HY_DIR and not ((m.gid != 0 and mode == 0o750) or (m.gid == 0 and (mode & 0o022) == 0)): raise SystemExit(1)
    elif in_xl:
        # SYD-B2 E11: coexist xray-latest config mirrors the stable
        # Xray shape (dir root:abox-xray 0750, files root:abox-xray
        # 0640). Without this branch the subtree fell into the
        # catch-all else branch (gid must be 0) and every backup taken
        # while a coexist deployment existed was rejected, blocking
        # any deploy_xray.
        if m.uid != 0: raise SystemExit(1)
        if m.gid == 0:
            if m.isdir():
                if mode & 0o022: raise SystemExit(1)
            else:
                if mode & 0o077: raise SystemExit(1)
        else:
            if mode & 0o027: raise SystemExit(1)
            if xl_gid is None: xl_gid=m.gid
            elif m.gid != xl_gid: raise SystemExit(1)
        if n == XL_DIR and not ((m.gid != 0 and mode == 0o750) or (m.gid == 0 and (mode & 0o022) == 0)): raise SystemExit(1)
    elif in_ddr_xray_desired:
        # FIX2 (20261204): same class as SYD-B2 E11 (in_xl above). The
        # desired-state copy lives in $ABOX_DIR, so it fell into the
        # catch-all else branch (gid must be 0) and every backup on a
        # host carrying it was rejected, blocking any deploy. It is a
        # byte copy of the live xray config, so it takes the in_xray_cfg
        # shape (uid 0, no group/other write: 0600 passes, mode &
        # 0o027 == 0) and shares the xray_gid tracker: a non-root gid
        # must agree with the live config's gid. A stale copy from
        # before an abox-xray gid change fails closed until the next
        # publish (removal rewrite) refreshes it.
        if m.uid != 0 or not m.isfile(): raise SystemExit(1)
        if m.gid == 0:
            if mode & 0o077: raise SystemExit(1)
        else:
            if mode & 0o027: raise SystemExit(1)
            if xray_gid is None: xray_gid=m.gid
            elif m.gid != xray_gid: raise SystemExit(1)
    else:
        if m.uid != 0 or m.gid != 0: raise SystemExit(1)
        if mode & 0o020: raise SystemExit(1)
    if m.isfile():
        if m.size < 0 or m.size > MAX_FILE: raise SystemExit(1)
        total += m.size
        if total > MAX_TOTAL: raise SystemExit(1)
required_names={REQ_ROOT,'meta/manifest.version','meta/manifest.sha256','meta/managed-paths.txt','meta/services.state','meta/firewall.backend','meta/iptables.snapshot','meta/ip6tables.snapshot','meta/cron.abox.txt'}
if not required_names.issubset(seen): raise SystemExit(1)
required_root=REQ_ROOT
if required_root not in seen: raise SystemExit(1)
if root_member is None or not root_member.isdir(): raise SystemExit(1)
raise SystemExit(0)
PY_VALIDATE
}

backup_root_contains_service() {
    local root="$1" srv="$2" path
    local -a paths=()
    case "$srv" in
        xray) paths=(
            /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray
            /etc/systemd/system/xray.service /etc/init.d/xray /etc/conf.d/xray
        ) ;;
        sing-box) paths=(
            /usr/local/bin/sing-box /etc/sing-box
            /etc/systemd/system/sing-box.service /etc/init.d/sing-box /etc/conf.d/sing-box
        ) ;;
        hysteria) paths=(
            /usr/local/bin/hysteria /etc/hysteria
            /etc/systemd/system/hysteria.service /etc/init.d/hysteria /etc/conf.d/hysteria
        ) ;;
        shadowsocks) paths=(
            /usr/local/bin/ssserver /etc/shadowsocks
            /etc/systemd/system/shadowsocks.service /etc/init.d/shadowsocks /etc/conf.d/shadowsocks
        ) ;;
        xray-latest) paths=(
            /usr/local/bin/xray-latest /etc/ddr/xray-latest
            /etc/systemd/system/xray-latest.service /etc/init.d/xray-latest /etc/conf.d/xray-latest
        ) ;;
        *) return 2 ;;
    esac
    for path in "${paths[@]}"; do
        [[ -e "$root$path" || -L "$root$path" ]] && return 0
    done
    return 1
}

backup_root_service_init() {
    local root="$1" srv="$2" unit found=''
    for unit in "$root/etc/systemd/system/${srv}.service" "$root/etc/init.d/${srv}"; do
        [[ -e "$unit" || -L "$unit" ]] || continue
        if [[ -n "$found" ]]; then
            return 2
        fi
        case "$unit" in
            "$root/etc/systemd/system/${srv}.service") found=systemd ;;
            "$root/etc/init.d/${srv}") found=openrc ;;
        esac
    done
    [[ -n "$found" ]] || return 1
    printf '%s\n' "$found"
}

validate_backup_core_init_compatibility() {
    local root="$1" srv backup_init current_init contains_rc
    current_init=$(effective_init_system) || return 1
    [[ "$current_init" == systemd || "$current_init" == openrc ]] || return 1
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        backup_root_contains_service "$root" "$srv"
        contains_rc=$?
        case "$contains_rc" in
            0) ;;
            1) continue ;;
            *) return 1 ;;
        esac
        # A-04: Config-only backups have no unit; skip init compatibility check.
        backup_root_service_is_config_only "$root" "$srv" && continue
        backup_root_service_is_managed "$root" "$srv" || return 1
        backup_init=$(backup_root_service_init "$root" "$srv") || return 1
        [[ "$backup_init" == "$current_init" ]] || {
            msg "${RED}[!] Backup for ${srv} uses ${backup_init}, but this VPS uses ${current_init}; refusing restore before any destructive change.${NC}"
            return 1
        }
    done
    return 0
}

backup_root_service_is_managed() {
    local root="$1" srv="$2" unit found=0
    for unit in "$root/etc/systemd/system/${srv}.service" "$root/etc/init.d/${srv}"; do
        [[ -e "$unit" || -L "$unit" ]] || continue
        [[ -f "$unit" && ! -L "$unit" ]] || return 1
        grep -Fxq '# Managed by A-Box' "$unit" 2>/dev/null || return 1
        found=$((found + 1))
    done
    (( found == 1 ))
}

# A-04: A backup is "config-only" if it has NO unit file AND NO binary for the
# service (A-04 converter strips both). Config-only backups import config files
# only; they must NOT pass the managed-unit check (no unit to check) and must
# NOT declare the service as running in services.state.
backup_root_service_is_config_only() {
    local root="$1" srv="$2" bin
    case "$srv" in
        xray) bin="$root/usr/local/bin/xray" ;;
        sing-box) bin="$root/usr/local/bin/sing-box" ;;
        hysteria) bin="$root/usr/local/bin/hysteria" ;;
        xray-latest) bin="$root/usr/local/bin/xray-latest" ;;
        *) return 1 ;;
    esac
    [[ ! -e "$root/etc/systemd/system/${srv}.service" && ! -L "$root/etc/systemd/system/${srv}.service" ]] || return 1
    [[ ! -e "$root/etc/init.d/${srv}" && ! -L "$root/etc/init.d/${srv}" ]] || return 1
    [[ ! -e "$bin" && ! -L "$bin" ]]
}

validate_backup_manifest_tree() {
    local work="$1"
    python3 -I - "$work" <<'PY_BACKUP_MANIFEST'
import hashlib
import os
import re
import sys
from pathlib import Path, PurePosixPath
root=Path(sys.argv[1]).resolve()
manifest=root/'meta'/'manifest.sha256'
if not manifest.is_file() or manifest.is_symlink(): raise SystemExit(1)
entries={}
for raw in manifest.read_text(encoding='utf-8',errors='strict').splitlines():
    m=re.fullmatch(r'([0-9A-Fa-f]{64})  (.+)',raw)
    if not m: raise SystemExit(1)
    digest,name=m.groups()
    pp=PurePosixPath(name)
    if pp.is_absolute() or '..' in pp.parts or not pp.parts or pp.parts[0] not in {'root','meta'}: raise SystemExit(1)
    if name=='meta/manifest.sha256' or name in entries: raise SystemExit(1)
    entries[name]=digest.lower()
actual={}
for base in (root/'root',root/'meta'):
    for path in base.rglob('*'):
        if path.is_symlink(): raise SystemExit(1)
        if path.is_file():
            rel=path.relative_to(root).as_posix()
            if rel=='meta/manifest.sha256': continue
            actual[rel]=path
if set(entries)!=set(actual): raise SystemExit(1)
for name,path in actual.items():
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    if h.hexdigest()!=entries[name]: raise SystemExit(1)
PY_BACKUP_MANIFEST
}

validate_managed_paths_file() {
    local file="$1" allowed_paths='' srv core_paths
    [[ -f "$file" && ! -L "$file" ]] || return 1
    allowed_paths=$(managed_auxiliary_paths) || return 1
    # Legacy: backups made before the rename list /usr/local/bin/sb in
    # their manifest. It is only tolerated here for validation of old
    # backups; it is never installed, managed, or restored.
    allowed_paths+=$'\n/usr/local/bin/sb'
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        # G8-4 follow-up: on a host with no recognisable init system the
        # plain enumeration fails closed, which must not break offline
        # validation (backup/restore/convert on an Alpine container or
        # any init-less host). Fall back to the union of both families
        # as the allow-set; live paths are unaffected (they never call
        # this validator to decide what to deploy or restore).
        core_paths=$(core_family_paths "$srv") || core_paths=$(core_family_paths_union "$srv") || return 1
        allowed_paths+=$'\n'"$core_paths"
    done
    python3 -I - "$file" "$allowed_paths" <<'PY_MANAGED_PATHS'
import sys
from pathlib import Path
allowed={x for x in sys.argv[2].splitlines() if x}
lines=[x for x in Path(sys.argv[1]).read_text(encoding='utf-8',errors='strict').splitlines() if x]
if len(lines)!=len(set(lines)) or any(x not in allowed for x in lines): raise SystemExit(1)
PY_MANAGED_PATHS
}

validate_services_state_file() {
    local file="$1"
    [[ -f "$file" && ! -L "$file" ]] || return 1
    awk -F'|' '
      NF==0 {next}
      {n++}
      NF!=3 || $1 !~ /^(xray|sing-box|hysteria|shadowsocks|xray-latest)$/ || $2 !~ /^[01]$/ || $3 !~ /^(enabled|enabled-runtime|indirect|disabled)$/ {bad=1; exit}
      seen[$1]++ {bad=1; exit}
      # R1-06c: a zero-row file is not a valid state file: without a
      # row count the empty input exited 0 (bad never set), so a
      # zero-byte services.state was accepted as "all services fine".
      END {exit (bad || n==0)}
    ' "$file"
}

# S1-NEW-05: a service whose managed unit and config survive but whose
# binary was deleted (e.g. rm /usr/local/bin/xray) is NOT config-only
# (A-04 requires no unit AND no binary), yet its backup is a faithful
# snapshot: the deploy flow refetches the binary unconditionally, and
# uninstall needs no binary at all. Only backup CREATION may treat this
# shape as recoverable; restore gates stay strict (a restore must not
# reinstall a service with no binary).
backup_root_service_is_binary_missing_managed() {
    local root="$1" srv="$2" bin cfg
    case "$srv" in
        xray) bin="$root/usr/local/bin/xray"; cfg="$root/usr/local/etc/xray/config.json" ;;
        sing-box) bin="$root/usr/local/bin/sing-box"; cfg="$root/etc/sing-box/config.json" ;;
        hysteria) bin="$root/usr/local/bin/hysteria"; cfg="$root/etc/hysteria/config.yaml" ;;
        xray-latest) bin="$root/usr/local/bin/xray-latest"; cfg="$root/etc/ddr/xray-latest/config.json" ;;
        *) return 1 ;;
    esac
    [[ ! -e "$bin" && ! -L "$bin" ]] || return 1
    [[ -f "$cfg" ]] || return 1
    backup_root_service_is_managed "$root" "$srv"
}

validate_extracted_backup_content() {
    local root="$1" srv path src work mode="${2:-restore}"
    local live_state row
    work=$(dirname "$root")
    [[ -f "$work/meta/manifest.version" && -f "$work/meta/manifest.sha256" ]] || return 1
    grep -Fxq 'A-Box backup manifest v3' "$work/meta/manifest.version" || return 1
    validate_backup_manifest_tree "$work" || return 1
    # H-21 (Carbon R3): migrate a legacy .shortcut AFTER the manifest
    # tree check (its hashes cover the pre-migration bytes) and BEFORE
    # the strict parse below, so a backup still carrying the retired
    # xray-latest token validates instead of deadlocking. Runs on the
    # private extracted copy only; a file without the legacy token is
    # untouched (migrate returns 2). A corrupt manifest fails above,
    # before any byte is changed.
    shortcut_migrate_legacy_file "$root$ABOX_DIR/.shortcut" || true
    # SYD-B7: tree hashes prove the backup manifest file is intact, not that
    # its rows are well-formed; validate row semantics when present (a missing
    # manifest is left to the merge path, which handles it).
    if [[ -e "$root$ABOX_DIR/.managed-core-files.tsv" || -L "$root$ABOX_DIR/.managed-core-files.tsv" ]]; then
        [[ -f "$root$ABOX_DIR/.managed-core-files.tsv" && ! -L "$root$ABOX_DIR/.managed-core-files.tsv" ]] || return 1
        _manifest_rows_valid "$root$ABOX_DIR/.managed-core-files.tsv" || return 1
    fi
    validate_managed_paths_file "$work/meta/managed-paths.txt" || return 1
    validate_abox_cron_file "$work/meta/cron.abox.txt" || return 1
    grep -Eq '^(iptables|ufw|firewalld)$' "$work/meta/firewall.backend" || return 1
    # G8-4: an empty services.state is truthful -- not corrupt -- when
    # the tree holds no managed (non-config-only) service: a fresh host
    # with nothing deployed yet, or a converted legacy archive whose
    # services are config-only (units/binaries stripped, nothing to
    # start). Admit the empty file only in that case; whenever a
    # managed service is present in the tree, an empty file means the
    # capture lost rows and the strict R1-06c rejection still applies.
    # Non-empty files are always strictly validated, as before.
    if [[ -f "$work/meta/services.state" && ! -L "$work/meta/services.state" && ! -s "$work/meta/services.state" ]]; then
        for srv in xray sing-box hysteria shadowsocks xray-latest; do
            backup_root_contains_service "$root" "$srv" || continue
            backup_root_service_is_config_only "$root" "$srv" || return 1
        done
    else
        validate_services_state_file "$work/meta/services.state" || return 1
    fi
    [[ -f "$root$ABOX_DIR/.A-Box-owner" && ! -L "$root$ABOX_DIR/.A-Box-owner" ]] || return 1
    grep -Fxq 'A-Box managed directory v1' "$root$ABOX_DIR/.A-Box-owner" 2>/dev/null || return 1
    if [[ -e "$root$ABOX_DIR/.shortcut" || -L "$root$ABOX_DIR/.shortcut" ]]; then
        [[ -f "$root$ABOX_DIR/.shortcut" && ! -L "$root$ABOX_DIR/.shortcut" ]] || return 1
        shortcut_parse_state_file "$root$ABOX_DIR/.shortcut" || return 1
    fi
    # H-08: an archived zram.conf is never sourced (the helper only
    # whitelist-parses it); reject any archived copy whose lines do
    # not match that same whitelist. A runner in the archive must be
    # byte-identical to the script this backup records (meta
    # metadata.txt) -- it is never copied back (preserved name), but
    # a foreign runner must fail validation here.
    if [[ -e "$root$ABOX_DIR/zram.conf" || -L "$root$ABOX_DIR/zram.conf" ]]; then
        [[ -f "$root$ABOX_DIR/zram.conf" && ! -L "$root$ABOX_DIR/zram.conf" ]] || return 1
        grep -qvE '^(SIZE_MB=[0-9]+|ALGO=(zstd|lz4|lzo-rle|lzo))$' "$root$ABOX_DIR/zram.conf" 2>/dev/null && return 1
    fi
    if [[ -e "$root$ABOX_DIR/user-guard-runner.sh" || -L "$root$ABOX_DIR/user-guard-runner.sh" ]]; then
        [[ -f "$root$ABOX_DIR/user-guard-runner.sh" && ! -L "$root$ABOX_DIR/user-guard-runner.sh" ]] || return 1
        local _rec_sha='' _run_sha=''
        _rec_sha=$(sed -n 's/^Script SHA256: \([0-9a-fA-F]\{64\}\)$/\1/p' "$work/meta/metadata.txt" 2>/dev/null | head -1)
        if [[ -z "$_rec_sha" && -f "$0" && ! -L "$0" ]]; then
            _rec_sha=$(sha256sum -- "$0" 2>/dev/null | awk '{print $1}')
        fi
        [[ "$_rec_sha" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
        _run_sha=$(sha256sum -- "$root$ABOX_DIR/user-guard-runner.sh" 2>/dev/null | awk '{print $1}')
        [[ "${_run_sha,,}" == "${_rec_sha,,}" ]] || return 1
    fi
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        backup_root_contains_service "$root" "$srv" || continue
        if backup_root_service_is_config_only "$root" "$srv"; then
            # A-04: Config-only backup must NOT declare service as running,
            # and must contain the config file.
            ! grep -Eq "^${srv}\|" "$work/meta/services.state" 2>/dev/null || return 1
            case "$srv" in
                xray) [[ -f "$root/usr/local/etc/xray/config.json" ]] || return 1 ;;
                sing-box) [[ -f "$root/etc/sing-box/config.json" ]] || return 1 ;;
                hysteria) [[ -f "$root/etc/hysteria/config.yaml" ]] || return 1 ;;
                xray-latest) [[ -f "$root/etc/ddr/xray-latest/config.json" ]] || return 1 ;;
            esac
        else
            # S1-NEW-05 residual (followup5 A-leg): the binary can be
            # deleted while the process is still alive (rm
            # /usr/local/bin/xray, then straight into the menu), so the
            # freshly captured services.state TRUTHFULLY claims running
            # (|1|). Accept a |1| row only when it still matches the LIVE
            # reading exactly (whole srv|1|enabled triple): a stale or
            # forged |1| row — live stopped, live unqueryable, or live
            # enablement differing — still fails closed. The |0| path is
            # unchanged (no live query needed). Restore mode is
            # untouched: a backup archive claiming |1| with no binary is
            # still rejected there.
            if [[ "$mode" == backup ]] && backup_root_service_is_binary_missing_managed "$root" "$srv"; then
                if grep -Eq "^${srv}\\|0\\|(enabled|enabled-runtime|indirect|disabled)$" "$work/meta/services.state"; then
                    :
                elif grep -Eq "^${srv}\\|1\\|(enabled|enabled-runtime|indirect|disabled)$" "$work/meta/services.state"; then
                    live_state=$(managed_service_state_value "$srv" 2>/dev/null) || return 1
                    row=$(grep -E "^${srv}\\|1\\|(enabled|enabled-runtime|indirect|disabled)$" "$work/meta/services.state" 2>/dev/null) || return 1
                    [[ "$live_state" == "$row" ]] || return 1
                else
                    return 1
                fi
            else
                backup_root_service_is_managed "$root" "$srv" || return 1
                case "$srv" in
                    xray) [[ -f "$root/usr/local/bin/xray" && -f "$root/usr/local/etc/xray/config.json" ]] || return 1 ;;
                    sing-box) [[ -f "$root/usr/local/bin/sing-box" && -f "$root/etc/sing-box/config.json" ]] || return 1 ;;
                    hysteria) [[ -f "$root/usr/local/bin/hysteria" && -f "$root/etc/hysteria/config.yaml" ]] || return 1 ;;
                    xray-latest) [[ -f "$root/usr/local/bin/xray-latest" && -f "$root/etc/ddr/xray-latest/config.json" ]] || return 1 ;;
                esac
            fi
        fi
    done
    # Audit 20261203 BKR-02: the rows must correspond 1:1 with the
    # managed (non-config-only) services in the tree. The loop
    # above checks unit/binary/config but never requires a row for
    # each service, and never rejects a row for a service the tree
    # does not hold: an archive with two managed services and one
    # row passed preflight, and restore then stopped both but
    # applied state to only the listed one. (A row for a
    # config-only service is already rejected by the A-04 check
    # in the loop; the G8-4 empty-file case has no rows at all,
    # so both directions are vacuous there.)
    local _bkr_row_srv=''
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        if backup_root_contains_service "$root" "$srv" && ! backup_root_service_is_config_only "$root" "$srv"; then
            grep -Eq "^${srv}\|" "$work/meta/services.state" 2>/dev/null || return 1
        fi
    done
    while IFS='|' read -r _bkr_row_srv _ || [[ -n "$_bkr_row_srv" ]]; do
        [[ -n "$_bkr_row_srv" ]] || continue
        backup_root_contains_service "$root" "$_bkr_row_srv" || return 1
        backup_root_service_is_config_only "$root" "$_bkr_row_srv" && return 1
    done < "$work/meta/services.state"
    local aux_paths=''
    aux_paths=$(managed_auxiliary_paths) || return 1
    while IFS= read -r path; do
        src="$root$path"
        [[ -e "$src" || -L "$src" ]] || continue
        auxiliary_content_is_abox_managed "$src" "$path" || return 1
    done <<< "$aux_paths"
}

assert_restore_target_safe() {
    local root="$1" srv path c=''
    validate_extracted_backup_content "$root" || { msg "${RED}[!] Backup content ownership markers are invalid.${NC}"; return 1; }
    local conflicts=''
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        backup_root_contains_service "$root" "$srv" || continue
        conflicts=$(list_foreign_core_conflicts "$srv") || return 1
        c+="$conflicts"$'\n'
    done
    local aux_paths=''
    aux_paths=$(managed_auxiliary_paths) || return 1
    while IFS= read -r path; do
        [[ "$path" == /usr/local/bin/sb ]] && continue
        [[ -e "$root$path" || -L "$root$path" ]] || continue
        [[ ! -e "$path" && ! -L "$path" ]] || auxiliary_path_is_abox_managed "$path" || c+="aux|${path}"$'\n'
    done <<< "$aux_paths"
    [[ -z "${c//$'\n'/}" ]] || { msg "${RED}[!] Restore would overwrite non-A-Box paths:${NC}"; printf '%s' "$c" >&2; return 1; }
}

assert_restore_shortcut_safe() {
    local root="$1"
    # Wrappers are regenerable products: they are never restored by
    # copying the archived files. Only the state file is restored, and
    # only when it parses strictly. (An old backup has no .shortcut at
    # all; the live state is then left alone.)
    local _sc="$root$ABOX_DIR/.shortcut"
    if [[ -e "$_sc" || -L "$_sc" ]]; then
        [[ -f "$_sc" && ! -L "$_sc" ]] || return 1
        shortcut_parse_state_file "$_sc" || return 1
    fi
    return 0
}

abox_restore_preserved_name() {
    # F1 (2026-11-28): .hy2-hop-history.tsv is preserved, never cleared
    # and never overwritten by a backup's copy (see
    # _hy2hop_restore_handle_history): the live ledger outlives every
    # restore, and a backup without the file must not clear it.
    case "$1" in
        backups|diagnostics|preflight|.tz-rollback|.dns-backup|A-Box.sh|.backup-hmac.key|.runtime.lock|.runtime.lock.d|.hy2-hop-history.tsv|socket_probe.sh|geo_update.sh|traffic_monitor.sh|firewall_restore.sh|iptables.v4|iptables.v6|user-guard-runner.sh|zram.conf|zram.state|.swapfile.managed|.wallos-cf-token|wallos-caddy*|.abox-caddy-owned|wallos-images.txt|warp|.abox-wgcf-version|.abox-wgcf-owned|*.log) return 0 ;;
        *) return 1 ;;
    esac
}

# SYD-B5e R3b: preserve means untouched. When the backup lacks latest, the
# blanket stop would leave the preserved family down (service-state restore
# only touches services listed in the backup), and the residual sweep would
# kill its live PID, so skip latest on both steps here.
_manifest_rows_valid() {
    local file="$1" line t f p h rest TAB=$'\t'
    [[ -f "$file" && ! -L "$file" ]] || return 1
    # NUL bytes must fail closed. cmp is not guaranteed: diffutils may be
    # absent on minimal RPM images, so compare byte counts via coreutils
    # (tr + wc), which are always present. tr only removes NULs, so the
    # counts differ exactly when NULs were present.
    local _stripped_len _orig_len
    _stripped_len=$(tr -d '\000' < "$file" | wc -c)
    _orig_len=$(wc -c < "$file")
    (( _stripped_len == _orig_len )) || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        # SYD-B7: TAB is IFS whitespace, so a plain read folds empty fields
        # away; require exactly 3 TABs (4 fields) before splitting.
        local _notabs="${line//$TAB/}"
        [[ "$(( ${#line} - ${#_notabs} ))" -eq 3 ]] || return 1
        IFS=$'\t' read -r t f p h rest <<< "$line"
        [[ -z "${rest:-}" ]] || return 1
        case "$t" in F|D) ;; *) return 1 ;; esac
        case "$f" in xray|sing-box|hysteria|shadowsocks|xray-latest|cn-block) ;; *) return 1 ;; esac
        [[ "$p" == /* ]] || return 1
        case "$t" in
            F) [[ "$h" =~ ^[0-9a-f]{64}$ ]] || return 1 ;;
            D) [[ "$h" == '-' ]] || return 1 ;;
        esac
    done < "$file"
    return 0
}

# SYD-B6m: manifest merge for preserved families. Directory restore copies
# the backup's manifest over the live one, and the ownership loop only
# re-records backup-contained families, so a preserved family's rows would
# be lost permanently. Merge restores them: base = backup manifest rows,
# plus live rows for families still owned but absent from the backup.
# Backup-contained families keep backup rows (never live rows); families
# owned in neither live nor backup gain no rows; a family that stopped
# being owned before the merge (e.g. a rolled-back target) is never
# merged. Malformed rows fail closed; a missing snapshot is a no-op
# (fresh host that never had a manifest).
# SYD-B7: merge failure must not leave the backup manifest in place.
# The wrapper restores the pre-restore live manifest from the snapshot, but
# only when the snapshot itself is valid (rows + size); an invalid snapshot
# is never installed, and the caller preserves the work dir for forensics.
merge_retained_manifest_rows() {
    # Returns: 0 merged; 1 merge failed but live restored from snapshot;
    # 2 merge failed and rollback failed/unavailable (live NOT restored to
    # pre-restore state; caller must preserve forensics).
    # SYD-B8: rollback is atomic (same-dir temp copy + mode/owner + row
    # validation + rename, every step checked), so a failed rollback never
    # truncates or partially writes live; "undetermined" means not restored
    # to pre-restore state, never a torn live file.
    local root="$1" snapshot="$2" _rb_tmp="" _rb_ok=0
    if _merge_retained_manifest_rows_inner "$root" "$snapshot"; then return 0; fi
    if [[ -n "$snapshot" && -n "$ABOX_CORE_OWNERSHIP" && -f "$snapshot" && ! -L "$snapshot" ]] \
        && [[ "$(stat -c %s "$snapshot" 2>/dev/null || echo 99999999)" -le 4194304 ]] \
        && _manifest_rows_valid "$snapshot"; then
        if [[ ! -e "$ABOX_CORE_OWNERSHIP" || ( -f "$ABOX_CORE_OWNERSHIP" && ! -L "$ABOX_CORE_OWNERSHIP" ) ]]; then
            _rb_tmp=$(umask 077; mktemp "$(dirname "$ABOX_CORE_OWNERSHIP")/.managed-core-files.rollback.XXXXXX") || _rb_tmp=""
            if [[ -n "$_rb_tmp" ]] \
                && cp -a -- "$snapshot" "$_rb_tmp" 2>/dev/null \
                && chmod 600 "$_rb_tmp" 2>/dev/null \
                && { [[ $EUID -ne 0 ]] || chown root:root "$_rb_tmp" 2>/dev/null; } \
                && _manifest_rows_valid "$_rb_tmp" \
                && mv -f -- "$_rb_tmp" "$ABOX_CORE_OWNERSHIP" 2>/dev/null; then
                _rb_ok=1
            elif [[ -n "$_rb_tmp" ]]; then
                rm -f -- "$_rb_tmp" 2>/dev/null || true
            fi
        fi
    fi
    if [[ "$_rb_ok" == 1 ]]; then return 1; fi
    return 2
}

_merge_retained_manifest_rows_inner() {
    local root="$1" snapshot="$2" live tmp rows_file srv _brc=0 _orc=0
    local TAB=$'\t'
    [[ -n "$root" && -d "$root" && -n "$snapshot" ]] || return 1
    [[ ! -e "$snapshot" && ! -L "$snapshot" ]] && return 0
    [[ -f "$snapshot" && ! -L "$snapshot" ]] || return 1
    [[ "$(stat -c %s "$snapshot" 2>/dev/null || echo 99999999)" -le 4194304 ]] || return 1
    _manifest_rows_valid "$snapshot" || return 1
    live="$ABOX_CORE_OWNERSHIP"
    [[ -n "$live" ]] || return 1
    if [[ -e "$live" || -L "$live" ]]; then
        [[ -f "$live" && ! -L "$live" ]] || return 1
        [[ "$(stat -c %s "$live" 2>/dev/null || echo 99999999)" -le 4194304 ]] || return 1
        _manifest_rows_valid "$live" || return 1
    fi
    rows_file=$(mktemp) || return 1
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        # SYD-B7: containment is a trichotomy (0 contained / 1 absent /
        # anything else error), mirroring regen + manual-ownership loops;
        # a non-0/1 result must fail, never silently drop retained rows.
        backup_root_contains_service "$root" "$srv"; _brc=$?
        if [[ "$_brc" == 1 ]]; then
            :
        elif [[ "$_brc" == 0 ]]; then
            continue
        else
            rm -f -- "$rows_file"; return 1
        fi
        abox_owns_service "$srv"; _orc=$?
        if [[ "$_orc" == 0 ]]; then
            :
        elif [[ "$_orc" == 1 ]]; then
            continue
        else
            rm -f -- "$rows_file"; return 1
        fi
        while IFS= read -r line || [[ -n "$line" ]]; do
            IFS=$'\t' read -r t f p h rest <<< "$line"
            if [[ "$f" == "$srv" ]]; then
                # SYD-B7: an unchecked append lets ENOSPC silently lose
                # retained rows and install a partial manifest as success.
                printf '%s\n' "$line" >> "$rows_file" || { rm -f -- "$rows_file"; return 1; }
            fi
        done < "$snapshot"
    done
    [[ -s "$rows_file" ]] || { rm -f -- "$rows_file"; return 0; }
    tmp=$(umask 077; mktemp "$ABOX_DIR/.managed-core-files.merge.XXXXXX") || { rm -f -- "$rows_file"; return 1; }
    if [[ -f "$live" ]]; then cat -- "$live" > "$tmp" || { rm -f -- "$tmp" "$rows_file"; return 1; }; fi
    # SYD-B7: a base manifest without trailing LF would concatenate its last
    # row with the first retained row into one bad row; normalize first.
    # (command substitution strips trailing newlines, so a non-empty tail
    # output means the last byte is not LF.)
    if [[ -s "$tmp" ]]; then
        # SYD-B8: tail failure must fail the merge, never be read as
        # "already LF" (output and status are taken separately).
        local _tail_out='' _tail_rc=0
        _tail_out=$(tail -c 1 -- "$tmp" 2>/dev/null) || _tail_rc=$?
        if [[ "$_tail_rc" -ne 0 ]]; then rm -f -- "$tmp" "$rows_file"; return 1; fi
        if [[ -n "$_tail_out" ]]; then printf '\n' >> "$tmp" || { rm -f -- "$tmp" "$rows_file"; return 1; }; fi
    fi
    cat -- "$rows_file" >> "$tmp" || { rm -f -- "$tmp" "$rows_file"; return 1; }
    awk '!seen[$0]++' "$tmp" > "$tmp.dedup" || { rm -f -- "$tmp" "$tmp.dedup" "$rows_file"; return 1; }
    LC_ALL=C sort -t "$TAB" -k2,2 -k3,3 -o "$tmp.dedup" "$tmp.dedup" || { rm -f -- "$tmp" "$tmp.dedup" "$rows_file"; return 1; }
    # SYD-B7: the key-conflict loop below never validates row shape, so
    # re-validate the merged output before it can be installed.
    _manifest_rows_valid "$tmp.dedup" || { rm -f -- "$tmp" "$tmp.dedup" "$rows_file"; return 1; }
    local prev_key='' prev_line='' key cur
    while IFS= read -r cur || [[ -n "$cur" ]]; do
        IFS=$'\t' read -r t f p h rest <<< "$cur"
        key="$f$TAB$p"
        if [[ "$key" == "$prev_key" && "$cur" != "$prev_line" ]]; then
            rm -f -- "$tmp" "$tmp.dedup" "$rows_file"; return 1
        fi
        prev_key="$key"; prev_line="$cur"
    done < "$tmp.dedup"
    mv -f -- "$tmp.dedup" "$tmp" || { rm -f -- "$tmp" "$tmp.dedup" "$rows_file"; return 1; }
    # R13-02: the merged manifest must be re-checked against the
    # 4 MiB cap before it can be installed; a merge that grew past
    # the cap fails instead of silently installing an oversized
    # manifest (the caller restores the live manifest from the
    # snapshot, so the restore fails as a whole, not partially).
    [[ "$(stat -c %s "$tmp" 2>/dev/null || echo 99999999)" -le 4194304 ]] || { rm -f -- "$tmp" "$rows_file"; return 1; }
    chmod 600 "$tmp" || { rm -f -- "$tmp" "$rows_file"; return 1; }
    if [[ $EUID -eq 0 ]]; then chown root:root "$tmp" || { rm -f -- "$tmp" "$rows_file"; return 1; }; fi
    mv -f -- "$tmp" "$live" || { rm -f -- "$tmp" "$rows_file"; return 1; }
    rm -f -- "$rows_file"
    return 0
}

stop_managed_services_for_restore() {
    local failed=0 _contains_rc=0
    if [[ -n "${1:-}" && -d "$1" ]]; then
        backup_root_contains_service "$1" xray-latest || _contains_rc=$?
    fi
    if [[ "$_contains_rc" == 1 ]]; then
        stop_abox_service xray || failed=1
        stop_abox_service sing-box || failed=1
        stop_abox_service hysteria || failed=1
        stop_abox_service shadowsocks || failed=1
        kill_managed_residual_pids xray-latest >/dev/null 2>&1 || failed=1
        (( failed == 0 ))
    else
        stop_all_managed_services
    fi
}

clear_abox_runtime_for_restore() {
    local child base failed=0 preserve_latest=0 preserve_shortcut=0 _contains_rc=0
    [[ -d "$ABOX_DIR" && ! -L "$ABOX_DIR" ]] || return 0
    # SYD-B5e R3: the B5 preserve rule (old backup keeps live latest) must
    # hold across the clear step too, or the preserved family's config dir
    # is wiped here and regen later fails on the missing config.
    if [[ -n "${1:-}" && -d "$1" ]]; then
        backup_root_contains_service "$1" xray-latest || _contains_rc=$?
        [[ "$_contains_rc" == 1 ]] && preserve_latest=1
        # R13-01: an old backup without .shortcut must not delete
        # the live .shortcut state (the backup has nothing to
        # restore in its place; the live file is the only copy).
        if [[ ! -e "$1$ABOX_DIR/.shortcut" && ! -L "$1$ABOX_DIR/.shortcut" ]]; then
            preserve_shortcut=1
        fi
    fi
    for child in "$ABOX_DIR"/* "$ABOX_DIR"/.[!.]* "$ABOX_DIR"/..?*; do
        [[ -e "$child" || -L "$child" ]] || continue
        base=${child##*/}
        abox_restore_preserved_name "$base" && continue
        [[ "$preserve_shortcut" == 1 && "$base" == .shortcut ]] && continue
        [[ "$preserve_latest" == 1 && "$base" == xray-latest ]] && continue
        path_tree_has_mountpoint "$child" && { msg "${RED}[!] Restore cleanup encountered a mountpoint; aborting before deletion: ${child}${NC}"; return 1; }
    done
    for child in "$ABOX_DIR"/* "$ABOX_DIR"/.[!.]* "$ABOX_DIR"/..?*; do
        [[ -e "$child" || -L "$child" ]] || continue
        base=${child##*/}
        abox_restore_preserved_name "$base" && continue
        [[ "$preserve_shortcut" == 1 && "$base" == .shortcut ]] && continue
        [[ "$preserve_latest" == 1 && "$base" == xray-latest ]] && continue
        rm -rf -- "$child" || failed=1
    done
    (( failed == 0 ))
}

restore_abox_directory() {
    local root="$1" src child base
    src="$root$ABOX_DIR"
    [[ -d "$src" && ! -L "$src" ]] || return 1
    path_parent_chain_safe "$ABOX_DIR" || return 1
    if [[ -e "$ABOX_DIR" || -L "$ABOX_DIR" ]]; then
        [[ -d "$ABOX_DIR" && ! -L "$ABOX_DIR" ]] || return 1
    else
        install -d -m 700 "$ABOX_DIR" || return 1
    fi
    # R4C14-01: same criterion as backup (nested only); the data
    # directory itself may live on a separate filesystem.
    path_tree_has_nested_mountpoint "$ABOX_DIR" && return 1
    ensure_abox_dir_owned "$ABOX_DIR" || return 1
    for child in "$src"/* "$src"/.[!.]* "$src"/..?*; do
        [[ -e "$child" || -L "$child" ]] || continue
        base=${child##*/}
        abox_restore_preserved_name "$base" && continue
        # F1 (2026-11-28): a hop-pending file or hop-ledger lock file
        # must never land on live from a backup, even if an archive
        # somehow contains one (pending rows are transaction clues
        # tied to the source host's deploy attempt, not ledger rows;
        # the lock file is recreated on demand). The live ledger
        # itself is a preserved name above, so it is neither cleared
        # nor overwritten here.
        case "$base" in .hy2-hop-pending.tsv|.hy2-hop-history.lock) continue ;; esac
        [[ ! -L "$child" ]] || return 1
        cp -a -- "$child" "$ABOX_DIR/" || return 1
    done
    ensure_abox_dir_owned "$ABOX_DIR" || return 1
}

normalize_restored_runtime_ownership() {
    local family="$1" user group
    IFS=$'\t' read -r user group < <(abox_runtime_identity "$family") || return 1
    ensure_abox_runtime_identity "$family" || return 1
    case "$family" in
        sing-box)
            [[ -d /etc/sing-box && ! -L /etc/sing-box ]] || return 1
            chown -R "root:$group" /etc/sing-box || return 1
            ;;
        hysteria)
            [[ -d /etc/hysteria && ! -L /etc/hysteria ]] || return 1
            chown -R "root:$group" /etc/hysteria || return 1
            if [[ -d /etc/hysteria/acme ]]; then
                [[ ! -L /etc/hysteria/acme ]] || return 1
                chown -R "$user:$group" /etc/hysteria/acme || return 1
                # R10C14-01: marker via pinned fd; a symlink
                # swap is refused, never followed to /etc/passwd.
                if [[ -e /etc/hysteria/acme/.A-Box-managed || -L /etc/hysteria/acme/.A-Box-managed ]]; then
                    fd_secure_chown_chmod /etc/hysteria/acme/.A-Box-managed 0 0 600 || return 1
                fi
                chown "root:$group" /etc/hysteria/acme || return 1
            fi
            ;;
        xray)
            [[ -d /usr/local/etc/xray && ! -L /usr/local/etc/xray ]] || return 1
            chown -R "root:$group" /usr/local/etc/xray || return 1
            chmod 750 /usr/local/etc/xray || return 1
            ;;
        shadowsocks)
            # Neon-final sweep (20261211): this branch was missing, so
            # restoring a shadowsocks family always failed here
            # (restore_core_family_from_backup loops all four cores).
            [[ -d /etc/shadowsocks && ! -L /etc/shadowsocks ]] || return 1
            chown -R "root:$group" /etc/shadowsocks || return 1
            chmod 750 /etc/shadowsocks || return 1
            ;;
        xray-latest)
            [[ -d /etc/ddr/xray-latest && ! -L /etc/ddr/xray-latest ]] || return 1
            chown -R "root:$group" /etc/ddr/xray-latest || return 1
            chmod 750 /etc/ddr/xray-latest || return 1
            ;;
        *) return 1 ;;
    esac
}

# L8: known schedule lines per cron block (the same allowlist
# validate_abox_cron_file enforces for backup files). Used to recognise
# bare (unmarked) lines in a live crontab and in a backup file.
_abox_cron_block_known_lines() {
    case "${1:-}" in
        PROBE) printf '%s\n' '* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1' '* * * * * /usr/bin/flock -n /run/A-Box-probe-cron.lock /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1' ;;
        GEO) printf '%s\n' '0 3 * * 1 /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1' '0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1' ;;
        TRAFFIC) printf '%s\n' '* * * * * /bin/bash /etc/ddr/traffic_monitor.sh >/dev/null 2>&1' ;;
        USERGUARD) printf '%s\n' '*/5 * * * * /bin/bash /etc/ddr/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1' ;;
    esac
}

# L8: normalise a cron line for recognition: a non-default ABOX_DIR is
# folded back to /etc/ddr so a block installed from a relocated runtime
# dir is still recognised as the same schedule.
# R-N31: fold only at a directory boundary (next char '/' or end of
# line), mirroring validate_abox_cron_file's _norm. A bare
# ${var//...} fold corrupts /etc/ddr/... when ABOX_DIR is a proper
# prefix of /etc/ddr (e.g. /etc/dd -> /etc/ddrr). The line is scanned
# literally one char at a time; the quoted "$ABOX_DIR" patterns stay
# literal even when the line holds cron globs.
_abox_cron_normalize_line() {
    local _l="$1" _out='' _rest
    if [[ -n "${ABOX_DIR:-}" && "$ABOX_DIR" != '/etc/ddr' && "$ABOX_DIR" != '/' ]]; then
        _rest="$_l"
        while [[ -n "$_rest" ]]; do
            case "$_rest" in
                "$ABOX_DIR"/*)
                    _out+='/etc/ddr/'
                    _rest="${_rest#"$ABOX_DIR"/}"
                    ;;
                "$ABOX_DIR")
                    _out+='/etc/ddr'
                    _rest=''
                    ;;
                *)
                    _out+="${_rest:0:1}"
                    _rest="${_rest:1}"
                    ;;
            esac
        done
        _l="$_out"
    fi
    printf '%s\n' "$_l"
}

# L8: owner of a bare (unmarked) cron line, or nothing when the line is
# not a recognised A-Box schedule. External lines never match.
_abox_cron_bare_line_owner() {
    local _n
    _n=$(_abox_cron_normalize_line "${1:-}")
    case "$_n" in
        '* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1'|'* * * * * /usr/bin/flock -n /run/A-Box-probe-cron.lock /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1') printf 'PROBE\n' ;;
        '0 3 * * 1 /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1'|'0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1') printf 'GEO\n' ;;
        '* * * * * /bin/bash /etc/ddr/traffic_monitor.sh >/dev/null 2>&1') printf 'TRAFFIC\n' ;;
        '*/5 * * * * /bin/bash /etc/ddr/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1') printf 'USERGUARD\n' ;;
    esac
}

# L8: lenient inventory of the four managed blocks in the LIVE crontab.
# Prints "NAME<TAB>schedule-line" per block found (block form or bare
# line). No validation: a malformed live block is still reported (with
# whatever schedule line follows its BEGIN), so the restore report
# asserts the real crontab instead of an install intention. Unknown
# A-Box blocks and external lines are not listed. Returns 1 only when
# the crontab cannot be read at all.
_current_abox_cron_blocks() {
    local _cur_file _line _name _sched _end _owner
    _cur_file=$(mktemp) || return 1
    if ! read_crontab_to_file "$_cur_file"; then rm -f -- "$_cur_file"; return 1; fi
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        case "$_line" in
            '# A-Box PROBE BEGIN'|'# A-Box GEO BEGIN'|'# A-Box TRAFFIC BEGIN'|'# A-Box USERGUARD BEGIN')
                _name="${_line#\# A-Box }"
                _name="${_name% BEGIN}"
                IFS= read -r _sched || _sched=''
                IFS= read -r _end || _end=''
                printf '%s\t%s\n' "$_name" "$_sched"
                ;;
            '# A-Box '*)
                # Unknown A-Box block or stray END marker: not one of
                # the four managed blocks; ignored here (never deleted
                # by the restore merge either).
                ;;
            *)
                _owner=$(_abox_cron_bare_line_owner "$_line")
                if [[ -n "$_owner" ]]; then
                    printf '%s\t%s\n' "$_owner" "$_line"
                fi
                ;;
        esac
    done < "$_cur_file"
    rm -f -- "$_cur_file"
    return 0
}

# L8: parse the backup's meta/cron.abox.txt into the expected state for
# each block. Sets ABOX_RESTORE_CRON_FIDELITY to 'trusted' or 'unknown'
# and, per block, ABOX_RESTORE_CRON_<BLOCK> to 'installed (backup)',
# 'absent', or 'unknown', plus ABOX_RESTORE_CRON_<BLOCK>_LINE with the
# exact schedule line the backup carries (empty when absent/unknown).
# Only a successfully collected, validating backup file counts as
# evidence: a missing file, an unreadable file, or a validation failure
# all mean 'unknown' -- never "no blocks". A trusted backup that says
# nothing about a block means that block was absent at backup time.
parse_backup_cron_expectations() {
    local _root="${1:-}" _cron='' _line _name _sched _end _owner
    ABOX_RESTORE_CRON_FIDELITY='unknown'
    ABOX_RESTORE_CRON_PROBE='unknown'
    ABOX_RESTORE_CRON_GEO='unknown'
    ABOX_RESTORE_CRON_TRAFFIC='unknown'
    ABOX_RESTORE_CRON_USERGUARD='unknown'
    ABOX_RESTORE_CRON_PROBE_LINE=''
    ABOX_RESTORE_CRON_GEO_LINE=''
    ABOX_RESTORE_CRON_TRAFFIC_LINE=''
    ABOX_RESTORE_CRON_USERGUARD_LINE=''
    ABOX_RESTORE_CRON_COMPLETE=0
    [[ -n "$_root" ]] || return 1
    _cron="$(dirname -- "$_root")/meta/cron.abox.txt"
    [[ -f "$_cron" && ! -L "$_cron" ]] || return 0
    validate_abox_cron_file "$_cron" 2>/dev/null || return 0
    ABOX_RESTORE_CRON_FIDELITY='trusted'
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        # G8-9: the validator reads with Python splitlines (CRLF is a
        # normal line ending), but bash read keeps the trailing CR, so
        # a CRLF block matched neither the BEGIN title nor any bare
        # line and was judged absent (the merge would then delete the
        # live task). Strip one trailing CR per line so the parser
        # agrees with the validator.
        _line=${_line%$'\r'}
        case "$_line" in
            '# A-Box PROBE BEGIN'|'# A-Box GEO BEGIN'|'# A-Box TRAFFIC BEGIN'|'# A-Box USERGUARD BEGIN')
                _name="${_line#\# A-Box }"
                _name="${_name% BEGIN}"
                IFS= read -r _sched || _sched=''
                IFS= read -r _end || _end=''
                _sched=${_sched%$'\r'}
                _end=${_end%$'\r'}
                case "$_name" in
                    PROBE) ABOX_RESTORE_CRON_PROBE='installed (backup)'; ABOX_RESTORE_CRON_PROBE_LINE="$_sched" ;;
                    GEO) ABOX_RESTORE_CRON_GEO='installed (backup)'; ABOX_RESTORE_CRON_GEO_LINE="$_sched" ;;
                    TRAFFIC) ABOX_RESTORE_CRON_TRAFFIC='installed (backup)'; ABOX_RESTORE_CRON_TRAFFIC_LINE="$_sched" ;;
                    USERGUARD) ABOX_RESTORE_CRON_USERGUARD='installed (backup)'; ABOX_RESTORE_CRON_USERGUARD_LINE="$_sched" ;;
                esac
                ;;
            ''|'# A-Box '*)
                ;;
            *)
                _owner=$(_abox_cron_bare_line_owner "$_line")
                case "$_owner" in
                    PROBE) [[ "$ABOX_RESTORE_CRON_PROBE" == 'unknown' ]] && { ABOX_RESTORE_CRON_PROBE='installed (backup)'; ABOX_RESTORE_CRON_PROBE_LINE="$_line"; } ;;
                    GEO) [[ "$ABOX_RESTORE_CRON_GEO" == 'unknown' ]] && { ABOX_RESTORE_CRON_GEO='installed (backup)'; ABOX_RESTORE_CRON_GEO_LINE="$_line"; } ;;
                    TRAFFIC) [[ "$ABOX_RESTORE_CRON_TRAFFIC" == 'unknown' ]] && { ABOX_RESTORE_CRON_TRAFFIC='installed (backup)'; ABOX_RESTORE_CRON_TRAFFIC_LINE="$_line"; } ;;
                    USERGUARD) [[ "$ABOX_RESTORE_CRON_USERGUARD" == 'unknown' ]] && { ABOX_RESTORE_CRON_USERGUARD='installed (backup)'; ABOX_RESTORE_CRON_USERGUARD_LINE="$_line"; } ;;
                esac
                ;;
        esac
    done < "$_cron"
    [[ "$ABOX_RESTORE_CRON_PROBE" == 'unknown' ]] && ABOX_RESTORE_CRON_PROBE='absent'
    [[ "$ABOX_RESTORE_CRON_GEO" == 'unknown' ]] && ABOX_RESTORE_CRON_GEO='absent'
    [[ "$ABOX_RESTORE_CRON_TRAFFIC" == 'unknown' ]] && ABOX_RESTORE_CRON_TRAFFIC='absent'
    [[ "$ABOX_RESTORE_CRON_USERGUARD" == 'unknown' ]] && ABOX_RESTORE_CRON_USERGUARD='absent'
    return 0
}

# L4-E10 (final-round) + L8: decide the USERGUARD expectation after a
# restore. This function installs nothing; the unified restore
# (restore_abox_cron_from_backup) installs all four blocks in one merge.
# Layered by backup fidelity (see parse_backup_cron_expectations):
#   1. backup meta/cron.abox.txt validates AND carries a USERGUARD block
#      -> 'installed (backup)' with the backup's exact line (the
#        validator only allows the default tick line, so a tampered
#        rhythm can never be installed from the backup);
#   2. otherwise, when users exist or the guard runner is present ->
#      'installed (default)' with the default rhythm. This is the
#      pre-existing L4-E10 deliberate exception, kept explicitly: the
#      guard tick is a live invariant re-established by users_sync, so
#      a restore must not silently drop it for a host that has users.
#      It is labelled '(default)' in every report so it is never
#      mistaken for a backup-faithful restore;
#   3. otherwise -> 'absent'.
# When the backup fidelity is unknown, the expectation stays 'unknown':
# an unjudgeable backup must not decide the block either way.
# Sets ABOX_RESTORE_CRON_USERGUARD[_LINE]. Returns 1 only when the
# restore root argument is missing.
restore_user_guard_cron_block() {
    local _restore_root="${1:-}" _users_dir='' _runner='' _runner_q='' _have_users=0
    [[ -n "$_restore_root" ]] || return 1
    [[ "${ABOX_RESTORE_CRON_FIDELITY:-unknown}" == 'trusted' ]] || return 0
    [[ "${ABOX_RESTORE_CRON_USERGUARD:-unknown}" == 'installed (backup)' ]] && return 0
    _users_dir="${ABOX_USERS_DIR:-${USERS_DIR:-/etc/ddr/users.d}}"
    _runner="${ABOX_DIR:-/etc/ddr}/user-guard-runner.sh"
    if [[ -d "$_users_dir" ]] && [[ -n "$(ls -A "$_users_dir" 2>/dev/null)" ]]; then _have_users=1; fi
    if (( _have_users == 1 )) || [[ -f "$_runner" && ! -L "$_runner" ]]; then
        _runner_q="$_runner"
        if [[ "$_runner" == *[[:space:]]* ]]; then _runner_q=$(shell_single_quote "$_runner"); fi
        ABOX_RESTORE_CRON_USERGUARD='installed (default)'
        ABOX_RESTORE_CRON_USERGUARD_LINE="*/5 * * * * /bin/bash $_runner_q --user-guard-tick >/dev/null 2>&1"
        return 0
    fi
    ABOX_RESTORE_CRON_USERGUARD='absent'
    ABOX_RESTORE_CRON_USERGUARD_LINE=''
    return 0
}

# L8: expected/actual token for one block in the restore report.
# Expected 'installed (backup)' / 'installed (default)' both report as
# 'installed'; the default provenance is flagged separately (see
# report_restore_cron_status) so it is never mistaken for backup truth.
_restore_cron_report_token() {
    local _name="$1" _expect_var="ABOX_RESTORE_CRON_${1}" _actual_var="ABOX_RESTORE_CRON_ACTUAL_${1}" _expect _actual
    _expect="${!_expect_var:-unknown}"
    _actual="${!_actual_var:-unknown}"
    case "$_expect" in
        'installed (backup)'|'installed (default)') _expect='installed' ;;
        'absent') _expect='absent' ;;
        *) _expect='unknown' ;;
    esac
    case "$_actual" in
        'installed'|'absent'|'mismatched') ;;
        *) _actual='unknown' ;;
    esac
    printf 'expected=%s actual=%s' "$_expect" "$_actual"
}

# L8: re-read the LIVE crontab and record, per block, the actual state
# (installed / absent / mismatched / unknown) in
# ABOX_RESTORE_CRON_ACTUAL_<BLOCK>, and whether the live state matches
# the parsed expectation in ABOX_RESTORE_CRON_COMPLETE (1/0). 'installed'
# requires the live schedule line to equal the expected line up to the
# A-Box directory spelling (G8-8: the merge rewrites /etc/ddr to the
# current $ABOX_DIR, so both sides are compared normalized); a block
# present with a different schedule is 'mismatched', not a success.
# Returns 1 only when the live crontab cannot be read at all (actuals
# stay 'unknown'); a mismatch is reported via COMPLETE=0, not via rc.
_refresh_restore_cron_actuals() {
    local _name _expect_var _expect _line_var _line _found _actual_line _complete=1
    ABOX_RESTORE_CRON_ACTUAL_PROBE='unknown'
    ABOX_RESTORE_CRON_ACTUAL_GEO='unknown'
    ABOX_RESTORE_CRON_ACTUAL_TRAFFIC='unknown'
    ABOX_RESTORE_CRON_ACTUAL_USERGUARD='unknown'
    ABOX_RESTORE_CRON_COMPLETE=0
    local _live
    _live=$(_current_abox_cron_blocks 2>/dev/null) || return 1
    for _name in PROBE GEO TRAFFIC USERGUARD; do
        _expect_var="ABOX_RESTORE_CRON_${_name}"
        _expect="${!_expect_var:-unknown}"
        _line_var="ABOX_RESTORE_CRON_${_name}_LINE"
        _line="${!_line_var:-}"
        _found=$(awk -F'\t' -v n="$_name" '$1 == n { print "1"; exit }' <<< "$_live")
        if [[ -z "$_found" ]]; then
            case "$_name" in
                PROBE) ABOX_RESTORE_CRON_ACTUAL_PROBE='absent' ;;
                GEO) ABOX_RESTORE_CRON_ACTUAL_GEO='absent' ;;
                TRAFFIC) ABOX_RESTORE_CRON_ACTUAL_TRAFFIC='absent' ;;
                USERGUARD) ABOX_RESTORE_CRON_ACTUAL_USERGUARD='absent' ;;
            esac
            [[ "$_expect" == 'absent' ]] || _complete=0
            continue
        fi
        _actual_line=$(awk -F'\t' -v n="$_name" '$1 == n { print $2; exit }' <<< "$_live")
        # Audit 20261203 CRON-02 (b): the old code looked at only
        # the FIRST matching record per block, so with a duplicate
        # present (a bare entry that survived an old buggy strip
        # plus the appended marked entry) it compared the first
        # line -- which normalizes equal -- and reported
        # installed/complete. Two records for one block mean the
        # live crontab does not hold exactly the expected single
        # entry: report mismatched, never installed.
        _actual_count=$(awk -F'\t' -v n="$_name" '$1 == n { c++ } END { print c+0 }' <<< "$_live")
        if (( _actual_count > 1 )); then
            case "$_name" in
                PROBE) ABOX_RESTORE_CRON_ACTUAL_PROBE='mismatched' ;;
                GEO) ABOX_RESTORE_CRON_ACTUAL_GEO='mismatched' ;;
                TRAFFIC) ABOX_RESTORE_CRON_ACTUAL_TRAFFIC='mismatched' ;;
                USERGUARD) ABOX_RESTORE_CRON_ACTUAL_USERGUARD='mismatched' ;;
            esac
            _complete=0
            continue
        fi
        # G8-8: the merge rewrites the backup's /etc/ddr prefix to this
        # host's $ABOX_DIR, so the live line and the backup line differ
        # by directory spelling only. Compare with both sides folded
        # through _abox_cron_normalize_line ($ABOX_DIR -> /etc/ddr), so
        # a relocated restore still verifies as installed.
        if [[ -n "$_line" && "$(_abox_cron_normalize_line "$_actual_line")" == "$(_abox_cron_normalize_line "$_line")" ]]; then
            case "$_name" in
                PROBE) ABOX_RESTORE_CRON_ACTUAL_PROBE='installed' ;;
                GEO) ABOX_RESTORE_CRON_ACTUAL_GEO='installed' ;;
                TRAFFIC) ABOX_RESTORE_CRON_ACTUAL_TRAFFIC='installed' ;;
                USERGUARD) ABOX_RESTORE_CRON_ACTUAL_USERGUARD='installed' ;;
            esac
            case "$_expect" in
                'installed (backup)'|'installed (default)') ;;
                *) _complete=0 ;;
            esac
        else
            case "$_name" in
                PROBE) ABOX_RESTORE_CRON_ACTUAL_PROBE='mismatched' ;;
                GEO) ABOX_RESTORE_CRON_ACTUAL_GEO='mismatched' ;;
                TRAFFIC) ABOX_RESTORE_CRON_ACTUAL_TRAFFIC='mismatched' ;;
                USERGUARD) ABOX_RESTORE_CRON_ACTUAL_USERGUARD='mismatched' ;;
            esac
            _complete=0
        fi
    done
    ABOX_RESTORE_CRON_COMPLETE="$_complete"
    return 0
}

# L8: install the four blocks as one merged crontab: the current
# crontab's non-A-Box lines are kept verbatim, all four managed blocks
# (and recognised bare lines) are stripped, and exactly the expected
# blocks are appended with their expected schedule lines. One
# compare-and-swap commit (commit_crontab_if_unchanged). Returns the
# commit status.
_merge_abox_cron_from_expectations() {
    local _current _merged _name _expect_var _expect _line_var _line _rc=0
    _current=$(mktemp) || return 1
    _merged=$(mktemp) || { rm -f -- "$_current"; return 1; }
    if ! read_crontab_to_file "$_current"; then rm -f -- "$_current" "$_merged"; return 1; fi
    if ! strip_abox_cron_blocks_from_file "$_current" "$_merged"; then rm -f -- "$_current" "$_merged"; return 1; fi
    for _name in PROBE GEO TRAFFIC USERGUARD; do
        _expect_var="ABOX_RESTORE_CRON_${_name}"
        _expect="${!_expect_var:-unknown}"
        case "$_expect" in
            'installed (backup)'|'installed (default)')
                _line_var="ABOX_RESTORE_CRON_${_name}_LINE"
                _line="${!_line_var:-}"
                [[ -n "$_line" ]] || { rm -f -- "$_current" "$_merged"; return 1; }
                case "$_line" in *$'\n'*|*%*) rm -f -- "$_current" "$_merged"; return 1 ;; esac
                # G8-8: the backup's line names the helper script at the
                # BACKUP host's directory; the restore prepares the
                # helper at THIS host's $ABOX_DIR. Rewrite the /etc/ddr
                # prefix to the current ABOX_DIR so the installed
                # schedule points at the script that exists here
                # instead of a dangling /etc/ddr path.
                if [[ -n "${ABOX_DIR:-}" && "$ABOX_DIR" != '/etc/ddr' && "$ABOX_DIR" != '/' ]]; then
                    _line="${_line//\/etc\/ddr/$ABOX_DIR}"
                fi
                {
                    printf '%s\n' "# A-Box ${_name} BEGIN"
                    printf '%s\n' "$_line"
                    printf '%s\n' "# A-Box ${_name} END"
                } >> "$_merged" || { rm -f -- "$_current" "$_merged"; return 1; }
                ;;
        esac
    done
    commit_crontab_if_unchanged "$_current" "$_merged" || _rc=$?
    rm -f -- "$_current" "$_merged"
    return "$_rc"
}

# L8: unknown-fidelity path -- prepare helper scripts only for blocks
# that are currently present, so a preserved schedule keeps a working
# script. Best-effort: a failed preparation is warned, never fatal,
# because the cron itself is left untouched on this path.
_restore_abox_cron_prepare_present_scripts() {
    local _present _name
    _present=$(_current_abox_cron_blocks 2>/dev/null | cut -f1 || true)
    for _name in PROBE GEO TRAFFIC USERGUARD; do
        grep -Fxq "$_name" <<< "$_present" || continue
        case "$_name" in
            PROBE) setup_health_monitor scripts-only >/dev/null 2>&1 || msg "[!] Preserved PROBE block kept, but socket_probe.sh could not be prepared." >&2 ;;
            GEO)
                if abox_owns_service xray; then
                    setup_geo_cron scripts-only >/dev/null 2>&1 || msg "[!] Preserved GEO block kept, but geo_update.sh could not be prepared." >&2
                else
                    msg "[!] Preserved GEO block kept, but xray is not owned; geo_update.sh left as-is." >&2
                fi
                ;;
            TRAFFIC) setup_traffic_monitor scripts-only >/dev/null 2>&1 || msg "[!] Preserved TRAFFIC block kept, but traffic_monitor.sh could not be prepared." >&2 ;;
            USERGUARD) setup_user_guard scripts-only >/dev/null 2>&1 || msg "[!] Preserved USERGUARD block kept, but user-guard-runner.sh could not be prepared." >&2 ;;
        esac
    done
    return 0
}

# L8: restore the four cron blocks from the backup, as one group.
#   * trusted backup: install exactly the blocks the backup carries
#     (with the backup's exact schedule lines), remove the rest, in a
#     single merged crontab install. Helper scripts are prepared first
#     (scripts-only setup_*), so a block is never installed pointing at
#     a missing helper; a block whose script cannot be prepared fails
#     the restore instead of installing a dangling schedule. A TRAFFIC
#     block the backup carries but the restored environment cannot run
#     (no valid TRAFFIC_LIMIT_GB) likewise fails closed. One deliberate
#     exception: a GEO block whose xray is definitively not A-Box-owned
#     after the restore (abox_owns_service rc 1, e.g. the backup tree
#     carries no xray.service) is downgraded to 'absent' with a warning
#     instead of failing the restore -- setup_geo_cron's own invariant
#     is "no owned xray, no GEO block", so converging to absent is the
#     product state, not a dangling schedule. An owns query error
#     (rc >= 2) still fails closed, as does an owned xray whose geo
#     helper cannot be prepared.
#   * unknown backup (missing/invalid meta/cron.abox.txt): preserve the
#     live blocks verbatim -- absence of evidence is not evidence of
#     absence -- and report expected=unknown. The restore still succeeds.
# Helper scripts of absent blocks are left alone: inert without their
# cron block, and other paths may still reference them.
# Returns 1 when a trusted expectation could not be installed or
# verified (fail closed, like the old unconditional install); the
# unknown-fidelity path returns 0 with COMPLETE=0.
restore_abox_cron_from_backup() {
    local _root="${1:-}" _name _expect_var _expect _line_var _line _script _owns_rc=0
    [[ -n "$_root" ]] || return 1
    parse_backup_cron_expectations "$_root" || return 1
    restore_user_guard_cron_block "$_root" || return 1
    if [[ "${ABOX_RESTORE_CRON_FIDELITY:-unknown}" != 'trusted' ]]; then
        _restore_abox_cron_prepare_present_scripts || true
        _refresh_restore_cron_actuals || true
        ABOX_RESTORE_CRON_COMPLETE=0
        msg "${YELLOW}[!] Restore cron fidelity unknown (backup meta/cron.abox.txt missing or invalid); existing A-Box cron blocks preserved as-is -- verify by hand.${NC}" >&2
        return 0
    fi
    for _name in PROBE GEO TRAFFIC USERGUARD; do
        _expect_var="ABOX_RESTORE_CRON_${_name}"
        _expect="${!_expect_var:-unknown}"
        case "$_name" in
            PROBE) _script="${ABOX_DIR:-/etc/ddr}/socket_probe.sh" ;;
            GEO) _script="${ABOX_DIR:-/etc/ddr}/geo_update.sh" ;;
            TRAFFIC) _script="${ABOX_DIR:-/etc/ddr}/traffic_monitor.sh" ;;
            USERGUARD) _script="${ABOX_DIR:-/etc/ddr}/user-guard-runner.sh" ;;
        esac
        case "$_expect" in
            'installed (backup)'|'installed (default)')
                case "$_name" in
                    PROBE) setup_health_monitor scripts-only || return 1 ;;
                    GEO)
                        # FIX4 (20261204): a backup can carry a GEO
                        # block while the restored tree has no
                        # xray.service (xray ran without an A-Box
                        # unit at backup time). setup_geo_cron's
                        # not-owned branch then deletes geo_update.sh
                        # and returns 0, and the existence check below
                        # failed every such restore. Downgrade GEO to
                        # absent when xray is definitively not owned
                        # (rc 1); the merge strips any live GEO block
                        # and the helper is left as-is, like every
                        # absent block. A query error (rc >= 2, the
                        # BKR-01 third state) still fails closed.
                        abox_owns_service xray; _owns_rc=$?
                        if (( _owns_rc >= 2 )); then return 1; fi
                        if (( _owns_rc == 1 )); then
                            ABOX_RESTORE_CRON_GEO='absent'
                            ABOX_RESTORE_CRON_GEO_LINE=''
                            msg "${YELLOW}[!] Backup schedules a GEO block but xray is not an A-Box-owned service after restore; GEO block dropped (geo_update.sh left as-is). Deploy xray to re-enable Geo updates.${NC}" >&2
                            continue
                        fi
                        setup_geo_cron scripts-only || return 1
                        ;;
                    TRAFFIC)
                        if ! valid_traffic_limit_gb "${TRAFFIC_LIMIT_GB:-}"; then
                            msg "${RED}[!] Backup schedules a TRAFFIC block but the restored environment has no valid TRAFFIC_LIMIT_GB; refusing to install a monitor that would fail closed. Set a traffic limit or remove the block by hand.${NC}" >&2
                            return 1
                        fi
                        setup_traffic_monitor scripts-only || return 1
                        ;;
                    USERGUARD) setup_user_guard scripts-only || return 1 ;;
                esac
                # The script must exist and be executable, or the block
                # would point at a dead helper. This stays fail-closed
                # for every block that remains expected-installed,
                # including GEO with an owned xray.
                [[ -f "$_script" && ! -L "$_script" && -x "$_script" ]] || return 1
                ;;
            'absent')
                ;;
            *) return 1 ;;
        esac
    done
    _merge_abox_cron_from_expectations || return 1
    if ! _refresh_restore_cron_actuals; then
        # The merge itself was verified by its compare-and-swap commit;
        # a re-read failure only means the outcome could not be
        # re-confirmed. Report actual=unknown instead of failing a
        # restore whose crontab is already correct.
        msg "${YELLOW}[!] Could not re-read crontab to verify the restore; cron status is unverified (see report below).${NC}" >&2
        return 0
    fi
    [[ "${ABOX_RESTORE_CRON_COMPLETE:-0}" == 1 ]] || return 1
    return 0
}

# L4-E10: one-line restore summary of the four cron blocks, now as
# expected vs actual (re-read from the live crontab, so the report
# asserts reality, not install intent). A trusted backup with no PROBE
# and a live PROBE reports 'expected=absent actual=installed' and is
# judged incomplete, never hidden behind a bare 'installed'. An
# unjudgeable backup reports 'expected=unknown'.
report_restore_cron_status() {
    _refresh_restore_cron_actuals 2>/dev/null || true
    local _note=''
    [[ "${ABOX_RESTORE_CRON_USERGUARD:-}" == 'installed (default)' ]] && _note=' (USERGUARD installed by default rebuild, not from backup)'
    msg "[cron restore] PROBE:$(_restore_cron_report_token PROBE) GEO:$(_restore_cron_report_token GEO) TRAFFIC:$(_restore_cron_report_token TRAFFIC) USERGUARD:$(_restore_cron_report_token USERGUARD)${_note}"
    if [[ "${ABOX_RESTORE_CRON_FIDELITY:-unknown}" != 'trusted' ]]; then
        msg "${YELLOW}[!] Cron restore fidelity unknown (backup cron missing or invalid); existing blocks preserved as-is.${NC}" >&2
    elif [[ "${ABOX_RESTORE_CRON_COMPLETE:-0}" != 1 ]]; then
        msg "${YELLOW}[!] Cron restore incomplete: live crontab does not match the backup (see expected vs actual above).${NC}" >&2
    fi
    return 0
}

# L8: A-Box jails the restored on-disk config enables. Parses
# /etc/fail2ban/jail.d/A-Box.local for [A-Box-*] sections with
# 'enabled = true' (spaces/case tolerated). A section without an
# enabled line counts as disabled: file presence alone does not prove
# a jail is effectively enabled. Prints one jail name per line.
fail2ban_expected_jails() {
    local _jail_file='/etc/fail2ban/jail.d/A-Box.local'
    [[ -f "$_jail_file" && ! -L "$_jail_file" ]] || return 0
    # Audit 20261203 F2B-02: the old parser only recognised a
    # literal `enabled = true` in the jail's own section. Fail2ban
    # reads this file with ConfigParser.getboolean, for which
    # true/yes/1/on (any case) are all true, and a jail inherits
    # `enabled` from [DEFAULT] when it sets none itself -- the
    # same inheritance _fail2ban_expected_param already honours
    # (G8-10). A jail fail2ban considers enabled but this parser
    # omitted was classified stale after reload and stopped.
    # Mirror the sibling: record each jail's own value and the
    # DEFAULT value, decide own-beats-DEFAULT at END, so the
    # verdict is independent of [DEFAULT]'s position in the file.
    # Audit 20261203 F2B-02 (re-review): a section header with
    # TRAILING whitespace (`[sshd] `) is a valid ConfigParser
    # section, but the old section test (/^\[.*\]$/) did not match
    # it, so the section stayed on the previous jail and the next
    # jail's `enabled` line was recorded as the previous jail's
    # own value. Strip trailing whitespace before the section
    # test (and store the stripped line, so `[DEFAULT] ` and
    # `[A-Box-tcp] ` match correctly too).
    awk '
      { sub(/[ \t]+$/, "", $0); if ($0 ~ /^\[.*\]$/) { section=$0; next } }
      {
        line=tolower($0); sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
        if (line ~ /^enabled[ \t]*=/) {
          value=line; sub(/^enabled[ \t]*=[ \t]*/, "", value)
          sub(/[ \t]*[#;].*$/, "", value); sub(/[ \t]+$/, "", value)
          if (section == "[DEFAULT]") def=value
          else if (section ~ /^\[A-Box-(tcp|udp)(-[0-9]+)?\]$/) own[section]=value
        }
        if (section ~ /^\[A-Box-(tcp|udp)(-[0-9]+)?\]$/ && !(section in seen)) { seen[section]=1; order[++n]=section }
      }
      END {
        for (i=1; i<=n; i++) {
          s=order[i]
          v = (s in own) ? own[s] : def
          if (v == "true" || v == "yes" || v == "1" || v == "on") { gsub(/^\[|\]$/, "", s); print s }
        }
      }
    ' "$_jail_file"
}

# L8: jails the RUNNING fail2ban currently has loaded (one per line).
# Returns 1 when the client is missing or the status cannot be read.
# An empty jail list is a valid empty result (rc 0).
fail2ban_loaded_jails() {
    local _out _list
    command -v fail2ban-client >/dev/null 2>&1 || return 1
    _out=$(fail2ban-client status 2>/dev/null) || return 1
    grep -Fq 'Jail list:' <<< "$_out" || return 1
    _list=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$_out" | head -1)
    [[ -n "$_list" ]] || return 0
    printf '%s\n' "$_list" | tr ',' '\n' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | awk 'NF'
}

# L8: whether the fail2ban server is currently alive (ping, not the
# service unit: ping is what the client itself uses to decide).
fail2ban_service_running() {
    command -v fail2ban-client >/dev/null 2>&1 || return 1
    fail2ban-client ping >/dev/null 2>&1
}

# G8-10: the expected value of one fail2ban parameter for one A-Box jail,
# from /etc/fail2ban/jail.d/A-Box.local. A parameter set in the jail's own
# section wins; otherwise the [DEFAULT] section's value applies (fail2ban
# inheritance). Prints the raw value (comments stripped) or nothing.
_fail2ban_expected_param() {
    local _jail="$1" _param="$2" _jail_file='/etc/fail2ban/jail.d/A-Box.local'
    [[ -f "$_jail_file" && ! -L "$_jail_file" ]] || return 1
    awk -v jail="[$_jail]" -v param="$_param" '
      /^\[.*\]$/ { section=$0; next }
      {
        line=$0; sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
        if (line ~ "^" param "[ \t]*=") {
          value=line; sub("^" param "[ \t]*=[ \t]*", "", value)
          sub(/[ \t]*[#;].*$/, "", value); sub(/[ \t]+$/, "", value)
          if (section == "[DEFAULT]") def=value
          else if (section == jail) own=value
        }
      }
      END { if (own != "") print own; else if (def != "") print def }
    ' "$_jail_file"
}

# G8-10: normalize a fail2ban time value to plain seconds. Plain (and
# negative) integers pass through; one or more <digits><unit> groups
# (s/m/h/d/w) are converted and summed. Anything else fails (rc 1);
# the caller treats an unconvertible value as a mismatch (fail
# closed), never as a skip.
# R-N3: values are decimal, never octal. A leading zero must not
# change the value (010m is 600, not 480; 08m is 480, not an error),
# and a bare "010" must compare equal to "10", so leading zeros are
# stripped via 10# before any arithmetic. 10# rejects a sign, so the
# sign is carried separately (-0 normalises to 0).
# q11-N3: fail2ban also accepts compound durations (e.g. `1h30m`), so
# the single-unit branch is generalised to a sum of groups; spaces
# between groups are tolerated.
# q11-N5: bash arithmetic wraps silently at 64 bits (2^64+600 became
# 600), so every conversion is overflow-guarded before it is used:
# the 10# conversion is verified by round-trip (a wrapped value can
# never re-stringify to its canonical digits), and each multiplication
# and addition is checked against 9223372036854775807 first. An
# overflowing value fails (rc 1) instead of normalising to a wrong
# small number.
_fail2ban_seconds() {
    local _v="$1" _n _u _sign='' _digits _canon _total=0 _rest _num _term _mult
    if [[ "$_v" =~ ^(-?)([0-9]+)$ ]]; then
        _sign="${BASH_REMATCH[1]}"; _digits="${BASH_REMATCH[2]}"
        _canon="${_digits#"${_digits%%[!0]*}"}"
        [[ -n "$_canon" ]] || _canon='0'
        _n=$(( 10#$_canon ))
        [[ "$_n" == "$_canon" ]] || return 1
        (( _n == 0 )) && _sign=''
        printf '%s' "${_sign}${_n}"; return 0
    fi
    _rest="${_v//[[:space:]]/}"
    if [[ "$_rest" =~ ^([0-9]+[smhdw])+$ ]]; then
        while [[ "$_rest" =~ ^([0-9]+)([smhdw])(.*)$ ]]; do
            _digits="${BASH_REMATCH[1]}"; _u="${BASH_REMATCH[2]}"; _rest="${BASH_REMATCH[3]}"
            _canon="${_digits#"${_digits%%[!0]*}"}"
            [[ -n "$_canon" ]] || _canon='0'
            _num=$(( 10#$_canon ))
            [[ "$_num" == "$_canon" ]] || return 1
            case "$_u" in
                s) _mult=1 ;;
                m) _mult=60 ;;
                h) _mult=3600 ;;
                d) _mult=86400 ;;
                w) _mult=604800 ;;
            esac
            (( _num <= 9223372036854775807 / _mult )) || return 1
            _term=$(( _num * _mult ))
            (( _total <= 9223372036854775807 - _term )) || return 1
            _total=$(( _total + _term ))
        done
        printf '%s' "$_total"; return 0
    fi
    return 1
}

# G8-10: whether one loaded jail's live parameters match the restored
# on-disk config. Only parameters explicitly set (in the jail section
# or [DEFAULT]) are compared. A loaded value that cannot be read counts
# as a mismatch (fail closed): a running jail must answer `get`, and an
# unreadable parameter must never be reported as converged.
# q11-N3: the same fail-closed rule applies to the expected side: an
# expected value that cannot be converted to seconds is a mismatch
# (return 1), not a skip. Skipping it let a stale loaded value (e.g.
# bantime 600s against an expected `1h30m`) be judged converged, so
# the reload that would have applied the new value never happened.
# q11-N1: the filter a jail runs with is NOT a queryable
# fail2ban-client `get` parameter (R-N2: `get <jail> filter` always
# fails), so a filter-only change was invisible to the convergence
# check. A textual failregex comparison cannot close the gap
# either: `get <jail> failregex` prints the regexes with <HOST>
# expanded, while the on-disk filter (and `fail2ban-client -d`)
# keeps <HOST> literal, so the two sides never compare equal even
# when the filter is unchanged (verified against real fail2ban
# 1.1.0). The check therefore compares against what the converge
# last applied, recorded in the marker file: a disk change, or a
# runtime-only regex change (`set <jail> addfailregex`), makes the
# marker stale and forces a reload. A missing marker fails closed
# (mismatch): the first run after an upgrade reloads once, then
# records. Marker lines (tab-separated, one per jail):
#   <jail> <filter value> <disk sha256> <loaded sha256>
# The marker path honours ABOX_F2B_FILTER_STATE (test override);
# the default follows the /etc/ddr dotfile convention.
_fail2ban_expected_filter() {
    local _jail="$1" _filter
    _filter=$(_fail2ban_expected_param "$_jail" 'filter' 2>/dev/null) || _filter=''
    # fail2ban defaults an unset filter to the jail name
    # (jail.conf [DEFAULT]: filter = %(__name__)s).
    [[ -n "$_filter" ]] || _filter="$_jail"
    printf '%s' "$_filter"
}

# q11-N1: sha256 over a filter definition: the filter file itself,
# its .local overlay when present, and any files it pulls in via
# before=/after= (resolved recursively; the visited set caps the
# walk, so cycles terminate). Include parsing is best-effort and
# only feeds the hash: a missed include can only delay detection
# of that include's edits, never fabricate a match. A
# missing/unreadable file fails closed (rc 1).
_fail2ban_filter_disk_hash() {
    local _name="$1" _dir='/etc/fail2ban/filter.d'
    local -a _queue=() _seen=() _files=()
    local _f _h _line _inc _tok _found _i _list
    local -a _toks=()
    _queue+=("$_dir/$_name.conf")
    [[ -f "$_dir/$_name.local" ]] && _queue+=("$_dir/$_name.local")
    while (( ${#_queue[@]} > 0 )); do
        _f="${_queue[0]}"; _queue=("${_queue[@]:1}")
        _found=0
        for _i in "${_seen[@]}"; do [[ "$_i" == "$_f" ]] && _found=1 && break; done
        (( _found == 1 )) && continue
        _seen+=("$_f")
        [[ -f "$_f" ]] || return 1
        _files+=("$_f")
        while IFS= read -r _line || [[ -n "$_line" ]]; do
            [[ "$_line" =~ ^(before|after)[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
            _inc="${BASH_REMATCH[2]}"
            _inc="${_inc%%[#;]*}"
            IFS=' ,' read -ra _toks <<< "$_inc" || true
            for _tok in "${_toks[@]}"; do
                [[ -n "$_tok" ]] || continue
                case "$_tok" in
                    /*) _queue+=("$_tok") ;;
                    *) _queue+=("$_dir/$_tok") ;;
                esac
            done
        done < "$_f"
    done
    [[ "${#_files[@]}" -gt 0 ]] || return 1
    _list=$(sha256sum -- "${_files[@]}" 2>/dev/null | awk '{print $1}') || return 1
    [[ "$(printf '%s\n' "$_list" | wc -l)" -eq "${#_files[@]}" ]] || return 1
    _h=$(printf '%s\n' "$_list" | sort | sha256sum | awk '{print $1}') || return 1
    [[ -n "$_h" ]] || return 1
    printf '%s' "$_h"
}

# q11-N1: sha256 over the jail's currently loaded regexes, exactly
# as fail2ban-client reports them (`get failregex` +
# `get ignoreregex`). A failed query fails closed (rc 1): an
# unreadable loaded state must never be reported as converged.
_fail2ban_filter_loaded_hash() {
    local _jail="$1" _fr _ir _h
    _fr=$(fail2ban-client get "$_jail" failregex 2>/dev/null) || return 1
    _ir=$(fail2ban-client get "$_jail" ignoreregex 2>/dev/null) || return 1
    _h=$(printf '%s\n%s\n' "$_fr" "$_ir" | sha256sum | awk '{print $1}') || return 1
    [[ -n "$_h" ]] || return 1
    printf '%s' "$_h"
}

# q11-N1: whether one loaded jail's filter matches the restored
# on-disk config: the marker recorded at the last successful
# converge must agree with the current disk filter (name + content
# hash) and with the currently loaded regexes. Any disagreement, a
# missing marker, or an unreadable value is a mismatch (fail
# closed). The marker file is read through symlinks on purpose: a
# symlink gate here would deadlock convergence (the record step
# only runs on converged branches, which a gated check could never
# reach); the record step replaces the file atomically, so a
# symlinked marker self-heals to a regular file.
_fail2ban_loaded_filter_match() {
    local _jail="$1" _filter _name _disk _loaded _state _rec
    local _r_jail _r_filter _r_disk _r_loaded
    _filter=$(_fail2ban_expected_filter "$_jail")
    _name="${_filter%%\[*}"
    _state="${ABOX_F2B_FILTER_STATE:-/etc/ddr/.fail2ban-applied-filters}"
    [[ -f "$_state" ]] || return 1
    _rec=$(awk -F'\t' -v j="$_jail" '$1 == j {print; exit}' "$_state" 2>/dev/null) || return 1
    [[ -n "$_rec" ]] || return 1
    IFS=$'\t' read -r _r_jail _r_filter _r_disk _r_loaded <<< "$_rec"
    [[ "$_r_jail" == "$_jail" ]] || return 1
    [[ "$_r_filter" == "$_filter" ]] || return 1
    _disk=$(_fail2ban_filter_disk_hash "$_name") || return 1
    [[ "$_r_disk" == "$_disk" ]] || return 1
    _loaded=$(_fail2ban_filter_loaded_hash "$_jail") || return 1
    [[ "$_r_loaded" == "$_loaded" ]]
}

# q11-N1: record the filter each expected jail was last converged
# with: filter value, disk hash, loaded-regex hash. Written
# atomically (temp file + mv) so a concurrent reader never sees a
# torn record. Best-effort bookkeeping: a write failure warns but
# never fails the restore (the next run simply reloads once more).
_fail2ban_record_applied_filters() {
    local _state="${ABOX_F2B_FILTER_STATE:-/etc/ddr/.fail2ban-applied-filters}"
    local _tmp _jail _filter _name _disk _loaded
    _tmp=$(mktemp "${_state}.tmp.XXXXXX" 2>/dev/null) || { msg "${YELLOW}[!] Could not record applied Fail2Ban filters (state temp file failed).${NC}" >&2; return 0; }
    while IFS= read -r _jail; do
        [[ -n "$_jail" ]] || continue
        _filter=$(_fail2ban_expected_filter "$_jail")
        _name="${_filter%%\[*}"
        _disk=$(_fail2ban_filter_disk_hash "$_name") || continue
        _loaded=$(_fail2ban_filter_loaded_hash "$_jail") || continue
        printf '%s\t%s\t%s\t%s\n' "$_jail" "$_filter" "$_disk" "$_loaded" >> "$_tmp" || true
    done <<< "$(fail2ban_expected_jails)"
    mv -f -- "$_tmp" "$_state" 2>/dev/null || { rm -f -- "$_tmp"; msg "${YELLOW}[!] Could not record applied Fail2Ban filters (state commit failed).${NC}" >&2; return 0; }
    return 0
}

# R-N2: `filter` is deliberately NOT compared in
# _fail2ban_loaded_params_match: fail2ban-client(1) (v1.0.1, Debian)
# lists no `filter` query under JAIL INFORMATION, so
# `get <jail> filter` always fails and made this function return 1 for
# every jail with a non-empty expected filter. Only queryable
# parameters are compared here; the filter is compared separately by
# _fail2ban_loaded_filter_match (marker-based, q11-N1), called from
# _fail2ban_loaded_matches_expected alongside this function.
_fail2ban_loaded_params_match() {
    local _jail="$1" _param _expected _loaded _expected_s _loaded_s
    for _param in bantime findtime maxretry; do
        _expected=$(_fail2ban_expected_param "$_jail" "$_param" 2>/dev/null) || _expected=''
        [[ -n "$_expected" ]] || continue
        _loaded=$(fail2ban-client get "$_jail" "$_param" 2>/dev/null | tr -d '[:space:]') || return 1
        [[ -n "$_loaded" ]] || return 1
        _expected_s=$(_fail2ban_seconds "$_expected") || return 1
        _loaded_s=$(_fail2ban_seconds "$_loaded") || return 1
        [[ "$_loaded_s" == "$_expected_s" ]] || return 1
    done
    return 0
}

# L8: does the loaded A-Box jail set equal the set the restored
# on-disk config enables? G8-10: names alone are not enough -- a
# same-name jail with different bantime/findtime/maxretry must
# not count as converged, or the differing parameters are never applied.
# (q11-N1: the filter is compared too, via _fail2ban_loaded_filter_match
# -- a filter-only change must force a reload just like a parameter
# change does.)
_fail2ban_loaded_matches_expected() {
    local _exp _ld _jail _loaded_raw=''
    _exp=$(fail2ban_expected_jails | sort | paste -sd, - || true)
    # Audit 20261203 F2B-01: the old pipeline swallowed a failed
    # loaded-jail query -- its rc was paste's, not the query's, and
    # `|| true` discarded even that -- turning the failure into an
    # empty string, so with an empty expected set "" == "" passed
    # and the caller reported convergence without establishing that
    # stale jails are gone. Run the query alone and fail closed on
    # its rc; the grep/sort/paste on the captured output cannot
    # hide a query failure anymore (grep finding no A-Box- jail is
    # a legitimate empty loaded set, so its rc 1 there is fine).
    _loaded_raw=$(fail2ban_loaded_jails 2>/dev/null) || return 1
    _ld=$(printf '%s' "$_loaded_raw" | grep '^A-Box-' | sort | paste -sd, - || true)
    [[ "$_exp" == "$_ld" ]] || return 1
    [[ -n "$_exp" ]] || return 0
    while IFS= read -r _jail; do
        [[ -n "$_jail" ]] || continue
        _fail2ban_loaded_params_match "$_jail" || return 1
        _fail2ban_loaded_filter_match "$_jail" || return 1
    done <<< "$(printf '%s' "$_exp" | tr ',' '\n')"
    return 0
}

# L8: converge the RUNNING fail2ban's loaded jail set with the restored
# on-disk config, after a restore. Order is deliberate:
#   1. validate the restored effective config first (never signal a
#      service on a broken config);
#   2. never start a stopped service: _f2b_restart would start one, so
#      a stopped service is left stopped and reported (its loaded set
#      is empty by definition; the backup carries no fail2ban
#      start/stop state to restore from);
#   3. prefer `fail2ban-client reload` (no server restart, other jails
#      untouched). Reload is NOT assumed to unload a deleted jail on
#      every supported version, so the loaded set is re-queried;
#   4. for a stale A-Box jail that survives reload, stop that jail
#      individually (`fail2ban-client stop <jail>` -- never a bare
#      `stop`, which terminates the server, and never a global unban).
#      Stopping a jail tears down its own actions, which is the
#      intended effect for a jail the restored config no longer defines;
#   5. only if that still does not converge, one recorded restart of
#      the RUNNING service (confirmed running in step 2, so it cannot
#      start a stopped service), then re-verify.
# Re-entry is driven by the loaded-vs-expected comparison itself, not
# by file timestamps: a previous reload that failed leaves the loaded
# set diverged, so the next run retries even when no file changed.
# Outcome is recorded in ABOX_RESTORE_F2B_STATUS (and the signals
# attempted in ABOX_RESTORE_F2B_SIGNALS) and reported by
# report_restore_fail2ban_status. Never fails the restore: a
# non-converged loaded state is reported, not hidden, and does not
# mask the main restore result.
converge_fail2ban_after_restore() {
    local _expected _stale _missing _others_before _others_after _lost _signals='none' _jail
    ABOX_RESTORE_F2B_STATUS='unknown'
    ABOX_RESTORE_F2B_SIGNALS='none'
    command -v fail2ban-client >/dev/null 2>&1 || { ABOX_RESTORE_F2B_STATUS='not installed'; return 0; }
    if ! validate_fail2ban_config; then
        ABOX_RESTORE_F2B_STATUS='config invalid (left untouched)'
        msg "${YELLOW}[!] Fail2Ban config invalid after restore; loaded jails left untouched.${NC}" >&2
        return 0
    fi
    if ! fail2ban_service_running; then
        _expected=$(fail2ban_expected_jails | paste -sd, - || true)
        if [[ -n "$_expected" ]]; then
            ABOX_RESTORE_F2B_STATUS="stopped (left stopped); expected jails not loaded: ${_expected}"
        else
            ABOX_RESTORE_F2B_STATUS='stopped (left stopped)'
        fi
        return 0
    fi
    _others_before=$(fail2ban_loaded_jails 2>/dev/null | grep -v '^A-Box-' | paste -sd, - || true)
    if _fail2ban_loaded_matches_expected; then
        ABOX_RESTORE_F2B_STATUS='converged (no signal needed)'
        _fail2ban_record_applied_filters
        return 0
    fi
    if fail2ban-client reload >/dev/null 2>&1; then
        _signals='reload'
        # q11-N1: a successful reload re-reads the on-disk config, so
        # the loaded filter now equals the disk filter by construction.
        # Record the marker before re-verifying: the check below
        # requires a marker, so without this a first run (no marker
        # yet) could never converge -- reload, stop and restart would
        # all re-verify against a still-missing marker and report
        # incomplete forever.
        _fail2ban_record_applied_filters
    else
        _signals='reload-failed'
    fi
    if _fail2ban_loaded_matches_expected; then
        ABOX_RESTORE_F2B_STATUS='converged (reload)'
    else
        _stale=$(comm -23 <(fail2ban_loaded_jails 2>/dev/null | grep '^A-Box-' | sort || true) <(fail2ban_expected_jails | sort || true))
        for _jail in $_stale; do
            if fail2ban-client stop "$_jail" >/dev/null 2>&1; then
                _signals="${_signals},stop:${_jail}"
            else
                _signals="${_signals},stop-failed:${_jail}"
            fi
        done
        if _fail2ban_loaded_matches_expected; then
            ABOX_RESTORE_F2B_STATUS='converged (reload+stop)'
        else
            if _f2b_restart; then
                _signals="${_signals},restart"
                # q11-N1: same as after reload -- a successful restart
                # re-reads disk, so record before re-verifying.
                _fail2ban_record_applied_filters
            else
                _signals="${_signals},restart-failed"
            fi
            if _fail2ban_loaded_matches_expected; then
                ABOX_RESTORE_F2B_STATUS='converged (restart)'
            else
                _missing=$(comm -13 <(fail2ban_loaded_jails 2>/dev/null | grep '^A-Box-' | sort || true) <(fail2ban_expected_jails | sort || true) | paste -sd, - || true)
                _stale=$(comm -23 <(fail2ban_loaded_jails 2>/dev/null | grep '^A-Box-' | sort || true) <(fail2ban_expected_jails | sort || true) | paste -sd, - || true)
                ABOX_RESTORE_F2B_STATUS="incomplete: loaded A-Box jails still differ from restored config (still loaded: ${_stale:-none}; still missing: ${_missing:-none})"
                msg "${YELLOW}[!] Fail2Ban loaded state did not converge after restore: ${ABOX_RESTORE_F2B_STATUS}${NC}" >&2
            fi
        fi
    fi
    ABOX_RESTORE_F2B_SIGNALS="$_signals"
    # A global service action is not file-isolated: verify the other
    # jails that were running before still are (notably sshd). If one
    # vanished, report it; never rewrite user jail files to compensate.
    if [[ "$_signals" != 'none' ]]; then
        _others_after=$(fail2ban_loaded_jails 2>/dev/null | grep -v '^A-Box-' | paste -sd, - || true)
        _lost=$(comm -23 <(printf '%s\n' "$_others_before" | tr ',' '\n' | sed '/^$/d' | sort || true) <(printf '%s\n' "$_others_after" | tr ',' '\n' | sed '/^$/d' | sort || true) | paste -sd, - || true)
        if [[ -n "$_lost" ]]; then
            ABOX_RESTORE_F2B_STATUS="${ABOX_RESTORE_F2B_STATUS}; other jail(s) lost: ${_lost}"
            msg "${YELLOW}[!] Fail2Ban action lost non-A-Box jail(s) during restore: ${_lost}; user jail files were not modified.${NC}" >&2
        fi
    fi
    return 0
}

# L8: one-line restore summary of the fail2ban loaded state (see
# converge_fail2ban_after_restore). Always call after
# report_restore_cron_status on a restore path.
report_restore_fail2ban_status() {
    msg "[fail2ban restore] ${ABOX_RESTORE_F2B_STATUS:-unknown} (signals: ${ABOX_RESTORE_F2B_SIGNALS:-none})"
}

# H-08: a restored zram.state whose BOOT= belongs to another boot
# strands the recorded device: `abox-zram stop` refuses to touch a
# record it cannot prove is this boot's, while the device may still
# be live. After a restore, drop a stale record (never fail the
# restore) and tell the user how to stop a still-active device.
validate_restored_zram_state() {
    local _state='/etc/ddr/zram.state' _sboot='' _sdev='' _boot=''
    [[ -f "$_state" && ! -L "$_state" ]] || return 0
    _sboot=$(sed -n 's/^BOOT=//p' "$_state" 2>/dev/null | head -1)
    _sdev=$(sed -n 's/^DEV=//p' "$_state" 2>/dev/null | head -1)
    _boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
    if [[ -n "$_sboot" && -n "$_boot" && "$_sboot" == "$_boot" ]]; then
        return 0
    fi
    # Audit 20261203 ZRAM-02: delete only on a PROVEN mismatch (both
    # ids non-empty and unequal). An unreadable boot id (empty _boot)
    # or a malformed record (empty _sboot) proves nothing: the record
    # may be valid for this boot, and deleting it strands the live
    # device `abox-zram stop` needs the record for. Keep it and warn
    # instead (same G8-11 fail-closed rule as the helper).
    if [[ -z "$_boot" || -z "$_sboot" ]]; then
        msg "${YELLOW}[!] Could not prove zram.state is stale (boot id unreadable or record malformed); keeping it for inspection. If a zram swap is still active, stop it by hand: swapoff ${_sdev:-/dev/zramN} && zramctl --reset ${_sdev:-/dev/zramN}${NC}" >&2
        return 0
    fi
    rm -f -- "$_state" || true
    msg "${YELLOW}[!] Restored zram.state was stale (BOOT mismatch); removed it. If a zram swap is still active, stop it by hand: swapoff ${_sdev:-/dev/zramN} && zramctl --reset ${_sdev:-/dev/zramN}${NC}" >&2
    return 0
}

regenerate_runtime_assets_after_restore() {
    local _restore_root="${1:-}" _brc=0 _owns_rc=0
    [[ -n "$_restore_root" ]] || return 1
    clear_abox_env_vars
    if [[ -e "$ABOX_ENV" || -L "$ABOX_ENV" ]]; then
        load_abox_env "$ABOX_ENV" || return 1
    fi
    for srv in xray sing-box hysteria shadowsocks; do
        # Audit 20261203 BKR-01: same three-state fail-closed rule
        # as capture_managed_service_state above -- a query error
        # (>=2) must fail the restore, not silently skip the
        # service's runtime-permission repair.
        abox_owns_service "$srv"; _owns_rc=$?
        if (( _owns_rc >= 2 )); then return 1; fi
        (( _owns_rc == 0 )) || continue
        backup_root_contains_service "$_restore_root" "$srv"; _brc=$?
        if [[ "$_brc" == 0 ]]; then
            prepare_abox_runtime_permissions "$srv" || return 1
        elif [[ "$_brc" != 1 ]]; then
            return 1
        fi
    done
    # d-7/item1: restore-only shortcut repair. The invoking script is
    # never the product on a restore path (a test driver has no
    # main-entry line and must not be validated or persisted); the
    # persisted canonical script is validated instead, and any failure
    # returns here so the restore gate can record it.
    restore_shortcut_from_restored_script || return 1
    # L8: cron is restored from the backup, not rebuilt from defaults.
    # restore_abox_cron_from_backup installs exactly the blocks the
    # backup carries (or none) in one merge; a missing/invalid backup
    # cron preserves the live blocks and reports expected=unknown.
    restore_abox_cron_from_backup "$_restore_root" || return 1
    # L8: converge the RUNNING fail2ban's loaded jail set with the
    # restored on-disk config (reload, then per-jail stop, then one
    # recorded restart). Never fails the restore; the outcome is in
    # ABOX_RESTORE_F2B_STATUS and reported by
    # report_restore_fail2ban_status on the restore path.
    converge_fail2ban_after_restore || true
}


restore_tree_path() {
    local root="$1" path="$2" src parent current
    src="$root$path"
    [[ "$path" == /* && "$path" != / ]] || return 1
    parent=$(dirname "$path")
    # Refuse to traverse a symlinked live parent directory.
    current='/'
    IFS='/' read -r -a _parts <<< "${parent#/}"
    for _part in "${_parts[@]}"; do
        [[ -n "$_part" ]] || continue
        current="${current%/}/$_part"
        [[ -L "$current" ]] && return 1
    done
    if [[ "$parent" != "/" ]] && path_is_mountpoint "$parent"; then
        return 1
    fi
    if [[ ! -e "$src" && ! -L "$src" ]]; then
        # Even when the backup has no matching target, the live target may
        # contain nested mounts. Treat the whole target tree as protected so
        # cleanup cannot recurse into an unrelated mounted filesystem.
        path_tree_has_mountpoint "$path" && return 1
        rm -rf -- "$path" || return 1
        return 0
    fi
    [[ ! -L "$src" ]] || return 1
    path_tree_has_mountpoint "$path" && return 1
    mkdir -p "$parent" || return 1
    rm -rf -- "$path" || return 1
    cp -a -- "$src" "$parent/" || return 1
    [[ ! -L "$path" ]]
}

restore_shortcut_from_backup() {
    # No-op by design: shortcut wrappers are regenerable and are
    # re-created on the target by regenerate_runtime_assets_after_restore
    # (setup_shortcut -> shortcut_ensure) after the restored state file
    # is validated. Copying archived wrappers here would bypass the
    # conflict checks and the transaction.
    return 0
}

restore_auxiliary_path_from_backup() {
    local root="$1" path="$2" src
    src="$root$path"
    shortcut_is_managed_path "$path" && { restore_shortcut_from_backup "$root"; return; }
    if [[ -e "$src" || -L "$src" ]]; then
        auxiliary_content_is_abox_managed "$src" "$path" || return 1
        [[ ! -e "$path" && ! -L "$path" ]] || auxiliary_path_is_abox_managed "$path" || return 1
        restore_tree_path "$root" "$path"
    else
        remove_owned_auxiliary_path "$path"
    fi
}

restore_core_family_from_backup() {
    local root="$1" srv="$2" path core_paths='' contains_rc=0 backup_init current_init
    backup_root_contains_service "$root" "$srv"
    contains_rc=$?
    case "$contains_rc" in
        0) ;;
        1) return 0 ;;
        *) return 1 ;;
    esac
    # A-04: Config-only backups have no unit; skip init checks.
    local cfg_only=0
    if backup_root_service_is_config_only "$root" "$srv"; then
        cfg_only=1
    else
        backup_root_service_is_managed "$root" "$srv" || return 1
        backup_init=$(backup_root_service_init "$root" "$srv") || return 1
        current_init=$(effective_init_system) || return 1
        [[ "$backup_init" == "$current_init" ]] || {
            msg "${RED}[!] Backup for ${srv} uses ${backup_init}, but this VPS uses ${current_init}; refusing cross-init restore.${NC}"
            return 1
        }
    fi
    core_paths=$(core_family_paths "$srv") || return 1
    [[ -n "$core_paths" ]] || return 1
    while IFS= read -r path; do
        [[ -n "$path" ]] || continue
        # Config-only restore touches only what the backup provides; a
        # missing binary/unit path must keep the live file, not delete it.
        if (( cfg_only == 1 )) && [[ ! -e "$root$path" && ! -L "$root$path" ]]; then
            continue
        fi
        restore_tree_path "$root" "$path" || return 1
    done <<< "$core_paths"
    normalize_restored_runtime_ownership "$srv" || return 1
}



# BUG-28: hoisted from backup_current_config(). $1=src $2=root (staging dir).
# Returns 0 on success/skip, 1 on failure (caller sets backup_failed=1).
__abox_backup_copy_path() {
    local src="$1" root="$2" dst links
    [[ ! -L "$src" ]] || return 1
    [[ -e "$src" ]] || return 0
    # A managed path may acquire a nested mount after ownership was recorded.
    # Never let cp -a traverse into an external filesystem/bind mount during backup.
    path_tree_has_mountpoint "$src" && return 1
    if [[ -d "$src" ]]; then
        links=$(find "$src" -type l -print 2>/dev/null) || return 1
        [[ -z "$links" ]] || return 1
    fi
    dst="$root$src"
    mkdir -p "$(dirname "$dst")" || return 1
    # SYD-B5e R1: the ABOX_DIR tar branch already staged this dir; cp -a
    # src dst would copy src INTO dst, nesting basename(src) and poisoning
    # every backup with <dir>/<dir>/ copies that later fail the remove
    # preflight. A pre-existing dir dst already holds the staged tree.
    if [[ -d "$src" && -d "$dst" && ! -L "$dst" ]]; then
        return 0
    fi
    cp -a -- "$src" "$dst"
}
backup_current_config() {
    local ts unique backup_dir work root tarball archive_tmp backup_failed=0 backup_fw_unsupported=0 backend srv path _abox_links
    valid_backup_retention_count "$BACKUP_RETENTION_COUNT" || die "$(tr_msg backup_current_config_retention_invalid)"
    # Audit 20261203 BKR-05: the old fallback was just $$, so two
    # backups in the same shell in the same second computed the
    # SAME name (openssl rand failing: openssl absent / RNG
    # error). The fallback now mixes in $RANDOM and nanoseconds,
    # and publication below refuses a pre-existing destination
    # instead of overwriting it with mv -f.
    ts=$(date +%Y%m%d-%H%M%S); unique=$(openssl rand -hex 3 2>/dev/null || printf '%s-%s-%s' "$$" "$RANDOM" "$RANDOM")
    backup_dir="${1:-$ABOX_DIR/backups}"
    [[ "$backup_dir" == /* ]] || die 'Backup directory must be an absolute path.'
    path_parent_chain_safe "$backup_dir/.A-Box-backup-destination" || die 'Backup directory parent chain is unsafe.'
    if [[ -e "$backup_dir" || -L "$backup_dir" ]]; then
        [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || die 'Backup directory is not a safe regular directory.'
        path_owned_by_root "$backup_dir" || die 'Backup directory is not root-owned.'
        path_mode_has_no_group_other_write "$backup_dir" || die 'Backup directory permissions are unsafe.'
    fi
    local backup_extra_excludes=() backup_find_prune=() _abox_noslash="${ABOX_DIR%/}" _backup_noslash="${backup_dir%/}"
    if [[ "$_backup_noslash" == "$_abox_noslash" ]]; then
        die 'Backup directory must not be the A-Box directory itself; choose a subdirectory or an external directory.'
    elif [[ "$_backup_noslash" == "$_abox_noslash"/* ]]; then
        backup_extra_excludes=(--exclude="./${_backup_noslash#"$_abox_noslash"/}")
        # R5C14-03: prune the custom backup target from the link
        # scan too; tar excludes it, so a symlink inside it must
        # not abort the backup.
        backup_find_prune=(-path "$_backup_noslash" -prune -o)
    fi
    work=$(mktemp -d /tmp/A-Box-backup.XXXXXX) || die 'Backup temp directory creation failed.'
    root="$work/root"; mkdir_private "$backup_dir" || { rm -rf "$work"; die 'Backup directory creation failed.'; }
    install -d -m 700 "$root" "$work/meta" || { rm -rf "$work"; die 'Backup directory creation failed.'; }
    path_owned_by_root "$backup_dir" || { rm -rf "$work"; die 'Backup directory ownership verification failed.'; }
    path_mode_has_no_group_other_write "$backup_dir" || { rm -rf "$work"; die 'Backup directory permissions verification failed.'; }
    local managed_paths='' core_paths=''
    managed_paths=$(managed_auxiliary_paths) || { rm -rf "$work"; die 'Managed path list creation failed.'; }
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        core_paths=$(core_family_paths "$srv") || { rm -rf "$work"; die "Core path enumeration failed: $srv"; }
        managed_paths+=$'\n'"$core_paths"
    done
    printf '%s\n' "$managed_paths" | awk 'NF && !seen[$0]++' > "$work/meta/managed-paths.txt" || { rm -rf "$work"; die 'Managed path list write failed.'; }
    msg "${YELLOW}[*] $(tr_msg bk_creating)${NC}"
    if [[ -d "$ABOX_DIR" ]]; then
        # The A-Box data directory itself can live on a separate filesystem, but
        # a nested mount must never be traversed by tar during backup. This also
        # catches same-device bind mounts that --one-file-system cannot detect.
        path_tree_has_nested_mountpoint "$ABOX_DIR" && backup_failed=1
        # C-04: Exclude .tz-rollback/.dns-backup (contain symlinks from cp -a of /etc/localtime, /etc/resolv.conf). R28-OBS-S1-05: also exclude .dns-backup.new.* staging dirs (same symlinked resolv.conf copy); a leaked staging dir must not abort the backup.
        # M-27: also prune .tz-snap.* (snapshot staging, symlinked
        # /etc/localtime copy), .tz-rollback-new.* and
        # .tune-backup-new.* staging dirs; a leaked staging dir must
        # not abort the backup, like .dns-backup.new.* above.
        _abox_links=$(find "$ABOX_DIR" -path "$ABOX_DIR/backups" -prune -o -path "$ABOX_DIR/diagnostics" -prune -o -path "$ABOX_DIR/preflight" -prune -o -path "$ABOX_DIR/.tz-rollback" -prune -o -path "$ABOX_DIR/.dns-backup" -prune -o -path "$ABOX_DIR/.dns-backup.new.*" -prune -o -path "$ABOX_DIR/.tz-snap.*" -prune -o -path "$ABOX_DIR/.tz-rollback-new.*" -prune -o -path "$ABOX_DIR/.tune-backup-new.*" -prune -o "${backup_find_prune[@]}" -type l -print 2>/dev/null) || backup_failed=1
        if [[ -n "${_abox_links:-}" ]]; then
            backup_failed=1
        else
            mkdir -p "$root$ABOX_DIR" || backup_failed=1
            [[ "$backup_failed" == 0 ]] && (cd "$ABOX_DIR" && tar \
                --exclude='./backups' --exclude='./diagnostics' --exclude='./preflight' \
                --exclude='./.tz-rollback' --exclude='./.dns-backup' --exclude='./.dns-backup.new.*' --exclude='./.tz-snap.*' --exclude='./.tz-rollback-new.*' --exclude='./.tune-backup-new.*' --exclude='./.deps.v*' \
                --exclude='./A-Box.sh' --exclude='./.backup-hmac.key' --exclude='./.runtime.lock' --exclude='./.runtime.lock.d' \
                --exclude='./.hy2-hop-pending.tsv' --exclude='./.hy2-hop-history.lock' \
                --exclude='./socket_probe.sh' --exclude='./geo_update.sh' --exclude='./traffic_monitor.sh' \
                --exclude='./firewall_restore.sh' --exclude='./iptables.v4' --exclude='./iptables.v6' \
                --exclude='./.shortcut-migrate' --exclude='./.shortcut.lock' \
                --exclude='./user-guard-runner.sh' --exclude='./zram.conf' --exclude='./zram.state' \
                --exclude='./.swapfile.managed' --exclude='./.wallos-cf-token' --exclude='./wallos-caddy*' \
                --exclude='./.abox-caddy-owned' --exclude='./wallos-images.txt' --exclude='./warp' --exclude='./.abox-wgcf-version' --exclude='./.abox-wgcf-owned' --exclude='./*.log' \
                "${backup_extra_excludes[@]}" \
                -cpf - . | tar -C "$root$ABOX_DIR" -xpf -) || backup_failed=1
        fi
    fi
    while IFS= read -r _sc_path; do
        shortcut_is_abox_managed "$_sc_path" && { __abox_backup_copy_path "$_sc_path" "$root" || backup_failed=1; }
    done < <(shortcut_primary_paths)
    for srv in xray sing-box hysteria shadowsocks xray-latest; do
        if abox_owns_service "$srv"; then
            core_paths=$(core_family_paths "$srv") || { rm -rf "$work"; die "Core path enumeration failed during backup: $srv"; }
            while IFS= read -r path; do
                [[ -n "$path" ]] || continue
                __abox_backup_copy_path "$path" "$root" || backup_failed=1
            done <<< "$core_paths"
        fi
    done
    local aux_paths=''
    aux_paths=$(managed_auxiliary_paths) || { rm -rf "$work"; die 'Managed auxiliary path enumeration failed during backup.'; }
    while IFS= read -r path; do
        shortcut_is_managed_path "$path" && continue
        auxiliary_path_is_abox_managed "$path" && { __abox_backup_copy_path "$path" "$root" || backup_failed=1; }
    done <<< "$aux_paths"
    { echo 'A-Box backup'; echo "Created: $(now_iso)"; echo "Host: $(hostname 2>/dev/null || true)"; echo "Kernel: $(uname -a 2>/dev/null || true)"; echo "Init: ${INIT_SYS:-unknown}"; echo "Script SHA256: $(sha256sum "$0" 2>/dev/null | awk '{print $1}')"; } > "$work/meta/metadata.txt"
    collect_abox_cron > "$work/meta/cron.abox.txt" 2>/dev/null || backup_failed=1
    capture_managed_service_state "$work/meta/services.state" || backup_failed=1
    backend=$(firewall_backend) || { backup_failed=1; backup_fw_unsupported=1; }
    printf '%s\n' "$backend" > "$work/meta/firewall.backend"
    [[ "$backend" != 'nftables-unsupported' ]] || { backup_failed=1; backup_fw_unsupported=1; }
    capture_abox_iptables_snapshot "$work/meta/iptables.snapshot" 4 || { backup_failed=1; backup_fw_unsupported=1; }
    capture_abox_iptables_snapshot "$work/meta/ip6tables.snapshot" 6 || { backup_failed=1; backup_fw_unsupported=1; }
    if (( backup_failed != 0 )); then
        rm -rf "$work"
        if (( backup_fw_unsupported == 1 )); then
            die 'Backup aborted: firewall backend is unsupported or its firewall snapshot could not be captured; no A-Box paths were harmed.'
        else
            die 'Backup aborted because an existing A-Box path could not be copied.'
        fi
    fi
    printf '%s\n' 'A-Box backup manifest v3' > "$work/meta/manifest.version"
    # G8-5 (same H-21 ordering as the converter): migrate a legacy
    # .shortcut BEFORE the manifest is created, so the manifest hashes
    # the migrated bytes. validate_extracted_backup_content below also
    # migrates in place; if the manifest were computed first, the
    # archive would ship new bytes + old hashes and fail restore-time
    # manifest verification.
    shortcut_migrate_legacy_file "$root$ABOX_DIR/.shortcut" || true
    create_backup_manifest "$work" "$work/meta/manifest.sha256" || { rm -rf "$work"; die 'Backup manifest creation failed.'; }
    validate_extracted_backup_content "$root" backup || { rm -rf "$work"; die 'Backup content validation failed.'; }
    # Virgin-deploy fix (C1): when a transaction handoff directory was
    # forwarded (ABOX_TX_HANDOFF_DIR), encode the already-validated
    # services.state into it. The empty file is truthful here exactly
    # because the validation above just admitted it (G8-4); the marker
    # encoding keeps a truncated 0-byte snapshot distinguishable from
    # a verified empty pre-state downstream. Ordinary backups never
    # set the variable and are unaffected.
    if [[ -n "${ABOX_TX_HANDOFF_DIR:-}" ]]; then
        _tx_encode_checked_services_state "$work/meta/services.state" "$ABOX_TX_HANDOFF_DIR/services.snapshot" || { rm -rf "$work"; die 'Backup transaction handoff failed: could not encode the pre-deployment service state.'; }
    fi
    tarball="$backup_dir/A-Box-backup-${ts}-${unique}.tar.gz"
    # R13-03: create the archive as a private temp file in the same
    # directory (umask 077 mktemp, so no 0644-readable window under
    # umask 022), chmod it under control, then publish it with a
    # same-dir rename. A failure before publication only removes
    # the temp file, never a pre-existing tarball at the final name.
    archive_tmp=$(umask 077; mktemp "$backup_dir/.A-Box-backup.XXXXXXXXXX") || { rm -rf "$work"; die 'Backup temporary file creation failed.'; }
    # Audit 20261203 BKR-06: --hard-dereference is a GNU tar
    # option; BusyBox tar (Alpine's default) rejects it and the
    # whole backup aborted, including when it was a prerequisite
    # for deployment or restore. Try the GNU form first, then
    # fall back to plain -czf (the old converter's form): a
    # failure for any other reason fails the retry the same way
    # and still dies below. The retry truncates the partial
    # archive IN PLACE (tar -czf overwrites an existing file);
    # it must NOT unlink it first -- the path is mktemp-reserved
    # (O_EXCL), and an `rm -f` here would reopen it to squatting
    # by any process that can write the backup directory.
    # Audit 20261203 BKR-06 (re-review): the `rm -f` before the
    # retry unlinked the mktemp-reserved pathname. Dropped.
    (umask 077; tar -C "$work" --hard-dereference -czf "$archive_tmp" root meta) || { (umask 077; tar -C "$work" -czf "$archive_tmp" root meta); } || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup tarball creation failed.'; }
    chmod 600 "$archive_tmp" || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup tarball permission setting failed.'; }
    # Virgin-deploy fix (C1): digest the private temp archive BEFORE
    # it is published (the publish is already tmp+rename, so no
    # restructure is needed). The handoff digest binds the snapshot to
    # exactly these bytes; a post-publish truncation or swap is caught
    # at transaction begin instead of being trusted.
    if [[ -n "${ABOX_TX_HANDOFF_DIR:-}" ]]; then
        local _tx_sum=''
        _tx_sum=$(sha256sum < "$archive_tmp" | awk '{print $1}') || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup transaction handoff failed: could not digest the backup archive.'; }
        [[ "$_tx_sum" =~ ^[0-9a-f]{64}$ ]] || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup transaction handoff failed: backup archive digest is invalid.'; }
        [[ ! -e "$ABOX_TX_HANDOFF_DIR/archive.sha256" && ! -L "$ABOX_TX_HANDOFF_DIR/archive.sha256" ]] || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup transaction handoff failed: backup archive digest path already exists.'; }
        printf '%s\n' "$_tx_sum" > "$ABOX_TX_HANDOFF_DIR/archive.sha256" || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup transaction handoff failed: could not record the backup archive digest.'; }
        chmod 600 "$ABOX_TX_HANDOFF_DIR/archive.sha256" || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup transaction handoff failed: could not secure the backup archive digest.'; }
    fi
    # Audit 20261203 BKR-05: the old check refused only a
    # DIRECTORY and published with mv -f, so a collided name
    # overwrote a previous backup -- and the post-publish
    # validation/sidecar steps below then `rm -f`'d the tarball
    # on failure, deleting the previous backup too and leaving
    # NEITHER archive at that path (against the R13-03 comment
    # above). Refuse ANY pre-existing destination: the
    # post-publish rm below can then only ever remove the archive
    # this call just published, never a previous backup.
    [[ ! -e "$tarball" && ! -L "$tarball" ]] || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup destination already exists.'; }
    mv -- "$archive_tmp" "$tarball" || { rm -rf "$work"; rm -f "$archive_tmp"; die 'Backup tarball publication failed.'; }
    validate_backup_archive "$tarball" || { rm -rf "$work"; rm -f "$tarball"; die 'Backup archive validation failed.'; }
    backup_checksum_write "$tarball" || { rm -rf "$work"; rm -f "$tarball" "${tarball}.sha256"; die 'Backup SHA256 creation failed.'; }
    backup_auth_write "$tarball" || { rm -rf "$work"; rm -f "$tarball" "${tarball}.sha256" "${tarball}.hmac"; die 'Backup HMAC authentication creation failed.'; }
    local backup_dir_real abox_dir_real
    backup_dir_real=$(canonical_path "$backup_dir") || { rm -rf "$work"; die 'Backup directory canonicalization failed.'; }
    abox_dir_real=$(canonical_path "$ABOX_DIR") || { rm -rf "$work"; die 'A-Box directory canonicalization failed.'; }
    if [[ "$backup_dir_real" != "$abox_dir_real" && "$backup_dir_real" != "$abox_dir_real/"* ]]; then
        # External destinations leave ABOX_DIR (and .backup-hmac.key) behind.
        # Write the recovery key ONLY under /root/A-Box-backup-keys/ (mode 700).
        # A-05a: Do NOT place ${tarball}.key next to archive (co-location defeats HMAC trust model).
        local key_value keys_dir='/root/A-Box-backup-keys' separated_key
        separated_key="$keys_dir/$(basename "$tarball").key"
        IFS= read -r key_value < "$ABOX_BACKUP_KEY" || { rm -rf "$work"; rm -f "$tarball" "${tarball}.sha256" "${tarball}.hmac"; die 'External backup recovery key read failed.'; }
        install -d -m 700 -o root -g root -- "$keys_dir" || { rm -rf "$work"; rm -f "$tarball" "${tarball}.sha256" "${tarball}.hmac"; die 'Backup keys directory creation failed.'; }
        if [[ ! -e "$separated_key" && ! -L "$separated_key" ]]; then
            write_private_sidecar "$separated_key" "$key_value" || { rm -rf "$work"; rm -f "$tarball" "${tarball}.sha256" "${tarball}.hmac" "$separated_key"; die 'Separated recovery key write failed.'; }
        fi
        # A-05a: Do NOT write ${tarball}.key next to archive (co-location defeats HMAC trust model).
        # Key lives ONLY in /root/A-Box-backup-keys/ (mode 700, root-only).
        # H6 (R52-02 = L12): the separated key is PERMANENTLY retained.
        # It is the only copy of the HMAC key for its archive, and the
        # archive may have been copied to external media; retention
        # below therefore never deletes separated keys. The only
        # deletion path is cleanup_separated_backup_keys (explicit
        # name + typed DELETE-KEY confirmation, via backup menu 5).
        msg "${GREEN}[*] $(tr_msg bk_recovery_key)${NC} $separated_key"
        msg "${YELLOW}[!] $(tr_msg bk_keep_key)${NC}"
    fi
    rm -rf "$work"
    ABOX_LAST_BACKUP="$tarball"
    if [[ -n "${ABOX_BACKUP_RESULT_FILE:-}" ]]; then
        printf '%s\n' "$tarball" > "$ABOX_BACKUP_RESULT_FILE" || return 1
    fi
    # R9C14-01: retention deletion lives inside the Python program below
    # (exact Path objects, no name round-trip through bash).
    # H6 (R52-02 = L12): retention deletes archives and their
    # archive-adjacent sidecars (.sha256/.hmac/.key) ONLY -- the
    # separated keys in /root/A-Box-backup-keys/ are never touched
    # (see cleanup_separated_backup_keys for the lifecycle policy).
    if python3 -I - "$backup_dir" "$BACKUP_RETENTION_COUNT" "$tarball" <<'PY_BACKUP_RETENTION'
from pathlib import Path
import sys
root = Path(sys.argv[1]); keep = int(sys.argv[2])
last = Path(sys.argv[3]) if len(sys.argv) > 3 else None
items = []
for p in root.glob('A-Box-backup-*.tar.gz'):
    try:
        if p.is_file() and not p.is_symlink(): items.append((p.stat().st_mtime_ns, p))
    except OSError: pass
retention_failed = False
for _, p in sorted(items, reverse=True)[keep:]:
    # The old code printed names to bash and split them with mapfile: a
    # newline inside an archive name split into a bare tail piece, and rm
    # then deleted same-named unrelated files in the caller's CWD as root
    # while the real archive survived. NUL-delimited output is no fix:
    # bash command substitution cannot carry NUL bytes.
    if last is not None and p == last: continue
    # 07c-M1: a failed archive unlink must not silently continue to
    # delete that archive's authentication sidecars: the surviving
    # archive would lose its verification files. Record the failure
    # and leave its sidecars alone.
    try: p.unlink()
    except OSError:
        retention_failed = True
        continue
    for suffix in ('.sha256', '.hmac', '.key'):
        try: Path(str(p) + suffix).unlink()
        except FileNotFoundError: pass
        except OSError: retention_failed = True
sys.exit(1 if retention_failed else 0)
PY_BACKUP_RETENTION
    then
        :
    else
        msg "${YELLOW}[!] $(tr_msg bk_retention_fail)${NC}"
    fi
    msg "${GREEN}[*] $(tr_msg bk_created)${NC} $tarball"
}

# H6 (R52-02 = L12, hardening): separated recovery-key lifecycle.
# POLICY -- explicit permanent retention + operator-named manual
# cleanup. The key in /root/A-Box-backup-keys/ is the ONLY copy of
# the HMAC key for its archive, and the archive itself may have been
# copied to external media long ago. Local archive absence therefore
# proves nothing about whether the key is still needed: deleting a
# key because no same-named archive survives locally could destroy
# the recovery of an externally stored archive. So:
#   * retention (backup_current_config) NEVER deletes separated keys
#     -- it removes archives and their archive-adjacent sidecars only;
#   * this function is the ONLY deletion path, and it deletes only a
#     key the operator names explicitly (exact basename, no bulk or
#     "orphan" mode), after a typed DELETE-KEY confirmation and a
#     printed warning that the archive may live on external media.
# No argument lists the keys (with advisory local-archive presence)
# and deletes nothing; interactively it then offers one named
# deletion, non-interactively it stops at the list.
# ABOX_BACKUP_KEYS_DIR is a test seam; production is always
# /root/A-Box-backup-keys.
cleanup_separated_backup_keys() {
    local keys_dir="${ABOX_BACKUP_KEYS_DIR:-/root/A-Box-backup-keys}" _name="${1:-}" _f='' _archive='' _present='' _answer='' _target='' _any=0
    (( EUID == 0 )) || return 1
    # W6-OBS-1: a missing keys directory used to fail silently (zero
    # output, straight to "press return"). Say so explicitly, like
    # the empty-directory message below.
    if [[ ! -d "$keys_dir" ]]; then msg '[*] No separated recovery keys (key directory does not exist).'; return 1; fi
    [[ ! -L "$keys_dir" ]] || return 1
    path_parent_chain_safe "$keys_dir" || return 1
    if [[ -z "$_name" ]]; then
        for _f in "$keys_dir"/A-Box-backup-*.tar.gz.key; do
            [[ -f "$_f" && ! -L "$_f" ]] || continue
            _any=1
            _archive="$(basename -- "${_f%.key}")"
            _present='no'
            if [[ -f "${ABOX_DIR:-/etc/ddr}/backups/$_archive" || -f "/root/A-Box-backups/$_archive" ]]; then _present='yes'; fi
            msg "[*] $_f (same-named archive present locally: $_present)"
        done
        (( _any == 0 )) && msg '[*] No separated recovery keys.'
        msg '[!] A separated key is the only copy for its archive, which may live on external media; local archive absence does not mean the key is unneeded. Deletion is by explicit name only.'
        if [[ -t 0 ]]; then
            read -r -p 'Key basename to delete (empty = none): ' _name || return 0
            [[ -n "$_name" ]] || return 0
        else
            return 0
        fi
    fi
    case "$_name" in */*|*..*) return 1 ;; esac
    [[ "$_name" == A-Box-backup-*.tar.gz.key ]] || return 1
    _target="$keys_dir/$_name"
    [[ -f "$_target" && ! -L "$_target" ]] || return 1
    path_parent_chain_safe "$_target" || return 1
    msg "[!] Deleting $_target destroys recovery of its archive, which may be stored on external media. This cannot be undone."
    read -r -p 'Type DELETE-KEY to confirm permanent deletion: ' _answer || return 1
    [[ "$_answer" == 'DELETE-KEY' ]] || return 1
    rm -f -- "$_target" || return 1
    [[ ! -e "$_target" && ! -L "$_target" ]] || return 1
    msg "[*] Deleted separated recovery key: $_target"
    return 0
}

auto_backup_prompt() {
    local reason="${1:-operation}" dest="${2:-$ABOX_DIR/backups}" answer
    local _lbl=''
    _lbl=$(tr_msg "$reason")
    [[ -n "$_lbl" ]] || _lbl="$reason"
    msg "${YELLOW}[!] $(tprintf bk_recommend "$_lbl")${NC}"
    read -r -p "$(tr_msg bk_create_prompt)" answer
    if is_yes "$answer"; then
        backup_current_config "$dest"
    else
        msg "${YELLOW}[*] $(tr_msg bk_skipped)${NC}"
    fi
}

auto_backup_silent() {
    # $3 (optional) is a transaction handoff directory: forwarded into
    # the backup subshell as ABOX_TX_HANDOFF_DIR so the producer can
    # hand back the validated service state and the pre-publish archive
    # digest (C1-2: a plain local cannot cross the subshell boundary,
    # and the subshell's own variables never return to the caller).
    # Ordinary callers omit it and behave exactly as before.
    local reason="${1:-operation}" dest="${2:-$ABOX_DIR/backups}" handoff="${3:-}" newest
    [[ -z "$handoff" || ( -d "$handoff" && ! -L "$handoff" ) ]] || return 1
    msg "${YELLOW}[*] Auto backup before: ${reason}${NC}"
    # L6: a backup landing in the uninstall transaction directory is a
    # temporary transaction copy, not a safe backup yet -- say so, or the
    # identical "backup created" line is misread as the prompt backup.
    if [[ "$dest" == */A-Box-uninstall-tx.* ]]; then
        msg "[*] Transaction backup: this copy lives in the temporary uninstall transaction directory and is preserved to /root/A-Box-backups before cleanup completes."
    fi
    # SYD-B E1b: run the backup in a subshell with the die hook
    # cleared, so a backup failure only fails this call (the caller
    # returns to the menu) instead of exiting the whole script.
    # F03: the subshell's ABOX_LAST_BACKUP assignment is lost, so
    # the exact path comes back through a protected result file.
    # Recomputing it with ls -t can pick an older backup (clock
    # skew, same-second ties) or keep a stale value when no new
    # file appears; an empty result now fails closed.
    local result_file=''
    result_file=$(mktemp /tmp/A-Box-backup-result.XXXXXX) || return 1
    chmod 600 "$result_file" || { rm -f "$result_file"; return 1; }
    ( ABOX_DIE_HOOK=''; ABOX_BACKUP_RESULT_FILE="$result_file"; ABOX_TX_HANDOFF_DIR="$handoff"; backup_current_config "$dest" ) || { rm -f "$result_file"; return 1; }
    newest=$(cat "$result_file" 2>/dev/null || true)
    rm -f "$result_file"
    [[ -n "$newest" && -f "$newest" ]] || return 1
    ABOX_LAST_BACKUP="$newest"
}

# R13-04: preflight for the preserved retired xray-latest instance.
# Records (port, proto) pairs that have a real prior A-Box firewall
# allow into $1 (plan file, "port|proto" per line). Returns 0 with an
# empty plan when there is no owned instance or no inbounds; returns 1
# when the live config cannot be parsed strictly or a prior-allow
# query fails (unknown state must fail, never silently skip).
preserved_latest_firewall_preflight() {
    local plan="$1" cfg _backend _pairs _port _proto _rc _has _zone _orc _scope
    local _has_v4=0 _has_v6=0 _has_rt=0 _has_perm=0
    [[ -n "$plan" ]] || return 1
    # R52-01: abox_owns_service is a trichotomy (0 owned / 1 not
    # owned / anything else a query error, mirroring the
    # 54873 merge-loop handling). A query error must fail the
    # preflight, never pass as "no instance" with no plan:
    # the caller then cleans the firewall rules and the
    # replay treats a missing plan as success, silently
    # losing the retained instance's ports.
    abox_owns_service xray-latest; _orc=$?
    if [[ "$_orc" == 0 ]]; then
        :
    elif [[ "$_orc" == 1 ]]; then
        return 0
    else
        return 1
    fi
    cfg="$ABOX_DIR/xray-latest/config.json"
    [[ -f "$cfg" && ! -L "$cfg" ]] || return 1
    _backend=$(firewall_backend 2>/dev/null) || return 1
    case "$_backend" in
        iptables|ufw|firewalld) ;;
        *) return 1 ;;
    esac
    # Parse the live inbounds strictly: port must be a JSON int
    # (booleans are ints in Python and must be excluded); the transport
    # maps to tcp/udp; an unknown transport, a range or boolean port,
    # or malformed JSON fails the preflight. A config with no inbounds
    # yields an empty plan and success.
    _pairs=$(python3 -I - "$cfg" <<'PY_PREFLIGHT'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    cfg = json.load(f)
inbounds = cfg.get("inbounds")
if inbounds is None:
    inbounds = []
if not isinstance(inbounds, list):
    sys.exit(1)
seen = set()
out = []
for ib in inbounds:
    if not isinstance(ib, dict):
        sys.exit(1)
    port = ib.get("port")
    if isinstance(port, bool) or not isinstance(port, int):
        sys.exit(1)
    if not 1 <= port <= 65535:
        sys.exit(1)
    ss = ib.get("streamSettings")
    if ss is None:
        proto = "tcp"
    else:
        if not isinstance(ss, dict):
            sys.exit(1)
        network = ss.get("network")
        if network is None:
            proto = "tcp"
        elif network in ("tcp", "ws", "http", "grpc", "xhttp"):
            proto = "tcp"
        elif network in ("kcp", "quic"):
            proto = "udp"
        else:
            sys.exit(1)
    key = (port, proto)
    if key not in seen:
        seen.add(key)
        out.append("%d|%s" % (port, proto))
print("\n".join(out))
PY_PREFLIGHT
) || return 1
    : > "$plan" || return 1
    chmod 600 "$plan" || { rm -f -- "$plan"; return 1; }
    if [[ -n "$_pairs" ]]; then
        while IFS='|' read -r _port _proto || [[ -n "$_port" ]]; do
            [[ -n "$_port" && -n "$_proto" ]] || { rm -f -- "$plan"; return 1; }
            _has=0; _scope=''
            case "$_backend" in
                iptables)
                    # G8-3: query BOTH families independently and record
                    # which ones held the rule. The old code short-
                    # circuited on a v4 hit and collapsed v4/v6 into one
                    # _has flag, so a v4-only opening replayed as dual.
                    _has_v4=0; _has_v6=0
                    iptables_rule_check "${IPT:-iptables}" INPUT -p "$_proto" --dport "$_port" -m comment --comment "A-Box-${_port}-${_proto}" -j ACCEPT; _rc=$?
                    if [[ "$_rc" == 0 ]]; then
                        _has_v4=1
                    elif [[ "$_rc" == 2 ]]; then
                        rm -f -- "$plan"; return 1
                    fi
                    if command -v ip6tables >/dev/null 2>&1; then
                        iptables_rule_check "${IPT6:-ip6tables}" INPUT -p "$_proto" --dport "$_port" -m comment --comment "A-Box-${_port}-${_proto}" -j ACCEPT; _rc=$?
                        if [[ "$_rc" == 0 ]]; then
                            _has_v6=1
                        elif [[ "$_rc" == 2 ]]; then
                            rm -f -- "$plan"; return 1
                        fi
                    fi
                    if [[ "$_has_v4" == 1 && "$_has_v6" == 1 ]]; then _scope='v4v6'; _has=1;
                    elif [[ "$_has_v4" == 1 ]]; then _scope='v4'; _has=1;
                    elif [[ "$_has_v6" == 1 ]]; then _scope='v6'; _has=1;
                    fi
                    ;;
                ufw)
                    ufw_owned_rule_exists "$_port" "$_proto"; _rc=$?
                    if [[ "$_rc" == 0 ]]; then
                        _scope='any'; _has=1
                    elif [[ "$_rc" == 2 ]]; then
                        rm -f -- "$plan"; return 1
                    fi
                    ;;
                firewalld)
                    if [[ -z "${_zone:-}" ]]; then
                        _zone=$(firewalld_zone_for_abox) || { rm -f -- "$plan"; return 1; }
                    fi
                    # G8-3: record runtime and permanent separately; the
                    # old code collapsed them into one _has flag, so a
                    # runtime-only opening replayed as runtime+permanent.
                    _has_rt=0; _has_perm=0
                    firewalld_port_state "$_port" "$_proto" runtime "$_zone"; _rc=$?
                    if [[ "$_rc" == 0 ]]; then
                        _has_rt=1
                    elif [[ "$_rc" == 2 ]]; then
                        rm -f -- "$plan"; return 1
                    fi
                    firewalld_port_state "$_port" "$_proto" permanent "$_zone"; _rc=$?
                    if [[ "$_rc" == 0 ]]; then
                        _has_perm=1
                    elif [[ "$_rc" == 2 ]]; then
                        rm -f -- "$plan"; return 1
                    fi
                    if [[ "$_has_rt" == 1 && "$_has_perm" == 1 ]]; then _scope='both'; _has=1;
                    elif [[ "$_has_rt" == 1 ]]; then _scope='runtime'; _has=1;
                    elif [[ "$_has_perm" == 1 ]]; then _scope='permanent'; _has=1;
                    fi
                    ;;
            esac
            if [[ "$_has" == 1 ]]; then
                printf '%s|%s|%s\n' "$_port" "$_proto" "$_scope" >> "$plan" || { rm -f -- "$plan"; return 1; }
            fi
        done <<< "$_pairs"
    fi
    return 0
}

# G8-3: replay one preflight plan row in exactly the scope the preflight
# recorded. allowPort always completes both families / both firewalld
# scopes, so partial scopes are re-added with the backend's own scoped
# primitive instead: a v4-only opening stays v4-only, a runtime-only
# opening stays runtime-only. Full scopes (v4v6/both/any) are not handled
# here; the caller routes those to allowPort as before.
_restore_preserved_firewall_scoped() {
    local _port="$1" _proto="$2" _scope="$3" _tool _zone _fw_spec _rc
    case "$_scope" in
        v4|v6)
            if [[ "$_scope" == v4 ]]; then _tool="${IPT:-iptables}"; else _tool="${IPT6:-ip6tables}"; command -v "$_tool" >/dev/null 2>&1 || return 1; fi
            iptables_rule_check "$_tool" INPUT -p "$_proto" --dport "$_port" -m comment --comment "A-Box-${_port}-${_proto}" -j ACCEPT; _rc=$?
            if [[ "$_rc" == 0 ]]; then return 0; fi
            [[ "$_rc" == 1 ]] || return 1
            _iptables_do "$_tool" -I INPUT -p "$_proto" --dport "$_port" -m comment --comment "A-Box-${_port}-${_proto}" -j ACCEPT >/dev/null 2>&1 || return 1
            iptables_rule_check "$_tool" INPUT -p "$_proto" --dport "$_port" -m comment --comment "A-Box-${_port}-${_proto}" -j ACCEPT || return 1
            return 0
            ;;
        runtime|permanent)
            _zone=$(firewalld_zone_for_abox) || return 1
            _fw_spec=$(port_spec_for_firewalld "$_port") || return 1
            if [[ "$_scope" == runtime ]]; then
                firewalld_cmd_zone "$_zone" --add-port="${_fw_spec}/${_proto}" >/dev/null 2>&1 || return 1
            else
                firewalld_cmd_zone "$_zone" --permanent --add-port="${_fw_spec}/${_proto}" >/dev/null 2>&1 || return 1
            fi
            firewalld_port_state "$_port" "$_proto" "$_scope" "$_zone" || return 1
            record_native_firewall_rule firewalld "$_port" "$_proto" "$_scope" "$_zone" || return 1
            return 0
            ;;
        *) return 1 ;;
    esac
}

# R13-04: replay the preflight plan ($1). A missing or empty plan is
# a no-op (success). A non-empty plan with a lost instance fails
# instead of silently succeeding. Each pair is re-allowed through
# allowPort in a subshell, so an allowPort die cannot kill the caller.
# G8-3: plan rows carry a scope field (port|proto|scope); a partial
# scope is replayed scoped, never widened. Rows without a scope field
# (pre-G8-3 plans) replay through allowPort as before.
restore_preserved_latest_firewall() {
    local plan="$1" _port _proto _scope
    [[ -n "$plan" ]] || return 1
    if [[ ! -e "$plan" && ! -L "$plan" ]]; then return 0; fi
    [[ -f "$plan" && ! -L "$plan" ]] || return 1
    if [[ ! -s "$plan" ]]; then return 0; fi
    abox_owns_service xray-latest || return 1
    while IFS='|' read -r _port _proto _scope || [[ -n "$_port" ]]; do
        [[ "$_port" =~ ^[0-9]+$ ]] || return 1
        [[ "$_proto" == tcp || "$_proto" == udp ]] || return 1
        case "${_scope:-any}" in
            v4|v6|runtime|permanent)
                ( _restore_preserved_firewall_scoped "$_port" "$_proto" "$_scope" ) < /dev/null || return 1
                ;;
            v4v6|both|any)
                ( allowPort "$_port" "$_proto" ) < /dev/null || return 1
                ;;
            *) return 1 ;;
        esac
    done < "$plan"
    return 0
}

# F1 (2026-11-28): hop-ledger handling at restore time. The backup's
# ledger is a DIAGNOSTIC CLUE ONLY: it is never merged into the live
# ledger (GPT defect 3 -- an old backup cannot prove a row was not
# already retired on this host, and a bare epoch cannot prove
# same-ledger provenance; automatic union would need a verifiable
# ledger generation + retirement record, which this ledger does not
# carry). The live ledger is a preserved name, so
# clear_abox_runtime_for_restore keeps it and restore_abox_directory
# never copies the backup's copy over it; a backup without a ledger
# file likewise never clears the live ledger. After the restored
# services are started, the actually-running official-hop instance is
# verified and re-recorded, so the ledger reflects what this restore
# really started. Best-effort: never fails the restore.
_hy2hop_restore_handle_history() {
    local _root="${1:-}" _staged='' _out='' _rc=0 _n=0 _state=''
    [[ -n "$_root" ]] || return 0
    _staged="$_root${ABOX_DIR:-/etc/ddr}/.hy2-hop-history.tsv"
    if [[ -e "$_staged" || -L "$_staged" ]]; then
        _out=$(_hy2hop_history_load_file "$_staged" 2>/dev/null); _rc=$?
        if (( _rc == 0 )); then
            _n=0
            if [[ -n "$_out" ]]; then _n=$(printf '%s\n' "$_out" | wc -l | tr -d ' '); fi
            msg "$(tprintf hy2hop_restore_history_noted "$_n")"
        else
            msg "${YELLOW}[!] $(tr_msg hy2hop_restore_history_bad)${NC}"
        fi
    fi
    if abox_owns_service hysteria && [[ "${HY2_HOP:-}" == 'true' && "${HY2_HOP_IMPL:-none}" == 'official' ]]; then
        _state=$(managed_service_state_value hysteria 2>/dev/null || true)
        case "$_state" in
            hysteria\|1\|*)
                _hy2hop_live_identity_state
                if [[ "${_HY2HOP_LIVE_STATE:-}" == 'hop' && -n "${_HY2HOP_LIVE_LISTEN:-}" ]] && hysteria_official_hop_firewall_ok "$_HY2HOP_START" "$_HY2HOP_END" "$_HY2HOP_FIRST"; then
                    record_hy2_hop_identity "$_HY2HOP_LIVE_LISTEN" || msg "${YELLOW}[!] $(tr_msg hy2hop_restore_rerecord_failed)${NC}"
                else
                    msg "${YELLOW}[!] $(tr_msg hy2hop_restore_rerecord_failed)${NC}"
                fi
                ;;
        esac
    fi
    return 0
}

restore_latest_backup_silent() {
    local backup_dir="${1:-$ABOX_DIR/backups}" selected="${2:-}" key_file="${3:-}" work root backend mode=all srv
    [[ -d "$backup_dir" ]] || { msg "restore gate failed: backup-dir" >&2; return 1; }
    if [[ -n "$selected" ]]; then
        [[ -f "$selected" && "$(dirname "$selected")" == "$backup_dir" ]] || { msg "restore gate failed: selected-path" >&2; return 1; }
    else
        selected=$(python3 -I - "$backup_dir" <<'PY_LATEST_BACKUP'
from pathlib import Path
import sys
root = Path(sys.argv[1])
items = []
for p in root.glob('A-Box-backup-*.tar.gz'):
    try:
        if p.is_file() and not p.is_symlink():
            items.append((p.stat().st_mtime_ns, str(p)))
    except OSError:
        pass
if items:
    print(sorted(items, reverse=True)[0][1])
PY_LATEST_BACKUP
) || { msg "restore gate failed: latest-select" >&2; return 1; }
    fi
    [[ -n "$selected" ]] || { msg "restore gate failed: selected-empty" >&2; return 1; }
    # F01: verify-and-extract must use one pinned copy, not the
    # shared $selected path (a writer on the backup dir could
    # swap it between verify and tar). Copy the archive plus
    # its sidecars (same basenames, so every derived sidecar
    # and key path stays correct) into the private work dir
    # first; every later step uses the copy.
    work=$(mktemp -d /tmp/A-Box-rollback.XXXXXX) || { msg "restore gate failed: workdir" >&2; return 1; }; chmod 700 "$work"
    local _rbc="$work/$(basename "$selected")" _rbs=''
    cp -- "$selected" "$_rbc" || { rm -rf "$work"; msg "restore gate failed: private-copy" >&2; return 1; }
    chmod 600 "$_rbc" || { rm -rf "$work"; msg "restore gate failed: private-copy" >&2; return 1; }
    for _rbs in "${selected}.sha256" "${selected}.hmac" "${selected}.key"; do
        if [[ -e "$_rbs" ]]; then
            cp -- "$_rbs" "$work/$(basename "$_rbs")" || { rm -rf "$work"; msg "restore gate failed: private-copy" >&2; return 1; }
        fi
    done
    backup_checksum_verify "$_rbc" "${_rbc}.sha256" || { msg "restore gate failed: checksum" >&2; rm -rf "$work"; return 1; }
    if [[ -n "$key_file" ]]; then
        backup_auth_verify_with_key_file "$_rbc" "${_rbc}.hmac" "$key_file" || { msg "restore gate failed: hmac-key" >&2; rm -rf "$work"; return 1; }
    else
        backup_auth_verify "$_rbc" "${_rbc}.hmac" || { msg "restore gate failed: hmac" >&2; rm -rf "$work"; return 1; }
    fi
    validate_backup_archive "$_rbc" || { msg "restore gate failed: archive" >&2; rm -rf "$work"; return 1; }
    tar -xzf "$_rbc" -C "$work" || { msg "restore gate failed: unpack" >&2; rm -rf "$work"; return 1; }
    root="$work/root"; assert_restore_target_safe "$root" || { msg "restore gate failed: target-safe" >&2; rm -rf "$work"; return 1; }; assert_restore_shortcut_safe "$root" || { msg "restore gate failed: shortcut-safe" >&2; rm -rf "$work"; return 1; }; validate_backup_core_init_compatibility "$root" || { msg "restore gate failed: init-compat" >&2; rm -rf "$work"; return 1; }
    local _manifest_snapshot="$work/live-manifest.tsv"
    if [[ -e "$ABOX_CORE_OWNERSHIP" || -L "$ABOX_CORE_OWNERSHIP" ]]; then
        [[ -f "$ABOX_CORE_OWNERSHIP" && ! -L "$ABOX_CORE_OWNERSHIP" ]] || { msg "restore gate failed: live-manifest" >&2; rm -rf "$work"; return 1; }
        # SYD-B7: validate the live manifest BEFORE any destructive step;
        # a corrupt live manifest must fail here, not after stop/remove/clear.
        [[ "$(stat -c %s "$ABOX_CORE_OWNERSHIP" 2>/dev/null || echo 99999999)" -le 4194304 ]] || { msg "restore gate failed: live-manifest-size" >&2; rm -rf "$work"; return 1; }
        _manifest_rows_valid "$ABOX_CORE_OWNERSHIP" || { msg "restore gate failed: live-manifest-rows" >&2; rm -rf "$work"; return 1; }
        cp -a -- "$ABOX_CORE_OWNERSHIP" "$_manifest_snapshot" || { msg "restore gate failed: manifest-snapshot" >&2; rm -rf "$work"; return 1; }
        chmod 600 "$_manifest_snapshot" || { msg "restore gate failed: manifest-snapshot" >&2; rm -rf "$work"; return 1; }
    fi
    # C2 (D3/D4): detection only here -- restore never prompts or retires
    # a live instance. An unclassifiable live layout fails the restore.
    _c2_xl_detect_rc=0
    xray_latest_legacy_detect >/dev/null 2>&1 || _c2_xl_detect_rc=$?
    if (( _c2_xl_detect_rc == 2 )); then msg "restore gate failed: legacy xray-latest layout unclassifiable (work preserved at $work)" >&2; return 1; fi
    restore_filter_legacy_xray_latest "$root" "$work" || { msg "restore gate failed: legacy-filter (work preserved at $work)" >&2; return 1; }
    preserved_latest_firewall_preflight "$work/preserved-latest-firewall.plan" || { msg "restore gate failed: legacy-fw-preflight (work preserved at $work)" >&2; return 1; }
    # G8-2 / R4C14-01: mount-compatibility check BEFORE any destructive
    # step. It used to sit after stop + clean-nat + clean-input, so a
    # nested mount left the host stopped and firewall-cleared with no
    # rollback; the silent path returns 1 bare (no transaction hook).
    path_tree_has_nested_mountpoint "$ABOX_DIR" && { msg "restore gate failed: abox-dir-nested-mount" >&2; return 1; }
    stop_managed_services_for_restore "$root" >/dev/null 2>&1 || { msg "restore gate failed: stop-services" >&2; rm -rf "$work"; return 1; }
    # Audit 20261203 BKR-09: the stop above already succeeded, so
    # a clean failure here used to delete $work and return 1 with
    # the services left stopped (the normal service-state restore
    # is not reached until later). The archive is verified by this
    # point (checksum+HMAC+structure all passed before the stop),
    # so restart best-effort from the verified private copy --
    # the same G4-03 fallback the deployment-transaction callers
    # run after a failed silent restore, moved inside so the
    # core-upgrade rollback caller (which has no such fallback)
    # benefits too. The restart runs before $work is removed
    # because the private copy lives inside it.
    clean_nat_rules >/dev/null 2>&1 || { msg "restore gate failed: clean-nat" >&2; rollback_restart_services_from_backup "$_rbc" 1 || true; rm -rf "$work"; return 1; }
    clean_input_rules >/dev/null 2>&1 || { msg "restore gate failed: clean-input" >&2; rollback_restart_services_from_backup "$_rbc" 1 || true; rm -rf "$work"; return 1; }
    remove_owned_core_families_for_restore "$root" || { msg "restore gate failed: remove-families (work preserved at $work)" >&2; return 1; }
    clear_abox_runtime_for_restore "$root" || { msg "restore gate failed: clear-runtime (work preserved at $work)" >&2; return 1; }
    restore_abox_directory "$root" || { msg "restore gate failed: restore-dir (work preserved at $work)" >&2; return 1; }
    local _mrc=0
    merge_retained_manifest_rows "$root" "$_manifest_snapshot"; _mrc=$?
    if [[ "$_mrc" == 1 ]]; then msg "restore gate failed: manifest-merge, rolled back (work preserved at $work; snapshot $_manifest_snapshot)" >&2; return 1; fi
    if [[ "$_mrc" != 0 ]]; then msg "restore gate failed: manifest-merge, rollback ALSO failed, live state undetermined (work preserved at $work; snapshot $_manifest_snapshot)" >&2; return 1; fi
    for srv in xray sing-box hysteria shadowsocks; do restore_core_family_from_backup "$root" "$srv" || { msg "restore gate failed: restore-family (work preserved at $work)" >&2; return 1; }; done
    local aux_paths=''
    aux_paths=$(managed_auxiliary_paths) || { msg "restore gate failed: aux-enum (work preserved at $work)" >&2; return 1; }
    while IFS= read -r path; do
        shortcut_is_managed_path "$path" && continue
        restore_auxiliary_path_from_backup "$root" "$path" || { msg "restore gate failed: restore-aux (work preserved at $work)" >&2; return 1; }
    done <<< "$aux_paths"
    # d-7/item1: drop stdout only. stderr stays visible so a restore
    # helper failure (and its reason) reaches the log and the gate
    # instead of vanishing into /dev/null with the driver.
    regenerate_runtime_assets_after_restore "$root" >/dev/null || { msg "restore gate failed: regen-assets (work preserved at $work)" >&2; return 1; }
    validate_restored_zram_state
    apply_native_firewall_rules_from_state >/dev/null 2>&1 || { msg "restore gate failed: native-fw (work preserved at $work)" >&2; return 1; }
    backend=$(cat "$work/meta/firewall.backend" 2>/dev/null || echo iptables); [[ "$backend" == iptables ]] || mode=special
    restore_abox_iptables_snapshot "$work/meta/iptables.snapshot" 4 "$mode" || { msg "restore gate failed: iptables4 (work preserved at $work)" >&2; return 1; }
    restore_abox_iptables_snapshot "$work/meta/ip6tables.snapshot" 6 "$mode" || { msg "restore gate failed: iptables6 (work preserved at $work)" >&2; return 1; }
    restore_preserved_latest_firewall "$work/preserved-latest-firewall.plan" || { msg "restore gate failed: legacy-fw-replay (work preserved at $work)" >&2; return 1; }
    # X-08: a pre-deployment backup on a fresh host legitimately has no .env;
    # guard like regenerate_runtime_assets_after_restore does (L13851).
    if [[ -e "$ABOX_ENV" || -L "$ABOX_ENV" ]]; then
        load_abox_env "$ABOX_ENV" >/dev/null 2>&1 || { msg "restore gate failed: load-env (work preserved at $work)" >&2; return 1; }
        if [[ -n "${SS_PORT:-}" ]]; then enforce_ss_whitelist_order "$SS_PORT" || { msg "restore gate failed: ss-order (work preserved at $work)" >&2; return 1; }; fi
    else
        clear_abox_env_vars
    fi
    save_firewall_rules >/dev/null 2>&1 || { msg "restore gate failed: save-fw (work preserved at $work)" >&2; return 1; }
    if [[ "${INIT_SYS:-}" == systemd ]]; then systemctl daemon-reload >/dev/null 2>&1 || { msg "restore gate failed: daemon-reload (work preserved at $work)" >&2; return 1; }; fi
    restore_managed_service_state "$work/meta/services.state" || { msg "restore gate failed: service-state (work preserved at $work)" >&2; return 1; }
    # F1 (2026-11-28): hop-ledger diagnostic + re-record of the instance
    # this restore actually started (never merges the backup's ledger).
    _hy2hop_restore_handle_history "$root" || true
    local preserved_note='' _latest_in_backup_rc=0
    backup_root_contains_service "$root" xray-latest; _latest_in_backup_rc=$?
    if [[ "$_latest_in_backup_rc" == 1 ]] && abox_owns_service xray-latest; then
        preserved_note=' (preserved: retired xray-latest instance left untouched)'
    fi
    report_restore_cron_status
    report_restore_fail2ban_status
    rm -rf "$work"; msg "${GREEN}[*] Rollback restored backup:${NC} $selected$preserved_note"
}

# R25-F-S1-05: legacy (pre-v3) backups carry no meta/manifest.version
# member (validate_legacy_backup_archive rejects archives that HAVE one).
# Returns 0 only when the archive lists successfully and has no such member;
# a corrupt/unreadable archive returns 1 so later checks fail as before.
backup_archive_is_legacy() {
    local archive="$1" _members
    [[ -s "$archive" ]] || return 1
    # Audit 20261203 BKR-07: the old form captured the COMPLETE
    # `tar -tzf` listing in a shell variable, so a crafted
    # 200k-member archive exhausted memory before the capped
    # validator ever ran. Stream a validity probe first (a corrupt
    # archive still returns 1, i.e. "not legacy", so the caller
    # falls through to validate_backup_archive and reports a
    # structure failure, exactly as before), then capture at most
    # the first 10001 listing lines: the validator caps members
    # at 10000, so a marker past that point belongs to an archive
    # the validator rejects anyway, and memory stays bounded.
    tar -tzf "$archive" >/dev/null 2>&1 || return 1
    _members=$(tar -tzf "$archive" 2>/dev/null | head -n 10001) || return 1
    grep -Fxq 'meta/manifest.version' <<< "$_members" && return 1
    grep -Fxq './meta/manifest.version' <<< "$_members" && return 1
    return 0
}

# G8-1: restore-mode precheck for a just-created safety backup. Backup-mode
# validation deliberately accepts a binary-missing-managed tree (the live
# process can still be running after its binary was deleted), but
# restore-mode validation rejects the same tree. A safety backup that fails
# restore-mode validation cannot serve as the transaction rollback point,
# so validate it here -- on a private extracted copy -- and refuse before
# the caller pins it as ABOX_DEPLOY_TX_BACKUP or takes any destructive step.
validate_safety_backup_restorable() {
    local tarball="$1" work="$2" checkdir=''
    [[ -n "$tarball" && -f "$tarball" && -n "$work" && -d "$work" ]] || return 1
    # Audit 20261203 BKR-04: the safety backup is the transaction
    # rollback point, so it must pass the SAME integrity gates the
    # silent path applies (checksum at 8237, HMAC at 8239-8241)
    # BEFORE any destructive step. The old code only extracted
    # and validated content, so a backup whose sidecars were lost
    # after creation passed here and the rollback later failed at
    # the integrity gates. A fresh safety backup always carries
    # both sidecars (backup_current_config dies otherwise), and
    # the key is installed before it is created, so a legitimate
    # safety backup always passes both gates.
    backup_checksum_verify "$tarball" "${tarball}.sha256" || return 1
    backup_auth_verify "$tarball" "${tarball}.hmac" || return 1
    checkdir="$work/safety-backup-check"
    mkdir -p "$checkdir" || return 1
    tar -xzf "$tarball" -C "$checkdir" 2>/dev/null || { rm -rf "$checkdir"; return 1; }
    validate_extracted_backup_content "$checkdir/root" restore || { rm -rf "$checkdir"; return 1; }
    rm -rf "$checkdir"
}

restore_from_backup() {
    local backup_dir="$ABOX_DIR/backups" backups i choice selected work root answer backend mode=all srv path targets='' backups_output='' _own_brc=0
    # D-07: BusyBox find (Alpine) lacks -printf; python3 is already a hard
    # dependency, so enumerate by mtime in python (newest first). A missing
    # directory is skipped (as before); an unreadable directory or a stat
    # failure exits non-zero so the caller reports rb_enum_fail.
    if ! backups_output=$(
        python3 -I - "$ABOX_DIR/backups" /root/A-Box-backups <<'PY_RB_ENUM' || exit 1
import os, sys
_ents = []
for _d in sys.argv[1:]:
    try:
        _names = os.listdir(_d)
    except FileNotFoundError:
        continue
    except NotADirectoryError:
        continue
    except OSError:
        sys.exit(1)
    for _n in _names:
        if not (_n.startswith('A-Box-backup-') and _n.endswith('.tar.gz')):
            continue
        _p = os.path.join(_d, _n)
        try:
            if os.path.islink(_p) or not os.path.isfile(_p):
                continue
            _ents.append((os.stat(_p).st_mtime, _p))
        except OSError:
            sys.exit(1)
_ents.sort(key=lambda e: (e[0], e[1]), reverse=True)
for _, _p in _ents:
    print(_p)
PY_RB_ENUM
    ); then
        msg "${RED}[!] $(tr_msg rb_enum_fail)${NC}"
        pause_return
        return
    fi
    backups=()
    [[ -z "$backups_output" ]] || mapfile -t backups <<< "$backups_output"
    (( ${#backups[@]} )) || { msg "${RED}[!] $(tprintf rb_none_found "$ABOX_DIR")${NC}"; pause_return; return; }
    clear
    for i in "${!backups[@]}"; do printf '%2d. %s\n' "$((i+1))" "${backups[$i]}"; done
    read -r -p "$(tr_msg rb_select)" choice
    choice=$(normalize_fa_ar_digits "${choice:-}")
    [[ "$choice" == 0 ]] && return
    if ! [[ "$choice" =~ ^[1-9][0-9]*$ ]] || ! valid_decimal_upto "$choice" "${#backups[@]}"; then
        msg "${RED}[!] $(tr_msg rb_invalid)${NC}"
        pause_return
        return
    fi
    selected="${backups[$((10#$choice-1))]}"
    # F01: verify-and-extract must use one pinned copy, not the
    # shared $selected path (a writer on the backup dir could
    # swap it between verify and tar). Copy the archive plus
    # its sidecars (same basenames, so every derived sidecar
    # and key path stays correct) into the private work dir
    # first; every later step uses the copy.
    work=$(mktemp -d /tmp/A-Box-restore.XXXXXX) || die "$(tr_msg rb_tmp_fail)"
    chmod 700 "$work"
    # Audit 20261203 BKR-07: bound the private copy. The old code
    # copied the selected file with no size cap, so a crafted
    # multi-gigabyte archive exhausted temp storage before any
    # authentication or cap ran. 2 GiB matches the established
    # ABOX_LEGACY_COPY_MAX_BYTES bound; the validator caps
    # extracted content at 1 GiB, so a legitimate backup's
    # compressed archive is well under this.
    [[ "$(stat -c %s -- "$selected" 2>/dev/null || echo 99999999999)" -le 2147483648 ]] || { rm -rf "$work"; die 'Selected backup exceeds the 2 GiB size limit; refusing to copy it.'; }
    local _rbc="$work/$(basename "$selected")" _rbs=''
    cp -- "$selected" "$_rbc" || { rm -rf "$work"; die "$(tr_msg rb_tmp_fail)"; }
    chmod 600 "$_rbc" || { rm -rf "$work"; die "$(tr_msg rb_tmp_fail)"; }
    for _rbs in "${selected}.sha256" "${selected}.hmac" "${selected}.key"; do
        if [[ -e "$_rbs" ]]; then
            cp -- "$_rbs" "$work/$(basename "$_rbs")" || { rm -rf "$work"; die "$(tr_msg rb_tmp_fail)"; }
        fi
    done
    backup_checksum_verify "$_rbc" "${_rbc}.sha256" || { rm -rf -- "$work"; die "$(tr_msg rb_sha_bad)"; }
    # R25-F-S1-05: a legacy (manifest v2) backup has no HMAC sidecar, so
    # without this branch it dies below as rb_auth_fail; detect it here
    # and point at the option-4 converter instead of a misleading auth error.
    if backup_archive_is_legacy "$_rbc"; then rm -rf "$work"; die "$(tr_msg rb_legacy_convert)"; fi
    validate_backup_archive "$_rbc" || { rm -rf -- "$work"; die "$(tr_msg rb_structure_fail)"; }
    tar -xzf "$_rbc" -C "$work" || { rm -rf "$work"; die "$(tr_msg rb_extract_fail)"; }
    root="$work/root"
    assert_restore_target_safe "$root" || { rm -rf "$work"; die "$(tr_msg rb_target_fail)"; }
    assert_restore_shortcut_safe "$root" || { rm -rf "$work"; die "$(tr_msg rb_shortcut_fail)"; }
    validate_backup_core_init_compatibility "$root" || { rm -rf "$work"; die "$(tr_msg rb_init_incompat)"; }
    msg "${YELLOW}[!] $(tr_msg rb_replace_note)${NC}"
    # R15-F14-02: a partial read (input 'y' then EOF) returns non-zero
    # with the content still stored; without checking $?, is_yes would
    # accept an unconfirmed answer and proceed to destructive steps.
    read -r -p "$(tr_msg rb_continue)" answer || { rm -rf "$work"; return; }
    is_yes "$answer" || { rm -rf "$work"; return; }

    # G8-6: authenticate (and possibly install the recovery key) only
    # AFTER the user confirms the restore. prepare used to run before
    # the final confirmation, so cancelling at rb_continue left the
    # newly imported key installed as the trust root. Everything above
    # only reads/validates the archive in a private temp dir; the first
    # mutation (the safety backup) still happens after authentication.
    prepare_backup_auth_for_manual_restore "$_rbc" || { rm -rf -- "$work"; die "$(tr_msg rb_auth_fail)"; }

    ABOX_LAST_BACKUP=''
    backup_current_config "$backup_dir"
    # G8-1: the safety backup becomes the transaction rollback point
    # only if it passes restore-mode validation. The precheck subsumes
    # the old existence-only gate (a missing file cannot validate:
    # validate_safety_backup_restorable requires a non-empty regular
    # file), so there is a single gate here. A binary-missing-managed
    # safety backup passes backup-mode validation but cannot be
    # restored, and must refuse before any destructive step.
    validate_safety_backup_restorable "$ABOX_LAST_BACKUP" "$work" || { rm -rf "$work"; die "$(tr_msg rb_safety_backup_invalid)"; }
    # SYD-B6m: snapshot the live manifest BEFORE any destructive step;
    # clear + directory restore replace it with the backup manifest.
    local _manifest_snapshot="$work/live-manifest.tsv"
    if [[ -e "$ABOX_CORE_OWNERSHIP" || -L "$ABOX_CORE_OWNERSHIP" ]]; then
        [[ -f "$ABOX_CORE_OWNERSHIP" && ! -L "$ABOX_CORE_OWNERSHIP" ]] || { rm -rf "$work"; die 'Live ownership manifest is not a safe regular file; restore was not started.'; }
        # SYD-B7: validate the live manifest BEFORE any destructive step.
        [[ "$(stat -c %s "$ABOX_CORE_OWNERSHIP" 2>/dev/null || echo 99999999)" -le 4194304 ]] || { rm -rf "$work"; die 'Live ownership manifest exceeds size limit; restore was not started.'; }
        _manifest_rows_valid "$ABOX_CORE_OWNERSHIP" || { rm -rf "$work"; die 'Live ownership manifest rows are invalid; restore was not started.'; }
        cp -a -- "$ABOX_CORE_OWNERSHIP" "$_manifest_snapshot" || { rm -rf "$work"; die 'Restore manifest snapshot failed; restore was not started.'; }
        chmod 600 "$_manifest_snapshot" || { rm -rf "$work"; die 'Restore manifest snapshot failed; restore was not started.'; }
    fi
    for srv in xray sing-box hysteria shadowsocks; do
        if abox_owns_service "$srv" || backup_root_contains_service "$root" "$srv"; then
            targets+=" ${srv}"
        fi
    done
    ABOX_DEPLOY_TX_ACTIVE=1
    ABOX_DEPLOY_TX_REASON='manual backup restore'
    ABOX_DEPLOY_TX_TARGETS="${targets# }"
    ABOX_DEPLOY_TX_BACKUP="$ABOX_LAST_BACKUP"
    ABOX_DEPLOY_TX_TMP="$work"
    ABOX_DEPLOY_TX_OWNER=$BASHPID
    ABOX_DIE_HOOK=deployment_transaction_rollback
    install_deployment_transaction_traps

    # C2 (D3/D4): detection only here -- restore never prompts or retires
    # a live instance. An unclassifiable live layout fails the restore.
    _c2_xl_detect_rc=0
    xray_latest_legacy_detect >/dev/null 2>&1 || _c2_xl_detect_rc=$?
    if (( _c2_xl_detect_rc == 2 )); then rm -rf "$work"; die "$(tr_msg restore_from_backup_legacy_layout_unclassified)"; fi
    restore_filter_legacy_xray_latest "$root" "$work" || { rm -rf "$work"; die "$(tr_msg restore_from_backup_legacy_filter_fail)"; }
    preserved_latest_firewall_preflight "$work/preserved-latest-firewall.plan" || { rm -rf "$work"; die "$(tr_msg restore_from_backup_legacy_firewall_preflight_fail)"; }
    # Audit 20261203 BKR-08: the mount check must run BEFORE any
    # destructive step, like the silent path's G8-2/R4C14-01 order.
    # It used to sit after stop + clean-nat + clean-input, so a
    # nested mount left the host stopped and firewall-cleared with
    # only the transaction rollback to save it. The check now runs
    # here, before the first mutation (the stop).
    # R4C14-01: mount-compatibility check BEFORE any deletion.
    path_tree_has_nested_mountpoint "$ABOX_DIR" && die 'Restore refused: nested mount under A-Box directory.'
    stop_managed_services_for_restore "$root" || die "$(tr_msg restore_from_backup_stop_services_fail)"
    clean_nat_rules || die "$(tr_msg restore_from_backup_clean_nat_fail)"
    clean_input_rules || die "$(tr_msg restore_from_backup_clean_input_fail)"
    # Audit 20261203 BKR-08 (re-review): the early mount check above
    # cannot see a mount created DURING the stop/cleanup window
    # (seconds long, external actor). Recheck immediately before
    # the first destructive filesystem op below; the early check
    # is kept (it fails fast before any mutation at all).
    path_tree_has_nested_mountpoint "$ABOX_DIR" && die 'Restore refused: nested mount under A-Box directory.'
    remove_owned_core_families_for_restore "$root" || die "$(tr_msg restore_from_backup_remove_cores_fail)"
    clear_abox_runtime_for_restore "$root" || die "$(tr_msg restore_from_backup_clear_runtime_fail)"
    restore_abox_directory "$root" || die 'Restore A-Box directory failed.'
    local _mrc=0
    merge_retained_manifest_rows "$root" "$_manifest_snapshot"; _mrc=$?
    if [[ "$_mrc" == 1 ]]; then die 'Restore manifest merge for preserved families failed; live manifest restored from snapshot, restore was not committed.'; fi
    if [[ "$_mrc" != 0 ]]; then die "Restore manifest merge for preserved families failed AND rollback failed; live manifest state undetermined (snapshot $_manifest_snapshot), restore was not committed."; fi
    for srv in xray sing-box hysteria shadowsocks; do
        restore_core_family_from_backup "$root" "$srv" || die "Restore failed for core family: $srv"
    done
    local aux_paths=''
    aux_paths=$(managed_auxiliary_paths) || die "$(tr_msg restore_from_backup_aux_enum_fail)"
    while IFS= read -r path; do
        shortcut_is_managed_path "$path" && continue
        restore_auxiliary_path_from_backup "$root" "$path" || die "Restore failed: $path"
    done <<< "$aux_paths"
    chmod 711 "$ABOX_DIR" 2>/dev/null || die "$(tr_msg restore_from_backup_dir_perm_fail)"
    # X-08: restoring an initial backup (no .env) must not die here.
    if [[ -e "$ABOX_ENV" || -L "$ABOX_ENV" ]]; then
        chmod 600 "$ABOX_ENV" 2>/dev/null || die "$(tr_msg restore_from_backup_env_perm_fail)"
    fi
    if [[ -e "$ABOX_DIR/.shortcut" || -L "$ABOX_DIR/.shortcut" ]]; then
        [[ -f "$ABOX_DIR/.shortcut" && ! -L "$ABOX_DIR/.shortcut" ]] || die "$(tr_msg restore_from_backup_shortcut_type_fail)"
        chown root:root "$ABOX_DIR/.shortcut" 2>/dev/null || die "$(tr_msg restore_from_backup_shortcut_owner_fail)"
        chmod 600 "$ABOX_DIR/.shortcut" 2>/dev/null || die "$(tr_msg restore_from_backup_shortcut_perm_fail)"
    fi
    regenerate_runtime_assets_after_restore "$root" || die 'Regenerate trusted A-Box runtime helpers and cron blocks failed.'
    validate_restored_zram_state
    apply_native_firewall_rules_from_state || die 'Restore native firewall rules failed.'
    backend=$(cat "$work/meta/firewall.backend" 2>/dev/null || echo iptables)
    [[ "$backend" == iptables ]] || mode=special
    restore_abox_iptables_snapshot "$work/meta/iptables.snapshot" 4 "$mode" || die 'IPv4 A-Box firewall restore failed.'
    restore_abox_iptables_snapshot "$work/meta/ip6tables.snapshot" 6 "$mode" || die 'IPv6 A-Box firewall restore failed.'
    restore_preserved_latest_firewall "$work/preserved-latest-firewall.plan" || die "$(tr_msg restore_from_backup_legacy_firewall_restore_fail)"
    if [[ -e "$ABOX_ENV" || -L "$ABOX_ENV" ]]; then
        load_abox_env "$ABOX_ENV" >/dev/null 2>&1 || die "$(tr_msg restore_from_backup_env_verify_fail)"
        if [[ -n "${SS_PORT:-}" ]]; then enforce_ss_whitelist_order "$SS_PORT" || die 'Restored SS whitelist order validation failed.'; fi
    else
        clear_abox_env_vars
    fi
    save_firewall_rules || die 'Restored A-Box firewall persistence failed.'
    if [[ "${INIT_SYS:-}" == systemd ]]; then systemctl daemon-reload >/dev/null 2>&1 || die 'systemd daemon-reload after restore failed.'; fi
    restore_managed_service_state "$work/meta/services.state" || die 'Restored service state failed validation/startup.'
    # F1 (2026-11-28): hop-ledger diagnostic + re-record of the instance
    # this restore actually started (never merges the backup's ledger).
    _hy2hop_restore_handle_history "$root" || true
    # M-18 (supplement): a restored hopping hysteria on a host without
    # nft needs the grant script, which old backups never contained;
    # without it the service starts but the hop rules are never built,
    # silently. Warn explicitly instead of leaving the degraded hop
    # undiscovered; redeploying official Hy2 re-creates the grant.
    if abox_owns_service hysteria && [[ "${HY2_HOP:-}" == 'true' && "${HY2_HOP_IMPL:-none}" == 'official' ]] && ! command -v nft >/dev/null 2>&1 && [[ ! -f /usr/local/bin/abox-hy2-xtables-lock-grant || -L /usr/local/bin/abox-hy2-xtables-lock-grant ]]; then
        msg "${RED}[!] Restored Hysteria 2 port hopping is enabled but the xtables-lock grant script (/usr/local/bin/abox-hy2-xtables-lock-grant) is missing; on this host (no nft) the service user cannot open /run/xtables.lock, so hop rules will not be built. Redeploy official Hysteria 2 to restore the grant.${NC}"
    fi
    for srv in xray sing-box hysteria shadowsocks; do
        if abox_owns_service "$srv"; then
            backup_root_contains_service "$root" "$srv"; _own_brc=$?
            if [[ "$_own_brc" == 0 ]]; then
                record_core_family_ownership "$srv" || die "Restored ${srv} ownership manifest update failed; restore was not committed."
            elif [[ "$_own_brc" != 1 ]]; then
                die "Restored ${srv} backup containment check failed; restore was not committed."
            fi
        fi
    done
    local preserved_note='' _latest_in_backup_rc=0
    backup_root_contains_service "$root" xray-latest; _latest_in_backup_rc=$?
    if [[ "$_latest_in_backup_rc" == 1 ]] && abox_owns_service xray-latest; then
        preserved_note=' (preserved: retired xray-latest instance left untouched)'
    fi
    # M-10(2): second insurance that the restored directory keeps the
    # 0711 traverse bit the non-root service users need (see
    # ensure_abox_dir_owned). Dies on failure, before the transaction
    # is committed, so a bad mode cannot be reported as restored.
    ensure_abox_dir_owned "$ABOX_DIR" || die 'Restored A-Box directory ownership verification failed; restore was not committed.'
    commit_deployment_transaction
    # D2: the restored live xray config is the new desired state; a
    # pre-restore desired file would resurrect the old topology.
    _xrc_publish_desired_best_effort || true
    rm -rf "$work"
    report_restore_cron_status
    report_restore_fail2ban_status
    msg "${GREEN}[*] $(tr_msg rb_done)${NC}$preserved_note"
    pause_return
}

backup_restore_menu() {
    # Submenu loop: sub-functions return here; 0/Enter goes back to the parent menu.
    while true; do
    clear
    msg "${CYAN}======================================================================${NC}"
    msg "${BOLD}${GREEN}$(tr_msg backup_restore_menu_title)${NC}"
    msg "${CYAN}======================================================================${NC}"
    case "${ABOX_LANG:-zh}" in
        en)
        msg "${CYAN}1.${NC} Backup current A-Box configuration"
        msg "${CYAN}2.${NC} Restore from backup"
        msg "${CYAN}3.${NC} Export recovery key to a separate medium"
        msg "${CYAN}4.${NC} Convert a legacy backup to manifest v3"
        msg "${CYAN}5.${NC} Clean up separated recovery keys"
        msg "${CYAN}0.${NC} Back"
            ;;
        ru)
        msg "${CYAN}1.${NC} Резервное копирование текущей конфигурации A-Box"
        msg "${CYAN}2.${NC} Восстановление из резервной копии"
        msg "${CYAN}3.${NC} Экспорт ключа восстановления на отдельный носитель"
        msg "${CYAN}4.${NC} Конвертация старой резервной копии в manifest v3"
        msg "${CYAN}5.${NC} Очистка отделённых ключей восстановления"
        msg "${CYAN}0.${NC} Назад"
            ;;
        fa)
        msg "${CYAN}1.${NC} پشتیبان‌گیری از پیکربندی فعلی A-Box"
        msg "${CYAN}2.${NC} بازیابی از پشتیبان"
        msg "${CYAN}3.${NC} صدور کلید بازیابی به رسانه جداگانه"
        msg "${CYAN}4.${NC} تبدیل پشتیبان قدیمی به manifest v3"
        msg "${CYAN}5.${NC} پاک‌سازی کلیدهای بازیابی جداگانه"
        msg "${CYAN}0.${NC} بازگشت"
            ;;
        ja)
            msg "${CYAN}1.${NC} 現在の A-Box 設定をバックアップ"
            msg "${CYAN}2.${NC} バックアップから復元"
            msg "${CYAN}3.${NC} 復旧キーを別の媒体にエクスポート"
            msg "${CYAN}4.${NC} 旧バージョンのバックアップを manifest v3 に安全に変換"
            msg "${CYAN}5.${NC} 分離された復旧キーをクリーンアップ"
            msg "${CYAN}0.${NC} 戻る"
            ;;
        zh-tw)
        msg "${CYAN}1.${NC} 備份當前 A-Box 配置"
        msg "${CYAN}2.${NC} 從備份恢復"
        msg "${CYAN}3.${NC} 將恢復金鑰匯出到獨立介質"
        msg "${CYAN}4.${NC} 將舊版備份安全轉換為 manifest v3"
        msg "${CYAN}5.${NC} 清理分離的復原金鑰"
        msg "${CYAN}0.${NC} 返回"
            ;;
        *)
        msg "${CYAN}1.${NC} 备份当前 A-Box 配置"
        msg "${CYAN}2.${NC} 从备份恢复"
        msg "${CYAN}3.${NC} 将恢复密钥导出到独立介质"
        msg "${CYAN}4.${NC} 将旧版备份安全转换为 manifest v3"
        msg "${CYAN}5.${NC} 清理分离的恢复密钥"
        msg "${CYAN}0.${NC} 返回"
            ;;
    esac
    local c
    read -r -p "$(tr_msg bk_select_0_5)" c || return 0
    c=$(normalize_fa_ar_digits "${c:-}")
    case "$c" in
        1) backup_current_config; pause_return ;;
        2) restore_from_backup ;;
        3)
            local key_dest
            read -r -p "$(tr_msg bk_key_dest)" key_dest || return 0
            export_backup_recovery_key "$key_dest"; pause_return
            ;;
        4)
            local legacy_path legacy_out
            read -r -p "$(tr_msg bk_legacy_path)" legacy_path || return 0
            read -r -p "$(tr_msg bk_legacy_out)" legacy_out || return 0
            convert_legacy_backup_archive "$legacy_path" "${legacy_out:-$(dirname "$legacy_path")}"; pause_return
            ;;
        5)
            # H6 (R52-02 = L12): the only separated-key deletion entry.
            cleanup_separated_backup_keys; pause_return
            ;;
        0|'') return 0 ;;
        *) msg "${RED}$(tr_msg invalid_input): $c${NC}"; sleep 1 ;;
    esac
    done
}

write_diagnostic_checksum() {
    local bundle="$1" checksum="$2" tmp dir
    [[ -f "$bundle" && ! -L "$bundle" ]] || return 1
    [[ ! -L "$checksum" && (! -e "$checksum" || -f "$checksum") ]] || return 1
    path_parent_chain_safe "$checksum" || return 1
    dir=$(dirname "$checksum")
    [[ -d "$dir" && ! -L "$dir" ]] || return 1
    tmp=$(mktemp "${checksum}.A-Box-new.XXXXXX") || return 1
    if ! sha256sum "$bundle" > "$tmp" 2>/dev/null; then
        rm -f -- "$tmp"
        return 1
    fi
    chmod 600 "$tmp" || { rm -f -- "$tmp"; return 1; }
    if [[ $EUID -eq 0 ]]; then
        chown root:root "$tmp" || { rm -f -- "$tmp"; return 1; }
    fi
    mv -f -- "$tmp" "$checksum" || { rm -f -- "$tmp"; return 1; }
    [[ -s "$checksum" && ! -L "$checksum" ]] || return 1
    return 0
}

export_diagnostic_bundle() {
    local ts diag_dir work bundle checksum tmp_bundle
    local _diag_n_generated _diag_n_redacted _diag_n_omitted _diag_n_absent _diag_n_failed
    local _unit _rel _red_rcs _red_rc _jrc _trc _jnote _tnote _gf
    ts=$(date +%Y%m%d-%H%M%S)
    diag_dir="$ABOX_DIR/diagnostics"
    work=$(mktemp -d /tmp/A-Box-diagnostic.XXXXXX) || die 'Diagnostic temp directory creation failed.'
    if [[ -L "$diag_dir" ]]; then rm -rf -- "$work"; die "$(tr_msg export_diagnostic_bundle_symlink_refused)"; fi
    mkdir -p "$diag_dir" "$work/logs" || { rm -rf -- "$work"; die "$(tr_msg export_diagnostic_bundle_mkdir_failed)"; }
    chmod 700 "$diag_dir" 2>/dev/null || { rm -rf -- "$work"; die "$(tr_msg export_diagnostic_bundle_chmod_failed)"; }
    # R5C14-01: refuse a diagnostic directory not owned by root;
    # an attacker-owned directory lets its owner swap symlinks in.
    [[ "$(stat -c %u "$diag_dir" 2>/dev/null || echo -1)" == 0 ]] || { rm -rf -- "$work"; die "$(tr_msg export_diagnostic_bundle_nonroot_refused)"; }

    msg "${YELLOW}[*] Collecting diagnostic information with secret redaction...${NC}"
    # D2: per-file redaction/omission manifest. Every file in the bundle
    # is listed with what happened to it during collection, so a reader
    # can tell a redacted copy from a suppressed (notice-only) document,
    # a missing source, or a file removed after a redaction failure.
    _diag_n_generated=0 _diag_n_redacted=0 _diag_n_omitted=0 _diag_n_absent=0 _diag_n_failed=0
    {
        echo 'A-Box diagnostic bundle - per-file redaction record'
        echo 'Statuses: generated = command output, not passed through the redactor;'
        echo 'redacted = secrets redacted, original values not included;'
        echo 'omitted = whole document suppressed (redactor could not verify its content), notice only;'
        echo 'absent = source not available, file not in the bundle (or placeholder only);'
        echo 'failed = redaction failed, file removed from the bundle.'
        echo
    } > "$work/omissions.txt"
    {
        echo "A-Box diagnostic bundle"
        echo "Created: $(now_iso)"
        echo "Host: $(hostname 2>/dev/null || true)"
        echo "Script: $0"
        echo "Script SHA256: $(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
    } > "$work/summary.txt"

    { uname -a 2>/dev/null; echo; cat /etc/os-release 2>/dev/null || true; echo; command -v systemctl >/dev/null 2>&1 && systemctl --version 2>/dev/null | head -n 3 || true; } > "$work/system.txt"
    { ip addr 2>/dev/null || true; echo; ip route 2>/dev/null || true; echo; ip -6 route 2>/dev/null || true; echo; ss -lntup 2>/dev/null || true; } > "$work/network.txt"
    { show_status_report 2>/dev/null || true; echo; for c in xray sing-box hysteria; do command -v "$c" >/dev/null 2>&1 && "$c" version 2>/dev/null | head -n 5; done; command -v ssserver >/dev/null 2>&1 && ssserver --version 2>/dev/null | head -n 5; } > "$work/status.txt"
    { iptables -S 2>/dev/null | grep 'A-Box' || true; echo; iptables -t nat -S 2>/dev/null | grep 'A-Box' || true; echo; ip6tables -S 2>/dev/null | grep 'A-Box' || true; echo; ip6tables -t nat -S 2>/dev/null | grep 'A-Box' || true; } > "$work/firewall.txt"
    collect_abox_cron > "$work/cron.txt" 2>/dev/null || true
    for _gf in summary.txt system.txt network.txt status.txt firewall.txt cron.txt; do
        _diagnostic_record "$work/omissions.txt" "$_gf" 'generated' 'command output, not passed through the redactor'
    done
    if [[ -e "$ABOX_ENV" || -L "$ABOX_ENV" ]]; then
        write_redacted_file "$ABOX_ENV" "$work/env.redacted" || { rm -rf "$work"; die 'Diagnostic secret redaction failed; refusing to create a misleading bundle.'; }
        case "$WRITE_REDACTED_FILE_STATUS" in
            redacted) _diagnostic_record "$work/omissions.txt" 'env.redacted' 'redacted' 'secrets redacted' ;;
            omitted) _diagnostic_record "$work/omissions.txt" 'env.redacted' 'omitted' 'whole document suppressed: python3 unavailable; diagnostic redaction cannot be verified; notice only' ;;
            absent) _diagnostic_record "$work/omissions.txt" 'env.redacted' 'absent' 'source became unreadable during collection' ;;
        esac
    else
        printf '%s\n' 'A-Box environment file is not present.' > "$work/env.redacted" || { rm -rf "$work"; die 'Diagnostic environment placeholder creation failed.'; }
        _diagnostic_record "$work/omissions.txt" 'env.redacted' 'absent' 'source file not present; placeholder only'
    fi

    if command -v journalctl >/dev/null 2>&1; then
        for _unit in xray sing-box hysteria shadowsocks; do
            journalctl -u "$_unit" --no-pager -n 120 2>/dev/null | redact_secrets_stream > "$work/logs/${_unit}.journal.txt"
            _red_rcs=("${PIPESTATUS[@]}")
            _red_rc=${_red_rcs[1]:-1} _jrc=${_red_rcs[0]:-1}
            if [[ "$_red_rc" == 0 ]]; then
                _jnote="journalctl -u ${_unit} -n 120"
                [[ "$_jrc" != 0 ]] && _jnote="${_jnote}; journalctl exited ${_jrc}, output may be empty"
                _diagnostic_record "$work/omissions.txt" "logs/${_unit}.journal.txt" 'redacted' "$_jnote"
            elif [[ "$_red_rc" == 2 ]]; then
                _diagnostic_record "$work/omissions.txt" "logs/${_unit}.journal.txt" 'omitted' 'whole document suppressed: python3 unavailable; diagnostic redaction cannot be verified; notice only'
            else
                rm -f -- "$work/logs/${_unit}.journal.txt"
                _diagnostic_record "$work/omissions.txt" "logs/${_unit}.journal.txt" 'failed' "redaction failed (rc=${_red_rc}); file removed"
            fi
        done
    else
        for _unit in xray sing-box hysteria shadowsocks; do
            _diagnostic_record "$work/omissions.txt" "logs/${_unit}.journal.txt" 'absent' 'journalctl not available'
        done
    fi
    for f in /var/log/A-Box-xray-error.log /var/log/A-Box-xray-access.log /var/log/A-Box-singbox.log /var/log/A-Box-hysteria.log /var/log/A-Box-shadowsocks.log; do
        _rel="logs/$(basename "$f").tail.txt"
        if [[ -r "$f" ]]; then
            tail -n 200 "$f" 2>/dev/null | redact_secrets_stream > "$work/${_rel}"
            _red_rcs=("${PIPESTATUS[@]}")
            _red_rc=${_red_rcs[1]:-1} _trc=${_red_rcs[0]:-1}
            if [[ "$_red_rc" == 0 ]]; then
                _tnote="tail -n 200 $f"
                [[ "$_trc" != 0 ]] && _tnote="${_tnote}; tail exited ${_trc}, output may be empty"
                _diagnostic_record "$work/omissions.txt" "$_rel" 'redacted' "$_tnote"
            elif [[ "$_red_rc" == 2 ]]; then
                _diagnostic_record "$work/omissions.txt" "$_rel" 'omitted' 'whole document suppressed: python3 unavailable; diagnostic redaction cannot be verified; notice only'
            else
                rm -f -- "$work/${_rel}"
                _diagnostic_record "$work/omissions.txt" "$_rel" 'failed' "redaction failed (rc=${_red_rc}); file removed"
            fi
        else
            _diagnostic_record "$work/omissions.txt" "$_rel" 'absent' 'source log not readable'
        fi
    done

    printf 'Counts: %s files: %s generated, %s redacted, %s omitted, %s absent, %s failed\n' \
        "$(( _diag_n_generated + _diag_n_redacted + _diag_n_omitted + _diag_n_absent + _diag_n_failed ))" \
        "$_diag_n_generated" "$_diag_n_redacted" "$_diag_n_omitted" "$_diag_n_absent" "$_diag_n_failed" \
        >> "$work/omissions.txt"

    if [[ "$_diag_n_omitted" -gt 0 ]]; then
        msg "${YELLOW}[!] $(tr_msg diag_redaction_limited)${NC}"
    fi

    bundle="$diag_dir/A-Box-diagnostic-${ts}.tar.gz"
    # Re-check immediately before writing: a symlink swapped in after
    # the first check (or a pre-placed bundle symlink) is refused
    # here. R5C14-01: tar no longer writes the predictable path
    # directly; it writes a private mktemp file in the same
    # directory and renames it over the bundle, so even a swap
    # between this check and the rename cannot be followed:
    # rename replaces the symlink entry instead of its target.
    if [[ -L "$diag_dir" || -L "$bundle" ]]; then rm -rf -- "$work"; die "$(tr_msg export_diagnostic_bundle_target_symlink_refused)"; fi
    tmp_bundle=$(mktemp "$diag_dir/.A-Box-diagnostic-${ts}.XXXXXX") || { rm -rf -- "$work"; die 'Diagnostic bundle temp file creation failed.'; }
    tar -C "$work" -czf "$tmp_bundle" . || { rm -rf -- "$work"; rm -f "$tmp_bundle"; die 'Diagnostic bundle creation failed.'; }
    chmod 600 "$tmp_bundle" 2>/dev/null || { rm -rf -- "$work"; rm -f "$tmp_bundle"; die 'Diagnostic bundle permission hardening failed.'; }
    mv -f "$tmp_bundle" "$bundle" || { rm -rf -- "$work"; rm -f "$tmp_bundle"; die 'Diagnostic bundle atomic rename failed.'; }
    checksum="${bundle}.sha256"
    write_diagnostic_checksum "$bundle" "$checksum" || { rm -rf "$work"; rm -f "$bundle"; die 'Diagnostic bundle checksum generation failed.'; }
    rm -rf "$work"
    msg "${GREEN}[*] Diagnostic bundle:${NC}" $bundle
    msg "${GREEN}[*] SHA256:${NC}" $checksum
    pause_return
}


default_route_uses_warp() {
    local dev=''
    dev=$(ip -o route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)
    [[ "$dev" =~ ^(wg|warp|tun|CloudflareWARP)[0-9A-Za-z_.-]*$ ]]
}


light_preflight_check() {
    local fail=0 warn=0 c
    msg "${YELLOW}[*] $(tr_msg pf_running)${NC}"
    [[ $EUID -eq 0 ]] || { msg "${RED}[FAIL] $(tr_msg pf_root)${NC}"; fail=$((fail+1)); }
    [[ -t 0 ]] || { msg "${YELLOW}[WARN] $(tr_msg pf_notty)${NC}"; warn=$((warn+1)); }
    if [[ -r /etc/os-release ]]; then
        . /etc/os-release
        case "${ID:-}" in debian|ubuntu|centos|rhel|rocky|almalinux|alpine|fedora|amzn|ol|oracle) msg "${GREEN}[PASS] OS: ${ID:-unknown}${NC}" ;; *) msg "${YELLOW}[WARN] $(tprintf pf_os_maybe "${ID:-unknown}")${NC}"; warn=$((warn+1)) ;; esac
    else
        msg "${YELLOW}[WARN] $(tr_msg pf_os_unreadable)${NC}"; warn=$((warn+1))
    fi
    local route_dev warp_confirm=''
    route_dev=$(ip -o route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)
    if default_route_uses_warp; then
        msg "${YELLOW}[WARN] $(tprintf pf_warp_route "$route_dev")${NC}"
        if [[ -t 0 ]]; then
            read -r -p "$(tr_msg pf_warp_confirm)" warp_confirm || warp_confirm='N'
            is_yes "$warp_confirm" || { msg "${RED}[FAIL] $(tr_msg pf_warp_unconfirmed)${NC}"; fail=$((fail+1)); }
        else
            msg "${RED}[FAIL] $(tr_msg pf_warp_noninteractive)${NC}"
            fail=$((fail+1))
        fi
    fi
    if systemd_available; then
        msg "${GREEN}[PASS] init: systemd${NC}"
    elif command -v rc-service >/dev/null 2>&1; then
        msg "${GREEN}[PASS] init: OpenRC${NC}"
    else
        msg "${RED}[FAIL] $(tr_msg pf_no_init)${NC}"; fail=$((fail+1))
    fi
    case "$(uname -m)" in x86_64|amd64|aarch64|arm64) msg "${GREEN}[PASS] arch: $(uname -m)${NC}" ;; *) msg "${RED}[FAIL] $(tprintf pf_bad_arch "$(uname -m)")${NC}"; fail=$((fail+1)) ;; esac
    for c in bash curl jq openssl unzip tar iptables ss lsof python3 getent flock qrencode fail2ban-client; do
        command -v "$c" >/dev/null 2>&1 || { msg "${YELLOW}[WARN] $(tprintf pf_cmd_missing "$c")${NC}"; warn=$((warn+1)); }
    done
    if curl -fsS --connect-timeout 3 -m 6 https://api.github.com >/dev/null 2>&1; then
        msg "${GREEN}[PASS] $(tr_msg pf_gh_ok)${NC}"
    else
        msg "${YELLOW}[WARN] $(tr_msg pf_gh_bad)${NC}"; warn=$((warn+1))
    fi
    if (( fail > 0 )); then
        die "$(tr_msg pf_blocked)"
    fi
    msg "${GREEN}[*] $(tprintf pf_done "$warn")${NC}"
}



validate_test_script() {
    local file="$1" size first
    [[ -f "$file" && ! -L "$file" ]] || return 1
    size=$(wc -c < "$file" 2>/dev/null | tr -d ' ') || return 1
    [[ "$size" =~ ^[0-9]+$ ]] && # D-3: Align with update-mirrors.yml (2MB max).
    (( size >= 1000 && size <= 2000000 )) || return 1
    IFS= read -r first < "$file" || return 1
    [[ "$first" =~ ^#!.*(bash|env[[:space:]]+bash)([[:space:]]|$) ]] || return 1
    if head -n 25 "$file" | grep -Eiq '<!doctype[[:space:]]+html|<html'; then return 1; fi
    bash -n "$file" >/dev/null 2>&1 || return 1
}

run_mirrored_test_script() {
    local label="$1" upstream_url="$2" asset="$3" selected='' source='' expected='' sha='' answer work run_prompt
    shift 3
    work=$(abox_mktemp_exec_dir A-Box-test-tool) || return 1
    chmod 700 "$work" || { rm -rf -- "$work"; return 1; }
    local upstream="$work/upstream.sh" mirror="$work/mirror.sh" sums="$work/SHA256SUMS" manifest="$work/manifest.txt"
    # Policy: latest-first (user directive). The upstream script is
    # structurally validated (validate_test_script); on any failure the
    # pinned, signature-verified mirror copy is the fallback.
    if curl -fLsS --proto =https --proto-redir =https --retry 1 --connect-timeout 10 --max-time 180 "$upstream_url" -o "$upstream" && validate_test_script "$upstream"; then
        selected="$upstream"
        source="$upstream_url (LIVE latest)"
    fi
    if [[ -z "$selected" ]]; then
        rm -f -- "$upstream"
        case "${ABOX_LANG:-zh}" in
            en) msg "${YELLOW}[!] Upstream latest unavailable or failed validation; falling back to the pinned A-Box verified mirror.${NC}" ;;
            ru) msg "${YELLOW}[!] Актуальная версия upstream недоступна или не прошла проверку; переход к закреплённому проверенному зеркалу A-Box.${NC}" ;;
            fa) msg "${YELLOW}[!] آخرین نسخه upstream در دسترس نیست یا تأیید نشد؛ بازگشت به آینه تأییدشده و سنجاق‌شده A-Box.${NC}" ;;
            zh-tw) msg "${YELLOW}[!] 上游最新版不可用或校驗未通過，回退到 A-Box 釘版校驗鏡像。${NC}" ;;
            ja) msg "${YELLOW}[!] upstream の最新版が利用できないか検証に失敗しました。固定された A-Box 検証済みミラーにフォールバックします。${NC}" ;;
            *) msg "${YELLOW}[!] 上游最新版不可用或校验未通过，回退到 A-Box 钉版校验镜像。${NC}" ;;
        esac
        local sums_dl_ok=0 sig_dl_ok=0
        if curl -fLsS --proto =https --proto-redir =https --connect-timeout 10 --max-time 45 \
            "https://github.com/alariclin/A-Box/releases/download/$ABOX_TEST_MIRROR_RELEASE/SHA256SUMS" -o "$sums"; then
            sums_dl_ok=1
        fi
        if curl -fLsS --proto =https --proto-redir =https --connect-timeout 10 --max-time 45 \
            "https://github.com/alariclin/A-Box/releases/download/$ABOX_TEST_MIRROR_RELEASE/SHA256SUMS.sig" -o "$sums.sig" 2>/dev/null; then
            sig_dl_ok=1
        fi
        # P3-02: fail-closed - use verify_ed25519_detached directly (not the
        # degradable gate). Missing .sig or failed verification blocks execution.
        if (( sums_dl_ok == 1 )); then
            if (( sig_dl_ok == 0 )) || ! verify_ed25519_detached "$sums" "$sums.sig" >/dev/null 2>&1; then
                rm -f -- "$sums" "$sums.sig"
                sums_dl_ok=0
            fi
        fi
        if (( sums_dl_ok == 1 )) && curl -fLsS --proto =https --proto-redir =https --connect-timeout 10 --max-time 45 \
            "https://github.com/alariclin/A-Box/releases/download/$ABOX_TEST_MIRROR_RELEASE/test-tools-manifest.txt" -o "$manifest" &&
           curl -fLsS --proto =https --proto-redir =https --connect-timeout 10 --max-time 180 \
            "https://github.com/alariclin/A-Box/releases/download/$ABOX_TEST_MIRROR_RELEASE/$asset" -o "$mirror"; then
            # Verify manifest digest (manifest is covered by SHA256SUMS signature)
            local manifest_expected manifest_sha
            manifest_expected=$(awk -v f="test-tools-manifest.txt" '$2==f || $2==("*" f) {print $1; exit}' "$sums")
            manifest_sha=$(sha256sum "$manifest" 2>/dev/null | awk '{print $1}')
            if [[ ! "$manifest_expected" =~ ^[A-Fa-f0-9]{64}$ || "${manifest_sha,,}" != "${manifest_expected,,}" ]]; then
                # Manifest digest mismatch - do not trust manifest content
                rm -f -- "$manifest"
            fi
            expected=$(awk -v f="$asset" '$2==f || $2==("*" f) {print $1; exit}' "$sums")
            sha=$(sha256sum "$mirror" | awk '{print $1}')
            if [[ "$expected" =~ ^[A-Fa-f0-9]{64}$ && "${sha,,}" == "${expected,,}" ]] && validate_test_script "$mirror"; then
                selected="$mirror"
                source="A-Box Release $ABOX_TEST_MIRROR_RELEASE"
            fi
        fi
        fi
    if [[ -z "$selected" ]]; then
        rm -rf -- "$work"
case "${ABOX_LANG:-zh}" in
                en) msg "${RED}Upstream and A-Box recovery sources are unavailable; the script was not run.${NC}" ;;
                ru) msg "${RED}Основной и резервный источники недоступны; скрипт не запускался.${NC}" ;;
                fa) msg "${RED}منبع اصلی و پشتیبان در دسترس نیستند؛ اسکریپت اجرا نشد.${NC}" ;;
                zh-tw) msg "${RED}上游與 A-Box 災備源均不可用；未執行指令碼。${NC}" ;;
                ja)
                    msg "${RED}upstream と A-Box のリカバリーソースを利用できません。スクリプトは実行されませんでした。${NC}" ;;
                *) msg "${RED}上游与 A-Box 灾备源均不可用；未执行脚本。${NC}" ;;
            esac
        return 1
    fi
    sha=$(sha256sum "$selected" | awk '{print $1}')
    case "${ABOX_LANG:-zh}" in
        en) msg "${CYAN}Test tool: $label${NC}"; msg "${CYAN}Source: $source${NC}"; msg "${CYAN}SHA256: $sha${NC}"; run_prompt='Execute this third-party test script? It may contact external endpoints and generate network traffic. [y/n] (Enter = No): ' ;;
        ru) msg "${CYAN}Тест: $label${NC}"; msg "${CYAN}Источник: $source${NC}"; msg "${CYAN}SHA256: $sha${NC}"; run_prompt='Запустить сторонний тестовый скрипт? Он может обращаться к внешним узлам и создавать сетевой трафик. [y/n] (Enter = No): ' ;;
        fa) msg "${CYAN}ابزار آزمون: $label${NC}"; msg "${CYAN}منبع: $source${NC}"; msg "${CYAN}SHA256: $sha${NC}"; run_prompt='اسکریپت آزمون شخص ثالث اجرا شود؟ ممکن است به مقصدهای بیرونی متصل شود و ترافیک ایجاد کند. [y/n] (Enter = No): ' ;;
        zh-tw) msg "${CYAN}測試工具: $label${NC}"; msg "${CYAN}來源: $source${NC}"; msg "${CYAN}SHA256: $sha${NC}"; run_prompt='即將執行第三方測試指令碼。它可能訪問外部檢測端點併產生網路流量；確認執行？[y/n] (Enter = No): ' ;;
        ja)
            msg "${CYAN}テストツール: $label${NC}"; msg "${CYAN}ソース: $source${NC}"; msg "${CYAN}SHA256: $sha${NC}"; run_prompt='このサードパーティー製テストスクリプトを実行しますか？外部エンドポイントに接続し、ネットワークトラフィックを発生させる可能性があります。[y/n] (Enter = No): ' ;;
        *) msg "${CYAN}测试工具: $label${NC}"; msg "${CYAN}来源: $source${NC}"; msg "${CYAN}SHA256: $sha${NC}"; run_prompt='即将执行第三方测试脚本。它可能访问外部检测端点并产生网络流量；确认执行？[y/n] (Enter = No): ' ;;
    esac
    if [[ "$selected" == "$mirror" ]]; then cat "$manifest" 2>/dev/null | head -12; fi
    # W4-tb2: bench.sh downloads speedtest-cli with wget (upstream lines
    # 333/334); on a host without wget it fails mid-benchmark with no
    # speedtest results. Refuse upfront with the missing command named
    # instead of asking the user to confirm a run that cannot succeed.
    # Scoped to bench.sh only: other mirrored scripts have their own
    # dependencies (tb3 owns whiptail for Check.Place.sh).
    if [[ "$asset" == 'bench.sh' ]] && ! command -v wget >/dev/null 2>&1; then
        rm -rf -- "$work"
        msg "${RED}$(tprintf ec_missing 'wget (bench.sh)')${NC}"
        case "${ABOX_LANG:-zh}" in
            en) msg "${RED}bench.sh needs wget to download speedtest-cli. Install wget and retry.${NC}" ;;
            ru) msg "${RED}bench.sh нужен wget для загрузки speedtest-cli. Установите wget и повторите попытку.${NC}" ;;
            fa) msg "${RED}bench.sh برای دانلود speedtest-cli به wget نیاز دارد. wget را نصب کنید و دوباره تلاش کنید.${NC}" ;;
            zh-tw) msg "${RED}bench.sh 需要 wget 才能下載 speedtest-cli。請安裝 wget 後重試。${NC}" ;;
            ja) msg "${RED}bench.sh は speedtest-cli のダウンロードに wget が必要です。wget をインストールして再試行してください。${NC}" ;;
            *) msg "${RED}bench.sh 需要 wget 才能下载 speedtest-cli。请安装 wget 后重试。${NC}" ;;
        esac
        return 1
    fi
    # W4-tb3b: Check.Place.sh needs whiptail for its interactive menu; on a
    # host without whiptail the upstream script stalls at an interactive apt
    # prompt (W4-tb3 note) instead of running. Refuse upfront with the
    # missing command named instead of asking the user to confirm a run
    # that cannot succeed. Scoped to Check.Place.sh only: other mirrored
    # scripts have their own dependencies (tb2 owns wget for bench.sh).
    if [[ "$asset" == 'Check.Place.sh' ]] && ! command -v whiptail >/dev/null 2>&1; then
        rm -rf -- "$work"
        msg "${RED}$(tprintf ec_missing 'whiptail (Check.Place.sh)')${NC}"
        case "${ABOX_LANG:-zh}" in
            en) msg "${RED}Check.Place.sh needs whiptail to show its interactive menu. Install whiptail and retry.${NC}" ;;
            ru) msg "${RED}Check.Place.sh нужен whiptail для отображения интерактивного меню. Установите whiptail и повторите попытку.${NC}" ;;
            fa) msg "${RED}Check.Place.sh برای نمایش منوی تعاملی به whiptail نیاز دارد. whiptail را نصب کنید و دوباره تلاش کنید.${NC}" ;;
            zh-tw) msg "${RED}Check.Place.sh 需要 whiptail 才能顯示互動式選單。請安裝 whiptail 後重試。${NC}" ;;
            ja) msg "${RED}Check.Place.sh は対話式メニューの表示に whiptail が必要です。whiptail をインストールして再試行してください。${NC}" ;;
            *) msg "${RED}Check.Place.sh 需要 whiptail 才能显示交互式菜单。请安装 whiptail 后重试。${NC}" ;;
        esac
        return 1
    fi
    if ! confirm_yes_no "$run_prompt"; then
        rm -rf -- "$work"
        return 130
    fi
    chmod 600 "$selected"
    env -i PATH="$PATH" HOME="${HOME:-/root}" LANG="${LANG:-C.UTF-8}" TERM="$(_abox_child_term)" bash "$selected" "$@"
    local rc=$?
    rm -rf -- "$work"
    return "$rc"
}

wallos_state_value() {
    local key="$1" val
    [[ -f "$WALLOS_DIR/.abox-state" && ! -L "$WALLOS_DIR/.abox-state" ]] || return 1
    val=$(awk -F= -v k="$key" '$1==k {sub(/^[^=]*=/, ""); print; exit}' "$WALLOS_DIR/.abox-state")
    # D-06: awk exits 0 even when the key is missing (empty output), which
    # defeated every `|| printf fallback` caller. Return 1 on empty instead.
    [[ -n "$val" ]] || return 1
    printf '%s\n' "$val"
}

