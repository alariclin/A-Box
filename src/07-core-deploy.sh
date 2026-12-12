# ABOX-MODULE-BEGIN 07-core-deploy core deploy, deployment transactions
#   Source: install.sh lines 27914-32420 @ baseline 800a419bab03e7448533eb99072b3f07c8abba18
#   NOTE: this header is stripped by build.sh; it is NOT part of install.sh.
# ABOX-MODULE-END
# C2 (fix2c): single canonical top-level is_systemd + xray_owned.
# WARNING: copies of these one-liners also exist inside the
# socket_probe.sh (EOF_PROBE) and geo_update.sh (EOF_GEO) heredocs --
# those are different programs' copies. Never "deduplicate" them away:
# fix2 deleted the only real definitions (HEAD 25640 + XL 41920/41921)
# and kept only heredoc copies; the self-test caught it.
is_systemd() { [[ "${INIT_SYS_EXPECTED:-${INIT_SYS:-}}" == systemd ]]; }
xray_owned() { local u; if is_systemd; then u=/etc/systemd/system/xray.service; else u=/etc/init.d/xray; fi; [[ -f "$u" && ! -L "$u" ]] && grep -Fxq '# Managed by A-Box' "$u"; }

# R27a-L01: SS whitelist firewall transaction, extracted from
# pre_install_setup (which only does interactive input and protocol
# setup). Failure semantics are unchanged: every failure rolls the
# snapshot back and dies with the same message as before; the helper
# is only ever called from pre_install_setup, so die() there exits
# the setup exactly as the inline code did. $1 = whitelist string.
_apply_ss_whitelist_txn() {
    local -a ss_whitelist_ips=()
    local ip proto check_rc
    if [[ "$(firewall_backend)" != 'iptables' ]]; then
        die "$(tr_msg pi_ss_backend)"
    fi
    ss_whitelist_ipv6_precheck || die "$(tr_msg pi_ss_v6_fw)"
    _ss_wl_snapshot_rules || die "$(tr_msg pi_ss_snapshot)"
    # O3-01 (audit-20261201): this function mutates LIVE firewall rules
    # (removes the open SS ACCEPT rules, adds per-IP ACCEPT + DROP
    # rules, persisted by save_firewall_rules in pre_install_setup)
    # inside an active deployment transaction, so it must mark the
    # transaction mutated BEFORE the first live change. Without the
    # mark a signal abort in the window before the first mark
    # (install_binary_atomically, after fetch) takes the unmutated
    # no-op rollback and the DROP rules survive, blocking the
    # still-running old SS service. Direct assignment (N-2 rule),
    # never behind a redirection.
    ABOX_DEPLOY_TX_MUTATED=1
    remove_ss_open_accept_rules || { _ss_wl_rollback_to_snapshot; die "$(tr_msg pi_ss_old_accept)"; }
    read -r -a ss_whitelist_ips <<< "$1"
    for ip in "${ss_whitelist_ips[@]}"; do
        for proto in tcp udp; do
            if [[ "$ip" == *:* ]]; then
                if ! host_has_usable_ipv6 || ! command -v ip6tables >/dev/null 2>&1 || ! _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1; then
                    _ss_wl_rollback_to_snapshot; die "$(tprintf pi_ss_v6_dropped "$ip" "$proto")"
                fi
                if host_has_usable_ipv6 && command -v ip6tables >/dev/null 2>&1 && _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1; then
                    if iptables_rule_check "$IPT6" INPUT -p "$proto" --dport "$SS_PORT" -s "$ip" -m comment --comment "A-Box-${SS_PORT}-${proto}-WL6" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
                    case "$check_rc" in
                        0) ;;
                        1) _iptables_do "$IPT6" -I INPUT 1 -p "$proto" --dport "$SS_PORT" -s "$ip" -m comment --comment "A-Box-${SS_PORT}-${proto}-WL6" -j ACCEPT >/dev/null 2>&1 || { _ss_wl_rollback_to_snapshot; die "$(tprintf pi_ss_wl6_fail "$ip" "$proto")"; } ;;
                        *) { _ss_wl_rollback_to_snapshot; die "$(tr_msg pi_ss_fw_check)"; } ;;
                    esac
                fi
            else
                if iptables_rule_check "$IPT" INPUT -p "$proto" --dport "$SS_PORT" -s "$ip" -m comment --comment "A-Box-${SS_PORT}-${proto}-WL" -j ACCEPT; then check_rc=0; else check_rc=$?; fi
                case "$check_rc" in
                    0) ;;
                    1) _iptables_do "$IPT" -I INPUT 1 -p "$proto" --dport "$SS_PORT" -s "$ip" -m comment --comment "A-Box-${SS_PORT}-${proto}-WL" -j ACCEPT >/dev/null 2>&1 || { _ss_wl_rollback_to_snapshot; die "$(tprintf pi_ss_wl4_fail "$ip" "$proto")"; } ;;
                    *) { _ss_wl_rollback_to_snapshot; die "$(tr_msg pi_ss_fw_check)"; } ;;
                esac
            fi
        done
    done
    for proto in tcp udp; do
        if iptables_rule_check "$IPT" INPUT -p "$proto" --dport "$SS_PORT" -m comment --comment "A-Box-${SS_PORT}-${proto}-DROP" -j DROP; then check_rc=0; else check_rc=$?; fi
        case "$check_rc" in
            0) ;;
            1) _iptables_do "$IPT" -I INPUT 1 -p "$proto" --dport "$SS_PORT" -m comment --comment "A-Box-${SS_PORT}-${proto}-DROP" -j DROP >/dev/null 2>&1 || { _ss_wl_rollback_to_snapshot; die "$(tprintf pi_ss_drop4_fail "$proto")"; } ;;
            *) { _ss_wl_rollback_to_snapshot; die "$(tr_msg pi_ss_fw_check)"; } ;;
        esac
        if host_has_usable_ipv6 && command -v ip6tables >/dev/null 2>&1 && _iptables_q "$IPT6" -S INPUT >/dev/null 2>&1; then
            if iptables_rule_check "$IPT6" INPUT -p "$proto" --dport "$SS_PORT" -m comment --comment "A-Box-${SS_PORT}-${proto}-DROP6" -j DROP; then check_rc=0; else check_rc=$?; fi
            case "$check_rc" in
                0) ;;
                1) _iptables_do "$IPT6" -I INPUT 1 -p "$proto" --dport "$SS_PORT" -m comment --comment "A-Box-${SS_PORT}-${proto}-DROP6" -j DROP >/dev/null 2>&1 || { if _ss_wl_rollback_to_snapshot; then die "$(tprintf pi_ss_drop6_fail_rb "$proto")"; else die "$(tprintf pi_ss_drop6_fail_norb "$proto")"; fi; } ;;
                *) { _ss_wl_rollback_to_snapshot; die "$(tr_msg pi_ss_fw_check)"; } ;;
            esac
        fi
    done
    enforce_ss_whitelist_order "$SS_PORT" || { _ss_wl_rollback_to_snapshot; die "$(tr_msg pi_ss_order)"; }
}

# D-6 (fix-menu-port-20261128): any rebuild defaults each wizard port to
# its LIVE value. Reads only the deploying core's own live config: xray
# JSON inbounds by protocol first, tag/flow second (a vless inbound is
# XHTTP when its tag carries xhttp or its stream network is xhttp, VLESS
# otherwise unless its tag is an -enc leg; shadowsocks is SS whatever
# its tag says), sing-box JSON inbounds by type first (a vless inbound
# is VLESS only on vision evidence -- a vision flow in its users or a
# vision tag -- plus shadowsocks/hysteria2 by type), and the top-level
# hysteria YAML listen line for the Hy2 leg (xray ALL runs Hy2 as the
# hysteria service; a hop range is not a single port, so it never maps
# to HY2_BASE_PORT; quoted keys -- "listen": / 'listen': -- count).
# A live value is used only when it is a valid, non-reserved port and
# the mapping is unambiguous (exactly one distinct port per protocol).
# Anything else falls through to the recorded .env value, then to the
# stock default, with an explicit warning whenever live evidence for a
# port was present but rejected (invalid / reserved / ambiguous / hop
# range). Never dies and never calls die(): every failure leaves that
# ABOX_LIVE_* var unset and returns 0. Sets ABOX_LIVE_* (exported) and
# recomputes ABOX_REBUILD_* from the current .env wherever live gave
# nothing (the callers' conversion / orphan values come from the same
# .env, so recomputing them is identical, and no stale value can leak
# into a later menu choice); when ABOX_ENV is unset there is no
# recorded deployment to carry, so every ABOX_REBUILD_* is cleared
# instead of surviving from an earlier wizard in the same process.
# Called from pre_install_setup before the DEF lines, with the target
# mode ($2); the DEF lines prefer LIVE over REBUILD over stock. The
# kept report lists only the ports the target mode actually deploys
# (an ALL rebuild never lists XHTTP: menu 5 is a 3-in-1, XHTTP is a
# standalone-only mode). Retained ports are claimed first (live, then
# .env); the fallback is always the fixed stock default, never an
# auto-picked free port -- a stock default that collides with a retained
# port is caught by the whole-group check_selected_ports_free, which
# dies explicitly instead of silently moving a service.
# Q1-5 (finaldef-q1-20261130): a config file is trusted as live
# evidence unless its service is verifiably stopped. A stopped
# service's file is a leftover from an older deployment and must not
# outrank the recorded .env (the deployment identity): its ports are
# skipped here, so the .env fill below supplies them. An unqueryable
# service state is NOT "stopped" (same doctrine as
# service_report_state): unknown is trusted by policy, not "verifiably
# running", and the historical live-carry is kept instead of silently
# demoting live evidence. The trust check is inline (not a helper) so
# the loader stays self-contained for fixtures that extract this
# function alone.
_rebuild_load_live_port_defaults() {
    local core="${1:-}" _mode="${2:-}" _cfg='' _jq_cfg='' _jq_prog='' _ports='' _kept='' _svc='' _stopped_joined='' _st=''
    local _class='' _distinct='' _want='' _n=0 _env_vals='' _env_v='' _env_x='' _env_h='' _env_s=''
    local _cv='' _cp='' _hy2_line='' _hy2_val='' _hy2_q='' _b='' _eff='' _hy2_key_re=''
    local _trust_json=1 _trust_hy2=1 _keep_it=0
    local -a _live_vless=() _live_xhttp=() _live_hy2=() _live_ss=() _bad=() _bad_u=() _stopped=()
    unset ABOX_LIVE_VLESS_PORT ABOX_LIVE_XHTTP_PORT ABOX_LIVE_HY2_BASE_PORT ABOX_LIVE_SS_PORT
    # --- live JSON configs (xray / sing-box) ---
    case "$core" in
        xray|singbox)
            if [[ "$core" == 'xray' ]]; then _cfg=$(users_cfg_of xray 2>/dev/null || true); _svc='xray'; else _cfg=$(users_cfg_of sing-box 2>/dev/null || true); _svc='sing-box'; fi
            if declare -F service_active_state_value >/dev/null 2>&1; then
                _st=$(service_active_state_value "$_svc" 2>/dev/null) || _st='unknown'
                [[ "$_st" == '0' ]] && _trust_json=0
            fi
            if (( _trust_json == 0 )); then
                [[ -n "$_cfg" && -f "$_cfg" && ! -L "$_cfg" ]] && _stopped+=("$_svc")
            elif [[ -n "$_cfg" && -f "$_cfg" && ! -L "$_cfg" ]] && command -v jq >/dev/null 2>&1; then
                _jq_cfg=$(mktemp /tmp/A-Box-d6-live.XXXXXX 2>/dev/null || true)
                if [[ -n "$_jq_cfg" ]] && jsonc_strip_comments "$_cfg" > "$_jq_cfg" 2>/dev/null; then
                    if [[ "$core" == 'xray' ]]; then
                        # Q1-3: protocol first. The old tag-first order
                        # ran test("vision") before the protocol check,
                        # so an SS inbound tagged "provisioning"
                        # (pro-VISION-ing) read as VLESS 16443, and the
                        # final .protocol == "vless" catch-all pulled a
                        # "vless-enc" leg into VLESS -- together they
                        # made Vision ambiguous/lost. An -enc leg is a
                        # second Vision leg, never the primary Vision
                        # port, so it yields no VLESS evidence; a plain
                        # vless (untagged tcp, no enc tag) still maps
                        # to VLESS, as before.
                        # G4-09 (arb-B): the enc test MUST run before
                        # the xhttp test. An "xhttp-enc" tag matches
                        # the xhttp pattern too (xhttp- followed by
                        # "-"), so testing xhttp first filed the ENC
                        # leg under XHTTP: with both legs live the
                        # XHTTP evidence went ambiguous (two values)
                        # and the main port was lost; with only the
                        # ENC leg live its port was claimed as the
                        # main XHTTP port. Enc-first, an -enc leg
                        # yields no evidence of any class.
                        _jq_prog='.inbounds[]? | if .protocol == "vless" then (if ((.tag // "") | test("(^|[-_])enc([-_]|$)")) then empty elif (.tag // "") == "xhttp-cdn" then empty elif ((.tag // "") | test("(^|[-_])xhttp([-_]|$)")) or ((.streamSettings.network // "") == "xhttp") then "XHTTP \(.port // empty)" else "VLESS \(.port // empty)" end) elif .protocol == "shadowsocks" then "SS \(.port // empty)" else empty end'
                    else
                        # Q1-4: protocol + flow first, tag auxiliary.
                        # The old test required "vision" in the tag, so
                        # a VLESS vision-flow inbound tagged "edge"
                        # yielded no VLESS evidence at all. A plain
                        # vless with no vision flow and no vision tag
                        # still yields nothing (it is not a Vision
                        # inbound); the bounded tag test keeps
                        # "provisioning"-style substrings out.
                        _jq_prog='.inbounds[]? | if .type == "vless" then (if (((.users // []) | map(.flow == "xtls-rprx-vision") | any) or ((.tag // "") | test("(^|[-_])vision([-_]|$)"))) then "VLESS \(.listen_port // empty)" else empty end) elif .type == "shadowsocks" then "SS \(.listen_port // empty)" elif .type == "hysteria2" then "HY2 \(.listen_port // empty)" else empty end'
                    fi
                    _ports=$(jq -r "$_jq_prog" "$_jq_cfg" 2>/dev/null || true)
                    while read -r _cv _cp; do
                        [[ -n "$_cv" && -n "$_cp" ]] || continue
                        case "$_cv" in
                            VLESS) _live_vless+=("$_cp") ;;
                            XHTTP) _live_xhttp+=("$_cp") ;;
                            HY2) _live_hy2+=("$_cp") ;;
                            SS) _live_ss+=("$_cp") ;;
                        esac
                    done <<< "$_ports"
                fi
                rm -f -- "$_jq_cfg" 2>/dev/null || true
            fi
            ;;
    esac
    # --- live hysteria YAML listen (Hy2 leg; top-level line, single port only) ---
    if [[ "$core" == 'xray' || "$core" == 'hysteria' ]]; then
        _cfg=$(users_cfg_of hy2 2>/dev/null || true)
        if declare -F service_active_state_value >/dev/null 2>&1; then
            _st=$(service_active_state_value hysteria 2>/dev/null) || _st='unknown'
            [[ "$_st" == '0' ]] && _trust_hy2=0
        fi
        if (( _trust_hy2 == 0 )); then
            [[ -n "$_cfg" && -f "$_cfg" && ! -L "$_cfg" ]] && _stopped+=('hysteria')
        elif [[ -n "$_cfg" && -f "$_cfg" && ! -L "$_cfg" ]]; then
            while IFS= read -r _hy2_line || [[ -n "$_hy2_line" ]]; do
                # Q1-6: a quoted YAML key ("listen": / 'listen':) is
                # the same top-level key; the old ^listen: match lost
                # the port silently. A space before the colon is
                # allowed too; an indented (nested) listen still does
                # not count, and mismatched quotes (listen":) do not
                # count either: exactly listen, "listen" or 'listen'.
                # (The pattern lives in a variable: a bare ["'] inside
                # [[ =~ ]] would unbalance the quotes.)
                _hy2_key_re="^(listen|\"listen\"|'listen')[[:space:]]*:"
                [[ "$_hy2_line" =~ $_hy2_key_re ]] || continue
                _hy2_val="${_hy2_line#*:}"
                _hy2_val="${_hy2_val#"${_hy2_val%%[![:space:]]*}"}"
                _hy2_q="${_hy2_val:0:1}"
                if [[ "$_hy2_q" == '"' || "$_hy2_q" == "'" ]]; then
                    _hy2_val="${_hy2_val:1}"
                    _hy2_val="${_hy2_val%%"$_hy2_q"*}"
                else
                    _hy2_val="${_hy2_val%%#*}"
                    _hy2_val="${_hy2_val%"${_hy2_val##*[![:space:]]}"}"
                fi
                if [[ "$_hy2_val" =~ ^([^:]*|\[[^]]+\]):([0-9]+)$ ]]; then
                    _live_hy2+=("${BASH_REMATCH[2]}")
                elif [[ "$_hy2_val" =~ ^([^:]*|\[[^]]+\]):([0-9]+)-([0-9]+)$ ]]; then
                    # Hop range: the listen spec is a range, not the base
                    # port -- record rejected evidence so the fallback
                    # warns instead of silently taking the stock default.
                    _bad+=("HY2")
                fi
            done < "$_cfg" 2>/dev/null || true
        fi
    fi
    # --- resolve each class: live (valid + unambiguous) wins ---
    for _class in VLESS XHTTP HY2 SS; do
        case "$_class" in
            VLESS) _distinct=$(printf '%s\n' "${_live_vless[@]}" 2>/dev/null | awk 'NF && !seen[$0]++' | tr '\n' ' ') ;;
            XHTTP) _distinct=$(printf '%s\n' "${_live_xhttp[@]}" 2>/dev/null | awk 'NF && !seen[$0]++' | tr '\n' ' ') ;;
            HY2) _distinct=$(printf '%s\n' "${_live_hy2[@]}" 2>/dev/null | awk 'NF && !seen[$0]++' | tr '\n' ' ') ;;
            SS) _distinct=$(printf '%s\n' "${_live_ss[@]}" 2>/dev/null | awk 'NF && !seen[$0]++' | tr '\n' ' ') ;;
        esac
        _n=$(printf '%s' "$_distinct" | wc -w)
        if (( _n == 1 )); then
            _want="${_distinct// /}"
            if valid_port "$_want" && ! is_reserved_port "$_want"; then
                case "$_class" in
                    VLESS) ABOX_LIVE_VLESS_PORT="$_want" ;;
                    XHTTP) ABOX_LIVE_XHTTP_PORT="$_want" ;;
                    HY2) ABOX_LIVE_HY2_BASE_PORT="$_want" ;;
                    SS) ABOX_LIVE_SS_PORT="$_want" ;;
                esac
                # Q1-7: report only the ports the target mode deploys.
                # An empty mode (direct call, no target known) behaves
                # like ALL without XHTTP: XHTTP is a standalone-only
                # mode and always passes its mode explicitly, so an
                # unknown target never claims an XHTTP port.
                _keep_it=0
                case "$_class" in
                    VLESS) [[ -z "$_mode" || "$_mode" == *VISION* || "$_mode" == *ALL* || "$_mode" == 'VLESS_SS' ]] && _keep_it=1 ;;
                    XHTTP) [[ "$_mode" == *XHTTP* ]] && _keep_it=1 ;;
                    HY2) [[ -z "$_mode" || "$_mode" == *HY2* || "$_mode" == *ALL* ]] && _keep_it=1 ;;
                    SS) [[ -z "$_mode" || "$_mode" == *SS* || "$_mode" == *ALL* || "$_mode" == 'VLESS_SS' ]] && _keep_it=1 ;;
                esac
                (( _keep_it == 1 )) && _kept+="${_kept:+, }${_class} ${_want}"
            else
                _bad+=("$_class")
            fi
        elif (( _n > 1 )); then
            _bad+=("$_class")
        fi
    done
    # --- .env fallback: recomputed from the current .env on every call
    # (never only-when-unset: deploy_official_hy2 never clears
    # ABOX_REBUILD_*, so an only-when-unset fill would let a stale value
    # shadow a newer .env in a later menu choice of the same process).
    # Only where live gave nothing; the callers' conversion / orphan
    # values come from the same .env, so recomputing them is identical.
    if [[ -n "${ABOX_ENV:-}" ]]; then
        _env_vals=$(load_abox_env "$ABOX_ENV" >/dev/null 2>&1; printf '%s|%s|%s|%s' "${VLESS_PORT:-}" "${XHTTP_PORT:-}" "${HY2_BASE_PORT:-}" "${SS_PORT:-}")
        IFS='|' read -r _env_v _env_x _env_h _env_s <<< "$_env_vals"
        if [[ -z "${ABOX_LIVE_VLESS_PORT:-}" ]]; then if valid_port "${_env_v:-}" && ! is_reserved_port "$_env_v"; then ABOX_REBUILD_VLESS_PORT="$_env_v"; else unset ABOX_REBUILD_VLESS_PORT; fi; fi
        if [[ -z "${ABOX_LIVE_XHTTP_PORT:-}" ]]; then if valid_port "${_env_x:-}" && ! is_reserved_port "$_env_x"; then ABOX_REBUILD_XHTTP_PORT="$_env_x"; else unset ABOX_REBUILD_XHTTP_PORT; fi; fi
        if [[ -z "${ABOX_LIVE_HY2_BASE_PORT:-}" ]]; then if valid_port "${_env_h:-}" && ! is_reserved_port "$_env_h"; then ABOX_REBUILD_HY2_BASE_PORT="$_env_h"; else unset ABOX_REBUILD_HY2_BASE_PORT; fi; fi
        if [[ -z "${ABOX_LIVE_SS_PORT:-}" ]]; then if valid_port "${_env_s:-}" && ! is_reserved_port "$_env_s"; then ABOX_REBUILD_SS_PORT="$_env_s"; else unset ABOX_REBUILD_SS_PORT; fi; fi
    else
        # Q1-8: ABOX_ENV unset means there is no recorded deployment
        # to carry. Clear every ABOX_REBUILD_* instead of letting a
        # value from an earlier wizard in the same process survive
        # into this call (the old code only recomputed inside the
        # ABOX_ENV-non-empty branch above).
        unset ABOX_REBUILD_VLESS_PORT ABOX_REBUILD_XHTTP_PORT ABOX_REBUILD_HY2_BASE_PORT ABOX_REBUILD_SS_PORT
    fi
    export ABOX_LIVE_VLESS_PORT ABOX_LIVE_XHTTP_PORT ABOX_LIVE_HY2_BASE_PORT ABOX_LIVE_SS_PORT
    if [[ -n "$_kept" ]]; then msg "$(tprintf d6_live_kept "$_kept")"; fi
    # Q1-5: say so when a stopped service's config file was skipped so
    # the operator knows those ports came from .env, not live state.
    if (( ${#_stopped[@]} > 0 )); then
        _stopped_joined=$(printf '%s, ' "${_stopped[@]}")
        msg "$(tprintf d6_live_stopped "${_stopped_joined%, }")"
    fi
    if (( ${#_bad[@]} > 0 )); then
        for _b in "${_bad[@]}"; do
            case " ${_bad_u[*]} " in *" $_b "*) ;; *) _bad_u+=("$_b") ;; esac
        done
        for _b in "${_bad_u[@]}"; do
            case "$_b" in
                VLESS) _eff="${ABOX_LIVE_VLESS_PORT:-${ABOX_REBUILD_VLESS_PORT:-443}}" ;;
                XHTTP) _eff="${ABOX_LIVE_XHTTP_PORT:-${ABOX_REBUILD_XHTTP_PORT:-2053}}" ;;
                HY2) _eff="${ABOX_LIVE_HY2_BASE_PORT:-${ABOX_REBUILD_HY2_BASE_PORT:-443}}" ;;
                SS) _eff="${ABOX_LIVE_SS_PORT:-${ABOX_REBUILD_SS_PORT:-8443}}" ;;
            esac
            msg "${YELLOW}$(tprintf d6_live_fallback "$_b" "$_eff")${NC}"
        done
    fi
    return 0
}
pre_install_setup() {
    local CORE_IN=$1 MODE_IN=$2
    reset_protocol_vars
    # D-6 (fix-menu-port-20261128): load live port defaults for any
    # rebuild before the DEF lines below; never fails the wizard.
    # Pass the target mode so the kept report (Q1-7) lists only the
    # ports this rebuild actually deploys.
    _rebuild_load_live_port_defaults "$CORE_IN" "$MODE_IN"
    local DEF_V_PORT=443 DEF_X_PORT=2053 DEF_H_PORT=443 DEF_S_PORT=8443
    # D-6: rebuild defaults prefer the LIVE port, then the recorded
    # .env value (ABOX_REBUILD_*), then the stock default. Each value
    # is validated (numeric port, not reserved) before it may replace
    # the stock default; an invalid value keeps the stock default, so
    # a bad live config or a bad old .env can never break the wizard.
    # ABOX_REBUILD_* are cleared by the caller right after
    # pre_install_setup returns; ABOX_LIVE_* are reassigned on every
    # call of the loader above, so no stale value can leak.
    if [[ -n "${ABOX_LIVE_VLESS_PORT:-}" ]] && valid_port "$ABOX_LIVE_VLESS_PORT" && ! is_reserved_port "$ABOX_LIVE_VLESS_PORT"; then DEF_V_PORT="$ABOX_LIVE_VLESS_PORT"; elif [[ -n "${ABOX_REBUILD_VLESS_PORT:-}" ]] && valid_port "$ABOX_REBUILD_VLESS_PORT" && ! is_reserved_port "$ABOX_REBUILD_VLESS_PORT"; then DEF_V_PORT="$ABOX_REBUILD_VLESS_PORT"; fi
    if [[ -n "${ABOX_LIVE_XHTTP_PORT:-}" ]] && valid_port "$ABOX_LIVE_XHTTP_PORT" && ! is_reserved_port "$ABOX_LIVE_XHTTP_PORT"; then DEF_X_PORT="$ABOX_LIVE_XHTTP_PORT"; elif [[ -n "${ABOX_REBUILD_XHTTP_PORT:-}" ]] && valid_port "$ABOX_REBUILD_XHTTP_PORT" && ! is_reserved_port "$ABOX_REBUILD_XHTTP_PORT"; then DEF_X_PORT="$ABOX_REBUILD_XHTTP_PORT"; fi
    if [[ -n "${ABOX_LIVE_HY2_BASE_PORT:-}" ]] && valid_port "$ABOX_LIVE_HY2_BASE_PORT" && ! is_reserved_port "$ABOX_LIVE_HY2_BASE_PORT"; then DEF_H_PORT="$ABOX_LIVE_HY2_BASE_PORT"; elif [[ -n "${ABOX_REBUILD_HY2_BASE_PORT:-}" ]] && valid_port "$ABOX_REBUILD_HY2_BASE_PORT" && ! is_reserved_port "$ABOX_REBUILD_HY2_BASE_PORT"; then DEF_H_PORT="$ABOX_REBUILD_HY2_BASE_PORT"; fi
    if [[ -n "${ABOX_LIVE_SS_PORT:-}" ]] && valid_port "$ABOX_LIVE_SS_PORT" && ! is_reserved_port "$ABOX_LIVE_SS_PORT"; then DEF_S_PORT="$ABOX_LIVE_SS_PORT"; elif [[ -n "${ABOX_REBUILD_SS_PORT:-}" ]] && valid_port "$ABOX_REBUILD_SS_PORT" && ! is_reserved_port "$ABOX_REBUILD_SS_PORT"; then DEF_S_PORT="$ABOX_REBUILD_SS_PORT"; fi
    local INPUT_H_DOMAIN INPUT_H_HOP INPUT_SS_WL INPUT_KA ip prompt proto holder check_rc
    local -a ss_whitelist_ips=()
    local HAS_VISION=false HAS_XHTTP=false HAS_HY2=false HAS_SS=false
    local L_VISION L_XHTTP L_HY2 L_SS L_GLOBAL
    L_VISION=$(proto_label 'VLESS-Vision')
    L_XHTTP=$(proto_label 'VLESS-XHTTP')
    L_HY2=$(proto_label 'HY2')
    L_SS=$(proto_label 'SS-2022')
    case "${ABOX_LANG:-zh}" in
        en) L_GLOBAL=$(proto_label 'Global') ;;
        ru) L_GLOBAL=$(proto_label 'Глобальный') ;;
        fa) L_GLOBAL=$(proto_label 'گلوبال') ;;
        ja)
            L_GLOBAL=$(proto_label 'グローバル') ;;
        zh-tw) L_GLOBAL=$(proto_label '全域性') ;;
        *) L_GLOBAL=$(proto_label '全局') ;;
    esac
    [[ "$MODE_IN" == *'VISION'* || "$MODE_IN" == *'ALL'* || "$MODE_IN" == 'VLESS_SS' ]] && HAS_VISION=true
    [[ "$CORE_IN" == 'xray' && "$MODE_IN" == *'XHTTP'* ]] && HAS_XHTTP=true
    [[ "$MODE_IN" == *'HY2'* || "$MODE_IN" == *'ALL'* ]] && HAS_HY2=true
    [[ "$MODE_IN" == *'SS'* || "$MODE_IN" == *'ALL'* || "$MODE_IN" == 'VLESS_SS' ]] && HAS_SS=true

    # Xray ALL: Vision TCP 443 + HY2 UDP 443 + SS-2022 TCP/UDP 8443.
    # XHTTP is deployed only by the standalone XHTTP entry (menu 18),
    # never as part of ALL (MENU-PORT: menu 5 is a 3-in-1).
    # sing-box ALL: Vision TCP 443 + HY2 UDP 443 + SS-2022 TCP/UDP 8443. XHTTP is intentionally excluded.

    INGRESS_IF=$(get_active_interface)
    [[ -z "$INGRESS_IF" ]] && die "$(tr_msg pi_no_iface)"
    # A-02: Validate interface name before interpolating into ExecStartPre (command injection).
    valid_interface_name "$INGRESS_IF" || die "$(tr_msg pi_bad_iface)"
    GLOBAL_PUBLIC_IP=$(refresh_public_ip)

    # Resolve one SNI per REALITY deployment. There is no built-in substitute
    # name: if no library candidate qualifies and no saved target reverifies,
    # the selector returns nonzero and interactive setup asks for a manually
    # entered SNI; the one-click path fails closed. An explicitly requested
    # SNI (ABOX_SNI_EXPLICIT) that fails verification stops the deploy
    # outright -- it is never silently replaced by another name.
    ABOX_AUTO_SNI_SELECTED=''
    ABOX_SNI_MANUAL=0
    ABOX_VISION_SNI_EXPLICIT=0
    ABOX_XHTTP_SNI_EXPLICIT=0
    if [[ "$HAS_VISION" == 'true' || "$HAS_XHTTP" == 'true' ]]; then
        ABOX_AUTO_SNI_SELECTED=$(sni_auto_select_default) || ABOX_AUTO_SNI_SELECTED=''
        # Explicit choice failed inside the selector (the selector already
        # explained why): stop here instead of falling through to the
        # interactive prompt, which would deploy a different name behind
        # the operator's back. The check compares output to input because
        # the selector runs in a command substitution (its globals do not
        # survive into this shell).
        if [[ -n "${ABOX_SNI_EXPLICIT:-}" && "$ABOX_AUTO_SNI_SELECTED" != "$ABOX_SNI_EXPLICIT" ]]; then
            return 1
        fi
        if valid_sni "$ABOX_AUTO_SNI_SELECTED"; then
            msg "$(tprintf pi_sni_ok "$ABOX_AUTO_SNI_SELECTED")"
        else
            ABOX_AUTO_SNI_SELECTED=''
            msg "${YELLOW}$(tr_msg pi_sni_none)${NC}"
        fi
    fi

    # U1 one-click / quick path: Vision-only defaults, reuse remaining setup (ports/firewall).
    if [[ "${ABOX_QUICK_DEPLOY:-0}" == '1' && "$HAS_VISION" == 'true' && "$HAS_XHTTP" != 'true' && "$HAS_HY2" != 'true' && "$HAS_SS" != 'true' ]]; then
        VLESS_PORT="$DEF_V_PORT"
        if ! valid_sni "$ABOX_AUTO_SNI_SELECTED"; then
            # W2-FAIL-2 (matrix4-C): no verified auto-select candidate.
            # ABOX_QUICK_DEPLOY cannot tell interactive from unattended
            # (the R menu itself sets it), so the discriminator is the
            # TTY test, the codebase's established idiom ([[ -t 0 ]]).
            # Interactive: one manual retry through prompt_reality_sni,
            # the same live validation as the wizard (format + DNS
            # resolvability gate + TLS/SAN tier probe; tier R/D/N
            # warn-and-confirm). Cancel/EOF makes prompt_reality_sni
            # return 1, and this function returns 1 (never die) so
            # deploy_xray/deploy_singbox rolls the transaction back and
            # the menu loop redraws. Unattended: keep the fail-closed
            # die() -- nonzero exit, never prompts.
            if [[ -t 0 ]]; then
                ABOX_AUTO_SNI_SELECTED=$(prompt_reality_sni "$L_VISION" "$DEF_V_PORT") || return 1
                # FAIL-1: manually entered SNI is explicit -- a failed
                # Reality verification must report, never auto-swap it.
                ABOX_SNI_MANUAL=1
                ABOX_VISION_SNI_EXPLICIT=1
            else
                die "$(tr_msg pi_oneclick_sni_fail)"
            fi
        fi
        VISION_SNI="$ABOX_AUTO_SNI_SELECTED"
        VLESS_SNI="$VISION_SNI"
        ENABLE_KEEPALIVE='false'
        msg "${GREEN}$(tprintf pi_oneclick_defaults "$VLESS_PORT" "$VISION_SNI")${NC}"
        check_selected_ports_free
        allowPort "$VLESS_PORT" tcp
        # CONF-18: mirror the normal branch's ENC allow. Quick deploy
        # builds vision-enc when ENC is on (deploy_xray picked the
        # port before pre_install_setup), so its port must be opened
        # here too; sing-box quick never builds an ENC inbound.
        if [[ "${VLESS_ENC:-0}" == '1' && "$CORE_IN" == 'xray' && -n "${VLESS_ENC_PORT:-}" ]]; then
            allowPort "$VLESS_ENC_PORT" tcp
        fi
        save_firewall_rules || die "$(tr_msg pi_fw_persist_fail)"
        return 0
    fi

    printf '\n%s\n' "${CYAN}======================================================================${NC}"
    case "${ABOX_LANG:-zh}" in
        en|ru|fa)
            msg "${BOLD}$(tprintf pi_wizard "$CORE_IN" "$MODE_IN")${NC}"
            ;;
        ja)
            msg "${BOLD}$(tprintf pi_wizard "$CORE_IN" "$MODE_IN")${NC}"
            ;;
        zh-tw)
            msg "${BOLD}$(tprintf pi_wizard "$CORE_IN" "$MODE_IN")${NC}"
            ;;
        *)
            msg "${BOLD}$(tprintf pi_wizard "$CORE_IN" "$MODE_IN")${NC}"
            ;;
    esac
    msg "${BLUE}--------------------------------------------------------------------------------${NC}"
    cn_block_deploy_prompt

    # Capture each wizard SNI via file so the per-inbound explicit
    # flag (typed vs Enter-accepted, recorded by prompt_reality_sni)
    # survives; name equality with the auto selection must never be
    # used to infer intent after the fact.
    local _pi_sni_tmp=''
    if [[ "$HAS_VISION" == 'true' ]]; then
        VLESS_PORT=$(prompt_port_input "$L_VISION" "$DEF_V_PORT" vless_port) || die "$(tprintf pi_port_closed "$L_VISION")"
        _pi_sni_tmp=$(mktemp /tmp/A-Box-sni-choice.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        prompt_reality_sni "$L_VISION" "$VLESS_PORT" > "$_pi_sni_tmp" || { rm -f -- "$_pi_sni_tmp"; die "$(tprintf pi_sni_closed "$L_VISION")"; }
        VISION_SNI=$(cat -- "$_pi_sni_tmp"); rm -f -- "$_pi_sni_tmp"
        ABOX_VISION_SNI_EXPLICIT="${ABOX_PROMPT_SNI_EXPLICIT:-0}"
    fi
    if [[ "$HAS_XHTTP" == 'true' ]]; then
        XHTTP_PORT=$(prompt_port_input "$L_XHTTP" "$DEF_X_PORT" xhttp_port) || die "$(tprintf pi_port_closed "$L_XHTTP")"
        _pi_sni_tmp=$(mktemp /tmp/A-Box-sni-choice.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        prompt_reality_sni "$L_XHTTP" "$XHTTP_PORT" > "$_pi_sni_tmp" || { rm -f -- "$_pi_sni_tmp"; die "$(tprintf pi_sni_closed "$L_XHTTP")"; }
        XHTTP_SNI=$(cat -- "$_pi_sni_tmp"); rm -f -- "$_pi_sni_tmp"
        ABOX_XHTTP_SNI_EXPLICIT="${ABOX_PROMPT_SNI_EXPLICIT:-0}"
    fi
    VLESS_SNI=${VISION_SNI:-${XHTTP_SNI:-${ABOX_AUTO_SNI_SELECTED:-}}}

    if [[ "$HAS_HY2" == 'true' ]]; then
        HY2_BASE_PORT=$(prompt_port_input "$L_HY2" "$DEF_H_PORT" hy2_port) || die "$(tprintf pi_port_closed "$L_HY2")"

        if [[ "$CORE_IN" == 'singbox' && "${HY2_IMPL:-}" != 'native' ]]; then
            abox_answer_read hy2_domain INPUT_H_DOMAIN "   ${L_HY2} $(tr_msg pi_hy2_domain_sb)" || die "$(tr_msg pi_input_closed)"
        else
            abox_answer_read hy2_domain INPUT_H_DOMAIN "   ${L_HY2} $(tr_msg pi_hy2_domain)" || die "$(tr_msg pi_input_closed)"
        fi
        HY2_DOMAIN="$INPUT_H_DOMAIN"
        if [[ -n "$HY2_DOMAIN" ]]; then
            valid_domain "$HY2_DOMAIN" || die "$(tprintf pi_bad_domain "$HY2_DOMAIN")"
            [[ "${GLOBAL_PUBLIC_IP:-N/A}" != 'N/A' ]] && verify_domain_points_to_self "$HY2_DOMAIN" "$GLOBAL_PUBLIC_IP"
            HY2_ACME_TYPE='http'
            HY2_ACME_DNS_PROVIDER=''
            HY2_ACME_DNS_CF_API_TOKEN=''
            if [[ "$CORE_IN" == 'hysteria' || ( "$CORE_IN" == 'xray' && "$MODE_IN" == *'ALL'* ) || ( "$CORE_IN" == 'singbox' && "${HY2_IMPL:-}" == 'native' ) ]]; then
                if [[ -n "${ABOX_HY2_ACME_DNS_PROVIDER:-${ABOX_ACME_DNS_PROVIDER:-}}" ]]; then
                    HY2_ACME_TYPE='dns'
                    HY2_ACME_DNS_PROVIDER="${ABOX_HY2_ACME_DNS_PROVIDER:-${ABOX_ACME_DNS_PROVIDER:-}}"
                    HY2_ACME_DNS_CF_API_TOKEN="${ABOX_HY2_ACME_DNS_CF_API_TOKEN:-${ABOX_ACME_DNS_CF_API_TOKEN:-}}"
                else
                    local INPUT_ACME_DNS INPUT_CF_TOKEN
                    case "${ABOX_LANG:-zh}" in
                        en)
                        abox_answer_read hy2_acme_dns INPUT_ACME_DNS "   ${L_HY2} Use Cloudflare DNS-01 ACME instead of HTTP-01? [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                            ;;
                        ru)
                        abox_answer_read hy2_acme_dns INPUT_ACME_DNS "   ${L_HY2} Использовать Cloudflare DNS-01 ACME вместо HTTP-01? [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                            ;;
                        fa)
                        abox_answer_read hy2_acme_dns INPUT_ACME_DNS "   ${L_HY2} استفاده از Cloudflare DNS-01 ACME به جای HTTP-01؟ [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                            ;;
                        ja)
                            abox_answer_read hy2_acme_dns INPUT_ACME_DNS "   ${L_HY2} HTTP-01 の代わりに Cloudflare DNS-01 ACME で証明書を取得しますか？[y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                            ;;
                        zh-tw)
                        abox_answer_read hy2_acme_dns INPUT_ACME_DNS "   ${L_HY2} 是否使用 Cloudflare DNS-01 申請證書以避免佔用 80 埠？[y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                            ;;
                        *)
                        abox_answer_read hy2_acme_dns INPUT_ACME_DNS "   ${L_HY2} 是否使用 Cloudflare DNS-01 申请证书以避免占用 80 端口？[y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                            ;;
                    esac
                    if is_yes "$INPUT_ACME_DNS"; then
                        HY2_ACME_TYPE='dns'
                        HY2_ACME_DNS_PROVIDER='cloudflare'
                        msg "   ${L_HY2} $(tr_msg pi_acme_cf_token_scope)"
                        IFS= read -r -s -p "   ${L_HY2} Cloudflare API Token: " INPUT_CF_TOKEN || die "$(tr_msg pi_input_closed)"
                        echo
                        HY2_ACME_DNS_CF_API_TOKEN="$INPUT_CF_TOKEN"
                    fi
                fi
                if [[ "${HY2_ACME_TYPE:-http}" == 'dns' ]]; then
                    [[ "${HY2_ACME_DNS_PROVIDER:-}" == 'cloudflare' ]] || die "$(tr_msg pi_acme_cf_only)"
                    valid_single_line_secret "${HY2_ACME_DNS_CF_API_TOKEN:-}" 512 || die "$(tr_msg pi_acme_token_bad)"
                fi
            fi
        fi

        abox_answer_read hy2_hop INPUT_H_HOP "   ${L_HY2} $(tr_msg pi_hop)" || die "$(tr_msg pi_input_closed)"
        if is_yes "$INPUT_H_HOP"; then
            HY2_HOP='true'
            HY2_RANGE_START=20000
            HY2_RANGE_END=25000
            if [[ "$CORE_IN" == 'hysteria' || ( "$CORE_IN" == 'xray' && "$MODE_IN" == *'ALL'* ) || ( "$CORE_IN" == 'singbox' && "${HY2_IMPL:-}" == 'native' ) ]]; then
                HY2_HOP_IMPL='official'
                HY2_URI_PORTS="${HY2_RANGE_START}-${HY2_RANGE_END}"
                HY2_MONITOR_PORT="$HY2_RANGE_START"
            else
                HY2_HOP_IMPL='manual'
                HY2_URI_PORTS="${HY2_BASE_PORT}"
                HY2_MONITOR_PORT="$HY2_BASE_PORT"
                if has_ipv6; then
                    command -v ip6tables >/dev/null 2>&1 || die "$(tr_msg pi_hop_v6a)"
                    _iptables_q ip6tables -t nat -L PREROUTING >/dev/null 2>&1 || die "$(tr_msg pi_hop_v6b)"
                fi
            fi
            HY2_CLASH_PORTS="${HY2_RANGE_START}-${HY2_RANGE_END}"
            HY2_SB_PORTS="${HY2_RANGE_START}:${HY2_RANGE_END}"
        else
            HY2_HOP='false'
            HY2_HOP_IMPL='none'
            HY2_URI_PORTS="$HY2_BASE_PORT"
            HY2_CLASH_PORTS=''
            HY2_SB_PORTS=''
            HY2_MONITOR_PORT="$HY2_BASE_PORT"
        fi

        HY2_DOWN=$(prompt_hy2_bandwidth_mbps_input "   ${L_HY2} $(tr_msg pi_down)" 1000 hy2_down) || die "$(tr_msg pi_down_closed)"
        HY2_UP=$(prompt_hy2_bandwidth_mbps_input "   ${L_HY2} $(tr_msg pi_up)" 100 hy2_up) || die "$(tr_msg pi_up_closed)"

        local masq_default="https://${VISION_SNI:-${XHTTP_SNI:-www.samsung.com}}/"
        HY2_MASQ_URL=$(prompt_https_url "   ${L_HY2} $(tprintf pi_hy2_masq_prompt "$masq_default")" "$masq_default" hy2_masq) || die "$(tr_msg pi_hy2_masq_closed)"
    fi
    if [[ "$HAS_SS" == 'true' ]]; then
        SS_PORT=$(prompt_ss_port_input "$L_SS" "$DEF_S_PORT" ss_port) || die "$(tr_msg pi_ss_port_closed)"
        abox_answer_read ss_whitelist INPUT_SS_WL "   ${L_SS} $(tr_msg pi_ss_wl)" || die "$(tr_msg pi_input_closed)"
        SS_WHITELIST_IP="$INPUT_SS_WL"
        if [[ -n "$SS_WHITELIST_IP" ]]; then
            read -r -a ss_whitelist_ips <<< "$SS_WHITELIST_IP"
            for ip in "${ss_whitelist_ips[@]}"; do
                if [[ "$ip" == *:* ]]; then
                    valid_ipv6_cidr "$ip" || die "$(tprintf pi_wl6_bad "$ip")"
                else
                    valid_ipv4_cidr "$ip" || die "$(tprintf pi_wl4_bad "$ip")"
                fi
            done
        fi
    fi

    if abox_is_fast; then
        ENABLE_KEEPALIVE='false'
        msg "${YELLOW}$(tr_msg pi_fast_ka_off)${NC}"
    else
        case "${ABOX_LANG:-zh}" in
            en)
            abox_answer_read keepalive INPUT_KA "   ${L_GLOBAL} Enable TCP KeepAlive 45s to prevent NAT idle disconnect? [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                ;;
            ru)
            abox_answer_read keepalive INPUT_KA "   ${L_GLOBAL} Включить TCP KeepAlive 45с для предотвращения разрыва соединения NAT? [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                ;;
            fa)
            abox_answer_read keepalive INPUT_KA "   ${L_GLOBAL} فعال‌سازی TCP KeepAlive به مدت 45 ثانیه برای جلوگیری از قطع اتصال بی‌فعال NAT؟ [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                ;;
            ja)
                abox_answer_read keepalive INPUT_KA "   ${L_GLOBAL} NAT のアイドル時切断を防ぐため、TCP KeepAlive (45s) を有効にしますか？ [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                ;;
            zh-tw)
            abox_answer_read keepalive INPUT_KA "   ${L_GLOBAL} 是否開啟 TCP KeepAlive (45s) 防治 NAT 空閒斷連? [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                ;;
            *)
            abox_answer_read keepalive INPUT_KA "   ${L_GLOBAL} 是否开启 TCP KeepAlive (45s) 防治 NAT 空闲断连? [y/n] (Enter = No): " || die "$(tr_msg pi_input_closed)"
                ;;
        esac
        is_yes "$INPUT_KA" && ENABLE_KEEPALIVE='true' || ENABLE_KEEPALIVE='false'
    fi
    printf '%s\n\n' "${CYAN}======================================================================${NC}"

    check_selected_ports_free
    if [[ "$HAS_HY2" == 'true' ]] && hy2_http01_enabled "$CORE_IN" "$MODE_IN"; then
        if ! holder=$(ss -H -n -l -p -A tcp 2>/dev/null); then
            die "$(tr_msg pi_ss_check_fail)"
        fi
        holder=$(awk '{if ($4 ~ /[:.]80$/ || $5 ~ /[:.]80$/) { print; found=1 }} END { if (!found) exit 0 }' <<< "$holder" || true)
        if [[ -n "$holder" ]]; then
            msg "${RED}$(tr_msg pi_acme_port_busy)${NC}"
            echo "$holder"
            die "$(tr_msg pi_acme_port_advice)"
        fi
    fi

    [[ "$HAS_VISION" == 'true' ]] && allowPort "$VLESS_PORT" tcp
    [[ "$HAS_XHTTP" == 'true' ]] && allowPort "$XHTTP_PORT" tcp
    # D-leg (VLESS native encryption, opt-in): open only the ENC port
    # of a leg this deploy actually builds (vless_enc_pick_ports in
    # deploy_xray picks by the same legs). ALL is a 3-in-1 with no
    # XHTTP leg, so its saved xhttp-enc port must not be opened; a
    # no-VLESS mode (SS/HY2/...) builds no ENC inbound at all. ENC is
    # Xray-only, so a sing-box deploy never opens either port.
    if [[ "${VLESS_ENC:-0}" == '1' && "$CORE_IN" == 'xray' ]]; then
        [[ "$HAS_VISION" == 'true' && -n "${VLESS_ENC_PORT:-}" ]] && allowPort "$VLESS_ENC_PORT" tcp
        [[ "$HAS_XHTTP" == 'true' && -n "${VLESS_ENC_XHTTP_PORT:-}" ]] && allowPort "$VLESS_ENC_XHTTP_PORT" tcp
    fi
    if [[ "$HAS_HY2" == 'true' ]]; then
        if hy2_http01_enabled "$CORE_IN" "$MODE_IN"; then
            allowPort 80 tcp
        fi
        if [[ "$HY2_HOP" == 'true' ]]; then
            allowPort "${HY2_RANGE_START}:${HY2_RANGE_END}" udp
            [[ "$HY2_HOP_IMPL" == 'manual' ]] && allowPort "$HY2_BASE_PORT" udp
        else
            allowPort "$HY2_BASE_PORT" udp
        fi
    fi
    if [[ "$HAS_SS" == 'true' ]]; then
        if [[ -n "${SS_WHITELIST_IP:-}" ]]; then
            _apply_ss_whitelist_txn "$SS_WHITELIST_IP"
        else
            allowPort "$SS_PORT" tcp
            allowPort "$SS_PORT" udp
        fi
    fi
    save_firewall_rules || { if _ss_wl_rollback_to_snapshot; then die "$(tr_msg pi_fw_persist_rb)"; else die "$(tr_msg pi_fw_persist_norb)"; fi; }
}

json_sockopt_xray() {
    if [[ "${ENABLE_KEEPALIVE:-}" == 'true' ]]; then
        jq -n '{tcpKeepAliveIdle:45,tcpKeepAliveInterval:45}'
    else
        jq -n 'null'
    fi
}

build_xray_config() {
    local mode="$1" sockopt_json inbounds_json out="${2:-/usr/local/etc/xray/config.json}" tmp_out listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    sockopt_json=$(json_sockopt_xray)
    inbounds_json=$(jq -n \
        --arg mode "$mode" \
        --arg listen_addr "$listen_addr" \
        --rawfile uuid <(printf '%s' "${UUID:-}") \
        --arg v_sni "${VISION_SNI:-${VLESS_SNI:-${ABOX_AUTO_SNI_SELECTED:-}}}" \
        --arg x_sni "${XHTTP_SNI:-${VLESS_SNI:-${ABOX_AUTO_SNI_SELECTED:-}}}" \
        --rawfile pk <(printf '%s' "${PK:-}") \
        --rawfile sid <(printf '%s' "${SHORT_ID:-}") \
        --argjson vport "${VLESS_PORT:-443}" \
        --argjson xport "${XHTTP_PORT:-2053}" \
        --argjson ssport "${SS_PORT:-8443}" \
        --rawfile ss_pass <(printf '%s' "${SS_PASS:-}") \
        --argjson evport "${VLESS_ENC_PORT:-0}" \
        --argjson encxport "${VLESS_ENC_XHTTP_PORT:-0}" \
        --rawfile enc_dec <(printf '%s' "${VLESS_ENC_DECRYPTION:-}") \
        --arg enc_enabled "${VLESS_ENC:-0}" --arg ss_impl "${SS_IMPL:-}" \
        --argjson sock "$sockopt_json" '
        def maybe_sock: if $sock == null then {} else {sockopt:$sock} end;
        def vision:
          {
            listen:$listen_addr, port:$vport, protocol:"vless", tag:"vision",
            settings:{clients:[{id:$uuid, flow:"xtls-rprx-vision", email:"vision/main"}], decryption:"none"},
            streamSettings:({network:"tcp", security:"reality", realitySettings:{target:($v_sni + ":443"), serverNames:[$v_sni], privateKey:$pk, shortIds:[$sid], minClientVer:"1.8.2"}} + maybe_sock),
            sniffing:{enabled:true, destOverride:["http","tls","quic"], routeOnly:true}
          };
        def xhttp:
          {
            listen:$listen_addr, port:$xport, protocol:"vless", tag:"xhttp",
            settings:{clients:[{id:$uuid, email:"xhttp/main"}], decryption:"none"},
            streamSettings:({network:"xhttp", security:"reality", xhttpSettings:{mode:"auto", path:"/xhttp"}, realitySettings:{target:($x_sni + ":443"), serverNames:[$x_sni], privateKey:$pk, shortIds:[$sid], minClientVer:"1.8.2"}} + maybe_sock),
            sniffing:{enabled:true, destOverride:["http","tls","quic"], routeOnly:true}
          };
        # D-leg (VLESS native encryption, opt-in): second inbounds on
        # distinct ports carrying the shared pair descriptor. Never
        # edit the decryption:"none" inbounds above in place.
        def vision_enc:
          {
            listen:$listen_addr, port:$evport, protocol:"vless", tag:"vision-enc",
            settings:{clients:[{id:$uuid, flow:"xtls-rprx-vision", email:"vision-enc/main"}], decryption:$enc_dec},
            streamSettings:({network:"tcp", security:"reality", realitySettings:{target:($v_sni + ":443"), serverNames:[$v_sni], privateKey:$pk, shortIds:[$sid], minClientVer:"1.8.2"}} + maybe_sock),
            sniffing:{enabled:true, destOverride:["http","tls","quic"], routeOnly:true}
          };
        def xhttp_enc:
          {
            listen:$listen_addr, port:$encxport, protocol:"vless", tag:"xhttp-enc",
            settings:{clients:[{id:$uuid, email:"xhttp-enc/main"}], decryption:$enc_dec},
            streamSettings:({network:"xhttp", security:"reality", xhttpSettings:{mode:"auto", path:"/xhttp"}, realitySettings:{target:($x_sni + ":443"), serverNames:[$x_sni], privateKey:$pk, shortIds:[$sid], minClientVer:"1.8.2"}} + maybe_sock),
            sniffing:{enabled:true, destOverride:["http","tls","quic"], routeOnly:true}
          };
        def ss:
          ({listen:$listen_addr, port:$ssport, protocol:"shadowsocks", tag:"ss", settings:{method:"2022-blake3-aes-128-gcm", password:$ss_pass, network:"tcp,udp"}}
           + (if $sock == null then {} else {streamSettings:{sockopt:$sock}} end));
        []
        | if ($mode|contains("VISION")) or ($mode|contains("ALL")) or $mode == "VLESS_SS" then . + [vision] else . end
        | if ($mode|contains("XHTTP")) then . + [xhttp] else . end
        | if ($enc_enabled == "1") and ($enc_dec != "") and ($evport != 0) and (($mode|contains("VISION")) or ($mode|contains("ALL")) or ($mode == "VLESS_SS")) then . + [vision_enc] else . end
        | if ($enc_enabled == "1") and ($enc_dec != "") and ($encxport != 0) and ($mode|contains("XHTTP")) then . + [xhttp_enc] else . end
        | if (($mode|contains("SS")) or ($mode|contains("ALL")) or $mode == "VLESS_SS") and $ss_impl != "native" then . + [ss] else . end
    ') || die "$(tr_msg bx_inbounds)"
    local out_dir
    out_dir=$(dirname -- "$out")
    [[ ! -L "$out_dir" && ! -L "$out" ]] || die "$(tr_msg bx_symlink)"
    [[ ! -e "$out_dir" || -d "$out_dir" ]] || die "$(tr_msg bx_parent)"
    # R9C8-01: $out itself must be a regular file (or absent).
    # Without this, mv installs the generated config INSIDE a
    # pre-existing directory and still reports success.
    [[ ! -e "$out" || -f "$out" ]] || die "Refusing to install build_xray_config config: output path exists and is not a regular file: $out"
    [[ -d "$out_dir" ]] || install -d -m 755 -- "$out_dir" || die "$(tr_msg bx_dir)"
    tmp_out=$(mktemp "$out_dir/.A-Box-xray-config.XXXXXX") || die "$(tr_msg bx_tmp)"
    # H-09: save/restore the caller umask (bare umask 077 leaked).
    local _bx_umask
    _bx_umask=$(umask)
    umask 077
    # XRAY-API (Version A experiment): gRPC control plane for hot-reload.
    # SECURITY: the API has NO authentication. listen is hardcoded to 127.0.0.1
    # and NEVER derived from wildcard_listen_address (which may be 0.0.0.0/::).
    # Binding it to anything but loopback would expose full config control.
    # Merge routing state (WARP / split-routing outbounds + rules); survives redeploys.
    local _rs_ob='[]' _rs_rules='[]'
    if [[ -L "$ROUTING_STATE_FILE" ]]; then
        die 'Routing state file is a symbolic link; refusing to deploy without routing policy.'
    fi
    # R15-F08-03: a path that exists but is not a regular file
    # (directory / FIFO / socket) is damage, not absence: fail
    # closed like a symlink or invalid content instead of
    # silently deploying with an empty routing set.
    if [[ -e "$ROUTING_STATE_FILE" && ! -f "$ROUTING_STATE_FILE" && ! -L "$ROUTING_STATE_FILE" ]]; then
        die 'Routing state path exists but is not a regular file; refusing to deploy without routing policy.'
    fi
    if [[ -f "$ROUTING_STATE_FILE" && ! -L "$ROUTING_STATE_FILE" ]]; then
        jq -e '.version == 1 and (.outbounds | type == "array") and (.rules | type == "array")' "$ROUTING_STATE_FILE" >/dev/null 2>&1 || die 'Routing state file is invalid; refusing to deploy without routing policy.'
        _rs_ob=$(jq -c '[.outbounds[]?.xray]' "$ROUTING_STATE_FILE" 2>/dev/null) || die 'Routing state outbound merge failed.'
        _rs_rules=$(jq -c '[.rules[]?.xray_rule]' "$ROUTING_STATE_FILE" 2>/dev/null) || die 'Routing state rule merge failed.'
    fi
    jq -n --slurpfile inbounds <(printf '%s' "$inbounds_json") --slurpfile rs_ob <(printf '%s' "$_rs_ob") --slurpfile rs_rules <(printf '%s' "$_rs_rules") '{
        log:{loglevel:"warning", access:"/var/log/A-Box-xray-access.log", error:"/var/log/A-Box-xray-error.log"},
        api:{tag:"api", services:["HandlerService","LoggerService","StatsService"]},
        stats:{},
        policy:{levels:{"0":{statsUserUplink:true, statsUserDownlink:true}}, system:{statsInboundUplink:true, statsInboundDownlink:true}},
        routing:{domainStrategy:"IPOnDemand", rules: ([
            {type:"field", inboundTag:["api"], outboundTag:"api"},
            # R2C8-01: proxy clients must not reach loopback (the API has
            # no auth); the api-inbound rule above matches first, so the
            # legitimate control plane is unaffected. IP-based, so it also
            # covers the normal Xray API port and any other local service.
            {type:"field", ip:["127.0.0.0/8", "::1/128"], outboundTag:"block"},
            {type:"field", protocol:["bittorrent"], outboundTag:"block"},
            {type:"field", domain:["geosite:category-ads-all"], outboundTag:"block"}
        ] + $rs_rules[0]) },
        inbounds:([{listen:"127.0.0.1", port:10085, protocol:"dokodemo-door", settings:{address:"127.0.0.1"}, tag:"api"}] + $inbounds[0]),
        outbounds: ([{protocol:"freedom", tag:"direct"}, {protocol:"blackhole", tag:"block"}, {protocol:"freedom", tag:"api"}] + $rs_ob[0])
    }' > "$tmp_out" || { rm -f "$tmp_out"; die "$(tr_msg bx_json)"; }
    # Fusion: mainland blacklist segment per policy file (default off).
    cn_sync_json_config xray "$tmp_out" || { rm -f "$tmp_out"; die "$(tr_msg cn_block_derive_fail)"; }
    chmod 600 "$tmp_out" || { rm -f "$tmp_out"; die "$(tr_msg bx_chmod)"; }
    [[ $EUID -eq 0 ]] && chown root:root "$tmp_out" || true
    [[ -d "$out" ]] && { rm -f "$tmp_out"; die "$(tr_msg bx_commit)"; }
    # N-2: record the mutation BEFORE the generated config commits.
    # GPT review: direct assignment, not a helper call behind a
    # redirection -- if opening /dev/null ever failed, the helper
    # would never run and the gate would fail open.
    ABOX_DEPLOY_TX_MUTATED=1
    mv -f -- "$tmp_out" "$out" || { rm -f "$tmp_out"; die "$(tr_msg bx_commit)"; }
    umask "$_bx_umask"
}

# ============ XHTTP+CDN inbound generator (verification branch) ============
# Renders ONE VLESS+XHTTP+TLS inbound (tag "xhttp-cdn") as a JSON object.
# Used by the menu-18 CDN lifecycle wiring below; it does NOT touch
# build_xray_config or the existing XHTTP/ALL/Reality paths. The CDN hostname is always a runtime parameter — no real
# domain is ever hardcoded here (fixtures use cdn.example.invalid).
#   abox_render_xhttp_cdn_inbound <domain> <cert_file> <key_file> <out_file>
# Env: ABOX_CDN_PORT (default 2083), ABOX_CDN_PATH (default /xhttp-cdn),
#      ABOX_CDN_ALPN (default h2), ABOX_CDN_LISTEN (default 0.0.0.0),
#      ABOX_CDN_SKIP_PORT_CHECK (1 skips the port-in-use probe),
#      UUID (required).
# Returns 0 and writes the inbound JSON (0600) on success; prints an error
# to stderr and returns 1 on any validation failure. A busy port is
# refused, never silently switched. Private-key material is never printed
# or logged (only file paths are named).
_abox_cdn_host_covered() {
    local domain="${1:-}" san_list="${2:-}" cn="${3:-}" san_present="${4:-0}" entry rest
    [[ -n "$domain" ]] || return 1
    while IFS= read -r entry; do
        [[ -n "$entry" ]] || continue
        [[ "$entry" == "$domain" ]] && return 0
        if [[ "$entry" == '*.'* ]]; then
            rest="${entry#*.}"
            if [[ "$domain" == *".$rest" && "${domain%."$rest"}" != *.* ]]; then return 0; fi
        fi
    done <<< "$san_list"
    # No SAN at all: fall back to the CN (legacy certificates). When SANs
    # exist they take precedence and the CN cannot rescue a mismatch.
    # R4-07: the fallback needs ESTABLISHED absence of the SAN extension
    # (san_present=0). A present-but-DNS-empty SAN (e.g. iPAddress-only)
    # takes precedence and blocks the CN, even though the DNS list is empty.
    if [[ "$san_present" != 1 && -z "${san_list//[[:space:]]/}" && -n "$cn" ]]; then
        [[ "$cn" == "$domain" ]] && return 0
    fi
    return 1
}

# _abox_cdn_cert_covers_host <domain> <cert>
# Coverage decision for one certificate. DNS entries come ONLY from the
# SAN extension (openssl -ext subjectAltName), never from a grep over the
# whole -text dump: a DNS-looking token anywhere else (e.g. an OU holding
# "DNS:cdn.example.test") is SAN-mimicking evidence and rejects (R4-07
# OUTSAN). The legacy CN fallback applies only when the SAN extension is
# established absent. Any openssl extraction failure rejects (fail closed);
# an empty extraction result is never treated as established absence.
_abox_cdn_cert_covers_host() {
    local domain="${1:-}" cert="${2:-}"
    local _san_ext='' _san_dns='' _text='' _full_dns='' _subj='' _cn='' _san_present=0 _e=''
    [[ -n "$domain" && -n "$cert" ]] || return 1
    _san_ext=$(openssl x509 -in "$cert" -noout -ext subjectAltName </dev/null 2>/dev/null) || return 1
    [[ -n "${_san_ext//[[:space:]]/}" ]] && _san_present=1
    # GPT review: grep -o 'DNS:[^,]*' matches DNS: text anywhere,
    # including inside a URI GeneralName (e.g. URI:.../DNS:evil.example).
    # A DNS entry counts only when DNS: starts the GeneralName entry
    # (line start or after ", "): split on commas and take entries
    # whose first token is DNS:.
    _san_dns=$(printf '%s' "$_san_ext" | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS://p' | sed 's/[[:space:]]*$//' || true)
    _text=$(openssl x509 -in "$cert" -noout -text </dev/null 2>/dev/null) || return 1
    # OUTSAN: DNS-looking text anywhere OUTSIDE the SAN extension is
    # SAN-mimicking evidence (e.g. an OU holding "DNS:cdn.example.test").
    # Strip the SAN section first -- its URI / other GeneralNames may
    # legitimately contain "DNS:" text -- then collect any remaining
    # DNS: tokens. The _san_dns above stays entry-boundary so a URI
    # substring never counts as a DNS entry.
    _full_dns=$(printf '%s' "$_text" | awk '/X509v3 Subject Alternative Name:/{skip=1; next} /^[[:space:]]*X509v3 /{skip=0} !skip' | grep -o 'DNS:[^,]*' | sed 's/^DNS://' || true)
    while IFS= read -r _e; do
        [[ -n "$_e" ]] || continue
        grep -qxF -e "$_e" <<< "$_san_dns" || return 1
    done <<< "$_full_dns"
    _subj=$(openssl x509 -in "$cert" -noout -subject </dev/null 2>/dev/null) || return 1
    _cn=$(printf '%s' "$_subj" | sed -n 's/.*CN *= *\([^,/]*\).*/\1/p' | head -n 1 || true)
    _abox_cdn_host_covered "$domain" "$_san_dns" "$_cn" "$_san_present"
}

_abox_openssl_date_to_epoch() { # $1 = openssl date string -> epoch on stdout
    # openssl x509 -startdate prints "Nov 30 20:17:10 2026 GMT" (day
    # space-padded: "Dec  2 ..."). GNU date parses that; BusyBox date
    # (Alpine) only accepts "YYYY-MM-DD hh:mm:ss" / "@epoch" and
    # rejects it (L0: Alpine 3.18/3.19). So: try date -d first, then
    # rewrite the month name to ISO and parse as UTC. -u keeps both
    # implementations on GMT regardless of the host TZ. Anything
    # unparseable fails; no fallback epoch is ever invented.
    local _d="${1:-}" _e='' _m='' _iso=''
    [[ -n "$_d" ]] || return 1
    _e=$(date -d "$_d" +%s 2>/dev/null) || _e=''
    if [[ "$_e" =~ ^-?[0-9]+$ ]]; then printf '%s' "$_e"; return 0; fi
    if [[ "$_d" =~ ^([A-Z][a-z]{2})[[:space:]]+([0-9]{1,2})[[:space:]]+([0-9]{2}):([0-9]{2}):([0-9]{2})[[:space:]]+([0-9]{4})[[:space:]]+(GMT|UTC)$ ]]; then
        case "${BASH_REMATCH[1]}" in
            Jan) _m=01;; Feb) _m=02;; Mar) _m=03;; Apr) _m=04;;
            May) _m=05;; Jun) _m=06;; Jul) _m=07;; Aug) _m=08;;
            Sep) _m=09;; Oct) _m=10;; Nov) _m=11;; Dec) _m=12;;
            *) return 1;;
        esac
        (( 10#${BASH_REMATCH[2]} >= 1 && 10#${BASH_REMATCH[2]} <= 31 )) || return 1
        (( 10#${BASH_REMATCH[3]} <= 23 && 10#${BASH_REMATCH[4]} <= 59 && 10#${BASH_REMATCH[5]} <= 59 )) || return 1
        printf -v _iso '%s-%s-%02d %s:%s:%s' "${BASH_REMATCH[6]}" "$_m" "$((10#${BASH_REMATCH[2]}))" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}"
        # BusyBox mktime() returns (time_t)-1 for exactly this instant
        # and its date rejects -1 as "invalid date"; short-circuit it.
        if [[ "$_iso" == '1969-12-31 23:59:59' ]]; then printf '%s' '-1'; return 0; fi
        _e=$(date -u -d "$_iso" +%s 2>/dev/null) || return 1
        [[ "$_e" =~ ^-?[0-9]+$ ]] || return 1
        printf '%s' "$_e"; return 0
    fi
    return 1
}

abox_validate_xhttp_cdn_cert() {
    local domain="${1:-}" cert="${2:-}" key="${3:-}"
    local cert_pub key_pub _cpt='' _kpt=''
    local _nb='' _nb_s='' _now_s='' _purpose='' _bc='' _issuer='' _subject=''
    command -v openssl >/dev/null 2>&1 || { printf 'xhttp-cdn: openssl is required for certificate validation\n' >&2; return 1; }
    [[ -n "$domain" ]] || { printf 'xhttp-cdn: domain is required\n' >&2; return 1; }
    valid_domain "$domain" || { printf 'xhttp-cdn: invalid domain: %s\n' "$domain" >&2; return 1; }
    [[ -n "$cert" && -f "$cert" && -r "$cert" ]] || { printf 'xhttp-cdn: certificate file is not a readable regular file: %s\n' "$cert" >&2; return 1; }
    [[ -n "$key" && -f "$key" && -r "$key" ]] || { printf 'xhttp-cdn: key file is not a readable regular file: %s\n' "$key" >&2; return 1; }
    openssl x509 -in "$cert" -noout -checkend 0 </dev/null >/dev/null 2>&1 || { printf 'xhttp-cdn: certificate is expired or unreadable: %s\n' "$cert" >&2; return 1; }
    # R4-06: the advertised certificate must be currently valid, usable
    # for TLS server authentication, an end-entity certificate, and not
    # self-signed. -checkend above only proves notAfter. There is no
    # system-store chain verification here (the fixture CA is not in the
    # system store, and this function takes no CA-bundle parameter);
    # issuer trust beyond self-signed rejection is documented as such.
    _nb=$(openssl x509 -in "$cert" -noout -startdate </dev/null 2>/dev/null) || { printf 'xhttp-cdn: cannot read certificate start date: %s\n' "$cert" >&2; return 1; }
    _nb="${_nb#notBefore=}"
    [[ -n "$_nb" ]] || { printf 'xhttp-cdn: cannot read certificate start date: %s\n' "$cert" >&2; return 1; }
    _nb_s=$(_abox_openssl_date_to_epoch "$_nb" 2>/dev/null) || { printf 'xhttp-cdn: cannot parse certificate start date: %s\n' "$cert" >&2; return 1; }
    [[ "$_nb_s" =~ ^-?[0-9]+$ ]] || { printf 'xhttp-cdn: cannot parse certificate start date: %s\n' "$cert" >&2; return 1; }
    _now_s=$(date +%s 2>/dev/null) || { printf 'xhttp-cdn: cannot read current time\n' >&2; return 1; }
    (( _nb_s <= _now_s )) || { printf 'xhttp-cdn: certificate is not yet valid: %s\n' "$cert" >&2; return 1; }
    _purpose=$(openssl x509 -in "$cert" -noout -purpose </dev/null 2>/dev/null) || { printf 'xhttp-cdn: cannot read certificate purpose: %s\n' "$cert" >&2; return 1; }
    printf '%s' "$_purpose" | grep -q '^SSL server *: Yes$' || { printf 'xhttp-cdn: certificate is not valid for TLS server authentication: %s\n' "$cert" >&2; return 1; }
    _bc=$(openssl x509 -in "$cert" -noout -ext basicConstraints </dev/null 2>/dev/null) || { printf 'xhttp-cdn: cannot read certificate basic constraints: %s\n' "$cert" >&2; return 1; }
    printf '%s' "$_bc" | grep -q 'CA:TRUE' && { printf 'xhttp-cdn: certificate is a CA certificate, not an end-entity certificate: %s\n' "$cert" >&2; return 1; }
    _issuer=$(openssl x509 -in "$cert" -noout -issuer </dev/null 2>/dev/null) || { printf 'xhttp-cdn: cannot read certificate issuer: %s\n' "$cert" >&2; return 1; }
    _subject=$(openssl x509 -in "$cert" -noout -subject </dev/null 2>/dev/null) || { printf 'xhttp-cdn: cannot read certificate subject: %s\n' "$cert" >&2; return 1; }
    _issuer="${_issuer#issuer=}"; _subject="${_subject#subject=}"
    [[ -n "$_issuer" && -n "$_subject" ]] || { printf 'xhttp-cdn: cannot read certificate issuer/subject: %s\n' "$cert" >&2; return 1; }
    [[ "$_issuer" != "$_subject" ]] || { printf 'xhttp-cdn: self-signed certificate is not trusted: %s\n' "$cert" >&2; return 1; }
    # R4-07: coverage via the SAN extension only (see _abox_cdn_cert_covers_host).
    if ! _abox_cdn_cert_covers_host "$domain" "$cert"; then
        printf 'xhttp-cdn: certificate does not cover hostname: %s\n' "$domain" >&2
        return 1
    fi
    # R4-08: the public-key digests must come from SUCCESSFUL extractions.
    # The old pipeline hashed the producer stdout and only tested the
    # digest for non-emptiness; a failed producer yields the SHA-256 of
    # empty input (e3b0c442...) on both sides, which compares EQUAL. Each
    # producer is now captured to a file with its exit status checked and
    # the file required non-empty; each digest is checked for status and
    # for the 64-hex shape before the comparison.
    _cpt=$(mktemp) || { printf 'xhttp-cdn: cannot create temp file\n' >&2; return 1; }
    _kpt=$(mktemp) || { rm -f "$_cpt"; printf 'xhttp-cdn: cannot create temp file\n' >&2; return 1; }
    if ! openssl x509 -in "$cert" -pubkey -noout </dev/null >"$_cpt" 2>/dev/null; then rm -f "$_cpt" "$_kpt"; printf 'xhttp-cdn: cannot read certificate public key: %s\n' "$cert" >&2; return 1; fi
    [[ -s "$_cpt" ]] || { rm -f "$_cpt" "$_kpt"; printf 'xhttp-cdn: cannot read certificate public key: %s\n' "$cert" >&2; return 1; }
    if ! openssl pkey -in "$key" -pubout </dev/null >"$_kpt" 2>/dev/null; then rm -f "$_cpt" "$_kpt"; printf 'xhttp-cdn: cannot read key public key: %s\n' "$key" >&2; return 1; fi
    [[ -s "$_kpt" ]] || { rm -f "$_cpt" "$_kpt"; printf 'xhttp-cdn: cannot read key public key: %s\n' "$key" >&2; return 1; }
    cert_pub=$(sha256sum "$_cpt" 2>/dev/null) || { rm -f "$_cpt" "$_kpt"; printf 'xhttp-cdn: cannot hash certificate public key: %s\n' "$cert" >&2; return 1; }
    cert_pub="${cert_pub%% *}"
    key_pub=$(sha256sum "$_kpt" 2>/dev/null) || { rm -f "$_cpt" "$_kpt"; printf 'xhttp-cdn: cannot hash key public key: %s\n' "$key" >&2; return 1; }
    key_pub="${key_pub%% *}"
    rm -f "$_cpt" "$_kpt"
    [[ "$cert_pub" =~ ^[0-9a-f]{64}$ && "$key_pub" =~ ^[0-9a-f]{64}$ ]] || { printf 'xhttp-cdn: cannot read public keys for comparison\n' >&2; return 1; }
    [[ "$cert_pub" == "$key_pub" ]] || { printf 'xhttp-cdn: certificate and key do not match\n' >&2; return 1; }
    return 0
}

abox_render_xhttp_cdn_inbound() {
    local domain="${1:-}" cert="${2:-}" key="${3:-}" out="${4:-}"
    local port="${ABOX_CDN_PORT:-2083}" path="${ABOX_CDN_PATH:-/xhttp-cdn}"
    local alpn="${ABOX_CDN_ALPN:-h2}" listen="${ABOX_CDN_LISTEN:-0.0.0.0}"
    local tmp_out='' _umask _cdn_caller_exit_trap='' _cdn_caller_return_trap=''
    local cert_snap='' key_snap='' _stage=''
    command -v jq >/dev/null 2>&1 || { printf 'xhttp-cdn: jq is required\n' >&2; return 1; }
    [[ -n "$domain" && -n "$cert" && -n "$key" && -n "$out" ]] || { printf 'xhttp-cdn: usage: abox_render_xhttp_cdn_inbound <domain> <cert> <key> <out>\n' >&2; return 1; }
    [[ -n "${UUID:-}" ]] || { printf 'xhttp-cdn: UUID is required\n' >&2; return 1; }
    valid_port "$port" || { printf 'xhttp-cdn: invalid port: %s\n' "$port" >&2; return 1; }
    is_reserved_port "$port" && { printf 'xhttp-cdn: reserved port: %s\n' "$port" >&2; return 1; }
    [[ "$path" =~ ^(/[A-Za-z0-9._-]+)+$ ]] || { printf 'xhttp-cdn: invalid path: %s\n' "$path" >&2; return 1; }
    case "$alpn" in h2|http/1.1) ;; *) printf 'xhttp-cdn: invalid ALPN: %s\n' "$alpn" >&2; return 1 ;; esac
    if [[ "${ABOX_CDN_SKIP_PORT_CHECK:-0}" != '1' ]]; then
        port_is_free "$port" tcp || { printf 'xhttp-cdn: port %s is in use or cannot be verified free; choose another port (never switched silently)\n' "$port" >&2; return 1; }
    fi
    [[ ! -e "$out" || -f "$out" ]] || { printf 'xhttp-cdn: output path exists and is not a regular file: %s\n' "$out" >&2; return 1; }
    # R4-22: install the interruption traps BEFORE creating any temp
    # file, so a TERM landing in the creation window cannot leak one.
    # The trap bodies use ${var:-} guards, so they are safe before
    # tmp_out / the snapshots exist. The EXIT trap removes the temps
    # and runs the caller's saved EXIT action through the _cdn_fwd_exit
    # forwarder (src/03: it skips in a $( ) capture subshell, where
    # stdout is a pipe, and executes at a real shell exit); the RETURN
    # trap clears the EXIT trap, installs the forwarder for normal
    # return, and reinstalls the caller's RETURN trap (a RETURN trap
    # only fires on a function return, so restoring it here cannot fire
    # it early). The caller's INT/TERM traps are untouched.
    _cdn_caller_exit_trap=$(trap -p EXIT 2>/dev/null || true)
    _cdn_caller_return_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_cdn_exit_rc=$?; trap - EXIT; rm -f -- "${tmp_out:-}" "${cert_snap:-}" "${key_snap:-}" 2>/dev/null || true; rmdir -- "${_stage:-}" 2>/dev/null || true; if [[ -n "${_cdn_caller_exit_trap:-}" ]]; then _CDN_EXIT_STACK_N=${_CDN_EXIT_STACK_N:-0}; _CDN_EXIT_STACK_N=$((_CDN_EXIT_STACK_N + 1)); _CDN_EXIT_STACK[_CDN_EXIT_STACK_N]="$_cdn_caller_exit_trap"; _cdn_fwd_exit "$_CDN_EXIT_STACK_N" "$_cdn_exit_rc"; fi' EXIT
    # R4-22(a): the RETURN trap must remove the temps BEFORE it
    # disables the EXIT trap. The old order (`trap - RETURN EXIT`
    # first) left a window where a TERM landing in the rm ran with no
    # EXIT cleanup: populated snapshots leaked and the caller's saved
    # EXIT action never ran. Removing first keeps the EXIT trap
    # installed across the rm, so a TERM there still triggers it.
    trap 'rm -f -- "${tmp_out:-}" "${cert_snap:-}" "${key_snap:-}" 2>/dev/null || true; rmdir -- "${_stage:-}" 2>/dev/null || true; trap - RETURN EXIT; if [[ -n "${_cdn_caller_return_trap:-}" ]]; then eval "$_cdn_caller_return_trap"; fi; if [[ -n "${_cdn_caller_exit_trap:-}" ]]; then _CDN_EXIT_STACK_N=${_CDN_EXIT_STACK_N:-0}; _CDN_EXIT_STACK_N=$((_CDN_EXIT_STACK_N + 1)); _CDN_EXIT_STACK[_CDN_EXIT_STACK_N]="$_cdn_caller_exit_trap"; _cdn_install_fwd_exit "$_CDN_EXIT_STACK_N"; fi; true' RETURN
    # R4-20: bind the published inbound to the validated bytes. The
    # inbound used to publish only the cert/key PATH strings, so a
    # later swap of the files changed the served bytes without any
    # re-validation (the check and the use held no shared content
    # identity). Snapshot FIRST: copy the files to protected (0600)
    # temp files, validate the SNAPSHOT pair, and render from the
    # snapshots with jq --rawfile. That closes three gaps at once:
    # (1) a swap between validation and the read can no longer publish
    # unvalidated content -- the validated bytes and the rendered
    # bytes are the same snapshot; (2) the private key never appears
    # in jq's argv (process inspection / tracing); (3) --rawfile
    # preserves the exact bytes (a $(cat) read would strip trailing
    # newlines). The published artifact then carries the validated
    # generation and no later path swap can change what is served.
    # The files are read here, not by Xray at load time. The snapshots
    # hold private-key material: they are removed by the traps above
    # on every exit path and explicitly after a successful install.
    # R4-20 (GPT re-review): the snapshots live in a private staging
    # directory (mktemp -d, mode 700, under /tmp where the sticky bit
    # protects entries), NOT in dirname "$out": another principal with
    # write access to the output directory could replace or remove a
    # snapshot name there between creation and use. A staging dir also
    # bounds the R4-22(a) orphan risk: an interrupted mktemp leaves at
    # most an empty file inside a private directory, not a named entry
    # in a shared/writable one. The inputs are checked for regularity
    # BEFORE the copy: cp precedes validation, so a non-regular source
    # (e.g. a FIFO) would block the copy before validation could
    # reject it -- refuse fast instead.
    [[ -f "$cert" && -r "$cert" ]] || { printf 'xhttp-cdn: certificate file is not a readable regular file: %s\n' "$cert" >&2; return 1; }
    [[ -f "$key" && -r "$key" ]] || { printf 'xhttp-cdn: key file is not a readable regular file: %s\n' "$key" >&2; return 1; }
    _stage=$(mktemp -d) || { printf 'xhttp-cdn: cannot create staging directory\n' >&2; return 1; }
    cert_snap=$(mktemp "$_stage/.A-Box-xhttp-cdn-cert.XXXXXX") || { printf 'xhttp-cdn: cannot create temp file\n' >&2; return 1; }
    key_snap=$(mktemp "$_stage/.A-Box-xhttp-cdn-key.XXXXXX") || { printf 'xhttp-cdn: cannot create temp file\n' >&2; return 1; }
    cp -- "$cert" "$cert_snap" 2>/dev/null || { printf 'xhttp-cdn: cannot snapshot certificate: %s\n' "$cert" >&2; return 1; }
    cp -- "$key" "$key_snap" 2>/dev/null || { printf 'xhttp-cdn: cannot snapshot key: %s\n' "$key" >&2; return 1; }
    [[ -s "$cert_snap" && -s "$key_snap" ]] || { printf 'xhttp-cdn: snapshot certificate/key is empty\n' >&2; return 1; }
    if ! abox_validate_xhttp_cdn_cert "$domain" "$cert_snap" "$key_snap"; then
        printf 'xhttp-cdn: certificate validation failed for %s / %s\n' "$cert" "$key" >&2
        return 1
    fi
    tmp_out=$(mktemp "$(dirname -- "$out")/.A-Box-xhttp-cdn.XXXXXX") || { printf 'xhttp-cdn: cannot create temp file\n' >&2; return 1; }
    _umask=$(umask); umask 077
    jq -n \
        --arg listen "$listen" \
        --argjson port "$((10#$port))" \
        --rawfile uuid <(printf '%s' "${UUID:-}") \
        --rawfile cert_pem "$cert_snap" \
        --rawfile key_pem "$key_snap" \
        --arg path "$path" \
        --arg alpn "$alpn" \
        '{
          listen:$listen, port:$port, protocol:"vless", tag:"xhttp-cdn",
          settings:{clients:[{id:$uuid, email:"xhttp-cdn/main"}], decryption:"none"},
          streamSettings:{
            network:"xhttp", security:"tls",
            xhttpSettings:{mode:"packet-up", path:$path},
            tlsSettings:{alpn:[$alpn], certificates:[{certificate:[$cert_pem], key:[$key_pem]}]}
          },
          sniffing:{enabled:true, destOverride:["http","tls","quic"], routeOnly:true}
        }' > "$tmp_out" || { rm -f "$tmp_out"; umask "$_umask"; printf 'xhttp-cdn: jq render failed\n' >&2; return 1; }
    # R4-23(a): a jq that exits 0 while emitting nothing must not publish
    # an empty file as a successful inbound.
    [[ -s "$tmp_out" ]] || { rm -f "$tmp_out"; umask "$_umask"; printf 'xhttp-cdn: jq render produced an empty file\n' >&2; return 1; }
    chmod 600 "$tmp_out" || { rm -f "$tmp_out"; umask "$_umask"; printf 'xhttp-cdn: chmod failed\n' >&2; return 1; }
    mv -f -- "$tmp_out" "$out" || { rm -f "$tmp_out"; umask "$_umask"; printf 'xhttp-cdn: cannot install %s\n' "$out" >&2; return 1; }
    # Snapshots hold private-key material: remove them now (the traps
    # above also remove them on every other exit path). The removal is
    # CHECKED, not `rm -f ... || true`: a silent success with a key
    # snapshot still on disk would leave private-key material behind
    # while reporting success. On failure, warn naming the paths and
    # return 1 (the inbound is already installed, but the caller must
    # know the material remains).
    if ! rm -f -- "$cert_snap" "$key_snap" 2>/dev/null; then
        printf 'xhttp-cdn: WARNING: could not remove snapshot(s): %s %s\n' "$cert_snap" "$key_snap" >&2
        umask "$_umask"
        return 1
    fi
    rmdir -- "$_stage" 2>/dev/null || true
    umask "$_umask"
    return 0
}

# ============ XHTTP+CDN lifecycle wiring (menu 18 -> 8 -> 2) ============
# Standalone add-on inbound (tag "xhttp-cdn") merged into the live Xray
# config, mirroring the Trojan landing pattern: minimal Xray install
# when the binary is missing, merged-config validation (loopback
# guard, mainland-block sync, port-conflict gate, xray run -test),
# backup + rollback on restart/firewall failure, standalone link +
# multi-user registry + subscription refresh, desired-config publish
# for auto-recovery, post-deploy backup snapshot. Domain, origin port,
# path, UUID and the Origin CA / public certificate pair are runtime
# input only and persist under $ABOX_DIR/xhttp-cdn/ (0700, files 0600)
# so disable keeps them for re-enable and backups carry them. The
# client link always dials the Cloudflare domain on 443; the origin
# port (default 2083) is only the Cloudflare -> origin leg.
xhttp_cdn_state_dir() { printf '%s' "${ABOX_DIR:-/etc/ddr}/xhttp-cdn"; }

# _xhttp_cdn_state_read: load DOMAIN/PORT/PATH/UUID/ENABLED from the
# state file into XHTTP_CDN_STATE_* globals. rc 1 = no usable state.
# The file is parsed, never sourced; every value is revalidated.
_xhttp_cdn_state_read() {
    local _dir='' _f='' _k='' _v=''
    XHTTP_CDN_STATE_DOMAIN='' XHTTP_CDN_STATE_PORT='' XHTTP_CDN_STATE_PATH=''
    XHTTP_CDN_STATE_UUID='' XHTTP_CDN_STATE_ENABLED=''
    _dir=$(xhttp_cdn_state_dir); _f="$_dir/state.env"
    [[ -f "$_f" && ! -L "$_f" ]] || return 1
    while IFS='=' read -r _k _v; do
        case "$_k" in
            DOMAIN) XHTTP_CDN_STATE_DOMAIN="$_v" ;;
            PORT) XHTTP_CDN_STATE_PORT="$_v" ;;
            PATH) XHTTP_CDN_STATE_PATH="$_v" ;;
            UUID) XHTTP_CDN_STATE_UUID="$_v" ;;
            ENABLED) XHTTP_CDN_STATE_ENABLED="$_v" ;;
        esac
    done < "$_f"
    valid_domain "${XHTTP_CDN_STATE_DOMAIN:-}" || return 1
    valid_canonical_port "${XHTTP_CDN_STATE_PORT:-}" || return 1
    [[ "${XHTTP_CDN_STATE_PATH:-}" =~ ^(/[A-Za-z0-9._-]+)+$ ]] || return 1
    [[ "${XHTTP_CDN_STATE_UUID:-}" =~ ^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$ ]] || return 1
    case "${XHTTP_CDN_STATE_ENABLED:-}" in 0|1) ;; *) return 1 ;; esac
    [[ -f "$_dir/cert.pem" && ! -L "$_dir/cert.pem" && -f "$_dir/key.pem" && ! -L "$_dir/key.pem" ]] || return 1
    return 0
}

_xhttp_cdn_state_write() { # $1=domain $2=port $3=path $4=uuid $5=enabled $6=cert $7=key
    local _dir='' _tmp=''
    _dir=$(xhttp_cdn_state_dir)
    [[ ! -L "$_dir" ]] || return 1
    install -d -m 700 -- "$_dir" || return 1
    chmod 700 -- "$_dir" 2>/dev/null || return 1
    install_file_atomically "$6" "$_dir/cert.pem" 600 || return 1
    install_file_atomically "$7" "$_dir/key.pem" 600 || return 1
    _tmp=$(mktemp "$_dir/.state.XXXXXX") || return 1
    printf 'DOMAIN=%s\nPORT=%s\nPATH=%s\nUUID=%s\nENABLED=%s\n' "$1" "$2" "$3" "$4" "$5" > "$_tmp" \
        || { rm -f -- "$_tmp"; return 1; }
    chmod 600 -- "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_dir/state.env" || { rm -f -- "$_tmp"; return 1; }
    return 0
}

# _xhttp_cdn_live_uuid <cfg>: client id of the live xhttp-cdn inbound.
_xhttp_cdn_live_uuid() {
    local _cfg="${1:-/usr/local/etc/xray/config.json}"
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    jsonc_strip_comments "$_cfg" 2>/dev/null \
        | jq -r 'first(.inbounds[]? | select(.tag == "xhttp-cdn")) | .settings.clients[0].id // empty' 2>/dev/null
}

# _xhttp_cdn_ensure_xray: minimal Xray install (binary, geo data, seed
# config, service unit) when missing; no-op pieces otherwise. Mirrors
# deploy_xray_trojan_landing.
_xhttp_cdn_ensure_xray() {
    local cfg='/usr/local/etc/xray/config.json'
    abox_fetch_guard_start "xray xhttp-cdn"
    if [[ ! -x /usr/local/bin/xray ]]; then
        local xray_tmp xray_zip xray_ext
        get_architecture
        xray_tmp=$(abox_mktemp_exec_dir A-Box-xray-cdn) || die "$(tr_msg dp_xray_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$xray_tmp"
        xray_zip="$xray_tmp/xray_core.zip"
        xray_ext="$xray_tmp/xray_ext"
        mkdir -p "$xray_ext" || die 'Xray extraction directory creation failed.'
        clear_core_release_resolution XTLS/Xray-core
        fetch_github_release XTLS/Xray-core xray_core.zip "$xray_zip"
        extract_zip_member_safely "$xray_zip" xray "$xray_ext/xray" || die "$(tr_msg dp_xray_extract)"
        [[ -f "$xray_ext/xray" && ! -L "$xray_ext/xray" ]] || die "$(tr_msg dp_xray_bin)"
        chmod 755 "$xray_ext/xray" || die 'Xray staged binary chmod failed.'
        "$xray_ext/xray" version >/dev/null 2>&1 || die 'Xray staged binary execution check failed.'
        install_binary_atomically "$xray_ext/xray" /usr/local/bin/xray || die 'Xray binary atomic install failed.'
        /usr/local/bin/xray version >/dev/null 2>&1 || die "$(tr_msg dp_xray_exec)"
        prepare_abox_runtime_config_dir xray /usr/local/etc/xray || die 'Xray config directory creation failed.'
        rm -rf -- "$xray_tmp"
        ABOX_DEPLOY_TX_TMP=''
    fi
    if [[ ! -f /usr/local/share/xray/geoip.dat || ! -f /usr/local/share/xray/geosite.dat ]]; then
        local _geo_tmp
        _geo_tmp=$(mktemp -d /tmp/A-Box-xray-geo.XXXXXX) || die "$(tr_msg dp_geo_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$_geo_tmp"
        install -d -m 755 /usr/local/share/xray || die 'Xray data directory creation failed.'
        fetch_geo_data geoip.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat' "$_geo_tmp/geoip.dat"
        fetch_geo_data geosite.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat' "$_geo_tmp/geosite.dat"
        install_file_atomically "$_geo_tmp/geoip.dat" /usr/local/share/xray/geoip.dat 644 || die "$(tr_msg dp_geoip_write)"
        install_file_atomically "$_geo_tmp/geosite.dat" /usr/local/share/xray/geosite.dat 644 || die "$(tr_msg dp_geosite_write)"
        rm -rf -- "$_geo_tmp"
        ABOX_DEPLOY_TX_TMP=''
    fi
    abox_fetch_guard_stop
    if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
        local seed_json
        seed_json=$(mktemp /tmp/A-Box-xray-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{loglevel:"warning",access:"/var/log/A-Box-xray-access.log",error:"/var/log/A-Box-xray-error.log"},inbounds:[],routing:{rules:[{type:"field",ip:["127.0.0.0/8","::1/128"],outboundTag:"block"}]},outbounds:[{protocol:"freedom",tag:"direct"},{protocol:"blackhole",tag:"block"}]}' > "$seed_json" || { rm -f "$seed_json"; die "$(tr_msg dp_xray_seed)"; }
        prepare_abox_runtime_config_dir xray /usr/local/etc/xray || { rm -f "$seed_json"; die 'Xray config directory creation failed.'; }
        install_file_atomically "$seed_json" "$cfg" 600 || { rm -f "$seed_json"; die "$(tr_msg dp_xray_cfg)"; }
        rm -f "$seed_json"
    fi
    ensure_xray_service_unit || die "$(tr_msg dp_xray_unit)"
}

# _xhttp_cdn_apply <domain> <port> <path> <uuid> <cert> <key>
# Render + merge the inbound, validate, install, restart, open the
# firewall, persist state/env/link/registry, publish desired config,
# snapshot, refresh subscription. rc 0 = deployed and healthy;
# rc 1 = deployed but local health probe failed (node kept, like the
# Reality verification failure posture). Hard failures die() after
# rollback, mirroring deploy_xray_trojan_landing.
_xhttp_cdn_apply() {
    local domain="$1" port="$2" path="$3" uuid="$4" cert="$5" key="$6"
    local cfg='/usr/local/etc/xray/config.json'
    local tmp_json='' tmp_cfg='' cfg_bak='' _cfg_stripped='' _tcfg_d='' old_port=''
    local listen_addr='' link='' _dir=''
    _dir=$(xhttp_cdn_state_dir)
    _xhttp_cdn_ensure_xray
    _cfg_stripped=$(mktemp /tmp/A-Box-cfg-stripped.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    # Uniqueness gate: a foreign inbound squatting the tag (or a
    # duplicated tag) is never silently replaced.
    if jq -e '.inbounds[]? | select(.tag == "xhttp-cdn")' "$_cfg_stripped" >/dev/null 2>&1; then
        jq -e '[.inbounds[]? | select(.tag == "xhttp-cdn")] as $same | (($same | length) == 1 and $same[0].protocol == "vless" and $same[0].streamSettings.network == "xhttp" and $same[0].streamSettings.security == "tls")' "$_cfg_stripped" >/dev/null 2>&1 \
            || { rm -f -- "$_cfg_stripped"; die "Tag 'xhttp-cdn' is already used by an independent inbound or appears more than once; refusing to replace it."; }
    fi
    old_port=$(jq -r 'first(.inbounds[]? | select(.tag == "xhttp-cdn")) | (if (.port | type) == "number" then (.port | tostring) else empty end)' "$_cfg_stripped" 2>/dev/null || true)
    listen_addr=$(wildcard_listen_address) || { rm -f -- "$_cfg_stripped"; die 'Failed to determine the wildcard listen address.'; }
    tmp_json=$(mktemp /tmp/A-Box-xhttp-cdn-inbound.XXXXXX) || { rm -f -- "$_cfg_stripped"; die "$(tr_msg dp_tmpfile)"; }
    # Replacing our own live inbound: the port is busy by definition.
    local _skip=0
    [[ -n "$old_port" && "$old_port" == "$port" ]] && _skip=1
    if ! ABOX_CDN_PORT="$port" ABOX_CDN_PATH="$path" ABOX_CDN_ALPN=h2 \
            ABOX_CDN_LISTEN="$listen_addr" ABOX_CDN_SKIP_PORT_CHECK="$_skip" \
            UUID="$uuid" abox_render_xhttp_cdn_inbound "$domain" "$cert" "$key" "$tmp_json"; then
        rm -f -- "$tmp_json" "$_cfg_stripped"
        die "$(tr_msg xhttp_cdn_cert_invalid)"
    fi
    _tcfg_d=$(mktemp -d /tmp/A-Box-xray-cfg.XXXXXX) || { rm -f -- "$tmp_json" "$_cfg_stripped"; die "$(tr_msg dp_tmpfile)"; }
    tmp_cfg="$_tcfg_d/config.json"
    # Merge preserving extra multi-user clients of the replaced inbound.
    if ! jq --slurpfile nb "$tmp_json" \
            '.inbounds = (.inbounds // [])
             | (.inbounds | map(select(.tag == "xhttp-cdn"))) as $old
             | .inbounds |= (map(select(.tag != "xhttp-cdn"))
                 + [$nb[] as $new
                    | (($old | first) as $ex
                       | if ($ex and ($ex.settings.clients | type == "array") and ($ex.settings.clients | length) > 1
                              and ($new.settings.clients | type == "array") and ($new.settings.clients | length) > 0) then
                             $new | .settings.clients = ([$new.settings.clients[0]] + $ex.settings.clients[1:])
                         else $new end)])' \
            "$_cfg_stripped" > "$tmp_cfg" 2>/dev/null; then
        rm -f -- "$tmp_cfg" "$tmp_json" "$_cfg_stripped"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_xray_json)"
    fi
    rm -f -- "$tmp_json" "$_cfg_stripped"
    jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f -- "$tmp_cfg"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_xray_json)"; }
    xray_apply_loopback_guard "$tmp_cfg" || { rm -f -- "$tmp_cfg"; rm -rf -- "$_tcfg_d"; die 'Xray loopback guard enforcement failed; refusing to install the unguarded config.'; }
    cn_sync_json_config xray "$tmp_cfg" || { rm -f -- "$tmp_cfg"; rm -rf -- "$_tcfg_d"; die "$(tr_msg cn_block_derive_fail)"; }
    if ! check_merged_inbounds_no_port_conflict "$tmp_cfg" xray; then
        rm -f -- "$tmp_cfg"; rm -rf -- "$_tcfg_d"
        die "Refusing to install a config with two inbounds on the same address/port (${_ABOX_GATE_CONFLICT_DESC:-unknown}); change the port of one of the conflicting inbounds and run the deploy again."
    fi
    if ! XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -config "$tmp_cfg" >/dev/null 2>&1; then
        XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -config "$tmp_cfg" 2>&1 | tail -5
        rm -f -- "$tmp_cfg"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_xray_check)"
    fi
    cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || { rm -f -- "$tmp_cfg"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_tmpfile)"; }
    cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak" "$tmp_cfg"; rm -rf -- "$_tcfg_d"; die 'Config backup failed; refusing to replace the live config without a backup.'; }
    install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f -- "$tmp_cfg" "$cfg_bak"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_xray_cfg)"; }
    rm -f -- "$tmp_cfg"; rm -rf -- "$_tcfg_d"
    prepare_abox_runtime_permissions xray 2>/dev/null || true
    restart_service_soft xray || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft xray 2>/dev/null || true; rm -f -- "$cfg_bak"; die "$(tr_msg dp_xray_restart)"; }
    ( allowPort "$port" tcp ) || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft xray 2>/dev/null || true; rm -f -- "$cfg_bak"; die "$(tprintf dp_fw_allow "${port}/tcp")"; }
    save_firewall_rules || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft xray 2>/dev/null || true; _recycle_port_rules_if_unused "$port" 2>/dev/null || true; rm -f -- "$cfg_bak"; die "$(tr_msg pi_fw_persist_fail)"; }
    ensure_service_running_soft xray || { rm -f -- "$cfg_bak"; die "$(tr_msg dp_xray_restart)"; }
    if [[ "$old_port" =~ ^[0-9]+$ && "$old_port" != "$port" ]]; then
        _recycle_port_rules_if_unused "$old_port" 2>/dev/null || true
    fi
    rm -f -- "$cfg_bak"
    set_desired_state RUNNING || die "$(tr_msg dp_desired_xray)"
    # Persist state + .env expectation + client link + registry.
    _xhttp_cdn_state_write "$domain" "$port" "$path" "$uuid" 1 "$cert" "$key" \
        || msg "${YELLOW}[!] XHTTP-CDN state persist failed; disable/restore may be unavailable.${NC}" >&2
    if [[ -f "${ABOX_ENV:-/etc/ddr/.env}" ]]; then
        env_set_value XHTTP_CDN_PORT "$port" || msg "${YELLOW}[!] XHTTP_CDN_PORT record failed; auto-recovery expectation may be stale.${NC}" >&2
        env_set_value XHTTP_CDN_DOMAIN "$domain" || true
    fi
    XHTTP_CDN_PORT="$port" XHTTP_CDN_DOMAIN="$domain"
    link=$(ABOX_CDN_PATH="$path" ABOX_CDN_ALPN=h2 UUID="$uuid" \
        abox_render_xhttp_cdn_client "$domain" "$_dir/client.json" cdn) || link=''
    if [[ -n "$link" ]]; then
        register_standalone_link xhttp-cdn "$(tprintf sl_node_port 'VLESS-XHTTP-CDN (Xray)' "$port")" "$link"
    fi
    users_reg_ensure xray xhttp-cdn >/dev/null 2>&1 || true
    _xrc_publish_desired_config >/dev/null 2>&1 || true
    setup_health_monitor >/dev/null 2>&1 || true
    auto_backup_silent "post-deployment snapshot: xhttp-cdn (xray)" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    refresh_subscription_after_deploy || true
    msg "${GREEN}$(tprintf xhttp_cdn_done "$domain" "$port")${NC}"
    if [[ -n "$link" ]]; then
        msg "${BOLD}${CYAN}$(tr_msg xhttp_cdn_link_title)${NC}"
        msg "${GREEN}${link}${NC}"
        generate_qr "$link"
    fi
    # Local health probe: TLS handshake (SNI = domain, ALPN h2) plus
    # an HTTPS request to the XHTTP path on the origin port. The
    # Origin CA chain is not in the system store, so chain trust is
    # not asserted here; certificate validity was proven at deploy.
    local _alpn='' _http=''
    _alpn=$(printf '' | timeout 10 openssl s_client -connect "127.0.0.1:${port}" -servername "$domain" -alpn h2 2>/dev/null | sed -n 's/^ALPN protocol: //p' | head -n 1)
    _http=$(curl -sk --connect-timeout 5 --max-time 10 -o /dev/null -w '%{http_code}' --resolve "${domain}:${port}:127.0.0.1" "https://${domain}:${port}${path}" 2>/dev/null || true)
    if [[ "$_alpn" == 'h2' && "$_http" =~ ^[0-9]{3}$ && "$_http" != '000' ]]; then
        msg "${GREEN}$(tprintf xhttp_cdn_health_ok "$_alpn")${NC}"
        return 0
    fi
    msg "${YELLOW}$(tr_msg xhttp_cdn_health_fail)${NC}" >&2
    return 1
}

# _xhttp_cdn_paste_pem <end-marker-regex> <out-file>: read PEM lines
# from stdin until the END line; rc 1 on EOF before it / oversize.
_xhttp_cdn_paste_pem() {
    local _end="$1" _out="$2" _line='' _n=0
    : > "$_out" || return 1
    chmod 600 -- "$_out" || return 1
    while IFS= read -r _line; do
        _n=$((_n + 1))
        (( _n <= 200 )) || return 1
        printf '%s\n' "$_line" >> "$_out" || return 1
        [[ "$_line" =~ $_end ]] && return 0
    done
    return 1
}

deploy_xhttp_cdn() {
    local domain='' port='' path='' choice='' cert_src='' key_src=''
    local cert_tmp='' key_tmp='' uuid='' confirm='' _dns='' _self=''
    clear; msg "${BOLD}${GREEN}$(tr_msg xhttp_cdn_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check
    msg "$(tr_msg xhttp_cdn_guide1)"
    msg "$(tr_msg xhttp_cdn_guide2)"
    msg "$(tr_msg xhttp_cdn_guide3)"
    abox_answer_read xhttp_cdn_domain domain "$(tr_msg xhttp_cdn_domain_prompt)" || die "$(tr_msg pi_input_closed)"
    domain="${domain,,}"
    valid_domain "$domain" || die "$(tprintf xhttp_cdn_bad_domain "$domain")"
    local _def_port=2083 _def_path='/xhttp-cdn'
    if _xhttp_cdn_state_read; then
        _def_port="$XHTTP_CDN_STATE_PORT"; _def_path="$XHTTP_CDN_STATE_PATH"
        [[ -n "$domain" ]] || domain="$XHTTP_CDN_STATE_DOMAIN"
    fi
    abox_answer_read xhttp_cdn_port port "$(tr_msg xhttp_cdn_port_prompt)" || die "$(tr_msg pi_input_closed)"
    port=$(normalize_fa_ar_digits "${port:-$_def_port}")
    valid_port "$port" && ! is_reserved_port "$port" || die "$(tprintf pv_invalid port "$port")"
    port="$((10#$port))"
    abox_answer_read xhttp_cdn_path path "$(tr_msg xhttp_cdn_path_prompt)" || die "$(tr_msg pi_input_closed)"
    path="${path:-$_def_path}"
    [[ "$path" =~ ^(/[A-Za-z0-9._-]+)+$ ]] || die "$(tprintf xhttp_cdn_bad_path "$path")"
    msg "$(tr_msg xhttp_cdn_cert_choice)"
    abox_answer_read xhttp_cdn_cert_choice choice "$(tr_msg xhttp_cdn_cert_choice_prompt)" || die "$(tr_msg pi_input_closed)"
    choice=$(normalize_fa_ar_digits "${choice:-1}")
    cert_tmp=$(mktemp /tmp/A-Box-cdn-cert.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    key_tmp=$(mktemp /tmp/A-Box-cdn-key.XXXXXX) || { rm -f -- "$cert_tmp"; die "$(tr_msg dp_tmpfile)"; }
    chmod 600 -- "$cert_tmp" "$key_tmp" || { rm -f -- "$cert_tmp" "$key_tmp"; die "$(tr_msg dp_tmpfile)"; }
    case "$choice" in
        1)
            abox_answer_read xhttp_cdn_cert_path cert_src "$(tr_msg xhttp_cdn_cert_path_prompt)" || { rm -f -- "$cert_tmp" "$key_tmp"; die "$(tr_msg pi_input_closed)"; }
            abox_answer_read xhttp_cdn_key_path key_src "$(tr_msg xhttp_cdn_key_path_prompt)" || { rm -f -- "$cert_tmp" "$key_tmp"; die "$(tr_msg pi_input_closed)"; }
            [[ -f "$cert_src" && -r "$cert_src" && -f "$key_src" && -r "$key_src" ]] \
                || { rm -f -- "$cert_tmp" "$key_tmp"; die "$(tr_msg xhttp_cdn_cert_invalid)"; }
            cp -- "$cert_src" "$cert_tmp" && cp -- "$key_src" "$key_tmp" \
                || { rm -f -- "$cert_tmp" "$key_tmp"; die "$(tr_msg xhttp_cdn_cert_invalid)"; }
            ;;
        2)
            msg "$(tr_msg xhttp_cdn_paste_cert)"
            _xhttp_cdn_paste_pem '^-----END CERTIFICATE-----$' "$cert_tmp" \
                || { rm -f -- "$cert_tmp" "$key_tmp"; die "$(tr_msg xhttp_cdn_cert_invalid)"; }
            msg "$(tr_msg xhttp_cdn_paste_key)"
            _xhttp_cdn_paste_pem '^-----END [A-Z ]*PRIVATE KEY-----$' "$key_tmp" \
                || { rm -f -- "$cert_tmp" "$key_tmp"; die "$(tr_msg xhttp_cdn_cert_invalid)"; }
            ;;
        *)
            rm -f -- "$cert_tmp" "$key_tmp"
            die "$(tr_msg invalid_input): $choice"
            ;;
    esac
    if ! abox_validate_xhttp_cdn_cert "$domain" "$cert_tmp" "$key_tmp"; then
        rm -f -- "$cert_tmp" "$key_tmp"
        die "$(tr_msg xhttp_cdn_cert_invalid)"
    fi
    # DNS sanity: orange cloud resolves to Cloudflare, never to this
    # host. Warn-only (propagation / split DNS can lag); the explicit
    # Full (strict) confirmation below is the gate.
    _dns=$(getent ahosts "$domain" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd, - || true)
    _self=$(read_cached_public_ip 2>/dev/null || true)
    if [[ -z "$_dns" ]] || { [[ -n "$_self" ]] && [[ ",$_dns," == *",$_self,"* ]]; }; then
        msg "${YELLOW}$(tprintf xhttp_cdn_dns_warn "$domain" "${_dns:-no-result}")${NC}"
    fi
    abox_answer_read xhttp_cdn_cf_confirm confirm "$(tr_msg xhttp_cdn_cf_confirm)" || { rm -f -- "$cert_tmp" "$key_tmp"; die "$(tr_msg pi_input_closed)"; }
    if ! is_yes "$confirm"; then
        rm -f -- "$cert_tmp" "$key_tmp"
        msg "$(tr_msg xhttp_cdn_cancelled)"
        return 1
    fi
    # Credential: keep the live/state UUID on redeploy, else fresh.
    uuid=$(_xhttp_cdn_live_uuid 2>/dev/null || true)
    if [[ ! "$uuid" =~ ^[0-9A-Fa-f-]{36}$ ]] && _xhttp_cdn_state_read; then
        uuid="$XHTTP_CDN_STATE_UUID"
    fi
    if [[ ! "$uuid" =~ ^[0-9A-Fa-f-]{36}$ ]]; then
        uuid=$(generate_robust_uuid) || { rm -f -- "$cert_tmp" "$key_tmp"; die 'UUID generation failed.'; }
    fi
    local _rc=0
    _xhttp_cdn_apply "$domain" "$port" "$path" "$uuid" "$cert_tmp" "$key_tmp" || _rc=$?
    rm -f -- "$cert_tmp" "$key_tmp"
    return "$_rc"
}

# disable_xhttp_cdn: remove the inbound, keep state for restore.
disable_xhttp_cdn() {
    local _dir=''
    _dir=$(xhttp_cdn_state_dir)
    _xhttp_cdn_state_read || { msg "${RED}$(tr_msg xhttp_cdn_no_state)${NC}"; return 1; }
    init_system_environment
    load_optional_abox_env_or_die
    if _xhttp_cdn_live_uuid >/dev/null 2>&1; then
        _remove_inbounds_from_config xray xhttp-cdn || return 1
    fi
    _xhttp_cdn_state_write "$XHTTP_CDN_STATE_DOMAIN" "$XHTTP_CDN_STATE_PORT" \
        "$XHTTP_CDN_STATE_PATH" "$XHTTP_CDN_STATE_UUID" 0 "$_dir/cert.pem" "$_dir/key.pem" || return 1
    if [[ -f "${ABOX_ENV:-/etc/ddr/.env}" ]]; then
        env_set_value XHTTP_CDN_PORT '' || true
    fi
    XHTTP_CDN_PORT=''
    rm -f -- "${ABOX_DIR:-/etc/ddr}/standalone-links.d/xhttp-cdn.link" 2>/dev/null || true
    _recycle_port_rules_if_unused "$XHTTP_CDN_STATE_PORT" 2>/dev/null || true
    save_firewall_rules >/dev/null 2>&1 || true
    _xrc_publish_desired_config >/dev/null 2>&1 || true
    setup_health_monitor >/dev/null 2>&1 || true
    auto_backup_silent "post-disable snapshot: xhttp-cdn (xray)" || true
    refresh_subscription_after_deploy || true
    msg "${GREEN}$(tr_msg xhttp_cdn_disabled_done)${NC}"
    return 0
}

# enable_xhttp_cdn: restore from saved state (cert revalidated).
enable_xhttp_cdn() {
    local _dir=''
    _dir=$(xhttp_cdn_state_dir)
    _xhttp_cdn_state_read || { msg "${RED}$(tr_msg xhttp_cdn_no_state)${NC}"; return 1; }
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check
    if ! abox_validate_xhttp_cdn_cert "$XHTTP_CDN_STATE_DOMAIN" "$_dir/cert.pem" "$_dir/key.pem"; then
        die "$(tr_msg xhttp_cdn_cert_invalid)"
    fi
    _xhttp_cdn_apply "$XHTTP_CDN_STATE_DOMAIN" "$XHTTP_CDN_STATE_PORT" \
        "$XHTTP_CDN_STATE_PATH" "$XHTTP_CDN_STATE_UUID" "$_dir/cert.pem" "$_dir/key.pem"
}

# remove_xhttp_cdn: disable + clear state, link and registry.
remove_xhttp_cdn() {
    local _dir='' _confirm=''
    _dir=$(xhttp_cdn_state_dir)
    _xhttp_cdn_state_read || { msg "${RED}$(tr_msg xhttp_cdn_no_state)${NC}"; return 1; }
    abox_answer_read xhttp_cdn_remove_confirm _confirm "$(tr_msg xhttp_cdn_remove_confirm)" || return 1
    if ! is_yes "$_confirm"; then
        msg "$(tr_msg xhttp_cdn_cancelled)"
        return 1
    fi
    local _port="$XHTTP_CDN_STATE_PORT"
    disable_xhttp_cdn >/dev/null 2>&1 || true
    users_registry_remove xray xhttp-cdn || true
    rm -f -- "${ABOX_DIR:-/etc/ddr}/standalone-links.d/xhttp-cdn.link" 2>/dev/null || true
    if [[ -d "$_dir" && ! -L "$_dir" ]]; then
        rm -f -- "$_dir/state.env" "$_dir/cert.pem" "$_dir/key.pem" "$_dir/client.json" 2>/dev/null || true
        rmdir -- "$_dir" 2>/dev/null || true
    fi
    if [[ -f "${ABOX_ENV:-/etc/ddr/.env}" ]]; then
        env_set_value XHTTP_CDN_PORT '' || true
        env_set_value XHTTP_CDN_DOMAIN '' || true
    fi
    XHTTP_CDN_PORT='' XHTTP_CDN_DOMAIN=''
    _recycle_port_rules_if_unused "$_port" 2>/dev/null || true
    save_firewall_rules >/dev/null 2>&1 || true
    _xrc_publish_desired_config >/dev/null 2>&1 || true
    auto_backup_silent "post-remove snapshot: xhttp-cdn (xray)" || true
    refresh_subscription_after_deploy || true
    msg "${GREEN}$(tr_msg xhttp_cdn_removed_done)${NC}"
    return 0
}

xhttp_cdn_menu() {
    local _choice=''
    while true; do
        clear
        msg "${CYAN}======================================================================${NC}"
        msg "${BOLD}${GREEN}$(tr_msg xhttp_cdn_title)${NC}"
        if _xhttp_cdn_state_read; then
            if [[ "$XHTTP_CDN_STATE_ENABLED" == '1' ]]; then
                msg "$(tprintf xhttp_cdn_status_on "$XHTTP_CDN_STATE_DOMAIN" "$XHTTP_CDN_STATE_PORT")"
            else
                msg "$(tprintf xhttp_cdn_status_off "$XHTTP_CDN_STATE_DOMAIN" "$XHTTP_CDN_STATE_PORT")"
            fi
        else
            msg "$(tr_msg xhttp_cdn_status_none)"
        fi
        msg "${CYAN}1.${NC}  $(tr_msg xhttp_cdn_menu_deploy)"
        msg "${CYAN}2.${NC}  $(tr_msg xhttp_cdn_menu_disable)"
        msg "${CYAN}3.${NC}  $(tr_msg xhttp_cdn_menu_enable)"
        msg "${CYAN}4.${NC}  $(tr_msg xhttp_cdn_menu_remove)"
        msg "${CYAN}0.${NC}  $(tr_msg xhttp_menu_back)"
        read -r -p "$(tr_msg xhttp_cdn_menu_prompt)" _choice || return 0
        _choice=$(normalize_fa_ar_digits "${_choice:-}")
        case "$_choice" in
            1) deploy_xhttp_cdn; pause_return ;;
            2) disable_xhttp_cdn; pause_return ;;
            3) enable_xhttp_cdn; pause_return ;;
            4) remove_xhttp_cdn; pause_return ;;
            0|"") return 0 ;;
            *) msg "${RED}$(tr_msg invalid_input): $_choice${NC}"; sleep 1 ;;
        esac
    done
}

# ============ TLS 1.3 ALPN verdict probe (GPT 2026-11-29, problem 1) ============
# The old acceptance probe read ALPN from the plaintext ServerHello. In TLS
# 1.3 the selected ALPN lives in EncryptedExtensions (type 8, RFC 8446
# §4.2/§4.3.1), readable only with the session key log — so "no ALPN in the
# ServerHello" proves nothing about the negotiated protocol, and "type 8
# not recovered" is insufficient evidence, never a FAIL.
#   abox_tls13_alpn_probe <records-file>
# Input: TSV records, one stream per line (tshark -T fields output or an
# equivalent structured handshake record):
#   stream<TAB>tls_version<TAB>sh_alpn<TAB>ee_status<TAB>ee_alpn<TAB>http_version<TAB>ch_offer<TAB>ch2_offer
#   tls_version: 1.2 | 1.3; sh_alpn / ee_alpn: h2 | http/1.1 | - (absent)
#   ee_status: decrypted | undecrypted | - (n/a for TLS 1.2)
#   http_version: 2 | 1.1 | - (unknown); ch_offer / ch2_offer: comma list or -
# Output: one line per stream: "stream <id> <VERDICT>[ http-mismatch]".
#   TLS 1.2: the (plaintext) ServerHello ALPN decides: h2 -> PASS-h2,
#     anything else -> FAIL-no-alpn.
#   TLS 1.3: the ServerHello ALPN is IGNORED; only the decrypted EE decides:
#     undecrypted EE -> INCONCLUSIVE (the ee_alpn field is ignored entirely,
#     even if the record carries a ground-truth value from another source);
#     decrypted EE with h2 -> PASS-h2; decrypted EE without h2 -> FAIL-no-alpn.
#     PASS-h2 with observed HTTP/1.1 appends " http-mismatch" (EE says h2
#     but the stream actually ran HTTP/1.1 — flagged, verdict unchanged).
#   Malformed line / unknown version -> INCONCLUSIVE + stderr warning.
# Exit: 0 iff every stream is PASS-h2; 1 if any FAIL-no-alpn or
# INCONCLUSIVE; 2 on usage error (missing/unreadable/empty file, or no
# data lines at all). Reads only the records file; never touches the network.
abox_tls13_alpn_probe() {
    local rec="${1:-}"
    local stream tls sh_alpn ee_status ee_alpn http ch ch2 extra verdict
    local any_nonpass=0 lines=0
    [[ -n "$rec" && -f "$rec" && -r "$rec" ]] || { printf 'tls13-alpn-probe: records file is not a readable regular file: %s\n' "$rec" >&2; return 2; }
    [[ -s "$rec" ]] || { printf 'tls13-alpn-probe: records file is empty: %s\n' "$rec" >&2; return 2; }
    while IFS=$'\t' read -r stream tls sh_alpn ee_status ee_alpn http ch ch2 extra || [[ -n "$stream" ]]; do
        [[ -z "${stream:-}" ]] && continue
        lines=$((lines + 1))
        verdict=''
        if [[ -n "${extra:-}" || -z "${tls:-}" || -z "${sh_alpn:-}" || -z "${ee_status:-}" || -z "${ee_alpn:-}" || -z "${http:-}" || -z "${ch:-}" || -z "${ch2:-}" ]]; then
            printf 'tls13-alpn-probe: malformed record for stream %s (expected 8 tab-separated fields)\n' "$stream" >&2
            verdict='INCONCLUSIVE'
        elif [[ "$tls" != '1.2' && "$tls" != '1.3' ]]; then
            printf 'tls13-alpn-probe: unknown TLS version for stream %s: %s\n' "$stream" "$tls" >&2
            verdict='INCONCLUSIVE'
        elif [[ "$sh_alpn" != 'h2' && "$sh_alpn" != 'http/1.1' && "$sh_alpn" != '-' ]] || \
             [[ "$ee_status" != 'decrypted' && "$ee_status" != 'undecrypted' && "$ee_status" != '-' ]] || \
             [[ "$ee_alpn" != 'h2' && "$ee_alpn" != 'http/1.1' && "$ee_alpn" != '-' ]] || \
             [[ "$http" != '2' && "$http" != '1.1' && "$http" != '-' ]]; then
            printf 'tls13-alpn-probe: invalid field value for stream %s\n' "$stream" >&2
            verdict='INCONCLUSIVE'
        elif [[ "$tls" == '1.2' ]]; then
            if [[ "$sh_alpn" == 'h2' ]]; then verdict='PASS-h2'; else verdict='FAIL-no-alpn'; fi
        elif [[ "$ee_status" != 'decrypted' ]]; then
            # No decrypted EncryptedExtensions: insufficient evidence.
            # The ee_alpn field (if any) is deliberately ignored here.
            verdict='INCONCLUSIVE'
        elif [[ "$ee_alpn" == 'h2' ]]; then
            verdict='PASS-h2'
            if [[ "$http" == '1.1' ]]; then verdict='PASS-h2 http-mismatch'; fi
        else
            verdict='FAIL-no-alpn'
        fi
        printf 'stream %s %s\n' "$stream" "$verdict"
        case "$verdict" in 'PASS-h2'|'PASS-h2 http-mismatch') ;; *) any_nonpass=1 ;; esac
    done < "$rec"
    if (( lines == 0 )); then
        printf 'tls13-alpn-probe: no data lines in records file: %s\n' "$rec" >&2
        return 2
    fi
    [[ "$any_nonpass" == '0' ]]
}

# ============ VLESS native encryption (opt-in, GPT-arbitrated) ============
# Keep decryption:"none" on the existing and default REALITY/TLS
# profiles. Native encryption is an explicit, separately advertised
# Xray profile: on opt-in, a second inbound per transport (vision-enc
# / xhttp-enc) is created on a distinct port with a matching descriptor
# pair generated by the INSTALLED Xray binary. The pair is generated
# once and never rotated across reruns or upgrades; disable removes
# only the inbounds. The compatible (encryption=none) links are never
# touched. Clash never gets an ENC block (Mihomo unverified); the ENC
# links are Xray-only.
VLESS_ENC_PAIR_FILE='/etc/ddr/.vless-enc-pair'

# Validate one descriptor of the ML-KEM-768 native pair.
# $1 = value, $2 = 600s (server) | 0rtt (client).
_vless_enc_desc_valid() {
    case "${2:-}" in
        600s) [[ "$1" =~ ^mlkem768x25519plus\.native\.600s\.[A-Za-z0-9_-]+$ ]] ;;
        0rtt) [[ "$1" =~ ^mlkem768x25519plus\.native\.0rtt\.[A-Za-z0-9_-]+$ ]] ;;
        *) return 1 ;;
    esac
}

# Parse the pair file into VLESS_ENC_DECRYPTION / VLESS_ENC_ENCRYPTION.
# rc 0 = both lines present and well-formed, rc 1 = missing/invalid.
vless_enc_load_pair() {
    local _f="${VLESS_ENC_PAIR_FILE:-/etc/ddr/.vless-enc-pair}" _dec='' _enc=''
    [[ -f "$_f" && ! -L "$_f" ]] || return 1
    _dec=$(grep -E '^decryption=' "$_f" 2>/dev/null | head -1 | sed 's/^decryption=//') || return 1
    _enc=$(grep -E '^encryption=' "$_f" 2>/dev/null | head -1 | sed 's/^encryption=//') || return 1
    _vless_enc_desc_valid "$_dec" 600s || return 1
    _vless_enc_desc_valid "$_enc" 0rtt || return 1
    VLESS_ENC_DECRYPTION="$_dec"
    VLESS_ENC_ENCRYPTION="$_enc"
    return 0
}

# Pick the 2nd (ML-KEM-768, post-quantum) pair from `xray vlessenc`
# output; prints "decryption\nencryption" on stdout, rc 1 when the
# pair is missing or malformed. ST-04: this used to be inline in
# vless_enc_ensure_pair, so the self-test could only re-implement the
# pipeline on a fixture string instead of calling production code.
_vless_enc_pick_pair() {
    local _out="$1" _dec='' _enc=''
    _dec=$(printf '%s' "$_out" | grep -o '"decryption": "[^"]*"' | sed -n '2p' | sed 's/^"decryption": "//; s/"$//')
    _enc=$(printf '%s' "$_out" | grep -o '"encryption": "[^"]*"' | sed -n '2p' | sed 's/^"encryption": "//; s/"$//')
    _vless_enc_desc_valid "$_dec" 600s || return 1
    _vless_enc_desc_valid "$_enc" 0rtt || return 1
    printf '%s\n%s\n' "$_dec" "$_enc"
    return 0
}

# Ensure the shared descriptor pair exists. An existing valid pair is
# kept (never rotated); otherwise generate it with the INSTALLED Xray
# binary -- `xray vlessenc` succeeding IS the installed-core gate
# (not the script's default download version). Takes the 2nd
# (ML-KEM-768, post-quantum) pair, matching argosbx; the 1st pair is
# the X25519-derived short key and must not be mixed in.
vless_enc_ensure_pair() {
    if vless_enc_load_pair 2>/dev/null; then return 0; fi
    [[ -x /usr/local/bin/xray ]] || return 1
    local _out _dec _enc _tmp _f _pair
    _out=$(/usr/local/bin/xray vlessenc 2>/dev/null) || return 1
    _pair=$(_vless_enc_pick_pair "$_out") || return 1
    _dec=${_pair%%$'\n'*}
    _enc=${_pair#*$'\n'}
    _f="${VLESS_ENC_PAIR_FILE:-/etc/ddr/.vless-enc-pair}"
    _tmp=$(mktemp /tmp/A-Box-vless-enc-pair.XXXXXX) || return 1
    printf 'decryption=%s\nencryption=%s\n' "$_dec" "$_enc" > "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    chmod 600 "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    install_file_atomically "$_tmp" "$_f" 600 || { rm -f -- "$_tmp"; return 1; }
    rm -f -- "$_tmp"
    VLESS_ENC_DECRYPTION="$_dec"
    VLESS_ENC_ENCRYPTION="$_enc"
    return 0
}

# Pick a free ENC port: same 20000-55000 ss-checked range as
# _argo_pick_port, excluding the peer ENC port and the three live
# VLESS-family ports.
_vless_enc_pick_free_port() {
    local _exclude="${1:-}" _p='' _tries=0
    while (( _tries < 40 )); do
        _tries=$(( _tries + 1 ))
        _p=$(_argo_pick_port "$_exclude") || return 1
        [[ -n "$_p" ]] || return 1
        case "$_p" in
            "${VLESS_PORT:-}"|"${XHTTP_PORT:-}"|"${SS_PORT:-}") continue ;;
        esac
        printf '%s' "$_p"
        return 0
    done
    return 1
}

# Pick (once) and persist the ENC listening port(s) for the leg(s)
# that will actually be built. $1 = deploy mode when called from
# deploy_xray: the vision leg exists for VISION/ALL/VLESS_SS, the
# xhttp leg only for XHTTP (ALL is a 3-in-1 with no XHTTP inbound, so
# it must not pick an xhttp-enc port). A no-VLESS mode (SS/HY2/...)
# picks neither leg: ENC simply does not activate for that deploy
# (the VLESS_ENC flag and any saved ports are kept, so a later VLESS
# deploy re-activates it; status keeps reporting the mismatch until
# then). With no mode argument (vless_enc_enable) the legs are the
# live config's exact vision/xhttp templates, mirroring
# _vless_enc_build_inbounds; an unreadable/missing config picks
# neither (the enable then fails on the missing template without
# having rewritten .env ports). A non-selected leg is left untouched
# (saved port kept for status/disable/re-enable); every consumer
# (build, firewall, port-pair enumeration) gates on the leg itself.
# A saved port is kept only if _vless_enc_saved_port_ok accepts it
# (numeric, in range, not the peer, not used by a live inbound);
# otherwise it is reselected. The live config is stripped once here
# and shared by both checks. Persists via env_set_value when a .env
# already exists (best-effort: a fresh install persists through
# write_env instead).
vless_enc_pick_ports() {
    local _mode="${1:-}" _want_vision=0 _want_xhttp=0
    local _p='' _stripped='' _strip_ok=0 _cfg_missing=0
    # CD-07 (20261203): snapshot the pre-pick port keys (value + whether
    # the key exists in .env) before any rewrite, so a failed enable can
    # restore .env exactly in _vless_enc_rollback_enable. The pick
    # rewrites .env before the apply, and the rollback used to restore
    # only the VLESS_ENC flag, leaving .env pointing at ports the
    # restored config does not serve.
    # GPT-REV-G4-03 (20261203): read BOTH the value and the presence
    # from disk (.env), not the value from the shell: if .env was
    # edited after this shell loaded it, the shell value is stale and
    # the rollback would write it back over the operator's newer
    # value. _xrc_env_port_value (06) reads the last assignment from
    # the file, stripping quotes and trailing comments; rc 1 means
    # the key is absent.
    _VLESS_ENC_PORT_PREV=''
    _VLESS_ENC_XHTTP_PORT_PREV=''
    _VLESS_ENC_PORT_PREV_SET=0
    _VLESS_ENC_XHTTP_PORT_PREV_SET=0
    if _VLESS_ENC_PORT_PREV=$(_xrc_env_port_value "${ABOX_ENV:-/etc/ddr/.env}" VLESS_ENC_PORT 2>/dev/null); then _VLESS_ENC_PORT_PREV_SET=1; fi
    if _VLESS_ENC_XHTTP_PORT_PREV=$(_xrc_env_port_value "${ABOX_ENV:-/etc/ddr/.env}" VLESS_ENC_XHTTP_PORT 2>/dev/null); then _VLESS_ENC_XHTTP_PORT_PREV_SET=1; fi
    if [[ -n "${XRAY_SLOT_CFG:-}" && -f "$XRAY_SLOT_CFG" && ! -L "$XRAY_SLOT_CFG" ]]; then
        if _stripped=$(jsonc_strip_comments "$XRAY_SLOT_CFG" 2>/dev/null); then
            _strip_ok=1
        else
            _stripped=''
        fi
    else
        _cfg_missing=1
    fi
    if [[ -n "$_mode" ]]; then
        case "$_mode" in *VISION*|*ALL*|VLESS_SS) _want_vision=1 ;; esac
        case "$_mode" in *XHTTP*) _want_xhttp=1 ;; esac
    elif (( _strip_ok == 1 )); then
        # Enable path: exact live templates only (an existing
        # xhttp-enc is not a template for a new xhttp-enc leg).
        if printf '%s' "$_stripped" | jq -e 'any(.inbounds[]?; .tag == "vision")' >/dev/null 2>&1; then _want_vision=1; fi
        if printf '%s' "$_stripped" | jq -e 'any(.inbounds[]?; .tag == "xhttp")' >/dev/null 2>&1; then _want_xhttp=1; fi
    fi
    # GPT-D: the other leg's saved port is the mutual-exclusion peer
    # only when that leg is also wanted or a live enc inbound for it
    # exists; an unselected, non-listening leg must not force a
    # reselect of an otherwise reusable saved port.
    local _peer=''
    if (( _want_vision == 1 )); then
        _peer=''
        if (( _want_xhttp == 1 )) || { (( _strip_ok == 1 )) && printf '%s' "$_stripped" | jq -e 'any(.inbounds[]?; .tag == "xhttp-enc")' >/dev/null 2>&1; }; then
            _peer="${VLESS_ENC_XHTTP_PORT:-}"
        fi
        if ! _vless_enc_saved_port_ok "${VLESS_ENC_PORT:-}" "$_peer" "$_stripped" "$_strip_ok" "$_cfg_missing"; then
            _p=$(_vless_enc_pick_free_port "$_peer") || return 1
            VLESS_ENC_PORT="$_p"
            env_set_value VLESS_ENC_PORT "$_p" || true
        fi
    fi
    if (( _want_xhttp == 1 )); then
        _peer=''
        if (( _want_vision == 1 )) || { (( _strip_ok == 1 )) && printf '%s' "$_stripped" | jq -e 'any(.inbounds[]?; .tag == "vision-enc")' >/dev/null 2>&1; }; then
            _peer="${VLESS_ENC_PORT:-}"
        fi
        if ! _vless_enc_saved_port_ok "${VLESS_ENC_XHTTP_PORT:-}" "$_peer" "$_stripped" "$_strip_ok" "$_cfg_missing"; then
            _p=$(_vless_enc_pick_free_port "$_peer") || return 1
            VLESS_ENC_XHTTP_PORT="$_p"
            env_set_value VLESS_ENC_XHTTP_PORT "$_p" || true
        fi
    fi
    return 0
}

# Build the two ENC inbound objects from the live config's vision /
# xhttp inbounds (copies: same Reality keypair/SNI/short-id, new tag,
# new port, pair decryption, enc email). Prints a JSON array of the
# objects that have a live template (0, 1 or 2 entries). rc 1 when
# the config cannot be read or no pair is loaded.
_vless_enc_build_inbounds() { # $1 = live config path
    local _cfg="$1" _ve='' _xe='' _dec="${VLESS_ENC_DECRYPTION:-}"
    [[ -n "$_dec" && -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    local _stripped
    _stripped=$(jsonc_strip_comments "$_cfg" 2>/dev/null) || return 1
    if [[ -n "${VLESS_ENC_PORT:-}" ]]; then
        # R5-11: a failed extraction is indeterminate, not "no template":
        # the jq exit code is checked (no pipeline, no `|| true`), so a
        # parse failure fails the build instead of silently dropping the
        # inbound. An absent template still yields empty output with
        # rc 0 and is skipped, not an error.
        _ve=$(jq -c --argjson p "$VLESS_ENC_PORT" --rawfile dec <(printf '%s' "$_dec") '
            [(.inbounds[]? | select(.tag == "vision"))] | .[0] // empty
            | .tag = "vision-enc" | .port = $p
            | .settings.decryption = $dec
            | .settings.clients[0].email = "vision-enc/main"
        ' <<< "$_stripped" 2>/dev/null) || return 1
    fi
    if [[ -n "${VLESS_ENC_XHTTP_PORT:-}" ]]; then
        _xe=$(jq -c --argjson p "$VLESS_ENC_XHTTP_PORT" --rawfile dec <(printf '%s' "$_dec") '
            [(.inbounds[]? | select(.tag == "xhttp"))] | .[0] // empty
            | .tag = "xhttp-enc" | .port = $p
            | .settings.decryption = $dec
            | .settings.clients[0].email = "xhttp-enc/main"
        ' <<< "$_stripped" 2>/dev/null) || return 1
    fi
    # G4-06 (arb-B): the assembled inbounds carry the decryption key,
    # so they must not travel on the jq command line either: --argjson
    # ve/xe put the whole key-bearing JSON in argv. Pass both through
    # --rawfile (same file-descriptor pattern as the --arg dec sites
    # above) and parse them inside jq; 'null' still parses to null
    # and is filtered out below.
    jq -n --rawfile ve <(printf '%s' "${_ve:-null}") --rawfile xe <(printf '%s' "${_xe:-null}") '[ ($ve | fromjson), ($xe | fromjson) ] | map(select(. != null))'
}

# Restore the pre-apply live config from a backup file (R5-07/R5-09).
# On copy failure the backup is KEPT and an explicit rollback-failed
# message names its path, so the caller never silently discards the only
# byte-correct recovery copy. A missing backup is reported with a
# different message that does not claim a copy was kept (GPT re-review).
# Returns 0 when the live config is restored (backup removed), 1 otherwise
# (including when the copy succeeded but the backup could not be removed).
_vless_enc_restore_bak() { # $1=bak $2=cfg
    local _bak="$1" _cfg="$2"
    if [[ ! -f "$_bak" || -L "$_bak" ]]; then
        msg "${RED}$(tprintf vless_enc_rollback_no_backup "${_bak:-unknown}")${NC}"
        return 1
    fi
    if ! cp -a -- "$_bak" "$_cfg"; then
        msg "${RED}$(tprintf vless_enc_rollback_failed "$_bak")${NC}"
        return 1
    fi
    if ! rm -f -- "$_bak"; then
        msg "${RED}$(tprintf vless_enc_rollback_failed "$_bak")${NC}"
        return 1
    fi
    return 0
}

# Merge a JSON array of ENC inbounds into the live Xray config
# (replacing any existing vision-enc/xhttp-enc entries), validate with
# the core, and restart. $1 = config path, $2 = JSON array file.
# rc 0 = merged+validated+restarted, rc 1 = failed (config restored).
_vless_enc_apply_inbounds() {
    local _cfg="$1" _arr_file="$2" _bak='' _tmp='' _strip_file=''
    [[ -f "$_cfg" && ! -L "$_cfg" && -f "$_arr_file" ]] || return 1
    _bak=$(mktemp /tmp/A-Box-xray-enc-bak.XXXXXX) || return 1
    cp -a -- "$_cfg" "$_bak" || { rm -f -- "$_bak"; return 1; }
    _tmp=$(mktemp /tmp/A-Box-xray-enc-new.XXXXXX) || { rm -f -- "$_bak"; return 1; }
    # Xray picks the config format from the file extension: an
    # extensionless temp file fails validation with "Failed to get
    # format". Rename to .json (mktemp + mv, not a .XXXXXX.json
    # template: BusyBox mktemp rejects a suffix after XXXXXX).
    mv -- "$_tmp" "$_tmp.json" || { rm -f -- "$_bak" "$_tmp"; return 1; }
    _tmp="$_tmp.json"
    # R5-12: strip JSONC to a temp file first and check its exit code,
    # then run jq from the file. The old pipeline let a failed producer
    # (rc 1 after emitting valid JSON) pass under pipefail-off, because
    # the pipeline's status was jq's.
    _strip_file=$(mktemp /tmp/A-Box-xray-enc-strip.XXXXXX) || { rm -f -- "$_bak" "$_tmp"; return 1; }
    if ! jsonc_strip_comments "$_cfg" > "$_strip_file" 2>/dev/null; then
        rm -f -- "$_bak" "$_tmp" "$_strip_file"; return 1
    fi
    if ! jq --slurpfile arr "$_arr_file" '
        .inbounds |= (map(select(.tag != "vision-enc" and .tag != "xhttp-enc")) + $arr[0])
    ' "$_strip_file" > "$_tmp" 2>/dev/null; then
        rm -f -- "$_bak" "$_tmp" "$_strip_file"; return 1
    fi
    rm -f -- "$_strip_file"
    if ! XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -config "$_tmp" >/dev/null 2>&1; then
        rm -f -- "$_tmp"; _vless_enc_restore_bak "$_bak" "$_cfg" || true; return 1
    fi
    install_file_atomically "$_tmp" "$_cfg" 600 || { rm -f -- "$_tmp"; _vless_enc_restore_bak "$_bak" "$_cfg" || true; return 1; }
    rm -f -- "$_tmp"
    # The service runs as abox-xray: a root:root 600 config is
    # unreadable to it (permission denied on start). Restore the
    # runtime read permission the deploy step sets; on failure put
    # the old (readable) config back.
    if ! prepare_abox_runtime_permissions xray >/dev/null 2>&1; then
        _vless_enc_restore_bak "$_bak" "$_cfg" || true; return 1
    fi
    # R5-07: the backup must survive until the restart is known good.
    # The old code deleted it before restarting, so a restart failure
    # left the new config on disk with no recovery copy.
    if ! restart_service_soft xray >/dev/null 2>&1; then
        _vless_enc_restore_bak "$_bak" "$_cfg" || true
        # GPT re-review: the failed restart stopped the service, so the
        # restored (old, valid) config must be restarted too -- otherwise
        # a failed apply leaves a previously running Xray down. Best
        # effort; the apply still reports failure.
        restart_service_soft xray >/dev/null 2>&1 || true
        return 1
    fi
    rm -f -- "$_bak"
    return 0
}

# R5-06: is a saved ENC port usable as-is? Numeric, in range, not the
# peer ENC port, and not already used by a non-ENC live inbound. A saved
# port that fails any check is not an error: the picker reselects. The
# stripped live config is passed in (stripped once by the caller, so
# the jsonc call count stays predictable for the R5-12 fault model):
#   $4 strip_ok=1: config read, consult it; $5 cfg_missing=1: no
#   config to consult, keep the port; present-but-unreadable: the
#   port is unverifiable, reselect. The shell VLESS_PORT/XHTTP_PORT/
#   SS_PORT variables are NOT consulted here (the harness .env has
#   none -- the live config is the authority).
_vless_enc_saved_port_ok() { # $1=port $2=peer $3=stripped $4=strip_ok $5=cfg_missing
    local _p="${1:-}" _peer="${2:-}" _stripped="${3:-}" _strip_ok="${4:-0}" _cfg_missing="${5:-0}" _jrc _canon='' _peer_canon=''
    # Follow-up (R5-06 boundaries): validate with valid_port, not a
    # bare digit regex + 10# arithmetic. The regex imposes no length
    # bound, so a 20-digit candidate wraps in 64-bit arithmetic
    # (18446744073709551617 -> 1) and could be accepted. valid_port
    # strips leading zeros, rejects >5 remaining digits, and checks
    # 1..65535, so it is overflow-proof. The canonical decimal (no
    # leading zeros) is what crosses into jq as --argjson: a padded
    # "0443" is not valid JSON number syntax.
    valid_port "$_p" || return 1
    _canon="${_p#"${_p%%[!0]*}"}"
    [[ -n "$_canon" ]] || _canon='0'
    # R5-06: the peer comparison must be NUMERIC, not a string
    # comparison: a saved "0443" and a peer "443" are the same port,
    # and a string check would keep the pair identical. Compare the
    # canonical digit strings (no arithmetic, so no overflow). A
    # numeric but out-of-range peer does not force reselection here --
    # the peer is validated separately as a candidate by the other
    # _vless_enc_saved_port_ok call in vless_enc_pick_ports. An empty
    # peer (only one ENC port saved) has nothing to collide with, so
    # it skips the check; a non-empty non-numeric peer is corrupt and
    # forces a reselect.
    if [[ -n "$_peer" ]]; then
        [[ "$_peer" =~ ^[0-9]+$ ]] || return 1
        _peer_canon="${_peer#"${_peer%%[!0]*}"}"
        [[ -n "$_peer_canon" ]] || _peer_canon='0'
        [[ "$_canon" != "$_peer_canon" ]] || return 1
    fi
    [[ "$_cfg_missing" == 1 ]] && return 0
    [[ "$_strip_ok" == 1 ]] || return 1
    # A port already used by a NON-ENC inbound collides. The ENC
    # inbounds themselves are excluded: on a re-enable the saved ports
    # ARE the existing vision-enc/xhttp-enc ports, and keeping them is
    # the stable outcome (r5-01); the merge replaces them in place.
    # R5-06: a live .port is not always a JSON number. Xray also
    # accepts a string port ("8443") and a range string ("8443-8445");
    # a plain `.port == $p` never equals either, so both collisions
    # were missed. Compare numerically across all three shapes.
    # Follow-up (R5-06(c)): an unrecognized live port shape means
    # "unknown", not "no collision". A string port that is neither a
    # pure number nor a range (e.g. "env:PORT") and a port of any other
    # non-number/string/null type are treated as a collision
    # (fail-closed: reselect rather than risk publishing onto a port
    # that resolves to the candidate). A null/missing .port cannot
    # bind, so it is not a collision.
    jq -e --argjson p "$_canon" '
        any(.inbounds[]?;
            .tag != "vision-enc" and .tag != "xhttp-enc" and (
                (.port | type == "number" and . == $p) or
                (.port | type == "string" and test("^[0-9]+$") and tonumber == $p) or
                (.port | type == "string" and test("^[0-9]+-[0-9]+$") and
                    ((split("-") | map(tonumber)) as [$a, $b] |
                        $p >= ([$a, $b] | min) and $p <= ([$a, $b] | max))) or
                (.port | type == "string" and ((test("^[0-9]+$") or test("^[0-9]+-[0-9]+$")) | not)) or
                (.port | type != "number" and type != "string" and type != "null")
            ))' <<< "$_stripped" >/dev/null 2>&1
    _jrc=$?
    case "$_jrc" in
        0) return 1 ;;  # a live inbound already uses this port
        1) return 0 ;;  # free
        *) return 1 ;;  # indeterminate: reselect, do not guess
    esac
}

# R5-10: readiness gate: each ENC port actually built must be
# listening, owned by xray, before any firewall opening or success
# message. A restart acknowledgement alone is not serving evidence.
# Uses ss when available (like xray_api_available); falls back to a
# loopback TCP connect when ss is absent (owner not verifiable there).
_vless_enc_ready() { # $1... = ports
    local _p _i _ss_out _ss_rc _found
    for _p in "$@"; do
        [[ -n "$_p" ]] || return 1
        if command -v ss >/dev/null 2>&1; then
            # GPT review: a successful restart can precede socket
            # creation, so a single immediate sample falsely fails
            # and leaves the new ENC config installed without
            # firewall/flag/publication. Poll for a bounded startup
            # window instead. Also check ss's own status: with
            # pipefail off, matching stdout from a failing ss must
            # not pass. _found (not ss's rc) decides: ss exits 0
            # even with an empty listing, so reusing its rc as the
            # verdict would pass a port that never appeared.
            _found=0
            for _i in 1 2 3 4 5 6 7 8 9 10; do
                _ss_out=$(ss -tlnp 2>/dev/null); _ss_rc=$?
                if (( _ss_rc == 0 )) && printf '%s' "$_ss_out" | grep -E ":${_p}[[:space:]].*\"xray\"" >/dev/null; then
                    _found=1; break
                fi
                sleep 0.5 2>/dev/null || true
            done
            (( _found == 1 )) || return 1
        else
            (exec 3<>/dev/tcp/127.0.0.1/$_p) >/dev/null 2>&1 || return 1
        fi
    done
    return 0
}

# R5-20: does an owned ACCEPT rule for an ENC port remain in the
# firewall? iptables backend only (the rule check is an exact -C
# match on the comment allowPort writes). rc 0 = residual found.
_vless_enc_fw_residual() { # $1 = port
    local _port="${1:-}" _be
    [[ -n "$_port" ]] || return 1
    _be=$(firewall_backend 2>/dev/null || true)
    [[ "$_be" == iptables ]] || return 1
    if iptables_rule_check iptables INPUT -p tcp --dport "$_port" -m comment --comment "A-Box-${_port}-tcp" -j ACCEPT 2>/dev/null; then return 0; fi
    if iptables_rule_check ip6tables INPUT -p tcp --dport "$_port" -m comment --comment "A-Box-${_port}-tcp" -j ACCEPT 2>/dev/null; then return 0; fi
    return 1
}

# Item2: open one ENC port, propagating failure. The subshell keeps
# allowPort's die (exit) from killing the interactive process, while
# the helper itself returns the subshell's exit code so the caller
# can fail the operation instead of reporting success.
allow_enc_tcp_if_present() {
    local _port="${1:-}"
    [[ -n "$_port" ]] || return 0
    # R5-03: only a port that is (a) numeric, (b) one of the two ENC
    # ports, and (c) already present as the matching ENC inbound on
    # that port in the live config may be delegated to allowPort. A
    # stale port (e.g. a leftover default) must never open a firewall
    # rule for a service that was not built.
    [[ "$_port" =~ ^[0-9]+$ ]] || return 1
    local _tag=''
    if [[ "$_port" == "${VLESS_ENC_PORT:-}" ]]; then
        _tag='vision-enc'
    elif [[ "$_port" == "${VLESS_ENC_XHTTP_PORT:-}" ]]; then
        _tag='xhttp-enc'
    else
        return 1
    fi
    local _stripped
    [[ -n "${XRAY_SLOT_CFG:-}" && -f "$XRAY_SLOT_CFG" && ! -L "$XRAY_SLOT_CFG" ]] || return 1
    _stripped=$(jsonc_strip_comments "$XRAY_SLOT_CFG" 2>/dev/null) || return 1
    jq -e --arg t "$_tag" --argjson p "$_port" 'any(.inbounds[]?; .tag == $t and .port == $p)' <<< "$_stripped" >/dev/null 2>&1 || return 1
    ( allowPort "$_port" tcp )       # last command: keep its exit code
}

# Roll back a partially applied enable (R5-13/R5-14/R5-17): undo the
# firewall rules already added for the given ports, restore the
# pre-apply live config from the snapshot, and restart so the running
# service matches the restored file. Always returns 0: the caller's
# original failure code is preserved by the caller, and a failed undo
# must not mask it. A snapshot whose restore fails is kept by
# _vless_enc_restore_bak with an explicit rollback-failed message.
# GPT re-review: a failed undo step is no longer swallowed silently --
# each one is named in a single rollback-incomplete message (rule still
# present / config not restored / restart failed / snapshot missing).
# The .env flag and the shell variable are also reset to match the
# RESTORED config (not the failed attempt): a first-enable failure that
# already wrote VLESS_ENC='1' must not leave the flag enabled while the
# config is rolled back, and a re-enable failure must not clear a flag
# whose ENC inbounds were restored.
# F-S1-02 residual (LIM-FS102-1, residuals-20261202 leg2): a rule is
# removed ONLY for a port whose ENC inbound is NOT in the restored
# config. The old code removed every port in $@ unconditionally, so a
# failed RE-enable deleted the still-live rules for 24139/20414 while
# the restored config still served ENC on them, xray still listened,
# and VLESS_ENC stayed '1' -- ENC unreachable until the next
# successful enable. The restored config is the pre-attempt state, so
# a port it still serves predates this attempt and keeps its rule; a
# port it no longer serves was opened by this attempt and is removed.
# The skip needs POSITIVE jq evidence (tag + port in the restored
# config): an unreadable config or a jq failure removes the rule, the
# same direction as the _enc_flag derivation below (which also needs
# positive evidence), so flag and firewall state stay consistent.
# CD-07 (20261203): remove one KEY= line from .env (used to undo a
# pick_ports write of a key that did not exist before the pick).
# Temp-file + mv with the same publish discipline as env_set_value
# (line-count integrity check, mode preserved); best-effort, the
# caller ignores rc. Returns 0 when the key is absent already.
_vless_enc_env_delete_key() {
    local _key="${1:-}" _envf="${ABOX_ENV:-/etc/ddr/.env}" _tmp _mode _expected=0 _nonl=0 _got=0 _write_ok=1 _lines_read=0 _line=''
    [[ -n "$_key" && "$_key" =~ ^[A-Z0-9_]+$ ]] || return 1
    [[ -f "$_envf" && ! -L "$_envf" ]] || return 1
    grep -q "^${_key}=" "$_envf" 2>/dev/null || return 0
    _tmp=$(mktemp "$(dirname -- "$_envf")/.env-del.XXXXXX") || return 1
    _mode=$(stat -c %a "$_envf" 2>/dev/null || echo 600)
    [[ -n "$(tail -c 1 "$_envf" 2>/dev/null)" ]] && _nonl=1
    _expected=$(wc -l < "$_envf" 2>/dev/null) || { rm -f -- "$_tmp"; return 1; }
    [[ "$_expected" =~ ^[0-9]+$ ]] || { rm -f -- "$_tmp"; return 1; }
    _expected=$(( _expected + _nonl ))
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        _lines_read=$(( _lines_read + 1 ))
        if [[ "$_line" == "$_key="* ]]; then
            continue
        fi
        printf '%s\n' "$_line" || _write_ok=0
    done < "$_envf" > "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    (( _write_ok == 1 )) || { rm -f -- "$_tmp"; return 1; }
    (( _lines_read == _expected )) || { rm -f -- "$_tmp"; return 1; }
    _got=$(wc -l < "$_tmp" 2>/dev/null) || { rm -f -- "$_tmp"; return 1; }
    [[ "$_got" =~ ^[0-9]+$ ]] || { rm -f -- "$_tmp"; return 1; }
    # Exactly one line (the key) must be gone; a short temp file means
    # data was lost, a long one means nothing was removed.
    (( _expected - _got == 1 )) || { rm -f -- "$_tmp"; return 1; }
    # An empty temp file is already the right result (a one-line .env
    # with no trailing newline); truncating it would fail.
    if (( _nonl == 1 )) && [[ -s "$_tmp" ]]; then _abox_truncate_last_byte "$_tmp" 2>/dev/null || { rm -f -- "$_tmp"; return 1; }; fi
    chmod "$_mode" "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_envf" || { rm -f -- "$_tmp"; return 1; }
    return 0
}

_vless_enc_rollback_enable() { # $1=snapshot $2...=allowed ports
    local _bak="$1"; shift
    local _p _failed='' _enc_flag='0' _stripped=''
    if [[ -n "$_bak" && -f "$_bak" ]]; then
        _vless_enc_restore_bak "$_bak" "$XRAY_SLOT_CFG" || _failed="${_failed:+$_failed, }config not restored"
        restart_service_soft xray >/dev/null 2>&1 || _failed="${_failed:+$_failed, }service restart failed"
    else
        _failed="${_failed:+$_failed, }no recovery snapshot found"
    fi
    if [[ -n "${XRAY_SLOT_CFG:-}" && -f "$XRAY_SLOT_CFG" && ! -L "$XRAY_SLOT_CFG" ]]; then
        _stripped=$(jsonc_strip_comments "$XRAY_SLOT_CFG" 2>/dev/null || true)
        if [[ -n "$_stripped" ]] && jq -e 'any(.inbounds[]?; .tag == "vision-enc" or .tag == "xhttp-enc")' <<< "$_stripped" >/dev/null 2>&1; then
            _enc_flag='1'
        fi
    fi
    for _p in "$@"; do
        # F-S1-02 residual: keep the rule for a port the restored
        # config still serves (pre-existing rule, not this attempt's).
        if [[ -n "$_p" && -n "$_stripped" ]]; then
            local _keep_tag=''
            if [[ "$_p" == "${VLESS_ENC_PORT:-}" ]]; then
                _keep_tag='vision-enc'
            elif [[ "$_p" == "${VLESS_ENC_XHTTP_PORT:-}" ]]; then
                _keep_tag='xhttp-enc'
            fi
            if [[ -n "$_keep_tag" ]] && jq -e --arg t "$_keep_tag" --argjson p "$_p" 'any(.inbounds[]?; .tag == $t and .port == $p)' <<< "$_stripped" >/dev/null 2>&1; then
                continue
            fi
        fi
        if [[ -n "$_p" ]] && ! remove_abox_native_firewall_rule "$_p" tcp >/dev/null 2>&1; then
            _failed="${_failed:+$_failed, }firewall rule for port $_p remains"
        fi
    done
    # Do not invent state: when the flag is 0 and .env never carried the
    # key, leave .env alone (absent means disabled); likewise leave an
    # unset shell variable unset when the derived flag is 0.
    if [[ "$_enc_flag" == 1 ]] || [[ -n "${VLESS_ENC:-}" ]]; then
        VLESS_ENC="$_enc_flag"
    fi
    if [[ "$_enc_flag" == 1 ]] || grep -q '^VLESS_ENC=' "${ABOX_ENV:-/etc/ddr/.env}" 2>/dev/null; then
        env_set_value VLESS_ENC "$_enc_flag" >/dev/null 2>&1 || true
    fi
    # CD-07 (20261203): restore the two port keys to their pre-pick
    # values (snapshot taken in vless_enc_pick_ports). A key that did
    # not exist before the pick is removed again; a key that existed
    # gets its old value back, in .env and in the shell variables.
    if [[ -n "${_VLESS_ENC_PORT_PREV_SET:-}" ]]; then
        if (( _VLESS_ENC_PORT_PREV_SET == 1 )); then
            VLESS_ENC_PORT="$_VLESS_ENC_PORT_PREV"
            env_set_value VLESS_ENC_PORT "$_VLESS_ENC_PORT_PREV" >/dev/null 2>&1 || true
        else
            VLESS_ENC_PORT=''
            _vless_enc_env_delete_key VLESS_ENC_PORT >/dev/null 2>&1 || true
        fi
    fi
    if [[ -n "${_VLESS_ENC_XHTTP_PORT_PREV_SET:-}" ]]; then
        if (( _VLESS_ENC_XHTTP_PORT_PREV_SET == 1 )); then
            VLESS_ENC_XHTTP_PORT="$_VLESS_ENC_XHTTP_PORT_PREV"
            env_set_value VLESS_ENC_XHTTP_PORT "$_VLESS_ENC_XHTTP_PORT_PREV" >/dev/null 2>&1 || true
        else
            VLESS_ENC_XHTTP_PORT=''
            _vless_enc_env_delete_key VLESS_ENC_XHTTP_PORT >/dev/null 2>&1 || true
        fi
    fi
    if [[ -n "$_failed" ]]; then
        msg "${RED}$(tprintf vless_enc_rollback_partial "$_failed")${NC}"
    fi
    return 0
}

# F-S1-02: snapshot / restore the ENC user registries around the
# registry step of vless_enc_enable. users_reg_ensure OVERWRITES a
# pre-existing registry (merge adopts the new live secret), so a
# failed enable that only rolls the live config back leaves the
# registry holding the failed attempt's credentials -- a dangling
# entry once the config rollback removes the inbound. Snapshot the
# pre-attempt bytes; restore them on any failure after the registry
# step, and remove a registry the attempt created from nothing.
# $1 = snapshot dir (must exist), $2... = tags. rc 1 on any failure.
# A tag whose registry is absent gets an .absent marker, so restore
# can tell "confirmed absent" from "could not be backed up". The
# .sync-pending sidecar is snapshotted with its registry. Anything
# that is not a regular file (directory, fifo, symlink) at a registry
# or sidecar path -- or a symlinked registry directory -- fails the
# snapshot closed instead of being silently treated as absent. A
# parent directory that cannot even be read proves nothing about
# absence either (a transient EACCES must fail, never be recorded
# as .absent: a later restore would delete a registry that was
# there all along); absence is established with a C-locale stat
# (_vless_enc_reg_absent), which trusts only stat's exit status
# (0 = exists) and the ENOENT message, anchored on stat's own error
# prefix -- every other failure means existence is unknown. Directory components are split with
# ${var%/*}, never $(dirname): command substitution strips a
# trailing newline that may legitimately end a directory name;
# trailing slashes and trailing "/." components are stripped so
# [[ -L ]] tests the link itself, and an empty split means "/".
# A trailing "/.." is refused outright: [[ -L ]] on such a path
# tests the parent directory, not the link.
# rc 0 = the path is positively absent; rc 1 = it exists, is
# inaccessible, or absence cannot be established (e.g. no stat
# binary). Only two facts are trusted: stat's EXIT STATUS (0 means
# the path exists, whatever stderr says -- a loader warning on stderr
# must not be misread as absence) and, on failure, the C-locale
# ENOENT message "No such file or directory". Every other failure
# (EACCES, EIO, ENOTDIR, ...) means existence is unknown and must
# fail closed -- never record .absent. The errno string is matched,
# never the pathname: a directory literally named "Permission
# denied" puts those words into an ENOENT diagnostic, and that must
# still count as absent. `stat` is already used elsewhere in this
# codebase (src/01-bootstrap.sh); GNU and BusyBox both report ENOENT
# with that exact substring under LC_ALL=C.
_vless_enc_reg_absent() { # $1=path
    local _err='' _rc=0 _last=''
    command -v stat >/dev/null 2>&1 || return 1
    _err=$(LC_ALL=C stat -- "$1" 2>&1 >/dev/null) || _rc=$?
    [[ "$_rc" == 0 ]] && return 1
    # Match the LAST line only, anchored on stat's own error prefix:
    # a loader failure (or a pathname) can contain the same words,
    # but only stat itself reports "stat: cannot stat" (GNU) or
    # "stat: can't stat" (BusyBox) as the final line.
    _last=${_err##*$'\n'}
    if [[ "$_last" == 'stat: cannot stat'*'No such file or directory' ]] \
        || [[ "$_last" == 'stat: can'"'"'t stat'*'No such file or directory' ]]; then
        return 0
    fi
    return 1
}

_vless_enc_reg_snapshot() { # $1=dir $2...=tags
    local _dir="$1"; shift
    local _t='' _reg='' _sc='' _udir=''
    [[ -n "$_dir" && -d "$_dir" && ! -L "$_dir" ]] || return 1
    for _t in "$@"; do
        _reg=$(users_reg_file xray "$_t" 2>/dev/null) || return 1
        [[ "$_reg" == */* ]] || return 1
        _udir="${_reg%/*}"
        while [[ "$_udir" != "/" ]]; do
            case "$_udir" in
                */) _udir="${_udir%/}" ;;
                */.) _udir="${_udir%/.}" ;;
                *) break ;;
            esac
        done
        [[ -n "$_udir" ]] || _udir='/'
        [[ "$_udir" != *'/..' ]] || return 1
        [[ ! -L "$_udir" ]] || return 1
        [[ ! -L "$_reg" ]] || return 1
        _sc="$_reg.sync-pending"
        [[ ! -L "$_sc" ]] || return 1
        if [[ -f "$_reg" ]]; then
            cp -a -- "$_reg" "$_dir/$_t.json" || return 1
        elif [[ -e "$_reg" ]]; then
            return 1
        else
            # -e is false for both "missing" and "inaccessible": only
            # a C-locale stat can tell ENOENT (genuinely absent) from
            # EACCES (unknown -- must fail, never record .absent).
            _vless_enc_reg_absent "$_reg" || return 1
            : > "$_dir/$_t.absent" || return 1
        fi
        if [[ -f "$_sc" ]]; then
            cp -a -- "$_sc" "$_dir/$_t.sync-pending" || return 1
        elif [[ -e "$_sc" ]]; then
            return 1
        fi
    done
    return 0
}

# Atomic single-file restore: $1 = snapshot file, $2 = live path.
# Verify that the file at $2 holds the snapshot bytes ($1) with the
# snapshot mode. Content and mode are both read through a single
# open fd, so no swap between the checks can make cmp read one file
# and the mode come from another (plain stat on a /proc fd link
# reports the proc entry, not the target -- only stat -L follows
# the link to the target's mode). The content is compared twice,
# once before and once after the mode comparison, so an in-place
# overwrite between the two reads is caught. A mode mismatch fails
# closed: the restore never chmods a file whose identity is
# uncertain, and a filesystem that cannot hold the snapshot mode
# (e.g. a fixed-mode CIFS mount) cannot hold a live secret either.
# rc 0 = verified, rc 1 = failed, rc 2 = cannot verify (/proc
# unavailable, or the fd link is missing -- e.g. a PID namespace
# whose procfs belongs to another namespace -- so the caller falls
# back to pathname checks). The opened object must be a regular
# file (a FIFO swapped in before the open is rejected). Residual
# window: a swap after the final cmp, in the single statement before
# the caller returns, is undetectable in bash; the users directory
# is trusted storage, and an actor with write access there already
# Byte-compare two files. cmp when present; otherwise cat equality
# (diffutils is absent from minimal RHEL-family images and from the
# L0 harness install list -- a missing cmp must not fail a restore
# whose bytes are correct; same fallback as restore_file_or_remove
# and the atomic-install self-test check). The cat branch must still
# be byte-exact: the -f guard stops two missing files comparing equal
# (both substitutions yield ""), and the trailing 'X' sentinel stops
# command substitution stripping trailing newlines (a file ending in
# "\n" would otherwise compare equal to the same bytes without it).
# C2 fallback known limits (residuals-20261202 leg2, LIM-C2f-1/2):
# the cat branch cannot see NUL bytes -- command substitution strips
# them, so a\0b compared equal to ab -- and a file vanishing mid-read
# compared equal to an empty file (both reads yield ""). Both are
# hardened below: when cmp is absent, od is tried first (its hex dump
# is byte-exact, NULs included, and a failed od returns 1); the cat
# branch keeps a byte-count guard (a NUL-containing file cannot equal
# its NUL-stripped twin unless the sizes also match) and a post-read
# -f re-check (a file that vanished mid-read must not compare equal).
# Residual hole, documented not asserted: a\0b vs ab\0 with NO od --
# same size, same stripped content, still compares equal. od is
# coreutils like cat, so it is present wherever cat is in practice.
_vless_enc_reg_files_equal() { # $1 $2
    [[ -f "$1" && -f "$2" ]] || return 1
    if command -v cmp >/dev/null 2>&1; then
        cmp -s -- "$1" "$2"
    elif command -v od >/dev/null 2>&1; then
        local _d1 _d2 _o1 _o2
        _d1=$(od -An -v -tx1 "$1" 2>/dev/null); _o1=$?
        _d2=$(od -An -v -tx1 "$2" 2>/dev/null); _o2=$?
        (( _o1 == 0 && _o2 == 0 )) || return 1
        [[ "$_d1" == "$_d2" ]] || return 1
        [[ -f "$1" && -f "$2" ]]
    else
        local _s1 _s2
        _s1=$(wc -c <"$1" 2>/dev/null) || return 1
        _s2=$(wc -c <"$2" 2>/dev/null) || return 1
        [[ "$_s1" == "$_s2" ]] || return 1
        [[ "$(cat -- "$1" 2>/dev/null; printf 'X')" == "$(cat -- "$2" 2>/dev/null; printf 'X')" ]] || return 1
        [[ -f "$1" && -f "$2" ]]
    fi
}

# owns the registries outright. The open, the checks and the read
# all run in a subshell, so the fd can neither leak nor redirect the
# caller's stderr (a bare exec with a redirection would persist it).
_vless_enc_reg_verify_fd() { # $1=src $2=dest
    local _src="$1" _dest="$2"
    [[ -f "$_dest" && ! -L "$_dest" ]] || return 1
    [[ -d /proc/$BASHPID/fd ]] || return 2
    ( { exec {_vfd}<"$_dest"; } 2>/dev/null || exit 1
      [[ -e "/proc/$BASHPID/fd/$_vfd" ]] || exit 2
      [[ -f "/proc/$BASHPID/fd/$_vfd" ]] || exit 1
      [[ "/proc/$BASHPID/fd/$_vfd" -ef "$_dest" ]] || exit 1
      _vless_enc_reg_files_equal "$_src" "/proc/$BASHPID/fd/$_vfd" || exit 1
      _vmode=$(LC_ALL=C stat -L -c %a -- "/proc/$BASHPID/fd/$_vfd" 2>/dev/null) || exit 1
      _smode=$(LC_ALL=C stat -c %a -- "$_src" 2>/dev/null) || exit 1
      [[ -n "$_vmode" && "$_vmode" == "$_smode" ]] || exit 1
      [[ "/proc/$BASHPID/fd/$_vfd" -ef "$_dest" ]] || exit 1
      [[ ! -L "$_dest" ]] || exit 1
      _vless_enc_reg_files_equal "$_src" "/proc/$BASHPID/fd/$_vfd" || exit 1
      exit 0 )
}

# The live file is replaced by rename, never truncated in place, so
# a failed copy (e.g. ENOSPC) leaves the previous bytes intact. The
# snapshot's mode is preserved (cp -a): a 0640 registry stays 0640.
# A symlink, directory, or other non-regular object at the live path
# is refused without touching it. The rename is verified by
# _vless_enc_reg_verify_fd (fd-pinned content + mode); without /proc
# it falls back to pathname checks with a final re-verification
# before success. Cleanup of our own temp file goes through
# _vless_enc_reg_rm_tmp, which is bound to the checked directory by
# an open fd, so a pathname swap cannot redirect the removal.
_vless_enc_reg_restore_file() { # $1=src $2=dest
    local _src="$1" _dest="$2" _dir='' _tmp='' _tmpbase='' _di='' _smode='' _dmode='' _vrc=''
    [[ -f "$_src" && ! -L "$_src" ]] || return 1
    [[ ! -L "$_dest" ]] || return 1
    if [[ -e "$_dest" && ! -f "$_dest" ]]; then return 1; fi
    [[ "$_dest" == */* ]] || return 1
    _dir="${_dest%/*}"
    while [[ "$_dir" != "/" ]]; do
        case "$_dir" in
            */) _dir="${_dir%/}" ;;
            */.) _dir="${_dir%/.}" ;;
            *) break ;;
        esac
    done
    [[ -n "$_dir" ]] || _dir='/'
    [[ "$_dir" != *'/..' ]] || return 1
    [[ -n "$_dir" && -d "$_dir" && ! -L "$_dir" ]] || return 1
    _tmp=$(mktemp "$_dir/.reg-restore.XXXXXX") || return 1
    _tmpbase="${_tmp##*/}"
    if ! cp -a -- "$_src" "$_tmp"; then rm -f -- "$_tmp"; return 1; fi
    if ! mv -f -- "$_tmp" "$_dest"; then rm -f -- "$_tmp"; return 1; fi
    _vless_enc_reg_verify_fd "$_src" "$_dest"; _vrc=$?
    if [[ "$_vrc" == 0 ]]; then return 0; fi
    if [[ "$_vrc" == 2 ]]; then
        # /proc is unavailable: fall back to pathname checks. Content
        # and identity are sampled separately here, so a swap between
        # two observations can still fool this path -- it exists only
        # for systems without /proc (all supported systems are Linux
        # with /proc). A mode mismatch fails closed (see the helper).
        if [[ -f "$_dest" && ! -L "$_dest" ]]; then
            _di=$(LC_ALL=C stat -c '%d:%i' -- "$_dest" 2>/dev/null) || _di=''
            if [[ -n "$_di" ]] && _vless_enc_reg_files_equal "$_src" "$_dest" \
                && [[ -f "$_dest" && ! -L "$_dest" ]] \
                && [[ "$(LC_ALL=C stat -c '%d:%i' -- "$_dest" 2>/dev/null)" == "$_di" ]]; then
                _smode=$(LC_ALL=C stat -c %a -- "$_src" 2>/dev/null) || _smode=''
                _dmode=$(LC_ALL=C stat -c %a -- "$_dest" 2>/dev/null) || _dmode=''
                if [[ -n "$_smode" && "$_smode" == "$_dmode" ]] \
                    && _vless_enc_reg_files_equal "$_src" "$_dest" \
                    && [[ -f "$_dest" && ! -L "$_dest" ]] \
                    && [[ "$(LC_ALL=C stat -c '%d:%i' -- "$_dest" 2>/dev/null)" == "$_di" ]]; then
                    return 0
                fi
            fi
        fi
    fi
    _vless_enc_reg_rm_tmp "$_dest" "$_tmpbase"
    return 1
}

# Remove our own temp file from inside a directory at $1, bound to the
# directory we checked: the removal goes through an fd opened on that
# directory, and [[ -ef ]] re-verifies (after the open) that the fd
# still refers to the same object as the pathname, so a symlink
# swapped in between the check and the rm cannot redirect it into
# somebody else's directory. (stat %d:%i on a /proc fd link reports
# the proc entry, not the target -- -ef is the reliable identity
# test here; /proc/self/fd would resolve in the rm child, so the
# shell's own /proc/$BASHPID/fd is used.) The open, the -ef
# re-check and the removal all run in a subshell, so the fd can
# neither leak (subshell exit closes it, however the subshell is
# left) nor redirect the caller's stderr (a bare exec with a
# redirection would persist it in the calling shell). Any failure
# leaves the temp file in place -- the restore still reports failure
# and the snapshot is kept. No-op when /proc is unavailable.
# Residual windows, documented: a swap between the [[ -L ]]
# pre-check and the open itself (a single open call) is
# undetectable in bash; a FIFO swapped in during that same gap
# would block the open (the pre-check already excludes a FIFO
# present at check time); and the fd pins the directory, not the
# entry -- a replacement file planted under the same mktemp-random
# basename after -ef would be unlinked instead of our temp, which
# is the attacker's own file and gains them nothing.
_vless_enc_reg_rm_tmp() { # $1=dest-dir $2=tmpbase
    local _dest="$1" _tmpbase="$2"
    [[ -n "$_tmpbase" ]] || return 0
    [[ -d "$_dest" && ! -L "$_dest" ]] || return 0
    ( { exec {_dfd}<"$_dest"; } 2>/dev/null || exit 1
      [[ -d "/proc/$BASHPID/fd/$_dfd" ]] || exit 0
      [[ "/proc/$BASHPID/fd/$_dfd" -ef "$_dest" ]] || exit 0
      rm -f -- "/proc/$BASHPID/fd/$_dfd/$_tmpbase" 2>/dev/null || true ) || true
    return 0
}

# Restore one tag's sidecar from the snapshot: a snapshotted sidecar
# is put back; a sidecar that appeared during the attempt is removed.
# A backup entry that is present but unusable (non-regular object)
# is a failure, never proof of original absence: the live sidecar is
# left alone. $1 = snapshot dir, $2 = tag. rc 1 on any failure.
_vless_enc_reg_restore_sidecar() { # $1=dir $2=tag
    local _dir="$1" _t="$2" _sc=''
    _sc=$(users_reg_file xray "$_t" 2>/dev/null) || return 1
    _sc="$_sc.sync-pending"
    if [[ -f "$_dir/$_t.sync-pending" && ! -L "$_dir/$_t.sync-pending" ]]; then
        _vless_enc_reg_restore_file "$_dir/$_t.sync-pending" "$_sc" || return 1
    elif [[ -e "$_dir/$_t.sync-pending" || -L "$_dir/$_t.sync-pending" ]]; then
        return 1
    elif [[ -L "$_sc" || -f "$_sc" ]]; then
        rm -f -- "$_sc" || return 1
    elif [[ -e "$_sc" ]]; then
        return 1
    fi
    return 0
}

# $1 = snapshot dir, $2... = tags. Restores each tag's pre-attempt
# registry bytes when a snapshot exists; removes a registry the
# attempt created when the snapshot records it as absent. A tag with
# no usable snapshot record at all -- or with contradictory records
# (both a snapshot file and an .absent marker) -- is left untouched
# and reported as a failure. The sidecar is handled only when the
# registry step for that tag succeeded: its marker belongs to the
# live state, and deleting it while the registry itself was not
# restored would destroy state the retained snapshot does not hold.
# Returns 1 if any tag could not be restored / removed (the caller
# reports it as rollback residue and KEEPS the snapshot dir for
# manual recovery).
_vless_enc_reg_restore() { # $1=dir $2...=tags
    local _dir="$1"; shift
    local _t='' _reg='' _udir='' _rc=0 _tag_ok=1
    [[ -n "$_dir" && -d "$_dir" && ! -L "$_dir" ]] || return 1
    for _t in "$@"; do
        _tag_ok=1
        _reg=$(users_reg_file xray "$_t" 2>/dev/null) || { _rc=1; continue; }
        [[ "$_reg" == */* ]] || { _rc=1; continue; }
        _udir="${_reg%/*}"
        while [[ "$_udir" != "/" ]]; do
            case "$_udir" in
                */) _udir="${_udir%/}" ;;
                */.) _udir="${_udir%/.}" ;;
                *) break ;;
            esac
        done
        [[ -n "$_udir" ]] || _udir='/'
        if [[ "$_udir" == *'/..' ]]; then _rc=1; continue; fi
        if [[ -L "$_udir" ]]; then _rc=1; continue; fi
        if [[ -f "$_dir/$_t.json" && ! -L "$_dir/$_t.json" ]]; then
            if [[ -e "$_dir/$_t.absent" || -L "$_dir/$_t.absent" ]]; then
                # Contradictory records: trust neither, touch nothing.
                _rc=1; continue
            fi
            _vless_enc_reg_restore_file "$_dir/$_t.json" "$_reg" || _tag_ok=0
        elif [[ -f "$_dir/$_t.absent" && ! -L "$_dir/$_t.absent" ]]; then
            # Registry absent at snapshot: remove only a regular file
            # the attempt created; anything else is left alone. When
            # nothing is found at the path, absence must be positive
            # (a raced-in file or an inaccessible path fails closed).
            if [[ -f "$_reg" && ! -L "$_reg" ]]; then
                rm -f -- "$_reg" || _tag_ok=0
            elif [[ -e "$_reg" || -L "$_reg" ]]; then
                _tag_ok=0
            elif ! _vless_enc_reg_absent "$_reg"; then
                _tag_ok=0
            fi
        else
            # No usable record of the pre-attempt state (unexpected
            # object at the snapshot path, or a snapshot that never
            # ran for this tag): touch nothing, report failure.
            _rc=1; continue
        fi
        if (( _tag_ok == 1 )); then
            _vless_enc_reg_restore_sidecar "$_dir" "$_t" || _rc=1
        else
            _rc=1
        fi
    done
    return "$_rc"
}

# Enable the opt-in: pair + ports + live-config merge + firewall +
# .env flag + registries + subscription refresh. Prints the enabled
# ENC port(s) and the Xray-only note. rc 0 = enabled, rc 1 = failed (the
# live config is untouched on failure).
vless_enc_enable() {
    [[ -x /usr/local/bin/xray ]] || { msg "${RED}$(tr_msg vless_enc_no_xray)${NC}"; return 1; }
    [[ -f "$XRAY_SLOT_CFG" && ! -L "$XRAY_SLOT_CFG" ]] || { msg "${RED}$(tr_msg vless_enc_no_xray)${NC}"; return 1; }
    # R5-19: ABOX_ENV may be unset (nounset). R5-18: an existing .env
    # that fails to load refuses the enable before any stale shell
    # value is used.
    if [[ -f "${ABOX_ENV:-/etc/ddr/.env}" ]]; then
        load_abox_env "${ABOX_ENV:-/etc/ddr/.env}" 2>/dev/null || return 1
    fi
    vless_enc_ensure_pair || { msg "${RED}$(tr_msg vless_enc_pair_fail)${NC}"; return 1; }
    vless_enc_pick_ports || { msg "${RED}$(tr_msg vless_enc_pair_fail)${NC}"; return 1; }
    local _arr _arr_file
    _arr=$(_vless_enc_build_inbounds "$XRAY_SLOT_CFG") || { msg "${RED}$(tr_msg vless_enc_no_template)${NC}"; return 1; }
    # R5-02/R5-11: which ENC inbounds were actually built, decided
    # from the built array BEFORE the apply. jq -e gives rc 0 (present)
    # or rc 1 (absent); any other rc is indeterminate and fails closed.
    local _has_vision_enc=0 _has_xhttp_enc=0 _jrc=0
    jq -e 'any(.[]; .tag == "vision-enc")' <<< "$_arr" >/dev/null 2>&1; _jrc=$?
    case "$_jrc" in
        0) _has_vision_enc=1 ;;
        1) _has_vision_enc=0 ;;
        *) msg "${RED}$(tr_msg vless_enc_no_template)${NC}"; return 1 ;;
    esac
    jq -e 'any(.[]; .tag == "xhttp-enc")' <<< "$_arr" >/dev/null 2>&1; _jrc=$?
    case "$_jrc" in
        0) _has_xhttp_enc=1 ;;
        1) _has_xhttp_enc=0 ;;
        *) msg "${RED}$(tr_msg vless_enc_no_template)${NC}"; return 1 ;;
    esac
    if (( _has_vision_enc == 0 && _has_xhttp_enc == 0 )); then
        msg "${RED}$(tr_msg vless_enc_no_template)${NC}"; return 1
    fi
    _arr_file=$(mktemp /tmp/A-Box-vless-enc-arr.XXXXXX) || return 1
    printf '%s' "$_arr" > "$_arr_file" || { rm -f -- "$_arr_file"; return 1; }
    # R5-13/R5-14/R5-17: snapshot the live config BEFORE the apply, so
    # any failure after the apply (readiness, firewall, finalization)
    # can roll the applied config back. The apply keeps its own
    # internal backup for failures inside the apply itself.
    local _enc_bak='' _enc_rc=0
    local -a _allowed_ports=()
    _enc_bak=$(mktemp /tmp/A-Box-xray-enc-bak.XXXXXX) || { rm -f -- "$_arr_file"; return 1; }
    cp -a -- "$XRAY_SLOT_CFG" "$_enc_bak" || { rm -f -- "$_arr_file" "$_enc_bak"; return 1; }
    _vless_enc_apply_inbounds "$XRAY_SLOT_CFG" "$_arr_file" || { rm -f -- "$_arr_file" "$_enc_bak"; return 1; }
    rm -f -- "$_arr_file"
    # R5-10: readiness gate, before any firewall opening or success
    # message: each built ENC port must be listening, owned by xray.
    local _ready_ports=()
    (( _has_vision_enc == 1 )) && _ready_ports+=("${VLESS_ENC_PORT:-}")
    (( _has_xhttp_enc == 1 )) && _ready_ports+=("${VLESS_ENC_XHTTP_PORT:-}")
    _vless_enc_ready "${_ready_ports[@]}" || { _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"; return 1; }
    # Firewall: TCP on the ENC ports actually built. A failure is no
    # longer best-effort: it returns non-zero and the success message
    # below is never printed. A failure after the first port was
    # allowed rolls that port's rule back too (R5-13 keeps the
    # caller's exit code, e.g. 37).
    if (( _has_vision_enc == 1 )); then
        allow_enc_tcp_if_present "${VLESS_ENC_PORT:-}" || { _enc_rc=$?; _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"; return "$_enc_rc"; }
        _allowed_ports+=("${VLESS_ENC_PORT:-}")
    fi
    if (( _has_xhttp_enc == 1 )); then
        allow_enc_tcp_if_present "${VLESS_ENC_XHTTP_PORT:-}" || { _enc_rc=$?; _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"; return "$_enc_rc"; }
        _allowed_ports+=("${VLESS_ENC_XHTTP_PORT:-}")
    fi
    # R5-18: durable state, registry and publication failures are no
    # longer best-effort: any of them fails the enable.
    VLESS_ENC='1'
    env_set_value VLESS_ENC '1' || { _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"; return 1; }
    env_set_value VLESS_ENC_PORT "${VLESS_ENC_PORT:-}" || { _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"; return 1; }
    env_set_value VLESS_ENC_XHTTP_PORT "${VLESS_ENC_XHTTP_PORT:-}" || { _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"; return 1; }
    # Adopt the new inbounds into the user registries and refresh the
    # subscription export so the ENC links are issued.
    # F-S1-02: register ONLY the legs actually built (the _has_* guards,
    # like the readiness/firewall steps above): a default ALL deploy has
    # no XHTTP leg, so an unconditional xhttp-enc ensure always failed
    # and rolled the whole enable back. Snapshot the registries first:
    # users_reg_ensure overwrites a pre-existing registry, so a later
    # failure must restore the pre-attempt bytes, not leave the failed
    # attempt's credentials behind as a dangling entry. A registry
    # failure is reported by name (never swallowed): the helper's own
    # diagnostics are no longer redirected to /dev/null. Diagnostics
    # are printed AFTER the rollback runs, so no message can claim a
    # rollback that has not happened yet. A failed registry restore
    # keeps the snapshot dir and names it, instead of deleting the
    # only recovery copy. Only tags this attempt actually tried are
    # restored: a tag never attempted must be left alone.
    local -a _reg_tags=()
    (( _has_vision_enc == 1 )) && _reg_tags+=('vision-enc')
    (( _has_xhttp_enc == 1 )) && _reg_tags+=('xhttp-enc')
    local _reg_bak_dir='' _reg_restore_ok=1
    _reg_bak_dir=$(mktemp -d /tmp/A-Box-vless-enc-reg.XXXXXX) || { _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"; msg "${RED}$(tr_msg vless_enc_reg_backup_fail)${NC}"; return 1; }
    _vless_enc_reg_snapshot "$_reg_bak_dir" "${_reg_tags[@]}" || { _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"; rm -rf -- "$_reg_bak_dir"; msg "${RED}$(tr_msg vless_enc_reg_backup_fail)${NC}"; return 1; }
    local _t=''
    local -a _attempted_tags=()
    for _t in "${_reg_tags[@]}"; do
        _attempted_tags+=("$_t")
        if ! users_reg_ensure xray "$_t"; then
            _reg_restore_ok=1
            _vless_enc_reg_restore "$_reg_bak_dir" "${_attempted_tags[@]}" || _reg_restore_ok=0
            _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"
            if (( _reg_restore_ok == 1 )); then
                rm -rf -- "$_reg_bak_dir"
            else
                msg "${RED}$(tprintf vless_enc_rollback_partial "user registry not restored; snapshot kept at $_reg_bak_dir")${NC}"
            fi
            msg "${RED}$(tprintf vless_enc_reg_fail "$_t")${NC}"
            return 1
        fi
    done
    refresh_subscription_after_deploy || {
        _reg_restore_ok=1
        _vless_enc_reg_restore "$_reg_bak_dir" "${_reg_tags[@]}" || _reg_restore_ok=0
        _vless_enc_rollback_enable "$_enc_bak" "${_allowed_ports[@]:-}"
        if (( _reg_restore_ok == 1 )); then
            rm -rf -- "$_reg_bak_dir"
        else
            msg "${RED}$(tprintf vless_enc_rollback_partial "user registry not restored; snapshot kept at $_reg_bak_dir")${NC}"
        fi
        return 1
    }
    # C12: refresh the auto-recovery desired config now that the
    # live config and .env agree; best-effort, never fails the deploy.
    _xrc_publish_desired_config >/dev/null 2>&1 || true
    # Success message mentions only the ENC ports actually built.
    if (( _has_vision_enc == 1 && _has_xhttp_enc == 1 )); then
        msg "${GREEN}$(tprintf vless_enc_enabled_with_xhttp "${VLESS_ENC_PORT:-}" "${VLESS_ENC_XHTTP_PORT:-}")${NC}"
    elif (( _has_xhttp_enc == 1 )); then
        msg "${GREEN}$(tprintf vless_enc_enabled_xhttp_only "${VLESS_ENC_XHTTP_PORT:-}")${NC}"
    else
        msg "${GREEN}$(tprintf vless_enc_enabled "${VLESS_ENC_PORT:-}")${NC}"
    fi
    # D-leg follow-up: the two-link note is only true when both ENC
    # inbounds were built; a single-template enable has one ENC link.
    if (( _has_vision_enc == 1 && _has_xhttp_enc == 1 )); then
        msg "${YELLOW}$(tr_msg vless_enc_note)${NC}"
    else
        msg "${YELLOW}$(tr_msg vless_enc_note_single)${NC}"
    fi
    rm -f -- "$_enc_bak"
    rm -rf -- "$_reg_bak_dir"
    return 0
}

# Disable the opt-in: remove only the two ENC inbounds (rollback
# never reissues the compatible link). The pair file and the ports
# are kept, so a later re-enable restores the same pair. rc 0 =
# disabled (or already disabled), rc 1 = failed.
vless_enc_disable() {
    [[ -x /usr/local/bin/xray ]] || { msg "${RED}$(tr_msg vless_enc_no_xray)${NC}"; return 1; }
    [[ -f "$XRAY_SLOT_CFG" && ! -L "$XRAY_SLOT_CFG" ]] || { msg "${RED}$(tr_msg vless_enc_no_xray)${NC}"; return 1; }
    # R5-19: ABOX_ENV may be unset (nounset). R5-18: an existing .env
    # that fails to load refuses the disable.
    if [[ -f "${ABOX_ENV:-/etc/ddr/.env}" ]]; then
        load_abox_env "${ABOX_ENV:-/etc/ddr/.env}" 2>/dev/null || return 1
    fi
    local _arr_file
    _arr_file=$(mktemp /tmp/A-Box-vless-enc-arr.XXXXXX) || return 1
    printf '[]' > "$_arr_file" || { rm -f -- "$_arr_file"; return 1; }
    # R5-04/R5-16(A)/R5-17: disable must revoke the firewall rules the
    # enable added for the saved ENC ports. Only numeric in-range ports
    # are attempted (a stale non-numeric saved port names no rule the
    # allow path could have opened).
    # GPT re-review: revoke the rules BEFORE removing the inbounds, so a
    # failed removal refuses the disable with the service untouched (the
    # old order removed the inbounds first and left a partial disable:
    # inbounds gone, one rule possibly remaining, flag still enabled).
    # Removal is idempotent on every backend, so a retry after a refused
    # disable reaches the remaining rule.
    local -a _rm_ports=() _revoked=() _live_ports=()
    local _dp='' _lp='' _seen=0 _stripped='' _cfg_read=0 _jq_out=''
    # CD-06 (20261203): saved ports can be stale (an edited .env, or
    # a port since taken by another inbound); the live ENC inbounds
    # are the authority. Collect the live ENC ports first; when the
    # live config is readable, ONLY the live ports are revoked, so a
    # stale saved port that another inbound now serves is never
    # revoked. When the live config cannot be read at all, fall back
    # to the saved ports so a disable still revokes the ENC rules it
    # knows about.
    # GPT-REV-G4-02 (20261203): "readable" must mean the jq query
    # SUCCEEDED, not just that comment-stripping succeeded. A
    # malformed config strips fine but makes jq fail; the old
    # `|| true` discarded jq's status, so a failed/partial query was
    # read as a valid empty list and the disable revoked nothing (or
    # only the ports emitted before the failure). Capture the query
    # output and its rc first: only a successful query sets _cfg_read.
    # A failed query (malformed JSON, missing jq) falls back to the
    # saved ports, like an unreadable config. A successful query with
    # no ENC inbounds is a genuine empty list.
    if [[ -f "$XRAY_SLOT_CFG" && ! -L "$XRAY_SLOT_CFG" ]]; then
        if _stripped=$(jsonc_strip_comments "$XRAY_SLOT_CFG" 2>/dev/null); then
            if _jq_out=$(jq -r '.inbounds[]? | select(.tag == "vision-enc" or .tag == "xhttp-enc") | .port | if type == "number" then tostring elif type == "string" then . else empty end' <<< "$_stripped" 2>/dev/null); then
                _cfg_read=1
                while IFS= read -r _lp; do
                    [[ -n "$_lp" ]] || continue
                    # Q2-4 (GPT assembly review, 20261203): a live port
                    # entry may be a range or comma list (see NEW-02);
                    # expand it into numeric members so every opened
                    # port is revoked, not just single-number entries.
                    while IFS= read -r _mp; do
                        [[ -n "$_mp" ]] || continue
                        _seen=0
                        if (( ${#_live_ports[@]} > 0 )); then
                            for _dp in "${_live_ports[@]}"; do [[ "$_dp" == "$_mp" ]] && _seen=1; done
                        fi
                        (( _seen == 0 )) && _live_ports+=("$_mp")
                    done < <(_xrc_port_entry_members "$_lp")
                done <<< "$_jq_out"
            fi
        fi
    fi
    if (( _cfg_read == 1 )); then
        _rm_ports=("${_live_ports[@]}")
    else
        for _lp in "${VLESS_ENC_PORT:-}" "${VLESS_ENC_XHTTP_PORT:-}"; do
            [[ -n "$_lp" ]] || continue
            [[ "$_lp" =~ ^[0-9]+$ ]] || continue
            (( 10#$_lp >= 1 && 10#$_lp <= 65535 )) || continue
            _rm_ports+=("$_lp")
        done
    fi
    if (( ${#_rm_ports[@]} > 0 )); then
        for _dp in "${_rm_ports[@]}"; do
            remove_abox_native_firewall_rule "$_dp" tcp || { rm -f -- "$_arr_file"; return 1; }
            _revoked+=("$_dp")
        done
    fi
    _vless_enc_apply_inbounds "$XRAY_SLOT_CFG" "$_arr_file" || {
        # Best effort: re-open the rules just revoked so a failed
        # disable leaves the ENC service reachable as before. Saved
        # ports re-open through the ENC guard; a live-only (drifted)
        # port cannot be re-opened through it and stays closed.
        if (( ${#_revoked[@]} > 0 )); then
            for _dp in "${_revoked[@]}"; do allow_enc_tcp_if_present "$_dp" >/dev/null 2>&1 || true; done
        fi
        rm -f -- "$_arr_file"; return 1; }
    rm -f -- "$_arr_file"
    VLESS_ENC='0'
    # R5-18: a failed persist refuses the disable (no "disabled" message).
    env_set_value VLESS_ENC '0' || return 1
    # C12: refresh the auto-recovery desired config now that the
    # live config and .env agree; best-effort, never fails the deploy.
    _xrc_publish_desired_config >/dev/null 2>&1 || true
    # CD-12 (20261203): a failed subscription refresh must refuse the
    # disable too -- the subscription still advertises the deleted ENC
    # inbounds, so reporting success would leave a live inconsistency
    # behind. (The enable path already fails on refresh failure.)
    refresh_subscription_after_deploy || return 1
    msg "${GREEN}$(tr_msg vless_enc_disabled)${NC}"
    return 0
}

# Print the opt-in state. rc 0 always (state is informational).
# R5-20: the configured flag is cross-checked against the runtime --
# the live-config ENC tags, the xray service state, and (when the flag
# is off) residual firewall rules for the ENC ports. A mismatch is
# qualified, never reported as a definite operational state.
vless_enc_status() {
    local _load_ok=1 _flag='' _runtime_ok=1
    # R5-19: ABOX_ENV may be unset (nounset).
    if [[ -f "${ABOX_ENV:-/etc/ddr/.env}" ]]; then
        load_abox_env "${ABOX_ENV:-/etc/ddr/.env}" 2>/dev/null || _load_ok=0
    fi
    _flag="${VLESS_ENC:-0}"
    local _has_vision_enc=0 _has_xhttp_enc=0 _stripped='' _tags_known=0 _jrc=0
    if [[ -n "${XRAY_SLOT_CFG:-}" && -f "$XRAY_SLOT_CFG" && ! -L "$XRAY_SLOT_CFG" ]]; then
        _stripped=$(jsonc_strip_comments "$XRAY_SLOT_CFG" 2>/dev/null) || _stripped=''
        if [[ -n "$_stripped" ]]; then
            # GPT review: an unreadable config (strip empty, jq
            # error) left both tag flags zero, which the OFF branch
            # read as "confirmed absent" and printed unqualified.
            # Track whether the tags were actually determined (jq
            # rc 0 = present, 1 = absent, anything else = unknown);
            # unknown tags qualify the status as configured-state-only.
            _tags_known=1
            jq -e 'any(.inbounds[]?; .tag == "vision-enc")' <<< "$_stripped" >/dev/null 2>&1; _jrc=$?
            case "$_jrc" in 0) _has_vision_enc=1 ;; 1) _has_vision_enc=0 ;; *) _tags_known=0 ;; esac
            jq -e 'any(.inbounds[]?; .tag == "xhttp-enc")' <<< "$_stripped" >/dev/null 2>&1; _jrc=$?
            case "$_jrc" in 0) _has_xhttp_enc=1 ;; 1) _has_xhttp_enc=0 ;; *) _tags_known=0 ;; esac
        fi
    fi
    (( _tags_known == 1 )) || _runtime_ok=0
    if [[ "$_flag" == '1' ]]; then
        # ON requires at least one ENC inbound in the live config and
        # a running xray service; otherwise the "enabled" claim is
        # not backed by the runtime.
        (( _has_vision_enc == 1 || _has_xhttp_enc == 1 )) || _runtime_ok=0
        is_service_running xray 2>/dev/null || _runtime_ok=0
    else
        # OFF requires no ENC inbound and no residual firewall rule
        # for either ENC port.
        (( _has_vision_enc == 0 && _has_xhttp_enc == 0 )) || _runtime_ok=0
        _vless_enc_fw_residual "${VLESS_ENC_PORT:-}" && _runtime_ok=0
        _vless_enc_fw_residual "${VLESS_ENC_XHTTP_PORT:-}" && _runtime_ok=0
    fi
    if [[ "$_flag" == '1' ]]; then
        # F-S1-02 residual (LIM-FS102-2): name only the legs the live
        # config actually has (mirroring the enable success message).
        # The old code always printed both .env ports, so a
        # vision-only deploy claimed an XHTTP-ENC port 20414 that has
        # no inbound. No leg at all (flag set, config empty) keeps the
        # legacy two-port line; the unverified note below already fires
        # there via _runtime_ok=0.
        if (( _has_vision_enc == 1 && _has_xhttp_enc == 1 )); then
            msg "$(tprintf vless_enc_status_on "${VLESS_ENC_PORT:-}" "${VLESS_ENC_XHTTP_PORT:-}")"
        elif (( _has_xhttp_enc == 1 )); then
            msg "$(tprintf vless_enc_status_on_xhttp "${VLESS_ENC_XHTTP_PORT:-}")"
        elif (( _has_vision_enc == 1 )); then
            msg "$(tprintf vless_enc_status_on_vision "${VLESS_ENC_PORT:-}")"
        else
            msg "$(tprintf vless_enc_status_on "${VLESS_ENC_PORT:-}" "${VLESS_ENC_XHTTP_PORT:-}")"
        fi
    else
        msg "$(tr_msg vless_enc_status_off)"
    fi
    if (( _load_ok == 0 || _runtime_ok == 0 )); then
        msg "${YELLOW}$(tr_msg vless_enc_status_unverified)${NC}"
    fi
    return 0
}

# ============ Xray API hot-reload (Version A experiment, 233boy style) ============
# Control plane: 127.0.0.1:10085 ONLY. The gRPC API has no authentication, so the
# address is a hardcoded constant here and in build_xray_config -- never derived
# from wildcard_listen_address, never 0.0.0.0, never ::.
XRAY_API_SERVER='127.0.0.1:10085'
XRAY_API_PORT='10085'

# Returns 0 if the Xray API endpoint answers on loopback.
xray_api_available() {
    [[ -x /usr/local/bin/xray ]] || return 1
    is_service_running xray 2>/dev/null || return 1
    local pid
    pid=$(managed_service_pid xray 2>/dev/null || true)
    pid=${pid%%$'\n'*}
    [[ -n "$pid" ]] || return 1
    if command -v ss >/dev/null 2>&1; then
        # No -q: grep reads the whole listing, so no SIGPIPE under
        # pipefail can turn a found api socket into a false negative.
        ss -tlnp 2>/dev/null | grep -E ":${XRAY_API_PORT}[[:space:]].*pid=${pid}," >/dev/null
        return $?
    fi
    # Loopback-only TCP probe; never touches the network. The probe
    # runs in a subshell, so its fd 3 dies with it: nothing to close
    # here, and a bare exec close would only redirect stderr to
    # /dev/null for the rest of the process.
    (exec 3<>/dev/tcp/127.0.0.1/10085) >/dev/null 2>&1 || return 1
    return 0
}

# Low-level: push ONE inbound object to the running Xray via gRPC API.
# $1 = path to a JSON file containing a single inbound OBJECT (not an array).
# Prints nothing; returns 0 on success, 1 on failure (caller falls back).
xray_api_add_inbound() {
    local json_file="$1"
    [[ -n "$json_file" && -f "$json_file" && ! -L "$json_file" ]] || return 1
    [[ -x /usr/local/bin/xray ]] || return 1
    # The object must carry a usable, non-reserved tag.
    local tag
    tag=$(jq -r '.tag // empty' "$json_file" 2>/dev/null) || return 1
    [[ -n "$tag" && "$tag" != 'api' ]] || return 1
    # adi loads a config document (inbounds array), not a bare object:
    # a bare object adds zero inbounds yet can exit 0, so wrap it.
    local doc
    # R16-F08-02: create the .json target directly with mktemp
    # (O_CREAT|O_EXCL, random suffix). The old reserve+mv derived a
    # predictable "$doc.json" name from the bare mktemp path, and a
    # pre-planted FIFO there blocked the noclobber redirect forever.
    local _adi_d=''
    _adi_d=$(mktemp -d /tmp/A-Box-xray-adi.XXXXXX) || return 1
    doc="$_adi_d/adi.json"
    if ! jq -s '{inbounds: .}' "$json_file" > "$doc" 2>/dev/null; then rm -f "$doc"; rm -rf -- "$_adi_d"; return 1; fi
    if ! jq -e '.inbounds | length == 1' "$doc" >/dev/null 2>&1; then rm -f "$doc"; rm -rf -- "$_adi_d"; return 1; fi
    if ! /usr/local/bin/xray api adi --server="$XRAY_API_SERVER" "$doc" >/dev/null 2>&1; then rm -f "$doc"; rm -rf -- "$_adi_d"; return 1; fi
    rm -f "$doc"; rm -rf -- "$_adi_d"
    return 0
}

# Ensure an Xray-family config carries the stats/policy blocks and the
# loopback API inbound that per-user accounting (fix47) relies on.
# Idempotent. Used when the multi-user manager first touches a config
# that predates fix47 (standalone-only slot configs). Callers
# snapshot first and validate with the core's -test
# afterwards; this helper only transforms and atomically installs.
# $1 = config path, $2 = api port (10085 normal slot).
xray_ensure_stats() {
    local cfg="$1" api_port="${2:-10085}" tmp=''
    [[ -f "$cfg" && ! -L "$cfg" ]] || return 1
    # 04c1-M1: the live config may carry // or /* */ comments (Xray
    # accepts JSONC); strip them before jq, like xray_hot_add_inbound
    # does -- bare jq rejects a commented config at both steps below.
    if jsonc_strip_comments "$cfg" 2>/dev/null | jq -e --argjson ap "$api_port" '
        def abox_loopback_rule:
            {type:"field", ip:["127.0.0.0/8","::1/128"], outboundTag:"block"};
        def abox_api_rule($t):
            {type:"field", inboundTag:[$t], outboundTag:$t};
        (.api.tag // "api") as $t
        | abox_loopback_rule as $guard
        | abox_api_rule($t) as $control
        | (.policy.levels // {}) as $levels
        | (([.. | objects | .level? // empty] | unique) as $reflevels
           | (.stats != null)
           and (.policy.levels."0".statsUserUplink == true)
           and (.policy.levels."0".statsUserDownlink == true)
           and ([(.policy.levels // {}) | to_entries[] | select(.value.statsUserUplink != true or .value.statsUserDownlink != true)] | length == 0)
           and ([$reflevels[] | select(($levels[(. | tostring)] // {}).statsUserUplink != true or ($levels[(. | tostring)] // {}).statsUserDownlink != true)] | length == 0)
           and (.policy.system.statsInboundUplink == true)
           and (.policy.system.statsInboundDownlink == true)
           and ((.api.services // []) | index("StatsService") != null)
           and ( ( ([.inbounds[]? | select(.tag == $t and .port == $ap and .protocol == "dokodemo-door" and .listen == "127.0.0.1")] | length > 0)
                   and ([.outbounds[]? | select(.tag == $t)] | length > 0)
                   and ([.routing.rules[]? | select(.outboundTag == $t)] | length > 0) )
                 or (.api.listen == ("127.0.0.1:" + ($ap | tostring))) )
           and ($t != "block")
           # q06-N2 (R-P): same guard property as
           # xray_apply_loopback_guard -- IPOnDemand, or IPIfNonMatch
           # with no surviving rule that can match a domain
           # destination in the first pass (no ip condition).
           and (((.routing.domainStrategy // "AsIs") == "IPOnDemand")
                or (((.routing.domainStrategy // "AsIs") == "IPIfNonMatch")
                    and ([.routing.rules[]? | select(. != $guard and . != $control) | objects | select(((.ip // []) | length) == 0)] | length) == 0))
           and (
               [.outbounds[]? | select(.tag == "block")] as $blocks
               | (($blocks | length) == 1
                  and $blocks[0].protocol == "blackhole")
           )
           and (
               if .api.listen != null then
                   # H1 (04c1): the loopback routing rule does not protect
                   # .api.listen -- it is an independent gRPC socket, not
                   # traffic through inbounds/routing. A non-loopback
                   # listen (e.g. 0.0.0.0) must fail the fast check so
                   # the normalisation below rewrites it to loopback.
                   (.api.listen == ("127.0.0.1:" + ($ap | tostring)))
                   and (.routing.rules[0] == abox_loopback_rule)
               else
                   (.routing.rules[0] == abox_api_rule($t)
                    and .routing.rules[1] == abox_loopback_rule)
               end
           )
    )
    ' >/dev/null 2>&1; then
        return 0
    fi
    tmp=$(mktemp /tmp/A-Box-xstats.XXXXXX) || return 1
    if ! jsonc_strip_comments "$cfg" 2>/dev/null | jq --argjson ap "$api_port" '
        def abox_loopback_rule:
            {type:"field", ip:["127.0.0.0/8","::1/128"], outboundTag:"block"};
        def abox_api_rule($t):
            {type:"field", inboundTag:[$t], outboundTag:$t};
        (.api.tag // "api") as $t
        | ([.. | objects | .level? // empty] | unique) as $reflevels
        | .stats = (.stats // {})
        | .policy.levels = (((.policy.levels // {}) | with_entries(.value.statsUserUplink = true | .value.statsUserDownlink = true))
            * (reduce $reflevels[] as $lv ({}; .[($lv | tostring)] = {statsUserUplink: true, statsUserDownlink: true}))
            * {"0": {statsUserUplink: true, statsUserDownlink: true}})
        | .policy.system.statsInboundUplink = true
        | .policy.system.statsInboundDownlink = true
        | .api = (.api // {tag:"api", services:["HandlerService","LoggerService","StatsService"]})
        | .api.services = (((.api.services // []) + ["StatsService"]) | unique)
        | (if .api.listen != null then
               .api.listen = ("127.0.0.1:" + ($ap | tostring))
               | .inbounds = ((.inbounds // []) | map(select(.tag != $t or .port != $ap)))
           else
               .inbounds = (([.inbounds[]? | select(.tag == $t)] | if length == 0 then [{listen:"127.0.0.1", port:$ap, protocol:"dokodemo-door", settings:{address:"127.0.0.1"}, tag:$t}] else [.[0] | .listen = "127.0.0.1" | .port = $ap | .protocol = "dokodemo-door"] end) + ([.inbounds[]? | select(.tag != $t)]))
               | (if ([.outbounds[]? | select(.tag == $t)] | length) == 0
                  then .outbounds = ((.outbounds // []) + [{protocol:"freedom", tag:$t}]) else . end)
               | .routing = (.routing // {domainStrategy:"IPOnDemand", rules:[]})
               | (if ([.routing.rules[]? | select(.outboundTag == $t)] | length) == 0
                  then .routing.rules = ([{type:"field", inboundTag:[$t], outboundTag:$t}] + (.routing.rules // [])) else . end)
           end)
        | if $t == "block" then
              error("Xray API tag conflicts with the loopback block tag")
          else . end
        | [.outbounds[]? | select(.tag == "block")] as $blocks
        | if ($blocks | length) == 0 then
              .outbounds = ((.outbounds // []) + [
                  {protocol:"blackhole", tag:"block"}
              ])
          elif (($blocks | length) == 1
                and $blocks[0].protocol == "blackhole") then
              .
          else
              error("Xray outbound tag block is not a unique blackhole outbound")
          end
        | (.api.listen == null) as $legacy_api
        | abox_loopback_rule as $guard
        | abox_api_rule($t) as $control
        | .routing.rules = (
              (if $legacy_api then [$control, $guard] else [$guard] end)
              + (
                  (.routing.rules // [])
                  | map(select(
                      . != $guard
                      and (if $legacy_api then . != $control else true end)
                  ))
              )
          )
        # q06-N2/N4 (R-P): same conditional strategy normalisation
        # as xray_apply_loopback_guard (see there): AsIs / "" always
        # to IPOnDemand; IPIfNonMatch only when a surviving rule
        # without an ip condition could shadow the guard in pass 1.
        | ((.routing.domainStrategy | if . == null or . == "" then "AsIs" else . end)) as $ds
        | if $ds == "AsIs" then .routing.domainStrategy = "IPOnDemand"
          elif $ds == "IPIfNonMatch" and ([.routing.rules[]? | select(. != $guard and . != $control) | objects | select(((.ip // []) | length) == 0)] | length) > 0 then .routing.domainStrategy = "IPOnDemand"
          else . end
    ' > "$tmp"; then rm -f "$tmp"; return 1; fi
    # A stripped-to-empty input makes jq emit nothing with rc 0, and
    # `jq empty` also passes on an empty file: refuse an empty
    # transform output instead of installing an empty config.
    [[ -s "$tmp" ]] || { rm -f "$tmp"; return 1; }
    jq empty "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; return 1; }
    install_file_atomically "$tmp" "$cfg" 600 || { rm -f "$tmp"; return 1; }
    rm -f "$tmp"
    return 0
}

xray_hot_add_inbound() {
    local json_file="$1" cfg='/usr/local/etc/xray/config.json' tmp tmpd tag
    [[ -n "$json_file" && -f "$json_file" && ! -L "$json_file" ]] || return 1
    [[ -f "$cfg" && ! -L "$cfg" ]] || return 1
    tag=$(jq -r '.tag // empty' "$json_file" 2>/dev/null) || return 1
    [[ -n "$tag" && "$tag" != 'api' ]] || return 1
    # M-24(3): the live config may carry // and /* */ comments (Xray
    # accepts JSONC); bare jq rejects it. Strip comments first, like
    # the snapshot path does.
    if jsonc_strip_comments "$cfg" 2>/dev/null | jq -e --arg t "$tag" '.inbounds[]? | select(.tag==$t)' >/dev/null 2>&1; then
        return 1  # duplicate tag already persisted
    fi
    # M-24(1): probe-bind the new inbound's port BEFORE overwriting the
    # live config. `xray run -test` only validates syntax, it never
    # binds: without this, a port already held by another process is
    # only discovered when the api-add fails, after which the restart
    # loads a config that cannot bind and the whole Xray dies. Refuse
    # here instead, leaving disk and the running daemon untouched.
    # (No python3 -> no probe; the api-add + restart fallback below
    # still applies, as before. TCP probe only; the SOCKS UDP twin
    # shares the same port number.)
    local _hot_port='' _hot_listen=''
    _hot_port=$(jq -r '.port // empty' "$json_file" 2>/dev/null || true)
    _hot_listen=$(jq -r '.listen // "0.0.0.0"' "$json_file" 2>/dev/null || true)
    if [[ "$_hot_port" =~ ^[0-9]+$ ]] && command -v python3 >/dev/null 2>&1; then
        python3 -I - "$_hot_listen" "$_hot_port" <<'PY_HOT_BIND' 2>/dev/null || return 1
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
fam = socket.AF_INET6 if ':' in host else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
try:
    s.bind((host, port))
finally:
    s.close()
PY_HOT_BIND
    fi
    tmpd=$(mktemp -d /tmp/A-Box-xray-hotadd.XXXXXX) || return 1
    tmp="$tmpd/config.json"
    # H2 (04c1): the guard below only fixes the disk config. Record
    # whether the pre-merge disk config already carries it: if it does
    # not, the running config (loaded from disk) cannot be proven
    # guarded either, so a successful hot-add must restart onto the
    # guarded disk config instead of returning 0 with the window open.
    # An unreadable config reads as unguarded (fail closed: restart).
    local _hot_pre_guarded=0
    # R27b-H1: the old predicate only checked that the guard rule and a
    # "block" tag EXIST: a rule AFTER a direct allow rule never matches
    # first, and a freedom outbound tagged "block" forwards loopback
    # traffic, yet both read as guarded and skipped the restart. Use
    # the same semantic predicate as xray_ensure_stats: exactly one
    # blackhole "block" outbound, and the guard in the canonical
    # position (first, or second after the API control rule for a
    # legacy dokodemo-door API; first when .api.listen is set). Any
    # other layout reads as unguarded (fail closed: restart).
    # G4-02 (arb-B): the predicate also requires a resolving
    # domainStrategy. With AsIs -- or an absent field, whose Xray
    # default is AsIs -- a domain destination is never resolved for
    # routing, so the guard rule cannot match it and the config reads
    # as unguarded. R-A G-N2: only IPOnDemand counts as resolving.
    # IPIfNonMatch resolves ONLY when no rule matches the first pass,
    # so any later domain rule wins pass 1 and the guard never sees
    # the resolved loopback IP; it must not be treated as equivalent.
    # q06-N2 (R-P): except when no surviving rule can match a domain
    # destination in the first pass (every other rule carries an ip
    # condition): then pass 2 re-evaluates from the top and the
    # first-placed guard still wins for loopback IPs, so IPIfNonMatch
    # counts as guarded too -- the same conditional property
    # xray_apply_loopback_guard enforces.
    if jsonc_strip_comments "$cfg" 2>/dev/null | jq -e '
        def abox_loopback_rule:
            {type: "field", ip: ["127.0.0.0/8", "::1/128"], outboundTag: "block"};
        def abox_api_rule($t):
            {type: "field", inboundTag: [$t], outboundTag: $t};
        (.api.tag // "api") as $t
        | abox_loopback_rule as $guard
        | abox_api_rule($t) as $control
        | ($t != "block")
          and (((.routing.domainStrategy // "AsIs") == "IPOnDemand")
               or (((.routing.domainStrategy // "AsIs") == "IPIfNonMatch")
                   and ([.routing.rules[]? | select(. != $guard and . != $control) | objects | select(((.ip // []) | length) == 0)] | length) == 0)))
          and (([.outbounds[]? | select(.tag == "block")] as $blocks
                | ($blocks | length) == 1 and $blocks[0].protocol == "blackhole")
          and (if .api.listen != null then (.routing.rules[0] == $guard)
               elif ([.routing.rules[]? | select(. == $control)] | length) > 0 then
                   (.routing.rules[0] == $control and .routing.rules[1] == $guard)
               else (.routing.rules[0] == $guard) end))
    ' >/dev/null 2>&1; then
        _hot_pre_guarded=1
    fi
    if ! jsonc_strip_comments "$cfg" 2>/dev/null | jq --slurpfile nb "$json_file" '.inbounds += $nb' > "$tmp" 2>/dev/null; then
        rm -f "$tmp"; rm -rf "$tmpd"; return 1
    fi
    jq empty "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; rm -rf "$tmpd"; return 1; }
    # H-07: enforce the loopback guard on the merged config before
    # validation; refuse to install an unguarded config.
    xray_apply_loopback_guard "$tmp" || { rm -f "$tmp"; rm -rf "$tmpd"; return 1; }
    # D1 (gate extension): refuse a merged config with two inbounds on
    # the same (listen, transport, port) -- the prompt only sees live
    # listeners, so a stopped service would otherwise let a duplicate
    # port through to the restart. Runs before run -test (which does
    # not bind and cannot catch this); the probe-bind above is TCP-only
    # and passes when nothing is listening.
    if ! check_merged_inbounds_no_port_conflict "$tmp" xray; then printf '%s\n' 'Refusing to install a config with two inbounds on the same address/port (see above); choose a different SOCKS5 port and run the deploy again.' >&2; rm -f "$tmp"; rm -rf "$tmpd"; return 1; fi
    if [[ -x /usr/local/bin/xray ]]; then
        XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -config "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; rm -rf "$tmpd"; return 1; }
    fi
    install_file_atomically "$tmp" "$cfg" 600 || { rm -f "$tmp"; rm -rf "$tmpd"; return 1; }
    prepare_abox_runtime_permissions xray || {
        rm -f "$tmp"
        rm -rf "$tmpd"
        return 1
    }
    rm -f "$tmp"; rm -rf "$tmpd"
    # Hot path first: no connection drop. Fallback: restart (old behavior).
    if xray_api_available && xray_api_add_inbound "$json_file"; then
        if (( _hot_pre_guarded == 0 )); then
            # H2 (04c1): disk is guarded now, but the running config was
            # never proven guarded -- restart so live loads the guarded
            # config. Otherwise the new inbound stays reachable via the
            # old unguarded routes (incl. the unauthenticated loopback
            # API) until the next restart.
            restart_service_soft xray
            return $?
        fi
        return 0
    fi
    restart_service_soft xray
}

# High-level: remove an inbound from disk config AND from the running Xray.
# $1 = inbound tag (never "api").
# Fallback: if the API call fails, restart_service_soft picks up the persisted
# config, so the change is never lost and existing behavior is preserved.
# R7-05B: enforce the loopback guard on a sing-box config file in place.
# Prepends [{action:"resolve"}, {ip_cidr:[loopbacks], action:"reject"}]
# to .route.rules (idempotent: no-op when the guard pair is already
# present once, either at the front or in the built position just after
# the sniff rule). Refuses non-object configs and non-array route.rules.
# The input file is never modified on failure.
# N4 (followup5 D-leg, same root cause as 4e83495-line S2-NEW-03):
# build_singbox_config emits the base rules sniff-first
# ([sniff, resolve, loopback-reject, bittorrent-reject]), so the old
# "[0:2] == guard" check never matched a fresh build and the first
# apply prepended a second guard pair (live 6 rules vs baseline 4);
# routing_apply_live keeps non-state rules, so the duplicate survived
# warp_undeploy and clear_all. A missing / partial / duplicated guard
# is therefore rebuilt as exactly one pair at the front, which also
# repairs an already-duplicated live config on the next apply
# (warp_undeploy included); a single intact pair is left untouched
# in place.
# D-leg OBS-04: the guard pair alone is not the baseline. After a
# prune, the first independent-instance deploy seeds a minimal
# config with no .route at all, and this guard only ever added the
# pair -- so live route rules sat at 2 (sniff and bittorrent-reject
# missing) until a full-stack rebuild. Enforce the whole 4-rule
# baseline build_singbox_config emits ([sniff, resolve,
# loopback-reject, bittorrent-reject]) instead: every apply rebuilds
# the rules as the baseline followed by the surviving non-baseline
# rules, in order. A config that is already canonical rebuilds to
# itself, so healthy configs are untouched; a duplicated baseline
# (extra guard-pair copies after the first four) collapses to one.
# The fail-closed refusals above are unchanged.
singbox_apply_loopback_guard() {
    local src="$1" _tmp _dir
    [[ -f "$src" && ! -L "$src" ]] || return 1
    _dir=$(dirname -- "$src") || return 1
    _tmp=$(mktemp "$_dir/.A-Box-sb-guard.XXXXXX") || return 1
    if ! jq '
        [
          {network: ["tcp"], action: "sniff"},
          {action: "resolve"},
          {ip_cidr: ["127.0.0.0/8", "::1/128"], action: "reject"},
          {protocol: "bittorrent", action: "reject"}
        ] as $base
        | if type != "object" then error("sing-box config must be an object") else . end
        | if .route == null then .route = {} elif (.route | type) != "object" then error("sing-box route must be an object") else . end
        | if .route.rules == null then .route.rules = [] elif (.route.rules | type) != "array" then error("sing-box route.rules must be an array") else . end
        # OBS-3 (D1): $base[0] must be exactly what build_singbox_config
        # emits ({network:["tcp"], action:"sniff"}). The old
        # {protocol:"tcp", action:"sniff"} never matched it, so every
        # routing_apply_live prepended a second sniff rule and the
        # duplicate survived warp_undeploy and clear_all. The legacy
        # protocol-form sniff is collapsed as well, so configs already
        # duplicated by the old guard repair to canonical on next apply.
        | .route.rules = ($base + (.route.rules | map(select(. != $base[0] and . != $base[1] and . != $base[2] and . != $base[3] and . != {protocol: "tcp", action: "sniff"}))))
    ' "$src" > "$_tmp" 2>/dev/null; then rm -f -- "$_tmp"; return 1; fi
    # R27b-M2: a stripped-to-empty input makes jq emit nothing with rc
    # 0, and `jq empty` also passes on an empty file: refuse an empty
    # transform output instead of installing an empty config (same fix
    # as xray_ensure_stats).
    [[ -s "$_tmp" ]] || { rm -f -- "$_tmp"; return 1; }
    jq empty "$_tmp" >/dev/null 2>&1 || { rm -f -- "$_tmp"; return 1; }
    chmod 600 "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$src" || { rm -f -- "$_tmp"; return 1; }
    cn_sync_json_config singbox "$src"
}

# H-07: enforce the loopback guard on an Xray config file in place.
# Ensures .routing.rules carries {type:"field", ip:["127.0.0.0/8",
# "::1/128"], outboundTag:"block"} and .outbounds carries a blackhole
# outbound tagged "block" (idempotent: no-op when both already
# present in the canonical order). Standalone configs have no api
# inbound, so the rule is a pure IP block (unlike the main stack,
# whose first rule lets the api inbound through). Refuses non-object
# configs and non-array routing.rules/outbounds. The input file is
# never modified on failure.
# q06-N2 (R-P): the domainStrategy rewrite below is conditional,
# not global. IPIfNonMatch is preserved when no surviving rule can
# match a domain destination in the first pass (every other rule
# carries an ip condition, so the second pass re-evaluates from the
# top and the guard -- now first -- wins for loopback IPs). It is
# rewritten to IPOnDemand only when a rule without an ip condition
# (domain/geosite/port/inboundTag/...) could win pass 1 and shadow
# the guard; there the precedence change is unavoidable -- under
# IPOnDemand an ip rule above a domain rule matches first, where
# under IPIfNonMatch the domain rule won -- and is accepted as the
# cost of an effective guard. AsIs (and "" / absent, which Xray reads
# as AsIs -- q06-N4) never resolves domains for routing, so it is
# always rewritten: otherwise the guard IP rule could never match a
# domain destination.
# q06-N3 (R-P): scope limit -- this guard constrains ROUTING-TIME
# resolution only. domainStrategy (even IPOnDemand) tells Xray when
# to resolve a domain to match routing rules; it does not bind the
# address the outbound dials. Per Xray routing docs, "Regardless of
# whether resolution occurs, the routing system will not affect the
# actual destination address"; app/dispatcher PickRoute returns only
# the outbound tag and the handler re-resolves the original domain at
# dial time. A domain cleared as public at routing time can therefore
# still resolve to loopback at dial time (rebinding / split
# resolvers). Xray exposes no knob to pin the routing-time answer to
# the dial, so no code in this function can close that window; the
# guard is a routing check, not a dial-time guarantee. (Arb
# fx-q06-n3 demonstrates the bypass with a two-hop setup; a
# single-Xray TOCTOU could not be reproduced in the sandbox.)
xray_apply_loopback_guard() {
    local src="$1" _tmp _dir
    [[ -f "$src" && ! -L "$src" ]] || return 1
    _dir=$(dirname -- "$src") || return 1
    _tmp=$(mktemp "$_dir/.A-Box-xray-guard.XXXXXX") || return 1
    if ! jq '
        {type: "field", ip: ["127.0.0.0/8", "::1/128"], outboundTag: "block"} as $rule
        | {protocol: "blackhole", tag: "block"} as $blk
        | if type != "object" then error("xray config must be an object") else . end
        | if .routing == null then .routing = {} elif (.routing | type) != "object" then error("xray routing must be an object") else . end
        | if .routing.rules == null then .routing.rules = [] elif (.routing.rules | type) != "array" then error("xray routing.rules must be an array") else . end
        | if .outbounds == null then .outbounds = [] elif (.outbounds | type) != "array" then error("xray outbounds must be an array") else . end
        # R27b-H1/M1: the old existence-only logic (prepend the rule
        # when absent, add a blackhole when no "block" tag exists) did
        # not enforce the guard: a rule AFTER a direct allow rule never
        # matches first, and a freedom outbound tagged "block" forwards
        # loopback traffic. Normalise like xray_ensure_stats: the
        # block outbound must be a unique blackhole (else error), and
        # the guard sits first -- or second, after the canonical API
        # control rule when one exists (a legacy dokodemo-door API
        # inbound routes 127.0.0.1 through it; prepending the guard
        # ahead of it blackholes the API itself after restart).
        | (.api.tag // "api") as $t
        | {type: "field", inboundTag: [$t], outboundTag: $t} as $control
        | if $t == "block" then error("Xray API tag conflicts with the loopback block tag") else . end
        | [.outbounds[]? | select(.tag == "block")] as $blocks
        | if ($blocks | length) == 0 then .outbounds += [$blk]
          elif (($blocks | length) == 1 and $blocks[0].protocol == "blackhole") then .
          else error("Xray outbound tag block is not a unique blackhole outbound") end
        | (.api.listen == null) as $legacy_api
        | (if $legacy_api then ([.routing.rules[]? | select(. == $control)] | length) > 0 else false end) as $has_control
        | .routing.rules = (
              (if $has_control then [$control, $rule] else [$rule] end)
              + (.routing.rules | map(select(. != $rule and (if $has_control then . != $control else true end))))
          )
        # G4-02 (arb-B), q06-N2/N4 (R-P): normalize
        # .routing.domainStrategy. With AsIs (the Xray default when
        # the field is absent -- and, per Xray-core
        # infra/conf/router.go getDomainStrategy(), when it is the
        # empty string "", which the jq `//` operator does NOT replace), a domain
        # destination is never resolved for routing, so the loopback
        # IP rule above never matches it and the domain can resolve
        # to loopback at the outbound stage; "" is therefore treated
        # exactly like AsIs here. R-A G-N2: IPIfNonMatch is NOT
        # equally safe -- it resolves only when no rule matches the
        # first pass, so any later rule that can match a domain
        # destination without an IP (domain/geosite/port/inboundTag/
        # ...) wins pass 1 and the guard never sees the resolved
        # loopback IP. But rewriting it globally also changes the
        # precedence of the user-supplied rules (an ip rule above a
        # domain rule matches first under IPOnDemand, where the
        # domain rule won under IPIfNonMatch). Rewrite IPIfNonMatch
        # only when such a shadowing rule survives after the guard
        # prepend (the API control rule excepted: it matches only
        # the loopback-local API inbound); otherwise preserve it --
        # with no shadowing rule, pass 2 re-evaluates from the top
        # and the first-placed guard still wins for loopback IPs.
        # Any other explicit value is preserved, as before.
        | ((.routing.domainStrategy | if . == null or . == "" then "AsIs" else . end)) as $ds
        | if $ds == "AsIs" then .routing.domainStrategy = "IPOnDemand"
          elif $ds == "IPIfNonMatch" and ([.routing.rules[]? | select(. != $rule and . != $control) | objects | select(((.ip // []) | length) == 0)] | length) > 0 then .routing.domainStrategy = "IPOnDemand"
          else . end
    ' "$src" > "$_tmp" 2>/dev/null; then rm -f -- "$_tmp"; return 1; fi
    # R27b-M2: a stripped-to-empty input makes jq emit nothing with rc
    # 0, and `jq empty` also passes on an empty file: refuse an empty
    # transform output instead of installing an empty config (same fix
    # as xray_ensure_stats).
    [[ -s "$_tmp" ]] || { rm -f -- "$_tmp"; return 1; }
    jq empty "$_tmp" >/dev/null 2>&1 || { rm -f -- "$_tmp"; return 1; }
    chmod 600 "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$src" || { rm -f -- "$_tmp"; return 1; }
    cn_sync_json_config xray "$src"
}

build_singbox_config() {
    local mode="$1" inbounds_json ka_obj cert_cn='localhost' out="${2:-/etc/sing-box/config.json}" tmp_out listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    [[ -n "${HY2_DOMAIN:-}" ]] && cert_cn="$HY2_DOMAIN"
    if [[ "${ENABLE_KEEPALIVE:-}" == true ]]; then ka_obj='{"tcp_keep_alive":"45s","tcp_keep_alive_interval":"45s"}'; else ka_obj='{}'; fi
    # HY2_UP/HY2_DOWN are client-facing rates. On the server endpoint,
    # server up == client download and server down == client upload, so the
    # values intentionally map to up_mbps=HY2_DOWN and down_mbps=HY2_UP.
    inbounds_json=$(jq -n \
        --arg mode "$mode" --rawfile uuid <(printf '%s' "${UUID:-}") --arg listen_addr "$listen_addr" \
        --arg v_sni "${VISION_SNI:-${VLESS_SNI:-${ABOX_AUTO_SNI_SELECTED:-}}}" \
        --arg x_sni "${XHTTP_SNI:-${VLESS_SNI:-${ABOX_AUTO_SNI_SELECTED:-}}}" \
        --rawfile pk <(printf '%s' "${PK:-}") --rawfile sid <(printf '%s' "${SHORT_ID:-}") \
        --argjson vport "${VLESS_PORT:-443}" --argjson hy2port "${HY2_BASE_PORT:-443}" --argjson ssport "${SS_PORT:-8443}" \
        --argjson hy2up "${HY2_DOWN:-1000}" --argjson hy2down "${HY2_UP:-100}" \
        --rawfile hy2pass <(printf '%s' "${HY2_PASS:-}") --rawfile hy2obfs <(printf '%s' "${HY2_OBFS:-}") --arg cert_cn "$cert_cn" \
        --arg masq "${HY2_MASQ_URL:-https://www.samsung.com/}" --rawfile ss_pass <(printf '%s' "${SS_PASS:-}") --argjson ka "$ka_obj" --arg ss_impl "${SS_IMPL:-}" --arg hy2_impl "${HY2_IMPL:-}" '
        def vision($tag):
          ({tag:$tag, type:"vless", listen:$listen_addr, listen_port:$vport, tcp_fast_open:true,
            users:[{uuid:$uuid, flow:"xtls-rprx-vision"}],
            tls:{enabled:true, server_name:$v_sni, reality:{enabled:true, handshake:{server:$v_sni, server_port:443}, private_key:$pk, short_id:[$sid]}}} + $ka);
        def hy2($tag):
          {tag:$tag, type:"hysteria2", listen:$listen_addr, listen_port:$hy2port, up_mbps:$hy2up, down_mbps:$hy2down,
            obfs:{type:"salamander", password:$hy2obfs}, users:[{password:$hy2pass}],
            tls:{enabled:true, server_name:$cert_cn, alpn:["h3"], certificate_path:"/etc/sing-box/hy2.crt", key_path:"/etc/sing-box/hy2.key"}, masquerade:$masq};
        def ss($tag):
          ({tag:$tag, type:"shadowsocks", listen:$listen_addr, listen_port:$ssport, tcp_fast_open:true,
            method:"2022-blake3-aes-128-gcm", password:$ss_pass} + $ka);
        []
        | if ($mode|contains("VISION")) or ($mode|contains("ALL")) or $mode == "VLESS_SS" then . + [vision("vision")] else . end
        | if (($mode|contains("HY2")) or ($mode|contains("ALL"))) and $hy2_impl != "native" then . + [hy2("hy2")] else . end
        | if (($mode|contains("SS")) or ($mode|contains("ALL")) or $mode == "VLESS_SS") and $ss_impl != "native" then . + [ss("ss")] else . end') || die "$(tr_msg bs2_inbounds)"
    local out_dir
    out_dir=$(dirname -- "$out")
    [[ ! -L "$out_dir" && ! -L "$out" ]] || die "$(tr_msg bs2_symlink)"
    [[ ! -e "$out_dir" || -d "$out_dir" ]] || die "$(tr_msg bs2_parent)"
    # R9C8-01: $out itself must be a regular file (or absent).
    # Without this, mv installs the generated config INSIDE a
    # pre-existing directory and still reports success.
    [[ ! -e "$out" || -f "$out" ]] || die "Refusing to install build_singbox_config config: output path exists and is not a regular file: $out"
    if [[ "$out" == /etc/sing-box/config.json ]]; then
        prepare_abox_runtime_config_dir sing-box /etc/sing-box || die "$(tr_msg bs2_cfgdir)"
    else
        [[ -d "$out_dir" ]] || install -d -m 755 -- "$out_dir" || die "$(tr_msg bs2_dir)"
    fi
    tmp_out=$(mktemp "$out_dir/.A-Box-singbox-config.XXXXXX") || die "$(tr_msg bs2_tmp)"
    # H-09: save/restore the caller umask (bare umask 077 leaked).
    local _bs_umask
    _bs_umask=$(umask)
    umask 077
    # Merge routing state (WARP / split-routing outbounds + rules); survives redeploys.
    local _rs_ob='[]' _rs_rules='[]'
    if [[ -L "$ROUTING_STATE_FILE" ]]; then
        die 'Routing state file is a symbolic link; refusing to deploy without routing policy.'
    fi
    # R15-F08-03: a path that exists but is not a regular file
    # (directory / FIFO / socket) is damage, not absence: fail
    # closed like a symlink or invalid content instead of
    # silently deploying with an empty routing set.
    if [[ -e "$ROUTING_STATE_FILE" && ! -f "$ROUTING_STATE_FILE" && ! -L "$ROUTING_STATE_FILE" ]]; then
        die 'Routing state path exists but is not a regular file; refusing to deploy without routing policy.'
    fi
    if [[ -f "$ROUTING_STATE_FILE" && ! -L "$ROUTING_STATE_FILE" ]]; then
        jq -e '.version == 1 and (.outbounds | type == "array") and (.rules | type == "array")' "$ROUTING_STATE_FILE" >/dev/null 2>&1 || die 'Routing state file is invalid; refusing to deploy without routing policy.'
        _rs_ob=$(jq -c '[.outbounds[]?.singbox
            | if (.type == "wireguard" and has("server")) then
                ((.pre_shared_key // null) as $psk
                 | {type:"wireguard", tag:.tag, address:.local_address, private_key:.private_key,
                    mtu:(.mtu // 1280),
                    peers:[({address:.server, port:.server_port, public_key:.peer_public_key,
                        persistent_keepalive_interval:(.keepalive // 25),
                        allowed_ips:["0.0.0.0/0","::/0"]}
                       + (if ($psk | type == "string" and . != "") then {pre_shared_key:$psk} else {} end))]})
              else . end]' "$ROUTING_STATE_FILE" 2>/dev/null) || die 'Routing state outbound merge failed.'
        _rs_rules=$(jq -c '[.rules[]?.singbox_rule
            | if has("geosite") then
                (.rule_set = (((.rule_set) // []) + (.geosite | map("geosite-" + .))) | del(.geosite))
              else . end]' "$ROUTING_STATE_FILE" 2>/dev/null) || die 'Routing state rule merge failed.'
    fi
    jq -n --slurpfile inbounds <(printf '%s' "$inbounds_json") --slurpfile rs_ob <(printf '%s' "$_rs_ob") --slurpfile rs_rules <(printf '%s' "$_rs_rules") '
        ($rs_ob[0] | map(select(.type == "wireguard"))) as $eps
        | ($rs_ob[0] | map(select(.type != "wireguard"))) as $obs
        | ($rs_rules[0] | map(.rule_set[]?) | unique) as $tags
        | {
        log:{level:"warn", timestamp:true, output:"/var/log/A-Box-singbox.log"},
        route: ({rules: (([{network:["tcp"], action:"sniff"},{action:"resolve"},{ip_cidr:["127.0.0.0/8","::1/128"], action:"reject"},{protocol:"bittorrent", action:"reject"}] + $rs_rules[0])), auto_detect_interface:true}
            + (if ($tags | length) > 0 then {rule_set: ($tags | map({type:"remote", tag:., format:"binary",
                url:(if startswith("geoip-") then "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/" + . + ".srs" else "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/" + . + ".srs" end),
                http_client:"abox-dl"}))} else {} end)),
        inbounds:$inbounds[0],
        outbounds: ([{type:"direct", tag:"direct"}] + $obs)
    } + (if ($eps | length) > 0 then {endpoints:$eps} else {} end) + (if ($tags | length) > 0 then {http_clients:[{tag:"abox-dl"}]} else {} end)' > "$tmp_out" || { rm -f "$tmp_out"; die "$(tr_msg bs2_json)"; }
    cn_sync_json_config singbox "$tmp_out" || { rm -f "$tmp_out"; die "$(tr_msg cn_block_derive_fail)"; }
    chmod 600 "$tmp_out" || { rm -f "$tmp_out"; die "$(tr_msg bs2_chmod)"; }
    [[ $EUID -eq 0 ]] && chown root:root "$tmp_out" || true
    [[ -d "$out" ]] && { rm -f "$tmp_out"; die "$(tr_msg bs2_commit)"; }
    # N-2: record the mutation BEFORE the generated config commits.
    # GPT review: direct assignment, not a helper call behind a
    # redirection (a failed redirection would fail the gate open).
    ABOX_DEPLOY_TX_MUTATED=1
    mv -f -- "$tmp_out" "$out" || { rm -f "$tmp_out"; die "$(tr_msg bs2_commit)"; }
    umask "$_bs_umask"
}

# Restore one file from backup and verify the result. $1=bak (may be
# empty), $2=dest. Empty bak means dest was newly created: remove it.
# Returns 0 only when the post-state is verified (byte-identical copy
# when cmp exists, else cp success + non-empty dest).
restore_file_or_remove() {
    local bak="${1:-}" dest="$2"
    if [[ -n "$bak" ]]; then
        cp -a -- "$bak" "$dest" || return 1
        if command -v cmp >/dev/null 2>&1; then
            cmp -s -- "$bak" "$dest" || return 1
        else
            [[ -s "$dest" ]] || return 1
        fi
    else
        rm -f -- "$dest" || return 1
        [[ ! -e "$dest" ]] || return 1
    fi
}

# Restore a file from its pre-commit backup. $1=bak, $2=dest.
# Returns 1 if the backup path is empty, does not name a regular file,
# or the copy fails; returns 0 once the copy succeeds.
# No stdout output. Backup removal is best-effort; a cleanup failure
# is reported on stderr and does not change the copy-success status.
# If cleanup fails, a later rollback using the same backup can restore
# stale data.
restore_cfg_backup() {
    local bak="${1:-}" dest="$2"
    [[ -n "$bak" && -f "$bak" ]] || return 1
    cp -f -- "$bak" "$dest" 2>/dev/null || return 1
    if ! rm -f -- "$bak" 2>/dev/null; then
        msg "${RED}[!] $(tr_msg rollback_cleanup_fail)${NC}" >&2 || true
    fi
    return 0
}

# Restore a TUIC deploy's pre-commit backups: the old cert pair (from
# sibling .A-Box-bak files, when present) and the old config (when a
# cfg backup was taken). Silent per file; prints the rollback failure
# note once when any restore fails. Returns 0 only if every attempted
# restore succeeded.
restore_tuic_backups() {
    local key="$1" crt="$2" cfg_bak="${3:-}" cfg="$4" rc=0
    # 3B-U16: same best-effort cleanup semantics as restore_cfg_backup
    # (P1 Q3d): a copy success with a backup-cleanup failure only warns
    # (rollback_cleanup_fail) and keeps rc=0; only a copy failure is a
    # rollback failure (rollback_copy_fail below).
    if [[ -f "${key}.A-Box-bak" ]]; then
        restore_cfg_backup "${key}.A-Box-bak" "$key" || rc=1
    fi
    if [[ -f "${crt}.A-Box-bak" ]]; then
        restore_cfg_backup "${crt}.A-Box-bak" "$crt" || rc=1
    fi
    if [[ -n "$cfg_bak" ]]; then
        restore_cfg_backup "$cfg_bak" "$cfg" || rc=1
    fi
    if (( rc )); then
        msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}" >&2
        return 1
    fi
    # H-2 (Gemini) dim 2: a restored TUIC key/cert comes back with the
    # backup's 0600 mode (cp -f keeps the destination inode's mode, and
    # the backup itself was chmod 600), but sing-box runs as
    # abox-singbox and needs 0640 root:abox-singbox. Re-apply the runtime
    # permissions now; a failure here is explicit (the rollback itself
    # succeeded, so the message must not claim a copy failure) and
    # refuses, so the caller never restarts a service that is about to
    # fail with permission denied.
    if ! prepare_abox_runtime_permissions sing-box; then
        msg "${RED}[!] $(tr_msg rollback_perm_fail)${NC}" >&2
        return 1
    fi
    return 0
}

# H-2 (Gemini) dim 3: remove stale tuic-*.A-Box-bak files that no live
# inbound references (via .tls.certificate_path / .tls.key_path in $1).
# A stale backup otherwise drifts the recorded core-family ownership
# list and makes a later removal fail closed. $2 overrides the cert
# directory (default /etc/sing-box; the self-test passes a temp dir).
# Best-effort and fail-closed: an unreadable config keeps every backup.
_tuic_cleanup_stale_backups() {
    local cfg="$1" dir="${2:-/etc/sing-box}" bak base _stripped='' _refs=''
    # Fail-closed: a config that cannot be stripped at all keeps every
    # backup. An empty jq result must mean "no references", never "the
    # read failed" -- jq exits 0 on empty input, so the strip status
    # is checked separately first.
    _stripped=$(jsonc_strip_comments "$cfg" 2>/dev/null) || return 0
    if ! _refs=$(printf '%s' "$_stripped" | jq -r '.inbounds[]? | (.tls.certificate_path // empty), (.tls.key_path // empty)' 2>/dev/null); then
        return 0
    fi
    for bak in "$dir"/tuic-*.A-Box-bak; do
        [[ -e "$bak" || -L "$bak" ]] || continue
        base="${bak%.A-Box-bak}"
        grep -Fxq -- "$base" <<< "$_refs" || rm -f -- "$bak" 2>/dev/null || true
    done
    return 0
}

generate_self_signed_cert_atomically() {
    local key="$1" cert="$2" cn="$3" extra_host="${4:-}" dir tmp key_tmp cert_tmp cnf san_list pub1 pub2 key_bak='' cert_bak='' _cert_rb_fail=0
    dir=$(dirname "$key")
    [[ "$dir" == "$(dirname "$cert")" ]] || return 1
    path_parent_chain_safe "$key" || return 1
    path_parent_chain_safe "$cert" || return 1
    case "$dir" in
        /etc/sing-box)
            prepare_abox_runtime_config_dir sing-box /etc/sing-box || return 1
            ;;
        /etc/hysteria)
            prepare_abox_runtime_config_dir hysteria /etc/hysteria || return 1
            ;;
        *)
            install -d -m 700 "$dir" || return 1
            ;;
    esac
    [[ ! -L "$key" && ! -L "$cert" ]] || return 1
    [[ ! -e "$key" || -f "$key" ]] || return 1
    [[ ! -e "$cert" || -f "$cert" ]] || return 1
    tmp=$(mktemp -d "$dir/.A-Box-cert.XXXXXX") || return 1
    key_tmp="$tmp/key.pem"; cert_tmp="$tmp/cert.pem"
    openssl ecparam -genkey -name prime256v1 -out "$key_tmp" >/dev/null 2>&1 || { rm -rf "$tmp"; return 1; }
    # SYD-B2 E15: always emit SANs (see header comment). Built via a
    # config file, not -addext, so it works on OpenSSL and LibreSSL.
    san_list="DNS:localhost,IP:127.0.0.1"
    if [[ "$cn" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        [[ "$cn" != '127.0.0.1' ]] && san_list="${san_list},IP:${cn}"
    elif [[ "$cn" != 'localhost' ]]; then
        san_list="${san_list},DNS:${cn}"
    fi
    if [[ "$extra_host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        case ",${san_list}," in *"IP:${extra_host},"*) ;; *) san_list="${san_list},IP:${extra_host}" ;; esac
    elif [[ "$extra_host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]]; then
        case ",${san_list}," in *"DNS:${extra_host},"*) ;; *) san_list="${san_list},DNS:${extra_host}" ;; esac
    fi
    cnf="$tmp/openssl.cnf"
    { printf '[req]\n'; printf 'distinguished_name = dn\n'; printf 'x509_extensions = v3_req\n'; printf 'prompt = no\n'; printf '[dn]\n'; printf '[v3_req]\n'; printf 'subjectAltName = %s\n' "$san_list"; } > "$cnf" || { rm -rf "$tmp"; return 1; }
    openssl req -new -x509 -days 3650 -key "$key_tmp" -out "$cert_tmp" -subj "/CN=${cn}" -config "$cnf" -extensions v3_req >/dev/null 2>&1 || { rm -rf "$tmp"; return 1; }
    openssl x509 -in "$cert_tmp" -noout >/dev/null 2>&1 || { rm -rf "$tmp"; return 1; }
    pub1=$(openssl pkey -in "$key_tmp" -pubout -outform der 2>/dev/null | openssl dgst -sha256 2>/dev/null | awk '{print $NF}')
    pub2=$(openssl x509 -in "$cert_tmp" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 2>/dev/null | awk '{print $NF}')
    [[ -n "$pub1" && "$pub1" == "$pub2" ]] || { rm -rf "$tmp"; return 1; }
    chmod 600 "$key_tmp" "$cert_tmp" || { rm -rf "$tmp"; return 1; }

    if [[ -e "$key" ]]; then key_bak="$tmp/key.old"; cp -a -- "$key" "$key_bak" || { rm -rf "$tmp"; return 1; }; fi
    if [[ -e "$cert" ]]; then cert_bak="$tmp/cert.old"; cp -a -- "$cert" "$cert_bak" || { rm -rf "$tmp"; return 1; }; fi
    # N-2: record the mutation BEFORE the generated key/cert commit.
    # GPT review: direct assignment (a helper behind a redirection
    # would fail the gate open if the redirection ever failed).
    ABOX_DEPLOY_TX_MUTATED=1
    mv -f -- "$key_tmp" "$key" || { rm -rf "$tmp"; return 1; }
    if ! mv -f -- "$cert_tmp" "$cert"; then
        _cert_rb_fail=0
        restore_file_or_remove "$key_bak" "$key" || _cert_rb_fail=1
        restore_file_or_remove "$cert_bak" "$cert" || _cert_rb_fail=1
        if (( _cert_rb_fail )); then
            msg "[!] Certificate rollback incomplete; old key/cert backups kept in ${tmp} (key.old/cert.old). Restore them manually." >&2
        else
            rm -rf "$tmp"
        fi
        return 1
    fi
    chmod 600 "$key" "$cert" || {
        _cert_rb_fail=0
        restore_file_or_remove "$key_bak" "$key" || _cert_rb_fail=1
        restore_file_or_remove "$cert_bak" "$cert" || _cert_rb_fail=1
        if (( _cert_rb_fail )); then
            msg "[!] Certificate rollback incomplete; old key/cert backups kept in ${tmp} (key.old/cert.old). Restore them manually." >&2
        else
            rm -rf "$tmp"
        fi
        return 1
    }
    rm -rf "$tmp"
}

build_hysteria_config() {
    local out="$1" tls_config="$2" listen_spec="$3" tmp pass_yaml obfs_yaml masq_yaml out_dir
    [[ -n "$out" && -n "$listen_spec" ]] || return 1
    [[ "$out" == /etc/hysteria/config.yaml ]] || return 1
    path_parent_chain_safe "$out" || return 1
    out_dir=$(dirname "$out")
    [[ "$out_dir" == /etc/hysteria ]] || return 1
    [[ ! -L "$out_dir" && ! -L "$out" ]] || return 1
    prepare_abox_runtime_config_dir hysteria "$out_dir" || return 1
    pass_yaml=$(json_escape "$HY2_PASS") || return 1
    obfs_yaml=$(json_escape "$HY2_OBFS") || return 1
    masq_yaml=$(json_escape "$HY2_MASQ_URL") || return 1
    local stats_yaml=''
    stats_yaml=$(hy2_stats_yaml_block 2>/dev/null || printf '')
    tmp=$(mktemp "${out}.tmp.XXXXXX") || return 1
    cat > "$tmp" <<EOF_HY2
listen: ${listen_spec}
${tls_config}
obfs:
  type: salamander
  salamander:
    password: ${obfs_yaml}
auth:
  type: password
  password: ${pass_yaml}
# Server up = server -> client (client download); server down = client -> server (client upload).
bandwidth:
  up: ${HY2_DOWN} mbps
  down: ${HY2_UP} mbps
masquerade:
  type: proxy
  proxy:
    url: ${masq_yaml}
    rewriteHost: true
${stats_yaml}
EOF_HY2
    [[ $? -eq 0 ]] || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" || { rm -f -- "$tmp"; return 1; }
    [[ ! -L "$out" && ( ! -e "$out" || -f "$out" ) ]] || {
        rm -f -- "$tmp"
        return 1
    }

    # N-2: record the mutation BEFORE the generated config commits.
    # GPT review: direct assignment (a helper behind a redirection
    # would fail the gate open if the redirection ever failed).
    ABOX_DEPLOY_TX_MUTATED=1
    mv -f -- "$tmp" "$out" || {
        rm -f -- "$tmp"
        return 1
    }

    [[ -s "$out" && -f "$out" && ! -L "$out" ]] || return 1
    cn_sync_hy2_config
}

# R3C8-03: official HY2 port hopping runs as abox-hysteria with
# CAP_NET_ADMIN only. When nft is missing, Hysteria falls back to
# iptables-legacy, which must open /run/xtables.lock; a pre-existing
# root:root 0600 lock is unopenable by the service user (CAP_NET_ADMIN
# does not bypass file permissions), so the hop rules are never built.
# Grant the service group narrow access now, and persist it across
# reboots via tmpfiles.d (systemd only; /run is tmpfs). No-op when
# nft exists (the fallback is never used). No world access is added.
hy2_hop_xtables_lock_grant() {
    command -v nft >/dev/null 2>&1 && return 0
    local lock
    for lock in /run/xtables.lock /var/run/xtables.lock; do
        if [[ ! -e "$lock" && ! -L "$lock" ]]; then
            (umask 077; set -C; : > "$lock") 2>/dev/null || {
                [[ -f "$lock" && ! -L "$lock" ]] || return 1
            }
        fi
        [[ -f "$lock" && ! -L "$lock" ]] || return 1
        chown root:abox-hysteria "$lock" 2>/dev/null || return 1
        chmod 0660 "$lock" 2>/dev/null || return 1
    done
    if is_systemd; then
        mkdir -p /etc/tmpfiles.d || return 1
        write_file_atomically_from_stdin /etc/tmpfiles.d/abox-xtables-lock.conf 644 <<'EOF_XTABLES_TMPFILES' || return 1
# Managed by A-Box
# A-Box: official HY2 port hopping (nft missing, iptables-legacy
# fallback) needs the abox-hysteria service user to open the xtables
# lock. Narrow: group access only, no world access. /run is tmpfs, so
# this entry recreates the lock with these permissions at every boot.
f /run/xtables.lock 0660 root abox-hysteria - -
EOF_XTABLES_TMPFILES
    fi
    return 0
}

# 2fv: the xtables-lock grant as a standalone script, run at every
# hysteria service start (systemd ExecStartPre, OpenRC start_pre).
# tmpfiles.d persists the grant across reboots on systemd only; on
# OpenRC /run is tmpfs and the lock is recreated root:root 0600, so
# the grant must be re-applied when the service starts. The script is
# strict (non-zero on failure); service-start callers treat it as
# best-effort (ExecStartPre=-, start_pre || true) — the deploy-time
# grant in hy2_hop_xtables_lock_grant is the real gate.
write_hy2_xtables_lock_grant_script() {
    write_file_atomically_from_stdin /usr/local/bin/abox-hy2-xtables-lock-grant 755 <<'EOF_XTABLES_GRANT' || return 1
#!/bin/sh
# Managed by A-Box
# A-Box: grant the abox-hysteria group access to the xtables lock.
# Official HY2 port hopping runs as abox-hysteria with CAP_NET_ADMIN
# only; when nft is missing, Hysteria falls back to iptables-legacy,
# which must open /run/xtables.lock. A pre-existing root:root 0600
# lock is unopenable by the service user, so the hop rules are never
# built. This script is run at every hysteria service start so the
# grant survives reboots on init systems without tmpfiles.d (OpenRC:
# /run is tmpfs, the lock is recreated root:root 0600 at boot).
# No-op when nft exists (the fallback is never used). Narrow: group
# access only, no world access. Exits non-zero on failure; callers at
# service start treat it as best-effort.
command -v nft >/dev/null 2>&1 && exit 0
for lock in ${ABOX_XTABLES_LOCK_PATHS:-/run/xtables.lock /var/run/xtables.lock}; do
    if [ ! -e "$lock" ] && [ ! -L "$lock" ]; then
        (umask 077; set -C; : > "$lock") 2>/dev/null || {
            [ -f "$lock" ] && [ ! -L "$lock" ] || exit 1
        }
    fi
    [ -f "$lock" ] && [ ! -L "$lock" ] || exit 1
    chown root:abox-hysteria "$lock" || exit 1
    chmod 0660 "$lock" || exit 1
done
exit 0
EOF_XTABLES_GRANT
}

# S2-NEW-06: reconcile the running Hysteria with the config the
# post-deploy registry reconcile may have rewritten under it.
# $1 = sha256 of the config captured BEFORE
# users_reg_reconcile_after_deploy ran; $2 =
# optional config path (default /etc/hysteria/config.yaml).
# Returns 0 when the running process already serves the on-disk
# config. When the reconcile rewrote the config without restarting
# the service, restarts it and verifies the restart landed on the
# current disk config. Any failure returns 1: a deploy that ends
# with a stale Hysteria must fail loudly, never report success.
# Why a restart can be missing at all: users_commit_cfg restarts
# only when service_restart_permitted, which requires desired ==
# RUNNING -- and a SILENT sub-deploy (three-in-one, deploy_xray ALL)
# has not set RUNNING yet when its reconcile runs (the caller sets
# it only after this function returns), so with a pre-redeploy
# desired state of MANUAL_STOPPED the rewrite lands on disk while
# the process keeps the pre-reconcile single-password config and
# every Hy2 chain 404s until a manual restart.
hy2_resync_running_config() {
    local pre_sha="$1" cfg="${2:-/etc/hysteria/config.yaml}"
    local post_sha='' post_pid='' restart_sha=''
    [[ -n "$pre_sha" ]] || { msg "S2-NEW-06: cannot verify Hysteria running config (pre-reconcile checksum unreadable)." >&2; return 1; }
    post_sha=$(sha256sum -- "$cfg" 2>/dev/null | awk '{print $1}') || post_sha=''
    [[ -n "$post_sha" ]] || { msg "S2-NEW-06: cannot verify Hysteria running config (config unreadable after reconcile)." >&2; return 1; }
    # 04c2-M2: an unchanged checksum proves nothing about liveness: the
    # service may have died after it started (reconcile rewrote nothing,
    # so this branch is exactly the one a dead-after-start service takes).
    # Verify the PID before reporting a successful deploy; the caller
    # treats this function as the fail-closed deploy gate.
    if [[ "$post_sha" == "$pre_sha" ]]; then
        post_pid=$(managed_service_pid hysteria 2>/dev/null || true)
        if [[ -z "$post_pid" ]]; then
            msg "S2-NEW-06: Hysteria config unchanged but the service is not running; refusing to report a successful deploy." >&2
            return 1
        fi
        return 0
    fi
    # The reconcile rewrote the config after the service started.
    post_pid=$(managed_service_pid hysteria 2>/dev/null || true)
    if [[ -z "$post_pid" ]]; then
        msg "S2-NEW-06: Hysteria config changed after start but the service is not running; refusing to report a successful deploy." >&2
        return 1
    fi
    # R28-M1: a changed PID is NOT proof the running process loaded
    # the new config, so there is no shortcut here. A PID change only
    # proves the process is different, not that it started AFTER the
    # rewrite: with Restart=always + RestartSec=10, an auto-restart
    # (crash) landing before the rewrite yields a new PID serving the
    # OLD config, yet the old shortcut returned 0. (users_commit_cfg's
    # restart predates the pre-reconcile capture, so it cannot cause
    # the PID change this shortcut relied on.) Always restart onto the
    # rewritten config and verify below.
    if ! restart_service_soft hysteria; then
        msg "S2-NEW-06: Hysteria config changed after start and the restart onto the new config failed; the running service still serves the pre-reconcile config." >&2
        return 1
    fi
    restart_sha=$(sha256sum -- "$cfg" 2>/dev/null | awk '{print $1}') || restart_sha=''
    if [[ -z "$restart_sha" || "$restart_sha" != "$post_sha" ]]; then
        msg "S2-NEW-06: Hysteria config changed again during the resync restart; running state cannot be verified against disk." >&2
        return 1
    fi
    return 0
}

# M-18 (supplement): revoke the xtables-lock grant created by
# hy2_hop_xtables_lock_grant / write_hy2_xtables_lock_grant_script.
# Deletes the two A-Box grant artifacts and resets the lock file
# permissions to the iptables default (0600 root:root) — but only when
# the lock is provably our own grant: a regular file (never a symlink)
# whose group is abox-hysteria, or whose group GID is unnamed while we
# are removing A-Box's own grant artifacts. A lock owned by any other
# known group is left untouched. The lock file itself is never deleted
# (deleting a locked inode does not release flock). Callers must have
# stopped the hysteria service and deleted its unit first: the grant
# script runs as ExecStartPre, so a live unit could re-apply the grant
# after revoke. Returns non-zero on failure.
hy2_hop_xtables_lock_revoke() {
    local lock _first_inode='' _inode _gid _gname _uid _mode _reset _grant_existed=0
    # 04c2-M1: the unnamed-GID branch below is only valid while
    # removing A-Box's own grant artifacts, so record whether either
    # grant file existed BEFORE deleting them: rm -f succeeds on a
    # missing file and must never serve as proof of prior existence.
    [[ -e /usr/local/bin/abox-hy2-xtables-lock-grant || -L /usr/local/bin/abox-hy2-xtables-lock-grant ]] && _grant_existed=1
    [[ -e /etc/tmpfiles.d/abox-xtables-lock.conf || -L /etc/tmpfiles.d/abox-xtables-lock.conf ]] && _grant_existed=1
    for lock in /run/xtables.lock /var/run/xtables.lock; do
        [[ -e "$lock" || -L "$lock" ]] || continue
        [[ -f "$lock" && ! -L "$lock" ]] || continue
        _inode=$(stat -c '%d:%i' "$lock" 2>/dev/null) || return 1
        if [[ -n "$_first_inode" && "$_inode" == "$_first_inode" ]]; then continue; fi
        _first_inode="$_inode"
        _gid=$(stat -c %g "$lock" 2>/dev/null) || return 1
        _gname=$(stat -c %G "$lock" 2>/dev/null) || return 1
        _uid=$(stat -c %u "$lock" 2>/dev/null) || return 1
        _mode=$(stat -c %a "$lock" 2>/dev/null) || return 1
        _reset=0
        if [[ "$_gname" == abox-hysteria ]]; then
            _reset=1
        elif (( _grant_existed == 1 )) && ! getent group "$_gid" >/dev/null 2>&1; then
            # Unnamed GID while removing A-Box's own grant artifacts:
            # the group is gone (or never existed); reset to default.
            # With no grant file pre-existing, an unnamed GID proves
            # nothing about ownership (another program's lock, a
            # container GID) and the lock is left untouched.
            _reset=1
        elif (( _grant_existed == 1 )) && [[ "$_uid" == 0 && "$_gid" == 0 && "$_mode" == 660 ]]; then
            # CD-10 (20261203): a previous chown-ok/chmod-fail (or any
            # earlier revoke) can leave the lock root-owned with the
            # old mode; the group name then proves nothing, so the mode
            # itself is the retry evidence. Gated on the grant
            # artifacts like the unnamed-GID branch above, so a
            # foreign lock is never touched on mode alone.
            # GPT-REV-G4-04 (20261203): narrow this to the KNOWN
            # partial-revoke state -- root:root + 0660, the exact
            # state the old chown-first order left (the grant sets
            # 0660; a failed chmod kept it). The old bare `!= 600`
            # test also matched a foreign manager's lock (its own
            # group, mode 0660) and would have taken it over, and a
            # failed stat (empty string) satisfied `!= 600` too.
            # The uid/gid/mode are captured above with `|| return 1`,
            # so a failed stat fails closed instead of triggering.
            _reset=1
        fi
        if (( _reset == 1 )); then
            # CD-10 (20261203): chmod BEFORE chown -- the old order
            # left a root-owned lock with the old mode when chmod
            # failed, and the retry then saw a named group and skipped
            # the reset entirely. A chmod failure now leaves the lock
            # abox-hysteria-owned, so the retry still matches the
            # first branch above.
            chmod 0600 "$lock" 2>/dev/null || return 1
            chown root:root "$lock" 2>/dev/null || return 1
        fi
    done
    # R28-M2: delete the grant artifacts only AFTER every lock is
    # confirmed reset. Deleting them first destroys the retry
    # evidence: if the reset above fails, a retry finds no grant
    # files (_grant_existed=0), the unnamed-GID branch no longer
    # applies, and the function returns 0 with the lock never reset.
    # A failed revoke now leaves the artifacts in place, so the retry
    # sees them again and can complete the reset.
    rm -f -- /usr/local/bin/abox-hy2-xtables-lock-grant /etc/tmpfiles.d/abox-xtables-lock.conf || return 1
    return 0
}


# Native Shadowsocks-2022 (shadowsocks-rust ssserver). Only SS2022 is
# offered: classic AEAD/stream ciphers, SIP003 plugins and ssmanager
# are deliberately not added (see release notes); multi-user uses the
# native EIH users array, compatible with xray/sing-box EIH links.
build_shadowsocks_config() {
    local out="${1:-/etc/shadowsocks/config.json}" tmp_out listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    [[ -n "${SS_PORT:-}" && -n "${SS_PASS:-}" ]] || die "$(tr_msg ss_native_no_port_pass)"
    prepare_abox_runtime_config_dir shadowsocks /etc/shadowsocks || die "$(tr_msg ss_native_cfg_dir_fail)"
    tmp_out=$(mktemp /etc/shadowsocks/.A-Box-shadowsocks-config.XXXXXX) || die "$(tr_msg ss_native_cfg_tmp_fail)"
    jq -n --arg server "$listen_addr" --argjson port "$SS_PORT" --rawfile password <(printf '%s' "$SS_PASS") \
        '{server:$server, server_port:$port, password:$password, method:"2022-blake3-aes-128-gcm", mode:"tcp_and_udp", timeout:60}' \
        > "$tmp_out" || { rm -f -- "$tmp_out"; die "$(tr_msg ss_native_cfg_gen_fail)"; }
    chmod 600 "$tmp_out" || { rm -f -- "$tmp_out"; die "$(tr_msg ss_native_cfg_perm_fail)"; }
    ABOX_DEPLOY_TX_MUTATED=1
    mv -f -- "$tmp_out" "$out" || { rm -f -- "$tmp_out"; die "$(tr_msg ss_native_cfg_commit_fail)"; }
    cn_sync_ss_config || die "$(tr_msg cn_block_derive_fail)"
}

# Companion half: SS_PORT/SS_PASS/firewall/transaction are already set
# up by the caller (pre_install_setup opened tcp+udp or the whitelist).
# Any failure dies, which rolls the caller's transaction back; there is
# deliberately no fallback to a built-in inbound on download failure.
deploy_native_ss_companion() {
    local ss_tmp ss_tar ss_bin
    msg "${BOLD}${GREEN}$(tr_msg ss_native_title)${NC}"
    ss_tmp=$(abox_mktemp_exec_dir A-Box-shadowsocks) || die "$(tr_msg ss_native_tmpdir_fail)"
    ABOX_DEPLOY_TX_TMP="$ss_tmp"
    ss_tar="$ss_tmp/ss_core.tar.xz"
    ss_bin="$ss_tmp/ssserver"
    fetch_github_release shadowsocks/shadowsocks-rust ss_core.tar.xz "$ss_tar"
    extract_tar_regular_basename_safely "$ss_tar" ssserver "$ss_bin" xz || die "$(tr_msg ss_native_extract_fail)"
    [[ -f "$ss_bin" && ! -L "$ss_bin" ]] || die "$(tr_msg ss_native_staged_missing)"
    chmod 755 "$ss_bin" || die "$(tr_msg ss_native_staged_chmod_fail)"
    "$ss_bin" --version >/dev/null 2>&1 || die "$(tr_msg ss_native_staged_exec_fail)"
    install_binary_atomically "$ss_bin" /usr/local/bin/ssserver || die "$(tr_msg ss_native_install_fail)"
    rm -rf -- "$ss_tmp"
    /usr/local/bin/ssserver --version >/dev/null 2>&1 || die "$(tr_msg ss_native_exec_fail)"
    build_shadowsocks_config /etc/shadowsocks/config.json
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        write_file_atomically_from_stdin /etc/systemd/system/shadowsocks.service 644 <<'EOF_SVC' || die "$(tr_msg ss_native_unit_fail)"
# Managed by A-Box
[Unit]
Description=A-Box Shadowsocks Service
After=network-online.target
Wants=network-online.target

[Service]
User=abox-shadowsocks
Group=abox-shadowsocks
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/bin/sh -c 'exec /usr/local/bin/ssserver -c /etc/shadowsocks/config.json >>/var/log/A-Box-shadowsocks.log 2>&1'
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
    else
        path_parent_chain_safe /etc/conf.d/shadowsocks || die "$(tr_msg dp_orc_parent)"
        [[ ! -L /etc/conf.d && (! -e /etc/conf.d || -d /etc/conf.d) ]] || die "$(tr_msg dp_orc_dir_unsafe)"
        mkdir -p /etc/conf.d || die "$(tr_msg dp_orc_dir)"
        write_file_atomically_from_stdin /etc/conf.d/shadowsocks 644 <<'EOF_SS_CONFD' || die "$(tr_msg ss_native_confd_fail)"
rc_ulimit="-n 1048576"
EOF_SS_CONFD
        write_file_atomically_from_stdin /etc/init.d/shadowsocks 755 <<'EOF_SVC' || die "$(tr_msg ss_native_initd_fail)"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Shadowsocks Service"
command="/usr/local/bin/ssserver"
command_args="-c /etc/shadowsocks/config.json"
command_background="yes"
command_user="abox-shadowsocks:abox-shadowsocks"
capabilities="^cap_net_bind_service"
umask=077
output_log="/var/log/A-Box-shadowsocks.log"
error_log="/var/log/A-Box-shadowsocks.log"
pidfile="/run/shadowsocks.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
        chmod +x /etc/init.d/shadowsocks || die "$(tr_msg ss_native_initd_chmod_fail)"
    fi
    prepare_abox_runtime_permissions shadowsocks || die "$(tr_msg ss_native_runtime_perm_fail)"
    service_manager start shadowsocks
}

# Standalone native SS (menu 3/8 native choice and menu 18-9):
# CORE=shadowsocks MODE=SS replaces the current main deployment,
# mirroring deploy_official_hy2 NORMAL.
deploy_native_ss_standalone() {
    clear; msg "${BOLD}${GREEN}$(tr_msg ss_native_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check
    impl_choice_arm native ''
    residue_takeover_plan shadowsocks || return 1
    assert_no_foreign_core_conflicts shadowsocks
    confirm_deployment_replacement shadowsocks SS
    begin_deployment_transaction 'native Shadowsocks deployment' shadowsocks || return 1
    ABOX_DEPLOY_TX_FW_PRECLEANED=1
    ABOX_DEPLOY_TX_FW_PRECLEANED_RULES="$(_tx_count_owned_fw_rules 2>/dev/null || echo -1)"
    residue_takeover_clear || { deployment_transaction_rollback; return 1; }
    clean_nat_rules || die "$(tr_msg cl_nat)"
    clean_input_rules || die "$(tr_msg cl_input)"
    save_firewall_rules || die "$(tr_msg pi_fw_persist_fail)"
    pre_install_setup shadowsocks SS || { deployment_transaction_rollback; return 1; }
    abox_fetch_guard_start 'native Shadowsocks'
    release_ports
    get_architecture
    SS_PASS=$(openssl rand -base64 16 | tr -d '\n\r')
    [[ -n "$SS_PASS" ]] || die "$(tr_msg dp_ss_keygen)"
    deploy_native_ss_companion
    setup_active_defense
    setup_health_monitor
    write_env shadowsocks SS
    set_desired_state RUNNING || die "$(tr_msg ss_native_desired_fail)"
    prune_owned_core_families_except shadowsocks
    _prune_standalone_links shadowsocks || true
    setup_geo_cron
    commit_deployment_transaction
    users_reg_reconcile_after_deploy shadowsocks || true
    users_reg_prune_stale_after_deploy shadowsocks || true
    local _ss_c='' _ss_t='' _ss_p='' _ss_pt=''
    while IFS=$'\t' read -r _ss_c _ss_t _ss_p _ss_pt; do
        [[ "$_ss_c" == 'shadowsocks' ]] || continue
        [[ -n "$_ss_t" ]] || continue
        users_reg_ensure "$_ss_c" "$_ss_t" >/dev/null 2>&1 || true
    done < <(protocol_inventory 2>/dev/null || true)
    auto_backup_silent 'post-deployment snapshot: native Shadowsocks' || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    refresh_subscription_after_deploy || true
    view_config deploy || true
}

deploy_official_hy2() {
    local IS_SILENT=${1:-NORMAL} TLS_CONFIG HY2_LISTEN cert_cn HY2_CAPS='CAP_NET_BIND_SERVICE' hy2_tmp hy2_bin domain_yaml token_yaml SKIP_REPLACE_AND_PRUNE=${2:-0} _hy2_url='' _hy2_port=''
    if [[ "$IS_SILENT" != 'SILENT' ]]; then
        clear; msg "${BOLD}${GREEN}$(tr_msg deploy_official_hy2_title)${NC}"
        init_system_environment
        load_optional_abox_env_or_die
        light_preflight_check
        # H1 (final batch): standalone official Hy2 is CORE=hysteria
        # with HY2_IMPL=native and no SS sidecar. The loaded .env may
        # carry HY2_IMPL=builtin (sing-box topology) or SS_IMPL=native
        # from the previous deployment; write_env would persist them
        # into the hysteria topology, which validate_abox_env_semantics
        # rejects (hysteria + builtin) -- an illegal .env the next load
        # refuses. Reset both impl markers for this topology, mirroring
        # deploy_native_ss_standalone. SILENT sub-deploys keep the
        # caller's markers (xray ALL / sing-box native set them).
        impl_choice_arm '' native
        residue_takeover_plan hysteria || return 1
        assert_no_foreign_core_conflicts hysteria
        [[ "$SKIP_REPLACE_AND_PRUNE" == '1' ]] || confirm_deployment_replacement hysteria HY2
        begin_deployment_transaction 'official Hysteria 2 deployment' hysteria || return 1
        # N-2 follow-up (2026-12-02): the clean block below deletes
        # live owned firewall rules before the wizard prompts; set
        # the flag first so a prompt abort can restore them. The
        # count is the pre-clean owned-rule total the restore
        # accounts against (-1 when it cannot be read: the restore
        # then skips the consistency check, never blocks the deploy).
        ABOX_DEPLOY_TX_FW_PRECLEANED=1
        ABOX_DEPLOY_TX_FW_PRECLEANED_RULES="$(_tx_count_owned_fw_rules 2>/dev/null || echo -1)"
        residue_takeover_clear || { deployment_transaction_rollback; return 1; }
        clean_nat_rules || die "$(tr_msg cl_nat)"
        clean_input_rules || die "$(tr_msg cl_input)"
        save_firewall_rules || die "$(tr_msg pi_fw_persist_fail)"
        pre_install_setup hysteria HY2 || { deployment_transaction_rollback; return 1; }
        abox_fetch_guard_start "hysteria HY2"
        release_ports
        get_architecture
    fi

    hy2_tmp=$(abox_mktemp_exec_dir A-Box-hysteria) || die "$(tr_msg hy2b_tmp)"
    ABOX_DEPLOY_TX_TMP="$hy2_tmp"
    hy2_bin="$hy2_tmp/hysteria_core"
    abox_fetch_heartbeat
    clear_core_release_resolution HyNetworks/hysteria
    fetch_github_release HyNetworks/hysteria hysteria_core "$hy2_bin"
    abox_fetch_heartbeat
    chmod 755 "$hy2_bin" || die "$(tr_msg hy2_native_staged_chmod_fail)"
    "$hy2_bin" version >/dev/null 2>&1 || die "$(tr_msg hy2_native_staged_exec_fail)"
    install_binary_atomically "$hy2_bin" /usr/local/bin/hysteria || die 'Hysteria binary atomic install failed.'
    rm -rf -- "$hy2_tmp"
    ABOX_DEPLOY_TX_TMP=''
    /usr/local/bin/hysteria version >/dev/null 2>&1 || die "$(tr_msg hy2b_exec)"
    abox_fetch_guard_stop

    HY2_PASS=$(rand_alnum 20) || die "$(tr_msg hy2_native_pass_gen_fail)"
    HY2_OBFS=$(rand_alnum 16) || die "$(tr_msg hy2_native_obfs_gen_fail)"

    if [[ -n "${HY2_DOMAIN:-}" ]]; then
        prepare_hysteria_acme_dir_ownership || die "$(tr_msg hy2b_acme)"
        if [[ "${HY2_ACME_TYPE:-http}" == 'dns' ]]; then
            [[ "${HY2_ACME_DNS_PROVIDER:-}" == 'cloudflare' ]] || die "$(tr_msg pi_acme_cf_only)"
            valid_single_line_secret "${HY2_ACME_DNS_CF_API_TOKEN:-}" 512 || die "$(tr_msg pi_acme_token_bad)"
            domain_yaml=$(json_escape "$HY2_DOMAIN")
            token_yaml=$(json_escape "$HY2_ACME_DNS_CF_API_TOKEN")
            TLS_CONFIG="acme:
  dir: /etc/hysteria/acme
  domains:
    - ${domain_yaml}
  email: $(json_escape "admin@${HY2_DOMAIN}")
  type: dns
  dns:
    name: cloudflare
    config:
      cloudflare_api_token: ${token_yaml}"
        else
            domain_yaml=$(json_escape "$HY2_DOMAIN")
            TLS_CONFIG="acme:
  dir: /etc/hysteria/acme
  domains:
    - ${domain_yaml}
  email: $(json_escape "admin@${HY2_DOMAIN}")
  type: http
  http:
    altPort: 80"
        fi
        HY2_CERT_SHA256_FP=''
        HY2_CERT_PUBKEY_SHA256_B64=''
    else
        generate_self_signed_cert_atomically /etc/hysteria/server.key /etc/hysteria/server.crt localhost "${LINK_IP:-}" || die "$(tr_msg hy2b_cert)"
        HY2_CERT_SHA256_FP=$(pin_sha256_colon /etc/hysteria/server.crt | tr -d ':')
        HY2_CERT_PUBKEY_SHA256_B64=$(openssl x509 -in /etc/hysteria/server.crt -noout -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64 | tr -d '\n')
        TLS_CONFIG="tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key"
    fi

    if [[ "${HY2_HOP:-}" == 'true' ]]; then
        HY2_LISTEN=":${HY2_RANGE_START}-${HY2_RANGE_END}"
        # R-02: Hysteria NEEDS CAP_NET_ADMIN (sets up its own iptables REDIRECT for port hopping;
        # unlike sing-box, hysteria.service has NO ExecStartPre+ running as root).
        # A-02 removal was wrong for Hysteria; restored.
        HY2_CAPS='CAP_NET_ADMIN CAP_NET_BIND_SERVICE'
    else
        HY2_LISTEN=":${HY2_BASE_PORT}"
    fi
    HY2_RC_CAPS='^cap_net_bind_service'
    [[ "${HY2_HOP:-false}" == 'true' ]] && HY2_RC_CAPS='^cap_net_admin,^cap_net_bind_service'

    build_hysteria_config /etc/hysteria/config.yaml "$TLS_CONFIG" "$HY2_LISTEN" || die "$(tr_msg hy2b_cfg)"

    # 2fv: when official hop is enabled, write the standalone grant
    # script and reference it from the service units below, so the
    # xtables-lock grant is re-applied at every service start (the
    # tmpfiles.d entry only persists it on systemd; OpenRC recreates
    # the lock root:root 0600 at every boot).
    local _hy2_lock_grant_pre='' _hy2_lock_grant_start_pre=''
    # OpenRC firewall marker gate (see firewall_restore.sh); the hop
    # variant additionally re-applies the xtables-lock grant.
    _hy2_lock_grant_start_pre='start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '"'"'%s\n'"'"' '"'"'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart'"'"' >&2
        return 1
    fi
    return 0
}'
    if [[ "${HY2_HOP:-false}" == true && "${HY2_HOP_IMPL:-none}" == official ]]; then
        write_hy2_xtables_lock_grant_script || die "$(tprintf hy2b_hop_lock)"
        _hy2_lock_grant_pre='ExecStartPre=-+/usr/local/bin/abox-hy2-xtables-lock-grant'
        _hy2_lock_grant_start_pre='start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '"'"'%s\n'"'"' '"'"'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart'"'"' >&2
        return 1
    fi
    /usr/local/bin/abox-hy2-xtables-lock-grant || true
    return 0
}'
    fi

    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        write_file_atomically_from_stdin /etc/systemd/system/hysteria.service 644 <<EOF_SVC || die "$(tr_msg deploy_official_hy2_systemd_write_failed)"
# Managed by A-Box
[Unit]
Description=A-Box Hysteria 2 Service
After=network-online.target
Wants=network-online.target

[Service]
User=abox-hysteria
Group=abox-hysteria
CapabilityBoundingSet=${HY2_CAPS}
AmbientCapabilities=${HY2_CAPS}
UMask=0077
${_hy2_lock_grant_pre}
ExecStart=/bin/sh -c 'exec /usr/local/bin/hysteria server -c /etc/hysteria/config.yaml >>/var/log/A-Box-hysteria.log 2>&1'
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
    else
        path_parent_chain_safe /etc/conf.d/hysteria || die "$(tr_msg dp_orc_parent)"
        [[ ! -L /etc/conf.d && (! -e /etc/conf.d || -d /etc/conf.d) ]] || die "$(tr_msg dp_orc_dir_unsafe)"
        mkdir -p /etc/conf.d || die "$(tr_msg dp_orc_dir)"
        write_file_atomically_from_stdin /etc/conf.d/hysteria 644 <<'EOF_HY2_CONFD' || die "$(tr_msg deploy_official_hy2_confd_write_failed)"
rc_ulimit="-n 1048576"
EOF_HY2_CONFD
        write_file_atomically_from_stdin /etc/init.d/hysteria 755 <<EOF_SVC || die "$(tr_msg deploy_official_hy2_openrc_write_failed)"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Hysteria 2 Service"
command="/usr/local/bin/hysteria"
command_args="server -c /etc/hysteria/config.yaml"
command_background="yes"
command_user="abox-hysteria:abox-hysteria"
capabilities="${HY2_RC_CAPS}"
umask=077
output_log="/var/log/A-Box-hysteria.log"
error_log="/var/log/A-Box-hysteria.log"
pidfile="/run/hysteria.pid"
${_hy2_lock_grant_start_pre}
depend() { need net; }
EOF_SVC
        chmod +x /etc/init.d/hysteria || die "$(tr_msg hy2b_chmod)"
    fi
    prepare_abox_runtime_permissions hysteria || die "$(tr_msg hy2b_runtime)"
    if [[ "${HY2_HOP:-false}" == true && "${HY2_HOP_IMPL:-none}" == official ]]; then
        hy2_hop_xtables_lock_grant || die "$(tprintf hy2b_hop_lock)"
    fi
    # F1 (2026-11-28): hop identity ledger -- pending row. The binary
    # builds hop NAT rules when the service starts, so the pending row
    # must be durable BEFORE the first rule can exist (GPT defect 1):
    # identity + version + transaction id + capacity pre-check +
    # pre-existing-object snapshot. A pending row is only a recovery
    # clue: cleanup never deletes a pre-existing same-named object on
    # its word (see remove_hy2_official_hop_rules). A write failure
    # dies here, before any rule is built, in NORMAL and SILENT alike.
    if [[ "${HY2_HOP:-false}" == true && "${HY2_HOP_IMPL:-none}" == official ]]; then
        local _hy2hop_tx="tx-$$-$(date +%s 2>/dev/null || printf '0')" _hy2hop_pre=''
        _hy2hop_parse_listen "$HY2_LISTEN" >/dev/null 2>&1 || die "$(tr_msg hy2hop_pending_write_failed)"
        _hy2hop_pre=$(_hy2hop_pending_premask) || die "$(tr_msg hy2hop_pending_write_failed)"
        record_hy2_hop_pending "$HY2_LISTEN" "$_hy2hop_tx" "$_hy2hop_pre" || die "$(tr_msg hy2hop_pending_write_failed)"
    fi
    service_manager start hysteria
    if [[ "${HY2_HOP:-false}" == true && "${HY2_HOP_IMPL:-none}" == official ]]; then
        if ! hysteria_official_hop_firewall_ok "$HY2_RANGE_START" "$HY2_RANGE_END" "$HY2_MONITOR_PORT"; then
            msg "${YELLOW}[!] $(tr_msg depend_hy2_hop_rules_restart)${NC}"
            restart_service_soft hysteria >/dev/null 2>&1 || die "$(tr_msg hy2b_hop_restart)"
            sleep 1
            hysteria_official_hop_firewall_ok "$HY2_RANGE_START" "$HY2_RANGE_END" "$HY2_MONITOR_PORT" || die "$(tr_msg hy2b_hop_missing)"
        fi
    fi
    # F1 (2026-11-28): hop identity ledger -- confirm. Hop rules are
    # verified present, so promote the pending row to a confirmed
    # history row (and drop the pending row for this listen). A write
    # failure dies, in NORMAL and SILENT alike, and propagates to the
    # outer transaction; die is only the failure notice, not
    # compensation for the rules already built -- the history/pending
    # rows left behind are what let the next cleanup reclaim them
    # (GPT Q8 / defect 1). Outside the IS_SILENT gate, like the hop
    # check above, so SILENT sub-deploys record exactly like NORMAL.
    if [[ "${HY2_HOP:-false}" == true && "${HY2_HOP_IMPL:-none}" == official ]]; then
        record_hy2_hop_identity "$HY2_LISTEN" "${_hy2hop_tx:-}" || die "$(tprintf hy2hop_history_write_failed "$HY2_LISTEN")"
    fi
    setup_active_defense
    setup_health_monitor
    # E19: register the standalone Hy2 link at deploy time, like
    # every other deployer does. Without this, hy2.link is never
    # generated and menu 12 / export show no Hy2 node. A failure
    # here is non-fatal (the link is best-effort at deploy; the
    # rebuild branch in rebuild_standalone_links regenerates it
    # on the next menu 12 visit).
    # R31-AX5: moved out of the IS_SILENT gate (was below, inside the
    # NORMAL-only tail). The SILENT sub-deploy in the three-in-one
    # recasts HY2_PASS/HY2_OBFS but skipped registration, so the
    # reprinted link kept the previous round's password while live
    # config used the new one; rebuild_standalone_links only fills a
    # missing file, so it never healed the stale one. This runs in
    # both modes, after service start + hop check, before the
    # NORMAL-only tail, so menu 4 keeps register-then-view order.
    _hy2_eff_pass=$(hy2_effective_password 2>/dev/null || printf '%s' "${HY2_PASS:-}")
    _hy2_eff_pass=${_hy2_eff_pass%__ABOX_TRAILING_NL_KEEP__}
    _hy2_url=$(hy2_standalone_url "$_hy2_eff_pass" "${HY2_OBFS:-}" "" 2>/dev/null || true)
    if [[ -n "$_hy2_url" ]]; then
        IFS=$'\t' read -r _hy2_port _ < <(build_hy2_uri_endpoint 2>/dev/null || true)
        [[ -n "$_hy2_port" ]] && register_standalone_link "${ABOX_DEPLOY_STEM:-hy2}" "$(tprintf sl_node_port 'Hysteria 2' "$_hy2_port")" "$_hy2_url"
    fi
    # G4-05 (arb-B): the registry reconcile + running-config resync
    # MUST run BEFORE commit_deployment_transaction, in BOTH modes.
    # They used to run after the NORMAL-only commit: a failed resync
    # then returned 1 with the transaction already committed and no
    # rollback, leaving a (possibly stale-config) service live while
    # the deploy reported failure. The resync is the fail-closed
    # deploy gate: in NORMAL mode a failure rolls the transaction
    # back here; in SILENT mode this function began no transaction
    # of its own, so the failure is returned to the caller, whose
    # transaction rolls back. The reconcile itself stays best-effort
    # (warn-only): the resync below is what verifies the running
    # state, and a reconcile failure must not fail a deploy whose
    # live config the resync still verifies.
    # S2-NEW-04: reconcile the hy2 registry like the xray/sing-box
    # deployers do (OBS-S1-08 pattern): an overwrite redeploy writes a
    # fresh password-mode config, and without this the registry keeps
    # stale credentials until a menu visit -- where the merge used to
    # duplicate main as main-2.
    # S2-NEW-06: capture the config sha before the
    # reconcile so the resync below can tell whether the reconcile
    # rewrote the config under the running service without
    # restarting it. (No PID is captured: R28-M1 -- a changed PID
    # does not prove the process started after the rewrite.)
    local _hy2_recon_cfg_sha=''
    _hy2_recon_cfg_sha=$(sha256sum -- /etc/hysteria/config.yaml 2>/dev/null | awk '{print $1}') || _hy2_recon_cfg_sha=''
    users_reg_reconcile_after_deploy hy2 || msg "S2-NEW-04: user registry reconcile after deploy failed; issued links may carry pre-redeploy credentials until the next user-management visit." >&2
    # S2-NEW-06: if the reconcile rewrote the config after the
    # service started (preserved multi-user restore switches auth
    # password -> userpass on disk) and nothing restarted the service
    # onto it, restart now and verify -- otherwise the deploy ends
    # with every Hy2 chain 404ing until a manual restart. Fail
    # closed: in SILENT mode the caller turns this into a deploy
    # failure (and transaction rollback); in NORMAL mode the
    # transaction is rolled back here instead of committing.
    if ! hy2_resync_running_config "$_hy2_recon_cfg_sha"; then
        if [[ "$IS_SILENT" != 'SILENT' ]]; then
            deployment_transaction_rollback
        fi
        return 1
    fi
    if [[ "$IS_SILENT" != 'SILENT' ]]; then
        write_env hysteria HY2
        set_desired_state RUNNING || die "$(tr_msg hy2b_desired)"
        [[ "$SKIP_REPLACE_AND_PRUNE" == '1' ]] || prune_owned_core_families_except hysteria
        setup_geo_cron
        commit_deployment_transaction
        # D1 (2026-12-07): adopt main into users.d BEFORE the refresh
        # and BEFORE the snapshot below (backup_current_config tars
        # all of ABOX_DIR=/etc/ddr, users.d included, so a snapshot
        # taken first would restore a stack with no hy2 registry),
        # like deploy_xray/deploy_singbox (S2-NEW-03 fresh-deploy
        # segment): the export reads registries only, and on a fresh
        # menu-4 install no hy2 registry exists yet, so the refresh
        # cleared the subscription to 0 links. Only the stack THIS
        # deploy built (hy2): any other core's config left on disk
        # belongs to a pruned stack. Best-effort: the deploy already
        # committed, so a failure warns via the refresh count but
        # must not fail it. SILENT (Xray ALL) is covered by the
        # deploy_xray tail, which adopts hy2 there.
        local _d1_c='' _d1_t='' _d1_p='' _d1_pt=''
        while IFS=$'\t' read -r _d1_c _d1_t _d1_p _d1_pt; do
            [[ "$_d1_c" == 'hy2' ]] || continue
            [[ -n "$_d1_t" && "$_d1_p" != 'shadowtls' ]] || continue
            users_reg_ensure "$_d1_c" "$_d1_t" >/dev/null 2>&1 || true
        done < <(protocol_inventory 2>/dev/null || true)
        # R27-H-NF-06 (M-6): same post-deployment snapshot as the
        # xray and sing-box deployers (NORMAL mode only: a SILENT
        # sub-deploy commits nothing here). Best-effort: warns,
        # never fails the deploy.
        auto_backup_silent "post-deployment snapshot: hysteria2 HY2" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
        # S2-NEW-03: refresh the subscription export so the deployed node
        # set is what subscribers see; without this the files keep serving
        # dead links until menu E. Best-effort (see helper): the deploy
        # already committed, so an export failure warns but must not fail it.
        refresh_subscription_after_deploy || true
        # R-G a05-N5: the display must never fail the deploy. This is
        # the last command of the NORMAL tail, so a bare `view_config
        # deploy` would report its rc (and view_config has die paths
        # in load_abox_env / write_env) as the deployment rc even
        # though the deployment already committed. A display failure
        # still prints its own error; it only stops being fatal here.
        view_config deploy || true
    fi
}

install_file_atomically() {
    local src="$1" dest="$2" mode="${3:-600}" staged dir
    [[ -f "$src" && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    [[ ! -e "$dest" && ! -L "$dest" || -f "$dest" ]] || return 1
    [[ ! -L "$dest" && ! -d "$dest" ]] || return 1
    path_parent_chain_safe "$dest" || return 1
    if [[ -e "$dest" || -L "$dest" ]] && path_is_mountpoint "$dest"; then
        return 1
    fi
    dir=$(dirname "$dest")
    if [[ -L "$dir" || ( -e "$dir" && ! -d "$dir" ) ]]; then
        return 1
    fi
    [[ -d "$dir" ]] || install -d -m 755 "$dir" || return 1
    staged=$(mktemp "${dest}.A-Box-new.XXXXXX") || return 1
    # M-14(2): on a setgid parent (Debian 10 /usr/local/bin is 2775
    # root:staff) mktemp inherits gid=staff and plain `install -m`
    # preserves it, so the installed file fails path_owned_by_root
    # (uid==0 && gid==0). As root, pin owner/group explicitly; as
    # non-root keep the old behaviour (`install -o/-g` would fail).
    if (( EUID == 0 )); then
        command install -o root -g root -m "$mode" "$src" "$staged" || { rm -f -- "$staged"; return 1; }
    else
        command install -m "$mode" "$src" "$staged" || { rm -f -- "$staged"; return 1; }
    fi
    # R7C8-01: before commit, a real staged-file sync failure must
    # fail the install. Unsupported sync options remain best-effort.
    _abox_sync_file "$staged" || { rm -f -- "$staged"; return 1; }
    # N-2: record the mutation BEFORE the staged file commits, so a
    # signal landing between this mark and the rename takes the
    # conservative (mutated) rollback path. GPT review: direct
    # assignment, not a helper call behind a redirection.
    ABOX_DEPLOY_TX_MUTATED=1
    mv -f -- "$staged" "$dest" || { rm -f -- "$staged"; return 1; }

    # R10-F08-5: the replacement is committed. Return 0 means installed,
    # not guaranteed crash durability of the directory entry.
    if ! _abox_sync_file "$dir"; then
        builtin printf \
            'A-Box: WARNING: target "%s" has been replaced, but parent directory "%s" sync failed; crash durability is not guaranteed.\n' \
            "$dest" "$dir" >&2 || :
    fi
    return 0
}

install_binary_atomically() {
    # Fusion: retain the outgoing core binary (current + two generations)
    # before replacing it, so OTA/deploy is always reversible offline.
    if core_name_for_path "$2" >/dev/null 2>&1 && [[ -f "$2" && ! -L "$2" ]]; then
        core_history_retain "$2" || return 1
    fi
    install_file_atomically "$1" "$2" 755
}

rollback_binary_install() {
    local bin="$1" backup="${2:-}"
    if [[ -n "$backup" && -f "$backup" ]]; then
        install_binary_atomically "$backup" "$bin"
    elif [[ -n "$backup" ]]; then
        # Backup was recorded but is gone: the current binary is the
        # only working copy left. Never delete it to fake a rollback.
        msg "[!] Rollback backup missing (${backup}); keeping current binary." >&2
        return 1
    else
        # First install: no backup ever existed. Removing the
        # just-installed destination IS the rollback, but report
        # failure (no backup restored) so callers never claim a
        # successful restore they did not perform.
        path_tree_has_mountpoint "$bin" && return 1
        rm -f -- "$bin"
        msg "[!] No rollback backup recorded; newly installed binary removed." >&2
        return 1
    fi
}

# Verified rollback for a core binary upgrade. Every step is checked; nothing
# is swallowed. On full success the tmp dir is cleaned and we die with the
# standard "rolled back" message. On ANY failure the tmp dir (with backups)
# is preserved and die reports exactly what failed plus manual recovery steps.
# Args: $1=service name, $2=binary path, $3=backup path (may be empty), $4=tmp dir,
#   $5=was_active (1/0, default 1). When was_active=0 the service is left stopped.
rollback_core_upgrade_verified() {
    local svc="$1" bin="$2" backup="${3:-}" tmp="${4:-}" was_active="${5:-1}"
    local rb_ok=0 rs_ok=0
    msg "${RED}[!] $(tprintf ota_health_rollback "$svc")${NC}"
    if rollback_binary_install "$bin" "$backup" >/dev/null 2>&1; then
        rb_ok=1
    else
        msg "${RED}[!] $(tprintf ota_rollback_restore_fail "$svc" "${backup:-none}")${NC}" >&2
    fi
    # X-06: do not start a service that was intentionally stopped (e.g.
    # MANUAL_STOPPED or TRAFFIC_BLOCKED); just restore the binary + ownership.
    if [[ "$was_active" == '0' ]]; then
        record_core_family_ownership "$svc" >/dev/null 2>&1 && rs_ok=1 || rs_ok=0
    elif restart_service_soft "$svc" >/dev/null 2>&1; then
        rs_ok=1
    else
        msg "${RED}[!] $(tprintf ota_rollback_restart_fail "$svc")${NC}" >&2
    fi
    if (( rb_ok == 1 && rs_ok == 1 )); then
        [[ -n "$tmp" ]] && rm -rf -- "$tmp"
        die "${svc} core upgrade rolled back because post-upgrade health checks failed."
    fi
    die "${svc} core upgrade ROLLBACK INCOMPLETE (binary_restore_ok=${rb_ok} service_restart_ok=${rs_ok}). Backup and logs preserved at: ${tmp:-unknown}. Manual recovery: restore '${backup:-none}' to '${bin}', then restart '${svc}'."
}

remove_core_family_force() {
    local srv="$1" path failed=0 core_paths=''
    local -a paths=()
    core_paths=$(core_family_paths "$srv") || return 1
    if [[ -n "$core_paths" ]]; then
        mapfile -t paths <<< "$core_paths" || return 1
    fi

    # Complete the safety preflight before deleting any sibling path. A mount
    # or symlink in one target must abort the whole forced cleanup rather than
    # leaving a partially removed core family before backup restoration.
    for path in "${paths[@]}"; do
        [[ -n "$path" ]] || continue
        [[ -e "$path" || -L "$path" ]] || continue
        [[ ! -L "$path" ]] || { failed=1; continue; }
        path_tree_has_mountpoint "$path" && { failed=1; continue; }
    done
    (( failed == 0 )) || return 1

    for path in "${paths[@]}"; do
        [[ -n "$path" ]] || continue
        [[ -e "$path" || -L "$path" ]] || continue
        # N-2 (GPT 2a): mark only when a removal is actually about to
        # happen. Marking before the loop armed the gate even when every
        # family path was already absent (nothing removed).
        ABOX_DEPLOY_TX_MUTATED=1
        rm -rf -- "$path" || failed=1
    done
    (( failed == 0 ))
}

restore_saved_trap() {
    local signal="$1" saved="$2"
    trap - "$signal"
    [[ -n "$saved" ]] && eval "$saved"
}

restore_deployment_transaction_traps() {
    restore_saved_trap EXIT "$ABOX_TX_PREV_TRAP_EXIT"
    restore_saved_trap INT "$ABOX_TX_PREV_TRAP_INT"
    restore_saved_trap TERM "$ABOX_TX_PREV_TRAP_TERM"
    restore_saved_trap HUP "$ABOX_TX_PREV_TRAP_HUP"
    ABOX_TX_PREV_TRAP_EXIT=''; ABOX_TX_PREV_TRAP_INT=''; ABOX_TX_PREV_TRAP_TERM=''; ABOX_TX_PREV_TRAP_HUP=''
}

# F3: signal critical section (GPT Q3, defect 2). The protected unit is
# ONE ROLLBACK, however it was entered (signal, EXIT, die hook, explicit
# call) -- not one handler entry. While a rollback runs, a further
# INT/TERM/HUP must neither re-enter a handler nor kill the rollback.
# The verdict prescribes `trap ''` (ignore) rather than `trap -`
# (restore the default disposition, which lets the second signal kill
# the rollback outright). A bare `trap ''` would additionally DROP the
# request: ignored signals are not redelivered, so a termination that
# arrives during an explicit rollback would be silently swallowed and
# the caller would return to the menu and keep deploying. The recording
# handler below implements the same ignore -- the signal is not acted
# on for the duration of the rollback -- while retaining the FIRST
# pending request so the wrapper can honour it when the rollback
# finishes (exit with the pending code on explicit/die paths; the
# signal/EXIT paths already exit with the first code). First request
# wins; the pending request is cleared by begin/commit.
_tx_record_terminate_request() {
    local sig="$1" code="$2"
    [[ -n "${ABOX_TX_TERMINATE_PENDING_SIG:-}" ]] && return 0
    ABOX_TX_TERMINATE_PENDING_SIG="$sig"
    ABOX_TX_TERMINATE_PENDING_CODE="$code"
}

# Arm the critical section for the rollback about to run: further
# INT/TERM/HUP only record a pending termination request. Idempotent:
# arming twice installs the same traps. The pre-transaction traps are
# NOT touched here; the rollback wrapper restores them when done.
_tx_arm_rollback_critical_section() {
    trap '_tx_record_terminate_request HUP 129' HUP
    trap '_tx_record_terminate_request INT 130' INT
    trap '_tx_record_terminate_request TERM 143' TERM
    ABOX_TX_IN_ROLLBACK=1
}

# N-2 (2026-12-01): mutation-phase gate. ABOX_DEPLOY_TX_MUTATED is 0
# from begin until this transaction first changes live deployment
# state (a target-family binary/config/unit/data path, or managed
# service state). Every marking call below runs BEFORE the live change
# it guards commits, so a signal landing between the mark and the
# commit still takes the conservative (mutated) path. Pre-prompt
# firewall preparation (residue_takeover_clear, clean_nat_rules,
# clean_input_rules, save_firewall_rules) does NOT mark: it only
# touches A-Box-owned rules the deploy itself recreates. N-2
# follow-up (2026-12-02): it DOES set ABOX_DEPLOY_TX_FW_PRECLEANED
# (direct assignment at each deploy site, before the block) plus the
# pre-clean owned-rule count ABOX_DEPLOY_TX_FW_PRECLEANED_RULES, so
# the no-op rollback can restore the rules it deleted from the
# pre-backup's firewall snapshots and verify the count; without the
# flag the no-op branch restores nothing. The SS
# whitelist apply (_apply_ss_whitelist_txn) DOES mark (O3-01): it runs
# after the wizard prompts and its DROP rules are not recreated by a
# deploy that never happens, so an abort must take the full rollback. The rollback
# reads this flag in deployment_transaction_rollback_inner: an
# unmutated transaction rolls back as a no-op, and the signal and EXIT
# abort paths share that gate (both go through the inner function).
# Marking is a direct assignment (`ABOX_DEPLOY_TX_MUTATED=1`) at each
# call site, never a helper call behind a redirection: if opening
# /dev/null ever failed, the helper would never run and the gate would
# fail open (GPT review). A direct assignment cannot fail and needs no
# helper to exist, so extraction fixtures that lift a single function
# keep working.
ABOX_DEPLOY_TX_MUTATED=0
# N-2 (A2): provenance for the no-op gate. Set to 1 only by
# begin_deployment_transaction, in this process. A rollback that
# reaches inner without a begin -- the manual restore
# (restore_from_backup) and hand-constructed extraction fixtures
# (fx-restore-shortcut-d7) set ACTIVE=1 themselves -- must take the
# full path: their flag is meaningless (no marked primitive ever ran
# under a begin), and no-op'ing them would report success while live
# state is half-destroyed.
ABOX_DEPLOY_TX_BEGUN=0

deployment_transaction_signal_abort() {
    local signal="$1" code=1
    case "$signal" in INT) code=130 ;; HUP) code=129 ;; TERM) code=143 ;; esac
    # A rollback is already running (entered via EXIT/die/explicit
    # call): record this as the pending termination and let the running
    # rollback finish; never re-enter it, never exit mid-rollback.
    if [[ "${ABOX_TX_IN_ROLLBACK:-0}" == 1 ]]; then
        _tx_record_terminate_request "$signal" "$code"
        return 0
    fi
    # First termination request: save its exit code. The rollback
    # wrapper arms the critical section and runs the rollback to
    # completion; this path then exits with the FIRST code (a pending
    # second request is already honoured by exiting at all).
    ABOX_TX_ROLLBACK_TERMINATING=1
    deployment_transaction_rollback "signal ${signal}" || true
    exit "$code"
}

deployment_transaction_exit_abort() {
    local code=$? _tx_abort_old_exit="${ABOX_TX_PREV_TRAP_EXIT:-}" _tx_abort_old_cmd=''
    trap - EXIT
    if [[ "${ABOX_DEPLOY_TX_ACTIVE:-0}" == 1 ]]; then
        # EXIT-triggered active rollback is protected the same way:
        # the wrapper arms the critical section, so a HUP/INT/TERM
        # arriving mid-rollback only records a pending request. This
        # path is already exiting with $code, so the pending request
        # needs no separate exit.
        ABOX_TX_ROLLBACK_TERMINATING=1
        deployment_transaction_rollback "unexpected shell exit ${code}" || true
    fi
    # The old EXIT handler must run explicitly: restoring it here and
    # then exiting does NOT re-trigger it (verified by experiment).
    # The saved string is trap -p output ("trap -- 'cmd' SIGNAL").
    # Strip the prefix and the trailing SIGNAL, then double-eval the
    # quoted command (first eval unquotes it, second executes it).
    # Without stripping, SIGNAL would become an extra argument to the
    # handler (an rm handler would delete a target named EXIT).
    if [[ -n "$_tx_abort_old_exit" ]]; then
        _tx_abort_old_cmd="${_tx_abort_old_exit#trap -- }"
        _tx_abort_old_cmd="${_tx_abort_old_cmd% *}"
        # Restore the original exit status for the old handler:
        # $? was clobbered to 0 by the commands above, so the
        # handler would otherwise see success on a failed exit.
        (exit "$code")
        eval "eval $_tx_abort_old_cmd" || true
    fi
    restore_deployment_transaction_traps
    exit "$code"
}

install_deployment_transaction_traps() {
    ABOX_TX_PREV_TRAP_EXIT=$(trap -p EXIT || true)
    ABOX_TX_PREV_TRAP_INT=$(trap -p INT || true)
    ABOX_TX_PREV_TRAP_TERM=$(trap -p TERM || true)
    ABOX_TX_PREV_TRAP_HUP=$(trap -p HUP || true)
    trap 'deployment_transaction_exit_abort' EXIT
    trap 'deployment_transaction_signal_abort INT' INT
    trap 'deployment_transaction_signal_abort TERM' TERM
    trap 'deployment_transaction_signal_abort HUP' HUP
}

cleanup_ephemeral_deployment_transaction_dir() {
    local dir="${ABOX_DEPLOY_TX_EPHEMERAL_DIR:-}"
    [[ -n "$dir" && "$dir" == /run/A-Box-uninstall-tx.* && "$dir" != /run/ ]] || return 0
    rm -rf -- "$dir" 2>/dev/null || true
    ABOX_DEPLOY_TX_EPHEMERAL_DIR=''
}

# SYD-B E14: read-only pre-verification of a backup: the checksum,
# hmac, archive, safety and init-compat gates of a restore, run
# BEFORE any target is deleted. Returns 0 only when the backup
# would pass the restore's own pre-destructive gates.
verify_backup_restorable() {
    # R15-09 (sibling of the core-upgrade defect): this used to verify
    # the SHARED archive directly and keep no private copy at all, so
    # the deployment rollback could delete the core and then find the
    # shared backup rotated away. Pin FIRST (archive + sidecars into a
    # private work dir), run every check against the pin, and retain it
    # on opt-in (3rd arg retain=1) for the rollback to consume through
    # the existing restore arguments. A retained pin is published as
    # ABOX_VERIFY_PINNED_WORK only after every gate succeeds. The
    # explicit key file keeps its caller-provided path (it is not a
    # shared-backup sidecar).
    local backup="${1:-}" key_file="${2:-}" retain="${3:-0}" work root _pbc _rbs='' _stat_mode=''
    [[ -n "$backup" && -f "$backup" && ! -L "$backup" ]] || return 1
    if [[ -n "${ABOX_VERIFY_PINNED_WORK:-}" ]]; then
        if [[ -d "$ABOX_VERIFY_PINNED_WORK" ]]; then
            return 1
        fi
        ABOX_VERIFY_PINNED_WORK=''
    fi
    work=$(mktemp -d /tmp/A-Box-verify.XXXXXX) || return 1
    # R1-13d: the pin directory holds the recovery bundle (archive +
    # sidecars); it must be private. A chmod that fails, or a mode
    # that is not exactly 700, refuses rather than publishing a
    # world-readable bundle.
    chmod 700 "$work" || { rm -rf "$work"; return 1; }
    # GPT review: the bare [[ "$(stat ...)" == 700 ]] discards stat's
    # status -- a stat that emitted 700 and then failed would be
    # accepted. Capture the output only when stat itself succeeds.
    _stat_mode=$(stat -c %a "$work" 2>/dev/null) && [[ "$_stat_mode" == 700 ]] || { rm -rf "$work"; return 1; }
    _pbc="$work/$(basename "$backup")"
    cp -- "$backup" "$_pbc" || { rm -rf "$work"; return 1; }
    chmod 600 "$_pbc" || { rm -rf "$work"; return 1; }
    for _rbs in "${backup}.sha256" "${backup}.hmac" "${backup}.key"; do
        # R1-13b: a sidecar that is a symlink must never be followed:
        # the pinned copy would silently contain attacker-chosen bytes.
        if [[ -L "$_rbs" ]]; then
            rm -rf "$work"; return 1
        fi
        if [[ -e "$_rbs" ]]; then
            # R1-13c: a sidecar that exists but is not a regular file
            # (FIFO, device, socket) must not reach cp: cp would
            # block forever reading it. Refuse instead.
            [[ -f "$_rbs" ]] || { rm -rf "$work"; return 1; }
            cp -- "$_rbs" "$work/$(basename "$_rbs")" || { rm -rf "$work"; return 1; }
        fi
    done
    backup_checksum_verify "$_pbc" "${_pbc}.sha256" || { rm -rf "$work"; return 1; }
    if [[ -n "$key_file" ]]; then
        backup_auth_verify_with_key_file "$_pbc" "${_pbc}.hmac" "$key_file" || { rm -rf "$work"; return 1; }
    else
        backup_auth_verify "$_pbc" "${_pbc}.hmac" || { rm -rf "$work"; return 1; }
    fi
    validate_backup_archive "$_pbc" || { rm -rf "$work"; return 1; }
    tar -xzf "$_pbc" -C "$work" 2>/dev/null || { rm -rf "$work"; return 1; }
    root="$work/root"
    assert_restore_target_safe "$root" || { rm -rf "$work"; return 1; }
    assert_restore_shortcut_safe "$root" || { rm -rf "$work"; return 1; }
    validate_backup_core_init_compatibility "$root" || { rm -rf "$work"; return 1; }
    if [[ "$retain" == 1 ]]; then
        ABOX_VERIFY_PINNED_WORK="$work"
    else
        rm -rf "$work"
    fi
    return 0
}

# SYD-B E14: restart services from a backup's recorded state, used
# when a rollback cannot restore the backup itself (or when the
# backup fails pre-verification): the old deployment must not be
# left stopped. Best-effort; never masks the caller's failure.
# SYD-B2 E13/E14: best-effort restart of snapshot-active services.
# Used when the strict service-state restore fails (e.g. a stale 644
# state file from an old backup): starting a service whose config is
# intact restores availability; starting one whose config is broken
# fails silently, no worse than leaving it down. Only services the
# snapshot marks active=1 are started, and only the three managed
# families; anything else is ignored.
_rollback_start_snapshot_services() {
    local state_file="$1" _srv _active _enabled _extra _failed=0
    [[ -r "$state_file" && -f "$state_file" && ! -L "$state_file" ]] || return 1
    while IFS='|' read -r _srv _active _enabled _extra || [[ -n "$_srv" ]]; do
        [[ -n "$_srv" ]] || continue
        [[ "$_active" == 1 ]] || continue
        case "$_srv" in xray|sing-box|hysteria|shadowsocks|xray-latest) ;; *) continue ;; esac
        abox_owns_service "$_srv" || { msg "[!] Rollback fallback: skipping ${_srv} from snapshot (not A-Box-owned)."; continue; }
        # q06-N5 (R-P): a failed start attempt counts. The old code
        # swallowed every start failure (|| true) and always returned
        # 0, so callers could not tell "services back" from "services
        # still down". Skipped services (not owned / not active) are
        # not failures; only an attempted start that fails sets the
        # failure flag. The two || true callers are unaffected.
        if [[ "${INIT_SYS:-}" == systemd ]]; then
            systemctl start "$_srv" >/dev/null 2>&1 || _failed=1
        elif command -v rc-service >/dev/null 2>&1; then
            rc-service "$_srv" start >/dev/null 2>&1 9>&- 10>&- || _failed=1
        fi
        msg "[!] Rollback fallback: attempted to start ${_srv} from snapshot (strict service-state restore failed)."
    done < "$state_file"
    return "$_failed"
}

# N6-A: pre-deployment snapshot of services.state, kept OUTSIDE the
# backup archive. The rollback restart gate reads meta/services.state
# out of the backup tarball; an in-place tamper of the gzip stream
# before that member (S2) makes the state unrecoverable and leaves
# every service down. The snapshot is a private copy taken at
# transaction begin, while the just-created archive is still intact.
ABOX_DEPLOY_TX_STATE_SNAPSHOT=''

# Drop the snapshot file (if any) and clear the pointer. Called on
# commit and at the end of every rollback; begin also clears a stale
# snapshot before taking a new one, so no stale state is ever reused.
_tx_clear_services_state_snapshot() {
    if [[ -n "${ABOX_DEPLOY_TX_STATE_SNAPSHOT:-}" && -f "$ABOX_DEPLOY_TX_STATE_SNAPSHOT" ]]; then
        rm -f -- "$ABOX_DEPLOY_TX_STATE_SNAPSHOT" 2>/dev/null || true
    fi
    ABOX_DEPLOY_TX_STATE_SNAPSHOT=''
}

# Virgin-deploy fix: transaction-private empty-state marker. A bare
# 0-byte file can never be a verified snapshot: resume restores only
# the pointer (see _tx_resume_establish_context) and a snapshot
# truncated to 0 bytes afterwards is indistinguishable from a genuine
# virgin pre-state. The marker below is recognised ONLY by the
# transaction snapshot parser; it is an illegal row for
# validate_services_state_file, so it can never leak into an archive,
# a restore, a journal or an expected-file as a valid state.
# _tx_snapshot_is_none <file>: 0 iff the file is exactly the verified
# empty-pre-state marker: a regular file, not a symlink, owned by the
# effective uid, mode exactly 600, byte-identical to the marker line.
_tx_snapshot_is_none() {
    local file="${1:-}"
    [[ -n "$file" && -f "$file" && ! -L "$file" && -O "$file" ]] || return 1
    [[ "$(stat -c '%a' -- "$file" 2>/dev/null)" == 600 ]] || return 1
    if command -v cmp >/dev/null 2>&1; then
        cmp -s -- "$file" <(printf '%s\n' 'ABOX-TX-SERVICES/v1:none')
    else
        # CD-02 (20261203): minimal hosts ship no cmp (diffutils), and
        # the bare cmp above then returns 127 -- which made a virgin
        # marker unrecognisable and a virgin deploy unable to begin.
        # Pure-builtin exact comparison: one line, byte-equal to the
        # marker, with a terminating newline, and nothing after it.
        # The first read's rc 0 proves the newline exists; a second
        # successful read, or a non-empty trailing fragment, proves
        # extra bytes. No external command beyond the stat above.
        local _marker='ABOX-TX-SERVICES/v1:none' _line='' _extra=''
        {
            IFS= read -r _line || return 1
            [[ "$_line" == "$_marker" ]] || return 1
            if IFS= read -r _extra; then return 1; fi
            [[ -z "$_extra" ]] || return 1
        } < "$file"
    fi
}

# _tx_encode_checked_services_state <src> <dst>: encode an already
# validated services.state into a private snapshot file. A non-empty
# source must pass the strict validator; an empty source is encoded
# as the marker (never as a bare 0-byte file). Fails closed on a
# missing/symlinked source, a pre-existing destination, or a chmod
# failure. The caller must already have decided the empty file is
# truthful (backup-time G8-4 in validate_extracted_backup_content).
_tx_encode_checked_services_state() {
    local src="$1" dst="$2"
    [[ -n "$src" && -n "$dst" && -f "$src" && ! -L "$src" ]] || return 1
    # The destination may already exist as the caller's fresh mktemp
    # file (snapshot path); it must never be a symlink. Refusing a
    # symlinked destination keeps the handoff use safe against a
    # planted link, without rejecting the snapshot's own temp file.
    [[ ! -L "$dst" ]] || return 1
    if [[ -s "$src" ]]; then
        validate_services_state_file "$src" || return 1
        cat -- "$src" > "$dst" || return 1
    else
        printf '%s\n' 'ABOX-TX-SERVICES/v1:none' > "$dst" || return 1
    fi
    chmod 600 "$dst" || { rm -f -- "$dst"; return 1; }
}

# _tx_archive_matches_created_digest <archive> <expected>: 0 iff the
# archive's bytes still match the SHA-256 the backup producer computed
# over the private temp archive just before publishing it. The digest
# is a pre-publish fact carried through the transaction handoff; a
# sidecar re-read from the (replaceable) backup directory is never
# used as the trust anchor here.
_tx_archive_matches_created_digest() {
    local archive="$1" expected="$2" sum
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || return 1
    [[ -n "$archive" && -f "$archive" && ! -L "$archive" ]] || return 1
    sum=$(sha256sum < "$archive") || return 1
    [[ "${sum%% *}" == "$expected" ]]
}

# deployment_transaction_snapshot_services_state <backup> <expected-sha256> <handoff>:
# copy the backup producer's already-validated service state out of the
# transaction handoff into a private file outside the archive (mode
# 600) and point ABOX_DEPLOY_TX_STATE_SNAPSHOT at it. The archive
# itself is never re-parsed for state here: the handoff snapshot is
# the producer's verdict, bound to these exact archive bytes by the
# pre-publish digest. There is no "no handoff, trust the tar" branch.
# Fails closed (non-zero, no pointer left) when the digest mismatches,
# the handoff snapshot is missing, or the copied snapshot is neither
# the empty-state marker nor a strictly valid state file.
deployment_transaction_snapshot_services_state() {
    local backup="${1:-}" expected="${2:-}" handoff="${3:-}" snap
    _tx_clear_services_state_snapshot
    [[ -n "$backup" && -f "$backup" && ! -L "$backup" ]] || return 1
    _tx_archive_matches_created_digest "$backup" "$expected" || return 1
    [[ -n "$handoff" && -f "$handoff/services.snapshot" && ! -L "$handoff/services.snapshot" ]] || return 1
    snap=$(mktemp /tmp/A-Box-tx-services-state.XXXXXX) || return 1
    if ! cp -- "$handoff/services.snapshot" "$snap" ||
       ! chmod 600 "$snap" ||
       ! { _tx_snapshot_is_none "$snap" || validate_services_state_file "$snap"; }
    then
        rm -f -- "$snap"
        return 1
    fi
    ABOX_DEPLOY_TX_STATE_SNAPSHOT="$snap"
    return 0
}

rollback_restart_services_from_backup() {
    # $2=trust flag (default 0): 1 only when the caller verified this
    # archive (verify_backup_restorable / _tx_reverify_pinned_archive).
    # G4-03 (arb-B): a merely format-valid archive state must never
    # decide which services start -- an unverified archive's state is
    # skipped outright and the pre-deployment snapshot (N6-A) is used
    # instead. The wrapper's fallback runs after an inner failure
    # that may be a pre-verify failure, so it passes 0; the inner
    # retry and resume paths verified the pin first and pass 1.
    local backup="${1:-}" trusted="${2:-0}" work='' state rc=0
    # Virgin-deploy fix: a verified empty pre-state restarts nothing.
    # The marker means "begin proved there were no services"; it must
    # win over any archive state (the archive may have changed since
    # begin). Without this early return the snapshot fallback below
    # would reject the marker via validate_services_state_file and
    # report failure for a transaction whose pre-state was
    # legitimately empty.
    if _tx_snapshot_is_none "${ABOX_DEPLOY_TX_STATE_SNAPSHOT:-}"; then
        return 0
    fi
    # R-G a05-N3: a missing archive must not block the N6-A snapshot
    # fallback below. The snapshot was extracted and validated at
    # transaction begin, independent of the archive, so the old gate
    # (missing archive -> return 1 up front) defeated the fallback's
    # purpose. Only when NEITHER the archive NOR the snapshot can
    # restart services does this return 1 (at the end).
    # q06-N6 (R-P): the extraction work dir is allocated ONLY when
    # the archive will actually be used -- that is, when the caller
    # verified it ($2 == 1). With trusted=0 the archive state is
    # ignored by design (G4-03), so allocating the work dir first
    # meant a mktemp failure returned 1 before the snapshot fallback
    # was ever tried. A mktemp failure on the trusted path likewise
    # falls through to the snapshot below instead of returning 1:
    # the snapshot is the fallback for an unusable archive state,
    # and an unallocatable work dir is one more way the archive
    # state is unusable.
    if [[ -n "$backup" && -f "$backup" && ! -L "$backup" && "$trusted" == 1 ]]; then
        if work=$(mktemp -d /tmp/A-Box-rollback-state.XXXXXX); then
            # N6: do not gate on tar's exit code. A damaged compressed stream
            # can still yield an intact meta/services.state (tar reports the
            # gzip CRC error only at the end of the stream, rc=2); the state
            # file's presence is the gate, not tar's rc. The state must also
            # pass validate_services_state_file: the strict restore validates
            # too, but the fallback below parses loosely and would otherwise
            # start a service from a corrupt/truncated state line.
            tar -xzf "$backup" -C "$work" meta/services.state 2>/dev/null || true
            # G4-03: the archive state is used ONLY when the caller verified
            # this archive ($2 == 1). Otherwise the extracted state -- however
            # format-valid -- is ignored and the N6-A snapshot fallback below
            # decides, so an unverified archive can never start services.
            if [[ -f "$work/meta/services.state" ]] && validate_services_state_file "$work/meta/services.state"; then
                state="$work/meta/services.state"
                if restore_managed_service_state "$state"; then
                    rc=0
                else
                    rc=$?
                    # SYD-B2 E13/E14: strict restore failed; still bring back
                    # whatever the snapshot marks active, best-effort, so a
                    # failed deployment never leaves services down.
                    _rollback_start_snapshot_services "$state" || true
                fi
                rm -rf -- "$work"
                return $rc
            fi
        fi
    fi
    # N6-A: the archive's state could not be recovered (S2: gzip damage
    # before the state member, a corrupt in-archive state, or no
    # archive at all). Fall back to the pre-deployment snapshot taken
    # at transaction begin.
    # Restart-only: _rollback_start_snapshot_services only starts
    # services the snapshot marks active=1, never restores files, and
    # the snapshot itself must pass validate_services_state_file, so a
    # corrupt/truncated snapshot starts nothing. Only when the snapshot
    # is missing or invalid too does this fail (return 1 below).
    if [[ -n "${ABOX_DEPLOY_TX_STATE_SNAPSHOT:-}" && -f "$ABOX_DEPLOY_TX_STATE_SNAPSHOT" && ! -L "$ABOX_DEPLOY_TX_STATE_SNAPSHOT" ]] \
        && validate_services_state_file "$ABOX_DEPLOY_TX_STATE_SNAPSHOT"; then
        msg "[!] Rollback fallback: archive state unrecoverable; restarting services from the pre-deployment snapshot."
        # q06-N5 (R-P): report the snapshot start's result. The old
        # code ran the start with `|| true` and then unconditionally
        # returned 0, so a snapshot whose services all failed to start
        # was reported as a successful rollback (and the wrapper
        # recorded ABOX_ROLLBACK_FALLBACK_RC='0' for it). Return the
        # start's rc: 0 only when every attempted start succeeded.
        if _rollback_start_snapshot_services "$ABOX_DEPLOY_TX_STATE_SNAPSHOT"; then
            [[ -n "$work" ]] && rm -rf -- "$work"
            return 0
        fi
        [[ -n "$work" ]] && rm -rf -- "$work"
        return 1
    fi
    [[ -n "$work" ]] && rm -rf -- "$work"
    return 1
}

# L8: inventory of A-Box residue left behind by an aborted rollback.
# Prints one line per item (cron blocks present, jail/filter files,
# loaded A-Box jails, fail2ban running state). Never fails (rc 0); an
# unqueryable source is reported as unknown, never guessed.
rollback_residual_inventory() {
    local _blocks='' _f='' _loaded=''
    _blocks=$(_current_abox_cron_blocks 2>/dev/null | cut -f1 | paste -sd, - 2>/dev/null || true)
    printf 'cron blocks present: %s\n' "${_blocks:-none}"
    for _f in /etc/fail2ban/jail.d/A-Box.local /etc/fail2ban/filter.d/A-Box.conf; do
        if [[ -e "$_f" || -L "$_f" ]]; then printf 'file present: %s\n' "$_f"; else printf 'file absent: %s\n' "$_f"; fi
    done
    if command -v fail2ban-client >/dev/null 2>&1; then
        if fail2ban_service_running 2>/dev/null; then
            _loaded=$(fail2ban_loaded_jails 2>/dev/null | grep '^A-Box-' | paste -sd, - || true)
            printf 'fail2ban running; loaded A-Box jails: %s\n' "${_loaded:-none}"
        else
            printf 'fail2ban not running\n'
        fi
    else
        printf 'fail2ban not installed\n'
    fi
    return 0
}

# L8: unified abort exit for deployment_transaction_rollback_inner.
# Records WHICH stage the rollback reached and the residual inventory
# in the rollback state file, and reports both; preserves the caller's
# rc. This function deletes nothing: the default abort policy is to
# KEEP the running state and report, never to clean up silently (see
# _rollback_abort_cron_best_effort for the single narrow exception).
_rollback_record_abort() {
    local _stage="${1:-unknown}" _rc="${2:-1}"
    # R1-24c: never write the abort record through a symlinked state
    # path; the message and the residual inventory still go to stderr.
    if [[ ! -L "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" ]]; then
    {
        printf 'abort-stage: %s\n' "$_stage"
        printf 'abort-rc: %s\n' "$_rc"
        rollback_residual_inventory
    } >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    fi
    msg "${RED}[!] Rollback aborted at stage: ${_stage} (rc=${_rc}). Residual A-Box state was preserved; inventory:${NC}" >&2
    rollback_residual_inventory >&2 || true
    return "$_rc"
}

# L8: narrow best-effort cron cleanup for abort exits AFTER the backup
# was verified. Only removes a block when the VERIFIED backup's cron
# proves it absent there (so it was created by this transaction) AND
# it is present now. Never touches fail2ban files or loaded jails on
# abort paths, and never runs when pre-verification failed (an
# untrusted backup must not decide deletions). Failures are ignored.
_rollback_abort_cron_best_effort() {
    local _pinned_dir="${1:-}" _cron='' _name _known _bare_found _present_now
    [[ -n "$_pinned_dir" ]] || return 0
    _cron="$_pinned_dir/meta/cron.abox.txt"
    [[ -f "$_cron" && ! -L "$_cron" ]] || return 0
    validate_abox_cron_file "$_cron" 2>/dev/null || return 0
    _present_now=$(_current_abox_cron_blocks 2>/dev/null | cut -f1 || true)
    for _name in PROBE GEO TRAFFIC USERGUARD; do
        grep -Fq "# A-Box ${_name} BEGIN" "$_cron" 2>/dev/null && continue
        _bare_found=0
        while IFS= read -r _known || [[ -n "$_known" ]]; do
            if grep -Fxq "$_known" "$_cron" 2>/dev/null; then _bare_found=1; break; fi
        done < <(_abox_cron_block_known_lines "$_name")
        (( _bare_found == 1 )) && continue
        grep -Fxq "$_name" <<< "$_present_now" || continue
        remove_abox_cron_block "$_name" >/dev/null 2>&1 || true
        msg "[!] Rollback abort: removed ${_name} cron block created by this transaction (absent from the verified backup)." >&2
    done
    return 0
}

# F3: per-family primary config path (production layout). The F3
# fixture overrides this with its temp roots, exactly like the
# mocked core_family_paths it already provides.
_tx_family_config_path() {
    case "$1" in
        sing-box) printf '%s\n' /etc/sing-box/config.json ;;
        xray) printf '%s\n' /usr/local/etc/xray/config.json ;;
        hysteria) printf '%s\n' /etc/hysteria/config.yaml ;;
        shadowsocks) printf '%s\n' /etc/shadowsocks/config.json ;;
        xray-latest) printf '%s\n' /etc/ddr/xray-latest/config.json ;;
        *) return 1 ;;
    esac
}

# F3: archive member path for a family's primary config, in the
# backup layout (root + production path). This is a property of the
# backup FORMAT, independent of the live root: a test double may
# relocate the live tree (by overriding _tx_family_config_path)
# without changing the archive layout, so the byte-compare in
# _tx_family_config_matches_backup keeps working.
_tx_family_config_archive_member() {
    case "$1" in
        sing-box) printf '%s\n' root/etc/sing-box/config.json ;;
        xray) printf '%s\n' root/usr/local/etc/xray/config.json ;;
        hysteria) printf '%s\n' root/etc/hysteria/config.yaml ;;
        shadowsocks) printf '%s\n' root/etc/shadowsocks/config.json ;;
        xray-latest) printf '%s\n' root/etc/ddr/xray-latest/config.json ;;
        *) return 1 ;;
    esac
}

# R1-19: live path of a family's service unit, by init system.
# Mirrors the unit entries core_family_paths reports for the family.
_tx_family_unit_path() {
    local init
    init=$(effective_init_system 2>/dev/null || printf 'systemd')
    case "$1" in
        xray) case "$init" in systemd) printf '%s\n' /etc/systemd/system/xray.service ;; openrc) printf '%s\n' /etc/init.d/xray ;; *) return 1 ;; esac ;;
        sing-box) case "$init" in systemd) printf '%s\n' /etc/systemd/system/sing-box.service ;; openrc) printf '%s\n' /etc/init.d/sing-box ;; *) return 1 ;; esac ;;
        hysteria) case "$init" in systemd) printf '%s\n' /etc/systemd/system/hysteria.service ;; openrc) printf '%s\n' /etc/init.d/hysteria ;; *) return 1 ;; esac ;;
        shadowsocks) case "$init" in systemd) printf '%s\n' /etc/systemd/system/shadowsocks.service ;; openrc) printf '%s\n' /etc/init.d/shadowsocks ;; *) return 1 ;; esac ;;
        xray-latest) case "$init" in systemd) printf '%s\n' /etc/systemd/system/xray-latest.service ;; openrc) printf '%s\n' /etc/init.d/xray-latest ;; *) return 1 ;; esac ;;
        *) return 1 ;;
    esac
}

# R1-19: does the pinned archive carry this member (either spelling)?
# Three-way: 0 = present, 1 = absent after a successful listing,
# 2 = the listing itself failed. Callers must not treat 2 as absence:
# a failed listing proves nothing about the member (GPT re-review).
_tx_archive_has_member() {
    local _list
    _list=$(tar -tzf "$1" 2>/dev/null) || return 2
    grep -Fxq "$2" <<< "$_list" || grep -Fxq "./$2" <<< "$_list"
}

# R1-19: has this family's service unit ALREADY been restored from the
# pinned backup (byte-identical to the archived member)? Config
# equality alone is not a restore-complete predicate: a restore that
# writes configs but leaves the unit absent must not be reported
# complete. rc 0 = unit restored (or the archive carries no unit
# member for this family -- a backup may predate it), 1 = not
# restored, 2 = unknown family/init, or the archive listing failed
# (a failed listing is not proof of absence -- GPT re-review).
_tx_family_unit_matches_backup() {
    local srv="$1" pinned_archive="$2" unit='' member='' work='' archived='' _tries=0 _mrc=0
    unit=$(_tx_family_unit_path "$srv") || return 2
    member="root${unit}"
    [[ -n "$pinned_archive" && -f "$pinned_archive" && ! -L "$pinned_archive" ]] || return 1
    _tx_archive_has_member "$pinned_archive" "$member"; _mrc=$?
    if (( _mrc == 1 )); then return 0; fi
    if (( _mrc != 0 )); then return 2; fi
    [[ -f "$unit" && ! -L "$unit" ]] || return 1
    work=$(mktemp -d /tmp/A-Box-tx-compare.XXXXXX) || return 1
    tar -xzf "$pinned_archive" -C "$work" 2>/dev/null
    _tries=0
    while (( _tries < 5 )); do
        if [[ -f "$work/$member" && ! -L "$work/$member" ]]; then
            archived="$work/$member"
            break
        elif [[ -f "$work/./$member" && ! -L "$work/./$member" ]]; then
            archived="$work/./$member"
            break
        fi
        _tries=$(( _tries + 1 ))
        sleep 0.1
    done
    if [[ -z "$archived" ]]; then
        rm -rf -- "$work"
        return 1
    fi
    if cmp -s -- "$unit" "$archived"; then rm -rf -- "$work"; return 0; fi
    rm -rf -- "$work"
    return 1
}

# F3 Q8: cheap, side-effect-free preflight, run AFTER the backup is
# pinned and BEFORE the first destructive step (stop).
#  (1) The pinned archive must list meta/services.state, the member
#      both the restore tail and the N6-A fallback restart read. A
#      backup without it cannot restore service state, so aborting
#      here -- while services still run -- is strictly better than
#      discovering it after stop/remove.
#  (2) Every target family's paths must pass the same symlink/mount
#      preflight remove_core_family_force runs, so a remove failure
#      that used to abort AFTER services were stopped now aborts
#      BEFORE them. A missing path is fine (nothing to remove).
# R1-21d: re-verify a PINNED archive against its pinned sidecars.
# verify_backup_restorable checks the shared backup when the pin is
# created; a resume reuses the pin, and the pin may have been rebuilt
# since (a flipped config byte with a refreshed inner manifest still
# fails the outer checksum/hmac). Same gates, run against the pin
# itself -- no re-pinning, no re-read of the shared backup path.
_tx_reverify_pinned_archive() {
    local _pinned_archive="${1:-}" _key_file="${2:-}"
    [[ -n "$_pinned_archive" && -f "$_pinned_archive" && ! -L "$_pinned_archive" ]] || return 1
    backup_checksum_verify "$_pinned_archive" "${_pinned_archive}.sha256" || return 1
    if [[ -n "$_key_file" ]]; then
        backup_auth_verify_with_key_file "$_pinned_archive" "${_pinned_archive}.hmac" "$_key_file" || return 1
    else
        backup_auth_verify "$_pinned_archive" "${_pinned_archive}.hmac" || return 1
    fi
    validate_backup_archive "$_pinned_archive" || return 1
    return 0
}

# A family config member is deliberately NOT required: a legitimate
# pre-deployment backup may predate the family (L8's empty backups
# prove it), and restore tolerates a missing family. Returns 0 when
# the restore may proceed, 1 otherwise.
_tx_preflight_restore_members() {
    local _pinned_archive="$1" _members='' _srv _path _paths=''
    [[ -n "$_pinned_archive" && -f "$_pinned_archive" && ! -L "$_pinned_archive" ]] || return 1
    _members=$(tar -tzf "$_pinned_archive" 2>/dev/null) || return 1
    { grep -Fxq 'meta/services.state' <<< "$_members" || grep -Fxq './meta/services.state' <<< "$_members"; } || return 1
    for _srv in ${ABOX_DEPLOY_TX_TARGETS:-}; do
        _paths=$(core_family_paths "$_srv" 2>/dev/null) || return 1
        while IFS= read -r _path || [[ -n "$_path" ]]; do
            [[ -n "$_path" ]] || continue
            [[ -e "$_path" || -L "$_path" ]] || continue
            [[ ! -L "$_path" ]] || return 1
            path_tree_has_mountpoint "$_path" && return 1
        done <<< "$_paths"
    done
    return 0
}

# F3: has this family's config ALREADY been restored from the pinned
# backup (byte-identical to the archived member)? Tells "restore
# succeeded but the stage record was never written" from "restore
# never ran": re-deleting an already-restored family and re-running a
# restore that then fails again would turn a healthy system back into
# an orphan. rc 0 = restored, 1 = not restored (live config
# absent/unsafe, member absent, or bytes differ), 2 = unknown family
# (the caller must fail closed).
# F3 A2: byte-compare the live family config against the member
# stored in the pinned backup archive. Full-archive extraction to a
# temp dir (the same mechanism the restore path uses), gated on the
# member file's presence -- never on tar's exit code: tar reports rc=2
# for ownership failures on some filesystems even when the files land,
# and its single-member extraction proved intermittently unreliable in
# the sandbox ("Not found in archive" on byte-identical inputs, with
# the archive verified clean by header dump and full extraction).
# A failure to determine a match returns 1 (conservative: the caller
# takes the full re-run, never the cleanup-only path). Returns 0 only
# when the live file and the archived member are byte-identical.
_tx_family_config_matches_backup() {
    local srv="$1" pinned_archive="$2" cfg='' member='' work='' archived='' _tries=0
    cfg=$(_tx_family_config_path "$srv") || return 2
    member=$(_tx_family_config_archive_member "$srv") || return 2
    [[ -f "$cfg" && ! -L "$cfg" ]] || return 1
    [[ -n "$pinned_archive" && -f "$pinned_archive" && ! -L "$pinned_archive" ]] || return 1
    work=$(mktemp -d /tmp/A-Box-tx-compare.XXXXXX) || return 1
    tar -xzf "$pinned_archive" -C "$work" 2>/dev/null
    # Bounded retry on member visibility: the extracted file can be
    # momentarily unstatable on filesystems with delayed visibility
    # (observed in the sandbox: a just-extracted member failed [[ -f ]]
    # and then stat'ed fine a moment later with identical inputs).
    # A genuinely absent member still returns 1 after the budget.
    _tries=0
    while (( _tries < 5 )); do
        if [[ -f "$work/$member" && ! -L "$work/$member" ]]; then
            archived="$work/$member"
            break
        elif [[ -f "$work/./$member" && ! -L "$work/./$member" ]]; then
            archived="$work/./$member"
            break
        fi
        _tries=$(( _tries + 1 ))
        sleep 0.1
    done
    if [[ -z "$archived" ]]; then
        rm -rf -- "$work"
        return 1
    fi
    if cmp -s -- "$cfg" "$archived"; then rm -rf -- "$work"; return 0; fi
    rm -rf -- "$work"
    return 1
}

# CD-04 (20261203): has this family's BINARY already been restored
# from the pinned backup (byte-identical to the archived member)?
# The config/unit dispatch must not infer "restore ran" from
# config+unit alone: a binary-only deploy (e.g. a core upgrade) never
# changes them, so a rollback interrupted after the firewall clean
# would be misread as restored and the new binary + cleared firewall
# certified complete with the pin deleted. Same extraction idiom as
# the config matcher above (never gate on tar's exit code). rc 0 =
# restored, 1 = not restored (live binary absent, bytes differ, or
# the archive carries no binary while one is live -- the restore
# removes the family first and only restores what the backup holds),
# 2 = unknown family (the caller must fail closed).
_tx_family_binary_matches_backup() {
    local srv="$1" pinned_archive="$2" bin='' member='' work='' archived='' _tries=0 _mrc=0
    case "$srv" in
        xray) bin='/usr/local/bin/xray' ;;
        sing-box) bin='/usr/local/bin/sing-box' ;;
        hysteria) bin='/usr/local/bin/hysteria' ;;
        shadowsocks) bin='/usr/local/bin/ssserver' ;;
        xray-latest) bin='/usr/local/bin/xray-latest' ;;
        *) return 2 ;;
    esac
    member="root${bin}"
    [[ -n "$pinned_archive" && -f "$pinned_archive" && ! -L "$pinned_archive" ]] || return 1
    _tx_archive_has_member "$pinned_archive" "$member"; _mrc=$?
    if (( _mrc == 1 )); then
        [[ -e "$bin" || -L "$bin" ]] && return 1
        return 0
    fi
    if (( _mrc != 0 )); then return 2; fi
    [[ -f "$bin" && ! -L "$bin" ]] || return 1
    work=$(mktemp -d /tmp/A-Box-tx-compare.XXXXXX) || return 1
    tar -xzf "$pinned_archive" -C "$work" 2>/dev/null
    _tries=0
    while (( _tries < 5 )); do
        if [[ -f "$work/$member" && ! -L "$work/$member" ]]; then
            archived="$work/$member"
            break
        elif [[ -f "$work/./$member" && ! -L "$work/./$member" ]]; then
            archived="$work/./$member"
            break
        fi
        _tries=$(( _tries + 1 ))
        sleep 0.1
    done
    if [[ -z "$archived" ]]; then
        rm -rf -- "$work"
        return 1
    fi
    if cmp -s -- "$bin" "$archived"; then rm -rf -- "$work"; return 0; fi
    rm -rf -- "$work"
    return 1
}

# F3 A2: resume tail for a transaction whose restore already
# succeeded. Only the post-restore cleanup is re-run (pin dir, tx
# tmp, ephemeral dir), with the same path patterns inner uses. Never
# stops services, never removes families, never re-restores. Completes
# the state file and clears the transaction context on success.
_tx_resume_cleanup_only() {
    local _pinned_dir="$1" _pinned_archive="$2"
    local _tx_tmp="${ABOX_DEPLOY_TX_TMP:-}" _eph="${ABOX_DEPLOY_TX_EPHEMERAL_DIR:-}"
    local _state="${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}"
    local _srv _mrc _member='' _hmrc=0
    # R1-19: this is the choke point for the 'rollback: complete'
    # verdict, reached both from the config-match dispatch and from
    # the `last_stage == restored` dispatch (which skips that check).
    # Verify every target family before the pin is deleted: the unit
    # must match when the archive carries one, and the config must
    # match when the archive carries one. A member the archive does
    # not carry imposes no requirement (a backup may predate the
    # family). On failure the bundle is retained and no complete is
    # written.
    for _srv in ${ABOX_DEPLOY_TX_TARGETS:-}; do
        _tx_family_unit_matches_backup "$_srv" "$_pinned_archive"; _mrc=$?
        if (( _mrc != 0 )); then
            msg "${RED}[!] Rollback resume refused: ${_srv} unit not restored from the pinned backup. Recovery bundle retained: $_pinned_archive${NC}" >&2
            _rollback_record_abort 'resume-verify' 1
            return 1
        fi
        _tx_family_config_matches_backup "$_srv" "$_pinned_archive"; _mrc=$?
        if (( _mrc == 0 )); then
            :
        elif (( _mrc == 1 )); then
            _member=$(_tx_family_config_archive_member "$_srv" 2>/dev/null || true)
            # GPT re-review: only a CONFIRMED absence excuses a config
            # mismatch (the backup predates the family). A failed
            # listing (rc 2) proves nothing and must refuse, like a
            # positive membership result.
            _hmrc=1
            if [[ -n "$_member" ]]; then
                _tx_archive_has_member "$_pinned_archive" "$_member"; _hmrc=$?
            fi
            if (( _hmrc != 1 )); then
                msg "${RED}[!] Rollback resume refused: ${_srv} config not restored from the pinned backup. Recovery bundle retained: $_pinned_archive${NC}" >&2
                _rollback_record_abort 'resume-verify' 1
                return 1
            fi
        else
            msg "${RED}[!] Rollback resume refused: cannot verify ${_srv} config against the pinned backup. Recovery bundle retained: $_pinned_archive${NC}" >&2
            _rollback_record_abort 'resume-verify' 1
            return 1
        fi
    done
    # The files are restored, but services the snapshot marks active
    # may still be down: a stop-services abort can leave a partial
    # stop, and the restore's own restart never ran in that case.
    # CD-05 (20261203): restart from the pinned archive BEFORE the pin
    # is removed (the restart reads the archive); a failure here now
    # refuses the resume -- the pin is retained and no
    # 'rollback: complete' is written -- instead of certifying
    # completion while a service that should be active is still down.
    # The old `|| true` (best-effort, matching the N6-A fallback) is
    # gone: that fallback never writes a completion verdict, but this
    # function does, so a discarded restart result certified a
    # half-restored system as complete.
    # G4-03: pass 1 -- _tx_resume_run re-verified this pin
    # (_tx_reverify_pinned_archive) before dispatching here.
    # Q4-1: a resume that lands here already restored the backup
    # (stage: restored) -- but the first attempt may have been
    # interrupted before the legacy-restore hook ran. Re-run it
    # (idempotent) before the restart, or the legacy unit is still
    # missing and the restart below refuses.
    if ! _tx_restore_retired_xray_latest "$_pinned_archive"; then
        msg "${RED}[!] Rollback resume refused: retired xray-latest instance could not be restored. Recovery bundle retained: $_pinned_archive${NC}" >&2
        _rollback_record_abort 'xl-retire-restore' 1
        return 1
    fi
    if ! rollback_restart_services_from_backup "$_pinned_archive" 1; then
        msg "${RED}[!] Rollback resume refused: services could not be restarted from the pinned backup. Recovery bundle retained: $_pinned_archive${NC}" >&2
        _rollback_record_abort 'resume-restart' 1
        return 1
    fi
    if [[ -n "$_tx_tmp" ]]; then
        rm -rf -- "$_tx_tmp" || { msg "${RED}[!] Prior state restored, but transaction staging cleanup failed: $_tx_tmp${NC}" >&2; _rollback_record_abort 'tx-tmp-cleanup' 1; return 1; }
    fi
    if [[ -n "$_eph" && "$_eph" == /run/A-Box-uninstall-tx.* && "$_eph" != /run/ ]]; then
        rm -rf -- "$_eph" 2>/dev/null || { msg "${RED}[!] Prior state restored, but ephemeral transaction cleanup failed: $_eph${NC}" >&2; _rollback_record_abort 'ephemeral-cleanup' 1; return 1; }
    fi
    # G4-08 (arb-B): delete the pinned recovery bundle LAST, after
    # the tx-tmp and ephemeral cleanups (same reasoning as
    # deployment_transaction_rollback_inner): a cleanup failure
    # above must leave the pin in place so the serial retry can
    # still establish its context and re-attempt the cleanup.
    # R-G a05-N4: record bundle-cleaned BEFORE the rm (same crash
    # window as the inner function: rm first, record after, strands
    # a resume whose pin re-verification then fails on the gone pin).
    printf 'stage: bundle-cleaned\n' >> "$_state" 2>/dev/null || true
    rm -rf -- "$_pinned_dir" || { msg "${RED}[!] Prior state restored, but retained-bundle cleanup failed: $_pinned_dir${NC}" >&2; _rollback_record_abort 'bundle-cleanup' 1; return 1; }
    ABOX_VERIFY_PINNED_WORK=''
    ABOX_DEPLOY_TX_TARGETS=''
    ABOX_DEPLOY_TX_REASON=''
    ABOX_DEPLOY_TX_BACKUP=''
    ABOX_DEPLOY_TX_BACKUP_SHA256=''
    ABOX_DEPLOY_TX_TMP=''
    ABOX_DEPLOY_TX_BACKUP_DIR=''
    ABOX_DEPLOY_TX_KEY_FILE=''
    ABOX_DEPLOY_TX_EPHEMERAL_DIR=''
    ABOX_DEPLOY_TX_OWNER=''
    ABOX_DEPLOY_TX_RESUMING=0
    _tx_clear_xl_retire_registration
    standalone_preserve_cleanup
    _tx_clear_services_state_snapshot
    printf '%s\n' 'rollback: complete' >> "$_state" 2>/dev/null || true
    return 0
}

# F3 A2: establish the serial-retry context from the rollback state
# file (GPT Q7 option (b)). Same transaction, same pinned backup,
# same targets -- nothing is guessed. All of these fail closed (the
# bundle is retained and the original failure stands):
#  * the state file must name a non-empty tx-id, and it must match
#    the in-memory tx-id when one is set (fresh-process callers have
#    none, so the file is the authority there);
#  * backup, targets and pinned dir must exist and be safe (regular
#    files/dirs, never symlinks); a key file, when recorded, must
#    exist;
#  * the retry budget is exactly one per transaction (a `retry:`
#    line already in the state file refuses a second attempt);
#  * no other rollback process may still be alive (the pid recorded
#    in the state file, other than this process);
#  * every target must be a known family.
# On success the context is re-established in the transaction
# variables and ABOX_DEPLOY_TX_RESUMING=1. On failure RESUMING is
# left 0 and no variable is trusted.
_tx_resume_establish_context() {
    local state="${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}"
    local tx_id='' backup='' targets='' pinned_dir='' key_file='' snap='' retry_n=0 _rb_pid='' _srv
    [[ -f "$state" && ! -L "$state" ]] || return 1
    # GPT review: 'rollback: complete' is written as a whole line, so
    # match the whole line -- a substring match could be fooled by the
    # text appearing inside another record (e.g. a recorded path).
    grep -qxF 'rollback: complete' "$state" 2>/dev/null && return 1
    tx_id=$(grep '^tx-id: ' "$state" 2>/dev/null | tail -1 | sed 's/^tx-id: //')
    [[ -n "$tx_id" ]] || return 1
    if [[ -n "${ABOX_DEPLOY_TX_ID:-}" && "$ABOX_DEPLOY_TX_ID" != "$tx_id" ]]; then return 1; fi
    backup=$(grep '^backup: ' "$state" 2>/dev/null | tail -1 | sed 's/^backup: //')
    targets=$(grep '^targets: ' "$state" 2>/dev/null | tail -1 | sed 's/^targets: //')
    pinned_dir=$(grep '^pinned-dir: ' "$state" 2>/dev/null | tail -1 | sed 's/^pinned-dir: //')
    key_file=$(grep '^key-file: ' "$state" 2>/dev/null | tail -1 | sed 's/^key-file: //')
    snap=$(grep '^services-snapshot: ' "$state" 2>/dev/null | tail -1 | sed 's/^services-snapshot: //')
    [[ -n "$backup" && -n "$targets" && -n "$pinned_dir" ]] || return 1
    if [[ -n "${ABOX_DEPLOY_TX_BACKUP:-}" && "$ABOX_DEPLOY_TX_BACKUP" != "$backup" ]]; then return 1; fi
    if [[ -n "${ABOX_DEPLOY_TX_TARGETS:-}" && "$ABOX_DEPLOY_TX_TARGETS" != "$targets" ]]; then return 1; fi
    [[ -f "$backup" && ! -L "$backup" ]] || return 1
    # CD-03 (20261203): the pin-existence gate must tolerate the state
    # the R-G a05-N4 fast path was written for: `stage: bundle-cleaned`
    # (last) + `stage: restored` recorded, with no `bundle-cleanup`
    # abort -- there the pin is EXPECTED to be gone (deleted after the
    # record), and hard-requiring it made the fast path unreachable,
    # stranding the transaction in an unresolvable state. Any other
    # pin absence still refuses.
    if [[ ! -d "$pinned_dir" || -L "$pinned_dir" || ! -f "$pinned_dir/$(basename -- "$backup")" || -L "$pinned_dir/$(basename -- "$backup")" ]]; then
        local _last_stage='' _abort_stage=''
        _last_stage=$(grep '^stage: ' "$state" 2>/dev/null | tail -1 | sed 's/^stage: //')
        _abort_stage=$(grep '^abort-stage: ' "$state" 2>/dev/null | tail -1 | sed 's/^abort-stage: //')
        if [[ "$_last_stage" == bundle-cleaned && "$_abort_stage" != bundle-cleanup ]] && grep -qxF 'stage: restored' "$state" 2>/dev/null; then
            :
        else
            return 1
        fi
    fi
    if [[ -n "$key_file" ]]; then [[ -f "$key_file" && ! -L "$key_file" ]] || return 1; fi
    retry_n=$(grep -c '^retry: ' "$state" 2>/dev/null || true)
    [[ "$retry_n" =~ ^[0-9]+$ ]] || retry_n=0
    (( retry_n == 0 )) || return 1
    _rb_pid=$(grep '^pid: ' "$state" 2>/dev/null | tail -1 | sed 's/^pid: //')
    if [[ "$_rb_pid" =~ ^[0-9]+$ && "$_rb_pid" != "$$" ]] && kill -0 "$_rb_pid" 2>/dev/null; then return 1; fi
    for _srv in $targets; do
        case "$_srv" in xray|sing-box|hysteria|shadowsocks) ;; *) return 1 ;; esac
    done
    ABOX_DEPLOY_TX_ID="$tx_id"
    ABOX_DEPLOY_TX_BACKUP="$backup"
    ABOX_DEPLOY_TX_TARGETS="$targets"
    ABOX_DEPLOY_TX_REASON="resume of $tx_id"
    ABOX_DEPLOY_TX_KEY_FILE="$key_file"
    ABOX_VERIFY_PINNED_WORK="$pinned_dir"
    if [[ -n "$snap" && -f "$snap" && ! -L "$snap" ]]; then ABOX_DEPLOY_TX_STATE_SNAPSHOT="$snap"; fi
    ABOX_DEPLOY_TX_RESUMING=1
    ABOX_DEPLOY_TX_RETRY_COUNT=1
    return 0
}

# R1-22: record the once-only retry in the rollback state file BEFORE
# the resume runs. The record is the retry bound: it must exist before
# any step that can fail (including a statedir remount inside the
# resume), and a failed append refuses the resume instead of running
# an unrecorded retry. Also refuses a symlinked state path (R1-24c).
_tx_resume_record_retry() {
    local _state="${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}"
    [[ ! -L "$_state" ]] || return 1
    printf 'retry: 1 at %s pid %s\n' "$(now_iso)" "$$" >> "$_state" 2>/dev/null || return 1
}

# R1-17a: does the rollback state file record a rollback that never
# completed? The bar is a CONSUMED retry: a state file naming a tx-id
# (or an abort-stage) with a `retry:` line and no 'rollback: complete'
# line means the one serial retry was already spent and the rollback
# still did not complete. An idle rollback call must report that
# (rc 1) instead of claiming success.
# A state file with no retry line is NOT unresolved, even when the
# resume binding is broken (foreign tx-id, live pid, missing backup):
# the retry was never attempted, so the call is a plain idle no-op
# (r1-21a/b/c demand rc 0 there).
_tx_state_has_unresolved_rollback() {
    local _state="${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}"
    [[ -f "$_state" && ! -L "$_state" ]] || return 1
    grep -qxF 'rollback: complete' "$_state" 2>/dev/null && return 1
    grep -q '^retry: ' "$_state" 2>/dev/null || return 1
    grep -q '^tx-id: ' "$_state" 2>/dev/null || grep -q '^abort-stage: ' "$_state" 2>/dev/null
}

# F3 A2: run the serial retry once the context is established (same
# process or a later process; the wrapper calls this inline after a
# failed first attempt, and on a second wrapper call). Dispatches on
# the recorded resume point:
#  * restore already done (stage `restored`, or a post-restore abort
#    stage): cleanup-only, never re-delete the restored families.
#  * stage record may lag the real action: verify the live config
#    against the pinned backup first. All families restored ->
#    cleanup-only; none restored -> full re-run; a MIX is evidence
#    contradiction -> refuse and report, bundle retained.
#  * otherwise: full re-run of the same transaction from the stop
#    stage (stop/firewall/remove/restore are idempotent over what the
#    first attempt left; the same pinned backup is restored).
# A retry that fails again keeps the bundle, records the failure
# stage, and stops: there is no second retry.
_tx_resume_run() {
    local state="${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}"
    local abort_stage='' last_stage='' pinned_archive='' _srv _mrc _any_restored=0 _any_not=0 _unknown=0 _rrc=0 _cfg_rc=0 _unit_rc=0 _bin_rc=0 _fw_ok=0 _restore_started=0
    pinned_archive="${ABOX_VERIFY_PINNED_WORK:-}/$(basename -- "${ABOX_DEPLOY_TX_BACKUP:-}")"
    # R1-22: the wrapper records the `retry:` line before calling this
    # function. A resume that cannot find its own record refuses
    # rather than running unrecorded (the bound lives in the state
    # file, not in memory).
    if ! grep -q '^retry: ' "$state" 2>/dev/null; then
        msg "${RED}[!] Rollback resume refused: no retry record in the rollback state file.${NC}" >&2
        ABOX_DEPLOY_TX_RESUMING=0
        return 1
    fi
    # R-G a05-N4: a recorded 'stage: bundle-cleaned' means the restore
    # already completed AND the bundle cleanup was recorded as done, so
    # the pin is EXPECTED to be gone. (With the stage-first order, a
    # crash after the record but before the rm leaves the pin in place;
    # re-attempting the rm here covers that too.) Only when no
    # 'bundle-cleanup' abort was recorded: an rm failure records that
    # abort-stage, and then the pin is still present and must go
    # through the normal reverify + cleanup-only dispatch below
    # instead of this fast path. 'stage: restored' must also be
    # present: bundle-cleaned is only ever written after it, so its
    # absence means a state file that cannot be trusted.
    # q06-N1 (R-P): the re-attempted rm below must NOT run on an
    # unverified path. Between the interruption and this resume the
    # pinned-work path may have been replaced or reused, and the old
    # code deleted whatever was there on the strength of the stage
    # record alone. When the path is already gone there is nothing to
    # verify and the rm is a no-op, so proceed; when it still exists,
    # re-verify the pinned archive first (checksum + auth + archive
    # validity, the same gate as below) and refuse -- bundle retained
    # -- when it fails. A legitimately surviving pin still verifies
    # (its archive and sidecars are intact), so the crash window the
    # stage-first order exists for is still covered.
    abort_stage=$(grep '^abort-stage: ' "$state" 2>/dev/null | tail -1 | sed 's/^abort-stage: //')
    last_stage=$(grep '^stage: ' "$state" 2>/dev/null | tail -1 | sed 's/^stage: //')
    if [[ "$last_stage" == bundle-cleaned && "$abort_stage" != bundle-cleanup ]] && grep -qxF 'stage: restored' "$state" 2>/dev/null; then
        if [[ -n "${ABOX_VERIFY_PINNED_WORK:-}" && -e "${ABOX_VERIFY_PINNED_WORK:-}" ]]; then
            if ! _tx_reverify_pinned_archive "$pinned_archive" "${ABOX_DEPLOY_TX_KEY_FILE:-}"; then
                msg "${RED}[!] Rollback resume aborted: pinned recovery bundle failed re-verification before the recorded bundle cleanup. Recovery bundle retained: $pinned_archive${NC}" >&2
                _rollback_record_abort 'pinned-verify' 1
                ABOX_DEPLOY_TX_RESUMING=0
                return 1
            fi
            rm -rf -- "${ABOX_VERIFY_PINNED_WORK}" 2>/dev/null || { msg "${RED}[!] Rollback resume failed: recorded bundle cleanup could not remove the retained bundle: ${ABOX_VERIFY_PINNED_WORK}${NC}" >&2; _rollback_record_abort 'bundle-cleanup' 1; ABOX_DEPLOY_TX_RESUMING=0; return 1; }
        fi
        ABOX_VERIFY_PINNED_WORK=''
        ABOX_DEPLOY_TX_TARGETS=''
        ABOX_DEPLOY_TX_REASON=''
        ABOX_DEPLOY_TX_BACKUP=''
        ABOX_DEPLOY_TX_BACKUP_SHA256=''
        ABOX_DEPLOY_TX_TMP=''
        ABOX_DEPLOY_TX_BACKUP_DIR=''
        ABOX_DEPLOY_TX_KEY_FILE=''
        ABOX_DEPLOY_TX_EPHEMERAL_DIR=''
        ABOX_DEPLOY_TX_OWNER=''
        ABOX_DEPLOY_TX_RESUMING=0
        _tx_clear_xl_retire_registration
        standalone_preserve_cleanup
        _tx_clear_services_state_snapshot
        printf '%s\n' 'rollback: complete' >> "$state" 2>/dev/null || true
        return 0
    fi
    # GPT re-review (R1-21d gap): the cleanup-only dispatches below
    # compare live files against the REUSED pin without consulting its
    # sidecars, so a pin rebuilt since the first attempt (flipped bytes,
    # original sidecars) could complete against tampered bytes. Re-verify
    # the pin BEFORE either dispatch is chosen or any live file is
    # compared to it -- the same gates the full retry runs before its
    # destructive steps. A failure refuses the resume with the bundle
    # retained, exactly like the inner retry's pinned-verify abort.
    if ! _tx_reverify_pinned_archive "$pinned_archive" "${ABOX_DEPLOY_TX_KEY_FILE:-}"; then
        msg "${RED}[!] Rollback resume aborted: pinned recovery bundle failed re-verification. Recovery bundle retained: $pinned_archive${NC}" >&2
        _rollback_record_abort 'pinned-verify' 1
        ABOX_DEPLOY_TX_RESUMING=0
        return 1
    fi
    # (abort_stage / last_stage were read above, before the R-G a05-N4
    # fast path; the state file is unchanged since, so reuse them.)
    if [[ "$last_stage" == restored ]] || [[ "$abort_stage" == bundle-cleanup || "$abort_stage" == tx-tmp-cleanup || "$abort_stage" == ephemeral-cleanup ]]; then
        _tx_resume_cleanup_only "${ABOX_VERIFY_PINNED_WORK:-}" "$pinned_archive"
        _rrc=$?
        ABOX_DEPLOY_TX_RESUMING=0
        return "$_rrc"
    fi
    # GPT-REV-G4-01 (20261203): a byte match cannot tell an untouched
    # family from a restored one. When the journal shows file restore
    # never started (no family-removed and no restored stage -- the
    # rollback was interrupted after firewall cleanup, before any file
    # was removed), a match means "untouched". Feeding that into the
    # mixed-state verdict refuses the full re-run that is the correct
    # recovery (e.g. a binary-only upgrade of one target plus an
    # untouched second target: the upgraded one counts "not restored",
    # the untouched one counts "restored", mixed -> refuse, firewall
    # left cleared). Skip the per-family comparison in that case, so
    # _any_restored/_any_not stay 0 and the code falls through to the
    # full re-run below (which re-restores everything idempotently).
    # The cleanup-only gate also cannot fire (_any_restored == 0), so
    # a modified target is never skipped over.
    if grep -q '^stage: family-removed:' "$state" 2>/dev/null || grep -qxF 'stage: restored' "$state" 2>/dev/null; then
        _restore_started=1
    fi
    if (( _restore_started == 1 )); then
    for _srv in ${ABOX_DEPLOY_TX_TARGETS:-}; do
        # R1-19: a family counts as restored only when its config AND
        # its unit match the pinned backup -- config equality alone is
        # not a restore-complete predicate. CD-04 (20261203): the
        # binary must match too -- a binary-only deploy never changes
        # config or unit, so without this a rollback interrupted after
        # the firewall clean is misread as restored.
        _tx_family_config_matches_backup "$_srv" "$pinned_archive"; _cfg_rc=$?
        _tx_family_unit_matches_backup "$_srv" "$pinned_archive"; _unit_rc=$?
        _tx_family_binary_matches_backup "$_srv" "$pinned_archive"; _bin_rc=$?
        if [[ "$_cfg_rc" == 0 && "$_unit_rc" == 0 && "$_bin_rc" == 0 ]]; then
            _any_restored=1
        elif [[ "$_cfg_rc" == 1 || "$_unit_rc" == 1 || "$_bin_rc" == 1 ]]; then
            _any_not=1
        else
            _unknown=1
        fi
    done
    fi
    # CD-04 (20261203): the firewall is not a per-family file, so it
    # is verified once, globally: the pin's firewall snapshots must be
    # fully live in the kernel. A cleared firewall with matching files
    # is a restore that never ran, not a restore whose stage record
    # lagged. Kept out of the mixed-state verdict above: a firewall
    # gap with restored files takes the full re-run below (which
    # re-restores everything idempotently), it is not a contradiction
    # to refuse on.
    _tx_fw_snapshots_live "$pinned_archive" && _fw_ok=1
    if (( _unknown == 1 )); then
        msg "${RED}[!] Rollback resume refused: cannot verify a target family against the pinned backup. Recovery bundle retained: $pinned_archive${NC}" >&2
        ABOX_DEPLOY_TX_RESUMING=0
        return 1
    fi
    if (( _any_restored == 1 && _any_not == 1 )); then
        msg "${RED}[!] Rollback resume refused: mixed state (some families already restored, some not). Recovery bundle retained: $pinned_archive${NC}" >&2
        ABOX_DEPLOY_TX_RESUMING=0
        return 1
    fi
    # Q2-5 (GPT assembly review, 20261203): the xtables snapshots are
    # authoritative only on an iptables backend. On firewalld/ufw/
    # nftables hosts they can be empty and pass vacuously while native
    # openings removed by the pre-cleanup are never replayed by
    # cleanup-only -- fall through to the full re-run there, which
    # replays them (restore_latest_backup_silent). The first dispatch
    # above needs no gate: 'stage: restored' is only written after
    # restore_latest_backup_silent succeeds, and that replays native
    # rules (failure aborts the restore with no 'restored' record).
    if (( _any_restored == 1 && _fw_ok == 1 )) && [[ "$(firewall_backend 2>/dev/null || true)" == iptables ]]; then
        _tx_resume_cleanup_only "${ABOX_VERIFY_PINNED_WORK:-}" "$pinned_archive"
        _rrc=$?
        ABOX_DEPLOY_TX_RESUMING=0
        return "$_rrc"
    fi
    deployment_transaction_rollback_inner "resume ${ABOX_DEPLOY_TX_ID:-}"
    _rrc=$?
    ABOX_DEPLOY_TX_RESUMING=0
    if (( _rrc != 0 )); then
        msg "${RED}[!] Rollback resume failed (serial retry exhausted). Recovery bundle retained: $pinned_archive${NC}" >&2
    fi
    return "$_rrc"
}

# N-2 follow-up (2026-12-02): restore the firewall rules the
# pre-cleanup block deleted, for the unmutated-abort path.
#
# The pre-cleanup block (residue_takeover_clear, clean_nat_rules,
# clean_input_rules, save_firewall_rules) runs after begin and before
# the wizard prompts, and it does NOT mark the transaction mutated
# (by design: it only touches A-Box's own rules, which a completed
# deploy rebuilds). An abort at a prompt therefore takes the no-op
# rollback branch, and the deleted live rules never came back until
# the next full deploy -- the known limitation recorded in the N-2
# DESIGN.md ("no rule snapshot to restore from").
#
# That premise no longer holds: begin takes its pre-backup with
# backup_current_config, which captures fresh meta/iptables.snapshot
# + meta/ip6tables.snapshot from the live kernel (see
# capture_abox_iptables_snapshot), so the pre-clean state IS
# restorable. _tx_restore_preclean_fw_rules re-adds ONLY the snapshot
# rules currently missing from the kernel (diff-based), so rules the
# cleanup did not touch are never duplicated. It is best-effort: any
# failure returns 1 and the caller records it, but the no-op rollback
# itself still completes (the abort succeeded; the firewall gap is
# then a recorded residual, not a silent one).
#
# The caller gates on ABOX_DEPLOY_TX_FW_PRECLEANED, set by the three
# deploy sites immediately before their clean block and cleared by
# begin / commit / both rollback tails. The helper is guarded by
# declare -F at the call site (extraction fixtures that do not pull
# it in must never see rc 127 from the no-op branch), and every call
# inside it is in an || / if context, so a missing callee fails
# closed as rc 1 instead of leaking 127.
_tx_fw_missing_rules() {
    # _tx_fw_missing_rules <snapshot> <family 4|6> <out-file>
    # Writes the snapshot's owned rules that are missing from the live
    # kernel to <out-file>, grouped by table (*table / -A ... / COMMIT)
    # for iptables-restore. Empty <out-file> means nothing is missing.
    # Returns 1 when the live state cannot be read.
    local snap="$1" fam="$2" out="$3" cmd="" all="" norm_snap="" norm_live=""
    [[ -f "$snap" && ! -L "$snap" ]] || return 1
    if [[ "$fam" == 6 ]]; then cmd=ip6tables-save; else cmd=iptables-save; fi
    if ! command -v "$cmd" >/dev/null 2>&1; then
        # No v6 userspace binary and no usable IPv6: there is no v6
        # kernel state to compare against (same exemption as
        # capture_abox_iptables_snapshot). Any other missing binary
        # is a failure, never an empty diff.
        if [[ "$fam" == 6 ]] && ! host_has_usable_ipv6 2>/dev/null; then
            : > "$out" || return 1
            return 0
        fi
        return 1
    fi
    all=$(mktemp) || return 1
    if ! "$cmd" > "$all" 2>/dev/null; then rm -f -- "$all"; return 1; fi
    norm_snap=$(mktemp) || { rm -f -- "$all"; return 1; }
    norm_live=$(mktemp) || { rm -f -- "$all" "$norm_snap"; return 1; }
    extract_abox_iptables_rules "$snap" all > "$norm_snap" 2>/dev/null || { rm -f -- "$all" "$norm_snap" "$norm_live"; return 1; }
    extract_abox_iptables_rules "$all" all > "$norm_live" 2>/dev/null || { rm -f -- "$all" "$norm_snap" "$norm_live"; return 1; }
    rm -f -- "$all"
    # Two-file awk keyed on FILENAME, not FNR==NR: when the live file
    # is empty (every owned rule was cleaned), FNR==NR stays true
    # into the second file and the snapshot rules would be recorded
    # as live instead of emitted as missing (verified by fixture).
    awk -v livefile="$norm_live" '
        FILENAME == livefile {
            if (/^\*/) { t = $0; next }
            if (/^-A /) seen[t SUBSEP $0] = 1
            next
        }
        {
            if (/^\*/) { t = $0; next }
            if (/^-A / && !((t SUBSEP $0) in seen)) {
                if (t != emitted) { if (emitted != "") print "COMMIT"; print t; emitted = t }
                print
            }
        }
        END { if (emitted != "") print "COMMIT" }
    ' "$norm_live" "$norm_snap" > "$out" || { rm -f -- "$norm_snap" "$norm_live"; return 1; }
    rm -f -- "$norm_snap" "$norm_live"
    return 0
}

# CD-04 (20261203): are the pinned archive's firewall snapshots fully
# live in the kernel? The config/unit/binary matchers above cannot see
# the firewall: a rollback interrupted after the firewall clean leaves
# every file matching while the kernel rules are still gone. rc 0 =
# every snapshot rule is live (or a snapshot is legitimately empty),
# 1 = anything else (a snapshot member missing from the archive, an
# extraction failure, an unreadable live state, or any snapshot rule
# still missing from the kernel). Fail-closed: an unverifiable
# firewall takes the full re-run, never the cleanup-only path.
_tx_fw_snapshots_live() {
    local pinned_archive="${1:-}" work='' snap='' f='' miss=''
    [[ -n "$pinned_archive" && -f "$pinned_archive" && ! -L "$pinned_archive" ]] || return 1
    work=$(mktemp -d /tmp/A-Box-tx-fw-verify.XXXXXX) || return 1
    chmod 700 -- "$work" 2>/dev/null || { rm -rf -- "$work"; return 1; }
    # GPT-REV-G4-05 (20261203): the old `|| true` swallowed a failed
    # extraction, and a write error can leave a regular but empty or
    # truncated snapshot behind -- the `-f` check below then passes and
    # the verifier certifies only the surviving rules, sending resume
    # down the cleanup-only path with rules still missing. Reject a
    # failed extraction outright. (A member missing from the archive
    # already returns 1 via the loop below, so this adds no new
    # strictness for that case.)
    tar -xzf "$pinned_archive" -C "$work" meta/iptables.snapshot meta/ip6tables.snapshot 2>/dev/null || { rm -rf -- "$work"; return 1; }
    for f in 4 6; do
        if [[ "$f" == 6 ]]; then snap="$work/meta/ip6tables.snapshot"; else snap="$work/meta/iptables.snapshot"; fi
        [[ -f "$snap" && ! -L "$snap" ]] || { rm -rf -- "$work"; return 1; }
        miss="$work/missing.$f"
        if ! _tx_fw_missing_rules "$snap" "$f" "$miss"; then rm -rf -- "$work"; return 1; fi
        [[ -s "$miss" ]] && { rm -rf -- "$work"; return 1; }
    done
    rm -rf -- "$work"
    return 0
}

_tx_count_owned_fw_rules() {
    # Prints the number of live owned firewall rules (v4 + v6) on
    # stdout. Best-effort: prints -1 and returns 1 when the live
    # state cannot be read (the caller treats -1 as "unknown" and
    # skips the consistency check, never blocks the deploy).
    local cmd="" all="" norm="" n=0 total=0
    for cmd in iptables-save ip6tables-save; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            if [[ "$cmd" == ip6tables-save ]] && ! host_has_usable_ipv6 2>/dev/null; then
                continue
            fi
            printf '%s\n' "-1"
            return 1
        fi
        all=$(mktemp) || { printf '%s\n' "-1"; return 1; }
        if ! "$cmd" > "$all" 2>/dev/null; then rm -f -- "$all"; printf '%s\n' "-1"; return 1; fi
        norm=$(mktemp) || { rm -f -- "$all"; printf '%s\n' "-1"; return 1; }
        if ! extract_abox_iptables_rules "$all" all > "$norm" 2>/dev/null; then rm -f -- "$all" "$norm"; printf '%s\n' "-1"; return 1; fi
        rm -f -- "$all"
        n=$(grep -c '^-A ' "$norm" 2>/dev/null || true)
        rm -f -- "$norm"
        [[ "$n" =~ ^[0-9]+$ ]] || { printf '%s\n' "-1"; return 1; }
        total=$((total + n))
    done
    # D4 (final batch, N-2): ufw/firewalld native records are owned
    # rules too. The pre-clean deletes them (rule + record), so the
    # expected count must include them or the post-restore accounting
    # cannot see their loss. An unreadable/invalid state file is
    # unknown (-1), never zero.
    if [[ -e "${ABOX_FW_STATE:-}" || -L "${ABOX_FW_STATE:-}" ]]; then
        if ! validate_native_firewall_state_file "$ABOX_FW_STATE" 2>/dev/null; then
            printf '%s\n' "-1"; return 1
        fi
        n=$(grep -c . "$ABOX_FW_STATE" 2>/dev/null || true)
        [[ "$n" =~ ^[0-9]+$ ]] || { printf '%s\n' "-1"; return 1; }
        total=$((total + n))
    fi
    printf '%s\n' "$total"
    return 0
}

_tx_restore_preclean_fw_rules() {
    # _tx_restore_preclean_fw_rules <backup-archive> <expected-count>
    # Re-adds the A-Box firewall rules the pre-cleanup block deleted,
    # from the pre-backup's meta snapshots. <expected-count> is the
    # owned-rule count taken at the clean-block site (-1 = unknown).
    # Sets _TX_FW_RESTORED_COUNT to the number of rules re-added.
    # Returns 0 when nothing was missing or the restore (plus
    # post-restore verification) passed; 1 on any failure -- including
    # an inconsistent snapshot: when the expected count is known, the
    # live owned-rule count after the restore must cover it, otherwise
    # some pre-clean rule is unrecoverable (e.g. an empty/corrupt
    # snapshot) and the loss must be recorded, not silently reported
    # as restored. Never dies, never touches services or files.
    local backup="${1:-}" expected="${2:--1}" tmpdir="" f="" snap="" rc=0 _priv="" _side=""
    local miss_n=0 live_total=0
    _TX_FW_RESTORED_COUNT=0
    [[ -n "$backup" && -f "$backup" && ! -L "$backup" ]] || return 1
    [[ "$expected" =~ ^-?[0-9]+$ ]] || expected=-1
    # CD-01 (20261203): $backup is the SHARED backup path, not the pin:
    # a same-name replacement between begin and this rollback would
    # replay the wrong firewall rules. Bind to the digest begin
    # recorded when it is available; otherwise re-verify against the
    # archive's own sidecars (checksum + HMAC + validity). Either
    # failure refuses the restore (the caller records it; the abort
    # itself still completes).
    # GPT-REV-G4-06 (20261203): verify-then-open on the shared path is
    # still a TOCTOU -- a replacement between the check and the tar
    # would replay the replacement's rules. Copy the backup into the
    # private tmpdir FIRST and verify + extract THAT copy, so the
    # bytes checked are the bytes read. The digest path needs only
    # the archive; the reverify path also copies the sidecars
    # alongside it (they are derived from the archive path). A torn
    # copy fails the check, so the copy itself needs no atomicity.
    tmpdir=$(mktemp -d /run/A-Box-tx-fw-restore.XXXXXX 2>/dev/null) || return 1
    chmod 700 -- "$tmpdir" 2>/dev/null || { rm -rf -- "$tmpdir"; return 1; }
    _priv="$tmpdir/backup.tar.gz"
    cp -- "$backup" "$_priv" 2>/dev/null || { rm -rf -- "$tmpdir"; return 1; }
    chmod 600 -- "$_priv" 2>/dev/null || { rm -rf -- "$tmpdir"; return 1; }
    if [[ -n "${ABOX_DEPLOY_TX_BACKUP_SHA256:-}" ]]; then
        _tx_archive_matches_created_digest "$_priv" "$ABOX_DEPLOY_TX_BACKUP_SHA256" || { rm -rf -- "$tmpdir"; return 1; }
    else
        for _side in sha256 hmac; do
            [[ -f "${backup}.${_side}" && ! -L "${backup}.${_side}" ]] || { rm -rf -- "$tmpdir"; return 1; }
            cp -- "${backup}.${_side}" "${_priv}.${_side}" 2>/dev/null || { rm -rf -- "$tmpdir"; return 1; }
        done
        _tx_reverify_pinned_archive "$_priv" "${ABOX_DEPLOY_TX_KEY_FILE:-}" || { rm -rf -- "$tmpdir"; return 1; }
    fi
    if ! tar -xzf "$_priv" -C "$tmpdir" meta/iptables.snapshot meta/ip6tables.snapshot 2>/dev/null; then
        rm -rf -- "$tmpdir"
        return 1
    fi
    for f in 4 6; do
        if [[ "$f" == 6 ]]; then snap="$tmpdir/meta/ip6tables.snapshot"; else snap="$tmpdir/meta/iptables.snapshot"; fi
        [[ -f "$snap" ]] || { rc=1; continue; }
        if ! _tx_fw_missing_rules "$snap" "$f" "$tmpdir/missing.$f"; then rc=1; continue; fi
        if [[ -s "$tmpdir/missing.$f" ]]; then
            miss_n=$((miss_n + $(grep -c '^-A ' "$tmpdir/missing.$f" 2>/dev/null || true)))
            if ! restore_abox_iptables_snapshot "$tmpdir/missing.$f" "$f" all 2>/dev/null; then rc=1; continue; fi
            # Verify the restore closed the gap; a silent no-op
            # restore must not report success.
            if ! _tx_fw_missing_rules "$snap" "$f" "$tmpdir/verify.$f"; then rc=1; continue; fi
            [[ -s "$tmpdir/verify.$f" ]] && rc=1
        fi
    done
    # D4 (N-2): restore the ufw/firewalld native records the
    # pre-clean deleted and replay them. The records live in the
    # backup at root/etc/ddr/.firewall-native.rules (older backups
    # may lack the member: not a failure). Extracted records are
    # validated one by one and unioned with the current state under
    # the state lock -- never trusted as a file, never overwriting
    # records written since the abort. Replay runs after unlocking
    # (apply_native_firewall_rules_from_state takes the lock itself).
    local _native_member='' _native_file='' _native_added=0 _native_rc=0
    for _native_member in 'root/etc/ddr/.firewall-native.rules' './root/etc/ddr/.firewall-native.rules' 'etc/ddr/.firewall-native.rules'; do
        if tar -tzf "$_priv" -- "$_native_member" >/dev/null 2>&1; then
            if tar -xzf "$_priv" -C "$tmpdir" -- "$_native_member" 2>/dev/null; then
                _native_file="$tmpdir/${_native_member#./}"
                break
            fi
        fi
    done
    if [[ -n "$_native_file" && -f "$_native_file" && ! -L "$_native_file" ]]; then
        local _nline='' _nvalid=1
        declare -A _native_seen=()
        while IFS= read -r _nline || [[ -n "$_nline" ]]; do
            [[ -n "$_nline" ]] || continue
            native_firewall_record_valid "$_nline" || { _nvalid=0; break; }
            [[ -z "${_native_seen[$_nline]:-}" ]] || { _nvalid=0; break; }
            _native_seen[$_nline]=1
        done < "$_native_file"
        if (( _nvalid == 0 )); then
            rc=1
        elif (( ${#_native_seen[@]} > 0 )); then
            if _abox_fw_state_lock; then
                local _merged='' _cline=''
                if [[ -e "$ABOX_FW_STATE" || -L "$ABOX_FW_STATE" ]] && ! validate_native_firewall_state_file "$ABOX_FW_STATE" 2>/dev/null; then
                    _native_rc=1
                fi
                _merged=$(mktemp "$(dirname -- "$ABOX_FW_STATE")/.firewall-native.merged.XXXXXX" 2>/dev/null) || _merged=''
                if (( _native_rc == 0 )) && [[ -n "$_merged" ]]; then
                    chmod 600 -- "$_merged" 2>/dev/null || true
                    if [[ -f "$ABOX_FW_STATE" && ! -L "$ABOX_FW_STATE" ]]; then
                        while IFS= read -r _cline || [[ -n "$_cline" ]]; do
                            [[ -n "$_cline" ]] || continue
                            printf '%s\n' "$_cline" >> "$_merged"
                            unset '_native_seen[$_cline]'
                        done < "$ABOX_FW_STATE"
                    fi
                    for _nline in "${!_native_seen[@]}"; do
                        printf '%s\n' "$_nline" >> "$_merged"
                        _native_added=$((_native_added + 1))
                    done
                    if (( _native_added > 0 )); then
                        install_file_atomically "$_merged" "$ABOX_FW_STATE" 600 || _native_rc=1
                    fi
                    rm -f -- "$_merged"
                else
                    _native_rc=1
                fi
                _abox_fw_state_unlock
            else
                _native_rc=1
            fi
            if (( _native_rc == 0 && _native_added > 0 )); then
                apply_native_firewall_rules_from_state 2>/dev/null || _native_rc=1
            fi
            (( _native_rc == 0 )) || rc=1
            miss_n=$((miss_n + _native_added))
        fi
    fi
    rm -rf -- "$tmpdir"
    _TX_FW_RESTORED_COUNT="$miss_n"
    if (( rc != 0 )); then return 1; fi
    # Post-restore accounting: every pre-clean rule must be live
    # again. The per-snapshot verify above only proves the snapshot's
    # own rules are back; it cannot see rules the snapshot never
    # held. The site-taken expected count closes that gap.
    if (( expected >= 0 )); then
        live_total=$(_tx_count_owned_fw_rules 2>/dev/null || echo -1)
        [[ "$live_total" =~ ^[0-9]+$ ]] || return 1
        (( live_total >= expected )) || return 1
    fi
    return 0
}

# Q4-1: clear the legacy-retire transaction registration: the
# in-memory globals and the durable per-tx record (+ adopt content
# file). Called on commit and at the end of every rollback path.
# Never fails.
_tx_clear_xl_retire_registration() {
    local _f='' _adopt='' _dir=''
    _adopt="${ABOX_DEPLOY_TX_XL_ADOPT_STATE_FILE:-}"
    if [[ -n "${ABOX_DEPLOY_TX_ID:-}" ]]; then
        for _dir in "${ABOX_DEPLOY_TX_BACKUP_DIR:-}" "$(dirname -- "${ABOX_DEPLOY_TX_BACKUP:-}" 2>/dev/null || true)" "${ABOX_DIR:-/etc/ddr}/backups"; do
            [[ -n "$_dir" ]] || continue
            _f="$_dir/.abox-tx-xl-retire-${ABOX_DEPLOY_TX_ID}"
            [[ -e "$_f" || -L "$_f" ]] && rm -f -- "$_f" 2>/dev/null || true
        done
    fi
    [[ -n "$_adopt" ]] && rm -f -- "$_adopt" 2>/dev/null || true
    ABOX_DEPLOY_TX_XL_RETIRE_REGISTERED=''
    ABOX_DEPLOY_TX_XL_RETIRE_SNAPSHOT=''
    ABOX_DEPLOY_TX_XL_RETIRE_ACTIVE=''
    ABOX_DEPLOY_TX_XL_ADOPT_STATE_FILE=''
    return 0
}

# Q4-1: restore a legacy xray-latest instance retired inside this
# transaction, from its retire snapshot -- NOT from the
# pre-deployment backup (the rollback restore strips legacy content
# from the staged backup by design, and the pre-begin retire the old
# code did left the backup without the legacy files at all). $1 =
# pinned backup archive (source of the manifest rows + service
# state). No registration: no-op rc 0. Any other failure fails
# closed (rc 1): the rollback must not certify a pre-deploy state
# it did not restore. Idempotent: re-extract overwrites, manifest
# rows dedup, a service restart restarts. The registration resolves
# from the in-memory globals first, else the durable per-tx record
# (a cross-process serial retry has no globals). ABOX_XL_RESTORE_ROOT
# (default /) redirects the snapshot extraction for fixtures.
_tx_restore_retired_xray_latest() {
    local _pinned="${1:-}" _snap='' _active=0 _adopt='' _registered=0
    local _dir='' _cand='' _k='' _v='' _m='' _members='' _row='' _mrows=''
    local _mf='' _mfdir='' _mftmp='' _mfwork='' _pin_mf='' _state='' _enabled=''
    if [[ "${ABOX_DEPLOY_TX_XL_RETIRE_REGISTERED:-0}" == 1 ]]; then
        _registered=1
        _snap="${ABOX_DEPLOY_TX_XL_RETIRE_SNAPSHOT:-}"
        _active="${ABOX_DEPLOY_TX_XL_RETIRE_ACTIVE:-0}"
        _adopt="${ABOX_DEPLOY_TX_XL_ADOPT_STATE_FILE:-}"
    fi
    if (( _registered == 0 )) && [[ -n "${ABOX_DEPLOY_TX_ID:-}" ]]; then
        for _dir in "${ABOX_DEPLOY_TX_BACKUP_DIR:-}" "$(dirname -- "${ABOX_DEPLOY_TX_BACKUP:-}" 2>/dev/null || true)" "${ABOX_DIR:-/etc/ddr}/backups"; do
            [[ -n "$_dir" ]] || continue
            _cand="$_dir/.abox-tx-xl-retire-${ABOX_DEPLOY_TX_ID}"
            [[ -f "$_cand" && ! -L "$_cand" ]] || continue
            while IFS='=' read -r _k _v || [[ -n "$_k" ]]; do
                case "$_k" in
                    snapshot) _snap="$_v" ;;
                    active) _active="$_v" ;;
                    adopt_state) _adopt="$_v" ;;
                esac
            done < "$_cand"
            _registered=1
            break
        done
    fi
    (( _registered == 1 )) || return 0
    [[ "$_active" == 0 || "$_active" == 1 ]] || _active=0
    [[ -z "$_snap" || "$_snap" == /* ]] || return 1
    [[ -z "$_adopt" || "$_adopt" == /* ]] || return 1
    printf 'stage: xl-retire-restore\n' >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    local _root="${ABOX_XL_RESTORE_ROOT:-/}"
    if [[ -n "$_snap" ]]; then
        [[ -f "$_snap" && ! -L "$_snap" ]] || return 1
        # Allowlist the snapshot members before extracting to /: the
        # tarball was written by our own retire, but a swapped file
        # must never plant arbitrary paths (absolute, .., or outside
        # the legacy family). Directory members carry a trailing
        # slash; a leading ./ is stripped before matching.
        _members=$(tar -tzf "$_snap" 2>/dev/null) || return 1
        while IFS= read -r _m || [[ -n "$_m" ]]; do
            [[ -n "$_m" ]] || continue
            _m="${_m#./}"
            case "$_m" in
                /*) return 1 ;;
            esac
            # A path component equal to '..' escapes the legacy
            # tree; a basename merely CONTAINING '..' (e.g. the
            # drop-in 10-local..override.conf) is legitimate and
            # must not fail the rollback (GPT claim 3, round 2).
            case "$_m" in
                ..|../*|*/../*|*/..) return 1 ;;
            esac
            case "$_m" in
                usr/local/bin/xray-latest|etc/ddr/xray-latest|etc/ddr/xray-latest/*|etc/ddr/.xray-latest-state|etc/systemd/system/xray-latest.service|etc/systemd/system/xray-latest.service.d|etc/systemd/system/xray-latest.service.d/*|etc/systemd/system/*.wants/xray-latest.service|etc/init.d/xray-latest|etc/conf.d/xray-latest|etc/ddr/users.d/xray-latest__*.json|etc/ddr/standalone-links.d/latest-*.link) : ;;
                *) return 1 ;;
            esac
        done <<< "$_members"
        # --no-same-owner: the snapshot content is root-owned and is
        # restored as root; refusing the rollback because a uid/gid
        # from the archive cannot be re-applied (e.g. a deleted
        # group) would strand a content-complete restore. The
        # existence check below is the real gate.
        tar --no-same-owner -xzf "$_snap" -C "$_root" 2>/dev/null || return 1
        while IFS= read -r _m || [[ -n "$_m" ]]; do
            [[ -n "$_m" ]] || continue
            _m="${_m#./}"
            [[ -e "$_root/$_m" || -L "$_root/$_m" ]] || return 1
        done <<< "$_members"
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            systemctl daemon-reload >/dev/null 2>&1 || return 1
        fi
    fi
    if [[ -n "$_adopt" ]]; then
        # Adopt deleted only the state file: re-create it from the
        # staged copy. A symlink at the target fails closed (never
        # write through it).
        [[ -f "$_adopt" && ! -L "$_adopt" ]] || return 1
        _state="${ABOX_DIR:-/etc/ddr}/.xray-latest-state"
        if [[ -e "$_state" || -L "$_state" ]]; then
            [[ -f "$_state" && ! -L "$_state" ]] || return 1
        fi
        cp -a -- "$_adopt" "$_state" 2>/dev/null || return 1
        chmod 600 -- "$_state" 2>/dev/null || return 1
        chown root:root -- "$_state" 2>/dev/null || true
    fi
    # Manifest rows: the staged-backup filter dropped the
    # xray-latest rows, so re-add them from the PINNED archive's
    # own manifest (the archive itself is unfiltered). Without
    # them the restored instance is unowned and a later retire
    # refuses it as foreign. A pinned manifest with no such rows
    # (the backup predates the rows) restores nothing here.
    [[ -n "$_pinned" && -f "$_pinned" && ! -L "$_pinned" ]] || return 1
    _mf="${ABOX_CORE_OWNERSHIP:-/etc/ddr/.managed-core-files.tsv}"
    _mfwork=$(mktemp -d /tmp/A-Box-xl-manifest.XXXXXX) || return 1
    chmod 700 -- "$_mfwork" 2>/dev/null || { rm -rf -- "$_mfwork"; return 1; }
    if ! tar --no-same-owner -xzf "$_pinned" -C "$_mfwork" root/etc/ddr/.managed-core-files.tsv 2>/dev/null; then
        if ! tar --no-same-owner -xzf "$_pinned" -C "$_mfwork" ./root/etc/ddr/.managed-core-files.tsv 2>/dev/null; then
            rm -rf -- "$_mfwork"; return 1
        fi
    fi
    _pin_mf="$_mfwork/root/etc/ddr/.managed-core-files.tsv"
    if [[ ! -f "$_pin_mf" || -L "$_pin_mf" ]] || [[ "$(stat -c %s "$_pin_mf" 2>/dev/null || echo 99999999)" -gt 4194304 ]]; then
        rm -rf -- "$_mfwork"; return 1
    fi
    # GPT claim 4 (round 2): propagate a manifest-read error
    # instead of publishing a partial row set (the old `|| true`
    # swallowed an awk failure after it had already emitted rows).
    _mrows=$(awk -F'\t' '$2 == "xray-latest"' "$_pin_mf" 2>/dev/null) || { rm -rf -- "$_mfwork"; return 1; }
    if [[ -n "$_mrows" ]]; then
        _mfdir=$(dirname -- "$_mf")
        [[ -d "$_mfdir" && ! -L "$_mfdir" ]] || { rm -rf -- "$_mfwork"; return 1; }
        _mftmp=$(mktemp "$_mfdir/.managed-core-files.xl-restore.XXXXXX" 2>/dev/null) || { rm -rf -- "$_mfwork"; return 1; }
        if [[ -f "$_mf" && ! -L "$_mf" ]]; then
            cp -a -- "$_mf" "$_mftmp" 2>/dev/null || { rm -f -- "$_mftmp"; rm -rf -- "$_mfwork"; return 1; }
        else
            [[ ! -e "$_mf" && ! -L "$_mf" ]] || { rm -f -- "$_mftmp"; rm -rf -- "$_mfwork"; return 1; }
            : > "$_mftmp" || { rm -f -- "$_mftmp"; rm -rf -- "$_mfwork"; return 1; }
        fi
        while IFS= read -r _row || [[ -n "$_row" ]]; do
            [[ -n "$_row" ]] || continue
            grep -Fxq -- "$_row" "$_mftmp" 2>/dev/null || printf '%s\n' "$_row" >> "$_mftmp" || { rm -f -- "$_mftmp"; rm -rf -- "$_mfwork"; return 1; }
        done <<< "$_mrows"
        chmod 600 -- "$_mftmp" 2>/dev/null || true
        chown root:root -- "$_mftmp" 2>/dev/null || true
        mv -f -- "$_mftmp" "$_mf" 2>/dev/null || { rm -f -- "$_mftmp"; rm -rf -- "$_mfwork"; return 1; }
        # GPT claim 4 (round 2): verify the publish. mv can succeed
        # by moving the temp file INTO a directory that replaced the
        # destination, and the live-file check above is separate
        # from the cp -- either would report success with the rows
        # unpublished. Re-read the published file and confirm every
        # row landed.
        [[ -f "$_mf" && ! -L "$_mf" ]] || { rm -rf -- "$_mfwork"; return 1; }
        while IFS= read -r _row || [[ -n "$_row" ]]; do
            [[ -n "$_row" ]] || continue
            grep -Fxq -- "$_row" "$_mf" 2>/dev/null || { rm -rf -- "$_mfwork"; return 1; }
        done <<< "$_mrows"
    fi
    rm -rf -- "$_mfwork"
    # GPT claim 5 (round 2): enablement is independent of whether
    # the service ran. An enabled-but-stopped service must come
    # back enabled, and a disabled service must stay disabled -- the
    # old code gated enablement on _active, so an enabled+stopped
    # service lost its boot start. Only a persistent `enabled`
    # state re-enables: `enabled-runtime` is transient (enable
    # would make it persistent) and `indirect` arrives via the
    # snapshot's .wants links. No snapshot (adopt-only) means no
    # legacy instance to enable.
    if [[ -n "$_snap" ]]; then
        _enabled=$(tar -xzOf "$_pinned" meta/services.state 2>/dev/null | awk -F'|' '$1 == "xray-latest" {print $3; exit}' || true)
        if [[ "$_enabled" == enabled ]]; then
            if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
                systemctl enable xray-latest >/dev/null 2>&1 || return 1
            elif command -v rc-update >/dev/null 2>&1; then
                rc-update add xray-latest default >/dev/null 2>&1 || return 1
            fi
        fi
    fi
    if [[ "$_active" == 1 ]]; then
        # Restart only when the service ran before retire.
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            systemctl start xray-latest >/dev/null 2>&1 || return 1
        elif command -v rc-service >/dev/null 2>&1; then
            rc-service xray-latest start >/dev/null 2>&1 9>&- 10>&- || return 1
        else
            return 1
        fi
        [[ "$(service_active_state_value xray-latest 2>/dev/null || printf 'unknown')" == '1' ]] || return 1
    fi
    printf 'stage: xl-retire-restored\n' >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    return 0
}

# Q4-1, GPT claim 2 (round 3): restart previously active services
# after a FAILED legacy restore, EXCEPT xray-latest (its restore is
# what failed -- starting it would start the half-restored instance
# that claim 6 (round 2) removed the bulk restart for). The other
# services' files were restored by the pinned backup, so leaving
# them stopped only extends the outage. $1 = pinned archive
# (pre-verified). Falls back to the pre-deployment state snapshot
# when the archive state is unusable. Best-effort: returns 0 when a
# filtered restart was attempted (even if an individual start
# failed), 1 when no usable state existed. The caller still fails
# the rollback with the bundle retained.
_tx_restart_services_except_xray_latest() {
    local _arc="${1:-}" _work='' _src='' _flt=''
    _work=$(mktemp -d /tmp/A-Box-rollback-noxl.XXXXXX 2>/dev/null) || return 1
    chmod 700 -- "$_work" 2>/dev/null || true
    # GPT claim 1 (round 4): select the archive state ONLY when
    # the extraction yields a VALID file. A damaged stream can
    # leave a partial meta/services.state behind (tar's rc is
    # ignored by design); taking it as _src would skip the valid
    # pre-deployment snapshot below and fail validation with
    # nothing restarted. An unusable archive state falls through
    # to the snapshot, exactly like a missing one.
    if [[ -n "$_arc" && -f "$_arc" && ! -L "$_arc" ]]; then
        tar -xzf "$_arc" -C "$_work" meta/services.state 2>/dev/null || true
        if [[ -f "$_work/meta/services.state" ]] && validate_services_state_file "$_work/meta/services.state" 2>/dev/null; then
            _src="$_work/meta/services.state"
        fi
    fi
    if [[ -z "$_src" && -n "${ABOX_DEPLOY_TX_STATE_SNAPSHOT:-}" && -f "${ABOX_DEPLOY_TX_STATE_SNAPSHOT}" && ! -L "${ABOX_DEPLOY_TX_STATE_SNAPSHOT}" ]]; then
        _src="${ABOX_DEPLOY_TX_STATE_SNAPSHOT}"
    fi
    if [[ -n "$_src" ]] && validate_services_state_file "$_src" 2>/dev/null; then
        _flt="$_work/services.filtered"
        awk -F'|' '$1 != "xray-latest"' "$_src" > "$_flt" 2>/dev/null || { rm -rf -- "$_work"; return 1; }
        _rollback_start_snapshot_services "$_flt" || true
        rm -rf -- "$_work"
        return 0
    fi
    rm -rf -- "$_work"
    return 1
}

deployment_transaction_rollback_inner() {
    # F3 A2: a serial retry runs with ACTIVE already cleared by the
    # first attempt; RESUMING (established by
    # _tx_resume_establish_context) is the entry ticket then. It never
    # re-arms ACTIVE=1.
    if [[ "${ABOX_DEPLOY_TX_RESUMING:-0}" == 1 ]]; then
        :
    elif [[ "${ABOX_DEPLOY_TX_ACTIVE:-0}" == 1 ]]; then
        :
    else
        return 0
    fi
    # R1-24c: the rollback state path must never be a symlink: every
    # journal write in this function would follow it into the link
    # target. Refuse before ANY state-file write (the header write
    # below is the first).
    local _rb_state="${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}"
    [[ ! -L "$_rb_state" ]] || return 1
    # B-C2: land a rollback state file FIRST, so a later inspection can
    # tell a rollback happened, when, why, and from which backup -- even
    # when the operator only killed the hung deploy or it timed out.
    # Best-effort: a failed write must never fail the rollback itself.
    # F3 A2: a retry must NOT truncate the header (it would destroy
    # the abort-stage/stage history the resume point is read from);
    # it appends a resume line instead.
    if [[ "${ABOX_DEPLOY_TX_RESUMING:-0}" == 1 ]]; then
        printf 'resume: %s pid %s reason %s\n' "$(now_iso)" "$$" "${ABOX_DEPLOY_TX_REASON:-deployment}" >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    else
    {
        printf 'time: %s\n' "$(now_iso)"
        printf 'pid: %s\n' "$$"
        printf 'reason: %s\n' "${ABOX_DEPLOY_TX_REASON:-deployment}"
        printf 'backup: %s\n' "${ABOX_DEPLOY_TX_BACKUP:-}"
        printf 'targets: %s\n' "${ABOX_DEPLOY_TX_TARGETS:-}"
        printf 'tx-id: %s\n' "${ABOX_DEPLOY_TX_ID:-}"
    } > "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    fi
    local targets="${ABOX_DEPLOY_TX_TARGETS:-}" reason="${ABOX_DEPLOY_TX_REASON:-deployment}" backup="${ABOX_DEPLOY_TX_BACKUP:-}" tx_tmp="${ABOX_DEPLOY_TX_TMP:-}" tx_backup_dir="${ABOX_DEPLOY_TX_BACKUP_DIR:-$ABOX_DIR/backups}" tx_key_file="${ABOX_DEPLOY_TX_KEY_FILE:-}" tx_ephemeral_dir="${ABOX_DEPLOY_TX_EPHEMERAL_DIR:-}" srv cleanup_failed=0
    [[ -n "${1:-}" ]] && reason="${reason}; $1"
    # Disable recursive EXIT rollback, but keep the snapshot/context fields until
    # rollback truly completes so an incomplete recovery remains diagnosable.
    ABOX_DEPLOY_TX_ACTIVE=0
    ABOX_DEPLOY_TX_OWNER=''
    ABOX_DIE_HOOK=''
    # N-2: unmutated transaction -- the rollback is a no-op. The signal
    # and EXIT abort paths share this gate (both arrive here), and a
    # serial retry never reaches it: an unmutated rollback always
    # completes, so no resume context for it can exist (RESUMING is
    # excluded above for that reason). Nothing is stopped, no firewall
    # rule is cleaned, no family is removed, and the backup is never
    # touched: the live deployment the transaction never changed stays
    # exactly as it was. The state file still records the no-op and the
    # terminal `rollback: complete` line, so a later idle call sees a
    # completed rollback, never an unresolved one.
    # N-2 (A2): the gate needs begin provenance as well as the flag.
    # Without BEGUN, a hand-constructed transaction (manual restore,
    # extraction fixture) that never ran a marked primitive would also
    # no-op -- and report success -- while its restore is failing.
    if [[ "${ABOX_DEPLOY_TX_RESUMING:-0}" != 1 && "${ABOX_DEPLOY_TX_MUTATED:-0}" != 1 && "${ABOX_DEPLOY_TX_BEGUN:-0}" == 1 ]]; then
        # N-2 follow-up (2026-12-02): the pre-cleanup block runs
        # before the wizard prompts without marking the transaction,
        # so an abort at a prompt lands here with live owned firewall
        # rules already deleted. Restore them from the pre-backup's
        # firewall snapshots when the block ran (flag-gated, diff
        # based, best-effort). A failed restore is recorded in the
        # state file but never fails this no-op rollback: the abort
        # itself succeeded, and the firewall gap is then a recorded
        # residual instead of a silent one.
        local _fw_restored=0 _fw_failed=0 _fw_repersist_failed=0
        if [[ "${ABOX_DEPLOY_TX_FW_PRECLEANED:-0}" == 1 ]]; then
            _TX_FW_RESTORED_COUNT=0
            if declare -F _tx_restore_preclean_fw_rules >/dev/null 2>&1 && _tx_restore_preclean_fw_rules "${ABOX_DEPLOY_TX_BACKUP:-}" "${ABOX_DEPLOY_TX_FW_PRECLEANED_RULES:--1}"; then
                (( _TX_FW_RESTORED_COUNT > 0 )) && _fw_restored=1
            else
                _fw_failed=1
            fi
        fi
        # GPT-B2 (residuals-20261202 gpt1): the pre-cleanup block
        # persisted the CLEANED kernel state to $ABOX_DIR/iptables.v4/v6,
        # and the kernel restore above does not re-persist it -- the
        # next boot (firewall_restore.sh) would reload the cleaned
        # rules and drop the restored ones again. Re-save the restored
        # kernel state when rules were actually restored. A save
        # failure is recorded only, never fails this no-op rollback;
        # and when the restore failed (_fw_failed==1) never re-save,
        # or the still-broken state would be persisted as good.
        if (( _fw_restored == 1 )); then
            if ! { declare -F save_firewall_rules >/dev/null 2>&1 && save_firewall_rules 2>/dev/null; }; then
                _fw_repersist_failed=1
            fi
        fi
        if (( _fw_restored == 1 )); then
            msg "${YELLOW}[!] ${reason} aborted after firewall pre-cleanup; the pre-cleanup rules were restored.${NC}"
        elif (( _fw_failed == 1 )); then
            msg "${YELLOW}[!] ${reason} aborted after firewall pre-cleanup; restoring the pre-cleanup rules FAILED (see rollback state).${NC}"
        elif [[ "${ABOX_DEPLOY_TX_FW_PRECLEANED:-0}" == 1 ]]; then
            msg "${YELLOW}[!] ${reason} aborted after firewall pre-cleanup; no rules needed restoring.${NC}"
        else
            msg "${YELLOW}[!] ${reason} aborted before any live change; nothing to restore.${NC}"
        fi
        if (( _fw_repersist_failed == 1 )); then
            msg "${YELLOW}[!] ${reason} aborted after firewall pre-cleanup; the restored rules could NOT be re-saved to disk (see rollback state) -- the next boot would reload the pre-cleanup rules.${NC}"
        fi
        {
            printf 'rollback: noop (unmutated)\n'
            (( _fw_restored == 1 )) && printf 'rollback: fw-restored\n'
            (( _fw_failed == 1 )) && printf 'rollback: fw-restore-failed\n'
            (( _fw_repersist_failed == 1 )) && printf 'rollback: fw-repersist-failed\n'
            printf 'rollback: complete\n'
        } >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
        if [[ -n "$tx_tmp" ]]; then
            rm -rf -- "$tx_tmp" 2>/dev/null || true
        fi
        if [[ -n "$tx_ephemeral_dir" && "$tx_ephemeral_dir" == /run/A-Box-uninstall-tx.* && "$tx_ephemeral_dir" != /run/ ]]; then
            rm -rf -- "$tx_ephemeral_dir" 2>/dev/null || true
        fi
        ABOX_DEPLOY_TX_TARGETS=''
        ABOX_DEPLOY_TX_REASON=''
        ABOX_DEPLOY_TX_BACKUP=''
        ABOX_DEPLOY_TX_BACKUP_SHA256=''
        ABOX_DEPLOY_TX_TMP=''
        ABOX_DEPLOY_TX_BACKUP_DIR=''
        ABOX_DEPLOY_TX_KEY_FILE=''
        ABOX_DEPLOY_TX_EPHEMERAL_DIR=''
        ABOX_DEPLOY_TX_OWNER=''
        ABOX_DEPLOY_TX_RESUMING=0
        ABOX_DEPLOY_TX_MUTATED=0
        ABOX_DEPLOY_TX_BEGUN=0
        ABOX_DEPLOY_TX_FW_PRECLEANED=0
        ABOX_DEPLOY_TX_FW_PRECLEANED_RULES=-1
        _tx_clear_xl_retire_registration
        standalone_preserve_cleanup
        return 0
    fi
    msg "${YELLOW}[!] ${reason} failed; restoring the exact pre-operation snapshot.${NC}"

    # SYD-B E14 + R4C8-03: pre-verify the backup BEFORE stopping
    # services or clearing firewall rules (not just before deleting
    # targets). A backup that fails checksum/hmac/archive/safety/
    # compat must abort while services still run and rules still
    # stand; discovering a missing archive after stop + firewall
    # clear leaves every service down with no usable restore
    # (rollback_restart_services_from_backup is a no-op for a
    # missing archive).
    # R15-09: same pinning as the core-upgrade rollback (see
    # restore_backup_prevalidate): the verified copy is retained and is
    # the object the restore consumes. A pin from an earlier
    # transaction is a recovery bundle: refuse, never overwrite it.
    local _pinned_dir='' _pinned_archive=''
    if [[ "${ABOX_DEPLOY_TX_RESUMING:-0}" == 1 ]]; then
        # Serial retry: reuse the already-verified pin established by
        # the first attempt. Never re-read the shared backup path (it
        # may have rotated since) and never trip the retained-bundle
        # guard on the very bundle this retry must consume.
        _pinned_dir="${ABOX_VERIFY_PINNED_WORK:-}"
        _pinned_archive="$_pinned_dir/$(basename "$backup")"
    else
    if [[ -n "${ABOX_VERIFY_PINNED_WORK:-}" ]]; then
        if [[ -d "$ABOX_VERIFY_PINNED_WORK" ]]; then
            msg "${RED}[!] Rollback aborted: a retained recovery bundle already exists: ${ABOX_VERIFY_PINNED_WORK}; manual handling required.${NC}" >&2
            _rollback_record_abort 'retained-bundle' 1
            return 1
        fi
        ABOX_VERIFY_PINNED_WORK=''
    fi
    if ! verify_backup_restorable "$backup" "$tx_key_file" 1; then
        msg "${RED}[!] Rollback aborted before stopping services: backup failed pre-verification. Recovery backup retained: ${backup:-missing}${NC}" >&2
        _rollback_record_abort 'pre-verify' 1
        return 1
    fi

    # The retained bundle is the restore source from here on. It must
    # be complete before any destructive step; a failed stop/cleanup/
    # remove/restore RETAINS it and names it. Only a successful restore
    # deletes it.
    _pinned_dir="$ABOX_VERIFY_PINNED_WORK"
    _pinned_archive="$_pinned_dir/$(basename "$backup")"
    fi
    if [[ -n "$_pinned_dir" && -f "$_pinned_archive" && ! -L "$_pinned_archive" ]]; then
        :
    else
        msg "${RED}[!] Rollback aborted: the retained recovery bundle is incomplete: ${_pinned_archive:-missing}.${NC}" >&2
        _rollback_record_abort 'pinned-incomplete' 1
        return 1
    fi
    # R1-21d: a serial retry reuses the pin established by the first
    # attempt -- re-verify it against its pinned sidecars BEFORE any
    # destructive step. A pin rebuilt since (flipped bytes, refreshed
    # inner manifest, original outer sidecars) must abort here, while
    # services still run, not at the restore's own verify after stop
    # + removal.
    if [[ "${ABOX_DEPLOY_TX_RESUMING:-0}" == 1 ]]; then
        if ! _tx_reverify_pinned_archive "$_pinned_archive" "$tx_key_file"; then
            msg "${RED}[!] Rollback resume aborted: pinned recovery bundle failed re-verification. Recovery bundle retained: $_pinned_archive${NC}" >&2
            _rollback_record_abort 'pinned-verify' 1
            return 1
        fi
    fi
    # F3: record the bundle/snapshot context for a later serial retry
    # (same or later process) and for the B1 orphan report.
    {
        printf 'pinned-dir: %s\n' "$_pinned_dir"
        printf 'pinned-archive: %s\n' "$_pinned_archive"
        printf 'services-snapshot: %s\n' "${ABOX_DEPLOY_TX_STATE_SNAPSHOT:-}"
        printf 'key-file: %s\n' "${tx_key_file:-}"
    } >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    # F3 Q8: cheap preflight before the first destructive step (see
    # _tx_preflight_restore_members). A failure aborts here, while
    # services still run.
    if ! _tx_preflight_restore_members "$_pinned_archive"; then
        msg "${RED}[!] Rollback aborted before stopping services: restore preflight failed (pinned archive is missing the service state, or a target family path is unsafe to remove). Recovery bundle retained: $_pinned_archive${NC}" >&2
        _rollback_record_abort 'restore-preflight' 1
        return 1
    fi
    if ! stop_all_managed_services >/dev/null 2>&1; then
        msg "${RED}[!] Rollback aborted before destructive cleanup: one or more managed services could not be confirmed stopped. Recovery bundle retained: $_pinned_archive${NC}" >&2
        _rollback_abort_cron_best_effort "$_pinned_dir"
        _rollback_record_abort 'stop-services' 1
        return 1
    fi
    # F3 A2: record each stage AFTER its action succeeds, so a later
    # serial retry can tell how far the first attempt got.
    printf 'stage: stopped\n' >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    clean_nat_rules >/dev/null 2>&1 || cleanup_failed=1
    clean_input_rules >/dev/null 2>&1 || cleanup_failed=1
    remove_native_firewall_rules >/dev/null 2>&1 || cleanup_failed=1
    if (( cleanup_failed != 0 )); then
        msg "${RED}[!] Rollback aborted before removing core files: firewall cleanup could not be verified. Recovery bundle retained: $_pinned_archive${NC}" >&2
        _rollback_abort_cron_best_effort "$_pinned_dir"
        _rollback_record_abort 'firewall-cleanup' 1
        return 1
    fi
    printf 'stage: firewall-cleaned\n' >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true

    # (Backup pre-verified above, before any service stop or
    # firewall clear; see R4C8-03.)

    for srv in $targets; do
        if ! remove_core_family_force "$srv"; then
            msg "${RED}[!] Rollback aborted: unable to remove the staged/current ${srv} core family. No backup restore was attempted; recovery bundle retained: $_pinned_archive${NC}" >&2
            _rollback_abort_cron_best_effort "$_pinned_dir"
            _rollback_record_abort 'remove-core-family' 1
            return 1
        fi
        printf 'stage: family-removed:%s\n' "$srv" >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    done

    if [[ -n "$tx_key_file" ]]; then
        if ! restore_latest_backup_silent "$_pinned_dir" "$_pinned_archive" "$tx_key_file"; then
            msg "${RED}[!] Automatic rollback could not restore the exact pre-operation backup: ${_pinned_archive}. Recovery bundle retained: ${_pinned_archive}${NC}" >&2
            _rollback_abort_cron_best_effort "$_pinned_dir"
            _rollback_record_abort 'restore' 1
            # G4-03: pass 1 -- the pin was pre-verified above
            # (verify_backup_restorable / _tx_reverify_pinned_archive)
            # before any destructive step.
            rollback_restart_services_from_backup "$_pinned_archive" 1 || true
            return 1
        fi
    else
        if ! restore_latest_backup_silent "$_pinned_dir" "$_pinned_archive"; then
            msg "${RED}[!] Automatic rollback could not restore the exact pre-operation backup: ${_pinned_archive}. Recovery bundle retained: ${_pinned_archive}${NC}" >&2
            _rollback_abort_cron_best_effort "$_pinned_dir"
            _rollback_record_abort 'restore' 1
            # G4-03: pass 1 -- the pin was pre-verified above
            # (verify_backup_restorable / _tx_reverify_pinned_archive)
            # before any destructive step.
            rollback_restart_services_from_backup "$_pinned_archive" 1 || true
            return 1
        fi
    fi
    printf 'stage: restored\n' >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    # Q4-1: the backup restore above strips legacy content from the
    # staged backup, so a legacy instance retired inside this
    # transaction comes back here, from its registered retire
    # snapshot. A failure refuses the rollback with the bundle
    # retained (the pre-deploy state is not fully restored).
    if ! _tx_restore_retired_xray_latest "$_pinned_archive"; then
        msg "${RED}[!] Rollback restored the backup, but the retired xray-latest instance could not be restored from its retire snapshot. Recovery bundle retained: ${_pinned_archive}${NC}" >&2
        _rollback_record_abort 'xl-retire-restore' 1
        # GPT claim 6 (round 2): no BULK restart here. The hook
        # refused the restore (e.g. the manifest merge failed after
        # the files were extracted); the pinned-backup restart below
        # would start that same half-restored instance. The resume
        # path returns immediately after the abort; this path must
        # do the same -- except the other services, whose files the
        # backup restore already brought back. GPT claim 2 (round
        # 3): restart those (xray-latest excluded) so a failed
        # legacy restore does not leave independently restored
        # services stopped. The rollback still fails with the
        # bundle retained.
        _tx_restart_services_except_xray_latest "$_pinned_archive" || true
        return 1
    fi
    if [[ -n "$tx_tmp" ]]; then
        rm -rf -- "$tx_tmp" || { msg "${RED}[!] Prior state restored, but transaction staging cleanup failed: $tx_tmp${NC}" >&2; _rollback_record_abort 'tx-tmp-cleanup' 1; return 1; }
    fi
    if [[ -n "$tx_ephemeral_dir" && "$tx_ephemeral_dir" == /run/A-Box-uninstall-tx.* && "$tx_ephemeral_dir" != /run/ ]]; then
        rm -rf -- "$tx_ephemeral_dir" 2>/dev/null || { msg "${RED}[!] Prior state restored, but ephemeral transaction cleanup failed: $tx_ephemeral_dir${NC}" >&2; _rollback_record_abort 'ephemeral-cleanup' 1; return 1; }
    fi
    # G4-08 (arb-B): delete the pinned recovery bundle LAST, after
    # the tx-tmp and ephemeral cleanups. The pin is what a serial
    # retry re-establishes its context from; deleting it first meant
    # a later cleanup failure left the state file naming a deleted
    # bundle, with no way to retry the failed cleanup from the log.
    # A failure here still records 'bundle-cleanup' and returns 1,
    # but the earlier cleanups are already done, so the retry only
    # has the bundle deletion left to do.
    # R-G a05-N4: record bundle-cleaned BEFORE deleting the bundle.
    # The old order (rm first, record after) left a crash window in
    # which the pin was gone but no stage recorded it, so a resume's
    # pin re-verification failed and the resume refused forever.
    # A stage written first also means a crash between the record and
    # the rm leaves the pin in place, where re-verification still
    # passes and the resume's cleanup-only path re-attempts the rm.
    printf 'stage: bundle-cleaned\n' >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    rm -rf -- "$_pinned_dir" || { msg "${RED}[!] Prior state restored, but retained-bundle cleanup failed: $_pinned_dir${NC}" >&2; _rollback_record_abort 'bundle-cleanup' 1; return 1; }
    ABOX_VERIFY_PINNED_WORK=''
    ABOX_DEPLOY_TX_TARGETS=''
    ABOX_DEPLOY_TX_REASON=''
    ABOX_DEPLOY_TX_BACKUP=''
    ABOX_DEPLOY_TX_BACKUP_SHA256=''
    ABOX_DEPLOY_TX_TMP=''
    ABOX_DEPLOY_TX_BACKUP_DIR=''
    ABOX_DEPLOY_TX_KEY_FILE=''
    ABOX_DEPLOY_TX_EPHEMERAL_DIR=''
    ABOX_DEPLOY_TX_OWNER=''
    ABOX_DEPLOY_TX_RESUMING=0
    ABOX_DEPLOY_TX_BEGUN=0
    ABOX_DEPLOY_TX_FW_PRECLEANED=0
    ABOX_DEPLOY_TX_FW_PRECLEANED_RULES=-1
    # Carbon H-11(4): a deploy that reached rollback may have left a
    # preserve snapshot behind; reap it now that the pre-operation
    # state is restored (diagnostics copy first, then remove).
    _tx_clear_xl_retire_registration
    standalone_preserve_cleanup
    printf '%s\n' 'rollback: complete' >> "${ABOX_DEPLOY_ROLLBACK_STATE_FILE:-/run/A-Box-deploy-rollback-state}" 2>/dev/null || true
    return 0
}

# R7C8-02: rollback must restore the pre-transaction traps on
# EVERY exit (not just via exit/signal abort). Otherwise a
# second begin captures exit_abort itself as PREV, and a normal
# exit evals it forever (the global PREV never changes).
# The wrapper guarantees the restore for all inner returns.
deployment_transaction_rollback() {
    local _rc _had_tx=0 _restore_entry_traps=0
    # R1-25: save the entry traps before arming, so an idle call (or a
    # resume without a begin in this process) can put them back
    # exactly. restore_deployment_transaction_traps restores the PREV
    # values saved by begin; on a call with no begin those are empty
    # and restoring them would clear the caller's traps.
    local _entry_trap_exit _entry_trap_int _entry_trap_term _entry_trap_hup
    _entry_trap_exit=$(trap -p EXIT || true)
    _entry_trap_int=$(trap -p INT || true)
    _entry_trap_term=$(trap -p TERM || true)
    _entry_trap_hup=$(trap -p HUP || true)
    # OBS-2: record whether the best-effort fallback restart ran and
    # what it returned, so die() can tier its warning (restart
    # attempted vs restart failed). Cleared on entry so a stale value
    # can never downgrade an unrelated later failure. The rollback
    # itself is unchanged: the failure rc is never masked.
    ABOX_ROLLBACK_FALLBACK_RC=''
    if [[ "${ABOX_DEPLOY_TX_ACTIVE:-0}" == 1 || "${ABOX_DEPLOY_TX_RESUMING:-0}" == 1 ]]; then _had_tx=1; fi
    # F3 A1: the critical section covers the whole rollback, however
    # it was entered (signal, EXIT, die hook, explicit call). Arm it
    # here (idempotent) so a termination arriving mid-rollback only
    # records a pending request instead of re-entering a handler or
    # killing the rollback. The pre-transaction traps are restored at
    # the end, exactly once, by restore_deployment_transaction_traps
    # (work branches) or from the entry traps saved above (idle and
    # resume-without-begin branches, where the PREV values are empty).
    if [[ "${ABOX_TX_IN_ROLLBACK:-0}" != 1 ]]; then
        _tx_arm_rollback_critical_section
    fi
    if (( _had_tx == 1 )); then
        deployment_transaction_rollback_inner "$@"
        _rc=$?
        # F3 A2: one automatic serial retry of the SAME transaction
        # (same tx-id, same pinned backup, same targets) when the
        # first attempt aborted. Bounded (once per transaction, tracked
        # in the state file), never nested or concurrent, never
        # re-arming ACTIVE and never re-snapshotting service state.
        # A retry whose contract cannot be established refuses and
        # the original failure stands.
        if (( _rc != 0 )) && [[ "${ABOX_DEPLOY_TX_RETRY_COUNT:-0}" == 0 ]] && _tx_resume_establish_context; then
            # R1-22: record the retry in the state file BEFORE the
            # resume runs; a failed record refuses the resume.
            if _tx_resume_record_retry && _tx_resume_run; then
                _rc=0
            else
                _rc=$?
                ABOX_DEPLOY_TX_RESUMING=0
            fi
        fi
    elif _tx_resume_establish_context; then
        # Second call (same process or a later process) after a failed
        # rollback: resume the same transaction instead of no-op'ing
        # on ACTIVE==0.
        _had_tx=1
        _restore_entry_traps=1
        # R1-22: record the retry in the state file BEFORE the resume
        # runs; a failed record refuses the resume.
        if _tx_resume_record_retry; then
            _tx_resume_run
            _rc=$?
        else
            ABOX_DEPLOY_TX_RESUMING=0
            _rc=1
        fi
    else
        # R1-17a: no transaction and nothing resumable, but the state
        # file may record an unresolved rollback: report it (rc 1)
        # instead of claiming success.
        _restore_entry_traps=1
        if _tx_state_has_unresolved_rollback; then
            _rc=1
        else
            _rc=0
        fi
    fi
    # N6-A: the inner rollback can fail BEFORE any service restart
    # (pre-verification, retained pin, stop/firewall/remove failure)
    # while the deploy already stopped the services. A failed rollback
    # must never leave a service down that the snapshot marks active:
    # best-effort restart from the transaction backup (starts only
    # A-Box-owned services the snapshot marks active=1; restores no
    # files). The failure rc is never masked.
    # G4-03: pass 0 -- the inner may have failed at pre-verify, so
    # this archive's state is untrusted; the snapshot fallback inside
    # the helper decides instead.
    if (( _rc != 0 )); then
        if rollback_restart_services_from_backup "${ABOX_DEPLOY_TX_BACKUP:-}" 0; then
            ABOX_ROLLBACK_FALLBACK_RC='0'
        else
            ABOX_ROLLBACK_FALLBACK_RC='1'
        fi
    fi
    # F3 A2: the pre-deployment services-state snapshot is the resume's
    # restart evidence; it must survive a FAILED rollback (only a
    # successful rollback -- or a later begin/commit -- may drop it).
    # A no-op call (no transaction was active) must not drop a
    # snapshot retained by an earlier failed rollback either.
    if (( _rc == 0 && _had_tx == 1 )); then
        _tx_clear_services_state_snapshot
    fi
    if (( _restore_entry_traps == 1 )); then
        # R1-25: idle call, or resume without a begin in this process:
        # the PREV values restore_deployment_transaction_traps would
        # use are empty here, so restore the entry traps exactly.
        trap - EXIT; [[ -n "$_entry_trap_exit" ]] && eval "$_entry_trap_exit"
        trap - INT; [[ -n "$_entry_trap_int" ]] && eval "$_entry_trap_int"
        trap - TERM; [[ -n "$_entry_trap_term" ]] && eval "$_entry_trap_term"
        trap - HUP; [[ -n "$_entry_trap_hup" ]] && eval "$_entry_trap_hup"
    else
        restore_deployment_transaction_traps
    fi
    ABOX_TX_IN_ROLLBACK=0
    # F3 A1: a termination request recorded during an EXPLICIT or
    # die-hook rollback must still be honoured: the caller would
    # otherwise return to the menu and keep deploying. Termination
    # paths (signal/exit abort) set ABOX_TX_ROLLBACK_TERMINATING=1
    # and exit themselves with the first code, so they skip this.
    if [[ -n "${ABOX_TX_TERMINATE_PENDING_SIG:-}" && "${ABOX_TX_ROLLBACK_TERMINATING:-0}" != 1 ]]; then
        local _pend_code="${ABOX_TX_TERMINATE_PENDING_CODE:-143}"
        exit "$_pend_code"
    fi
    return "$_rc"
}

begin_deployment_transaction() {
    local reason="$1"; shift
    [[ "${ABOX_DEPLOY_TX_ACTIVE:-0}" == 1 ]] && die "$(tr_msg tx_nested)"
    # F3 A2: bind the retry contract BEFORE the first destructive
    # step: a transaction id, the (not yet taken) backup, the targets,
    # and the service-state snapshot below. A later serial retry may
    # only resume THIS transaction, with THIS backup. Stale retry
    # state from an earlier transaction is cleared here, so a new
    # transaction can never consume another transaction's pin.
    ABOX_DEPLOY_TX_ID="tx-${BASHPID}-$(date +%s 2>/dev/null || printf '0')"
    ABOX_DEPLOY_TX_RETRY_COUNT=0
    ABOX_DEPLOY_TX_RESUMING=0
    ABOX_DEPLOY_TX_MUTATED=0
    ABOX_DEPLOY_TX_BEGUN=0
    ABOX_DEPLOY_TX_XL_RETIRE_REGISTERED=''
    ABOX_DEPLOY_TX_XL_RETIRE_SNAPSHOT=''
    ABOX_DEPLOY_TX_XL_RETIRE_ACTIVE=''
    ABOX_DEPLOY_TX_XL_ADOPT_STATE_FILE=''
    ABOX_DEPLOY_TX_FW_PRECLEANED=0
    ABOX_DEPLOY_TX_FW_PRECLEANED_RULES=-1
    ABOX_TX_TERMINATE_PENDING_SIG=''
    ABOX_TX_TERMINATE_PENDING_CODE=''
    ABOX_TX_ROLLBACK_TERMINATING=0
    ABOX_TX_IN_ROLLBACK=0
    ABOX_VERIFY_PINNED_WORK=''
    ABOX_LAST_BACKUP=''
    local backup_dir="${ABOX_DEPLOY_TX_BACKUP_DIR:-$ABOX_DIR/backups}"
    local handoff='' expected=''
    handoff=$(mktemp -d /tmp/A-Box-tx-backup.XXXXXX) || { msg '[!] Deployment transaction failed: could not create the backup handoff directory.' >&2; return 1; }
    chmod 700 "$handoff" || { rm -rf -- "$handoff"; msg '[!] Deployment transaction failed: could not secure the backup handoff directory.' >&2; return 1; }
    if ! auto_backup_silent "$reason" "$backup_dir" "$handoff"; then
        rm -rf -- "$handoff"
        msg '[!] Deployment transaction failed: pre-deployment backup failed.' >&2
        return 1
    fi
    if [[ -n "$ABOX_LAST_BACKUP" && -f "$ABOX_LAST_BACKUP" ]] && [[ -f "$handoff/archive.sha256" && ! -L "$handoff/archive.sha256" ]] && IFS= read -r expected < "$handoff/archive.sha256" && [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
        :
    else
        rm -rf -- "$handoff"
        msg '[!] Deployment transaction failed: pre-deployment backup digest is missing or invalid.' >&2
        return 1
    fi
    # N6-A: snapshot services.state outside the archive before any
    # service is stopped, so a later in-place tamper of the tarball
    # cannot take the restart fallback down with it. Fails closed: a
    # transaction that cannot snapshot its pre-state must not start.
    # The snapshot comes from the backup producer's handoff (already
    # G8-4-validated there), bound to the archive by the pre-publish
    # digest -- never re-derived from the published archive.
    if ! deployment_transaction_snapshot_services_state "$ABOX_LAST_BACKUP" "$expected" "$handoff"; then
        rm -rf -- "$handoff"
        msg '[!] Deployment transaction failed: could not snapshot the pre-deployment service state.' >&2
        return 1
    fi
    rm -rf -- "$handoff"
    ABOX_DEPLOY_TX_BACKUP_DIR="$backup_dir"
    ABOX_DEPLOY_TX_ACTIVE=1
    ABOX_DEPLOY_TX_BEGUN=1
    ABOX_DEPLOY_TX_REASON="$reason"
    ABOX_DEPLOY_TX_TARGETS="$*"
    ABOX_DEPLOY_TX_BACKUP="$ABOX_LAST_BACKUP"
    # CD-01 (20261203): retain the begin-time digest so the pre-clean
    # firewall restore can refuse a same-name replacement of the
    # shared backup path. Cleared with ABOX_DEPLOY_TX_BACKUP.
    ABOX_DEPLOY_TX_BACKUP_SHA256="$expected"
    ABOX_DEPLOY_TX_OWNER=$BASHPID
    ABOX_DIE_HOOK=deployment_transaction_rollback
    install_deployment_transaction_traps
}

# L6 (final-round): preserve the uninstall transaction backup before the
# commit clears the transaction directory. The transaction backup is the
# only pre-uninstall snapshot when the user answered N to the prompt
# backup; deleting it with the tx dir left only a dangling separated
# key. The archive + sha256 + hmac are copied to /root/A-Box-backups
# (the same retention pool as the prompt backup), verified, and only
# then may the commit proceed. Any failure here returns 1; the caller
# must die so the transaction rolls back with the backup still in place.
# The separated recovery key already lives in /root/A-Box-backup-keys
# (written by backup_current_config); this step never touches keys, so
# an old dangling key is left alone, never silently deleted.
preserve_uninstall_transaction_backup() {
    local tx_backup="${ABOX_DEPLOY_TX_BACKUP:-}" tx_dir="${ABOX_DEPLOY_TX_EPHEMERAL_DIR:-}"
    local safe_dir="${ABOX_UNINSTALL_BACKUP_SAFE_DIR:-/root/A-Box-backups}"
    local base dest key_path _sfx
    [[ -n "$tx_backup" && -f "$tx_backup" && ! -L "$tx_backup" ]] || return 1
    [[ -n "$tx_dir" && "$tx_backup" == "$tx_dir"/* ]] || return 1
    [[ -n "$safe_dir" && "$safe_dir" == /* ]] || return 1
    mkdir_private "$safe_dir" || return 1
    path_owned_by_root "$safe_dir" || return 1
    path_mode_has_no_group_other_write "$safe_dir" || return 1
    base=$(basename -- "$tx_backup")
    dest="$safe_dir/$base"
    [[ ! -e "$dest" && ! -L "$dest" ]] || return 1
    [[ -f "${tx_backup}.sha256" && ! -L "${tx_backup}.sha256" ]] || return 1
    [[ -f "${tx_backup}.hmac" && ! -L "${tx_backup}.hmac" ]] || return 1
    cp -- "$tx_backup" "$dest.tmp.$$" 2>/dev/null || return 1
    chmod 600 "$dest.tmp.$$" 2>/dev/null || { rm -f -- "$dest.tmp.$$"; return 1; }
    for _sfx in .sha256 .hmac; do
        cp -- "$tx_backup$_sfx" "$dest$_sfx.tmp.$$" 2>/dev/null || { rm -f -- "$dest.tmp.$$" "$dest.sha256.tmp.$$" "$dest.hmac.tmp.$$"; return 1; }
        chmod 600 "$dest$_sfx.tmp.$$" 2>/dev/null || { rm -f -- "$dest.tmp.$$" "$dest.sha256.tmp.$$" "$dest.hmac.tmp.$$"; return 1; }
    done
    _abox_mv_replace "$dest.tmp.$$" "$dest" || { rm -f -- "$dest.tmp.$$" "$dest.sha256.tmp.$$" "$dest.hmac.tmp.$$"; return 1; }
    _abox_mv_replace "$dest.sha256.tmp.$$" "$dest.sha256" || { rm -f -- "$dest" "$dest.sha256.tmp.$$" "$dest.hmac.tmp.$$"; return 1; }
    _abox_mv_replace "$dest.hmac.tmp.$$" "$dest.hmac" || { rm -f -- "$dest" "$dest.sha256" "$dest.hmac.tmp.$$"; return 1; }
    backup_checksum_verify "$dest" "$dest.sha256" || { rm -f -- "$dest" "$dest.sha256" "$dest.hmac"; return 1; }
    key_path="/root/A-Box-backup-keys/$base.key"
    if [[ -f "$key_path" && ! -L "$key_path" ]]; then
        msg "[*] Uninstall transaction backup preserved: $dest (recovery key: $key_path)"
    else
        msg "[*] Uninstall transaction backup preserved: $dest"
    fi
    msg "[*] This is the uninstall transaction backup; the prompt backup (if any) is a separate file in $safe_dir under the same retention policy."
    return 0
}

commit_deployment_transaction() {
    local tx_ephemeral_dir="${ABOX_DEPLOY_TX_EPHEMERAL_DIR:-}"
    _tx_clear_services_state_snapshot
    _tx_clear_xl_retire_registration
    ABOX_DEPLOY_TX_ACTIVE=0
    ABOX_DEPLOY_TX_TARGETS=''
    ABOX_DEPLOY_TX_REASON=''
    ABOX_DEPLOY_TX_BACKUP=''
    ABOX_DEPLOY_TX_BACKUP_SHA256=''
    ABOX_DEPLOY_TX_TMP=''
    ABOX_DEPLOY_TX_BACKUP_DIR=''
    ABOX_DEPLOY_TX_KEY_FILE=''
    ABOX_DEPLOY_TX_EPHEMERAL_DIR=''
    ABOX_DEPLOY_TX_OWNER=''
    ABOX_DEPLOY_TX_ID=''
    ABOX_DEPLOY_TX_RETRY_COUNT=0
    ABOX_DEPLOY_TX_RESUMING=0
    ABOX_DEPLOY_TX_MUTATED=0
    ABOX_DEPLOY_TX_BEGUN=0
    ABOX_DEPLOY_TX_FW_PRECLEANED=0
    ABOX_DEPLOY_TX_FW_PRECLEANED_RULES=-1
    ABOX_TX_TERMINATE_PENDING_SIG=''
    ABOX_TX_TERMINATE_PENDING_CODE=''
    ABOX_TX_ROLLBACK_TERMINATING=0
    ABOX_TX_IN_ROLLBACK=0
    ABOX_DIE_HOOK=''
    restore_deployment_transaction_traps
    if [[ -n "$tx_ephemeral_dir" && "$tx_ephemeral_dir" == /run/A-Box-uninstall-tx.* && "$tx_ephemeral_dir" != /run/ ]]; then
        rm -rf -- "$tx_ephemeral_dir" 2>/dev/null || true
    fi
}


parse_x25519_keypair_output() {
    local input="${1:-}" line key value private_key='' public_key=''
    [[ -n "$input" ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        line=${line%$'\r'}
        [[ "$line" == *:* ]] || continue
        key=${line%%:*}
        value=${line#*:}
        key=${key#"${key%%[!$' \t']*}"}; key=${key%"${key##*[!$' \t']}"}
        value=${value#"${value%%[!$' \t']*}"}; value=${value%"${value##*[!$' \t']}"}
        case "${key,,}" in
            privatekey|private\ key)
                [[ -z "$private_key" ]] || continue
                private_key="$value"
                ;;
            password\ \(publickey\)|password\ \(public\ key\)|publickey|public\ key)
                [[ -z "$public_key" ]] || continue
                public_key="$value"
                ;;
            password)
                [[ -n "$public_key" ]] || public_key="$value"
                ;;
        esac
    done <<< "$input"
    [[ -n "$private_key" && -n "$public_key" ]] || return 1
    printf '%s\t%s\n' "$private_key" "$public_key"
}


# Interactive: port (default 1080), username (default abox), password (default random).
# If Xray is already installed, the socks5-landing inbound is added/updated via
# xray_hot_add_inbound (hot-push when the API is available, restart fallback).
# Otherwise a minimal Xray install (binary + config + systemd unit) is performed.
# Interactive: port (default 1080), username (default abox), password (default random).
# If Xray is already installed, the socks5-landing inbound is added/updated via
# xray_hot_add_inbound (hot-push when the API is available, restart fallback).
# Otherwise a minimal Xray install (binary + config + systemd unit) is performed.
# sing-box variant: uses type "mixed" (default, SOCKS5+HTTP auto-detect) or "socks".
# No API hot-push on sing-box: config rewrite + `sing-box check` + service restart.
singbox_vendor_takeover_gate() {
    local vendor_unit='' state_enabled='unknown' state_active='unknown' backup='' answer='' _orc_rc='' _u=''
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        # Prefer systemd's selected fragment, including nonstandard locations.
        _u=$(systemctl show -p FragmentPath --value sing-box.service 2>/dev/null || true)
        if [[ -n "$_u" && -f "$_u" ]]; then
            vendor_unit="$_u"
        else
            for _u in \
                /etc/systemd/system/sing-box.service \
                /run/systemd/system/sing-box.service \
                /usr/local/lib/systemd/system/sing-box.service \
                /usr/lib/systemd/system/sing-box.service \
                /lib/systemd/system/sing-box.service; do
                if [[ -f "$_u" ]]; then
                    vendor_unit="$_u"
                    break
                fi
            done
        fi
        if [[ -n "$vendor_unit" ]] && grep -Fxq '# Managed by A-Box' "$vendor_unit" 2>/dev/null; then return 0; fi
        if [[ -z "$vendor_unit" ]]; then
            if systemctl is-enabled --quiet sing-box.service 2>/dev/null ||
               systemctl is-active --quiet sing-box.service 2>/dev/null; then
                vendor_unit='(service without unit file)'
            else
                return 0
            fi
        fi
        state_enabled=$(systemctl is-enabled sing-box.service 2>/dev/null || echo unknown)
        state_active=$(systemctl is-active sing-box.service 2>/dev/null || echo unknown)
        msg "Existing non-A-Box sing-box service detected: unit=$vendor_unit, enabled=$state_enabled, active=$state_active. Takeover will replace its unit with the A-Box unit."
        read -r -p "Continue takeover and replace the existing sing-box service? [y/n] (Enter = No): " answer || return 1
        case "$answer" in
            Y|y|Yes|YES|yes) ;;
            *) return 1 ;;
        esac
        backup='/etc/systemd/system/sing-box.service.abox-vendor-backup'
        if [[ -f "$vendor_unit" ]]; then
            cp -a -- "$vendor_unit" "$backup" || return 1
        fi
        echo "unit=$vendor_unit" > "${backup}.state" || return 1
        echo "enabled=$state_enabled" >> "${backup}.state" || return 1
        echo "active=$state_active" >> "${backup}.state" || return 1
        return 0
    fi
    if [[ -f /etc/init.d/sing-box ]] && grep -Fxq '# Managed by A-Box' /etc/init.d/sing-box 2>/dev/null; then return 0; fi
    if [[ ! -f /etc/init.d/sing-box ]]; then return 0; fi
    vendor_unit='/etc/init.d/sing-box'
    rc-service sing-box status >/dev/null 2>&1; _orc_rc=$?
    msg "Existing non-A-Box sing-box service detected: unit=$vendor_unit, rc-status=$_orc_rc. Takeover will replace its init script with the A-Box one."
    read -r -p "Continue takeover and replace the existing sing-box service? [y/n] (Enter = No): " answer || return 1
    case "$answer" in
        Y|y|Yes|YES|yes) ;;
        *) return 1 ;;
    esac
    backup='/etc/init.d/sing-box.abox-vendor-backup'
    cp -a -- "$vendor_unit" "$backup" || return 1
    if [[ -f /etc/conf.d/sing-box ]]; then
        cp -a -- /etc/conf.d/sing-box /etc/conf.d/sing-box.abox-vendor-backup || return 1
    fi
    echo "unit=$vendor_unit" > "${backup}.state" || return 1
    echo "rc-status=$_orc_rc" >> "${backup}.state" || return 1
    return 0
}

# R5C8-04: Hysteria listeners count for port recycling; a
# port still used by Hysteria must keep its UDP rule. Listen
# extraction mirrors the live-ports collector (top-level and
# trafficStats.listen both match the indented listen pattern).
_hysteria_listens_on_port() {
    local port="$1" cfg=/etc/hysteria/config.yaml
    local text line value spec span lo hi p found=0
    local -a spans=()

    # Return 1 only when absence/non-coverage is established.
    [[ ! -e "$cfg" && ! -L "$cfg" ]] && return 1
    [[ -f "$cfg" ]] || return 0
    text=$(cat -- "$cfg" 2>/dev/null) || return 0

    [[ "$port" =~ ^[0-9]{1,5}$ ]] || return 0
    p=$((10#$port))
    (( p >= 1 && p <= 65535 )) || return 0

    # 04d2-M1: a quoted key ("listen": / 'listen':) is legal YAML; the
    # old pattern required a bare key, so the main listen line was
    # skipped while a later listen line still set found=1 and the
    # function reported the port uncovered without ever having parsed
    # the main listen line. The pattern lives in a variable: bare
    # double quotes inside [[ =~ ]] would be parsed as shell quoting
    # and break the [[ ]] close.
    # R29a-M2: a space between the key and the colon (`listen :`) is
    # legal YAML too; allow blank space there as well.
    local _hy_listen_re="^[[:space:]]*[\"']?listen[\"']?[[:space:]]*:[[:space:]]*(.*)$"
    # R29a-M2: a listen-like key the strict pattern cannot parse (an
    # unexpected separator or form) means non-coverage cannot be
    # established: stay conservative instead of letting a later nested
    # listen set found=1 and report the main port uncovered.
    local _hy_listen_like_re="^[[:space:]]*[\"']?listen[\"']?([[:space:]]|:|$)"
    while IFS= read -r line; do
        if [[ ! "$line" =~ $_hy_listen_re ]]; then
            [[ "$line" =~ $_hy_listen_like_re ]] && return 0
            continue
        fi
        value="${BASH_REMATCH[1]}"

        # Managed single-line YAML scalar; other forms are conservative.
        value="${value%%#*}"
        value="${value#"${value%%[![:space:]]*}"}"
        value="${value%"${value##*[![:space:]]}"}"

        if [[ "$value" == \"*\" || "$value" == \'*\' ]]; then
            value="${value:1:${#value}-2}"
        fi

        [[ "$value" == *:* ]] || return 0
        spec="${value##*:}"
        [[ "$spec" =~ ^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$ ]] || return 0

        IFS=, read -r -a spans <<< "$spec"
        for span in "${spans[@]}"; do
            if [[ "$span" == *-* ]]; then
                lo="${span%-*}"
                hi="${span#*-}"
            else
                lo="$span"
                hi="$span"
            fi

            # Bound arithmetic and reject malformed/reversed ranges.
            [[ "$lo" =~ ^[0-9]{1,5}$ && "$hi" =~ ^[0-9]{1,5}$ ]] || return 0
            lo=$((10#$lo))
            hi=$((10#$hi))
            (( lo >= 1 && hi <= 65535 && lo <= hi )) || return 0

            (( p >= lo && p <= hi )) && return 0
        done
        found=1
    done <<< "$text"

    (( found == 1 )) || return 0
    return 1
}

ensure_singbox_service_unit() {
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        if [[ -f /etc/systemd/system/sing-box.service && ! -L /etc/systemd/system/sing-box.service ]]; then
            grep -Fxq '# Managed by A-Box' /etc/systemd/system/sing-box.service && return 0 || return 1
        fi
    else
        if [[ -f /etc/init.d/sing-box && ! -L /etc/init.d/sing-box ]]; then
            grep -Fxq '# Managed by A-Box' /etc/init.d/sing-box && return 0 || return 1
        fi
    fi
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        # Do not shadow a foreign runtime/vendor unit with an /etc unit.
        local vendor_unit
        for vendor_unit in \
            /run/systemd/system/sing-box.service \
            /usr/local/lib/systemd/system/sing-box.service \
            /usr/lib/systemd/system/sing-box.service \
            /lib/systemd/system/sing-box.service; do
            [[ -e "$vendor_unit" || -L "$vendor_unit" ]] || continue
            if [[ -f "$vendor_unit" && ! -L "$vendor_unit" ]] &&
                grep -Fxq '# Managed by A-Box' "$vendor_unit" 2>/dev/null; then
                continue
            fi
            printf 'Refusing to shadow foreign service unit %s; resolve the conflict explicitly before retrying.\n' \
                "$vendor_unit" >&2
            return 1
        done
        write_file_atomically_from_stdin /etc/systemd/system/sing-box.service 644 <<'EOF_SVC' || return 1
# Managed by A-Box
[Unit]
Description=A-Box Sing-Box Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=abox-singbox
Group=abox-singbox
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
        # R29b-M4: if the reload fails, remove the unit this call just
        # wrote. Otherwise the file (with the marker) survives and the
        # next call takes the early return 0 above without ever
        # retrying the reload -- while systemd may still cache the old
        # unit. The write only happens when the file was absent, so
        # removing it restores the pre-call state.
        systemctl daemon-reload >/dev/null 2>&1 || { rm -f -- /etc/systemd/system/sing-box.service; return 1; }
    else
        path_parent_chain_safe /etc/conf.d/sing-box || return 1
        mkdir -p /etc/conf.d || return 1
        write_file_atomically_from_stdin /etc/conf.d/sing-box 644 <<'EOF_SB_CONFD' || return 1
rc_ulimit="-n 1048576"
EOF_SB_CONFD
        write_file_atomically_from_stdin /etc/init.d/sing-box 755 <<'EOF_SVC' || return 1
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Sing-Box Service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background="yes"
command_user="abox-singbox:abox-singbox"
capabilities="^cap_net_bind_service"
umask=077
pidfile="/run/sing-box.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
        chmod +x /etc/init.d/sing-box || return 1
    fi
    # M41-NEW-02 (same class as xray): several landing deploys call
    # ensure before the function-level config seed when the binary is
    # present but the config is missing; a missing config must not fail
    # unit creation. Skip the permission prep in that case — the caller
    # re-runs the full prep after seeding and merging. When the config
    # exists, prep still runs here, as before.
    if [[ -e /etc/sing-box/config.json ]]; then
        prepare_abox_runtime_permissions sing-box || return 1
    fi
    return 0
}

# GPT-REV-G4-07 (20261203): returns 0 ONLY when sing-box is
# confirmed not running, so a missing config file can be read as
# "port free". A running sing-box keeps serving the config it loaded
# even after the file is moved or its symlink dangles; a running or
# unverifiable service returns 1 (fail closed -- the caller keeps
# the firewall rules). systemd: is-active --quiet is non-zero both
# for confirmed-inactive and for a query failure, so read the state
# back verbatim (R14-F10-03 pattern); only a known inactive state
# counts. "Not installed" counts as stopped (no unit to run).
# OpenRC: no init script means not installed; otherwise the
# rc-service status output must say stopped.
_singbox_confirmed_stopped() {
    local _st=''
    if is_systemd; then
        if systemctl is-active --quiet sing-box.service 2>/dev/null; then return 1; fi
        _st=$(systemctl is-active sing-box.service 2>/dev/null) || true
        case "$_st" in
            inactive|failed) return 0 ;;
            *) return 1 ;;
        esac
    else
        [[ -e /etc/init.d/sing-box ]] || return 0
        _st=$(rc-service sing-box status 2>&1) || true
        case "$_st" in
            *stopped*) return 0 ;;
            *) return 1 ;;
        esac
    fi
}

# R29b-M1/M2/M3: recycle a port's A-Box native firewall rules only
# when no live inbound in any core still uses it. Each coverage query
# outputs an explicit boolean (true = port free); only an explicit
# true (jq rc 0) counts as free. A false (rc 1, covered), a query
# error, or an empty result all keep the rules (fail closed). This
# replaces the old inline '! jq -e' pattern, which conflated a
# runtime error inside the coverage query (e.g. a non-object
# .inbounds element) with "not covered" and deleted rules for a port
# the running core still serves. Malformed elements, a malformed
# .inbounds, and a non-object top level are all treated as covering.
# Always returns 0: cleanup failure never fails the caller.
_recycle_port_rules_if_unused() {
    local port="$1" sb_cfg="${2:-/etc/sing-box/config.json}"
    [[ "$port" =~ ^[0-9]+$ ]] || return 0
    # CD-11 (20261203): a missing sing-box config means sing-box does
    # not occupy this port -- skip that leg instead of returning from
    # the whole function. An Xray-only host never has the file, so the
    # old `|| return 0` skipped the Xray and Hysteria legs too and the
    # old port's rules survived (the caller still saw rc 0).
    if [[ -e "$sb_cfg" ]]; then
        # sing-box config must parse and explicitly show the port free.
        # AP-01 residual (A-leg): strip JSONC comments first -- the live
        # config may legally carry // or /* */ comments, which bare jq
        # rejects; the probe then failed and the rules were silently
        # never recycled on commented configs. Same strip-once idiom as
        # the Xray side below.
        jsonc_strip_comments "$sb_cfg" 2>/dev/null | jq -e . >/dev/null 2>&1 || return 0
        jsonc_strip_comments "$sb_cfg" 2>/dev/null | jq -e --argjson p "$port" '
        if type != "object" then false
        elif (.inbounds | type) == "array" then
            ([.inbounds[] | select(if type == "object" then .listen_port == $p else true end)] | length) == 0
        elif (.inbounds | type) == "null" then true
        else false end' >/dev/null 2>&1 || return 0
    elif ! _singbox_confirmed_stopped; then
        # GPT-REV-G4-07 (20261203): the config file is gone but the
        # service may still be running (it serves the config it
        # loaded). A missing file alone does not prove the port free;
        # only a confirmed-stopped service lets the leg be skipped.
        # Anything else (running, unverifiable) keeps the rules.
        return 0
    fi
    # Xray config: a missing file counts as free; a present one must
    # parse and explicitly show the port free.
    if [[ -f /usr/local/etc/xray/config.json ]]; then
        jsonc_strip_comments /usr/local/etc/xray/config.json 2>/dev/null | jq -e . >/dev/null 2>&1 || return 0
        jsonc_strip_comments /usr/local/etc/xray/config.json 2>/dev/null | jq -e --argjson p "$port" '
            def covers($p): ((if type == "object" then .port else null end) as $v | if ($v|type)=="number" then $v==$p elif ($v|type)=="string" then ((($v|gsub(" ";"")) as $s | if ($s|test("^[0-9]+$")) then ($s|tonumber)==$p elif ($s|test("^[0-9]+-[0-9]+$")) then (($s|split("-")|map(tonumber)) as [$a,$b] | if $a>$b then true else ($a<=$p and $p<=$b) end) elif ($s|test("^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$")) then (([$s|split(",")[] | ((split("-")|map(tonumber)) as $r | if ($r|length)==1 then $r[0]==$p elif $r[0]>$r[1] then true else ($r[0]<=$p and $p<=$r[1]) end)] | index(true) != null)) else true end)) else true end);
            if type != "object" then false
            elif (.inbounds | type) == "array" then
                ([.inbounds[] | select(covers($p))] | length) == 0
            elif (.inbounds | type) == "null" then true
            else false end' >/dev/null 2>&1 || return 0
    fi
    # Hysteria returns 1 only when non-coverage is established; 0
    # (covered or unknown) keeps the rules.
    if _hysteria_listens_on_port "$port"; then return 0; fi
    remove_abox_native_firewall_rule "$port" tcp 2>/dev/null || true
    remove_abox_native_firewall_rule "$port" udp 2>/dev/null || true
    save_firewall_rules 2>/dev/null || true
    return 0
}

deploy_singbox_socks5_landing() {
    local port user pass proto cfg='/etc/sing-box/config.json'
    local tag="${ABOX_DEPLOY_TAG:-socks5-landing}" tmp_json
    # SX-TMP: $tmp_json holds the cleartext SOCKS5 password and
    # $cfg_bak a copy of the live config (all credentials); die()
    # exits the process, so only an EXIT trap cleans them on the
    # type-gate die path (same chained idiom as
    # deploy_socks5_landing). Restored on the success path below,
    # once both files are removed explicitly.
    local _sb_socks5_prev_trap_exit='' _sb_socks5_exit_trap_cmd='' _sb_socks5_old_cmd=''
    _sb_socks5_prev_trap_exit=$(trap -p EXIT || true)
    _sb_socks5_exit_trap_cmd='[[ -n "${tmp_json:-}" ]] && rm -f -- "$tmp_json" 2>/dev/null; [[ -n "${cfg_bak:-}" ]] && rm -f -- "$cfg_bak" 2>/dev/null; [[ -n "${tmp_cfg:-}" ]] && rm -f -- "$tmp_cfg" 2>/dev/null; [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null; true'
    if [[ -n "$_sb_socks5_prev_trap_exit" ]]; then
        _sb_socks5_old_cmd="${_sb_socks5_prev_trap_exit#trap -- }"
        _sb_socks5_old_cmd="${_sb_socks5_old_cmd% EXIT}"
        _sb_socks5_exit_trap_cmd="$_sb_socks5_exit_trap_cmd; eval $_sb_socks5_old_cmd"
    fi
    trap "$_sb_socks5_exit_trap_cmd" EXIT
    clear; msg "${BOLD}${GREEN}$(tr_msg socks5_sb_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check

    port=$(prompt_validated "$(tr_msg socks5_port_prompt)" port '1080' both) || die 'SOCKS5 port input failed.'
    IFS= read -r -p "$(tr_msg socks5_user_prompt)" user || die "$(tr_msg pi_input_closed)"
    user="${user:-main}"
    IFS= read -r -s -p "$(tr_msg socks5_pass_prompt)" pass || die "$(tr_msg pi_input_closed)"
    echo
    if [[ -z "$pass" ]]; then
        pass=$(rand_alnum 16) || die 'SOCKS5 password generation failed.'
        [[ -n "$pass" ]] || die 'SOCKS5 password generation failed.'
    fi
    # R7C8-03: SOCKS5 (RFC 1929) username/password lengths are
    # single-byte (max 255); longer credentials deploy but can
    # never authenticate. Byte count, not character count.
    local _socks5_user_len _socks5_pass_len
    _socks5_user_len=$(printf '%s' "$user" | wc -c)
    _socks5_pass_len=$(printf '%s' "$pass" | wc -c)
    if (( _socks5_user_len > 255 || _socks5_pass_len > 255 )); then
        die 'SOCKS5 username/password must be at most 255 bytes (RFC 1929).'
    fi
    local _proto_choice=''
    read -r -p "$(tr_msg socks5_proto_prompt)" _proto_choice || die "$(tr_msg pi_input_closed)"
    _proto_choice=$(normalize_fa_ar_digits "$_proto_choice")
    case "$_proto_choice" in
        1|'') proto='mixed' ;;
        2) proto='socks' ;;
        *) die "$(tr_msg invalid_input): $_proto_choice" ;;
    esac
    # R8C8-02: mixed emits an http:// link; HTTP Basic splits on
    # the first ':', so a colon in the username misaligns
    # user/password (URI percent-encoding does not change Basic
    # split semantics). SOCKS5 alone is length-prefixed and fine.
    if [[ "$proto" == 'mixed' && "$user" == *:* ]]; then
        die 'Mixed (HTTP) username must not contain ":"; pick a username without a colon.'
    fi

    # Minimal sing-box install when the binary is missing.
    # S1-Low-B (final-round follow-up): arm the same [fetch] segment
    # guard as the main-stack deploys (B-C2), so a hung core download
    # here is bounded by the 300s budget and logged the same way.
    abox_fetch_guard_start "sing-box socks5-landing"
    if [[ ! -x /usr/local/bin/sing-box ]]; then
        singbox_vendor_takeover_gate || die 'sing-box vendor takeover declined or backup failed.'
        local sb_tmp sb_tar sb_ext SB_PATH
        get_architecture
        sb_tmp=$(abox_mktemp_exec_dir A-Box-singbox-socks5) || die "$(tr_msg dp_sb_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$sb_tmp"
        sb_tar="$sb_tmp/singbox_core.tar.gz"
        sb_ext="$sb_tmp/extract"
        mkdir -p "$sb_ext" || die "$(tr_msg dp_sb_extdir)"
        clear_core_release_resolution SagerNet/sing-box
        fetch_github_release SagerNet/sing-box singbox_core.tar.gz "$sb_tar"
        SB_PATH="$sb_ext/sing-box"
        extract_tar_regular_basename_safely "$sb_tar" sing-box "$SB_PATH" || die "$(tr_msg dp_sb_extract)"
        [[ -f "$SB_PATH" && ! -L "$SB_PATH" ]] || die "$(tr_msg dp_sb_bin)"
        chmod 755 "$SB_PATH" || die 'sing-box staged binary chmod failed.'
        "$SB_PATH" version >/dev/null 2>&1 || die 'sing-box staged binary execution check failed.'
        install_binary_atomically "$SB_PATH" /usr/local/bin/sing-box || die 'sing-box binary atomic install failed.'
        /usr/local/bin/sing-box version >/dev/null 2>&1 || die "$(tr_msg dp_sb_exec)"
        prepare_abox_runtime_config_dir sing-box /etc/sing-box || die 'sing-box config directory preparation failed.'
        rm -rf -- "$sb_tmp"
        ABOX_DEPLOY_TX_TMP=''
        # Seed a minimal config shell; the socks/mixed inbound is appended below.
        # U31: install the seed only when no usable config exists; an
        # existing valid config is kept and merged in place below.
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
            install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        fi
        rm -f "$tmp_json"
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            write_file_atomically_from_stdin /etc/systemd/system/sing-box.service 644 <<'EOF_SVC' || die "$(tr_msg dp_sb_unit)"
# Managed by A-Box
[Unit]
Description=A-Box Sing-Box Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=abox-singbox
Group=abox-singbox
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
        else
            path_parent_chain_safe /etc/conf.d/sing-box || die "$(tr_msg dp_orc_parent)"
            mkdir -p /etc/conf.d || die "$(tr_msg dp_orc_dir)"
            write_file_atomically_from_stdin /etc/conf.d/sing-box 644 <<'EOF_SB_CONFD' || die "$(tr_msg dp_sb_confd)"
rc_ulimit="-n 1048576"
EOF_SB_CONFD
            write_file_atomically_from_stdin /etc/init.d/sing-box 755 <<'EOF_SVC' || die "$(tr_msg dp_sb_initd)"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Sing-Box Service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background="yes"
command_user="abox-singbox:abox-singbox"
capabilities="^cap_net_bind_service"
umask=077
pidfile="/run/sing-box.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
            chmod +x /etc/init.d/sing-box || die "$(tr_msg dp_sb_chmod)"
        fi
        prepare_abox_runtime_permissions sing-box || die "$(tr_msg dp_sb_runtime)"
    fi
    abox_fetch_guard_stop
    # R7-13: a pre-existing binary does not imply a service unit exists
    # (e.g. the R4C8-04 seed branch never writes one); ensure it here,
    # before the config merge and restart.
    ensure_singbox_service_unit || die "$(tr_msg dp_sb_unit)"

    # Build the socks/mixed inbound object.
    local listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    tmp_json=$(mktemp /tmp/A-Box-singbox-socks5-inbound.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jq -n --argjson port "$port" --arg proto "$proto" --arg user "$user" --rawfile pass <(printf '%s' "$pass") --arg tag "$tag" --arg listen_addr "$listen_addr" \
        '{type:$proto,tag:$tag,listen:$listen_addr,listen_port:$port,
          users:[{username:$user,password:$pass}]}' \
        > "$tmp_json" || die "$(tr_msg dp_socks5_json)"

    # Replace in place if the tag exists; otherwise append. No API: restart after check.
    # Capture the replaced port now: after the merge it is gone.
    local tmp_cfg old_port='' cfg_bak=''
    # M-6 rescan: the live config may legally carry // or /* */
    # comments, which bare jq rejects. Strip once here; the
    # old_port read, the uniqueness gate and the merge below all
    # read the stripped copy. Write paths still target $cfg.
    local _cfg_stripped=''
    _cfg_stripped=$(mktemp /tmp/A-Box-cfg-stripped.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        old_port=$(jq -r --arg t "$tag" 'first(.inbounds[]? | select(.tag==$t)) | (.listen_port // empty)' "$_cfg_stripped" 2>/dev/null || true)
    fi
    # S-X (R30-M02 same-shape): same guard as ShadowTLS (2dh): an
    # independent inbound that merely shares $tag must not be
    # silently replaced by the merge below; only a single genuine
    # SOCKS5 inbound (type socks or mixed) proceeds. SX-F1: the
    # gate is a uniqueness gate, not an existence check -- a
    # duplicated tag (two inbounds sharing $tag, whatever their
    # types) refuses, because the merge below deletes the whole
    # tag group and would silently drop the alien inbound.
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e --arg t "$tag" '.inbounds[]? | select(.tag==$t)' "$_cfg_stripped" >/dev/null 2>&1; then
        if jq -e --arg t "$tag" '[.inbounds[]? | select(.tag==$t)] as $same | (($same | length) == 1 and ($same[0].type == "socks" or $same[0].type == "mixed"))' "$_cfg_stripped" >/dev/null 2>&1; then
            msg "${YELLOW}$(tr_msg socks5_exists)${NC}"
        else
            die "Tag '$tag' is already used by an independent inbound (not a SOCKS5 inbound) or appears more than once; refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
    fi
    # R4C8-04: the seed above only runs when the binary was
    # missing. If the binary exists but the config is missing /
    # empty / a symlink, seed a minimal config here instead of
    # letting the unconditional jq merge below abort on a
    # missing file. An existing non-empty config is never
    # overwritten, even if jq rejects it (see R5C8-02).
    if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
        local _seed2_json
        _seed2_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$_seed2_json" \
            || { rm -f "$_seed2_json"; die "$(tr_msg dp_sb_seed)"; }
        install_file_atomically "$_seed2_json" "$cfg" 600 || { rm -f "$_seed2_json"; die "$(tr_msg dp_sb_cfg)"; }
        rm -f "$_seed2_json"
    fi
    # M-6 rescan: re-strip here -- the seed block above may just
    # have installed a fresh $cfg, which the stripped copy made
    # before the gate does not reflect. The merge below must read
    # the live file as it is now.
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    tmp_cfg=$(mktemp /tmp/A-Box-singbox-cfg.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    if ! jq --arg t "$tag" --slurpfile nb "$tmp_json" \
            '.inbounds = (.inbounds // [])
             | (.inbounds | map(select(.tag==$t))) as $old
             | .inbounds |= (
                 map(select(.tag!=$t))
                 + [
                     $nb[] as $new
                     | (
                         ($old | map(select(.tag==$new.tag)) | first) as $ex
                         | if ($ex and ($ex.users | type == "array") and ($ex.users | length) > 1
                                and ($new.users | type == "array") and ($new.users | length) > 0) then
                               $new | .users = ([$new.users[0]] + $ex.users[1:])
                           else $new
                           end
                       )
                   ]
               )' \
            "$_cfg_stripped" > "$tmp_cfg" 2>/dev/null; then
        rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_socks5_update)"
    fi
    jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_json)"; }
    singbox_apply_loopback_guard "$tmp_cfg" || { rm -f "$tmp_cfg" "$tmp_json"; die 'sing-box loopback guard enforcement failed; refusing to install the unguarded config.'; }
    # D1 (gate extension): same merged-config port-collision gate as the
    # Trojan deploys (see check_merged_inbounds_no_port_conflict); runs
    # before `sing-box check`, which cannot be relied on to catch a
    # duplicate listen address/port.
    if ! check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box; then rm -f "$tmp_cfg" "$tmp_json"; die 'Refusing to install a config with two inbounds on the same address/port (see above); choose a different SOCKS5 port and run the deploy again.'; fi
    /usr/local/bin/sing-box check -c "$tmp_cfg" >/dev/null 2>&1 \
        || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_check)"; }
    cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak"; die 'Config backup failed; refusing to replace the live config without a backup.'; }
    install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_cfg)"; }
    rm -f "$tmp_cfg" "$tmp_json"
    prepare_abox_runtime_permissions sing-box || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tr_msg dp_sb_runtime)"; }
    restart_service_soft sing-box || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tr_msg dp_sb_restart)"; }

    # Firewall: TCP + UDP.
    ( allowPort "$port" tcp ) || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tprintf dp_fw_allow "${port}/tcp")"; }
    ( allowPort "$port" udp ) || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; _recycle_port_rules_if_unused "$port" "$cfg" 2>/dev/null || true; die "$(tprintf dp_fw_allow "${port}/udp")"; }
    save_firewall_rules || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; _recycle_port_rules_if_unused "$port" "$cfg" 2>/dev/null || true; die "$(tr_msg pi_fw_persist_fail)"; }
    ensure_service_running_soft sing-box || die "$(tr_msg dp_sb_restart)"
    # C04: recycle the replaced port's rules only after ensure
    # succeeds -- an ensure failure (config rollback on the xray
    # path) must keep the old port's rules. Shared ports survive;
    # helper fails closed.
    if [[ "$old_port" =~ ^[0-9]+$ && "$old_port" != "$port" ]]; then
        _recycle_port_rules_if_unused "$old_port" "$cfg" 2>/dev/null || true
    fi
    rm -f -- "$cfg_bak"
    [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null
    trap - EXIT
    restore_saved_trap EXIT "$_sb_socks5_prev_trap_exit"
    set_desired_state RUNNING || die "$(tr_msg dp_desired_sb)"
    # Record the SOCKS5 port in .env, same as the Xray standalone
    # deployer (trojan precedent, both cores); best-effort, the
    # deploy already committed.
    env_set_socks_port "$port" singbox || msg "${YELLOW}[!] $(tprintf socks_env_port_fail "$port")${NC}"

    local pub_ip
    pub_ip=$(read_cached_public_ip 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip=$(get_public_ip_fresh 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip='<server-ip>'
    msg "${GREEN}$(tr_msg socks5_done)${NC}"
    if [[ "$proto" == "mixed" ]]; then
        # mixed:// is a sing-box inbound type, not a client-importable
        # URI scheme: share one link per protocol the port serves.
        # The .link file holds both URIs (the panel shows each with
        # its own QR); the stem is unchanged so removal still finds it.
        msg "socks5://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}"
        msg "http://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}"
    else
        msg "socks5://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}"
    fi
    if [[ "$proto" == "mixed" ]]; then
        generate_qr "socks5://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}"
        generate_qr "http://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}"
        register_standalone_link "${ABOX_DEPLOY_STEM:-socks5-sb}" "$(tprintf sl_node_port 'Mixed (sing-box)' "$port")" "socks5://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}" "http://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}"
    else
        generate_qr "socks5://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}"
        register_standalone_link "${ABOX_DEPLOY_STEM:-socks5-sb}" "$(tprintf sl_node_port 'SOCKS5 (sing-box)' "$port")" "socks5://$(urlencode "$user"):$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}"
    fi
    ( setup_active_defense ) || msg "${YELLOW}[!] $(tr_msg defense_mount_fail)${NC}"
    # O6 (final round): adopt this standalone node into users.d
    # before the snapshot + subscription refresh below (same
    # D1/S2-NEW-03 pattern as the combo deployers): the export
    # reads registries only, so without this the new node never
    # reached uri-list.txt until a multi-user menu visit + E.
    users_reg_ensure sing-box "$tag" >/dev/null 2>&1 || true
    auto_backup_silent "post-deployment snapshot: socks5 (sing-box)" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    # S2-NEW-03: refresh the subscription export so the deployed node
    # set is what subscribers see; without this the files keep serving
    # dead links until menu E. Best-effort (see helper): the deploy
    # already committed, so an export failure warns but must not fail it.
    refresh_subscription_after_deploy || true
}

# Standalone Trojan-Reality via Xray-core (toolbox entry).
# Reuses A-Box Reality key/SNI flow: xray x25519 + sni_auto_select_default.
# Tag: trojan-landing. Hot-push via API when available, restart fallback.
# SYD-B E10: ensure the xray service unit exists and is A-Box-
# managed. A unit that exists with the marker is left alone; a
# missing unit is written (systemd reloads only on write;
# OpenRC writes confd + initd and chmods); a foreign unit is
# never overwritten (return 1).
ensure_xray_service_unit() {
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        if [[ -f /etc/systemd/system/xray.service && ! -L /etc/systemd/system/xray.service ]]; then
            grep -Fxq '# Managed by A-Box' /etc/systemd/system/xray.service && return 0 || return 1
        fi
    else
        if [[ -f /etc/init.d/xray && ! -L /etc/init.d/xray ]]; then
            grep -Fxq '# Managed by A-Box' /etc/init.d/xray && return 0 || return 1
        fi
    fi
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        # Do not shadow a foreign runtime/vendor unit with an /etc unit.
        local vendor_unit
        for vendor_unit in \
            /run/systemd/system/xray.service \
            /usr/local/lib/systemd/system/xray.service \
            /usr/lib/systemd/system/xray.service \
            /lib/systemd/system/xray.service; do
            [[ -e "$vendor_unit" || -L "$vendor_unit" ]] || continue
            if [[ -f "$vendor_unit" && ! -L "$vendor_unit" ]] &&
                grep -Fxq '# Managed by A-Box' "$vendor_unit" 2>/dev/null; then
                continue
            fi
            printf 'Refusing to shadow foreign service unit %s; resolve the conflict explicitly before retrying.\n' \
                "$vendor_unit" >&2
            return 1
        done
        write_file_atomically_from_stdin /etc/systemd/system/xray.service 644 <<'EOF_SVC' || return 1
# Managed by A-Box
[Unit]
Description=A-Box Xray Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=abox-xray
Group=abox-xray
UMask=0077
Environment="XRAY_LOCATION_ASSET=/usr/local/share/xray"
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
        # R29b-M4: if the reload fails, remove the unit this call just
        # wrote. Otherwise the file (with the marker) survives and the
        # next call takes the early return 0 above without ever
        # retrying the reload -- while systemd may still cache the old
        # unit. The write only happens when the file was absent, so
        # removing it restores the pre-call state.
        systemctl daemon-reload >/dev/null 2>&1 || { rm -f -- /etc/systemd/system/xray.service; return 1; }
    else
        path_parent_chain_safe /etc/conf.d/xray || return 1
        mkdir -p /etc/conf.d || return 1
        write_file_atomically_from_stdin /etc/conf.d/xray 644 <<'EOF_XRAY_CONFD' || return 1
export XRAY_LOCATION_ASSET="/usr/local/share/xray"
EOF_XRAY_CONFD
        write_file_atomically_from_stdin /etc/init.d/xray 755 <<'EOF_SVC' || return 1
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Xray Service"
command="/usr/local/bin/xray"
command_args="run -config /usr/local/etc/xray/config.json"
command_background="yes"
command_user="abox-xray:abox-xray"
capabilities="^cap_net_bind_service"
umask=077
pidfile="/run/xray.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
        chmod +x /etc/init.d/xray || return 1
    fi
    # M41-NEW-02: the config seed may not exist yet when a minimal
    # landing install calls ensure before seeding (deploy_socks5_landing
    # calls ensure before the seed); a missing config must not fail
    # unit creation. Skip the permission prep in that case — the caller
    # re-runs the full prep after seeding (S-SOCKS5-01). When the config
    # exists, prep still runs here, as before.
    if [[ -e /usr/local/etc/xray/config.json ]]; then
        prepare_abox_runtime_permissions xray || return 1
    fi
    return 0
}

# D1 (fix-226-d1): merged-config port-collision gate for the Trojan
# standalone deploys. Prompt validation only sees live listeners
# (port_is_free via ss), so when the service is stopped it accepts a
# port the live config already serves; the tag-only merge then writes
# two inbounds on the same address/port, `xray run -test` does not
# bind and passes, and the restart serves both (traffic is split
# between them). Check the merged file before any write: two
# inbounds collide when their listen addresses overlap, their L4
# transport matches, and their ports are equal. TCP and UDP are
# independent port spaces (TCP/443 + UDP/443 is fine). Listen overlap
# follows real bind semantics (socket probe, Linux, no SO_REUSEPORT):
# 0.0.0.0 covers every IPv4 address (including 127.0.0.1), :: is a
# dual-stack wildcard (v6only=0) covering IPv4 and IPv6 alike, and
# two distinct specific addresses do not overlap. A missing listen
# defaults to the core wildcard (xray 0.0.0.0, sing-box ::).
# Ports are normalized before comparison (Q2-1): a JSON number, a
# numeric string ("443"), a range ("440-445", at most 1024 ports), a
# comma list ("443,8443"), or "env:VAR" resolved from the exported
# environment (jq 1.5 has no env/$ENV builtins, so names are
# collected with jq and looked up in bash; unexported/unset names
# and newline values resolve to empty and are refused). An
# unresolvable env var, an out-of-range number/range, or an
# unparsable string is a fail-closed refusal naming the value, never
# a silent skip. Addresses are normalized before comparison (Q2-2):
# IPv6 is expanded to eight lowercase groups (::1 equals
# 0:0:0:0:0:0:0:1), any spelling of ::ffff:a.b.c.d maps to plain
# a.b.c.d, IPv4 leading zeros are stripped, and a %zone is kept
# verbatim (case-sensitive). Q2-3: :: stays a dual-stack wildcard
# (fail-closed) unless the inbound sets streamSettings.sockopt.v6only
# true -- the flag is config-visible for xray, and a v6only :: binds
# IPv6 only, so it does not overlap an IPv4 address. (Go forces
# IPV6_V6ONLY=0 for wildcard binds when the flag is absent; see
# wildcard_listen_address.)
# Transports follow the #226 matrix probe, with explicit network
# fields winning (Q2-4/Q2-5/Q2-6/Q2-7): xray dokodemo-door workers
# come from settings.network (default tcp) and each worker is mapped
# through the stream transport (kcp/quic ride udp, domainsocket opens
# no IP socket), xray shadowsocks follows settings.network when set
# (default tcp+udp, workers are transports directly), other xray
# inbounds map their implicit TCP worker through the stream;
# sing-box direct with an empty network serves tcp+udp,
# hysteria2/tuic ride udp, shadowsocks tcp+udp, an explicit .network
# (string or list) wins, everything else tcp.
# Inbounds without a port are skipped (nothing to judge; run -test /
# sing-box check remains the backstop for those). Rows are streamed
# as NUL-separated fields into a temp file (Q2-8): no delimiter a
# JSON string can hold -- |, tab, newline, U+001F -- can shift the
# fields, and empty tags still participate. On a collision the gate
# records the pair in _ABOX_GATE_CONFLICT_DESC (Q2-9) so the caller
# can name the real conflicting inbounds instead of blaming the
# Trojan port.
_abox_addr_norm() {
    # Print the canonical form of a listen address (Q2-2): IPv4 as
    # four decimal octets without leading zeros; IPv6 as eight
    # lowercase hex groups without leading zeros, so ::1 equals
    # 0:0:0:0:0:0:0:1; any spelling of an IPv4-mapped address
    # (::ffff:127.0.0.1, ::ffff:7f00:1, 0:0:0:0:0:ffff:127.0.0.1)
    # maps to plain 127.0.0.1; a scoped address keeps its zone
    # (fe80::1%eth0), with the zone case preserved -- %ETH0 and
    # %eth0 can be different interfaces. Unparseable input passes
    # through unchanged, so it can only ever equal itself.
    local a="${1:-}" _orig="${1:-}" _zone='' _lo _v4 _pre _hi _lo2 _n _i _g _gv _out
    local -a _groups _head_groups _tail_groups _norm_groups
    # Split off a %zone first: the zone is case-sensitive and is
    # never part of the address comparison.
    if [[ "$a" == *%* && -n "${a%%\%*}" ]]; then
        _zone="%${a#*%}"
        a="${a%%\%*}"
    fi
    _lo=$(printf '%s' "$a" | tr '[:upper:]' '[:lower:]')
    a="$_lo"
    [[ "$a" == localhost ]] && { printf '127.0.0.1%s' "$_zone"; return 0; }
    if [[ "$a" == *:* ]]; then
        # A second :: makes the address malformed: never collapse it
        # onto a valid address (2001::abcd::1 is not 2001::1).
        [[ "$a" == *::*::* ]] && { printf '%s' "$_orig"; return 0; }
        # Dotted-quad tail: fold the quad into two hex groups and
        # continue as a plain IPv6 address; the mapped check below
        # catches every spelling uniformly.
        if [[ "$a" == *.* ]]; then
            _v4="${a##*:}"
            _pre="${a%:*}"
            if [[ "$_v4" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
                if (( 10#${BASH_REMATCH[1]} <= 255 && 10#${BASH_REMATCH[2]} <= 255 && 10#${BASH_REMATCH[3]} <= 255 && 10#${BASH_REMATCH[4]} <= 255 )); then
                    _hi=$(printf '%x' "$(( 10#${BASH_REMATCH[1]} * 256 + 10#${BASH_REMATCH[2]} ))")
                    _lo2=$(printf '%x' "$(( 10#${BASH_REMATCH[3]} * 256 + 10#${BASH_REMATCH[4]} ))")
                    a="$_pre:$_hi:$_lo2"
                fi
            fi
        fi
        # Expand :: and normalize each group.
        if [[ "$a" == *::* ]]; then
            _head_groups=()
            _tail_groups=()
            [[ -n "${a%%::*}" ]] && IFS=':' read -r -a _head_groups <<< "${a%%::*}" || true
            [[ -n "${a##*::}" ]] && IFS=':' read -r -a _tail_groups <<< "${a##*::}" || true
            _n=$(( ${#_head_groups[@]} + ${#_tail_groups[@]} ))
            (( _n > 7 )) && { printf '%s' "$_orig"; return 0; }
            _groups=()
            for _g in "${_head_groups[@]}"; do _groups+=("$_g"); done
            for (( _i = _n; _i < 8; _i++ )); do _groups+=("0"); done
            for _g in "${_tail_groups[@]}"; do _groups+=("$_g"); done
        else
            IFS=':' read -r -a _groups <<< "$a" || true
            (( ${#_groups[@]} == 8 )) || { printf '%s' "$_orig"; return 0; }
        fi
        _norm_groups=()
        for _g in "${_groups[@]}"; do
            [[ "$_g" =~ ^[0-9a-f]{1,4}$ ]] || { printf '%s' "$_orig"; return 0; }
            _gv=$(printf '%x' "$((16#$_g))")
            _norm_groups+=("$_gv")
        done
        # IPv4-mapped: 0:0:0:0:0:ffff:<hi>:<lo> is the IPv4 address
        # (hi>>8).(hi&255).(lo>>8).(lo&255) -- every spelling of the
        # mapped form lands here, dotted or hex, compressed or not.
        if (( 16#${_norm_groups[0]} == 0 && 16#${_norm_groups[1]} == 0 && 16#${_norm_groups[2]} == 0 && 16#${_norm_groups[3]} == 0 && 16#${_norm_groups[4]} == 0 && 16#${_norm_groups[5]} == 65535 )); then
            printf '%d.%d.%d.%d%s' "$(( (16#${_norm_groups[6]} >> 8) & 255 ))" "$(( 16#${_norm_groups[6]} & 255 ))" "$(( (16#${_norm_groups[7]} >> 8) & 255 ))" "$(( 16#${_norm_groups[7]} & 255 ))" "$_zone"
            return 0
        fi
        _out=''
        for _gv in "${_norm_groups[@]}"; do
            _out="${_out:+$_out:}$_gv"
        done
        printf '%s%s' "$_out" "$_zone"
        return 0
    fi
    # Plain IPv4: strip leading zeros per octet.
    if [[ "$a" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        if (( 10#${BASH_REMATCH[1]} <= 255 && 10#${BASH_REMATCH[2]} <= 255 && 10#${BASH_REMATCH[3]} <= 255 && 10#${BASH_REMATCH[4]} <= 255 )); then
            printf '%d.%d.%d.%d%s' "$((10#${BASH_REMATCH[1]}))" "$((10#${BASH_REMATCH[2]}))" "$((10#${BASH_REMATCH[3]}))" "$((10#${BASH_REMATCH[4]}))" "$_zone"
            return 0
        fi
    fi
    printf '%s' "$_orig"
}

_abox_listen_overlaps() {
    # $3/$4: v6only flags (0/1) for $1/$2 -- xray
    # streamSettings.sockopt.v6only. A v6only :: binds IPv6 only, so
    # it does not overlap an IPv4 address (Q2-3, real fix: the flag
    # is config-visible for xray).
    local a="${1:-}" b="${2:-}" _a6="${3:-0}" _b6="${4:-0}" _other
    a=$(_abox_addr_norm "$a")
    b=$(_abox_addr_norm "$b")
    [[ "$a" == "$b" ]] && return 0
    # :: (normalized to all-zero groups) is a dual-stack wildcard:
    # overlaps every address -- unless the wildcard side is v6only
    # and the other side is IPv4.
    if [[ "$a" == '0:0:0:0:0:0:0:0' || "$b" == '0:0:0:0:0:0:0:0' ]]; then
        if [[ "$a" == '0:0:0:0:0:0:0:0' && "$_a6" == 1 ]]; then
            case "$b" in *:* ) return 0 ;; * ) return 1 ;; esac
        fi
        if [[ "$b" == '0:0:0:0:0:0:0:0' && "$_b6" == 1 ]]; then
            case "$a" in *:* ) return 0 ;; * ) return 1 ;; esac
        fi
        return 0
    fi
    # 0.0.0.0 is the IPv4 wildcard: overlaps any IPv4 address only.
    if [[ "$a" == '0.0.0.0' || "$b" == '0.0.0.0' ]]; then
        _other="$a"
        [[ "$a" == '0.0.0.0' ]] && _other="$b"
        case "$_other" in
            *:* ) return 1 ;;
            * ) return 0 ;;
        esac
    fi
    return 1
}
check_merged_inbounds_no_port_conflict() {
    local cfg="${1:-}" core="${2:-xray}"
    local -a _seen_tag=() _seen_listen=() _seen_net=() _seen_port=() _seen_v6=()
    local -A _seen_idx=()
    local _nseen=0 _i _tag _listen _net _port _v6 _key _rows_file
    local _env_json='{}' _ev _eval _decl
    # Reset on every call so a caller never reads a stale pair (Q2-9).
    _ABOX_GATE_CONFLICT_DESC=''
    case "$core" in
        xray|sing-box) ;;
        *) printf 'check_merged_inbounds_no_port_conflict: unknown core %s\n' "$core" >&2; return 1 ;;
    esac
    [[ -f "$cfg" && ! -L "$cfg" ]] || { printf 'check_merged_inbounds_no_port_conflict: unreadable config %s\n' "$cfg" >&2; return 1; }
    # Resolve "env:VAR" port references from the EXPORTED environment
    # only. A name that is unset, unexported, or whose value holds a
    # newline maps to "" and is reported as unresolvable by the jq
    # side (fail-closed, Q2-1).
    # AP-01 (M-6): $cfg is a live JSONC config -- strip comments before
    # every jq read in this function, or a commented config fails to
    # parse (under the global pipefail the strip failure fails closed).
    _env_json=$( (while IFS= read -r _ev; do
        [[ -n "$_ev" ]] || continue
        _eval=''
        if _decl=$(declare -p "$_ev" 2>/dev/null) && [[ "$_decl" == declare\ -x* ]]; then
            _eval="${!_ev}"
        fi
        [[ "$_eval" == *$'\n'* ]] && _eval=''
        printf '%s=%s\n' "$_ev" "$_eval"
    done < <(jsonc_strip_comments "$cfg" 2>/dev/null | jq -r '.inbounds[]? | ((.port // .listen_port // empty) | strings | split(",")[] | gsub("^ +| +$"; "") | select(startswith("env:")) | .[4:] | select(test("^[A-Za-z_][A-Za-z0-9_]*$")))' 2>/dev/null | sort -u) | jq -R -s -c 'split("\n") | map(select(length > 0) | split("=") | {(.[0]): (.[1:] | join("="))}) | add // {}') 2>/dev/null ) || _env_json='{}'
    [[ -n "$_env_json" ]] || _env_json='{}'
    # The temp file holds tag names only (no secrets) and is removed
    # on every exit path below.
    _rows_file=$(mktemp "${TMPDIR:-/tmp}/abox-gate-rows.XXXXXX") || { printf 'check_merged_inbounds_no_port_conflict: cannot create temp file\n' >&2; return 1; }
    if [[ "$core" == xray ]]; then
        jsonc_strip_comments "$cfg" 2>/dev/null | jq -rj --argjson _envmap "$_env_json" '
            def _abox_port_atom:
              # One comma-free port item (string, env already
              # resolved): a port number 1-65535, or a
              # PORT_INVALID:<raw> sentinel the bash side turns into
              # a fail-closed refusal.
              if test("^[0-9]+$") then (tonumber | if . >= 1 and . <= 65535 then . else "PORT_INVALID:\(.)" end)
              elif test("^[0-9]+-[0-9]+$") then
                (split("-") | map(tonumber)) as [$lo, $hi]
                | if $lo < 1 or $hi > 65535 or $lo > $hi or ($hi - $lo) >= 1024
                  then "PORT_INVALID:\(.)" else range($lo; $hi + 1) end
              else "PORT_INVALID:\(.)" end;
            def _abox_port_item:
              # One trimmed comma item: an "env:VAR" reference is
              # resolved from the $_envmap map the bash side built
              # (exported variables only); an unresolvable name is
              # an ENV_UNRESOLVED:<VAR> sentinel, a malformed name
              # is PORT_INVALID, and a resolved value is parsed as
              # a plain port item (a number or a range).
              if startswith("env:") then
                (.[4:]) as $name
                | if ($name | test("^[A-Za-z_][A-Za-z0-9_]*$")) and ($_envmap[$name] // "") != ""
                  then ($_envmap[$name] | gsub("^ +| +$"; "") | _abox_port_atom)
                  elif ($name | test("^[A-Za-z_][A-Za-z0-9_]*$")) then "ENV_UNRESOLVED:\($name)"
                  else "PORT_INVALID:\(.)" end
              else _abox_port_atom end;
            def _abox_port_string:
              split(",")[] | gsub("^ +| +$"; "") | _abox_port_item;
            def _abox_port_expand:
              # A port value of any JSON type: numbers, or a sentinel
              # (PORT_INVALID:<raw> / ENV_UNRESOLVED:<VAR>). A
              # present-but-wrong-typed port (array, object, boolean)
              # is invalid; null counts as absent. defs are ordered
              # callee-first: jq cannot forward-reference.
              if type == "number" then (if . == floor and . >= 1 and . <= 65535 then . else "PORT_INVALID:\(.)" end)
              elif type == "string" then _abox_port_string
              elif type == "null" then empty
              else "PORT_INVALID:\(.)" end;
            def _abox_netlist($dflt):
              # A network value: a string ("tcp"/"udp"/"tcp,udp") or
              # a list (["tcp","udp"]) -- Xray NetworkList and
              # sing-box NetworkList both accept either form. The
              # matching transport list, or $dflt when absent/empty/
              # garbage.
              (if type == "array" then map(if type == "string" then gsub("^ +| +$"; "") else "" end)
               elif type == "string" then (split(",") | map(gsub("^ +| +$"; "")))
               else [] end) as $ns
              | if ($ns | index("udp")) and ($ns | index("tcp")) then ["tcp", "udp"]
                elif ($ns | index("udp")) then ["udp"]
                elif ($ns | index("tcp")) then ["tcp"]
                else $dflt end;
            def _abox_stream:
              # The socket transport a TCP worker opens (xray
              # streamSettings): kcp/quic ride UDP, domainsocket
              # opens no IP socket at all, anything else is TCP.
              if (.streamSettings.network? // "tcp") == "kcp" or (.streamSettings.network? // "tcp") == "quic" then "udp"
              elif (.streamSettings.network? // "tcp") == "domainsocket" then "none"
              else "tcp" end;
            def _abox_xray_nets:
              # Workers first (settings.network, string or list),
              # then map each worker to its socket transport: a UDP
              # worker opens UDP; a TCP worker opens whatever
              # streamSettings says. Shadowsocks workers are
              # transports directly (its streamSettings do not select
              # the listener transport); other protocols have a
              # single implicit TCP worker mapped through the stream.
              if .protocol == "dokodemo-door" then
                (.settings.network? // "tcp" | _abox_netlist(["tcp"])) as $workers
                | _abox_stream as $stream
                | ([$workers[] | if . == "udp" then "udp" elif $stream == "udp" then "udp" elif $stream == "none" then empty else "tcp" end] | unique)
              elif .protocol == "shadowsocks" then
                (.settings.network? // "tcp,udp" | _abox_netlist(["tcp", "udp"]))
              elif (.streamSettings.network? // "tcp") == "kcp" or (.streamSettings.network? // "tcp") == "quic" then ["udp"]
              elif (.streamSettings.network? // "tcp") == "domainsocket" then []
              else ["tcp"] end;
            .inbounds[]?
            | (.tag // "?") as $tag
            | ((.listen // "") | if . == "" then "0.0.0.0" else . end) as $listen
            | (if has("port") then .port else empty end) as $port
            | ($port | _abox_port_expand) as $p
            | (if ($p | type) == "string" then ["__invalid__"] else _abox_xray_nets end)[] as $net
            | ((.streamSettings.sockopt.v6only? // false) == true | if . then 1 else 0 end) as $v6
            | "\($tag)\u0000\($listen)\u0000\($net)\u0000\($p)\u0000\($v6)\u0000"' > "$_rows_file" 2>/dev/null || { rm -f -- "$_rows_file"; printf 'check_merged_inbounds_no_port_conflict: cannot parse %s\n' "$cfg" >&2; return 1; }
    else
        jsonc_strip_comments "$cfg" 2>/dev/null | jq -rj --argjson _envmap "$_env_json" '
            def _abox_port_expand_sb:
              # sing-box listen_port is a JSON number only: a string
              # (even a numeric one) is malformed here, not a port.
              if type == "number" then (if . == floor and . >= 1 and . <= 65535 then . else "PORT_INVALID:\(.)" end)
              elif type == "null" then empty
              else "PORT_INVALID:\(.)" end;
            def _abox_netlist($dflt):
              (if type == "array" then map(if type == "string" then gsub("^ +| +$"; "") else "" end)
               elif type == "string" then (split(",") | map(gsub("^ +| +$"; "")))
               else [] end) as $ns
              | if ($ns | index("udp")) and ($ns | index("tcp")) then ["tcp", "udp"]
                elif ($ns | index("udp")) then ["udp"]
                elif ($ns | index("tcp")) then ["tcp"]
                else $dflt end;
            def _abox_sb_nets:
              # An explicit .network (string or list) wins; an empty
              # list or empty string counts as absent, so the
              # type-specific default applies (direct: both).
              (if ((.network // null) | type) == "array" then (if (.network | length) > 0 then (.network | _abox_netlist(["tcp"])) else null end)
               elif ((.network // null) | type) == "string" then (if (.network | length) > 0 then (.network | _abox_netlist(["tcp"])) else null end)
               else null end) as $explicit
              | if $explicit != null then $explicit
                elif .type == "direct" then ["tcp", "udp"]
                elif .type == "hysteria2" or .type == "tuic" then ["udp"]
                elif .type == "shadowsocks" then ["tcp", "udp"]
                # G4-07 (arb-B): a snell inbound without an explicit
                # .network listens on UDP on the same port too
                # (deploy_singbox_snell opens tcp AND udp), so its
                # default is dual-stack like shadowsocks, not tcp-only.
                elif .type == "snell" then ["tcp", "udp"]
                else ["tcp"] end;
            .inbounds[]?
            | (.tag // "?") as $tag
            | ((.listen // "") | if . == "" then "::" else . end) as $listen
            | (if has("listen_port") then .listen_port else empty end) as $port
            | ($port | _abox_port_expand_sb) as $p
            | (if ($p | type) == "string" then ["__invalid__"] else _abox_sb_nets end)[] as $net
            | 0 as $v6
            | "\($tag)\u0000\($listen)\u0000\($net)\u0000\($p)\u0000\($v6)\u0000"' > "$_rows_file" 2>/dev/null || { rm -f -- "$_rows_file"; printf 'check_merged_inbounds_no_port_conflict: cannot parse %s\n' "$cfg" >&2; return 1; }
    fi
    while IFS= read -r -d '' _tag && IFS= read -r -d '' _listen && IFS= read -r -d '' _net && IFS= read -r -d '' _port && IFS= read -r -d '' _v6; do
        [[ -n "$_net" && -n "$_port" ]] || continue
        case "$_port" in
            ENV_UNRESOLVED:*)
                printf 'check_merged_inbounds_no_port_conflict: inbound "%s" uses an unresolvable env port "%s"; refusing to write the merged config.\n' "$_tag" "${_port#ENV_UNRESOLVED:}" >&2
                rm -f -- "$_rows_file"; return 1 ;;
            PORT_INVALID:*)
                printf 'check_merged_inbounds_no_port_conflict: inbound "%s" has an invalid port "%s"; refusing to write the merged config.\n' "$_tag" "${_port#PORT_INVALID:}" >&2
                rm -f -- "$_rows_file"; return 1 ;;
        esac
        # Indexed lookup: only earlier rows with the same (net, port)
        # can collide, so a 1024-port range costs a lookup per port,
        # not a scan of every earlier row.
        _key="$_net/$_port"
        for _i in ${_seen_idx[$_key]:-}; do
            [[ -n "$_i" ]] || continue
            if _abox_listen_overlaps "$_listen" "${_seen_listen[$_i]}" "$_v6" "${_seen_v6[$_i]}"; then
                _ABOX_GATE_CONFLICT_DESC="inbound \"$_tag\" ($_listen/$_net/$_port) and inbound \"${_seen_tag[$_i]}\" (${_seen_listen[$_i]}/${_seen_net[$_i]}/${_seen_port[$_i]})"
                printf 'Port conflict: %s collide on the same address/port; refusing to write the merged config.\n' "$_ABOX_GATE_CONFLICT_DESC" >&2
                rm -f -- "$_rows_file"; return 1
            fi
        done
        _seen_idx[$_key]="${_seen_idx[$_key]:+${_seen_idx[$_key]} }$_nseen"
        _seen_tag[$_nseen]="$_tag"
        _seen_listen[$_nseen]="$_listen"
        _seen_net[$_nseen]="$_net"
        _seen_port[$_nseen]="$_port"
        _seen_v6[$_nseen]="$_v6"
        _nseen=$((_nseen + 1))
    done < "$_rows_file"
    rm -f -- "$_rows_file"
    return 0
}
deploy_xray_trojan_landing() {
    local port pass sni pk pbk sid cfg='/usr/local/etc/xray/config.json'
    local tag="${ABOX_DEPLOY_TAG:-trojan-landing}" tmp_json cfg_bak='' old_port=''
    # SX-TMP (M-1): $tmp_json holds the cleartext password / REALITY
    # private key and $cfg_bak a copy of the live config (all
    # credentials); die() exits the process, so only an EXIT trap
    # cleans them on the gate / post-install die paths (same chained
    # idiom as deploy_socks5_landing). Restored on the success path
    # below, once both files are removed explicitly. The trap saves
    # $? in _ec first and restores it with (exit "$_ec") before
    # chaining the previous trap, so the outer trap still sees the
    # real exit code instead of the cleanup's status.
    local _xj_trojan_prev_trap_exit='' _xj_trojan_exit_trap_cmd='' _xj_trojan_old_cmd=''
    _xj_trojan_prev_trap_exit=$(trap -p EXIT || true)
    _xj_trojan_exit_trap_cmd='local _ec=$?; [[ -n "${tmp_json:-}" ]] && rm -f -- "$tmp_json" 2>/dev/null; [[ -n "${cfg_bak:-}" ]] && rm -f -- "$cfg_bak" 2>/dev/null; [[ -n "${tmp_cfg:-}" ]] && rm -f -- "$tmp_cfg" 2>/dev/null; [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null; (exit "$_ec")'
    if [[ -n "$_xj_trojan_prev_trap_exit" ]]; then
        _xj_trojan_old_cmd="${_xj_trojan_prev_trap_exit#trap -- }"
        _xj_trojan_old_cmd="${_xj_trojan_old_cmd% EXIT}"
        _xj_trojan_exit_trap_cmd="$_xj_trojan_exit_trap_cmd; eval $_xj_trojan_old_cmd"
    fi
    trap "$_xj_trojan_exit_trap_cmd" EXIT
    clear; msg "${BOLD}${GREEN}$(tr_msg trojan_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check

    port=$(prompt_validated "$(tr_msg trojan_port_prompt)" port '443') || die 'Trojan port input failed.'
    IFS= read -r -p "$(tr_msg trojan_pass_prompt)" pass || die "$(tr_msg pi_input_closed)"
    if [[ -z "$pass" ]]; then
        pass=$(rand_alnum 16) || die 'Trojan password generation failed.'
        [[ -n "$pass" ]] || die 'Trojan password generation failed.'
    fi

    # Minimal Xray install when the binary is missing (mirror SOCKS5 flow).
    # S1-Low-B (final-round follow-up): arm the same [fetch] segment
    # guard as the main-stack deploys (B-C2), so a hung core download
    # here is bounded by the 300s budget and logged the same way.
    abox_fetch_guard_start "xray trojan-landing"
    if [[ ! -x /usr/local/bin/xray ]]; then
        local xray_tmp xray_zip xray_ext
        get_architecture
        xray_tmp=$(abox_mktemp_exec_dir A-Box-xray-trojan) || die "$(tr_msg dp_xray_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$xray_tmp"
        xray_zip="$xray_tmp/xray_core.zip"
        xray_ext="$xray_tmp/xray_ext"
        mkdir -p "$xray_ext" || die 'Xray extraction directory creation failed.'
        clear_core_release_resolution XTLS/Xray-core
        fetch_github_release XTLS/Xray-core xray_core.zip "$xray_zip"
        extract_zip_member_safely "$xray_zip" xray "$xray_ext/xray" || die "$(tr_msg dp_xray_extract)"
        [[ -f "$xray_ext/xray" && ! -L "$xray_ext/xray" ]] || die "$(tr_msg dp_xray_bin)"
        chmod 755 "$xray_ext/xray" || die 'Xray staged binary chmod failed.'
        "$xray_ext/xray" version >/dev/null 2>&1 || die 'Xray staged binary execution check failed.'
        install_binary_atomically "$xray_ext/xray" /usr/local/bin/xray || die 'Xray binary atomic install failed.'
        /usr/local/bin/xray version >/dev/null 2>&1 || die "$(tr_msg dp_xray_exec)"
        prepare_abox_runtime_config_dir xray /usr/local/etc/xray || die 'Xray config directory creation failed.'
        rm -rf -- "$xray_tmp"
        ABOX_DEPLOY_TX_TMP=''
        tmp_json=$(mktemp /tmp/A-Box-xray-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{loglevel:"warning",access:"/var/log/A-Box-xray-access.log",error:"/var/log/A-Box-xray-error.log"},inbounds:[],routing:{rules:[{type:"field",ip:["127.0.0.0/8","::1/128"],outboundTag:"block"}]},outbounds:[{protocol:"freedom",tag:"direct"},{protocol:"blackhole",tag:"block"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_xray_seed)"
        # U31: same guard as the sing-box landing seed above.
        # R2C9-01: do NOT treat jq-reject as "needs seed": Xray accepts
        # // comments that jq rejects, and seeding here would overwrite a
        # live commented config with an empty seed and no backup. Only a
        # missing/empty/symlink config is seeded; a jq-invalid existing
        # config is preserved and the merge below fails closed.
        if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
            install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_xray_cfg)"
        fi
        rm -f "$tmp_json"
    fi
    # H-22 (Carbon R3): the minimal install above never installed Geo
    # data, so a standalone Xray could not serve geoip:/geosite: rules
    # (the full deploy_xray installs both files). Install them when
    # either file is missing; a redeploy with intact Geo skips the
    # download instead of re-fetching on every run.
    if [[ ! -f /usr/local/share/xray/geoip.dat || ! -f /usr/local/share/xray/geosite.dat ]]; then
        local _geo_tmp
        _geo_tmp=$(mktemp -d /tmp/A-Box-xray-geo.XXXXXX) || die "$(tr_msg dp_geo_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$_geo_tmp"
        install -d -m 755 /usr/local/share/xray || die 'Xray data directory creation failed.'
        fetch_geo_data geoip.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat' "$_geo_tmp/geoip.dat"
        fetch_geo_data geosite.dat 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat' "$_geo_tmp/geosite.dat"
        install_file_atomically "$_geo_tmp/geoip.dat" /usr/local/share/xray/geoip.dat 644 || die "$(tr_msg dp_geoip_write)"
        install_file_atomically "$_geo_tmp/geosite.dat" /usr/local/share/xray/geosite.dat 644 || die "$(tr_msg dp_geosite_write)"
        rm -rf -- "$_geo_tmp"
        ABOX_DEPLOY_TX_TMP=''
    fi
    abox_fetch_guard_stop
    ensure_xray_service_unit || die "$(tr_msg dp_xray_unit)"

    # Reality keypair + SNI (reuse A-Box flow).
    local keypair
    keypair=$(/usr/local/bin/xray x25519) || die "$(tr_msg dp_xray_keypair)"
    IFS=$'\t' read -r pk pbk < <(parse_x25519_keypair_output "$keypair") || die "$(tr_msg dp_xray_keyparse)"
    [[ -n "${pk:-}" && -n "${pbk:-}" ]] || die "$(tr_msg dp_xray_keyempty)"
    sid=$(openssl rand -hex 4 | tr -d '\n\r') || die "$(tr_msg dp_shortid)"
    # FAIL-1: capture via file, not $(...), so ABOX_SNI_PROMPT_EXPLICIT
    # (typed vs auto-accepted) survives for the verification gate below.
    local _sni_tmp=''
    _sni_tmp=$(mktemp /tmp/A-Box-sni-choice.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    sni_prompt_or_auto > "$_sni_tmp" || { rm -f -- "$_sni_tmp"; die "No verified SNI candidate available; refusing to deploy with an empty SNI."; }
    sni=$(cat -- "$_sni_tmp"); rm -f -- "$_sni_tmp"
    valid_sni "$sni" || die "No verified SNI candidate available; refusing to deploy with an empty SNI."

    # M-6 rescan: the live config may legally carry // or /* */
    # comments, which bare jq rejects. Strip once here; the
    # uniqueness gate below, the old_port read and the merge all
    # read the stripped copy. Write paths still target $cfg.
    local _cfg_stripped=''
    _cfg_stripped=$(mktemp /tmp/A-Box-cfg-stripped.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    # M-1: uniqueness gate runs BEFORE $tmp_json is written, so a
    # refused redeploy leaves no secret temp file behind.
    # R30-M02: same guard as ShadowTLS (2dh): an independent inbound
    # that merely shares $tag must not be silently replaced by the
    # merge below; only a single genuine Trojan inbound proceeds.
    # SX-F1: uniqueness gate, not an existence check -- a
    # duplicated tag refuses, because the merge below deletes
    # the whole tag group.
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e --arg t "$tag" '.inbounds[]? | select(.tag==$t)' "$_cfg_stripped" >/dev/null 2>&1; then
        if jq -e --arg t "$tag" '[.inbounds[]? | select(.tag==$t)] as $same | (($same | length) == 1 and $same[0].protocol == "trojan")' "$_cfg_stripped" >/dev/null 2>&1; then
            msg "${YELLOW}$(tr_msg trojan_exists)${NC}"
        else
            die "Tag '$tag' is already used by an independent inbound (not a Trojan inbound) or appears more than once; refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
    fi
    # Build the trojan+reality inbound object (A-Box realitySettings format).
    local listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    tmp_json=$(mktemp /tmp/A-Box-trojan-inbound.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jq -n --argjson port "$port" --rawfile pass <(printf '%s' "$pass") --arg sni "$sni" --arg tag "$tag" --arg listen_addr "$listen_addr" \
        --rawfile pk <(printf '%s' "$pk") --rawfile sid <(printf '%s' "$sid") \
        '{tag:$tag,port:$port,listen:$listen_addr,protocol:"trojan",
          settings:{clients:[{password:$pass,email:($tag + "/main")}]},
          streamSettings:{network:"tcp",security:"reality",
            realitySettings:{target:($sni+":443"),serverNames:[$sni],privateKey:$pk,shortIds:[$sid],minClientVer:"1.8.2"}}}' \
        > "$tmp_json" || die "$(tr_msg dp_trojan_json)"

    if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
        local seed_json
        seed_json=$(mktemp /tmp/A-Box-xray-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{loglevel:"warning",access:"/var/log/A-Box-xray-access.log",error:"/var/log/A-Box-xray-error.log"},inbounds:[],routing:{rules:[{type:"field",ip:["127.0.0.0/8","::1/128"],outboundTag:"block"}]},outbounds:[{protocol:"freedom",tag:"direct"},{protocol:"blackhole",tag:"block"}]}' > "$seed_json" || { rm -f "$seed_json"; die "$(tr_msg dp_xray_seed)"; }
        prepare_abox_runtime_config_dir xray /usr/local/etc/xray || { rm -f "$seed_json"; die 'Xray config directory creation failed.'; }
        install_file_atomically "$seed_json" "$cfg" 600 || { rm -f "$seed_json"; die "$(tr_msg dp_xray_cfg)"; }
        rm -f "$seed_json"
    fi
    # M-6 rescan: re-strip here -- the seed block above may just
    # have installed a fresh $cfg, which the stripped copy made
    # before the gate does not reflect. The old_port read and the
    # merge below must read the live file as it is now.
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        local tmp_cfg
        # R29b-M3: capture the replaced inbound's port before the merge
        # discards it, so the old port's firewall rules can be recycled
        # below. Only a numeric .port is taken; a range/string port
        # (hand-edited config) is left alone.
        old_port=$(jq -r --arg t "$tag" 'first(.inbounds[]? | select(.tag==$t)) | (if (.port | type) == "number" then (.port | tostring) else empty end)' "$_cfg_stripped" 2>/dev/null || true)
        # R16-F08-02: create the .json target directly with mktemp
        # (O_CREAT|O_EXCL, random suffix); the old reserve+mv derived
        # a predictable name a pre-planted FIFO could block forever.
        local _tcfg_d=''
        _tcfg_d=$(mktemp -d /tmp/A-Box-xray-cfg.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        tmp_cfg="$_tcfg_d/config.json"
        if ! jq --arg t "$tag" --slurpfile nb "$tmp_json" \
                '.inbounds = (.inbounds // [])
                 | (.inbounds | map(select(.tag==$t))) as $old
                 | .inbounds |= (
                     map(select(.tag!=$t))
                     + [
                         $nb[] as $new
                         | (
                             ($old | map(select(.tag==$new.tag)) | first) as $ex
                             | if ($ex and ($ex.settings.clients | type == "array") and ($ex.settings.clients | length) > 1
                                    and ($new.settings.clients | type == "array") and ($new.settings.clients | length) > 0) then
                                   $new | .settings.clients = ([$new.settings.clients[0]] + $ex.settings.clients[1:])
                               else $new
                               end
                           )
                       ]
                   )' \
                "$_cfg_stripped" > "$tmp_cfg" 2>/dev/null; then
            rm -f "$tmp_cfg" "$tmp_json"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_trojan_update)"
        fi
        jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f "$tmp_cfg" "$tmp_json"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_xray_json)"; }
        # H-07: enforce the loopback guard on the merged config before
        # validation; refuse to install an unguarded config.
        xray_apply_loopback_guard "$tmp_cfg" || { rm -f "$tmp_cfg" "$tmp_json"; rm -rf -- "$_tcfg_d"; die 'Xray loopback guard enforcement failed; refusing to install the unguarded config.'; }
        # D1: refuse a merged config with two inbounds on the same
        # (listen, transport, port) -- the prompt only sees live
        # listeners, so a stopped service would otherwise let a
        # duplicate 443 through to the restart. Runs before run -test
        # (which does not bind and cannot catch this).
        if ! check_merged_inbounds_no_port_conflict "$tmp_cfg" xray; then rm -f "$tmp_cfg" "$tmp_json"; rm -rf -- "$_tcfg_d"; if [[ -n "${_ABOX_GATE_CONFLICT_DESC:-}" ]]; then die "Refusing to install a config with two inbounds on the same address/port (${_ABOX_GATE_CONFLICT_DESC}); change the port of one of the conflicting inbounds and run the deploy again."; else die 'Refusing to install a config that failed validation (see the diagnostic above); fix the merged config and run the deploy again.'; fi; fi
        if ! XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -config "$tmp_cfg" >/dev/null 2>&1; then
            msg "${RED}$(tr_msg deploy_xray_trojan_landing_config_check_failed)${NC}"
            XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -config "$tmp_cfg" 2>&1 | tail -5
            rm -f "$tmp_cfg" "$tmp_json"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_xray_check)"
        fi
        cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak"; die 'Config backup failed; refusing to replace the live config without a backup.'; }
        install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f "$tmp_cfg" "$tmp_json"; rm -rf -- "$_tcfg_d"; die "$(tr_msg dp_xray_cfg)"; }
        rm -f "$tmp_cfg"; rm -rf -- "$_tcfg_d"
        prepare_abox_runtime_permissions xray 2>/dev/null || true
        restart_service_soft xray || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft xray 2>/dev/null || true; die "$(tr_msg dp_xray_restart)"; }
    fi
    rm -f "$tmp_json"

    ( allowPort "$port" tcp ) || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft xray 2>/dev/null || true; die "$(tprintf dp_fw_allow "${port}/tcp")"; }
    save_firewall_rules || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft xray 2>/dev/null || true; _recycle_port_rules_if_unused "$port" 2>/dev/null || true; die "$(tr_msg pi_fw_persist_fail)"; }
    ensure_service_running_soft xray || die "$(tr_msg dp_xray_restart)"
    # C04: recycle the replaced port's rules only after ensure
    # succeeds -- an ensure failure (config rollback on the xray
    # path) must keep the old port's rules. Shared ports survive;
    # helper fails closed.
    if [[ "$old_port" =~ ^[0-9]+$ && "$old_port" != "$port" ]]; then
        _recycle_port_rules_if_unused "$old_port" 2>/dev/null || true
    fi
    rm -f -- "$cfg_bak"
    [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null
    trap - EXIT
    restore_saved_trap EXIT "$_xj_trojan_prev_trap_exit"
    set_desired_state RUNNING || die "$(tr_msg dp_desired_xray)"

    # FAIL-1: end-to-end Reality verification before reporting success
    # (auto SNI swaps candidates, explicit SNI only reports; failure
    # keeps the inbound but returns nonzero and skips the
    # last-successful SNI record).
    local _rv_failed=0 _RV_CORE='xray' _RV_SVC='xray'
    reality_verify_deploy xray trojan "$port" "$sni" "$pbk" "$sid" "$pass" tcp "${ABOX_SNI_PROMPT_EXPLICIT:-0}" _reality_rewrite_standalone || _rv_failed=1

    local pub_ip
    pub_ip=$(read_cached_public_ip 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip=$(get_public_ip_fresh 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip='<server-ip>'
    (( _rv_failed == 0 )) && msg "${GREEN}$(tr_msg trojan_done)${NC}"
    msg "trojan://$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}?security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp#Trojan-Reality"
    generate_qr "trojan://$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}?security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp#Trojan-Reality"
    register_standalone_link "${ABOX_DEPLOY_STEM:-trojan-xray}" "$(tprintf sl_node_port 'Trojan-Reality (Xray)' "$port")" "trojan://$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}?security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp#Trojan-Reality"
    # FAIL-1: only a handshake-verified SNI is recorded as successful.
    (( _rv_failed == 0 )) && { sni_save_last_successful "$sni" "$port" || true; }
    # N1: trojan-path REALITY notice (trojan-variant mihomo line; no YAML here).
    show_reality_mlkem_notice 0 1
    # F-NEW-04/CD (U5/NF-06(a)): record the Trojan port so self-heal
    # expects it, then snapshot so the newest trusted backup carries
    # this inbound. Best-effort: the deploy already committed.
    env_set_trojan_port "$port" xray || msg "${YELLOW}[!] $(tprintf trojan_env_port_fail "$port")${NC}"
    # C12: refresh the auto-recovery desired config now that the
    # live config and .env agree; best-effort, never fails the deploy.
    _xrc_publish_desired_config >/dev/null 2>&1 || true
    # O6 (final round): adopt this standalone node into users.d
    # before the snapshot + subscription refresh below (same
    # D1/S2-NEW-03 pattern as the combo deployers): the export
    # reads registries only, so without this the new node never
    # reached uri-list.txt until a multi-user menu visit + E.
    users_reg_ensure xray "$tag" >/dev/null 2>&1 || true
    auto_backup_silent "post-deployment snapshot: trojan (xray)" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    # S2-NEW-03: refresh the subscription export so the deployed node
    # set is what subscribers see; without this the files keep serving
    # dead links until menu E. Best-effort (see helper): the deploy
    # already committed, so an export failure warns but must not fail it.
    refresh_subscription_after_deploy || true
    # FAIL-1: Reality not verified = not a full success.
    (( _rv_failed == 0 )) || return 1
}

# Standalone Trojan-Reality via sing-box (toolbox entry).
# Mirrors the Xray flow; no API hot-push: config rewrite + `sing-box check` + restart.
deploy_singbox_trojan_landing() {
    local port pass sni pk pbk sid cfg='/etc/sing-box/config.json'
    local tag="${ABOX_DEPLOY_TAG:-trojan-landing}" tmp_json cfg_bak='' old_port=''
    # SX-TMP: $tmp_json holds the cleartext Trojan password and
    # $cfg_bak a copy of the live config (all credentials); die()
    # exits the process, so only an EXIT trap cleans them on the
    # type-gate die path (same chained idiom as
    # deploy_socks5_landing). Restored on the success path below,
    # once both files are removed explicitly.
    local _sb_trojan_prev_trap_exit='' _sb_trojan_exit_trap_cmd='' _sb_trojan_old_cmd=''
    _sb_trojan_prev_trap_exit=$(trap -p EXIT || true)
    _sb_trojan_exit_trap_cmd='[[ -n "${tmp_json:-}" ]] && rm -f -- "$tmp_json" 2>/dev/null; [[ -n "${cfg_bak:-}" ]] && rm -f -- "$cfg_bak" 2>/dev/null; [[ -n "${tmp_cfg:-}" ]] && rm -f -- "$tmp_cfg" 2>/dev/null; [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null; true'
    if [[ -n "$_sb_trojan_prev_trap_exit" ]]; then
        _sb_trojan_old_cmd="${_sb_trojan_prev_trap_exit#trap -- }"
        _sb_trojan_old_cmd="${_sb_trojan_old_cmd% EXIT}"
        _sb_trojan_exit_trap_cmd="$_sb_trojan_exit_trap_cmd; eval $_sb_trojan_old_cmd"
    fi
    trap "$_sb_trojan_exit_trap_cmd" EXIT
    clear; msg "${BOLD}${GREEN}$(tr_msg trojan_sb_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check

    port=$(prompt_validated "$(tr_msg trojan_port_prompt)" port '443') || die 'Trojan port input failed.'
    IFS= read -r -p "$(tr_msg trojan_pass_prompt)" pass || die "$(tr_msg pi_input_closed)"
    if [[ -z "$pass" ]]; then
        pass=$(rand_alnum 16) || die 'Trojan password generation failed.'
        [[ -n "$pass" ]] || die 'Trojan password generation failed.'
    fi

    # Minimal sing-box install when the binary is missing.
    # S1-Low-B (final-round follow-up): arm the same [fetch] segment
    # guard as the main-stack deploys (B-C2), so a hung core download
    # here is bounded by the 300s budget and logged the same way.
    abox_fetch_guard_start "sing-box trojan-landing"
    if [[ ! -x /usr/local/bin/sing-box ]]; then
        singbox_vendor_takeover_gate || die 'sing-box vendor takeover declined or backup failed.'
        local sb_tmp sb_tar sb_ext SB_PATH
        get_architecture
        sb_tmp=$(abox_mktemp_exec_dir A-Box-singbox-trojan) || die "$(tr_msg dp_sb_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$sb_tmp"
        sb_tar="$sb_tmp/singbox_core.tar.gz"
        sb_ext="$sb_tmp/extract"
        mkdir -p "$sb_ext" || die "$(tr_msg dp_sb_extdir)"
        clear_core_release_resolution SagerNet/sing-box
        fetch_github_release SagerNet/sing-box singbox_core.tar.gz "$sb_tar"
        SB_PATH="$sb_ext/sing-box"
        extract_tar_regular_basename_safely "$sb_tar" sing-box "$SB_PATH" || die "$(tr_msg dp_sb_extract)"
        [[ -f "$SB_PATH" && ! -L "$SB_PATH" ]] || die "$(tr_msg dp_sb_bin)"
        chmod 755 "$SB_PATH" || die 'sing-box staged binary chmod failed.'
        "$SB_PATH" version >/dev/null 2>&1 || die 'sing-box staged binary execution check failed.'
        install_binary_atomically "$SB_PATH" /usr/local/bin/sing-box || die 'sing-box binary atomic install failed.'
        /usr/local/bin/sing-box version >/dev/null 2>&1 || die "$(tr_msg dp_sb_exec)"
        prepare_abox_runtime_config_dir sing-box /etc/sing-box || die 'sing-box config directory preparation failed.'
        rm -rf -- "$sb_tmp"
        ABOX_DEPLOY_TX_TMP=''
        # U31/U34: install the seed only when no usable config exists; an
        # existing valid config is kept and merged in place below.
        # R6C9-02: do NOT treat jq-reject as "needs seed": sing-box
        # accepts JSONC comments that jq rejects; seeding here would
        # overwrite a live commented config. A jq-invalid existing
        # config is kept and the merge below fails closed.
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
            install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        fi
        rm -f "$tmp_json"
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            write_file_atomically_from_stdin /etc/systemd/system/sing-box.service 644 <<'EOF_SVC' || die "$(tr_msg dp_sb_unit)"
# Managed by A-Box
[Unit]
Description=A-Box Sing-Box Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=abox-singbox
Group=abox-singbox
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
        else
            path_parent_chain_safe /etc/conf.d/sing-box || die "$(tr_msg dp_orc_parent)"
            mkdir -p /etc/conf.d || die "$(tr_msg dp_orc_dir)"
            write_file_atomically_from_stdin /etc/conf.d/sing-box 644 <<'EOF_SB_CONFD' || die "$(tr_msg dp_sb_confd)"
rc_ulimit="-n 1048576"
EOF_SB_CONFD
            write_file_atomically_from_stdin /etc/init.d/sing-box 755 <<'EOF_SVC' || die "$(tr_msg dp_sb_initd)"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Sing-Box Service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background="yes"
command_user="abox-singbox:abox-singbox"
capabilities="^cap_net_bind_service"
umask=077
pidfile="/run/sing-box.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
            chmod +x /etc/init.d/sing-box || die "$(tr_msg dp_sb_chmod)"
        fi
        prepare_abox_runtime_permissions sing-box || die "$(tr_msg dp_sb_runtime)"
    fi
    abox_fetch_guard_stop
    # R16-F08-01: a pre-existing binary does not imply a service unit
    # exists (same gap as R7-13 on the SOCKS5 path); ensure it here,
    # before the config merge and restart.
    ensure_singbox_service_unit || die "$(tr_msg dp_sb_unit)"

    # R1-09-C01/R10C9-01: function-level seed: the in-branch seed only
    # runs when the binary was missing; a present binary with a missing
    # config must also be seeded before the merge below reads it.
    # Missing/empty/symlink only; a jq-invalid existing config is kept
    # and the merge fails closed, it is not silently seeded over.
    if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        rm -f "$tmp_json"
    fi

    # Reality keypair + SNI (reuse A-Box flow).
    local keypair
    keypair=$(/usr/local/bin/sing-box generate reality-keypair) || die "$(tr_msg dp_sb_keypair)"
    IFS=$'\t' read -r pk pbk < <(parse_x25519_keypair_output "$keypair") || die "$(tr_msg dp_sb_keyparse)"
    [[ -n "${pk:-}" && -n "${pbk:-}" ]] || die "$(tr_msg dp_sb_keyempty)"
    sid=$(openssl rand -hex 4 | tr -d '\n\r') || die "$(tr_msg dp_shortid)"
    # FAIL-1: capture via file, not $(...), so ABOX_SNI_PROMPT_EXPLICIT
    # (typed vs auto-accepted) survives for the verification gate below.
    local _sni_tmp=''
    _sni_tmp=$(mktemp /tmp/A-Box-sni-choice.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    sni_prompt_or_auto > "$_sni_tmp" || { rm -f -- "$_sni_tmp"; die "No verified SNI candidate available; refusing to deploy with an empty SNI."; }
    sni=$(cat -- "$_sni_tmp"); rm -f -- "$_sni_tmp"
    valid_sni "$sni" || die "No verified SNI candidate available; refusing to deploy with an empty SNI."

    # Build the trojan+reality inbound object.
    local listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    tmp_json=$(mktemp /tmp/A-Box-sb-trojan-inbound.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jq -n --argjson port "$port" --rawfile pass <(printf '%s' "$pass") --arg sni "$sni" --arg tag "$tag" --arg listen_addr "$listen_addr" \
        --rawfile pk <(printf '%s' "$pk") --rawfile sid <(printf '%s' "$sid") \
        '{type:"trojan",tag:$tag,listen:$listen_addr,listen_port:$port,
          users:[{password:$pass}],
          tls:{enabled:true,server_name:$sni,
            reality:{enabled:true,handshake:{server:$sni,server_port:443},private_key:$pk,short_id:[$sid]}}}' \
        > "$tmp_json" || die "$(tr_msg dp_trojan_json)"

    local tmp_cfg
    # S-X (R30-M02 same-shape): same guard as ShadowTLS (2dh): an
    # independent inbound that merely shares $tag must not be
    # silently replaced by the merge below; only a single genuine
    # Trojan inbound proceeds. SX-F1: uniqueness gate, not an
    # existence check -- a duplicated tag refuses, because the
    # merge below deletes the whole tag group.
    # M-6 rescan: the live config may legally carry // or /* */
    # comments, which bare jq rejects. Strip once here; the
    # uniqueness gate below and the merge both read the stripped
    # copy. Write paths still target $cfg.
    local _cfg_stripped=''
    _cfg_stripped=$(mktemp /tmp/A-Box-cfg-stripped.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    # C04: capture the replaced inbound's port before the merge
    # discards it, so its firewall rules can be recycled below.
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        old_port=$(jq -r --arg t "$tag" 'first(.inbounds[]? | select(.tag==$t)) | (.listen_port // empty)' "$_cfg_stripped" 2>/dev/null || true)
    fi
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e --arg t "$tag" '.inbounds[]? | select(.tag==$t)' "$_cfg_stripped" >/dev/null 2>&1; then
        if jq -e --arg t "$tag" '[.inbounds[]? | select(.tag==$t)] as $same | (($same | length) == 1 and $same[0].type == "trojan")' "$_cfg_stripped" >/dev/null 2>&1; then
            msg "${YELLOW}$(tr_msg trojan_exists)${NC}"
        else
            die "Tag '$tag' is already used by an independent inbound (not a Trojan inbound) or appears more than once; refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
    fi
    tmp_cfg=$(mktemp /tmp/A-Box-singbox-cfg.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    if ! jq --arg t "$tag" --slurpfile nb "$tmp_json" \
            '.inbounds = (.inbounds // [])
             | (.inbounds | map(select(.tag==$t))) as $old
             | .inbounds |= (
                 map(select(.tag!=$t))
                 + [
                     $nb[] as $new
                     | (
                         ($old | map(select(.tag==$new.tag)) | first) as $ex
                         | if ($ex and ($ex.users | type == "array") and ($ex.users | length) > 1
                                and ($new.users | type == "array") and ($new.users | length) > 0) then
                               $new | .users = ([$new.users[0]] + $ex.users[1:])
                           else $new
                           end
                       )
                   ]
               )' \
            "$_cfg_stripped" > "$tmp_cfg" 2>/dev/null; then
        rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_trojan_update)"
    fi
    jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_json)"; }
    singbox_apply_loopback_guard "$tmp_cfg" || { rm -f "$tmp_cfg" "$tmp_json"; die 'sing-box loopback guard enforcement failed; refusing to install the unguarded config.'; }
    # D1: same merged-config port-collision gate as the Xray Trojan
    # deploy (see check_merged_inbounds_no_port_conflict); runs
    # before `sing-box check`, which cannot be relied on to catch a
    # duplicate listen address/port.
    if ! check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box; then rm -f "$tmp_cfg" "$tmp_json"; if [[ -n "${_ABOX_GATE_CONFLICT_DESC:-}" ]]; then die "Refusing to install a config with two inbounds on the same address/port (${_ABOX_GATE_CONFLICT_DESC}); change the port of one of the conflicting inbounds and run the deploy again."; else die 'Refusing to install a config that failed validation (see the diagnostic above); fix the merged config and run the deploy again.'; fi; fi
    /usr/local/bin/sing-box check -c "$tmp_cfg" >/dev/null 2>&1 \
        || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_check)"; }
    cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak"; die 'Config backup failed; refusing to replace the live config without a backup.'; }
    install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_cfg)"; }
    rm -f "$tmp_cfg" "$tmp_json"
    prepare_abox_runtime_permissions sing-box || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; die "$(tr_msg dp_sb_runtime)"; }
    restart_service_soft sing-box || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tr_msg dp_sb_restart)"; }

    ( allowPort "$port" tcp ) || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tprintf dp_fw_allow "${port}/tcp")"; }
    save_firewall_rules || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; _recycle_port_rules_if_unused "$port" "$cfg" 2>/dev/null || true; die "$(tr_msg pi_fw_persist_fail)"; }
    ensure_service_running_soft sing-box || die "$(tr_msg dp_sb_restart)"
    # C04: recycle the replaced port's rules only after ensure
    # succeeds -- an ensure failure (config rollback on the xray
    # path) must keep the old port's rules. Shared ports survive;
    # helper fails closed.
    if [[ "$old_port" =~ ^[0-9]+$ && "$old_port" != "$port" ]]; then
        _recycle_port_rules_if_unused "$old_port" "$cfg" 2>/dev/null || true
    fi
    rm -f -- "$cfg_bak"
    [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null
    trap - EXIT
    restore_saved_trap EXIT "$_sb_trojan_prev_trap_exit"
    set_desired_state RUNNING || die "$(tr_msg dp_desired_sb)"

    # FAIL-1: end-to-end Reality verification before reporting success
    # (auto SNI swaps candidates, explicit SNI only reports; failure
    # keeps the inbound but returns nonzero and skips the
    # last-successful SNI record).
    local _rv_failed=0 _RV_CORE='sing-box' _RV_SVC='sing-box'
    reality_verify_deploy sing-box trojan "$port" "$sni" "$pbk" "$sid" "$pass" tcp "${ABOX_SNI_PROMPT_EXPLICIT:-0}" _reality_rewrite_standalone || _rv_failed=1

    local pub_ip
    pub_ip=$(read_cached_public_ip 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip=$(get_public_ip_fresh 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip='<server-ip>'
    (( _rv_failed == 0 )) && msg "${GREEN}$(tr_msg trojan_done)${NC}"
    msg "trojan://$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}?security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp#Trojan-Reality"
    generate_qr "trojan://$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}?security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp#Trojan-Reality"
    register_standalone_link "${ABOX_DEPLOY_STEM:-trojan-sb}" "$(tprintf sl_node_port 'Trojan-Reality (sing-box)' "$port")" "trojan://$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}?security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp#Trojan-Reality"
    # FAIL-1: only a handshake-verified SNI is recorded as successful.
    (( _rv_failed == 0 )) && { sni_save_last_successful "$sni" "$port" || true; }
    # F-NEW-04/CD (U5/NF-06(a)): record the Trojan port so self-heal
    # expects it, then snapshot so the newest trusted backup carries
    # this inbound. Best-effort: the deploy already committed.
    env_set_trojan_port "$port" singbox || msg "${YELLOW}[!] $(tprintf trojan_env_port_fail "$port")${NC}"
    # O6 (final round): adopt this standalone node into users.d
    # before the snapshot + subscription refresh below (same
    # D1/S2-NEW-03 pattern as the combo deployers): the export
    # reads registries only, so without this the new node never
    # reached uri-list.txt until a multi-user menu visit + E.
    users_reg_ensure sing-box "$tag" >/dev/null 2>&1 || true
    auto_backup_silent "post-deployment snapshot: trojan (sing-box)" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    # S2-NEW-03: refresh the subscription export so the deployed node
    # set is what subscribers see; without this the files keep serving
    # dead links until menu E. Best-effort (see helper): the deploy
    # already committed, so an export failure warns but must not fail it.
    refresh_subscription_after_deploy || true
    # FAIL-1: Reality not verified = not a full success.
    (( _rv_failed == 0 )) || return 1
}


# TUIC deployment (sing-box only; Xray has no TUIC inbound).
# Modeled on deploy_singbox_trojan_landing: standalone inbound merged into the
# live sing-box config by tag, validated with `sing-box check` before install.
deploy_singbox_tuic() {
    local port pass uuid sni cc cfg='/etc/sing-box/config.json'
    local tag="${ABOX_DEPLOY_TAG:-tuic-in}" tmp_json cfg_bak='' old_port=''
    # SX-TMP (M-1): $tmp_json holds the cleartext password / REALITY
    # private key and $cfg_bak a copy of the live config (all
    # credentials); die() exits the process, so only an EXIT trap
    # cleans them on the gate / post-install die paths (same chained
    # idiom as deploy_socks5_landing). Restored on the success path
    # below, once both files are removed explicitly. The trap saves
    # $? in _ec first and restores it with (exit "$_ec") before
    # chaining the previous trap, so the outer trap still sees the
    # real exit code instead of the cleanup's status.
    local _sb_tuic_prev_trap_exit='' _sb_tuic_exit_trap_cmd='' _sb_tuic_old_cmd=''
    _sb_tuic_prev_trap_exit=$(trap -p EXIT || true)
    _sb_tuic_exit_trap_cmd='local _ec=$?; [[ -n "${tmp_json:-}" ]] && rm -f -- "$tmp_json" 2>/dev/null; [[ -n "${cfg_bak:-}" ]] && rm -f -- "$cfg_bak" 2>/dev/null; [[ -n "${tmp_cfg:-}" ]] && rm -f -- "$tmp_cfg" 2>/dev/null; [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null; (exit "$_ec")'
    if [[ -n "$_sb_tuic_prev_trap_exit" ]]; then
        _sb_tuic_old_cmd="${_sb_tuic_prev_trap_exit#trap -- }"
        _sb_tuic_old_cmd="${_sb_tuic_old_cmd% EXIT}"
        _sb_tuic_exit_trap_cmd="$_sb_tuic_exit_trap_cmd; eval $_sb_tuic_old_cmd"
    fi
    trap "$_sb_tuic_exit_trap_cmd" EXIT
    clear; msg "${BOLD}${GREEN}$(tr_msg tuic_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check

    port=$(prompt_validated "$(tr_msg tuic_port_prompt)" port '443' udp) || die 'TUIC port input failed.'
    IFS= read -r -p "$(tr_msg tuic_pass_prompt)" pass || die "$(tr_msg pi_input_closed)"
    if [[ -z "$pass" ]]; then
        pass=$(rand_alnum 16) || die 'TUIC password generation failed.'
        [[ -n "$pass" ]] || die 'TUIC password generation failed.'
    fi
    local cc_choice=''
    read -r -p "$(tr_msg tuic_cc_prompt)" cc_choice || cc_choice=''
    cc_choice=$(normalize_fa_ar_digits "$cc_choice")
    case "$cc_choice" in
        1|'') cc='bbr' ;;
        2) cc='cubic' ;;
        3) cc='new_reno' ;;
        *) die "$(tr_msg invalid_input): $cc_choice" ;;
    esac
    uuid=$(generate_robust_uuid) || die 'TUIC UUID generation failed.'

    # Minimal sing-box install when the binary is missing.
    # S1-Low-B (final-round follow-up): arm the same [fetch] segment
    # guard as the main-stack deploys (B-C2), so a hung core download
    # here is bounded by the 300s budget and logged the same way.
    abox_fetch_guard_start "sing-box tuic"
    if [[ ! -x /usr/local/bin/sing-box ]]; then
        singbox_vendor_takeover_gate || die 'sing-box vendor takeover declined or backup failed.'
        local sb_tmp sb_tar sb_ext SB_PATH
        get_architecture
        sb_tmp=$(abox_mktemp_exec_dir A-Box-singbox-tuic) || die "$(tr_msg dp_sb_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$sb_tmp"
        sb_tar="$sb_tmp/singbox_core.tar.gz"
        sb_ext="$sb_tmp/extract"
        mkdir -p "$sb_ext" || die "$(tr_msg dp_sb_extdir)"
        clear_core_release_resolution SagerNet/sing-box
        fetch_github_release SagerNet/sing-box singbox_core.tar.gz "$sb_tar"
        SB_PATH="$sb_ext/sing-box"
        extract_tar_regular_basename_safely "$sb_tar" sing-box "$SB_PATH" || die "$(tr_msg dp_sb_extract)"
        [[ -f "$SB_PATH" && ! -L "$SB_PATH" ]] || die "$(tr_msg dp_sb_bin)"
        chmod 755 "$SB_PATH" || die 'sing-box staged binary chmod failed.'
        "$SB_PATH" version >/dev/null 2>&1 || die 'sing-box staged binary execution check failed.'
        install_binary_atomically "$SB_PATH" /usr/local/bin/sing-box || die 'sing-box binary atomic install failed.'
        /usr/local/bin/sing-box version >/dev/null 2>&1 || die "$(tr_msg dp_sb_exec)"
        prepare_abox_runtime_config_dir sing-box /etc/sing-box || die 'sing-box config directory preparation failed.'
        rm -rf -- "$sb_tmp"
        ABOX_DEPLOY_TX_TMP=''
        # U31/U34: install the seed only when no usable config exists; an
        # existing valid config is kept and merged in place below.
        # R6C9-02: do NOT treat jq-reject as "needs seed": sing-box
        # accepts JSONC comments that jq rejects; seeding here would
        # overwrite a live commented config. A jq-invalid existing
        # config is kept and the merge below fails closed.
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
            install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        fi
        rm -f "$tmp_json"
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            write_file_atomically_from_stdin /etc/systemd/system/sing-box.service 644 <<'EOF_SVC' || die "$(tr_msg dp_sb_unit)"
# Managed by A-Box
[Unit]
Description=A-Box Sing-Box Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=abox-singbox
Group=abox-singbox
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
        else
            path_parent_chain_safe /etc/conf.d/sing-box || die "$(tr_msg dp_orc_parent)"
            mkdir -p /etc/conf.d || die "$(tr_msg dp_orc_dir)"
            write_file_atomically_from_stdin /etc/conf.d/sing-box 644 <<'EOF_SB_CONFD' || die "$(tr_msg dp_sb_confd)"
rc_ulimit="-n 1048576"
EOF_SB_CONFD
            write_file_atomically_from_stdin /etc/init.d/sing-box 755 <<'EOF_SVC' || die "$(tr_msg dp_sb_initd)"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Sing-Box Service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background="yes"
command_user="abox-singbox:abox-singbox"
capabilities="^cap_net_bind_service"
umask=077
pidfile="/run/sing-box.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
            chmod +x /etc/init.d/sing-box || die "$(tr_msg dp_sb_chmod)"
        fi
        prepare_abox_runtime_permissions sing-box || die "$(tr_msg dp_sb_runtime)"
    fi
    abox_fetch_guard_stop
    # R16-F08-01: a pre-existing binary does not imply a service unit
    # exists (same gap as R7-13 on the SOCKS5 path); ensure it here,
    # before the config merge and restart.
    ensure_singbox_service_unit || die "$(tr_msg dp_sb_unit)"

    # R1-09-C01/R10C9-01: function-level seed: the in-branch seed only
    # runs when the binary was missing; a present binary with a missing
    # config must also be seeded before the merge below reads it.
    # Missing/empty/symlink only; a jq-invalid existing config is kept
    # and the merge fails closed, it is not silently seeded over.
    if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        rm -f "$tmp_json"
    fi

    # Self-signed TLS cert (TUIC requires TLS; clients pin/skip-verify).
    # U37: per-tag cert files; deploying a new TUIC node must not overwrite
    # the cert an existing node already pinned. Unsafe tag characters are
    # sanitized, with a hash suffix always appended, so
    # distinct tags can never collide on one file.
    sni=$(sni_prompt_or_auto 'TUIC')
    valid_sni "$sni" || die "No verified SNI candidate available; refusing to deploy with an empty SNI."
    local _tuic_cert_tag _tuic_key _tuic_crt
    _tuic_cert_tag=$(printf '%s' "$tag" | tr -c 'A-Za-z0-9_-' '_')
    _tuic_cert_tag="${_tuic_cert_tag}-$(printf '%s' "$tag" | sha256sum | cut -c1-8)"
    _tuic_key="/etc/sing-box/tuic-${_tuic_cert_tag}.key"
    _tuic_crt="/etc/sing-box/tuic-${_tuic_cert_tag}.crt"
    # R30-M03: determine the listen address BEFORE replacing the cert:
    # a failure here must die before any mutation, so no certificate
    # rollback is needed on this path.
    local listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    # LOW-2: uniqueness gate runs BEFORE any cert backup/generation, so
    # a refused redeploy leaves the live cert/key byte-identical and no
    # rollback is needed on this path.
    # R30-M02: same guard as ShadowTLS (2dh): an independent inbound
    # that merely shares $tag must not be silently replaced by the
    # merge below; only a single genuine TUIC inbound proceeds.
    # R-1 (SX-F1 same-shape): uniqueness gate, not an existence
    # check -- a duplicated tag refuses, because the merge below
    # deletes the whole tag group.
    # M-6 rescan: the live config may legally carry // or /* */
    # comments, which bare jq rejects. Strip once here; the
    # uniqueness gate below and the merge both read the stripped
    # copy. Write paths still target $cfg.
    local _cfg_stripped=''
    _cfg_stripped=$(mktemp /tmp/A-Box-cfg-stripped.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    # C04: capture the replaced inbound's port before the merge
    # discards it, so its firewall rules can be recycled below.
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        old_port=$(jq -r --arg t "$tag" 'first(.inbounds[]? | select(.tag==$t)) | (.listen_port // empty)' "$_cfg_stripped" 2>/dev/null || true)
    fi
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e --arg t "$tag" '.inbounds[]? | select(.tag==$t)' "$_cfg_stripped" >/dev/null 2>&1; then
        if jq -e --arg t "$tag" '[.inbounds[]? | select(.tag==$t)] as $same | (($same | length) == 1 and $same[0].type == "tuic")' "$_cfg_stripped" >/dev/null 2>&1; then
            msg "${YELLOW}$(tr_msg tuic_exists)${NC}"
        else
            die "Tag '$tag' is already used by an independent inbound (not a TUIC inbound) or appears more than once; refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
    fi
    # H-2 (Gemini) dim 3: drop stale tuic-*.A-Box-bak files left by an
    # earlier failed deploy, but only when no live inbound still
    # references the underlying cert/key path -- a referenced backup is
    # the last-good copy for the live inbound and must survive. An
    # unreadable config keeps every backup (fail-closed).
    _tuic_cleanup_stale_backups "$cfg"
    # Back up any existing cert pair before regenerating: sing-box
    # check requires the new cert in place, so generation cannot be
    # deferred past the commit point. An existing .bak is kept (it
    # holds the last good cert from an earlier failed deploy); the
    # backups are removed only after full success.
    if [[ -f "$_tuic_key" && ! -f "${_tuic_key}.A-Box-bak" ]]; then
        cp -a -- "$_tuic_key" "${_tuic_key}.A-Box-bak" && chmod 600 -- "${_tuic_key}.A-Box-bak" || die 'TUIC key backup failed; refusing to overwrite the live key without a backup.'
    fi
    if [[ -f "$_tuic_crt" && ! -f "${_tuic_crt}.A-Box-bak" ]]; then
        cp -a -- "$_tuic_crt" "${_tuic_crt}.A-Box-bak" && chmod 600 -- "${_tuic_crt}.A-Box-bak" || die 'TUIC cert backup failed; refusing to overwrite the live cert without a backup.'
    fi
    generate_self_signed_cert_atomically "$_tuic_key" "$_tuic_crt" "$sni" \
        || die "$(tr_msg dp_tuic_cert)"

    # Build the TUIC inbound object.
    tmp_json=$(mktemp /tmp/A-Box-sb-tuic-inbound.XXXXXX) || { restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die "$(tr_msg dp_tmpfile)"; }
    jq -n --argjson port "$port" --rawfile uuid <(printf '%s' "$uuid") --rawfile pass <(printf '%s' "$pass") --arg sni "$sni" --arg cc "$cc" --arg tag "$tag" --arg cert "$_tuic_crt" --arg key "$_tuic_key" --arg listen_addr "$listen_addr" \
        '{type:"tuic",tag:$tag,listen:$listen_addr,listen_port:$port,
          users:[{uuid:$uuid,password:$pass}],
          congestion_control:$cc,
          tls:{enabled:true,server_name:$sni,alpn:["h3"],
            certificate_path:$cert,key_path:$key}}' \
        > "$tmp_json" || { restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die "$(tr_msg dp_tuic_json)"; }

    local tmp_cfg
    tmp_cfg=$(mktemp /tmp/A-Box-singbox-cfg.XXXXXX) || { restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die "$(tr_msg dp_tmpfile)"; }
    if ! jq --slurpfile nb "$tmp_json" --arg t "$tag" \
            '.inbounds = (.inbounds // [])
             | (.inbounds | map(select(.tag==$t))) as $old
             | .inbounds |= (
                 map(select(.tag!=$t))
                 + [
                     $nb[] as $new
                     | (
                         ($old | map(select(.tag==$new.tag)) | first) as $ex
                         | if ($ex and ($ex.users | type == "array") and ($ex.users | length) > 1
                                and ($new.users | type == "array") and ($new.users | length) > 0) then
                               $new | .users = ([$new.users[0]] + $ex.users[1:])
                           else $new
                           end
                       )
                   ]
               )' \
            "$_cfg_stripped" > "$tmp_cfg" 2>/dev/null; then
        rm -f "$tmp_cfg" "$tmp_json"; restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die "$(tr_msg dp_tuic_update)"
    fi
    jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f "$tmp_cfg" "$tmp_json"; restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die "$(tr_msg dp_sb_json)"; }
    singbox_apply_loopback_guard "$tmp_cfg" || { rm -f "$tmp_cfg" "$tmp_json"; restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die 'sing-box loopback guard enforcement failed; refusing to install the unguarded config.'; }
    # D1 (gate extension): same merged-config port-collision gate as the
    # Trojan deploys (see check_merged_inbounds_no_port_conflict); runs
    # before `sing-box check`, which cannot be relied on to catch a
    # duplicate listen address/port.
    if ! check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box; then rm -f "$tmp_cfg" "$tmp_json"; restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die 'Refusing to install a config with two inbounds on the same address/port (see above); choose a different TUIC port and run the deploy again.'; fi
    /usr/local/bin/sing-box check -c "$tmp_cfg" >/dev/null 2>&1 \
        || { rm -f "$tmp_cfg" "$tmp_json"; restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die "$(tr_msg dp_sb_check)"; }
    cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || { restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die "$(tr_msg dp_tmpfile)"; }
    cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak"; restore_tuic_backups "$_tuic_key" "$_tuic_crt" '' "$cfg"; die 'Config backup failed; refusing to replace the live config without a backup.'; }
    install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f "$tmp_cfg" "$tmp_json"; restore_tuic_backups "$_tuic_key" "$_tuic_crt" "$cfg_bak" "$cfg" || cfg_bak=''; die "$(tr_msg dp_sb_cfg)"; }
    rm -f "$tmp_cfg" "$tmp_json"
    prepare_abox_runtime_permissions sing-box || { restore_tuic_backups "$_tuic_key" "$_tuic_crt" "$cfg_bak" "$cfg" || cfg_bak=''; die "$(tr_msg dp_sb_runtime)"; }
    # CD-08 (20261203): a failed restore must keep cfg_bak for manual
    # recovery -- the EXIT trap deletes it unconditionally, so a failed
    # restore clears the variable before die (a successful restore
    # already removed the file, so clearing is a no-op there). CD-09:
    # retry the start after the restore, like the firewall branches
    # below do -- a restored config with the service still down is
    # not a rollback.
    # GPT-REV-G4-08 (20261203): the retry must be gated on the
    # restore SUCCEEDING. The old `|| cfg_bak=''; restart ...` made
    # the restart unconditional: if the first restart failed
    # transiently and the restore then failed, the retry could start
    # sing-box with the new (uncommitted) config or partially
    # restored TLS, while the deploy reports failure. On restore
    # failure the backup is preserved (cfg_bak='') and the service
    # is left stopped for a manual recovery. Same gate in all three
    # branches below.
    restart_service_soft sing-box || { if restore_tuic_backups "$_tuic_key" "$_tuic_crt" "$cfg_bak" "$cfg"; then restart_service_soft sing-box 2>/dev/null || msg "${RED}[!] $(tr_msg rollback_restart_fail)${NC}"; else cfg_bak=''; fi; die "$(tr_msg dp_sb_restart)"; }

    ( allowPort "$port" udp ) || { if restore_tuic_backups "$_tuic_key" "$_tuic_crt" "$cfg_bak" "$cfg"; then restart_service_soft sing-box 2>/dev/null || msg "${RED}[!] $(tr_msg rollback_restart_fail)${NC}"; else cfg_bak=''; fi; die "$(tprintf dp_fw_allow "${port}/udp")"; }
    save_firewall_rules || { if restore_tuic_backups "$_tuic_key" "$_tuic_crt" "$cfg_bak" "$cfg"; then restart_service_soft sing-box 2>/dev/null || msg "${RED}[!] $(tr_msg rollback_restart_fail)${NC}"; else cfg_bak=''; fi; _recycle_port_rules_if_unused "$port" "$cfg" 2>/dev/null || true; die "$(tr_msg pi_fw_persist_fail)"; }
    ensure_service_running_soft sing-box || die "$(tr_msg dp_sb_restart)"
    # C04: recycle the replaced port's rules only after ensure
    # succeeds -- an ensure failure (config rollback on the xray
    # path) must keep the old port's rules. Shared ports survive;
    # helper fails closed.
    if [[ "$old_port" =~ ^[0-9]+$ && "$old_port" != "$port" ]]; then
        _recycle_port_rules_if_unused "$old_port" "$cfg" 2>/dev/null || true
    fi
    rm -f -- "$cfg_bak" "${_tuic_key}.A-Box-bak" "${_tuic_crt}.A-Box-bak"
    [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null
    trap - EXIT
    restore_saved_trap EXIT "$_sb_tuic_prev_trap_exit"
    set_desired_state RUNNING || die "$(tr_msg dp_desired_sb)"

    local pub_ip
    pub_ip=$(read_cached_public_ip 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip=$(get_public_ip_fresh 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip='<server-ip>'
    local link="tuic://${uuid}:$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}?congestion_control=${cc}&alpn=h3&sni=${sni}&allow_insecure=1#TUIC"
    msg "${GREEN}$(tr_msg tuic_done)${NC}"
    msg "$link"
    generate_qr "$link"
    register_standalone_link "${ABOX_DEPLOY_STEM:-tuic}" "$(tprintf sl_node_port 'TUIC' "$port")" "$link"
    # SNI leg ⑤: persist the actually deployed SNI (deploy committed above).
    sni_save_last_successful "$sni" "$port" || true
    ( setup_active_defense ) || msg "${YELLOW}[!] $(tr_msg defense_mount_fail)${NC}"
    # O6 (final round): adopt this standalone node into users.d
    # before the snapshot + subscription refresh below (same
    # D1/S2-NEW-03 pattern as the combo deployers): the export
    # reads registries only, so without this the new node never
    # reached uri-list.txt until a multi-user menu visit + E.
    users_reg_ensure sing-box "$tag" >/dev/null 2>&1 || true
    auto_backup_silent "post-deployment snapshot: tuic" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    # S2-NEW-03: refresh the subscription export so the deployed node
    # set is what subscribers see; without this the files keep serving
    # dead links until menu E. Best-effort (see helper): the deploy
    # already committed, so an export failure warns but must not fail it.
    refresh_subscription_after_deploy || true
}


# Snell-V6 deployment (sing-box only; sing-box >= 1.14.0).
# Same shape as deploy_singbox_tuic: standalone inbound merged into the
# live sing-box config by tag, `sing-box check` first. No TLS cert is
# needed (PSK auth); the firewall opens both TCP and UDP because the
# v6 inbound also listens on UDP on the same port. Clients on Snell
# v1-v4 cannot connect to a v6 node (different wire protocol; v6
# replaces obfuscation with traffic shaping), so the deploy prints
# the compatibility note after the links.
# Snell-V6 share links (pure; stdout is the contract, asserted in
# self-test): line 1 is the standard snell:// URI (Throne, sing-box
# clients), line 2 is the base64 form Shadowrocket expects. The psk
# is a UUID (36 chars, inside the 12-255 byte v6 range).
snell_links_for() { # $1=ip $2=port $3=psk
    local ip="${1:-}" port="${2:-}" psk="${3:-}" host='' b64=''
    host=$(uri_host "$ip")
    printf 'snell://%s@%s:%s?version=6&reuse=true&mode=default#Snell-V6\n' "$psk" "$host" "$port"
    b64=$(printf '%s' "chacha20-ietf-poly1305:${psk}@${host}:${port}" | base64 -w0 2>/dev/null || printf '%s' "chacha20-ietf-poly1305:${psk}@${host}:${port}" | base64 2>/dev/null | tr -d '\n')
    printf 'snell://%s?tfo=1&version=6&reuse=1&mode=default&udp=1#Snell-V6\n' "$b64"
}

deploy_singbox_snell() {
    local port uuid cfg='/etc/sing-box/config.json'
    local tag="${ABOX_DEPLOY_TAG:-snell-in}" tmp_json cfg_bak='' old_port=''
    # SX-TMP (M-1): $tmp_json holds the PSK and $cfg_bak a copy of the
    # live config (all credentials); die() exits the process, so only
    # an EXIT trap cleans them on the gate / post-install die paths
    # (same chained idiom as deploy_singbox_tuic). Restored on the
    # success path below, once both files are removed explicitly.
    local _sb_snell_prev_trap_exit='' _sb_snell_exit_trap_cmd='' _sb_snell_old_cmd=''
    _sb_snell_prev_trap_exit=$(trap -p EXIT || true)
    _sb_snell_exit_trap_cmd='local _ec=$?; [[ -n "${tmp_json:-}" ]] && rm -f -- "$tmp_json" 2>/dev/null; [[ -n "${cfg_bak:-}" ]] && rm -f -- "$cfg_bak" 2>/dev/null; [[ -n "${tmp_cfg:-}" ]] && rm -f -- "$tmp_cfg" 2>/dev/null; [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null; (exit "$_ec")'
    if [[ -n "$_sb_snell_prev_trap_exit" ]]; then
        _sb_snell_old_cmd="${_sb_snell_prev_trap_exit#trap -- }"
        _sb_snell_old_cmd="${_sb_snell_old_cmd% EXIT}"
        _sb_snell_exit_trap_cmd="$_sb_snell_exit_trap_cmd; eval $_sb_snell_old_cmd"
    fi
    trap "$_sb_snell_exit_trap_cmd" EXIT
    clear; msg "${BOLD}${GREEN}$(tr_msg snell_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check

    # Upstream picks a random port (10000-65535); offer a random one in
    # the 20000-55000 range as the prompt default.
    local def_port=''
    def_port=$(shuf -i 20000-55000 -n 1 2>/dev/null || printf '35152')
    port=$(prompt_validated "$(tr_msg snell_port_prompt)" port "$def_port" tcp) || die 'Snell port input failed.'
    uuid=$(generate_robust_uuid) || die 'Snell PSK generation failed.'

    # Minimal sing-box install when the binary is missing.
    # S1-Low-B (final-round follow-up): arm the same [fetch] segment
    # guard as the main-stack deploys (B-C2), so a hung core download
    # here is bounded by the 300s budget and logged the same way.
    abox_fetch_guard_start "sing-box snell"
    if [[ ! -x /usr/local/bin/sing-box ]]; then
        singbox_vendor_takeover_gate || die 'sing-box vendor takeover declined or backup failed.'
        local sb_tmp sb_tar sb_ext SB_PATH
        get_architecture
        sb_tmp=$(abox_mktemp_exec_dir A-Box-singbox-snell) || die "$(tr_msg dp_sb_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$sb_tmp"
        sb_tar="$sb_tmp/singbox_core.tar.gz"
        sb_ext="$sb_tmp/extract"
        mkdir -p "$sb_ext" || die "$(tr_msg dp_sb_extdir)"
        clear_core_release_resolution SagerNet/sing-box
        fetch_github_release SagerNet/sing-box singbox_core.tar.gz "$sb_tar"
        SB_PATH="$sb_ext/sing-box"
        extract_tar_regular_basename_safely "$sb_tar" sing-box "$SB_PATH" || die "$(tr_msg dp_sb_extract)"
        [[ -f "$SB_PATH" && ! -L "$SB_PATH" ]] || die "$(tr_msg dp_sb_bin)"
        chmod 755 "$SB_PATH" || die 'sing-box staged binary chmod failed.'
        "$SB_PATH" version >/dev/null 2>&1 || die 'sing-box staged binary execution check failed.'
        install_binary_atomically "$SB_PATH" /usr/local/bin/sing-box || die 'sing-box binary atomic install failed.'
        /usr/local/bin/sing-box version >/dev/null 2>&1 || die "$(tr_msg dp_sb_exec)"
        prepare_abox_runtime_config_dir sing-box /etc/sing-box || die 'sing-box config directory preparation failed.'
        rm -rf -- "$sb_tmp"
        ABOX_DEPLOY_TX_TMP=''
        # U31/U34: install the seed only when no usable config exists; an
        # existing valid config is kept and merged in place below.
        # R6C9-02: do NOT treat jq-reject as "needs seed": sing-box
        # accepts JSONC comments that jq rejects; seeding here would
        # overwrite a live commented config. A jq-invalid existing
        # config is kept and the merge below fails closed.
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
            install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        fi
        rm -f "$tmp_json"
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            write_file_atomically_from_stdin /etc/systemd/system/sing-box.service 644 <<'EOF_SVC' || die "$(tr_msg dp_sb_unit)"
# Managed by A-Box
[Unit]
Description=A-Box Sing-Box Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=abox-singbox
Group=abox-singbox
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
        else
            path_parent_chain_safe /etc/conf.d/sing-box || die "$(tr_msg dp_orc_parent)"
            mkdir -p /etc/conf.d || die "$(tr_msg dp_orc_dir)"
            write_file_atomically_from_stdin /etc/conf.d/sing-box 644 <<'EOF_SB_CONFD' || die "$(tr_msg dp_sb_confd)"
rc_ulimit="-n 1048576"
EOF_SB_CONFD
            write_file_atomically_from_stdin /etc/init.d/sing-box 755 <<'EOF_SVC' || die "$(tr_msg dp_sb_initd)"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Sing-Box Service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background="yes"
command_user="abox-singbox:abox-singbox"
capabilities="^cap_net_bind_service"
umask=077
pidfile="/run/sing-box.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
            chmod +x /etc/init.d/sing-box || die "$(tr_msg dp_sb_chmod)"
        fi
        prepare_abox_runtime_permissions sing-box || die "$(tr_msg dp_sb_runtime)"
    fi
    abox_fetch_guard_stop
    # R16-F08-01: a pre-existing binary does not imply a service unit
    # exists (same gap as R7-13 on the SOCKS5 path); ensure it here,
    # before the config merge and restart.
    ensure_singbox_service_unit || die "$(tr_msg dp_sb_unit)"
    # Snell v6 inbound needs sing-box >= 1.14.0. A fresh install gets
    # the pinned default (v1.14.8), but a box may already carry an
    # older binary; refuse rather than install a config the core
    # cannot parse.
    local _sb_ver='' _sb_cmp=''
    _sb_ver=$(core_version_from_output "$(/usr/local/bin/sing-box version 2>/dev/null | head -n 1)") || die "$(tr_msg snell_old_sb)"
    _sb_cmp=$(core_version_compare "$_sb_ver" 'v1.14.0') || die "$(tr_msg snell_old_sb)"
    (( _sb_cmp >= 0 )) || die "$(tr_msg snell_old_sb)"

    # R1-09-C01/R10C9-01: function-level seed: the in-branch seed only
    # runs when the binary was missing; a present binary with a missing
    # config must also be seeded before the merge below reads it.
    # Missing/empty/symlink only; a jq-invalid existing config is kept
    # and the merge fails closed, it is not silently seeded over.
    if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        rm -f "$tmp_json"
    fi

    # R30-M03: determine the listen address before any mutation.
    local listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    # LOW-2: uniqueness gate runs BEFORE any mutation, so a refused
    # redeploy leaves the live config byte-identical. Same guard as
    # TUIC/ShadowTLS: an independent inbound that merely shares $tag
    # must not be silently replaced by the merge below; only a single
    # genuine Snell inbound proceeds.
    # M-6 rescan: the live config may legally carry // or /* */
    # comments, which bare jq rejects. Strip once here; the
    # uniqueness gate below and the merge both read the stripped
    # copy. Write paths still target $cfg.
    local _cfg_stripped=''
    _cfg_stripped=$(mktemp /tmp/A-Box-cfg-stripped.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    # C04: capture the replaced inbound's port before the merge
    # discards it, so its firewall rules can be recycled below.
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        old_port=$(jq -r --arg t "$tag" 'first(.inbounds[]? | select(.tag==$t)) | (.listen_port // empty)' "$_cfg_stripped" 2>/dev/null || true)
    fi
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e --arg t "$tag" '.inbounds[]? | select(.tag==$t)' "$_cfg_stripped" >/dev/null 2>&1; then
        if jq -e --arg t "$tag" '[.inbounds[]? | select(.tag==$t)] as $same | (($same | length) == 1 and $same[0].type == "snell")' "$_cfg_stripped" >/dev/null 2>&1; then
            msg "${YELLOW}$(tr_msg snell_exists)${NC}"
        else
            die "Tag '$tag' is already used by an independent inbound (not a Snell inbound) or appears more than once; refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
    fi

    # Build the Snell inbound object. Snell is single-user: redeploy
    # replaces the psk (same as TUIC replacing the first user's creds).
    tmp_json=$(mktemp /tmp/A-Box-sb-snell-inbound.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jq -n --argjson port "$port" --rawfile psk <(printf '%s' "$uuid") --arg tag "$tag" --arg listen_addr "$listen_addr" \
        '{type:"snell",tag:$tag,listen:$listen_addr,listen_port:$port,version:6,psk:$psk,mode:"default"}' \
        > "$tmp_json" || die "$(tr_msg dp_snell_json)"

    local tmp_cfg
    tmp_cfg=$(mktemp /tmp/A-Box-singbox-cfg.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    if ! jq --slurpfile nb "$tmp_json" --arg t "$tag" \
            '.inbounds = (.inbounds // []) | .inbounds |= (map(select(.tag!=$t)) + $nb)' \
            "$_cfg_stripped" > "$tmp_cfg" 2>/dev/null; then
        rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_snell_update)"
    fi
    jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_json)"; }
    singbox_apply_loopback_guard "$tmp_cfg" || { rm -f "$tmp_cfg" "$tmp_json"; die 'sing-box loopback guard enforcement failed; refusing to install the unguarded config.'; }
    # D1 (gate extension): same merged-config port-collision gate as the
    # Trojan deploys (see check_merged_inbounds_no_port_conflict); runs
    # before `sing-box check`, which cannot be relied on to catch a
    # duplicate listen address/port.
    if ! check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box; then rm -f "$tmp_cfg" "$tmp_json"; die 'Refusing to install a config with two inbounds on the same address/port (see above); choose a different Snell port and run the deploy again.'; fi
    /usr/local/bin/sing-box check -c "$tmp_cfg" >/dev/null 2>&1 \
        || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_check)"; }
    cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak"; die 'Config backup failed; refusing to replace the live config without a backup.'; }
    install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f "$tmp_cfg" "$tmp_json"; restore_cfg_backup "$cfg_bak" "$cfg"; die "$(tr_msg dp_sb_cfg)"; }
    rm -f "$tmp_cfg" "$tmp_json"
    prepare_abox_runtime_permissions sing-box || { restore_cfg_backup "$cfg_bak" "$cfg"; die "$(tr_msg dp_sb_runtime)"; }
    restart_service_soft sing-box || { restore_cfg_backup "$cfg_bak" "$cfg"; die "$(tr_msg dp_sb_restart)"; }

    # Snell v6 listens on UDP on the same port too; open both.
    ( allowPort "$port" tcp ) || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tprintf dp_fw_allow "${port}/tcp")"; }
    ( allowPort "$port" udp ) || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; _recycle_port_rules_if_unused "$port" "$cfg" 2>/dev/null || true; die "$(tprintf dp_fw_allow "${port}/udp")"; }
    save_firewall_rules || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || msg "${RED}[!] $(tr_msg rollback_restart_fail)${NC}"; _recycle_port_rules_if_unused "$port" "$cfg" 2>/dev/null || true; die "$(tr_msg pi_fw_persist_fail)"; }
    ensure_service_running_soft sing-box || die "$(tr_msg dp_sb_restart)"
    # C04: recycle the replaced port's rules only after ensure
    # succeeds -- an ensure failure (config rollback on the xray
    # path) must keep the old port's rules. Shared ports survive;
    # helper fails closed.
    if [[ "$old_port" =~ ^[0-9]+$ && "$old_port" != "$port" ]]; then
        _recycle_port_rules_if_unused "$old_port" "$cfg" 2>/dev/null || true
    fi
    rm -f -- "$cfg_bak"
    [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null
    trap - EXIT
    restore_saved_trap EXIT "$_sb_snell_prev_trap_exit"
    set_desired_state RUNNING || die "$(tr_msg dp_desired_sb)"

    local pub_ip
    pub_ip=$(read_cached_public_ip 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip=$(get_public_ip_fresh 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip='<server-ip>'
    local link1='' link2=''
    { IFS= read -r link1; IFS= read -r link2; } < <(snell_links_for "$pub_ip" "$port" "$uuid")
    msg "${GREEN}$(tr_msg snell_done)${NC}"
    msg "$link1"
    msg "$link2"
    generate_qr "$link1"
    msg "${YELLOW}$(tr_msg snell_compat)${NC}"
    register_standalone_link "${ABOX_DEPLOY_STEM:-snell}" "$(tprintf sl_node_port 'Snell-V6' "$port")" "$link1" "$link2"
    ( setup_active_defense ) || msg "${YELLOW}[!] $(tr_msg defense_mount_fail)${NC}"
    # O6 (final round): adopt this standalone node into users.d
    # before the snapshot + subscription refresh below (same
    # D1/S2-NEW-03 pattern as the combo deployers): the export
    # reads registries only, so without this the new node never
    # reached uri-list.txt until a multi-user menu visit + E.
    users_reg_ensure sing-box "$tag" >/dev/null 2>&1 || true
    auto_backup_silent "post-deployment snapshot: snell" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    # S2-NEW-03: refresh the subscription export so the deployed node
    # set is what subscribers see; without this the files keep serving
    # dead links until menu E. Best-effort (see helper): the deploy
    # already committed, so an export failure warns but must not fail it.
    refresh_subscription_after_deploy || true
}


# AnyTLS deployment (sing-box only; Xray has no AnyTLS inbound).
# AnyTLS + REALITY, same shape as deploy_singbox_trojan_landing: standalone
# inbound merged into the live sing-box config by tag, `sing-box check` first.
deploy_singbox_anytls() {
    local port pass sni pk pbk sid cfg='/etc/sing-box/config.json'
    local tag="${ABOX_DEPLOY_TAG:-anytls-in}" tmp_json cfg_bak='' old_port=''
    # SX-TMP (M-1): $tmp_json holds the cleartext password / REALITY
    # private key and $cfg_bak a copy of the live config (all
    # credentials); die() exits the process, so only an EXIT trap
    # cleans them on the gate / post-install die paths (same chained
    # idiom as deploy_socks5_landing). Restored on the success path
    # below, once both files are removed explicitly. The trap saves
    # $? in _ec first and restores it with (exit "$_ec") before
    # chaining the previous trap, so the outer trap still sees the
    # real exit code instead of the cleanup's status.
    local _sb_anytls_prev_trap_exit='' _sb_anytls_exit_trap_cmd='' _sb_anytls_old_cmd=''
    _sb_anytls_prev_trap_exit=$(trap -p EXIT || true)
    _sb_anytls_exit_trap_cmd='local _ec=$?; [[ -n "${tmp_json:-}" ]] && rm -f -- "$tmp_json" 2>/dev/null; [[ -n "${cfg_bak:-}" ]] && rm -f -- "$cfg_bak" 2>/dev/null; [[ -n "${tmp_cfg:-}" ]] && rm -f -- "$tmp_cfg" 2>/dev/null; [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null; (exit "$_ec")'
    if [[ -n "$_sb_anytls_prev_trap_exit" ]]; then
        _sb_anytls_old_cmd="${_sb_anytls_prev_trap_exit#trap -- }"
        _sb_anytls_old_cmd="${_sb_anytls_old_cmd% EXIT}"
        _sb_anytls_exit_trap_cmd="$_sb_anytls_exit_trap_cmd; eval $_sb_anytls_old_cmd"
    fi
    trap "$_sb_anytls_exit_trap_cmd" EXIT
    clear; msg "${BOLD}${GREEN}$(tr_msg anytls_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check

    port=$(prompt_validated "$(tr_msg anytls_port_prompt)" port '443') || die 'AnyTLS port input failed.'
    IFS= read -r -p "$(tr_msg anytls_pass_prompt)" pass || die "$(tr_msg pi_input_closed)"
    if [[ -z "$pass" ]]; then
        pass=$(rand_alnum 16) || die 'AnyTLS password generation failed.'
        [[ -n "$pass" ]] || die 'AnyTLS password generation failed.'
    fi

    # Minimal sing-box install when the binary is missing.
    # S1-Low-B (final-round follow-up): arm the same [fetch] segment
    # guard as the main-stack deploys (B-C2), so a hung core download
    # here is bounded by the 300s budget and logged the same way.
    abox_fetch_guard_start "sing-box anytls"
    if [[ ! -x /usr/local/bin/sing-box ]]; then
        singbox_vendor_takeover_gate || die 'sing-box vendor takeover declined or backup failed.'
        local sb_tmp sb_tar sb_ext SB_PATH
        get_architecture
        sb_tmp=$(abox_mktemp_exec_dir A-Box-singbox-anytls) || die "$(tr_msg dp_sb_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$sb_tmp"
        sb_tar="$sb_tmp/singbox_core.tar.gz"
        sb_ext="$sb_tmp/extract"
        mkdir -p "$sb_ext" || die "$(tr_msg dp_sb_extdir)"
        clear_core_release_resolution SagerNet/sing-box
        fetch_github_release SagerNet/sing-box singbox_core.tar.gz "$sb_tar"
        SB_PATH="$sb_ext/sing-box"
        extract_tar_regular_basename_safely "$sb_tar" sing-box "$SB_PATH" || die "$(tr_msg dp_sb_extract)"
        [[ -f "$SB_PATH" && ! -L "$SB_PATH" ]] || die "$(tr_msg dp_sb_bin)"
        chmod 755 "$SB_PATH" || die 'sing-box staged binary chmod failed.'
        "$SB_PATH" version >/dev/null 2>&1 || die 'sing-box staged binary execution check failed.'
        install_binary_atomically "$SB_PATH" /usr/local/bin/sing-box || die 'sing-box binary atomic install failed.'
        /usr/local/bin/sing-box version >/dev/null 2>&1 || die "$(tr_msg dp_sb_exec)"
        prepare_abox_runtime_config_dir sing-box /etc/sing-box || die 'sing-box config directory preparation failed.'
        rm -rf -- "$sb_tmp"
        ABOX_DEPLOY_TX_TMP=''
        # U31/U34: install the seed only when no usable config exists; an
        # existing valid config is kept and merged in place below.
        # R6C9-02: do NOT treat jq-reject as "needs seed": sing-box
        # accepts JSONC comments that jq rejects; seeding here would
        # overwrite a live commented config. A jq-invalid existing
        # config is kept and the merge below fails closed.
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
            install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        fi
        rm -f "$tmp_json"
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            write_file_atomically_from_stdin /etc/systemd/system/sing-box.service 644 <<'EOF_SVC' || die "$(tr_msg dp_sb_unit)"
# Managed by A-Box
[Unit]
Description=A-Box Sing-Box Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=abox-singbox
Group=abox-singbox
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
        else
            path_parent_chain_safe /etc/conf.d/sing-box || die "$(tr_msg dp_orc_parent)"
            mkdir -p /etc/conf.d || die "$(tr_msg dp_orc_dir)"
            write_file_atomically_from_stdin /etc/conf.d/sing-box 644 <<'EOF_SB_CONFD' || die "$(tr_msg dp_sb_confd)"
rc_ulimit="-n 1048576"
EOF_SB_CONFD
            write_file_atomically_from_stdin /etc/init.d/sing-box 755 <<'EOF_SVC' || die "$(tr_msg dp_sb_initd)"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Sing-Box Service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background="yes"
command_user="abox-singbox:abox-singbox"
capabilities="^cap_net_bind_service"
umask=077
pidfile="/run/sing-box.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
            chmod +x /etc/init.d/sing-box || die "$(tr_msg dp_sb_chmod)"
        fi
        prepare_abox_runtime_permissions sing-box || die "$(tr_msg dp_sb_runtime)"
    fi
    abox_fetch_guard_stop
    # R16-F08-01: a pre-existing binary does not imply a service unit
    # exists (same gap as R7-13 on the SOCKS5 path); ensure it here,
    # before the config merge and restart.
    ensure_singbox_service_unit || die "$(tr_msg dp_sb_unit)"

    # R1-09-C01/R10C9-01: function-level seed: the in-branch seed only
    # runs when the binary was missing; a present binary with a missing
    # config must also be seeded before the merge below reads it.
    # Missing/empty/symlink only; a jq-invalid existing config is kept
    # and the merge fails closed, it is not silently seeded over.
    if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        rm -f "$tmp_json"
    fi

    # Reality keypair + SNI (reuse A-Box flow).
    local keypair
    keypair=$(/usr/local/bin/sing-box generate reality-keypair) || die "$(tr_msg dp_sb_keypair)"
    IFS=$'\t' read -r pk pbk < <(parse_x25519_keypair_output "$keypair") || die "$(tr_msg dp_sb_keyparse)"
    [[ -n "${pk:-}" && -n "${pbk:-}" ]] || die "$(tr_msg dp_sb_keyempty)"
    sid=$(openssl rand -hex 4 | tr -d '\n\r') || die "$(tr_msg dp_shortid)"
    # FAIL-1: capture via file, not $(...), so ABOX_SNI_PROMPT_EXPLICIT
    # (typed vs auto-accepted) survives for the verification gate below.
    local _sni_tmp=''
    _sni_tmp=$(mktemp /tmp/A-Box-sni-choice.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    sni_prompt_or_auto 'AnyTLS' > "$_sni_tmp" || { rm -f -- "$_sni_tmp"; die "No verified SNI candidate available; refusing to deploy with an empty SNI."; }
    sni=$(cat -- "$_sni_tmp"); rm -f -- "$_sni_tmp"
    valid_sni "$sni" || die "No verified SNI candidate available; refusing to deploy with an empty SNI."

    # M-1: uniqueness gate runs BEFORE $tmp_json is written, so a
    # refused redeploy leaves no secret temp file behind.
    # R30-M02: same guard as ShadowTLS (2dh): an independent inbound
    # that merely shares $tag must not be silently replaced by the
    # merge below; only a single genuine AnyTLS inbound proceeds.
    # R-1 (SX-F1 same-shape): uniqueness gate, not an existence
    # check -- a duplicated tag refuses, because the merge below
    # deletes the whole tag group.
    # M-6 rescan: the live config may legally carry // or /* */
    # comments, which bare jq rejects. Strip once here; the
    # uniqueness gate below and the merge both read the stripped
    # copy. Write paths still target $cfg.
    local _cfg_stripped=''
    _cfg_stripped=$(mktemp /tmp/A-Box-cfg-stripped.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    # C04: capture the replaced inbound's port before the merge
    # discards it, so its firewall rules can be recycled below.
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        old_port=$(jq -r --arg t "$tag" 'first(.inbounds[]? | select(.tag==$t)) | (.listen_port // empty)' "$_cfg_stripped" 2>/dev/null || true)
    fi
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e --arg t "$tag" '.inbounds[]? | select(.tag==$t)' "$_cfg_stripped" >/dev/null 2>&1; then
        if jq -e --arg t "$tag" '[.inbounds[]? | select(.tag==$t)] as $same | (($same | length) == 1 and $same[0].type == "anytls")' "$_cfg_stripped" >/dev/null 2>&1; then
            msg "${YELLOW}$(tr_msg anytls_exists)${NC}"
        else
            die "Tag '$tag' is already used by an independent inbound (not an AnyTLS inbound) or appears more than once; refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
    fi
    # Build the anytls+reality inbound object.
    local listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    tmp_json=$(mktemp /tmp/A-Box-sb-anytls-inbound.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jq -n --argjson port "$port" --rawfile pass <(printf '%s' "$pass") --arg sni "$sni" --arg tag "$tag" --arg listen_addr "$listen_addr" \
        --rawfile pk <(printf '%s' "$pk") --rawfile sid <(printf '%s' "$sid") \
        '{type:"anytls",tag:$tag,listen:$listen_addr,listen_port:$port,
          users:[{name:"main",password:$pass}],
          tls:{enabled:true,server_name:$sni,
            reality:{enabled:true,handshake:{server:$sni,server_port:443},private_key:$pk,short_id:[$sid]}}}' \
        > "$tmp_json" || die "$(tr_msg dp_anytls_json)"

    local tmp_cfg
    tmp_cfg=$(mktemp /tmp/A-Box-singbox-cfg.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    if ! jq --arg t "$tag" --slurpfile nb "$tmp_json" \
            '.inbounds = (.inbounds // [])
             | (.inbounds | map(select(.tag==$t))) as $old
             | .inbounds |= (
                 map(select(.tag!=$t))
                 + [
                     $nb[] as $new
                     | (
                         ($old | map(select(.tag==$new.tag)) | first) as $ex
                         | if ($ex and ($ex.users | type == "array") and ($ex.users | length) > 1
                                and ($new.users | type == "array") and ($new.users | length) > 0) then
                               $new | .users = ([$new.users[0]] + $ex.users[1:])
                           else $new
                           end
                       )
                   ]
               )' \
            "$_cfg_stripped" > "$tmp_cfg" 2>/dev/null; then
        rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_anytls_update)"
    fi
    jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_json)"; }
    singbox_apply_loopback_guard "$tmp_cfg" || { rm -f "$tmp_cfg" "$tmp_json"; die 'sing-box loopback guard enforcement failed; refusing to install the unguarded config.'; }
    # D1 (gate extension): same merged-config port-collision gate as the
    # Trojan deploys (see check_merged_inbounds_no_port_conflict); runs
    # before `sing-box check`, which cannot be relied on to catch a
    # duplicate listen address/port.
    if ! check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box; then rm -f "$tmp_cfg" "$tmp_json"; die 'Refusing to install a config with two inbounds on the same address/port (see above); choose a different AnyTLS port and run the deploy again.'; fi
    /usr/local/bin/sing-box check -c "$tmp_cfg" >/dev/null 2>&1 \
        || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_check)"; }
    cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak"; die 'Config backup failed; refusing to replace the live config without a backup.'; }
    install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_cfg)"; }
    rm -f "$tmp_cfg" "$tmp_json"
    prepare_abox_runtime_permissions sing-box || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; die "$(tr_msg dp_sb_runtime)"; }
    restart_service_soft sing-box || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tr_msg dp_sb_restart)"; }

    ( allowPort "$port" tcp ) || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tprintf dp_fw_allow "${port}/tcp")"; }
    save_firewall_rules || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; _recycle_port_rules_if_unused "$port" "$cfg" 2>/dev/null || true; die "$(tr_msg pi_fw_persist_fail)"; }
    ensure_service_running_soft sing-box || die "$(tr_msg dp_sb_restart)"
    # C04: recycle the replaced port's rules only after ensure
    # succeeds -- an ensure failure (config rollback on the xray
    # path) must keep the old port's rules. Shared ports survive;
    # helper fails closed.
    if [[ "$old_port" =~ ^[0-9]+$ && "$old_port" != "$port" ]]; then
        _recycle_port_rules_if_unused "$old_port" "$cfg" 2>/dev/null || true
    fi
    rm -f -- "$cfg_bak"
    [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null
    trap - EXIT
    restore_saved_trap EXIT "$_sb_anytls_prev_trap_exit"
    set_desired_state RUNNING || die "$(tr_msg dp_desired_sb)"

    # FAIL-1: end-to-end Reality verification before reporting success
    # (auto SNI swaps candidates, explicit SNI only reports; failure
    # keeps the inbound but returns nonzero and skips the
    # last-successful SNI record).
    local _rv_failed=0 _RV_CORE='sing-box' _RV_SVC='sing-box'
    reality_verify_deploy sing-box anytls "$port" "$sni" "$pbk" "$sid" "$pass" tcp "${ABOX_SNI_PROMPT_EXPLICIT:-0}" _reality_rewrite_standalone || _rv_failed=1

    local pub_ip
    pub_ip=$(read_cached_public_ip 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip=$(get_public_ip_fresh 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip='<server-ip>'
    local link="anytls://$(urlencode "$pass")@$(uri_host "$pub_ip"):${port}?security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}#AnyTLS-Reality"
    (( _rv_failed == 0 )) && msg "${GREEN}$(tr_msg anytls_done)${NC}"
    msg "$link"
    generate_qr "$link"
    register_standalone_link "${ABOX_DEPLOY_STEM:-anytls}" "$(tprintf sl_node_port 'AnyTLS-Reality' "$port")" "$link"
    # FAIL-1: only a handshake-verified SNI is recorded as successful.
    (( _rv_failed == 0 )) && { sni_save_last_successful "$sni" "$port" || true; }
    ( setup_active_defense ) || msg "${YELLOW}[!] $(tr_msg defense_mount_fail)${NC}"
    # O6 (final round): adopt this standalone node into users.d
    # before the snapshot + subscription refresh below (same
    # D1/S2-NEW-03 pattern as the combo deployers): the export
    # reads registries only, so without this the new node never
    # reached uri-list.txt until a multi-user menu visit + E.
    users_reg_ensure sing-box "$tag" >/dev/null 2>&1 || true
    auto_backup_silent "post-deployment snapshot: anytls" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    # S2-NEW-03: refresh the subscription export so the deployed node
    # set is what subscribers see; without this the files keep serving
    # dead links until menu E. Best-effort (see helper): the deploy
    # already committed, so an export failure warns but must not fail it.
    refresh_subscription_after_deploy || true
    # FAIL-1: Reality not verified = not a full success.
    (( _rv_failed == 0 )) || return 1
}



deploy_singbox_shadowtls() {
    local port pass inner sni cfg='/etc/sing-box/config.json'
    local tag="${ABOX_DEPLOY_TAG:-shadowtls-in}" tmp_json old_port=''
    local itag='shadowtls-ss'; [[ "$tag" != 'shadowtls-in' ]] && itag="${tag}-ss"
    # SX-TMP (M-1): $tmp_json holds the cleartext password / REALITY
    # private key and $cfg_bak a copy of the live config (all
    # credentials); die() exits the process, so only an EXIT trap
    # cleans them on the gate / post-install die paths (same chained
    # idiom as deploy_socks5_landing). Restored on the success path
    # below, once both files are removed explicitly. The trap saves
    # $? in _ec first and restores it with (exit "$_ec") before
    # chaining the previous trap, so the outer trap still sees the
    # real exit code instead of the cleanup's status.
    local _sb_sh_prev_trap_exit='' _sb_sh_exit_trap_cmd='' _sb_sh_old_cmd=''
    _sb_sh_prev_trap_exit=$(trap -p EXIT || true)
    _sb_sh_exit_trap_cmd='local _ec=$?; [[ -n "${tmp_json:-}" ]] && rm -f -- "$tmp_json" 2>/dev/null; [[ -n "${cfg_bak:-}" ]] && rm -f -- "$cfg_bak" 2>/dev/null; [[ -n "${tmp_cfg:-}" ]] && rm -f -- "$tmp_cfg" 2>/dev/null; [[ -n "${_jq_cfg:-}" ]] && (( ${_jq_tmp:-0} == 1 )) && rm -f -- "$_jq_cfg" 2>/dev/null; (exit "$_ec")'
    if [[ -n "$_sb_sh_prev_trap_exit" ]]; then
        _sb_sh_old_cmd="${_sb_sh_prev_trap_exit#trap -- }"
        _sb_sh_old_cmd="${_sb_sh_old_cmd% EXIT}"
        _sb_sh_exit_trap_cmd="$_sb_sh_exit_trap_cmd; eval $_sb_sh_old_cmd"
    fi
    trap "$_sb_sh_exit_trap_cmd" EXIT
    clear; msg "${BOLD}${GREEN}$(tr_msg shadowtls_title)${NC}"
    init_system_environment
    load_optional_abox_env_or_die
    light_preflight_check

    port=$(prompt_validated "$(tr_msg shadowtls_port_prompt)" port '443') || die 'ShadowTLS port input failed.'
    IFS= read -r -p "$(tr_msg shadowtls_pass_prompt)" pass || die "$(tr_msg pi_input_closed)"
    if [[ -z "$pass" ]]; then
        pass=$(rand_alnum 16) || die 'ShadowTLS password generation failed.'
        [[ -n "$pass" ]] || die 'ShadowTLS password generation failed.'
    fi
    inner=$(openssl rand -base64 16 | tr -d '\n\r') || die 'ShadowTLS SS password generation failed.'
    [[ -n "$inner" ]] || die 'ShadowTLS SS password generation failed.'

    # Minimal sing-box install when the binary is missing.
    # S1-Low-B (final-round follow-up): arm the same [fetch] segment
    # guard as the main-stack deploys (B-C2), so a hung core download
    # here is bounded by the 300s budget and logged the same way.
    abox_fetch_guard_start "sing-box shadowtls"
    if [[ ! -x /usr/local/bin/sing-box ]]; then
        singbox_vendor_takeover_gate || die 'sing-box vendor takeover declined or backup failed.'
        local sb_tmp sb_tar sb_ext SB_PATH
        get_architecture
        sb_tmp=$(abox_mktemp_exec_dir A-Box-singbox-shadowtls) || die "$(tr_msg dp_sb_tmpdir)"
        ABOX_DEPLOY_TX_TMP="$sb_tmp"
        sb_tar="$sb_tmp/singbox_core.tar.gz"
        sb_ext="$sb_tmp/extract"
        mkdir -p "$sb_ext" || die "$(tr_msg dp_sb_extdir)"
        clear_core_release_resolution SagerNet/sing-box
        fetch_github_release SagerNet/sing-box singbox_core.tar.gz "$sb_tar"
        SB_PATH="$sb_ext/sing-box"
        extract_tar_regular_basename_safely "$sb_tar" sing-box "$SB_PATH" || die "$(tr_msg dp_sb_extract)"
        [[ -f "$SB_PATH" && ! -L "$SB_PATH" ]] || die "$(tr_msg dp_sb_bin)"
        chmod 755 "$SB_PATH" || die 'sing-box staged binary chmod failed.'
        "$SB_PATH" version >/dev/null 2>&1 || die 'sing-box staged binary execution check failed.'
        install_binary_atomically "$SB_PATH" /usr/local/bin/sing-box || die 'sing-box binary atomic install failed.'
        /usr/local/bin/sing-box version >/dev/null 2>&1 || die "$(tr_msg dp_sb_exec)"
        prepare_abox_runtime_config_dir sing-box /etc/sing-box || die 'sing-box config directory preparation failed.'
        rm -rf -- "$sb_tmp"
        ABOX_DEPLOY_TX_TMP=''
        # U31/U34: install the seed only when no usable config exists; an
        # existing valid config is kept and merged in place below.
        # R6C9-02: do NOT treat jq-reject as "needs seed": sing-box
        # accepts JSONC comments that jq rejects; seeding here would
        # overwrite a live commented config. A jq-invalid existing
        # config is kept and the merge below fails closed.
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
            install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        fi
        rm -f "$tmp_json"
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            write_file_atomically_from_stdin /etc/systemd/system/sing-box.service 644 <<'EOF_SVC' || die "$(tr_msg dp_sb_unit)"
# Managed by A-Box
[Unit]
Description=A-Box Sing-Box Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=abox-singbox
Group=abox-singbox
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
NoNewPrivileges=true
PrivateTmp=true
Restart=always
RestartSec=10
LimitNOFILE=1048576
LimitNPROC=1048576

[Install]
WantedBy=multi-user.target
EOF_SVC
        else
            path_parent_chain_safe /etc/conf.d/sing-box || die "$(tr_msg dp_orc_parent)"
            mkdir -p /etc/conf.d || die "$(tr_msg dp_orc_dir)"
            write_file_atomically_from_stdin /etc/conf.d/sing-box 644 <<'EOF_SB_CONFD' || die "$(tr_msg dp_sb_confd)"
rc_ulimit="-n 1048576"
EOF_SB_CONFD
            write_file_atomically_from_stdin /etc/init.d/sing-box 755 <<'EOF_SVC' || die "$(tr_msg dp_sb_initd)"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Sing-Box Service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background="yes"
command_user="abox-singbox:abox-singbox"
capabilities="^cap_net_bind_service"
umask=077
pidfile="/run/sing-box.pid"
depend() { need net; }
start_pre() {
    if [ -e /etc/init.d/A-Box-firewall ] && [ ! -f /run/A-Box-firewall.ok ]; then
        printf '%s\n' 'A-Box: firewall rules not restored (/run/A-Box-firewall.ok missing); run: rc-service A-Box-firewall restart' >&2
        return 1
    fi
    return 0
}
EOF_SVC
            chmod +x /etc/init.d/sing-box || die "$(tr_msg dp_sb_chmod)"
        fi
        prepare_abox_runtime_permissions sing-box || die "$(tr_msg dp_sb_runtime)"
    fi
    abox_fetch_guard_stop
    # R16-F08-01: a pre-existing binary does not imply a service unit
    # exists (same gap as R7-13 on the SOCKS5 path); ensure it here,
    # before the config merge and restart.
    ensure_singbox_service_unit || die "$(tr_msg dp_sb_unit)"

    # R1-09-C01/R10C9-01: function-level seed: the in-branch seed only
    # runs when the binary was missing; a present binary with a missing
    # config must also be seeded before the merge below reads it.
    # Missing/empty/symlink only; a jq-invalid existing config is kept
    # and the merge fails closed, it is not silently seeded over.
    if [[ ! -f "$cfg" || -L "$cfg" || ! -s "$cfg" ]]; then
        tmp_json=$(mktemp /tmp/A-Box-singbox-seed.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        jq -n '{log:{level:"warn",timestamp:true,output:"/var/log/A-Box-singbox.log"},inbounds:[],outbounds:[{type:"direct",tag:"direct"}]}' > "$tmp_json" \
            || die "$(tr_msg dp_sb_seed)"
        install_file_atomically "$tmp_json" "$cfg" 600 || die "$(tr_msg dp_sb_cfg)"
        rm -f "$tmp_json"
    fi

    sni=$(sni_prompt_or_auto 'ShadowTLS')
    valid_sni "$sni" || die "No verified SNI candidate available; refusing to deploy with an empty SNI."

    # shadowtls v3 (strict) detouring to a loopback-only SS-2022 inbound that
    # has no listen_port of its own (reachable only through the detour).
    local listen_addr
    listen_addr=$(wildcard_listen_address) || die 'Failed to determine the wildcard listen address.'
    # M-6-rescan (D-leg): read the live config through a JSONC-stripped
    # snapshot (same _jq_cfg pattern as users_adopt): raw jq on a
    # commented config fails the uniqueness gates AND the merge below.
    # The snapshot is taken after the seed above, so it is current for
    # both; the merge input switches to it as well. On strip failure
    # fall back to the raw file (strip failure != read failure);
    # _jq_tmp marks whether _jq_cfg is a temp file (safe to delete).
    local _jq_cfg='' _jq_tmp=0
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        _jq_cfg=$(mktemp /tmp/A-Box-sb-shadowtls-json.XXXXXX) || _jq_cfg=''
        if [[ -n "$_jq_cfg" ]] && jsonc_strip_comments "$cfg" > "$_jq_cfg" 2>/dev/null; then
            _jq_tmp=1
        else
            [[ -n "$_jq_cfg" ]] && rm -f -- "$_jq_cfg"
            _jq_cfg="$cfg"
        fi
    else
        _jq_cfg="$cfg"
    fi
    # C04: capture the replaced inbound's port before the merge
    # discards it, so its firewall rules can be recycled below.
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        old_port=$(jq -r --arg t "$tag" 'first(.inbounds[]? | select(.tag==$t)) | (.listen_port // empty)' "$_jq_cfg" 2>/dev/null || true)
    fi
    # M-1: uniqueness gate runs BEFORE $tmp_json is written, so a
    # refused redeploy leaves no secret temp file behind.
    # 2dh: same guard as R14C9-01, for the outer tag. An independent
    # inbound that merely shares $tag must not be silently replaced by
    # the merge below; only a single existing ShadowTLS pair (or an
    # unoccupied tag) proceeds. The "updating its config" notice is
    # shown only for the genuine pair.
    # R-1 (SX-F1 same-shape): uniqueness gate, not an existence
    # check -- a duplicated tag refuses, because the merge below
    # deletes the whole tag group.
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e --arg t "$tag" '.inbounds[]? | select(.tag==$t)' "$_jq_cfg" >/dev/null 2>&1; then
        if jq -e --arg t "$tag" --arg it "$itag" '[.inbounds[]? | select(.tag==$t)] as $same | (($same | length) == 1 and $same[0].type == "shadowtls" and $same[0].detour == $it)' "$_jq_cfg" >/dev/null 2>&1; then
            msg "${YELLOW}$(tr_msg shadowtls_exists)${NC}"
        else
            die "Tag '$tag' is already used by an independent inbound (not part of a ShadowTLS pair with '$itag') or appears more than once; refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
    fi
    # R14C9-01: refuse if the companion tag is already used by an inbound
    # that is not part of the existing ShadowTLS pair with $tag; the merge
    # below would otherwise silently destroy that independent inbound.
    # A jq read failure (invalid config) skips the check and lets the
    # merge fail closed as before; only a confirmed conflict refuses.
    if jq -e --arg it "$itag" '.inbounds[]? | select(.tag==$it)' "$_jq_cfg" >/dev/null 2>&1; then
        if ! jq -e --arg t "$tag" --arg it "$itag" '.inbounds[]? | select(.tag==$t and .type=="shadowtls" and .detour==$it)' "$_jq_cfg" >/dev/null 2>&1; then
            die "Companion tag '$itag' is already used by an independent inbound (not part of a ShadowTLS pair with '$tag'); refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
        # R-1 (SX-F1 same-shape): the pair check above is an existence
        # check; a duplicated companion tag still passes it, and the
        # merge below deletes the whole companion group. Require
        # exactly one companion object of type shadowsocks.
        if ! jq -e --arg it "$itag" '[.inbounds[]? | select(.tag==$it)] as $same | (($same | length) == 1 and $same[0].type == "shadowsocks")' "$_jq_cfg" >/dev/null 2>&1; then
            die "Companion tag '$itag' is already used by an independent inbound (not part of a ShadowTLS pair with '$tag') or appears more than once; refusing to replace it. Remove or rename that inbound, or deploy with a different tag."
        fi
    fi
    tmp_json=$(mktemp /tmp/A-Box-sb-shadowtls-inbound.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jq -n --argjson port "$port" --rawfile pass <(printf '%s' "$pass") --rawfile inner <(printf '%s' "$inner") --arg sni "$sni" --arg tag "$tag" --arg itag "$itag" --arg listen_addr "$listen_addr" \
        '({type:"shadowtls",tag:$tag,listen:$listen_addr,listen_port:$port,version:3,strict_mode:true,
           users:[{password:$pass}],handshake:{server:$sni,server_port:443},detour:$itag}),
         ({type:"shadowsocks",tag:$itag,listen:"127.0.0.1",network:"tcp",
           method:"2022-blake3-aes-128-gcm",password:$inner,multiplex:{enabled:true,padding:true}})' \
        > "$tmp_json" || die "$(tr_msg dp_shadowtls_json)"

    local tmp_cfg cfg_bak=''
    tmp_cfg=$(mktemp /tmp/A-Box-singbox-cfg.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    if ! jq --slurpfile nb "$tmp_json" --arg t "$tag" --arg it "$itag" \
            '.inbounds = (.inbounds // [])
             | (.inbounds | map(select(.tag==$t or .tag==$it))) as $old
             | .inbounds |= (
                 map(select(.tag!=$t and .tag!=$it))
                 + [
                     $nb[] as $new
                     | (
                         ($old | map(select(.tag==$new.tag)) | first) as $ex
                         | if ($ex and ($ex.users | type == "array") and ($ex.users | length) > 1
                                and ($new.users | type == "array") and ($new.users | length) > 0) then
                               $new | .users = ([$new.users[0]] + $ex.users[1:])
                           else $new
                           end
                       )
                   ]
               )' \
            "$_jq_cfg" > "$tmp_cfg" 2>/dev/null; then
        rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_shadowtls_update)"
    fi
    jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_json)"; }
    singbox_apply_loopback_guard "$tmp_cfg" || { rm -f "$tmp_cfg" "$tmp_json"; die 'sing-box loopback guard enforcement failed; refusing to install the unguarded config.'; }
    # D1 (gate extension): same merged-config port-collision gate as the
    # Trojan deploys (see check_merged_inbounds_no_port_conflict); runs
    # before `sing-box check`, which cannot be relied on to catch a
    # duplicate listen address/port.
    if ! check_merged_inbounds_no_port_conflict "$tmp_cfg" sing-box; then rm -f "$tmp_cfg" "$tmp_json"; die 'Refusing to install a config with two inbounds on the same address/port (see above); choose a different ShadowTLS port and run the deploy again.'; fi
    /usr/local/bin/sing-box check -c "$tmp_cfg" >/dev/null 2>&1 \
        || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_check)"; }
    if [[ -f "$cfg" && ! -L "$cfg" ]]; then
        cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || die "$(tr_msg dp_tmpfile)"
        cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak"; cfg_bak=''; die 'Config backup failed; refusing to replace the live config without a backup.'; }
    fi
    install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f "$tmp_cfg" "$tmp_json"; [[ -n "$cfg_bak" ]] && rm -f -- "$cfg_bak"; die "$(tr_msg dp_sb_cfg)"; }
    prepare_abox_runtime_permissions sing-box || { if [[ -n "$cfg_bak" ]]; then restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; fi; die "$(tr_msg dp_sb_runtime)"; }
    rm -f "$tmp_cfg" "$tmp_json"

    restart_service_soft sing-box || { if [[ -n "$cfg_bak" ]]; then restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; fi; die "$(tr_msg dp_sb_restart)"; }
    ( allowPort "$port" tcp ) || { if [[ -n "$cfg_bak" ]]; then if restore_cfg_backup "$cfg_bak" "$cfg"; then restart_service_soft sing-box 2>/dev/null || msg "${RED}[!] $(tr_msg rollback_restart_fail)${NC}"; else msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; fi; fi; die "$(tprintf dp_fw_allow "${port}/tcp")"; }
    save_firewall_rules || { if [[ -n "$cfg_bak" ]]; then if restore_cfg_backup "$cfg_bak" "$cfg"; then restart_service_soft sing-box 2>/dev/null || msg "${RED}[!] $(tr_msg rollback_restart_fail)${NC}"; else msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; fi; fi; _recycle_port_rules_if_unused "$port" "$cfg" 2>/dev/null || true; die "$(tr_msg pi_fw_persist_fail)"; }
    ensure_service_running_soft sing-box || die "$(tr_msg dp_sb_restart)"
    # C04: recycle the replaced port's rules only after ensure
    # succeeds -- an ensure failure (config rollback on the xray
    # path) must keep the old port's rules. Shared ports survive;
    # helper fails closed.
    if [[ "$old_port" =~ ^[0-9]+$ && "$old_port" != "$port" ]]; then
        _recycle_port_rules_if_unused "$old_port" "$cfg" 2>/dev/null || true
    fi
    [[ -n "$cfg_bak" ]] && rm -f -- "$cfg_bak"
    (( ${_jq_tmp:-0} == 1 )) && rm -f -- "$_jq_cfg" 2>/dev/null || true
    trap - EXIT
    restore_saved_trap EXIT "$_sb_sh_prev_trap_exit"
    set_desired_state RUNNING || die "$(tr_msg dp_desired_sb)"

    local pub_ip
    pub_ip=$(read_cached_public_ip 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip=$(get_public_ip_fresh 2>/dev/null || true)
    [[ -n "$pub_ip" ]] || pub_ip='<server-ip>'
    local user_b64 plugin_b64
    user_b64=$(printf '%s' "2022-blake3-aes-128-gcm:${inner}@$(uri_host "$pub_ip"):${port}" | base64 | tr -d '\n\r')
    plugin_b64=$(jq -cn --arg h "$sni" --rawfile p <(printf '%s' "$pass") '{version:"3", host:$h, password:$p}' | base64 | tr -d '\n\r')
    local link="ss://${user_b64}?shadow-tls=${plugin_b64}#ShadowTLS"
    msg "${GREEN}$(tr_msg shadowtls_done)${NC}"
    msg "$link"
    local yq_inner yq_sni yq_pass
    yq_inner="'${inner//\'/\'\'}'"; yq_sni="'${sni//\'/\'\'}'"; yq_pass="'${pass//\'/\'\'}'"
    msg "Clash: - {name: \"ShadowTLS\", type: ss, server: ${pub_ip}, port: ${port}, cipher: 2022-blake3-aes-128-gcm, password: ${yq_inner}, plugin: shadow-tls, client-fingerprint: chrome, plugin-opts: {host: ${yq_sni}, password: ${yq_pass}, version: 3}}"
    generate_qr "$link"
    register_standalone_link "${ABOX_DEPLOY_STEM:-shadowtls}" "$(tprintf sl_node_port 'ShadowTLS' "$port")" "$link"
    # SNI leg ⑤: persist the actually deployed SNI (deploy committed above).
    sni_save_last_successful "$sni" "$port" || true
    ( setup_active_defense ) || msg "${YELLOW}[!] $(tr_msg defense_mount_fail)${NC}"
    # O6 (final round): adopt this standalone node into users.d
    # before the snapshot + subscription refresh below (same
    # D1/S2-NEW-03 pattern as the combo deployers): the export
    # reads registries only, so without this the new node never
    # reached uri-list.txt until a multi-user menu visit + E.
    users_reg_ensure sing-box "$itag" >/dev/null 2>&1 || true
    auto_backup_silent "post-deployment snapshot: shadowtls" || msg "${YELLOW}[!] $(tr_msg bk_postdeploy_fail)${NC}"
    # S2-NEW-03: refresh the subscription export so the deployed node
    # set is what subscribers see; without this the files keep serving
    # dead links until menu E. Best-effort (see helper): the deploy
    # already committed, so an export failure warns but must not fail it.
    refresh_subscription_after_deploy || true
}

# ================= Argo / CDN front (sing-box WS + cloudflared) =================
CLOUDFLARED_VERSION='2026.12.0'
CLOUDFLARED_SHA256_AMD64='55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef'
CLOUDFLARED_SHA256_ARM64='113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373'
# CLOUDFLARED_VERSION is the verified fallback floor, not a cap: install
# and upa resolve the latest stable release first and accept it only when
# the GitHub API asset digest and the release-notes SHA256 checksum agree.
# The version file records the last verified target installed/registered;
# a recorded target above the latest stable result is retained (never a
# silent downgrade), and a stale target below the floor is ignored. The
# digests below are the vetted fallback/identification table: each value
# was cross-checked between the publisher's release notes and the GitHub
# API asset digest. Never copy a digest from an unverified mirror.
ABOX_CF_VERSION_FILE='/etc/ddr/.abox-cloudflared-version'
ABOX_CF_BIN='/usr/local/bin/cloudflared'
ABOX_CF_OWNED_FILE='/etc/ddr/.abox-cloudflared-owned'
CLOUDFLARED_OVERRIDE_SHA256_2026_10_2_AMD64='35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005'
CLOUDFLARED_OVERRIDE_SHA256_2026_10_2_ARM64='b7e55b4d9702c2ab5f8348f780bb1db044527fc555367714c78e0595750a4665'
CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64='56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf'
CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_ARM64='04a7b7f08bce85d56b26ffe1fdbfbb21a074495a363d16f0783c40e25b5c5281'
# Versions with a vetted digest (Q4-4): _cf_identify_by_digest matches a
# binary's bytes against this list. Keep in sync with _cf_trusted_sha256.
CLOUDFLARED_KNOWN_VERSIONS='2026.10.2 2026.11.2 2026.12.0'

# Trusted SHA-256 for (version, arch). Prints the digest, rc 0; rc 1 when
# the version has no vetted entry -- callers must refuse, never proceed
# on TLS alone.
_cf_trusted_sha256() { # $1=version $2=arch
    case "${1:-}:${2:-}" in
        2026.10.2:amd64) printf '%s' "$CLOUDFLARED_OVERRIDE_SHA256_2026_10_2_AMD64" ;;
        2026.10.2:arm64) printf '%s' "$CLOUDFLARED_OVERRIDE_SHA256_2026_10_2_ARM64" ;;
        2026.11.2:amd64) printf '%s' "$CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_AMD64" ;;
        2026.11.2:arm64) printf '%s' "$CLOUDFLARED_OVERRIDE_SHA256_2026_11_2_ARM64" ;;
        2026.12.0:amd64) printf '%s' "$CLOUDFLARED_SHA256_AMD64" ;;
        2026.12.0:arm64) printf '%s' "$CLOUDFLARED_SHA256_ARM64" ;;
        *) return 1 ;;
    esac
}

# Parse one cloudflared release JSON object and print "<version> <sha256>".
# The candidate is accepted only when all of these agree: stable X.Y.Z tag,
# exactly one matching linux asset, a GitHub API sha256 asset digest, and
# exactly one matching checksum in the release-notes body. Missing or
# inconsistent metadata rejects the candidate; callers fall back to a
# previously verified version and never proceed on TLS alone.
_cf_release_metadata_digest() { # $1=release-json $2=arch [$3=expected-version]
    local _json="${1:-}" _arch="${2:-}" _expected="${3:-}" _tag='' _asset='' _digest='' _notes='' _count=''
    case "$_arch" in amd64|arm64) ;; *) return 1 ;; esac
    [[ -n "$_json" ]] || return 1
    jq -e 'type == "object" and .draft == false and .prerelease == false and (.tag_name | type == "string") and (.body | type == "string") and (.assets | type == "array")' <<< "$_json" >/dev/null 2>&1 || return 1
    _tag=$(jq -er '.tag_name' <<< "$_json" 2>/dev/null) || return 1
    [[ "$_tag" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    [[ -z "$_expected" || "$_tag" == "$_expected" ]] || return 1
    _asset="cloudflared-linux-${_arch}"
    _count=$(jq -er --arg name "$_asset" '[.assets[]? | select(.name == $name)] | length' <<< "$_json" 2>/dev/null) || return 1
    [[ "$_count" == 1 ]] || return 1
    _digest=$(jq -er --arg name "$_asset" '[.assets[]? | select(.name == $name) | .digest] | if length == 1 then .[0] else empty end' <<< "$_json" 2>/dev/null) || return 1
    [[ "$_digest" =~ ^sha256:([A-Fa-f0-9]{64})$ ]] || return 1
    _digest="${BASH_REMATCH[1],,}"
    # mawk (the default awk on minimal Debian) has no regex interval
    # expressions, so the 64-hex check is length + character class,
    # never {64} inside the awk program.
    _notes=$(jq -er '.body' <<< "$_json" 2>/dev/null | awk -v asset="$_asset" '
        {
            line=$0
            sub(/\r$/, "", line)
            if (line == asset ": " substr(line, length(asset) + 3)) {
                value=substr(line, length(asset) + 3)
                if (length(value) == 64 && value ~ /^[A-Fa-f0-9]+$/) { print tolower(value); n++ }
            } else if ($2 == asset || $2 == "*" asset) {
                if (length($1) == 64 && $1 ~ /^[A-Fa-f0-9]+$/) { print tolower($1); n++ }
            }
        }
        END { if (n != 1) exit 1 }
    ') || return 1
    [[ "$_notes" =~ ^[0-9a-f]{64}$ && "$_notes" == "$_digest" ]] || return 1
    printf '%s %s' "$_tag" "$_digest"
}

_cf_resolve_latest_stable() { # $1=arch -> "<version> <sha256>"
    local _json=''
    _json=$(github_api_get 'https://api.github.com/repos/cloudflare/cloudflared/releases/latest' 2>/dev/null) || return 1
    _cf_release_metadata_digest "$_json" "${1:-}"
}

# Resolve one exact version. Vetted-table versions need no network; unknown
# recorded versions must pass the same API-digest/release-notes cross-check.
_cf_resolve_release() { # $1=version $2=arch -> "<version> <sha256>"
    local _ver="${1:-}" _arch="${2:-}" _sha='' _json=''
    [[ "$_ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    if _sha=$(_cf_trusted_sha256 "$_ver" "$_arch" 2>/dev/null) && [[ "$_sha" =~ ^[0-9a-f]{64}$ ]]; then
        printf '%s %s' "$_ver" "$_sha"
        return 0
    fi
    _json=$(github_api_get "https://api.github.com/repos/cloudflare/cloudflared/releases/tags/${_ver}" 2>/dev/null) || return 1
    _cf_release_metadata_digest "$_json" "$_arch" "$_ver"
}

# Choose the install/upa candidate: latest stable when it is at or above
# the recorded/floor fallback; otherwise the verified fallback. Prints
# "<version> <sha256> <source>" where source is latest|override|pin.
_cf_candidate_for_install() { # $1=fallback-version $2=fallback-source $3=arch
    local _fallback="${1:-}" _fallback_src="${2:-pin}" _arch="${3:-}" _latest='' _latest_ver='' _latest_sha='' _resolved='' _cmp=''
    [[ "$_fallback" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    case "$_fallback_src" in pin|override) ;; *) return 1 ;; esac
    if _latest=$(_cf_resolve_latest_stable "$_arch" 2>/dev/null); then
        read -r _latest_ver _latest_sha <<< "$_latest"
        _cmp=$(core_version_compare "$_latest_ver" "$_fallback" 2>/dev/null) || return 1
        case "$_cmp" in
            0|1)
                [[ "$_latest_sha" =~ ^[0-9a-f]{64}$ ]] || return 1
                printf '%s %s %s' "$_latest_ver" "$_latest_sha" latest
                return 0
                ;;
            -1) ;;
            *) return 1 ;;
        esac
    fi
    _resolved=$(_cf_resolve_release "$_fallback" "$_arch" 2>/dev/null) || return 1
    printf '%s %s' "$_resolved" "$_fallback_src"
}

# Prepare the state directory (dirname of ABOX_CF_VERSION_FILE): it must
# be a real, non-symlink, writable directory; missing dirs are created.
# Refuses before any binary is touched. rc 0 ok, 1 unsafe/unwritable.
_cf_state_dir_prepare() {
    local _dir
    _dir=$(dirname -- "$ABOX_CF_VERSION_FILE")
    [[ ! -L "$_dir" ]] || return 1
    if [[ -e "$_dir" && ! -d "$_dir" ]]; then return 1; fi
    if [[ ! -d "$_dir" ]]; then
        mkdir -p -- "$_dir" || return 1
    fi
    [[ -d "$_dir" && ! -L "$_dir" && -w "$_dir" ]] || return 1
    return 0
}

# One lock for all cloudflared state (install, upa, register, cleanup):
# the lock file lives next to the version file so tests can redirect it
# with ABOX_CF_VERSION_FILE. flock -n: contention fails fast instead of
# interleaving writes. Re-entrant in-process (a held fd short-circuits).
# Callers prepare the state dir first; the lock itself only opens the file.
_CF_STATE_LOCK_FD=''
_cf_state_lock_file() {
    printf '%s' "$(dirname -- "$ABOX_CF_VERSION_FILE")/.abox-cloudflared.lock"
}
_cf_lock_acquire() {
    if [[ -n "${_CF_STATE_LOCK_FD:-}" ]] && [[ -e "/proc/$$/fd/${_CF_STATE_LOCK_FD}" ]]; then return 0; fi
    # Q4-3: the lock path honours the same safety checks as the
    # version-file read: refuse a symlinked state dir or a symlinked
    # lock leaf, and open append-only so a leaf swapped in between the
    # check and the open cannot be truncated before flock runs.
    _cf_state_dir_prepare || return 1
    local _lock_file
    _lock_file=$(_cf_state_lock_file)
    [[ ! -L "$_lock_file" ]] || return 1
    exec {_CF_STATE_LOCK_FD}>>"$_lock_file" || return 1
    [[ ! -L "$_lock_file" ]] || { exec {_CF_STATE_LOCK_FD}>&-; _CF_STATE_LOCK_FD=''; return 1; }
    flock -n "$_CF_STATE_LOCK_FD" || { exec {_CF_STATE_LOCK_FD}>&-; _CF_STATE_LOCK_FD=''; return 1; }
    return 0
}
_cf_lock_release() {
    [[ -n "${_CF_STATE_LOCK_FD:-}" ]] || return 0
    flock -u "$_CF_STATE_LOCK_FD" 2>/dev/null || true
    # Q4-1: close ONLY the lock fd. A bare `exec ... >&- 2>/dev/null`
    # redirects the whole shell's stderr to /dev/null permanently
    # (both redirections apply to the current shell), so the
    # `2>/dev/null` must never ride on this exec.
    exec {_CF_STATE_LOCK_FD}>&- || true
    _CF_STATE_LOCK_FD=''
    return 0
}

# Strict target read. Prints the version, rc 0; rc 1 when the file is
# absent (no override); rc 2 when it is present but unusable (symlink,
# malformed, multi-line, empty, unreadable, or under a symlinked dir).
# Never coerces whitespace or joins lines: a damaged file is an error,
# not a fallback.
# _cf_sha256_file: print the SHA-256 of $1 on stdout, rc 0; rc 1 on
# any failure. Unlike `got=$(sha256sum ... | awk ...)` this checks
# the hash command's OWN exit status AND validates the output is a
# 64-hex digest, so a failing hash that still emits a matching field
# can never authorize a staged binary (Q4-10). All digest
# computations in this file go through it.
_cf_sha256_file() {
    local _out='' _digest=''
    _out=$(sha256sum "$1" 2>/dev/null) || return 1
    _digest=${_out%% *}
    [[ "$_digest" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s' "$_digest"
    return 0
}

_cf_read_target() {
    [[ -e "$ABOX_CF_VERSION_FILE" || -L "$ABOX_CF_VERSION_FILE" ]] || return 1
    local _dir
    _dir=$(dirname -- "$ABOX_CF_VERSION_FILE")
    [[ ! -L "$_dir" ]] || return 2
    [[ -f "$ABOX_CF_VERSION_FILE" && ! -L "$ABOX_CF_VERSION_FILE" ]] || return 2
    [[ -r "$ABOX_CF_VERSION_FILE" ]] || return 2
    # Q4-9 (round 4, GPT round 3): ONE bounded snapshot, byte-validated
    # AND parsed from the same bytes. The round-3 size check did NOT
    # bound the read: wc and od are separate opens, so a file that
    # grows (or is replaced) between them is read unbounded by od, and
    # an over-1-KiB grammatically valid version could be returned. The
    # bound is now enforced on the CAPTURED bytes themselves: head
    # delivers at most 1025 bytes into the pipe, and a capture of all
    # 1025 means the file holds more than the 1 KiB a version record
    # may hold, so it is refused. od prints one hex pair per byte; the
    # compacted string must segment entirely into allowed codes (3x
    # digits, 2e '.', 0a newline) -- the ^ anchor forces the true byte
    # alignment, so a disallowed byte (NUL, CR, high byte, ...) can
    # never hide in a misaligned pairing. The version is then decoded
    # from the SAME hex, so no second read can observe a different
    # file (the old validate-then-read split checked one read and
    # parsed another).
    local _cf_hex='' _cf_compact='' _i=0 _pair='' _c='' _v=''
    _cf_hex=$(head -c 1025 -- "$ABOX_CF_VERSION_FILE" 2>/dev/null | LC_ALL=C od -An -tx1 -v 2>/dev/null) || return 2
    _cf_compact=${_cf_hex//[[:space:]]/}
    (( ${#_cf_compact} <= 2048 )) || return 2
    [[ "$_cf_compact" =~ ^(3[0-9])+2e(3[0-9])+2e(3[0-9])+(0a)?$ ]] || return 2
    while (( _i < ${#_cf_compact} )); do
        _pair=${_cf_compact:_i:2}
        [[ "$_pair" == '0a' ]] && break
        printf -v _c "\\x$_pair"
        _v+="$_c"
        _i=$((_i + 2))
    done
    [[ "$_v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 2
    printf '%s' "$_v"
}

# Resolve the effective install target. Prints "<version> <source>"
# (source is "pin" or "override") on stdout, rc 0; rc 1 when the version
# file is present but invalid. A valid override below the pin is warned
# about (stderr) and ignored, so a stale file can never hold back a
# security update. Warnings go to stderr so stdout stays machine-readable.
_cf_effective_target() {
    local _ov='' _rc=0 _cmp=''
    _ov=$(_cf_read_target); _rc=$?
    if (( _rc == 1 )); then
        printf '%s %s' "$CLOUDFLARED_VERSION" 'pin'
        return 0
    fi
    if (( _rc == 2 )); then return 1; fi
    # Q4-5: fail closed. A comparator error (or an unrecognised result)
    # must never read as "no downgrade": only an explicit -1/0/1 may
    # drive the decision below.
    _cmp=$(core_version_compare "$_ov" "$CLOUDFLARED_VERSION") || return 1
    case "$_cmp" in -1|0|1) ;; *) return 1 ;; esac
    if [[ "$_cmp" == '-1' ]]; then
        msg "$(tprintf cf_override_below_pin "$_ov" "$CLOUDFLARED_VERSION")" >&2
        printf '%s %s' "$CLOUDFLARED_VERSION" 'pin'
        return 0
    fi
    printf '%s %s' "$_ov" 'override'
}

# Record a target version. Caller MUST hold the state lock. Validates the
# format, prepares the state dir, then commits via install_file_atomically
# (same-dir staging, mode 0600, atomic rename). rc 0 ok, 1 on any failure.
_cf_target_set() { # $1=version
    local _ver="${1:-}" _tmp=''
    [[ "$_ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    _cf_state_dir_prepare || return 1
    _tmp=$(mktemp /tmp/A-Box-cf-target.XXXXXX) || return 1
    printf '%s\n' "$_ver" > "$_tmp" || { rm -f "$_tmp"; return 1; }
    install_file_atomically "$_tmp" "$ABOX_CF_VERSION_FILE" 600 || { rm -f "$_tmp"; return 1; }
    rm -f "$_tmp"
    return 0
}

# Remove the recorded target (full uninstall / full cleanup only).
# The lock is ALWAYS taken first -- even when no target is recorded --
# so a concurrent first update cannot commit a target after this call
# observed "nothing to clear" (Q4-2). Callers that also remove the
# binary must use _cf_target_clear_locked + _cf_remove_owned_binary
# under one lock hold instead of calling this and then deleting.
# rc 0 removed-or-absent, 1 on failure (lock busy, unsafe dir, or
# removal unverified).
_cf_target_clear() {
    _cf_lock_acquire || return 1
    _cf_target_clear_locked
    local _rc=$?
    _cf_lock_release
    return "$_rc"
}

# Clear the target with the state lock ALREADY held by the caller.
# Refuses a symlinked state dir (via _cf_state_dir_prepare) and a
# symlinked target leaf instead of unlinking through them (Q4-3).
_cf_target_clear_locked() {
    _cf_state_dir_prepare || return 1
    [[ ! -L "$ABOX_CF_VERSION_FILE" ]] || return 1
    [[ -e "$ABOX_CF_VERSION_FILE" ]] || return 0
    rm -f -- "$ABOX_CF_VERSION_FILE" || return 1
    if [[ -e "$ABOX_CF_VERSION_FILE" || -L "$ABOX_CF_VERSION_FILE" ]]; then return 1; fi
    return 0
}

# Back up the recorded target's RAW bytes (even a malformed target)
# to a temp file, for restore-on-failure by _cf_remove_owned_binary
# and do_cleanup. Prints the temp path, or nothing when no target
# exists; rc 1 when a target exists but could not be copied. The
# caller owns the temp file and removes it when done. Callers must
# hold the state lock: the copy is only meaningful under it.
# Round 4 (GPT round 3): the copy itself is bounded. The round-3 wc
# precheck did not bind the copy: a file that grows between the wc and
# the cp is copied unbounded. head now delivers at most 1025 bytes,
# and a capture of all 1025 means the file holds more than the 1 KiB
# a version record may hold, so the backup is refused instead of
# copying an unbounded file. (The pre-copy type check still refuses
# anything but a regular, non-symlink file BEFORE copying -- cp would
# follow a symlink and a FIFO could block the copy while the lock is
# held.)
_cf_target_backup() {
    [[ -e "$ABOX_CF_VERSION_FILE" || -L "$ABOX_CF_VERSION_FILE" ]] || return 0
    [[ -f "$ABOX_CF_VERSION_FILE" && ! -L "$ABOX_CF_VERSION_FILE" ]] || return 1
    local _bak='' _copied=''
    _bak=$(mktemp /tmp/A-Box-cf-target-bak.XXXXXX) || return 1
    head -c 1025 -- "$ABOX_CF_VERSION_FILE" > "$_bak" 2>/dev/null || { rm -f -- "$_bak"; return 1; }
    _copied=$(stat -c %s -- "$_bak" 2>/dev/null) || { rm -f -- "$_bak"; return 1; }
    [[ "$_copied" =~ ^[0-9]+$ ]] || { rm -f -- "$_bak"; return 1; }
    (( _copied <= 1024 )) || { rm -f -- "$_bak"; return 1; }
    printf '%s' "$_bak"
    return 0
}

# Path of the target backup kept when a restore failed (see
# _cf_remove_owned_binary); empty otherwise. The file is the only
# recovery copy of the recorded target, so it is never deleted on
# that path -- the caller reports it to the operator.
_CF_TARGET_RESTORE_BACKUP=''

# Restore the recorded target from a backup made by
# _cf_target_backup (raw bytes, mode 0600, atomic rename). rc 0 ok,
# 1 on failure (missing backup, or the atomic commit refused). An
# existing backup containing zero bytes is valid recovery data for
# an empty target -- only a MISSING backup is a failure.
_cf_target_restore() {
    [[ -n "${1:-}" && -f "$1" ]] || return 1
    install_file_atomically "$1" "$ABOX_CF_VERSION_FILE" 600
}

# Remove an A-Box-owned cloudflared binary together with its recorded
# target, under one state-lock hold. The target is backed up (raw
# bytes) and cleared FIRST, and the binary is removed only after the
# clear succeeds, so a failed clear leaves the binary (and the
# ownership marker) intact for retry (Q4-2). When the binary removal
# itself fails, the recorded target is restored byte-for-byte -- even
# a MALFORMED target, whose parsed version was lost before -- so the
# next install still honours it instead of silently falling back to
# the pin; the restore is skipped if a target reappeared meanwhile
# (a concurrent writer's new target must never be overwritten with
# the old backup). A failed marker removal is an incomplete removal
# (rc 1): with the marker still present, a foreign binary later
# placed at the same path would be mistaken for A-Box-owned. When
# the restore itself fails, the backup is KEPT and its path is
# recorded in _CF_TARGET_RESTORE_BACKUP for the caller to report --
# deleting it would destroy the only recovery copy. A successful
# removal also invalidates the pending-restart record under the same
# lock hold, so no later install replays work this one owed. rc 0 ok, 1 on
# failure (lock busy, backup/clear failed, binary removal failed, or
# marker removal failed).
_cf_remove_owned_binary() {
    local _bak=''
    _CF_TARGET_RESTORE_BACKUP=''
    _cf_lock_acquire || return 1
    if [[ -e "$ABOX_CF_VERSION_FILE" || -L "$ABOX_CF_VERSION_FILE" ]]; then
        _bak=$(_cf_target_backup) || _bak=''
        if [[ -z "$_bak" ]]; then _cf_lock_release; return 1; fi
    fi
    if ! _cf_target_clear_locked; then _cf_lock_release; [[ -n "$_bak" ]] && rm -f -- "$_bak" 2>/dev/null || true; return 1; fi
    if rm -f -- "$ABOX_CF_BIN"; then
        if rm -f -- "$ABOX_CF_OWNED_FILE"; then
            # Round 4 (GPT round 3): the installation is gone, so its
            # pending-restart record dies with it, under the same lock
            # hold -- a stale record would make a later reinstall
            # replay work the old installation owed. A record that
            # cannot be removed fails the removal visibly (rc 1)
            # instead of certifying a clean removal with stale retry
            # state behind; the binary, target and marker are already
            # gone, so a retry only re-attempts this last step.
            if rm -f -- "$(_cf_restart_pending_path)" 2>/dev/null; then
                _cf_lock_release; [[ -n "$_bak" ]] && rm -f -- "$_bak" 2>/dev/null || true; return 0
            fi
            _cf_lock_release; [[ -n "$_bak" ]] && rm -f -- "$_bak" 2>/dev/null || true; return 1
        fi
        _cf_lock_release; [[ -n "$_bak" ]] && rm -f -- "$_bak" 2>/dev/null || true; return 1
    fi
    if [[ -n "$_bak" && ! -e "$ABOX_CF_VERSION_FILE" && ! -L "$ABOX_CF_VERSION_FILE" ]]; then
        if _cf_target_restore "$_bak" 2>/dev/null; then
            rm -f -- "$_bak" 2>/dev/null || true
        else
            _CF_TARGET_RESTORE_BACKUP="$_bak"
        fi
    elif [[ -n "$_bak" ]]; then
        rm -f -- "$_bak" 2>/dev/null || true
    fi
    _cf_lock_release
    return 1
}

# Installed binary's self-reported version. Prints it, rc 0; rc 1 when
# the binary is missing or its --version output has no X.Y.Z.
_cf_installed_version() {
    [[ -x "$ABOX_CF_BIN" ]] || return 1
    local _v=''
    _v=$("$ABOX_CF_BIN" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)
    [[ -n "$_v" ]] || return 1
    printf '%s' "$_v"
}

# rc 0 iff the staged file's --version reports exactly $2.
# Called after chmod, so the file is executable here.
_cf_staged_reports() { # $1=path $2=version
    local _self=''
    [[ -x "$1" ]] || return 1
    _self=$("$1" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)
    [[ "$_self" == "$2" ]]
}

# M3 (final batch): one verified-download leg shared by install and
# upa. Mirror first, upstream on miss/mismatch, then SHA-256, chmod
# and staged version report -- every step bound to the SAME
# (version, digest) the caller resolved. rc 0 = staged file at $4 is
# verified; rc 1 with _CF_FETCH_FAIL=download|sha|chmod|verify.
_CF_FETCH_FAIL=''
_cf_download_verified() { # $1=version $2=sha256 $3=arch $4=dest-file
    local _ver="$1" _want="$2" _arch="$3" _dest="$4" _url='' _got=''
    _CF_FETCH_FAIL=''
    _url="https://github.com/cloudflare/cloudflared/releases/download/${_ver}/cloudflared-linux-${_arch}"
    if ! fetch_util_mirror_asset "cloudflared-${_ver}-linux-${_arch}" "$_dest" \
        || [[ "$(_cf_sha256_file "$_dest" 2>/dev/null || true)" != "$_want" ]]; then
        if ! curl -fL --proto =https --proto-redir =https --retry 2 --connect-timeout 15 -o "$_dest" "$_url"; then
            _CF_FETCH_FAIL='download'; return 1
        fi
    fi
    _got=$(_cf_sha256_file "$_dest" 2>/dev/null || true)
    if [[ -z "$_got" || "$_got" != "$_want" ]]; then
        _CF_FETCH_FAIL='sha'; return 1
    fi
    chmod 755 "$_dest" || { _CF_FETCH_FAIL='chmod'; return 1; }
    _cf_staged_reports "$_dest" "$_ver" || { _CF_FETCH_FAIL='verify'; return 1; }
    return 0
}

# M3 fallback decision when the latest candidate cannot be fetched or
# verified: prints install-fallback | keep-installed | fail.
# $1=identified installed version (may be empty) $2=candidate version
# $3=candidate source $4=fallback version. Only a latest candidate
# above the fallback may fall back; an identified installed binary
# newer than the fallback is kept (never downgraded to the floor),
# and one already at the fallback is kept as-is.
_cf_fallback_decision() {
    local _installed="${1:-}" _cand="${2:-}" _src="${3:-}" _fallback="${4:-}" _cmp=''
    [[ "$_src" == 'latest' && -n "$_cand" && -n "$_fallback" && "$_cand" != "$_fallback" ]] || { printf '%s' 'fail'; return 0; }
    if [[ -n "$_installed" ]]; then
        _cmp=$(core_version_compare "$_installed" "$_fallback" 2>/dev/null) || { printf '%s' 'fail'; return 0; }
        case "$_cmp" in
            0|1) printf '%s' 'keep-installed'; return 0 ;;
            -1) ;;
            *) printf '%s' 'fail'; return 0 ;;
        esac
    fi
    printf '%s' 'install-fallback'
}

# Shared register step (caller holds the lock): verify the installed
# binary's bytes against the trusted digest for its version, then record
# it as the target. rc 0 ok; 1 no trusted digest; 2 digest mismatch;
# 3 target write failed.
_cf_register_current() { # $1=installed-version $2=arch [$3=verified-sha256]
    local _want="${3:-}" _got=''
    if [[ -z "$_want" ]]; then
        _want=$(_cf_trusted_sha256 "$1" "$2") || return 1
    fi
    # Q4-10: an empty digest never equals anything. With an empty
    # trusted constant AND a failing sha256sum, both sides were empty
    # and `[[ "$_got" == "$_want" ]]` succeeded, recording a target
    # for unauthenticated bytes. Either side empty is a refusal; the
    # digest itself comes from _cf_sha256_file, which also refuses a
    # hash command that fails (even one that still emits a matching
    # field) or returns a malformed digest.
    [[ "$_want" =~ ^[0-9a-f]{64}$ ]] || return 1
    _got=$(_cf_sha256_file "$ABOX_CF_BIN") || return 2
    [[ "$_got" == "$_want" ]] || return 2
    _cf_target_set "$1" || return 3
    return 0
}

# Identify the installed binary's version purely from its bytes: hash
# it and match the digest against the vetted table. NEVER executes the
# candidate, so an unauthenticated binary cannot run during
# registration (Q4-4). Prints the version, rc 0; rc 1 when no trusted
# entry matches (unknown version or tampered bytes) or the digest
# cannot be computed.
_cf_identify_by_digest() { # $1=arch [$2=candidate-version $3=candidate-sha256]
    local _digest='' _ver='' _want=''
    [[ -f "$ABOX_CF_BIN" && ! -L "$ABOX_CF_BIN" ]] || return 1
    _digest=$(_cf_sha256_file "$ABOX_CF_BIN") || return 1
    if [[ "${2:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "${3:-}" =~ ^[0-9a-f]{64}$ && "$_digest" == "$3" ]]; then
        printf '%s' "$2"
        return 0
    fi
    for _ver in $CLOUDFLARED_KNOWN_VERSIONS; do
        _want=$(_cf_trusted_sha256 "$_ver" "$1" 2>/dev/null) || continue
        [[ -n "$_want" && "$_digest" == "$_want" ]] || continue
        printf '%s' "$_ver"
        return 0
    done
    return 1
}

# Unit path for a managed cloudflared unit. ABOX_CF_UNIT_DIR overrides
# the init-system dirs (self-test seam); production always uses the real
# dirs. $1=name -> prints the path.
_cf_unit_path() { # $1=name
    if [[ -n "${ABOX_CF_UNIT_DIR:-}" ]]; then
        # Q4-7 (round 3): under systemd the real unit file carries
        # the .service suffix, so it wins when present; a bare name
        # is used only when no .service file exists (old fixtures /
        # OpenRC runscripts). A bare entry must never shadow the
        # real systemd unit in production.
        if [[ "${INIT_SYS:-}" == 'systemd' && -f "$ABOX_CF_UNIT_DIR/$1.service" ]]; then printf '%s/%s.service' "$ABOX_CF_UNIT_DIR" "$1"; return 0; fi
        if [[ -e "$ABOX_CF_UNIT_DIR/$1" ]]; then printf '%s/%s' "$ABOX_CF_UNIT_DIR" "$1"; return 0; fi
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then printf '%s/%s.service' "$ABOX_CF_UNIT_DIR" "$1"; else printf '%s/%s' "$ABOX_CF_UNIT_DIR" "$1"; fi
        return 0
    fi
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then printf '%s' "/etc/systemd/system/${1}.service"; else printf '%s' "/etc/init.d/${1}"; fi
}

# Restart every A-Box-managed cloudflared unit that is currently active,
# so a new binary takes over. Units are NOT rewritten here (this branch
# carries no protocol state; a binary-only upgrade changes no args) and
# stopped units are never started. Q4-6: every unit is attempted even
# when an earlier restart failed; the failures are collected and the
# overall result is reported at the end. rc 0 >=1 restarted with no
# failure, 1 >=1 restart failed, 2 nothing managed+active.
# Restart eligibility for one managed unit: currently active, or
# FAILED under systemd. A unit that died mid-restart must be retried
# on the next upa (Q4-6: `systemctl restart` failing usually leaves
# the unit failed, and a retry that only restarts active units would
# skip it forever); a deliberately stopped unit -- inactive, not
# failed -- is never started. OpenRC has no failed-state query, so
# it stays active-only there.
_cf_unit_restart_eligible() { # $1=name
    argo_unit_active "$1" 2>/dev/null && return 0
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        systemctl is-failed --quiet "$1" 2>/dev/null && return 0
    fi
    return 1
}

# Units whose restart failed in the most recent
# _cf_restart_managed_units call (space-separated). upa records them
# in the pending file so a retry can finish exactly that work instead
# of bouncing every healthy tunnel on every already-current run.
_CF_RESTART_FAILED=''

# Path of the pending-restart record, next to the version file (so
# test harnesses that relocate the state dir get a relocated record
# too). The record is only read/written under the state lock.
_cf_restart_pending_path() {
    printf '%s/.abox-cf-restart-pending' "$(dirname -- "$ABOX_CF_VERSION_FILE")"
}

# Read the pending-restart record: print the pending unit names
# (space-separated) on stdout. The record is validated IN FULL
# before ANY name is emitted, so a malformed record can never be
# mistaken for a partial one. Missing reads as empty (rc 0, no
# output): no record means no pending work. Anything else that is
# not a readable regular file, or any content that is not a short
# list of known managed names (at most 8 lines, each at most 64
# bytes, no duplicates), is a refusal (rc 1, nothing printed): an
# existing record that cannot be trusted must fail visibly, never
# certify completion as "nothing pending".
_cf_restart_pending_read() {
    local _path='' _line='' _names='' _n=0
    _path=$(_cf_restart_pending_path)
    [[ -e "$_path" || -L "$_path" ]] || return 0
    [[ -f "$_path" && ! -L "$_path" && -r "$_path" ]] || return 1
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        _n=$((_n + 1))
        (( _n <= 8 )) || return 1
        (( ${#_line} <= 64 )) || return 1
        case "$_line" in
            argo-vmess|argo-vless|argo|abox-wallos-cftunnel) ;;
            *) return 1 ;;
        esac
        case " $_names " in
            *" $_line "*) ;;
            *) _names+="$_line " ;;
        esac
    done < "$_path"
    printf '%s' "$_names"
    return 0
}

# Persist the failed units from _CF_RESTART_FAILED (one name per
# line, mode 0600, atomic rename); with no failures the record is
# removed, so a later retry restarts nothing. Caller must hold the
# state lock. A removal that fails is reported (rc 1), not masked:
# a stale record would bounce an already-restarted tunnel on later
# runs, so the caller must fail visibly instead of certifying the
# retry state it could not persist.
_cf_restart_pending_save() {
    local _path='' _tmp=''
    _path=$(_cf_restart_pending_path)
    if [[ -z "${_CF_RESTART_FAILED// }" ]]; then
        rm -f -- "$_path" 2>/dev/null || return 1
        return 0
    fi
    _tmp=$(mktemp /tmp/A-Box-cf-restart-pending.XXXXXX) || return 1
    printf '%s\n' $_CF_RESTART_FAILED > "$_tmp" || { rm -f "$_tmp"; return 1; }
    install_file_atomically "$_tmp" "$_path" 600 || { rm -f "$_tmp"; return 1; }
    rm -f "$_tmp"
    return 0
}

_cf_restart_managed_units() {
    local _name='' _unit='' _restarted=0 _failed=0
    _CF_RESTART_FAILED=''
    local _targets=''
    # With arguments, restart only those units (the pending-restart
    # retry); without, restart every managed unit. Unknown names are
    # never attempted: the pending record is attacker-writable only
    # to the extent the state dir is, and a tampered record must not
    # restart an arbitrary unit.
    if (( $# > 0 )); then _targets="$*"; else _targets='argo-vmess argo-vless argo abox-wallos-cftunnel'; fi
    for _name in $_targets; do
        case "$_name" in
            argo-vmess|argo-vless|argo|abox-wallos-cftunnel) ;;
            *) continue ;;
        esac
        _unit=$(_cf_unit_path "$_name")
        [[ -f "$_unit" && ! -L "$_unit" ]] || continue
        grep -Fxq '# Managed by A-Box' "$_unit" 2>/dev/null || continue
        _cf_unit_restart_eligible "$_name" || continue
        if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
            if systemctl restart "$_name" >/dev/null 2>&1; then _restarted=1; else _failed=1; _CF_RESTART_FAILED+="$_name "; fi
        else
            if rc-service "$_name" restart >/dev/null 2>&1 9>&- 10>&-; then _restarted=1; else _failed=1; _CF_RESTART_FAILED+="$_name "; fi
        fi
    done
    (( _failed == 1 )) && return 1
    (( _restarted == 1 )) && return 0
    return 2
}
# Wallos HTTPS front (Caddy). WALLOS_CADDY_VERSION is the verified
# fallback floor; install resolves latest stable first and cross-checks
# the GitHub API digest against Caddy's official SHA512 checksums file.
# The fallback tarball SHA256 values were cross-verified the same way.
WALLOS_CADDY_VERSION='2.11.9'
WALLOS_CADDY_SHA256_AMD64='5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb'
WALLOS_CADDY_SHA256_ARM64='5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165'
WALLOS_CADDY_SHA512_AMD64='0e85544340290a16ce4bfb76fe7d65e9de1bf3a6e67f5ccfff30b30d27ea4c73e078077b7bf3e58ae60b6b12e44327705287059c775bca5782e8ee85ea7edd75'
WALLOS_CADDY_SHA512_ARM64='9e5e76d7888542924de2c25353ae87c5f77e2a22c5b1198633cae13688922282e05383d142599205c88d8d80eee5e967d291214d7abce4835329a191b20dd6e0'
WALLOS_CADDY_LOG='/var/log/A-Box-wallos-caddy.log'
ABOX_CADDY_BIN='/usr/local/bin/caddy'
ABOX_CADDY_OWNED_FILE='/etc/ddr/.abox-caddy-owned'
WALLOS_CF_TOKEN_FILE='/etc/ddr/.wallos-cf-token'
ARGO_STATE_FILE='/etc/ddr/.argo-state'
ABOX_CF_PROTOCOL_FILE='/etc/ddr/.abox-cf-protocol'
ABOX_CF_VERSION_FILE='/etc/ddr/.abox-cloudflared-version'
ARGO_UUID='' ARGO_VMESS_PORT='' ARGO_VLESS_PORT=''

_argo_state_get() {
    [[ -f "$ARGO_STATE_FILE" && ! -L "$ARGO_STATE_FILE" ]] || return 0
    awk -F= -v k="$1" '$1==k {sub(/^[^=]*=/,""); print; exit}' "$ARGO_STATE_FILE" 2>/dev/null
}

_argo_state_write() { # $1 = full file content
    mkdir -p /etc/ddr || die "$(tr_msg ag_state_dir)"
    local tmp_f
    tmp_f=$(mktemp /tmp/A-Box-argo-state.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    printf '%s\n' "$1" > "$tmp_f" || { rm -f "$tmp_f"; die "$(tr_msg ag_state_write)"; }
    install_file_atomically "$tmp_f" "$ARGO_STATE_FILE" 600 || { rm -f "$tmp_f"; die "$(tr_msg ag_state_atomic)"; }
    rm -f "$tmp_f"
}

# cloudflared tunnel transport protocol (quic|http2), persisted across
# runs. Default http2; an unreadable or illegal value falls back to
# http2 (fail-closed to the historical behaviour). Every cloudflared
# unit the script writes (Argo temp/fixed, Wallos cftunnel) reads it
# through _cf_protocol_get, so a switch rewrites all of them.
_cf_protocol_get() {
    local _p=''
    if [[ -f "$ABOX_CF_PROTOCOL_FILE" && ! -L "$ABOX_CF_PROTOCOL_FILE" ]]; then
        _p=$(tr -d '[:space:]' < "$ABOX_CF_PROTOCOL_FILE" 2>/dev/null)
    fi
    case "$_p" in quic|http2) printf '%s' "$_p" ;; *) printf '%s' 'http2' ;; esac
}

_cf_protocol_set() { # $1 = quic|http2
    case "${1:-}" in quic|http2) ;; *) return 1 ;; esac
    mkdir -p "$(dirname -- "$ABOX_CF_PROTOCOL_FILE")" || return 1
    local _tmp
    _tmp=$(mktemp /tmp/A-Box-cf-protocol.XXXXXX) || return 1
    printf '%s\n' "$1" > "$_tmp" || { rm -f "$_tmp"; return 1; }
    install_file_atomically "$_tmp" "$ABOX_CF_PROTOCOL_FILE" 600 || { rm -f "$_tmp"; return 1; }
    rm -f "$_tmp"
}

install_cloudflared() {
    # Resolve latest stable first; the recorded target / compile-time
    # floor is only the verified fallback and downgrade guard. The state
    # lock is held for the whole install so a concurrent upa/register/
    # cleanup cannot interleave; it is released on every return path, and
    # die() exits the process (the kernel releases the lock with it). A
    # verified staged candidate records its target before the atomic swap
    # so an interrupted swap resumes toward it. A downgrade is refused:
    # the callers invoke this bare and the script has no `set -e`, so a
    # plain `return 1` would be swallowed and the deploy would report
    # success on top of a refused install.
    _cf_state_dir_prepare || die "$(tprintf cf_state_dir_unsafe "$(dirname -- "$ABOX_CF_VERSION_FILE")")"
    _cf_lock_acquire || die "$(tr_msg cf_lock_busy)"
    local _cf_eff_out='' _cf_fallback='' _cf_fallback_src='' _cf_candidate='' _cf_want='' _cf_want_src='' _cf_installed='' _cf_installed_rc=0 _cf_cmp='' _cf_src_disp='' _cf_identified='' want='' url='' tmp='' got=''
    _cf_eff_out=$(_cf_effective_target) || die "$(tprintf cf_target_bad_file "$ABOX_CF_VERSION_FILE")"
    read -r _cf_fallback _cf_fallback_src <<< "$_cf_eff_out"
    get_architecture
    case "$SB_ARCH" in amd64|arm64) ;; *) die "$(tprintf cf_arch "$SB_ARCH")" ;; esac
    _cf_candidate=$(_cf_candidate_for_install "$_cf_fallback" "$_cf_fallback_src" "$SB_ARCH") || die "$(tprintf cf_no_trusted_sha "$_cf_fallback" "$SB_ARCH")"
    read -r _cf_want want _cf_want_src <<< "$_cf_candidate"
    [[ "$_cf_want" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$want" =~ ^[0-9a-f]{64}$ ]] || die "$(tprintf cf_no_trusted_sha "$_cf_fallback" "$SB_ARCH")"
    case "$_cf_want_src" in latest|override|pin) ;; *) die "$(tprintf cf_no_trusted_sha "$_cf_fallback" "$SB_ARCH")" ;; esac
    # G4-01 (arb-B): NEVER execute the installed binary to learn its
    # version -- a pre-verification execution with deploy privileges
    # is the defect. Identify it purely from its bytes (digest match
    # against the vetted table): an identified version equal to the
    # target is already the verified install (early return, no
    # execution); an identified different version goes through the
    # existing downgrade guard; an unidentified binary (unknown
    # version, tampered bytes) is NOT trusted and NOT executed -- it
    # is replaced by the verified download below, loudly. Q4-5's
    # refusal for an unparsable binary is superseded: no execution
    # can distinguish "old release" from "unparsable", and the
    # arbitration fixture requires the unidentified case to reach
    # the download path.
    if [[ -f "$ABOX_CF_BIN" && ! -L "$ABOX_CF_BIN" ]]; then
        _cf_identified=$(_cf_identify_by_digest "$SB_ARCH" "$_cf_want" "$want" 2>/dev/null || true)
    fi
    if [[ -x "$ABOX_CF_BIN" && -n "$_cf_identified" && "$_cf_identified" == "$_cf_want" ]]; then
        msg "$(tprintf cf_version "$_cf_identified")"
        _cf_lock_release
        return 0
    fi
    if [[ -n "$_cf_identified" ]]; then
        # Q4-5: fail closed. A comparator error (or an unrecognised
        # result) refuses the replacement: only an explicit -1 (older
        # than target, upgrade) or 0 (equal) may proceed; 1 refuses
        # as a downgrade. The old `|| _cf_cmp=''` read every error
        # as "not a downgrade" and installed over the newer binary.
        _cf_cmp=$(core_version_compare "$_cf_identified" "$_cf_want") || die "$(tprintf cf_compare_fail "$_cf_identified" "$_cf_want")"
        case "$_cf_cmp" in
            -1|0) ;;
            1)
                case "$_cf_want_src" in
                    latest) _cf_src_disp=$(tr_msg cf_src_latest) ;;
                    override) _cf_src_disp=$(tr_msg cf_src_override) ;;
                    *) _cf_src_disp=$(tr_msg cf_src_pin) ;;
                esac
                die "$(tprintf cf_downgrade_refuse "$_cf_identified" "$_cf_want" "$_cf_src_disp")"
                ;;
            *) die "$(tprintf cf_compare_fail "$_cf_identified" "$_cf_want")" ;;
        esac
    elif [[ -e "$ABOX_CF_BIN" || -L "$ABOX_CF_BIN" ]]; then
        msg "${YELLOW}[!] $(tprintf cf_installed_unverified_replace "$_cf_want")${NC}" >&2
    fi
    # Q4-10: candidate digest was format-checked above; an empty or
    # malformed digest can never authorize staged bytes.
    url="https://github.com/cloudflare/cloudflared/releases/download/${_cf_want}/cloudflared-linux-${SB_ARCH}"
    tmp=$(abox_mktemp_exec_dir A-Box-cloudflared) || die "$(tr_msg cf_tmp)"
    # M-1: register the staging dir so die() cleans it if a later
    # step in this download fails (defence in depth: every die
    # branch below already removes "$tmp" explicitly).
    ABOX_DEPLOY_TX_TMP="$tmp"
    msg "$(tr_msg argo_cf_installing)"
    if ! _cf_download_verified "$_cf_want" "$want" "$SB_ARCH" "$tmp/cloudflared"; then
        # M3: latest download/SHA/staged failure falls back to the
        # verified floor instead of dying with no cloudflared at all.
        local _cf_decision='' _cf_fb_resolved=''
        _cf_decision=$(_cf_fallback_decision "${_cf_identified:-}" "$_cf_want" "$_cf_want_src" "$_cf_fallback")
        if [[ "$_cf_decision" == 'keep-installed' ]]; then
            msg "${YELLOW}[!] $(tprintf cf_latest_fallback_keep "$_cf_want" "$_cf_identified")${NC}" >&2
            rm -rf "$tmp"; ABOX_DEPLOY_TX_TMP=''
            _cf_lock_release
            return 0
        fi
        if [[ "$_cf_decision" == 'install-fallback' ]] && _cf_fb_resolved=$(_cf_resolve_release "$_cf_fallback" "$SB_ARCH" 2>/dev/null); then
            msg "${YELLOW}[!] $(tprintf cf_latest_fallback_floor "$_cf_want" "$_cf_fallback")${NC}" >&2
            read -r _cf_want want <<< "$_cf_fb_resolved"
            _cf_want_src="$_cf_fallback_src"
            url="https://github.com/cloudflare/cloudflared/releases/download/${_cf_want}/cloudflared-linux-${SB_ARCH}"
            if ! _cf_download_verified "$_cf_want" "$want" "$SB_ARCH" "$tmp/cloudflared"; then
                rm -rf "$tmp"; ABOX_DEPLOY_TX_TMP=''
                case "$_CF_FETCH_FAIL" in
                    sha) die "$(tr_msg cf_sha)" ;;
                    chmod) die "$(tr_msg cf_chmod)" ;;
                    verify) die "$(tr_msg cf_upa_verify)" ;;
                    *) die "$(tr_msg cf_download)" ;;
                esac
            fi
        else
            rm -rf "$tmp"; ABOX_DEPLOY_TX_TMP=''
            case "$_CF_FETCH_FAIL" in
                sha) die "$(tr_msg cf_sha)" ;;
                chmod) die "$(tr_msg cf_chmod)" ;;
                verify) die "$(tr_msg cf_upa_verify)" ;;
                *) die "$(tr_msg cf_download)" ;;
            esac
        fi
    fi
    _cf_target_set "$_cf_want" || { rm -rf "$tmp"; ABOX_DEPLOY_TX_TMP=''; die "$(tprintf cf_target_commit_fail "$_cf_want")"; }
    install_binary_atomically "$tmp/cloudflared" "$ABOX_CF_BIN" || { rm -rf "$tmp"; ABOX_DEPLOY_TX_TMP=''; die "$(tr_msg cf_install)"; }
    # R7C9-01: record A-Box ownership so uninstall can tell an
    # A-Box-installed binary from a foreign same-version one
    # that install_cloudflared early-returned on. Best-effort:
    # if the marker cannot be written, uninstall conservatively
    # keeps the binary instead of deleting a possibly foreign one.
    touch "$ABOX_CF_OWNED_FILE" 2>/dev/null || true
    rm -rf "$tmp"
    ABOX_DEPLOY_TX_TMP=''
    _cf_lock_release
    _cf_installed=$(_cf_installed_version 2>/dev/null || true)
    msg "$(tprintf cf_version "${_cf_installed:-$_cf_want}")"
}

# upa: update the cloudflared binary to the latest release, in place.
# Version resolution needs no auth: the releases/latest redirect gives
# the tag, the jsDelivr package API is the fallback. The download is
# verified against the trusted SHA-256 for (version, arch) AND by the
# staged binary reporting the expected version before install. Order is
# staging-verify -> commit target -> swap binary: a failed target commit
# never swaps the binary, and a failed swap leaves the new target
# recorded so the next run resumes toward it (never reported as success).
# Managed tunnels are restarted (never started when stopped) so the new
# binary takes over. This branch carries no protocol state, so units are
# restarted, not rewritten (see _cf_restart_managed_units).
# F1 (final round): upa failures return to the caller instead of
# die()-ing the whole script -- from the Argo menu a refused update
# (e.g. no trusted SHA-256 for the latest cloudflared) kicked the
# user out of the menu entirely. The CLI dispatch already exits with
# this function's status, so rc 1 is preserved there. Prints exactly
# like die(), releases the cf state lock (a no-op when unheld), and
# the caller returns 1. No deployment transaction wraps upa (menu /
# CLI only), so no ABOX_DIE_HOOK rollback is skipped.
_argo_upa_fail() {
    printf '%s\n' "${RED}[!] $1${NC}" >&2
    # GPT re-review: upa stages _CF_RESTART_FAILED before the pending
    # save; a failure return to the menu must not carry that staged
    # list into a later unrelated save (the pending FILE is the
    # authoritative record, and it was not written on this path).
    _CF_RESTART_FAILED=''
    _cf_lock_release
    return 1
}
argo_update_cloudflared() {
    _cf_state_dir_prepare || { _argo_upa_fail "$(tprintf cf_state_dir_unsafe "$(dirname -- "$ABOX_CF_VERSION_FILE")")"; return 1; }
    _cf_lock_acquire || { _argo_upa_fail "$(tr_msg cf_lock_busy)"; return 1; }
    local _upa_latest='' _upa_installed='' _upa_url='' _upa_tmp='' _upa_eff='' _upa_fallback='' _upa_fallback_src='' _upa_candidate='' _upa_src='' _upa_have='' _upa_reg_rc=0 _upa_cmp='' _upa_want='' _upa_got='' _upa_rw=0 _upa_want_digest='' _upa_got_digest='' _upa_digest_ok=1 _upa_digest_state='' _upa_pending=''
    get_architecture
    case "$SB_ARCH" in amd64|arm64) ;; *) _argo_upa_fail "$(tprintf cf_arch "$SB_ARCH")"; return 1 ;; esac
    _upa_eff=$(_cf_effective_target) || { _argo_upa_fail "$(tprintf cf_target_bad_file "$ABOX_CF_VERSION_FILE")"; return 1; }
    read -r _upa_fallback _upa_fallback_src <<< "$_upa_eff"
    _upa_candidate=$(_cf_candidate_for_install "$_upa_fallback" "$_upa_fallback_src" "$SB_ARCH") || { _argo_upa_fail "$(tr_msg cf_upa_latest)"; return 1; }
    read -r _upa_latest _upa_want _upa_src <<< "$_upa_candidate"
    [[ "$_upa_latest" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$_upa_want" =~ ^[0-9a-f]{64}$ ]] || { _argo_upa_fail "$(tr_msg cf_upa_latest)"; return 1; }
    case "$_upa_src" in latest|override|pin) ;; *) _argo_upa_fail "$(tr_msg cf_upa_latest)"; return 1 ;; esac
    # G4-01 (arb-B): NEVER execute the installed binary to learn its
    # version (same defect as install_cloudflared). Identify it
    # purely from its bytes; an unidentified binary is not trusted
    # and not executed -- the update proceeds and replaces it with
    # verified bytes, loudly. (Q4-5's refusal is superseded here
    # too: an old release and an unparsable binary are
    # indistinguishable without execution.)
    if [[ -f "$ABOX_CF_BIN" && ! -L "$ABOX_CF_BIN" ]]; then
        _upa_installed=$(_cf_identify_by_digest "$SB_ARCH" "$_upa_latest" "$_upa_want" 2>/dev/null || true)
    fi
    if [[ -z "$_upa_installed" && ( -e "$ABOX_CF_BIN" || -L "$ABOX_CF_BIN" ) ]]; then
        msg "${YELLOW}[!] $(tprintf cf_installed_unverified_replace "$_upa_latest")${NC}" >&2
    fi
    # Already at the latest release: register the target in place when it
    # is missing (the same shared register step as cf-register), never
    # reinstall or restart.
    if [[ -n "$_upa_installed" && "$_upa_latest" == "$_upa_installed" ]]; then
        _upa_have=$(_cf_read_target 2>/dev/null || true)
        if [[ "$_upa_have" == "$_upa_latest" ]]; then
            msg "$(tprintf cf_upa_current "$_upa_installed")"
            # Q4-6 (round 3): a retry restarts ONLY the units a
            # previous run recorded as failed to restart -- never
            # every healthy tunnel on every already-current run.
            # With nothing pending there is no work to do and no
            # restart is attempted. A pending restart is attempted
            # only for VETTED bytes: the installed digest must match
            # the trusted table. An unavailable trusted digest or a
            # mismatch skips the restarts AND fails the update (rc
            # 1): printing "current" and returning 0 would hide an
            # integrity failure from automation.
            # Round 4 (GPT round 3): a record that exists but cannot
            # be trusted (unreadable, malformed) is NOT "nothing
            # pending" -- the update fails visibly with the record
            # kept, instead of certifying completion. A hash-command
            # failure is "unavailable" (the bytes were never
            # authenticated), not a "mismatch". And a pending-record
            # save that fails is reported (rc 1): returning 0 after
            # losing the only retry record is not equivalent to
            # having recorded it.
            if ! _upa_pending=$(_cf_restart_pending_read); then
                msg "${YELLOW}[!] $(tprintf cf_upa_restart_pending_bad "$(_cf_restart_pending_path)")${NC}"
                _cf_lock_release
                return 1
            fi
            if [[ -z "${_upa_pending// }" ]]; then
                _cf_lock_release
                return 0
            fi
            _upa_want_digest="$_upa_want"
            if [[ -z "$_upa_want_digest" ]]; then
                _upa_digest_ok=0; _upa_digest_state='unavailable'
            else
                _upa_got_digest=$(_cf_sha256_file "$ABOX_CF_BIN" 2>/dev/null || true)
                if [[ -z "$_upa_got_digest" ]]; then
                    _upa_digest_ok=0; _upa_digest_state='unavailable'
                elif [[ "$_upa_got_digest" != "$_upa_want_digest" ]]; then
                    _upa_digest_ok=0; _upa_digest_state='mismatch'
                fi
            fi
            if (( _upa_digest_ok == 0 )); then
                case "$_upa_digest_state" in
                    unavailable) msg "${YELLOW}[!] $(tprintf cf_upa_restart_unverified "$_upa_latest")${NC}" ;;
                    *) msg "${YELLOW}[!] $(tprintf cf_upa_restart_digest "$_upa_latest")${NC}" ;;
                esac
                _cf_lock_release
                return 1
            fi
            _cf_restart_managed_units $_upa_pending; _upa_rw=$?
            if [[ "$_upa_rw" == 1 ]]; then msg "${YELLOW}[!] $(tr_msg cf_upa_restart_fail)${NC}"; fi
            if ! _cf_restart_pending_save; then
                msg "${YELLOW}[!] $(tprintf cf_upa_restart_pending_fail "$(_cf_restart_pending_path)")${NC}"
                _cf_lock_release
                return 1
            fi
            # B6: the restart re-allocated the temp tunnels' random
            # subdomains; refresh the published state/links now
            # (best-effort -- a failure leaves the old links in place
            # and the per-minute probe retries).
            argo_refresh_temp_domains || true
            _cf_lock_release
            return 0
        fi
        _cf_register_current "$_upa_latest" "$SB_ARCH" "$_upa_want"; _upa_reg_rc=$?
        case "$_upa_reg_rc" in
            0) msg "$(tprintf cf_register_done "$_upa_latest")"; _cf_lock_release; return 0 ;;
            1) _argo_upa_fail "$(tprintf cf_no_trusted_sha "$_upa_latest" "$SB_ARCH")"; return 1 ;;
            2) _argo_upa_fail "$(tprintf cf_register_verify "$_upa_latest" "$SB_ARCH")"; return 1 ;;
            *) _argo_upa_fail "$(tprintf cf_target_commit_fail "$_upa_latest")"; return 1 ;;
        esac
    fi
    # Downgrade guard: upa never installs below what is already running.
    # Q4-5: fail closed -- a comparator error (or an unrecognised
    # result) refuses the update; only an explicit -1/0 may proceed.
    if [[ -n "$_upa_installed" ]]; then
        _upa_cmp=$(core_version_compare "$_upa_installed" "$_upa_latest") || { _argo_upa_fail "$(tprintf cf_compare_fail "$_upa_installed" "$_upa_latest")"; return 1; }
        case "$_upa_cmp" in
            -1|0) ;;
            1) _argo_upa_fail "$(tprintf cf_downgrade_refuse "$_upa_installed" "$_upa_latest" "$(tr_msg cf_src_latest)")"; return 1 ;;
            *) _argo_upa_fail "$(tprintf cf_compare_fail "$_upa_installed" "$_upa_latest")"; return 1 ;;
        esac
    fi
    # Candidate digest was cross-checked and format-validated above.
    _upa_url="https://github.com/cloudflare/cloudflared/releases/download/${_upa_latest}/cloudflared-linux-${SB_ARCH}"
    _upa_tmp=$(abox_mktemp_exec_dir A-Box-cloudflared-upa) || { _argo_upa_fail "$(tr_msg cf_tmp)"; return 1; }
    ABOX_DEPLOY_TX_TMP="$_upa_tmp"
    if ! _cf_download_verified "$_upa_latest" "$_upa_want" "$SB_ARCH" "$_upa_tmp/cloudflared"; then
        # M3: same floor fallback as install (never downgrade an
        # identified newer installed binary to the floor).
        local _upa_decision='' _upa_fb_resolved=''
        _upa_decision=$(_cf_fallback_decision "${_upa_installed:-}" "$_upa_latest" "$_upa_src" "$_upa_fallback")
        if [[ "$_upa_decision" == 'keep-installed' ]]; then
            msg "${YELLOW}[!] $(tprintf cf_latest_fallback_keep "$_upa_latest" "$_upa_installed")${NC}" >&2
            rm -rf "$_upa_tmp"; ABOX_DEPLOY_TX_TMP=''
            _cf_lock_release
            return 0
        fi
        if [[ "$_upa_decision" == 'install-fallback' ]] && _upa_fb_resolved=$(_cf_resolve_release "$_upa_fallback" "$SB_ARCH" 2>/dev/null); then
            msg "${YELLOW}[!] $(tprintf cf_latest_fallback_floor "$_upa_latest" "$_upa_fallback")${NC}" >&2
            read -r _upa_latest _upa_want <<< "$_upa_fb_resolved"
            _upa_src="$_upa_fallback_src"
            _upa_url="https://github.com/cloudflare/cloudflared/releases/download/${_upa_latest}/cloudflared-linux-${SB_ARCH}"
            if ! _cf_download_verified "$_upa_latest" "$_upa_want" "$SB_ARCH" "$_upa_tmp/cloudflared"; then
                rm -rf "$_upa_tmp"; ABOX_DEPLOY_TX_TMP=''
                case "$_CF_FETCH_FAIL" in
                    sha) _argo_upa_fail "$(tr_msg cf_sha)"; return 1 ;;
                    chmod) _argo_upa_fail "$(tr_msg cf_chmod)"; return 1 ;;
                    verify) _argo_upa_fail "$(tr_msg cf_upa_verify)"; return 1 ;;
                    *) _argo_upa_fail "$(tr_msg cf_download)"; return 1 ;;
                esac
            fi
        else
            rm -rf "$_upa_tmp"; ABOX_DEPLOY_TX_TMP=''
            case "$_CF_FETCH_FAIL" in
                sha) _argo_upa_fail "$(tr_msg cf_sha)"; return 1 ;;
                chmod) _argo_upa_fail "$(tr_msg cf_chmod)"; return 1 ;;
                verify) _argo_upa_fail "$(tr_msg cf_upa_verify)"; return 1 ;;
                *) _argo_upa_fail "$(tr_msg cf_download)"; return 1 ;;
            esac
        fi
    fi
    # Commit the target BEFORE swapping the binary; a failed commit aborts
    # with the old binary still in place.
    _cf_target_set "$_upa_latest" || { rm -rf "$_upa_tmp"; ABOX_DEPLOY_TX_TMP=''; _argo_upa_fail "$(tprintf cf_target_commit_fail "$_upa_latest")"; return 1; }
    # G4-04 (arb-B): persist the restart intent BEFORE swapping the
    # binary. If the process is killed between the swap and the
    # post-swap pre-record below, the next already-current upa still
    # finds this record and retries the restarts instead of silently
    # running the old binary forever. A save that fails refuses the
    # update with the OLD binary still in place -- never swap first
    # and record later.
    _CF_RESTART_FAILED='argo-vmess argo-vless argo abox-wallos-cftunnel'
    if ! _cf_restart_pending_save; then
        rm -rf "$_upa_tmp"; ABOX_DEPLOY_TX_TMP=''; _argo_upa_fail "$(tprintf cf_upa_restart_pending_fail "$(_cf_restart_pending_path)")"; return 1
    fi
    install_binary_atomically "$_upa_tmp/cloudflared" "$ABOX_CF_BIN" || { rm -rf "$_upa_tmp"; ABOX_DEPLOY_TX_TMP=''; _argo_upa_fail "$(tr_msg cf_install)"; return 1; }
    touch "$ABOX_CF_OWNED_FILE" 2>/dev/null || true
    rm -rf "$_upa_tmp"
    ABOX_DEPLOY_TX_TMP=''
    msg "$(tprintf cf_version "$_upa_latest")"
    # rc 0 = tunnels restarted, rc 2 = none managed (nothing to restart);
    # only rc 1 is a real restart failure. A partial failure is
    # recorded in the pending-restart record so the next already-
    # current upa retries exactly the failed units (Q4-6).
    # Round 4 (GPT round 3): the intended work is recorded BEFORE
    # restarting, so an interruption after the restart attempt (but
    # before the failure record) cannot lose the retry: the next upa
    # retries at most the pre-recorded superset. The pre-record is
    # best-effort -- if it fails, the authoritative post-restart save
    # below still records the failures, so no worse than round 3.
    # The post-restart save itself is strict: a restart failure whose
    # record cannot be saved fails the update visibly (rc 1), and a
    # stale record left behind by a failed removal is reported
    # instead of silently bouncing a tunnel on the next run.
    _CF_RESTART_FAILED='argo-vmess argo-vless argo abox-wallos-cftunnel'
    _cf_restart_pending_save || true
    _cf_restart_managed_units; _upa_rw=$?
    if [[ "$_upa_rw" == 1 ]]; then msg "${YELLOW}[!] $(tr_msg cf_upa_restart_fail)${NC}"; fi
    if ! _cf_restart_pending_save; then
        msg "${YELLOW}[!] $(tprintf cf_upa_restart_pending_fail "$(_cf_restart_pending_path)")${NC}"
        _cf_lock_release
        return 1
    fi
    # B6: the restart re-allocated the temp tunnels' random subdomains;
    # refresh the published state/links now (best-effort -- a failure
    # leaves the old links in place and the per-minute probe retries).
    argo_refresh_temp_domains || true
    _cf_lock_release
    return 0
}

# cf-register: register the currently installed cloudflared binary as the
# administrator-selected target. State only: no download, no binary swap,
# no unit rewrite, no restart. The installed bytes must hash to the
# trusted digest for their version; anything else is refused.
# Q4-4 (round 3): the candidate is NEVER executed by this path. Its
# version is identified purely from its bytes (digest match against
# the vetted table) -- the table IS the trusted metadata, so a
# --version self-report adds no authentication value, and executing
# the candidate to confirm it would re-open the hash-to-exec window
# (the first hash identifies the bytes opened then; --version would
# execute whatever the pathname holds later, and a final re-hash can
# reject the registration but cannot undo the execution). The commit
# step (_cf_register_current) still re-hashes the installed bytes
# before writing the target, so a swap between identification and
# commit is refused.
argo_register_cloudflared() {
    _cf_state_dir_prepare || die "$(tprintf cf_state_dir_unsafe "$(dirname -- "$ABOX_CF_VERSION_FILE")")"
    _cf_lock_acquire || die "$(tr_msg cf_lock_busy)"
    local _cf_reg_installed='' _cf_reg_rc=0 _cf_reg_candidate='' _cf_reg_ver='' _cf_reg_sha='' _cf_reg_src=''
    get_architecture
    case "$SB_ARCH" in amd64|arm64) ;; *) die "$(tprintf cf_arch "$SB_ARCH")" ;; esac
    [[ -x "$ABOX_CF_BIN" ]] || die "$(tr_msg cf_register_no_binary)"
    if _cf_reg_installed=$(_cf_identify_by_digest "$SB_ARCH" 2>/dev/null); then
        _cf_reg_sha=$(_cf_trusted_sha256 "$_cf_reg_installed" "$SB_ARCH") || die "$(tprintf cf_no_trusted_sha "$_cf_reg_installed" "$SB_ARCH")"
    else
        _cf_reg_candidate=$(_cf_candidate_for_install "$CLOUDFLARED_VERSION" pin "$SB_ARCH" 2>/dev/null) || die "$(tr_msg cf_register_unknown)"
        read -r _cf_reg_ver _cf_reg_sha _cf_reg_src <<< "$_cf_reg_candidate"
        _cf_reg_installed=$(_cf_identify_by_digest "$SB_ARCH" "$_cf_reg_ver" "$_cf_reg_sha") || die "$(tr_msg cf_register_unknown)"
    fi
    _cf_register_current "$_cf_reg_installed" "$SB_ARCH" "$_cf_reg_sha"; _cf_reg_rc=$?
    case "$_cf_reg_rc" in
        0) msg "$(tprintf cf_register_done "$_cf_reg_installed")" ;;
        1) die "$(tprintf cf_no_trusted_sha "$_cf_reg_installed" "$SB_ARCH")" ;;
        2) die "$(tprintf cf_register_verify "$_cf_reg_installed" "$SB_ARCH")" ;;
        *) die "$(tprintf cf_target_commit_fail "$_cf_reg_installed")" ;;
    esac
    _cf_lock_release
    return 0
}

_argo_pick_port() {
    # Optional $1: a port that must never be returned (the caller's
    # already-picked peer port). An ss failure fails closed: a query
    # error must never read as "port free" (the old pipeline yielded
    # no output on ss errors, and grep's no-match meant "free").
    local p tries=0 ss_out exclude="${1:-}"
    while (( tries < 40 )); do
        # R7C9-04: when shuf is missing/broken the old constant
        # fallback (28080) retried the same port 40 times: abort
        # whenever 28080 was occupied or excluded. Fall back to
        # $RANDOM picks in range instead.
        p=$(shuf -i 20000-55000 -n 1 2>/dev/null || printf '%s' $((20000 + RANDOM % 35001)))
        if [[ -n "$exclude" && "$exclude" =~ ^[0-9]+$ ]] && (( p == exclude )); then
            tries=$((tries + 1))
            continue
        fi
        ss_out=$(ss -lnt 2>/dev/null) || return 1
        # R14-F09-01: no `grep -q` here. Under global pipefail, grep -q
        # exits on the first match; with a large listen table and an
        # early match the upstream awk/printf die on SIGPIPE (rc 141),
        # which `!` then reads as "port free" and returns an occupied
        # port. A plain grep drains the whole stream, so no SIGPIPE.
        if ! printf '%s\n' "$ss_out" | awk '{print $4}' | grep ":${p}\$" >/dev/null; then
            printf '%s' "$p"; return 0
        fi
        tries=$((tries + 1))
    done
    return 1
}

# Build/refresh the two loopback WS inbounds in the sing-box config.
argo_deploy_ws() {
    local cfg='/etc/sing-box/config.json' tmp_json tmp_cfg cfg_bak=''
    # SX-TMP (M-1): $tmp_json holds the cleartext password / REALITY
    # private key and $cfg_bak a copy of the live config (all
    # credentials); die() exits the process, so only an EXIT trap
    # cleans them on the gate / post-install die paths (same chained
    # idiom as deploy_socks5_landing). Restored on the success path
    # below, once both files are removed explicitly. The trap saves
    # $? in _ec first and restores it with (exit "$_ec") before
    # chaining the previous trap, so the outer trap still sees the
    # real exit code instead of the cleanup's status.
    local _argo_ws_prev_trap_exit='' _argo_ws_exit_trap_cmd='' _argo_ws_old_cmd=''
    _argo_ws_prev_trap_exit=$(trap -p EXIT || true)
    _argo_ws_exit_trap_cmd='local _ec=$?; [[ -n "${tmp_json:-}" ]] && rm -f -- "$tmp_json" 2>/dev/null; [[ -n "${cfg_bak:-}" ]] && rm -f -- "$cfg_bak" 2>/dev/null; [[ -n "${tmp_cfg:-}" ]] && rm -f -- "$tmp_cfg" 2>/dev/null; [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null; (exit "$_ec")'
    if [[ -n "$_argo_ws_prev_trap_exit" ]]; then
        _argo_ws_old_cmd="${_argo_ws_prev_trap_exit#trap -- }"
        _argo_ws_old_cmd="${_argo_ws_old_cmd% EXIT}"
        _argo_ws_exit_trap_cmd="$_argo_ws_exit_trap_cmd; eval $_argo_ws_old_cmd"
    fi
    trap "$_argo_ws_exit_trap_cmd" EXIT
    ARGO_UUID=$(_argo_state_get uuid)
    if [[ ! "$ARGO_UUID" =~ ^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-4[0-9A-Fa-f]{3}-[89AaBb][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$ ]]; then
        ARGO_UUID=$(generate_robust_uuid) || die "$(tr_msg ag_uuid)"
    fi
    ARGO_VMESS_PORT=$(_argo_state_get vmess_port)
    [[ "$ARGO_VMESS_PORT" =~ ^[0-9]+$ ]] || ARGO_VMESS_PORT=$(_argo_pick_port) || die "$(tr_msg ag_vmess_port)"
    ARGO_VLESS_PORT=$(_argo_state_get vless_port)
    if [[ ! "$ARGO_VLESS_PORT" =~ ^[0-9]+$ || "$ARGO_VLESS_PORT" == "$ARGO_VMESS_PORT" ]]; then
        # Re-pick with the VMESS port excluded: a +1 fallback would
        # never be occupancy-checked, so it is deleted, not repaired.
        ARGO_VLESS_PORT=$(_argo_pick_port "$ARGO_VMESS_PORT") || die "$(tr_msg ag_vless_port)"
    fi
    tmp_json=$(mktemp /tmp/A-Box-sb-argo-inbound.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jq -n --rawfile uuid <(printf '%s' "$ARGO_UUID") --argjson vp "$ARGO_VMESS_PORT" --argjson vlp "$ARGO_VLESS_PORT" \
        '({type:"vmess",tag:"vmess-ws-in",listen:"127.0.0.1",listen_port:$vp,
           users:[{uuid:$uuid,alterId:0}],
           transport:{type:"ws",path:("/" + $uuid + "-vmess"),max_early_data:2560,early_data_header_name:"Sec-WebSocket-Protocol"}}),
         ({type:"vless",tag:"vless-ws-in",listen:"127.0.0.1",listen_port:$vlp,
           users:[{uuid:$uuid}],
           transport:{type:"ws",path:("/" + $uuid + "-vless"),max_early_data:2560,early_data_header_name:"Sec-WebSocket-Protocol"}})' \
        > "$tmp_json" || die "$(tr_msg ag_ws_json)"
    tmp_cfg=$(mktemp /tmp/A-Box-singbox-cfg.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    # R14C9-02: refresh preserves existing users on the two argo inbounds
    # (additional credentials are not wiped); the main UUID is prepended
    # only when it is missing. A new inbound, or users that are not an
    # array, falls back to the single-user array built above.
    # M-6 rescan: the live config may legally carry // or /* */
    # comments, which bare jq rejects. Strip once here; the merge
    # below reads the stripped copy. Write paths still target $cfg.
    local _cfg_stripped=''
    _cfg_stripped=$(mktemp /tmp/A-Box-cfg-stripped.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    jsonc_strip_comments "$cfg" 2>/dev/null > "$_cfg_stripped" || true
    # S-X (R30-M02 same-shape, double-tag): same guard as the other
    # seven deploy sites (e.g. deploy_singbox_trojan_landing, and the
    # ShadowTLS companion gate): an independent inbound that merely
    # shares vmess-ws-in / vless-ws-in must not be silently replaced by
    # the merge below; only a single genuine argo WS inbound of each
    # type proceeds. SX-F1: uniqueness gate, not an existence check --
    # a duplicated tag refuses, because the merge below deletes the
    # whole tag group. An unoccupied tag proceeds as before. Genuine
    # here means type vmess / vless, the same type-only test the other
    # seven gates use (ShadowTLS additionally checks its detour pair,
    # which argo has none of). A jq read failure (invalid config)
    # skips the check and lets the merge fail closed as before. The
    # "deploy with a different tag" clause of the other gates is
    # dropped here: these two tags are function-owned constants.
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e '.inbounds[]? | select(.tag=="vmess-ws-in")' "$_cfg_stripped" >/dev/null 2>&1; then
        if ! jq -e '[.inbounds[]? | select(.tag=="vmess-ws-in")] as $same | (($same | length) == 1 and $same[0].type == "vmess")' "$_cfg_stripped" >/dev/null 2>&1; then
            die "Tag 'vmess-ws-in' is already used by an independent inbound (not a VMess inbound) or appears more than once; refusing to replace it. Remove or rename that inbound."
        fi
    fi
    if [[ -f "$cfg" && ! -L "$cfg" ]] && jq -e '.inbounds[]? | select(.tag=="vless-ws-in")' "$_cfg_stripped" >/dev/null 2>&1; then
        if ! jq -e '[.inbounds[]? | select(.tag=="vless-ws-in")] as $same | (($same | length) == 1 and $same[0].type == "vless")' "$_cfg_stripped" >/dev/null 2>&1; then
            die "Tag 'vless-ws-in' is already used by an independent inbound (not a VLESS inbound) or appears more than once; refusing to replace it. Remove or rename that inbound."
        fi
    fi
    if ! jq --slurpfile nb "$tmp_json" --rawfile uuid <(printf '%s' "$ARGO_UUID") \
            '(.inbounds | map(select(.tag=="vmess-ws-in" or .tag=="vless-ws-in"))) as $old
             | .inbounds |= (
                 map(select(.tag!="vmess-ws-in" and .tag!="vless-ws-in"))
                 + [
                     $nb[] as $new
                     | (
                         ($old | map(select(.tag==$new.tag)) | first) as $ex
                         | if ($ex and ($ex.users | type == "array")) then
                               $new | .users = (
                                   if ($ex.users | map(.uuid?) | index($uuid)) then $ex.users
                                   elif $new.type == "vmess" then [{uuid:$uuid,alterId:0}] + $ex.users
                                   else [{uuid:$uuid}] + $ex.users
                                   end
                               )
                           else $new
                           end
                       )
                   ]
               )' \
            "$_cfg_stripped" > "$tmp_cfg" 2>/dev/null; then
        rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg ag_ws_update)"
    fi
    jq empty "$tmp_cfg" >/dev/null 2>&1 || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_json)"; }
    singbox_apply_loopback_guard "$tmp_cfg" || { rm -f "$tmp_cfg" "$tmp_json"; die 'sing-box loopback guard enforcement failed; refusing to install the unguarded config.'; }
    /usr/local/bin/sing-box check -c "$tmp_cfg" >/dev/null 2>&1 \
        || { rm -f "$tmp_cfg" "$tmp_json"; die "$(tr_msg dp_sb_check)"; }
    # R8C9-01: back up the live config before replacing it; without
    # a backup a later restart failure leaves the new config in place
    # with no way back and the existing nodes stalled.
    cfg_bak=$(mktemp /tmp/A-Box-cfg-bak.XXXXXX) || die "$(tr_msg dp_tmpfile)"
    cp -a -- "$cfg" "$cfg_bak" && chmod 600 -- "$cfg_bak" || { rm -f -- "$cfg_bak"; die 'Config backup failed; refusing to replace the live config without a backup.'; }
    install_file_atomically "$tmp_cfg" "$cfg" 600 || { rm -f "$tmp_cfg" "$tmp_json" "$cfg_bak"; die "$(tr_msg dp_sb_cfg)"; }
    prepare_abox_runtime_permissions sing-box || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tr_msg dp_sb_runtime)"; }
    rm -f "$tmp_cfg" "$tmp_json"
    restart_service_soft sing-box || { restore_cfg_backup "$cfg_bak" "$cfg" || msg "${RED}[!] $(tr_msg rollback_copy_fail)${NC}"; restart_service_soft sing-box 2>/dev/null || true; die "$(tr_msg dp_sb_restart)"; }
    rm -f -- "$cfg_bak"
    [[ -n "${_cfg_stripped:-}" ]] && rm -f -- "$_cfg_stripped" 2>/dev/null
    ensure_service_running_soft sing-box || die "$(tr_msg dp_sb_restart)"
    trap - EXIT
    restore_saved_trap EXIT "$_argo_ws_prev_trap_exit"
}

# $1 = unit name (argo-vmess | argo-vless | argo), $2 = cloudflared args (no binary)
# Single source for cloudflared unit args: deploy (temp/fixed) and the
# protocol-switch / upa rewrites all build from here, so the three
# paths can never drift apart. Temp ports prefer the live globals
# (deploy_argo_temp calls this before the state file is written) and
# fall back to the state file (rewrite path).
argo_unit_args() { # $1 = unit name -> prints cloudflared args
    local _p=''
    case "$1" in
        argo-vmess)
            _p="${ARGO_VMESS_PORT:-$(_argo_state_get vmess_port)}"
            printf '%s' "tunnel --no-autoupdate --edge-ip-version auto --protocol $(_cf_protocol_get) --url http://127.0.0.1:${_p}" ;;
        argo-vless)
            _p="${ARGO_VLESS_PORT:-$(_argo_state_get vless_port)}"
            printf '%s' "tunnel --no-autoupdate --edge-ip-version auto --protocol $(_cf_protocol_get) --url http://127.0.0.1:${_p}" ;;
        argo)
            printf '%s' "tunnel --no-autoupdate --edge-ip-version auto --protocol $(_cf_protocol_get) run" ;;
        *) return 1 ;;
    esac
}

argo_write_unit() {
    local name="$1" args="$2"
    local env_file_line='' rc_env_line=''
    local unit
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        unit="/etc/systemd/system/${name}.service"
    else
        unit="/etc/init.d/${name}"
    fi
    # 2ei: refuse to overwrite a foreign unit sharing the name — only
    # A-Box-managed units (written by this function with the marker)
    # may be replaced; same gate as argo_remove_unit. A symlink is
    # refused as well: writing through it would follow the link.
    # R8C9-03: occupancy is -e/-L, not -f: a dangling symlink or a
    # directory at the /etc path must not slip past as "absent".
    if [[ -e "$unit" || -L "$unit" ]]; then
        [[ -f "$unit" && ! -L "$unit" ]] && grep -Fxq '# Managed by A-Box' "$unit" 2>/dev/null || die "Refusing to overwrite foreign service unit ${unit} (not managed by A-Box). Remove or rename it, or deploy with a different name."
    elif [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        # systemd also resolves the same name from runtime and vendor unit
        # dirs; with no /etc unit, a foreign vendor unit must
        # still refuse the takeover (the /etc write + restart below
        # would otherwise shadow and restart an external service).
        local vendor_unit
        for vendor_unit in \
            "/run/systemd/system/${name}.service" \
            "/usr/local/lib/systemd/system/${name}.service" \
            "/usr/lib/systemd/system/${name}.service" \
            "/lib/systemd/system/${name}.service"; do
            if [[ -e "$vendor_unit" || -L "$vendor_unit" ]]; then
                [[ -f "$vendor_unit" && ! -L "$vendor_unit" ]] && grep -Fxq '# Managed by A-Box' "$vendor_unit" 2>/dev/null || die "Refusing to overwrite foreign service unit ${vendor_unit} (not managed by A-Box). Remove or rename it, or deploy with a different name."
            fi
        done
    fi
    if [[ "$name" == 'argo' ]]; then
        env_file_line='EnvironmentFile=/etc/ddr/.argo-token'
        # C9-N02: command_env is not an OpenRC runscript variable
        # (openrc-run(8) lists no such entry) — a plain assignment
        # never reaches the daemon. export does: the runscript shell's
        # exported variables are inherited by start-stop-daemon's child.
        rc_env_line='export TUNNEL_TOKEN="$(cut -d= -f2- /etc/ddr/.argo-token 2>/dev/null)"'
    fi
    # M-08(2): never leave the tunnel log 0644: drop any stale log,
    # then recreate it 0600 at once (systemd appends to the existing
    # file, so the mode survives; OpenRC has no UMask equivalent, so
    # the pre-created file is the only protection there). noclobber
    # refuses a symlink swapped in between the remove and the create.
    rm -f "/etc/ddr/${name}.log"
    ( umask 077; set -o noclobber; : > "/etc/ddr/${name}.log" ) 2>/dev/null || true
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        write_file_atomically_from_stdin "/etc/systemd/system/${name}.service" 600 <<EOF_UNIT || die "$(tprintf ag_unit_fail 'systemd' "$name")"
# Managed by A-Box
[Unit]
Description=A-Box Argo Tunnel (${name})
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
${env_file_line}
UMask=0077
ExecStart=/usr/local/bin/cloudflared ${args}
Restart=on-failure
RestartSec=5
StandardOutput=append:/etc/ddr/${name}.log
StandardError=append:/etc/ddr/${name}.log

[Install]
WantedBy=multi-user.target
EOF_UNIT
        if [[ "$name" == 'argo' && "${_argo_service_touched+x}" == 'x' ]]; then
            _argo_service_touched=1
        fi
        systemctl daemon-reload >/dev/null 2>&1 || die "$(tr_msg ag_reload)"
        # R6C9-03: do not swallow enable failure: restart can
        # succeed now while the tunnel is missing after reboot.
        systemctl enable "${name}.service" >/dev/null 2>&1 || die "$(tr_msg ag_enable)"
        systemctl restart "${name}.service" >/dev/null 2>&1 || die "$(tprintf ag_start "$name")"
    else
        write_file_atomically_from_stdin "/etc/init.d/${name}" 755 <<EOF_RC || die "$(tprintf ag_unit_fail 'OpenRC' "$name")"
#!/sbin/openrc-run
# Managed by A-Box
description="A-Box Argo Tunnel (${name})"
command="/usr/local/bin/cloudflared"
command_args="${args}"
${rc_env_line}
command_background="yes"
pidfile="/run/${name}.pid"
output_log="/etc/ddr/${name}.log"
error_log="/etc/ddr/${name}.log"
depend() { need net; }
EOF_RC
        if [[ "$name" == 'argo' && "${_argo_service_touched+x}" == 'x' ]]; then
            _argo_service_touched=1
        fi
        chmod +x "/etc/init.d/${name}" || die "$(tr_msg ag_orc_chmod)"
        # R6C9-03: do not swallow runlevel registration failure.
        rc-update add "$name" default >/dev/null 2>&1 || die "$(tr_msg ag_enable)"
        rc-service "$name" restart >/dev/null 2>&1 9>&- 10>&- || die "$(tprintf ag_start "$name")"
    fi
}

