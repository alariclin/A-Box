# ABOX-MODULE-BEGIN 15-fusion cn-block/editor-v2/core-history/parameterized-cli
#   Fusion batch 2026-12-09: mainland blacklist for every protocol,
#   routing editor v2, core rollback history, non-interactive CLI.
#   NOTE: this header is stripped by build.sh; it is NOT part of install.sh.
# ABOX-MODULE-END
# FUSION-BEGIN
# ================= fusion: mainland (CN) blacklist, all protocols =================
# Policy truth lives ONLY in the policy file below (independent of .env and
# of .routing-state). Every core artifact is derived from the same
# Loyalsoldier geoip.dat/geosite.dat pair: Xray references geosite:cn and
# geoip:cn as two separate rules, sing-box gets a locally derived rule-set,
# official Hysteria 2 gets ACL rules pointing at the same .dat files, and
# shadowsocks-rust gets an ACL exported from the same .dat pair (CIDR list
# plus domain regexes -- one tier weaker, stated to the user, because the
# SS ACL has no geosite concept and cannot exempt the whitelist).
# Rule order everywhere: private ranges -> bittorrent -> exact whitelist
# (exempts only the CN gate) -> CN block -> user split-routing rules.
# Default off; enabling is an explicit opt-in (deploy prompt or toolbox 5).

cn_policy_file() { printf '%s' "${ABOX_CN_POLICY_FILE:-/etc/ddr/.cn-block-policy.json}"; }
cn_block_dir() { printf '%s' "${ABOX_CN_BLOCK_DIR:-/etc/ddr/cn-block}"; }
cn_geo_dir() { printf '%s' "${ABOX_FUSION_GEO_DIR:-/usr/local/share/xray}"; }

# Exact-match preset whitelist (2026-12-09 deep scan: 2,125 candidates
# against Loyalsoldier geosite:cn, 174 hits). Essential + suggested are
# preset on; optional packs are off until enabled; no whole-domain, ad/
# telemetry, mainland-DNS or akadns exemptions. These exempt only the CN
# gate, never the private-range or bittorrent guards. Turning the preset
# whitelist off is strict block-everything (no exemptions at all).
ABOX_CN_WHITELIST_ESSENTIAL='www.gstatic.com connectivitycheck.gstatic.com captive.apple.com fonts.googleapis.com fonts.gstatic.com ssl.gstatic.com dl.google.com update.googleapis.com safebrowsing.googleapis.com recaptcha.net www.recaptcha.net ocsp.pki.goog crl.pki.goog www.apple.com configuration.apple.com mesu.apple.com swscan.apple.com swdist.apple.com swcdn.apple.com oscdn.apple.com updates.cdn-apple.com updates-http.cdn-apple.com appldnld.apple.com bag.itunes.apple.com itunes.apple.com appleid.cdn-apple.com certs.apple.com valid.apple.com ocsp.apple.com ocsp2.apple.com crl.apple.com push.apple.com www.icloud.com ctldl.windowsupdate.com download.windowsupdate.com dl.delivery.mp.microsoft.com officecdn.microsoft.com storeedgefd.dsx.mp.microsoft.com download.microsoft.com ocsp.globalsign.com crl.globalsign.com clientservices.googleapis.com safebrowsing-cache.google.com dl.l.google.com c.android.clients.google.com checkin.gstatic.com swcatalog.apple.com init.ess.apple.com init.gc.apple.com configuration.ls.apple.com b.c2r.ts.cdn.office.net f.c2r.ts.cdn.office.net www.msftconnecttest.com www.msftncsi.com appleid.apple.com gsa.apple.com idmsa.apple.com gdmf.apple.com apps.apple.com mtalk.google.com'
ABOX_CN_WHITELIST_SUGGESTED='is1-ssl.mzstatic.com is2-ssl.mzstatic.com is3-ssl.mzstatic.com is4-ssl.mzstatic.com is5-ssl.mzstatic.com s.mzstatic.com a1.mzstatic.com a2.mzstatic.com a3.mzstatic.com a4.mzstatic.com a5.mzstatic.com amp-api.apps.apple.com amp-api.music.apple.com music.apple.com podcasts.apple.com play.itunes.apple.com app-site-association.cdn-apple.com smp-device-content.apple.com sylvan.apple.com support.apple.com store.apple.com maps.apple.com cdn.apple-mapkit.com cdn1.apple-mapkit.com cdn2.apple-mapkit.com cdn3.apple-mapkit.com cdn4.apple-mapkit.com weatherkit.apple.com weather-data.apple.com guzzoni.apple.com seed.siri.apple.com redirector.gvt1.com redirector.c.play.google.com redirector.c.mail.google.com redirector.c.chat.google.com vscode.download.prss.microsoft.com download.visualstudio.microsoft.com statics.teams.cdn.office.net shell.cdn.office.net drivers.amd.com cn.download.nvidia.com th.bing.com r.bing.com update.crashlytics.com firebase-settings.crashlytics.com cn.widevine.com alibaba.cdn.steampipe.steamcontent.com ccmdls.adobe.com developer.microsoft.com download.developer.apple.com devimages-cdn.apple.com amp-api-edge.apps.apple.com amp-api-edge.music.apple.com amp-api-search-edge.apps.apple.com amp-api-updates.apps.apple.com amp-api.media.apple.com amp-api.podcasts.apple.com api-edge.apps.apple.com apps.mzstatic.com is1.mzstatic.com is2.mzstatic.com is3.mzstatic.com is4.mzstatic.com is5.mzstatic.com s1.mzstatic.com s2.mzstatic.com s3.mzstatic.com s4.mzstatic.com s5.mzstatic.com adcdownload.apple.com appldnld.g.aaplimg.com cds.apple.com cdsassets.apple.com devstreaming-cdn.apple.com gs-loc.apple.com iphone-ld.apple.com mensura.cdn-apple.com publicassets.cdn-apple.com store.storeimages.cdn-apple.com swcdn.g.aaplimg.com weather-map.apple.com weather-map2.apple.com swallow.apple.com sequoia.apple.com seed-sequoia.siri.apple.com seed-swallow.siri.apple.com probe.siri.apple.com www.support.apple.com km.support.apple.com aod.itunes.apple.com aod-ssl.itunes.apple.com mvod.itunes.apple.com streamingaudio.itunes.apple.com radio.itunes.apple.com podcasts.itunes.apple.com search.itunes.apple.com sync.itunes.apple.com su.itunes.apple.com upp.itunes.apple.com client-api.itunes.apple.com bookkeeper.itunes.apple.com fpinit.itunes.apple.com inappcheck.itunes.apple.com mzstorekit.itunes.apple.com entitlements-edge.itunes.apple.com universal-activity-service.itunes.apple.com np-edge.itunes.apple.com play-edge.itunes.apple.com js-cdn.music.apple.com cache.pack.google.com cache-management-prod.google.com fontfiles.googleapis.com g0.gstatic.com g1.gstatic.com g2.gstatic.com g3.gstatic.com redirector.c.pack.google.com redirector.c.youtubeeducation.com redirector.gcpcdn.gvt1.com redirector.offline-maps.gvt1.com redirector.snap.gvt1.com www.recaptcha-cn.net wear.googleapis.com storeedge.microsoft.com software.download.prss.microsoft.com alt1-mtalk.google.com alt2-mtalk.google.com alt3-mtalk.google.com alt4-mtalk.google.com alt5-mtalk.google.com alt6-mtalk.google.com alt7-mtalk.google.com alt8-mtalk.google.com play.google.com play.googleapis.com play-lh.googleusercontent.com gs.apple.com ig.apple.com'
ABOX_CN_WHITELIST="$ABOX_CN_WHITELIST_ESSENTIAL $ABOX_CN_WHITELIST_SUGGESTED"
ABOX_CN_PRIVATE_CIDRS='127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 ::1/128 fc00::/7 fe80::/10'

# Optional packs (default off, exact domains only).
ABOX_CN_PACK_KASPERSKY='activate.activation-v2.kaspersky.com activation-v2.geo.kaspersky.com activation-v2.kaspersky.com crl.kaspersky.com dc1-cert.ksn.kaspersky-labs.com dc1-file.ksn.kaspersky-labs.com dc1-pp.ksn.kaspersky-labs.com dc1-st.ksn.kaspersky-labs.com dc1.ksn.kaspersky-labs.com dnl-00.geo.kaspersky.com dnl-01.geo.kaspersky.com dnl-02.geo.kaspersky.com dnl-03.geo.kaspersky.com dnl-04.geo.kaspersky.com dnl-05.geo.kaspersky.com dnl-06.geo.kaspersky.com dnl-07.geo.kaspersky.com dnl-08.geo.kaspersky.com dnl-09.geo.kaspersky.com dnl-10.geo.kaspersky.com dnl-11.geo.kaspersky.com dnl-12.geo.kaspersky.com dnl-13.geo.kaspersky.com dnl-14.geo.kaspersky.com dnl-15.geo.kaspersky.com dnl-16.geo.kaspersky.com dnl-17.geo.kaspersky.com dnl-18.geo.kaspersky.com dnl-19.geo.kaspersky.com edge.geo.kaspersky.com ksn-cinfo-geo.kaspersky-labs.com ksn-cinfo.geoksn.kaspersky.com ksn-crypto-info-geo.kaspersky-labs.com ksn-crypto-kas-geo.kaspersky-labs.com ksn-crypto-tcert-geo.kaspersky-labs.com ksn-crypto-url-geo.kaspersky-labs.com ksn-crypto-verdict-geo.kaspersky-labs.com ksn-crypto-wifiplus-geo.kaspersky-labs.com ksn-crypto-wifiplus.geoksn.kaspersky.com ksn-dc1-cert.geoksn.kaspersky.com ksn-dc1-file.geoksn.kaspersky.com ksn-dc1.geoksn.kaspersky.com ksn-file-geo.kaspersky-labs.com ksn-file.geoksn.kaspersky.com ksn-info-geo.kaspersky-labs.com ksn-info.geoksn.kaspersky.com ksn-kas.geoksn.kaspersky.com ksn-mdr.geoksn.kaspersky.com ksn-tcert-geo.kaspersky-labs.com ksn-tcert.geoksn.kaspersky.com ksn-url-geo.kaspersky-labs.com ksn-url.geoksn.kaspersky.com ksn-verdict-geo.kaspersky-labs.com ksn-verdict.geoksn.kaspersky.com mdr.ksn.kaspersky-labs.com p00.upd.kaspersky.com p01.upd.kaspersky.com p02.upd.kaspersky.com p03.upd.kaspersky.com p04.upd.kaspersky.com p05.upd.kaspersky.com p06.upd.kaspersky.com p07.upd.kaspersky.com p08.upd.kaspersky.com p09.upd.kaspersky.com p10.upd.kaspersky.com p11.upd.kaspersky.com p12.upd.kaspersky.com p13.upd.kaspersky.com p14.upd.kaspersky.com p15.upd.kaspersky.com p16.upd.kaspersky.com p17.upd.kaspersky.com p18.upd.kaspersky.com p19.upd.kaspersky.com refresh-bkg.activation-v2.kaspersky.com s00.upd.kaspersky.com s01.upd.kaspersky.com s02.upd.kaspersky.com s03.upd.kaspersky.com s04.upd.kaspersky.com s05.upd.kaspersky.com s06.upd.kaspersky.com s07.upd.kaspersky.com s08.upd.kaspersky.com s09.upd.kaspersky.com s10.upd.kaspersky.com s11.upd.kaspersky.com s12.upd.kaspersky.com s13.upd.kaspersky.com s14.upd.kaspersky.com s15.upd.kaspersky.com s16.upd.kaspersky.com s17.upd.kaspersky.com s18.upd.kaspersky.com s19.upd.kaspersky.com'
cn_pack_domains() {
    case "$1" in
        kaspersky) printf '%s' "$ABOX_CN_PACK_KASPERSKY" ;;
        lenovo) printf '%s' 'lenovo.com www.lenovo.com download.lenovo.com support.lenovo.com pcsupport.lenovo.com thinkpad.com www.thinkpad.com' ;;
        hoyoverse) printf '%s' 'hoyoverse.com www.hoyoverse.com genshin.hoyoverse.com honkaistarrail.hoyoverse.com zenless.hoyoverse.com mihoyo.com www.mihoyo.com' ;;
        geetest) printf '%s' 'geetest.com api.geetest.com static.geetest.com' ;;
        cnai) printf '%s' 'deepseek.com www.deepseek.com api.deepseek.com chat.deepseek.com platform.deepseek.com kimi.com www.kimi.com qwen.ai www.qwen.ai chat.qwen.ai doubao.com www.doubao.com' ;;
        *) return 1 ;;
    esac
}
ABOX_CN_PACKS='kaspersky lenovo hoyoverse geetest cnai'

cn_block_enabled() {
    local _f; _f=$(cn_policy_file)
    [[ -f "$_f" && ! -L "$_f" ]] || return 1
    jq -e '.version == 1 and .cn_block == true' "$_f" >/dev/null 2>&1
}

# Policy switches; missing fields mean the defaults (whitelist on,
# suggested on, no optional packs, HK/TW/MO not blocked).
cn_policy_bool() { # $1=field $2=default(true|false)
    local _f; _f=$(cn_policy_file)
    if [[ -f "$_f" && ! -L "$_f" ]]; then
        jq -e --arg k "$1" --argjson d "$2" 'if .[$k] == null then $d else .[$k] end == true' \
            "$_f" >/dev/null 2>&1
    else
        [[ "$2" == 'true' ]]
    fi
}
# Whitelist tiers: essential (60) / full (198) / off (strict
# block-everything); enabled optional packs are added on top of both
# essential and full, disabled packs never leak in. Default full per
# user decision 2026-12-09.
cn_whitelist_tier() {
    local _f _t=''
    _f=$(cn_policy_file)
    if [[ -f "$_f" && ! -L "$_f" ]]; then
        _t=$(jq -r '.whitelist_tier // empty' "$_f" 2>/dev/null)
    fi
    case "$_t" in
        essential|full|off) printf '%s' "$_t" ;;
        *)
            if [[ -f "$_f" ]] && jq -e '.whitelist_enabled == false' "$_f" >/dev/null 2>&1; then
                printf 'off'
            else
                printf 'full'
            fi ;;
    esac
}
cn_whitelist_enabled() { [[ "$(cn_whitelist_tier)" != 'off' ]]; }
cn_suggested_enabled() { [[ "$(cn_whitelist_tier)" == 'full' ]]; }
cn_block_hktwmo_enabled() { cn_policy_bool block_hktwmo false; }
# IP source: Loyalsoldier only (default) or Loyalsoldier + APNIC-CN
# registered ranges merged (structure ready; default pending decision).
cn_ip_merge_enabled() { cn_policy_bool ip_merge_apnic true; }
cn_pack_enabled() {
    local _f; _f=$(cn_policy_file)
    [[ -f "$_f" && ! -L "$_f" ]] || return 1
    jq -e --arg p "$1" '(.optional_packs // []) | index($p) != null' "$_f" >/dev/null 2>&1
}

# Effective exact-match whitelist under the current policy. Strict mode
# (preset whitelist off) exempts nothing, including packs.
cn_effective_whitelist() {
    local _tier _out _p
    _tier=$(cn_whitelist_tier)
    case "$_tier" in
        off) return 0 ;;
        essential) _out="$ABOX_CN_WHITELIST_ESSENTIAL" ;;
        full) _out="$ABOX_CN_WHITELIST_ESSENTIAL $ABOX_CN_WHITELIST_SUGGESTED" ;;
    esac
    for _p in $ABOX_CN_PACKS; do
        if cn_pack_enabled "$_p"; then
            _out="$_out $(cn_pack_domains "$_p")"
        fi
    done
    printf '%s' "$_out"
}
# Every domain any whitelist variant may contain (strip universe).
cn_whitelist_universe() {
    local _out="$ABOX_CN_WHITELIST" _p
    for _p in $ABOX_CN_PACKS; do _out="$_out $(cn_pack_domains "$_p")"; done
    printf '%s' "$_out"
}

# Merge fields into the policy file atomically (0600), preserving the
# rest. Arguments: jq filter applied to the current policy object.
cn_policy_merge() {
    local _filter="$1" _f _dir _tmp _cur='{}'
    _f=$(cn_policy_file); _dir=$(dirname -- "$_f")
    [[ -d "$_dir" ]] || install -d -m 755 -- "$_dir" || return 1
    [[ ! -L "$_f" ]] || return 1
    if [[ -f "$_f" ]]; then
        _cur=$(jq -c 'if type == "object" then . else {} end' "$_f" 2>/dev/null) || _cur='{}'
        [[ -n "$_cur" ]] || _cur='{}'
    fi
    _tmp=$(mktemp "$_dir/.cn-block-policy.XXXXXX") || return 1
    if ! printf '%s' "$_cur" | jq --arg wl "$ABOX_CN_WHITELIST" \
        ".version = 1 | .source = \"Loyalsoldier/v2ray-rules-dat\"
         | .whitelist = (\$wl | split(\" \")) | .updated_at = (now | floor) | $_filter" \
        > "$_tmp" 2>/dev/null; then
        rm -f -- "$_tmp"; return 1
    fi
    chmod 600 "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_f" || { rm -f -- "$_tmp"; return 1; }
}

# $1 = cn_block true|false, $2 = whitelist_enabled (default: keep)
cn_policy_write() {
    local _on="$1" _wl="${2:-}"
    if [[ "$_wl" == 'false' ]]; then
        cn_policy_merge ".cn_block = $_on | .whitelist_tier = \"off\""
    elif [[ "$_wl" == 'true' ]]; then
        cn_policy_merge ".cn_block = $_on | .whitelist_tier = \"full\""
    else
        cn_policy_merge ".cn_block = $_on"
    fi
}
cn_whitelist_tier_set() { # $1=essential|full|off
    case "$1" in essential|full|off) ;; *) return 1 ;; esac
    cn_policy_merge ".whitelist_tier = \"$1\"" || return 1
    if cn_block_enabled; then
        cn_block_sync_live || return 1
        cn_restart_affected || return 1
    fi
}
cn_whitelist_tier_cycle() {
    local _next
    case "$(cn_whitelist_tier)" in
        full) _next=essential ;;
        essential) _next=off ;;
        *) _next=full ;;
    esac
    cn_whitelist_tier_set "$_next" || return 1
    case "$_next" in
        essential) msg "$(tr_msg cn_block_tier_state_essential)" ;;
        full) msg "$(tr_msg cn_block_tier_state_full)" ;;
        off) msg "$(tr_msg cn_block_tier_state_off)" ;;
    esac
}
cn_policy_set_bool() { # $1=field $2=true|false
    cn_policy_merge ".$1 = $2"
}

# --- Xray segment -----------------------------------------------------------
# Canonical segment; strip removes exactly these shapes (the whitelist
# rule by subset-of-universe, since its list varies by policy/version),
# so disabling restores a jq-formatted config byte for byte.
# Preserve owner/mode of the config being replaced: service users read
# their configs via group, a fresh root:root 0600 breaks startup.
# Live configs may carry JSONC comments (hand-edited); jq alone would
# refuse them and the CN segment would never land. Strip first, the
# same way every other config reader in the script does.
cn_jsonc_cat() { # $1=file
    if declare -F jsonc_strip_comments >/dev/null 2>&1; then
        jsonc_strip_comments "$1"
    else
        cat -- "$1"
    fi
}
cn_preserve_meta() { # $1=tmp $2=original
    _abox_chown_like "$1" "$2" 2>/dev/null || true
    _abox_chmod_like "$1" "$2" 2>/dev/null || chmod 640 "$1" || return 1
}
cn_inject_xray() {
    local _cfg="$1" _mode="$2" _tmp _dir _wl _universe _hktwmo=false
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    _wl=$(cn_effective_whitelist); _universe=$(cn_whitelist_universe)
    cn_block_hktwmo_enabled && _hktwmo=true
    _dir=$(dirname -- "$_cfg")
    _tmp=$(mktemp "$_dir/.A-Box-cn-xray.XXXXXX") || return 1
    if ! cn_jsonc_cat "$_cfg" 2>/dev/null | jq --arg mode "$_mode" --arg wl "$_wl" --arg universe "$_universe" \
            --argjson hktwmo "$_hktwmo" '
        def cn_priv: ["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","100.64.0.0/10","::1/128","fc00::/7","fe80::/10"];
        def cn_wl_rule: {type:"field", domain:(($wl | split(" ") | map(select(length > 0))) | map("full:" + .)), outboundTag:"direct"};
        def cn_seg: [
          {type:"field", ip:cn_priv, outboundTag:"block"},
          {type:"field", domain:["geosite:cn"], outboundTag:"block"},
          {type:"field", ip:["geoip:cn"], outboundTag:"block"},
          {type:"field", domain:["domain:hk","domain:tw","domain:mo"], outboundTag:"block"},
          {type:"field", ip:["geoip:hk","geoip:tw","geoip:mo"], outboundTag:"block"}
        ];
        def is_wl_rule: (.type == "field" and .outboundTag == "direct"
            and ((keys | sort) == ["domain","outboundTag","type"])
            and ((.domain | type) == "array" and (.domain | length) > 0)
            and ([.domain[] | select((startswith("full:") | not)
                or ((ltrimstr("full:")) as $d
                    | (($universe | split(" ")) | index($d)) == null))] | length == 0));
        if type != "object" then error("xray config must be an object") else . end
        | .routing = (.routing // {domainStrategy:"IPOnDemand", rules:[]})
        | if (.routing.rules | type) != "array" then .routing.rules = [] else . end
        | (.routing.rules | map(select(. as $r
            | ((cn_seg | index($r)) == null) and (($r | is_wl_rule) | not)))) as $rest
        | if $mode == "on" then
            ($rest | map(
               . == {type:"field", ip:["127.0.0.0/8","::1/128"], outboundTag:"block"}
               or ((.inboundTag // null) != null and .outboundTag == (.inboundTag[0] // ""))
             ) | index(false) // ($rest | length)) as $priv_at
            | ($rest[$priv_at:] | map(
               . == {type:"field", protocol:["bittorrent"], outboundTag:"block"}
               or . == {type:"field", domain:["geosite:category-ads-all"], outboundTag:"block"}
             ) | index(false) // ($rest[$priv_at:] | length)) as $head_len
            | .routing.rules = ($rest[0:$priv_at] + [cn_seg[0]]
                + $rest[$priv_at:($priv_at + $head_len)]
                + (if ($wl | length) > 0 then [cn_wl_rule] else [] end)
                + cn_seg[1:3]
                + (if $hktwmo then cn_seg[3:5] else [] end)
                + $rest[($priv_at + $head_len):])
            | .routing.domainStrategy = "IPOnDemand"
            | if ([.outbounds[]? | select(.tag == "direct")] | length) == 0
              then .outbounds = ([{protocol:"freedom", tag:"direct"}] + (.outbounds // [])) else . end
            | if ([.outbounds[]? | select(.tag == "block")] | length) == 0
              then .outbounds = ((.outbounds // []) + [{protocol:"blackhole", tag:"block"}]) else . end
          else
            .routing.rules = $rest
          end
    ' > "$_tmp" 2>/dev/null; then rm -f -- "$_tmp"; return 1; fi
    [[ -s "$_tmp" ]] || { rm -f -- "$_tmp"; return 1; }
    jq empty "$_tmp" >/dev/null 2>&1 || { rm -f -- "$_tmp"; return 1; }
    cn_preserve_meta "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
}

# --- sing-box segment -------------------------------------------------------
cn_singbox_ruleset_ref() { # $1=tag
    local _d; _d=$(cn_block_dir)
    if [[ -f "$_d/$1.srs" ]]; then
        jq -n --arg p "$_d/$1.srs" --arg t "$1" '{type:"local", tag:$t, format:"binary", path:$p}'
    else
        jq -n --arg p "$_d/$1.json" --arg t "$1" '{type:"local", tag:$t, format:"source", path:$p}'
    fi
}

cn_inject_singbox() {
    local _cfg="$1" _mode="$2" _tmp _dir _ref _ref_hk _wl _universe _hktwmo=false
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    _wl=$(cn_effective_whitelist); _universe=$(cn_whitelist_universe)
    cn_block_hktwmo_enabled && _hktwmo=true
    _dir=$(dirname -- "$_cfg")
    _ref=$(cn_singbox_ruleset_ref abox-cn) || return 1
    _ref_hk=$(cn_singbox_ruleset_ref abox-hktwmo) || return 1
    _tmp=$(mktemp "$_dir/.A-Box-cn-sb.XXXXXX") || return 1
    if ! cn_jsonc_cat "$_cfg" 2>/dev/null | jq --arg mode "$_mode" --argjson ref "$_ref" --argjson ref_hk "$_ref_hk" \
            --arg wl "$_wl" --arg universe "$_universe" --argjson hktwmo "$_hktwmo" '
        def cn_priv: ["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","100.64.0.0/10","fc00::/7","fe80::/10"];
        def cn_wl_rule: {domain:($wl | split(" ") | map(select(length > 0))), outbound:"direct"};
        def cn_seg: [
          {ip_cidr:cn_priv, action:"reject"},
          {rule_set:["abox-cn"], action:"reject"},
          {rule_set:["abox-hktwmo"], action:"reject"}
        ];
        def is_wl_rule: (.outbound == "direct"
            and ((keys | sort) == ["domain","outbound"])
            and ((.domain | type) == "array" and (.domain | length) > 0)
            and ([.domain[] | select((($universe | split(" ")) | index(.)) == null)] | length == 0));
        if type != "object" then error("sing-box config must be an object") else . end
        | .route = (.route // {})
        | if (.route.rules | type) != "array" then .route.rules = [] else . end
        | (.route.rules | map(select(. as $r
            | ((cn_seg | index($r)) == null) and (($r | is_wl_rule) | not)))) as $rest
        | (.route.rule_set // [] | map(select(.tag != "abox-cn" and .tag != "abox-hktwmo"))) as $rs_rest
        | if $mode == "on" then
            ($rest | map(
               . == {network:["tcp"], action:"sniff"}
               or . == {action:"resolve"}
               or . == {ip_cidr:["127.0.0.0/8","::1/128"], action:"reject"}
             ) | index(false) // ($rest | length)) as $priv_at
            | ($rest[$priv_at:] | map(
               . == {protocol:"bittorrent", action:"reject"}
             ) | index(false) // ($rest[$priv_at:] | length)) as $head_len
            | .route.rules = ($rest[0:$priv_at] + [cn_seg[0]]
                + $rest[$priv_at:($priv_at + $head_len)]
                + (if ($wl | length) > 0 then [cn_wl_rule] else [] end)
                + [cn_seg[1]]
                + (if $hktwmo then [cn_seg[2]] else [] end)
                + $rest[($priv_at + $head_len):])
            | .route.rule_set = ($rs_rest + [$ref] + (if $hktwmo then [$ref_hk] else [] end))
            | if ([.outbounds[]? | select(.tag == "direct")] | length) == 0
              then .outbounds = ([{type:"direct", tag:"direct"}] + (.outbounds // [])) else . end
          else
            .route.rules = $rest
            | if ($rs_rest | length) > 0 then .route.rule_set = $rs_rest else del(.route.rule_set) end
          end
    ' > "$_tmp" 2>/dev/null; then rm -f -- "$_tmp"; return 1; fi
    [[ -s "$_tmp" ]] || { rm -f -- "$_tmp"; return 1; }
    jq empty "$_tmp" >/dev/null 2>&1 || { rm -f -- "$_tmp"; return 1; }
    cn_preserve_meta "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
}

# Policy-driven sync of one JSON config. $1 = xray|singbox, $2 = file
cn_sync_json_config() {
    local _core="$1" _cfg="$2"
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 0
    if cn_block_enabled; then
        if [[ "$_core" == 'singbox' && ! -f "$(cn_block_dir)/abox-cn.json" ]]; then
            cn_derive_artifacts || return 1
        fi
        case "$_core" in
            xray) cn_inject_xray "$_cfg" on ;;
            singbox) cn_inject_singbox "$_cfg" on ;;
            *) return 1 ;;
        esac
    else
        grep -q 'geosite:cn\|geoip:cn\|abox-cn\|abox-hktwmo' "$_cfg" 2>/dev/null || return 0
        case "$_core" in
            xray) cn_inject_xray "$_cfg" off ;;
            singbox) cn_inject_singbox "$_cfg" off ;;
            *) return 1 ;;
        esac
    fi
}

# --- derivation from the Loyalsoldier .dat pair -----------------------------
# Parses geosite.dat/geoip.dat (v2ray protobuf) with python3 stdlib only.
# Writes abox-cn.json + abox-hktwmo.json (sing-box rule-sets), ss-cn.acl +
# ss-cn-hktwmo.acl (shadowsocks-rust), full.txt (geosite:cn full entries,
# for the weekly new-entry alert). Whole-generation atomic switch; any
# failure keeps the previous generation. New full entries since the
# previous generation are recorded in .new-full-alert, never silent.

# Ownership manifest row for the geo .dat pair: when derive replaces
# geoip.dat (merged install / official restore) or fetches a missing
# pair on a non-Xray host, the manifest row must migrate to the
# current consumer family (xray when an A-Box Xray unit exists, else
# cn-block) and its hash must match the live file, or later
# ownership/residue checks certify a stale hash and removing one
# family could delete data the other still reads. Mirrors
# update_geo_ownership in the geo updater script. A missing manifest
# means no rows to refresh (same contract as the updater).
cn_geo_ownership_update() {
    local _geo _fam='cn-block' _unit
    _geo=$(cn_geo_dir)
    for _unit in /etc/systemd/system/xray.service /etc/init.d/xray; do
        if [[ -f "$_unit" && ! -L "$_unit" ]] && grep -Fxq '# Managed by A-Box' "$_unit" 2>/dev/null; then
            _fam='xray'; break
        fi
    done
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -I - "${ABOX_CORE_OWNERSHIP:-/etc/ddr/.managed-core-files.tsv}" \
        "$_fam" "$_geo/geoip.dat" "$_geo/geosite.dat" <<'PY_CN_GEO_OWNER'
import hashlib, os, stat, sys, tempfile
manifest, family, *targets = sys.argv[1:]
if family not in {'xray', 'cn-block'}:
    raise SystemExit(1)
try:
    st = os.lstat(manifest)
except FileNotFoundError:
    raise SystemExit(0)
if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) \
        or st.st_mode & 0o077 or st.st_size > 4 * 1024 * 1024 \
        or (os.geteuid() == 0 and (st.st_uid != 0 or st.st_gid != 0)):
    raise SystemExit(1)
rows = []
with open(manifest, 'r', encoding='utf-8') as f:
    for line in f:
        parts = line.rstrip('\n').split('\t')
        if len(parts) != 4 or parts[0] not in {'F', 'D'} \
                or not parts[2].startswith('/') or '\x00' in line:
            raise SystemExit(1)
        rows.append(parts)
if len({(r[0], r[1], r[2]) for r in rows}) != len(rows):
    raise SystemExit(1)
for target in targets:
    if not os.path.lexists(target):
        continue
    st = os.lstat(target)
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) \
            or st.st_mode & 0o022 or st.st_nlink != 1 \
            or (os.geteuid() == 0 and (st.st_uid != 0 or st.st_gid != 0)):
        raise SystemExit(1)
    h = hashlib.sha256()
    with open(target, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    matches = [r for r in rows if r[0] == 'F'
               and r[1] in {'xray', 'cn-block'} and r[2] == target]
    if not matches:
        rows.append(['F', family, target, h.hexdigest()])
    else:
        matches[0][1] = family
        matches[0][3] = h.hexdigest()
        for _extra in matches[1:]:
            rows.remove(_extra)
out = ''.join('\t'.join(row) + '\n'
              for row in sorted(rows, key=lambda r: (r[1], os.fsencode(r[2]))))
if len(out.encode('utf-8')) > 4 * 1024 * 1024:
    raise SystemExit(1)
dirname = os.path.dirname(manifest) or '.'
fd, tmp = tempfile.mkstemp(prefix='.managed-core-files.geo.', dir=dirname, text=True)
try:
    with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
        f.write(out)
        f.flush(); os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    if os.geteuid() == 0:
        os.chown(tmp, 0, 0)
    os.replace(tmp, manifest)
except Exception:
    try: os.unlink(tmp)
    except OSError: pass
    raise
PY_CN_GEO_OWNER
}

# A non-Xray host (sing-box/Hysteria/SS only) may never have fetched
# the Loyalsoldier pair; derive must pull the missing file(s) through
# the existing verified fetch path instead of failing forever.
cn_geo_ensure_dat() {
    local _geo _f _tmp _missing=0
    _geo=$(cn_geo_dir)
    for _f in geoip.dat geosite.dat; do
        if [[ -e "$_geo/$_f" || -L "$_geo/$_f" ]]; then
            [[ -f "$_geo/$_f" && ! -L "$_geo/$_f" ]] || return 1
        else
            _missing=1
        fi
    done
    (( _missing == 0 )) && return 0
    declare -F fetch_geo_data >/dev/null 2>&1 || return 1
    install -d -m 755 -- "$_geo" || return 1
    _tmp=$(mktemp -d) || return 1
    for _f in geoip.dat geosite.dat; do
        [[ -f "$_geo/$_f" ]] && continue
        # fetch_geo_data dies on failure; keep that inside a subshell
        # so derive can report failure instead of killing the menu.
        if ! ( fetch_geo_data "$_f" \
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$_f" \
                "$_tmp/$_f" ); then
            rm -rf -- "$_tmp"; return 1
        fi
        if declare -F install_file_atomically >/dev/null 2>&1; then
            install_file_atomically "$_tmp/$_f" "$_geo/$_f" 644 \
                || { rm -rf -- "$_tmp"; return 1; }
        else
            install -m 644 -- "$_tmp/$_f" "$_geo/$_f" \
                || { rm -rf -- "$_tmp"; return 1; }
        fi
    done
    rm -rf -- "$_tmp"
    [[ -f "$_geo/geoip.dat" && -f "$_geo/geosite.dat" ]] || return 1
    cn_geo_ownership_update
}

cn_derive_artifacts() {
    local _geo _dir _stage _old
    _geo=$(cn_geo_dir); _dir=$(cn_block_dir)
    cn_geo_ensure_dat || return 1
    # Merge off: restore the official dat first, or the merged CN set
    # would feed back into this derivation as if it were Loyalsoldier's.
    if ! cn_ip_merge_enabled && [[ -f "$_dir/geoip-official.dat" && -f "$_dir/geoip-merged.dat" ]] \
       && cmp -s -- "$_dir/geoip-merged.dat" "$_geo/geoip.dat" 2>/dev/null; then
        cp -- "$_dir/geoip-official.dat" "$_geo/geoip.dat" 2>/dev/null || true
        cn_geo_ownership_update || return 1
    fi
    command -v python3 >/dev/null 2>&1 || return 1
    install -d -m 755 -- "$(dirname -- "$_dir")" || return 1
    _stage=$(mktemp -d "$(dirname -- "$_dir")/.cn-block-stage.XXXXXX") || return 1
    local _apnic=''
    if cn_ip_merge_enabled; then
        _apnic="${ABOX_APNIC_FILE:-$_stage/apnic-delegated.txt}"
        if [[ -z "${ABOX_APNIC_FILE:-}" ]]; then
            if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-time 60 -o "$_apnic" \
                    'https://ftp.apnic.net/stats/apnic/delegated-apnic-latest' 2>/dev/null \
               || [[ ! -s "$_apnic" ]]; then
                # Fall back to the cached copy from the last good derive.
                if [[ -s "$_dir/apnic-delegated.txt" ]]; then
                    cp -- "$_dir/apnic-delegated.txt" "$_apnic" || { rm -rf -- "$_stage"; return 1; }
                else
                    rm -rf -- "$_stage"; return 1
                fi
            fi
        fi
        [[ -s "$_apnic" ]] || { rm -rf -- "$_stage"; return 1; }
    fi
    # IP fusion C: MaxMind GeoLite2-Country CSV is downloaded at deploy
    # time with the operator's own license key (never redistributed);
    # without a key the derive degrades to Loyalsoldier+APNIC and the
    # status line says so. ip2asn feeds the overseas-cloud exemption.
    local _mm_csv="${ABOX_MAXMIND_CSV:-}" _ip2asn="${ABOX_IP2ASN_FILE:-}"
    if cn_ip_merge_enabled; then
        if [[ -z "$_mm_csv" ]]; then
            local _mm_key="${MAXMIND_LICENSE_KEY:-}"
            if [[ -z "$_mm_key" && -f "$ABOX_ENV" ]]; then
                _mm_key=$(sed -n 's/^MAXMIND_LICENSE_KEY=//p' "$ABOX_ENV" | tail -n 1 | tr -d '"'"'"'')
            fi
            if [[ -n "$_mm_key" ]] && curl -fsSL --proto '=https' --proto-redir '=https' --max-time 120 -o "$_stage/mm.zip" \
                    "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=$_mm_key&suffix=zip" 2>/dev/null; then
                if python3 -I - "$_stage/mm.zip" "$_stage/mm" <<'PY_MM_UNZIP'
import os, sys, zipfile
os.makedirs(sys.argv[2], exist_ok=True)
with zipfile.ZipFile(sys.argv[1]) as z:
    for name in z.namelist():
        base = os.path.basename(name)
        if base in ('GeoLite2-Country-Blocks-IPv4.csv',
                    'GeoLite2-Country-Locations-en.csv'):
            with open(os.path.join(sys.argv[2], base), 'wb') as fh:
                fh.write(z.read(name))
PY_MM_UNZIP
                then _mm_csv="$_stage/mm"; fi
                rm -f -- "$_stage/mm.zip"
            fi
        fi
        if [[ -z "$_ip2asn" ]]; then
            _ip2asn="$_stage/ip2asn-v4.tsv"
            if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-time 60 'https://iptoasn.com/data/ip2asn-v4.tsv.gz' 2>/dev/null \
                    | gzip -dc > "$_ip2asn" 2>/dev/null || [[ ! -s "$_ip2asn" ]]; then
                if [[ -s "$_dir/ip2asn-v4.tsv" ]]; then
                    cp -- "$_dir/ip2asn-v4.tsv" "$_ip2asn" || _ip2asn=''
                else
                    _ip2asn=''
                fi
            fi
        fi
    fi
    if ! python3 -I - "$_geo/geosite.dat" "$_geo/geoip.dat" "$_stage" \
            "$ABOX_CN_PRIVATE_CIDRS" "$_apnic" "$_mm_csv" "$_ip2asn" <<'PY_CN_DERIVE'
import ipaddress, json, os, re, sys
geosite_path, geoip_path, stage, private, apnic_path = sys.argv[1:6]
mm_csv = sys.argv[6] if len(sys.argv) > 6 else ''
ip2asn_path = sys.argv[7] if len(sys.argv) > 7 else ''

def varint(buf, pos):
    result = shift = 0
    while True:
        b = buf[pos]; pos += 1
        result |= (b & 0x7f) << shift
        if not b & 0x80:
            return result, pos
        shift += 7

def fields(buf):
    pos, out = 0, []
    while pos < len(buf):
        key, pos = varint(buf, pos)
        num, wire = key >> 3, key & 7
        if wire == 0:
            val, pos = varint(buf, pos)
        elif wire == 2:
            ln, pos = varint(buf, pos)
            val = buf[pos:pos + ln]; pos += ln
        elif wire == 5:
            val = buf[pos:pos + 4]; pos += 4
        elif wire == 1:
            val = buf[pos:pos + 8]; pos += 8
        else:
            raise ValueError('bad wire type')
        out.append((num, val))
    return out

def entries(path):
    with open(path, 'rb') as fh:
        data = fh.read()
    for num, val in fields(data):
        if num == 1 and isinstance(val, bytes):
            yield fields(val)

suffix, full, keyword, regex = set(), set(), set(), set()
for entry in entries(geosite_path):
    code = None; domains = []
    for num, val in entry:
        if num == 1 and isinstance(val, bytes):
            code = val.decode('utf-8', 'replace')
        elif num == 2 and isinstance(val, bytes):
            dtype, dval = 0, ''
            for n2, v2 in fields(val):
                if n2 == 1 and isinstance(v2, int):
                    dtype = v2
                elif n2 == 2 and isinstance(v2, bytes):
                    dval = v2.decode('utf-8', 'replace')
            domains.append((dtype, dval))
    if (code or '').upper() != 'CN':
        continue
    for dtype, dval in domains:
        d = dval.strip().lower().rstrip('.')
        if not d:
            continue
        if dtype == 2:
            suffix.add(d)
        elif dtype == 3:
            full.add(d)
        elif dtype == 1:
            regex.add(dval)
        else:
            keyword.add(d)
geoip = {}
for entry in entries(geoip_path):
    code = None; nets = []
    for num, val in entry:
        if num == 1 and isinstance(val, bytes):
            code = val.decode('utf-8', 'replace')
        elif num == 2 and isinstance(val, bytes):
            ip_bytes, prefix = None, None
            for n2, v2 in fields(val):
                if n2 == 1 and isinstance(v2, bytes):
                    ip_bytes = v2
                elif n2 == 2 and isinstance(v2, int):
                    prefix = v2
            if ip_bytes is not None and prefix is not None:
                nets.append(str(ipaddress.ip_network(
                    (ipaddress.ip_address(ip_bytes), prefix), strict=False)))
    if code:
        geoip[code.upper()] = nets
cidrs = geoip.get('CN', [])
if apnic_path:
    # IP fusion C: registration (APNIC CN) + MaxMind geography fill,
    # minus auto-exemptions (HK/MO/TW-registered and overseas-cloud ASN
    # ranges inside the geography-only part). v6: registration only.
    # Without MaxMind data: Loyalsoldier union APNIC (degraded mode).
    def to_ranges(nets):
        out = []
        for n in nets:
            net = ipaddress.ip_network(n)
            out.append((int(net.network_address), int(net.broadcast_address)))
        return out
    def merge_ranges(ranges):
        out = []
        for a, b in sorted(ranges):
            if out and a <= out[-1][1] + 1:
                out[-1] = (out[-1][0], max(out[-1][1], b))
            else:
                out.append((a, b))
        return out
    def subtract_ranges(base, cut):
        out = []
        cut = merge_ranges(cut)
        for a, b in merge_ranges(base):
            cur = a
            for ca, cb in cut:
                if cb < cur or ca > b:
                    continue
                if ca > cur:
                    out.append((cur, min(ca - 1, b)))
                cur = max(cur, cb + 1)
                if cur > b:
                    break
            if cur <= b:
                out.append((cur, b))
        return out
    def ranges_to_cidrs(ranges, version=4):
        out = []
        cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        for a, b in merge_ranges(ranges):
            out += [str(n) for n in ipaddress.summarize_address_range(cls(a), cls(b))]
        return out
    reg_v4, reg_v6, hktwmo_reg = [], [], []
    with open(apnic_path, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            parts = line.strip().split('|')
            if len(parts) < 7 or parts[6] not in ('allocated', 'assigned'):
                continue
            cc, typ = parts[1], parts[2]
            if typ == 'ipv4' and cc in ('CN', 'HK', 'MO', 'TW'):
                start = int(ipaddress.ip_address(parts[3]))
                rng = (start, start + int(parts[4]) - 1)
                (reg_v4 if cc == 'CN' else hktwmo_reg).append(rng)
            elif typ == 'ipv6' and cc == 'CN':
                net = ipaddress.ip_network(
                    (ipaddress.ip_address(parts[3]), int(parts[4])), strict=False)
                reg_v6.append((int(net.network_address), int(net.broadcast_address)))
    if not reg_v4:
        sys.exit('cn derivation: APNIC merge produced no CN ranges')
    loy_v4 = to_ranges([c for c in cidrs if ':' not in c])
    geo_v4 = []
    if mm_csv:
        import csv
        loc = {}
        try:
            with open(os.path.join(mm_csv, 'GeoLite2-Country-Locations-en.csv'),
                      newline='', encoding='utf-8', errors='replace') as fh:
                for row in csv.DictReader(fh):
                    if row.get('country_iso_code') == 'CN':
                        loc[row['geoname_id']] = True
            with open(os.path.join(mm_csv, 'GeoLite2-Country-Blocks-IPv4.csv'),
                      newline='', encoding='utf-8', errors='replace') as fh:
                for row in csv.DictReader(fh):
                    gid = row.get('geoname_id') or row.get('registered_country_geoname_id')
                    if gid in loc and row.get('network'):
                        geo_v4 += to_ranges([row['network']])
        except Exception:
            geo_v4 = []
    if geo_v4:
        mode = 'fusion-c'
        overseas_asn = {714, 16509, 14618, 20473, 13335, 15169, 8075,
                        20940, 54113}
        cloud_ranges = []
        if ip2asn_path and os.path.isfile(ip2asn_path):
            with open(ip2asn_path, encoding='utf-8', errors='replace') as fh:
                for line in fh:
                    f = line.rstrip('\n').split('\t')
                    if len(f) >= 3 and f[2].isdigit() and int(f[2]) in overseas_asn:
                        cloud_ranges.append((int(ipaddress.ip_address(f[0])),
                                             int(ipaddress.ip_address(f[1]))))
        geo_only = subtract_ranges(geo_v4, reg_v4)
        exempt = []
        for a, b in geo_only:
            for ca, cb in merge_ranges(hktwmo_reg + cloud_ranges):
                lo, hi = max(a, ca), min(b, cb)
                if lo <= hi:
                    exempt.append((lo, hi))
        merged_v4_ranges = subtract_ranges(
            merge_ranges(reg_v4 + geo_v4), exempt)
    else:
        mode = 'loyalsoldier+apnic'
        merged_v4_ranges = merge_ranges(reg_v4 + loy_v4)
    merged = ranges_to_cidrs(merged_v4_ranges) + ranges_to_cidrs(reg_v6, 6)
    coverage = sum(b - a + 1 for a, b in merged_v4_ranges)
    stats_path = os.path.join(os.path.dirname(stage), 'cn-block', 'ip-merge-stats.json')
    try:
        with open(stats_path) as fh:
            prev = json.load(fh).get('v4_coverage', 0)
    except Exception:
        prev = 0
    # Coverage definition changed when collapsing landed; only compare
    # like-for-like magnitudes (previous inflated sums exceed 400M).
    if prev and prev < 400_000_000 and abs(coverage - prev) / prev > 0.10:
        sys.exit('cn derivation: merged coverage jump >10%%, keeping previous')
    with open(os.path.join(stage, 'ip-merge-stats.json'), 'w') as fh:
        json.dump({'v4_coverage': coverage, 'cidrs': len(merged),
                   'mode': mode}, fh)
    def enc_varint(n):
        out = b''
        while True:
            b = n & 0x7f; n >>= 7
            if n:
                out += bytes([b | 0x80])
            else:
                return out + bytes([b])
    def enc_field(num, payload):
        return enc_varint((num << 3) | 2) + enc_varint(len(payload)) + payload
    def enc_cidr(c):
        net = ipaddress.ip_network(c)
        return enc_field(1, net.network_address.packed) + \
            enc_varint((2 << 3) | 0) + enc_varint(net.prefixlen)
    with open(geoip_path, 'rb') as fh:
        raw = fh.read()
    out = b''
    for num, val in fields(raw):
        if num == 1 and isinstance(val, bytes):
            code = None
            for n2, v2 in fields(val):
                if n2 == 1 and isinstance(v2, bytes):
                    code = v2.decode('utf-8', 'replace')
            if (code or '').upper() == 'CN':
                entry = enc_field(1, b'CN')
                for c in merged:
                    entry += enc_field(2, enc_cidr(c))
                out += enc_field(1, entry)
                continue
        out += enc_field(num, val) if isinstance(val, bytes) else \
            enc_varint((num << 3) | 0) + enc_varint(val)
    with open(os.path.join(stage, 'geoip-merged.dat'), 'wb') as fh:
        fh.write(out)
    cidrs = merged
hktwmo = sorted(set(geoip.get('HK', []) + geoip.get('TW', []) + geoip.get('MO', [])))
if not suffix or not cidrs:
    sys.exit('cn derivation: empty geosite:cn or geoip:cn')
# Whitelist exact names stay in the derived block set: the whitelist
# rule ahead of the block exempts them, strict mode blocks them.
rule = {}
if suffix:
    rule['domain_suffix'] = sorted(suffix)
if full:
    rule['domain'] = sorted(full)
if keyword:
    rule['domain_keyword'] = sorted(keyword)
if regex:
    rule['domain_regex'] = sorted(regex)
rule['ip_cidr'] = sorted(set(cidrs))
with open(os.path.join(stage, 'abox-cn.json'), 'w') as fh:
    json.dump({'version': 1, 'rules': [rule]}, fh)
hk_rule = {'domain_suffix': ['hk', 'tw', 'mo'], 'ip_cidr': hktwmo}
with open(os.path.join(stage, 'abox-hktwmo.json'), 'w') as fh:
    json.dump({'version': 1, 'rules': [hk_rule]}, fh)
with open(os.path.join(stage, 'full.txt'), 'w') as fh:
    fh.write('\n'.join(sorted(full)) + '\n')
def write_ss_acl(path, extra_cidrs, extra_suffixes):
    with open(path, 'w') as fh:
        fh.write('# Managed by A-Box: mainland block, derived from Loyalsoldier geoip/geosite.dat\n')
        fh.write('[accept_all]\n[outbound_block_list]\n')
        for cidr in private.split():
            fh.write(cidr + '\n')
        for cidr in sorted(set(cidrs)):
            fh.write(cidr + '\n')
        for cidr in extra_cidrs:
            fh.write(cidr + '\n')
        for d in sorted(suffix):
            fh.write('||' + d + '\n')
        for d in sorted(full):
            fh.write('|' + d + '\n')
        for d in sorted(keyword):
            fh.write('.*' + re.escape(d) + '.*\n')
        for r in sorted(regex):
            fh.write(r + '\n')
        for d in extra_suffixes:
            fh.write('||' + d + '\n')
write_ss_acl(os.path.join(stage, 'ss-cn.acl'), [], [])
write_ss_acl(os.path.join(stage, 'ss-cn-hktwmo.acl'), hktwmo, ['hk', 'tw', 'mo'])
print('suffix=%d full=%d keyword=%d regex=%d cidr=%d hktwmo_cidr=%d' % (
    len(suffix), len(full), len(keyword), len(regex), len(set(cidrs)), len(hktwmo)))
PY_CN_DERIVE
    then
        rm -rf -- "$_stage"; return 1
    fi
    # New geosite:cn full entries vs the previous generation: alert file,
    # shown in the menu/status, never silently absorbed.
    if [[ -f "$_dir/full.txt" ]]; then
        comm -13 <(sort -u -- "$_dir/full.txt") <(sort -u -- "$_stage/full.txt") \
            > "$_stage/.new-full-alert" 2>/dev/null || true
        [[ -s "$_stage/.new-full-alert" ]] || rm -f -- "$_stage/.new-full-alert"
    fi
    if [[ -x /usr/local/bin/sing-box ]]; then
        local _rs
        for _rs in abox-cn abox-hktwmo; do
            if /usr/local/bin/sing-box rule-set compile --output "$_stage/$_rs.srs" \
                    "$_stage/$_rs.json" >/dev/null 2>&1 && [[ -s "$_stage/$_rs.srs" ]]; then
                :
            else
                rm -f -- "$_stage/$_rs.srs"
            fi
        done
    fi
    jq -e '.version == 1 and (.rules | length) == 1' "$_stage/abox-cn.json" >/dev/null 2>&1 \
        || { rm -rf -- "$_stage"; return 1; }
    chmod 644 "$_stage"/* 2>/dev/null || true
    # Core services run as dedicated users; the artifact dir must be
    # traversable or ssserver/sing-box/hysteria cannot read their ACLs.
    chmod 755 "$_stage" || { rm -rf -- "$_stage"; return 1; }
    # Preserve cross-generation state the switch would otherwise delete.
    local _keep
    for _keep in geoip-official.dat apnic-delegated.txt ip-merge-stats.json ip2asn-v4.tsv; do
        if [[ -f "$_dir/$_keep" && ! -f "$_stage/$_keep" ]]; then
            cp -- "$_dir/$_keep" "$_stage/$_keep" 2>/dev/null || true
        fi
    done
    _old=''
    if [[ -d "$_dir" && ! -L "$_dir" ]]; then
        _old="$(dirname -- "$_dir")/.cn-block-old.$$"
        rm -rf -- "$_old"
        mv -- "$_dir" "$_old" || { rm -rf -- "$_stage"; return 1; }
    elif [[ -e "$_dir" || -L "$_dir" ]]; then
        rm -rf -- "$_stage"; return 1
    fi
    if ! mv -- "$_stage" "$_dir"; then
        [[ -n "$_old" ]] && mv -- "$_old" "$_dir" 2>/dev/null
        rm -rf -- "$_stage"; return 1
    fi
    [[ -n "$_old" ]] && rm -rf -- "$_old"
    # Xray reads geoip:cn from the shared asset dat: install the merged
    # dat there (all other countries copied verbatim), keeping the
    # official dat for restore when the merge is turned off.
    if cn_ip_merge_enabled && [[ -f "$_dir/geoip-merged.dat" ]]; then
        if ! cmp -s -- "$_dir/geoip-merged.dat" "$_geo/geoip.dat" 2>/dev/null; then
            cp -- "$_geo/geoip.dat" "$_dir/geoip-official.dat" 2>/dev/null || true
            cp -- "$_dir/geoip-merged.dat" "$_geo/geoip.dat" 2>/dev/null || return 1
            chmod 644 "$_geo/geoip.dat" 2>/dev/null || true
        fi
    elif [[ -f "$_dir/geoip-official.dat" && -f "$_dir/geoip-merged.dat" ]] \
         && cmp -s -- "$_dir/geoip-merged.dat" "$_geo/geoip.dat" 2>/dev/null; then
        cp -- "$_dir/geoip-official.dat" "$_geo/geoip.dat" 2>/dev/null || true
        chmod 644 "$_geo/geoip.dat" 2>/dev/null || true
    fi
    cn_geo_ownership_update || return 1
    return 0
}

# --- Hysteria 2 (official) ACL ----------------------------------------------
# A hand-written top-level acl: outside the managed block must never be
# silently overridden (duplicate YAML keys) or deleted.
cn_hy2_unmanaged_acl_present() {
    local _cfg="${ABOX_HY2_CONFIG:-/etc/hysteria/config.yaml}"
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    awk '/^# A-Box cn-block begin$/{skip=1} !skip && /^acl:/{found=1} /^# A-Box cn-block end$/{skip=0} END{exit !found}' "$_cfg"
}

cn_ss_unmanaged_acl_present() {
    local _cfg="${ABOX_SS_CONFIG:-/etc/shadowsocks/config.json}" _cur
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 1
    _cur=$(jq -r '.acl // empty' "$_cfg" 2>/dev/null)
    [[ -n "$_cur" && "$_cur" != "$(cn_block_dir)/ss-cn.acl" \
       && "$_cur" != "$(cn_block_dir)/ss-cn-hktwmo.acl" \
       && "$_cur" != "$(cn_block_dir)/ss-effective.acl" ]]
}

# Effective Hysteria ACL under the current policy (whitelist exemptions
# vary by toggle, so it is generated at sync time, not derive time).
cn_hy2_write_acl() {
    local _dir _tmp _d
    _dir=$(cn_block_dir)
    install -d -m 755 -- "$_dir" || return 1
    chmod 755 "$_dir" 2>/dev/null || true
    _tmp=$(mktemp "$_dir/.hy2-effective.XXXXXX") || return 1
    {
        printf '%s\n' '# Managed by A-Box: mainland block, Loyalsoldier geoip/geosite.dat'
        for _d in $ABOX_CN_PRIVATE_CIDRS; do printf 'reject(%s)\n' "$_d"; done
        for _d in $(cn_effective_whitelist); do printf 'direct(%s)\n' "$_d"; done
        printf '%s\n' 'reject(geosite:cn)' 'reject(geoip:cn)'
        if cn_block_hktwmo_enabled; then
            printf '%s\n' 'reject(suffix:hk)' 'reject(suffix:tw)' 'reject(suffix:mo)' \
                'reject(geoip:hk)' 'reject(geoip:tw)' 'reject(geoip:mo)'
        fi
        printf '%s\n' 'direct(all)'
    } > "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    chmod 644 "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_dir/hy2-effective.acl" || { rm -f -- "$_tmp"; return 1; }
}

cn_sync_hy2_config() {
    local _cfg="${ABOX_HY2_CONFIG:-/etc/hysteria/config.yaml}" _tmp _dir _geo _blk
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 0
    if cn_block_enabled; then
        cn_hy2_unmanaged_acl_present && return 1
        cn_hy2_write_acl || return 1
    fi
    _dir=$(dirname -- "$_cfg"); _geo=$(cn_geo_dir); _blk=$(cn_block_dir)
    _tmp=$(mktemp "$_dir/.A-Box-cn-hy2.XXXXXX") || return 1
    awk '/^# A-Box cn-block begin$/{skip=1} !skip{print} /^# A-Box cn-block end$/{skip=0}' \
        "$_cfg" > "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    if cn_block_enabled; then
        {
            printf '%s\n' '# A-Box cn-block begin'
            printf '%s\n' 'acl:'
            printf '  file: %s/hy2-effective.acl\n' "$_blk"
            if cn_ip_merge_enabled && [[ -f "$_blk/geoip-merged.dat" ]]; then
                printf '  geoip: %s/geoip-merged.dat\n' "$_blk"
            else
                printf '  geoip: %s/geoip.dat\n' "$_geo"
            fi
            printf '  geosite: %s/geosite.dat\n' "$_geo"
            printf '%s\n' '# A-Box cn-block end'
        } >> "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    fi
    cn_preserve_meta "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
}

# --- shadowsocks-rust ACL field in config.json ------------------------------
cn_ss_write_effective_acl() { # $1=source acl
    local _src="$1" _dir _tmp _wl
    _dir=$(cn_block_dir); _wl=$(cn_effective_whitelist)
    [[ -f "$_src" ]] || return 1
    _tmp=$(mktemp "$_dir/.ss-effective.XXXXXX") || return 1
    if [[ -n "$_wl" ]]; then
        awk -v wl=" $_wl " '{ if ($0 ~ /^\|[^|]/ && index(wl, " " substr($0, 2) " ")) next; print }' \
            "$_src" > "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    else
        cp -- "$_src" "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    fi
    chmod 644 "$_tmp" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_dir/ss-effective.acl" || { rm -f -- "$_tmp"; return 1; }
}
cn_sync_ss_config() {
    local _cfg="${ABOX_SS_CONFIG:-/etc/shadowsocks/config.json}" _tmp _dir _acl
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 0
    if cn_block_hktwmo_enabled; then
        _acl="$(cn_block_dir)/ss-cn-hktwmo.acl"
    else
        _acl="$(cn_block_dir)/ss-cn.acl"
    fi
    if cn_block_enabled; then
        cn_ss_unmanaged_acl_present && return 1
        if [[ ! -f "$_acl" ]]; then
            cn_derive_artifacts || return 1
        fi
        cn_ss_write_effective_acl "$_acl" || return 1
        _acl="$(cn_block_dir)/ss-effective.acl"
    else
        cn_ss_unmanaged_acl_present && return 0
    fi
    _dir=$(dirname -- "$_cfg")
    _tmp=$(mktemp "$_dir/.A-Box-cn-ss.XXXXXX") || return 1
    if cn_block_enabled; then
        jq --arg acl "$_acl" '.acl = $acl' "$_cfg" > "$_tmp" 2>/dev/null \
            || { rm -f -- "$_tmp"; return 1; }
    else
        jq --arg a "$(cn_block_dir)/ss-cn.acl" --arg b "$(cn_block_dir)/ss-cn-hktwmo.acl" \
            --arg c "$(cn_block_dir)/ss-effective.acl" \
            'if .acl == $a or .acl == $b or .acl == $c then del(.acl) else . end' "$_cfg" > "$_tmp" 2>/dev/null \
            || { rm -f -- "$_tmp"; return 1; }
    fi
    [[ -s "$_tmp" ]] || { rm -f -- "$_tmp"; return 1; }
    cn_preserve_meta "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
    mv -f -- "$_tmp" "$_cfg" || { rm -f -- "$_tmp"; return 1; }
}

# cn-direct (geosite:cn -> direct) and the CN block are mutually exclusive.
cn_direct_rule_present() {
    [[ -f "$ROUTING_STATE_FILE" ]] || return 1
    jq -e '[.rules[]? | select(.outbound == "direct"
        and ((.domains // []) | index("geosite:cn") != null))] | length > 0' \
        "$ROUTING_STATE_FILE" >/dev/null 2>&1
}

cn_restart_affected() {
    local _srv _rc=0
    for _srv in xray sing-box hysteria shadowsocks; do
        if declare -F abox_owns_service >/dev/null 2>&1 && abox_owns_service "$_srv" 2>/dev/null \
           && declare -F is_service_running >/dev/null 2>&1 && is_service_running "$_srv" 2>/dev/null; then
            restart_service_soft "$_srv" >/dev/null 2>&1 || _rc=1
        fi
    done
    return $_rc
}

cn_block_sync_live() {
    local _rc=0
    cn_sync_json_config xray /usr/local/etc/xray/config.json || _rc=1
    cn_sync_json_config singbox /etc/sing-box/config.json || _rc=1
    cn_sync_hy2_config || _rc=1
    cn_sync_ss_config || _rc=1
    return $_rc
}

cn_block_enable() {
    if cn_direct_rule_present; then
        msg "${RED}$(tr_msg cn_block_conflict_cn_direct)${NC}"
        return 1
    fi
    if cn_hy2_unmanaged_acl_present || cn_ss_unmanaged_acl_present; then
        msg "${RED}$(tr_msg cn_block_unmanaged_acl)${NC}"
        return 1
    fi
    if ! cn_derive_artifacts; then
        msg "${RED}$(tr_msg cn_block_derive_fail)${NC}"
        return 1
    fi
    cn_policy_write true || return 1
    if declare -F setup_geo_cron >/dev/null 2>&1; then setup_geo_cron >/dev/null 2>&1 || true; fi
    cn_block_sync_live || return 1
    cn_restart_affected || return 1
    msg "${GREEN}$(tr_msg cn_block_enabled_done)${NC}"
    msg "${YELLOW}$(tr_msg cn_block_ss_weaker)${NC}"
}

cn_block_disable() {
    cn_policy_write false || return 1
    cn_block_sync_live || return 1
    cn_restart_affected || return 1
    msg "${GREEN}$(tr_msg cn_block_disabled_done)${NC}"
}

# Weekly geo refresh hook: re-derive, re-sync, and surface new
# geosite:cn full entries as an alert instead of absorbing them silently.
cn_block_refresh() {
    cn_block_enabled || return 0
    cn_derive_artifacts || return 1
    if [[ -s "$(cn_block_dir)/.new-full-alert" ]]; then
        msg "${YELLOW}$(tprintf cn_block_full_alert "$(wc -l < "$(cn_block_dir)/.new-full-alert")")${NC}"
    fi
    cn_block_sync_live || return 1
    cn_restart_affected
}

# Flip one policy switch and converge live configs when the block is on.
cn_policy_toggle() { # $1=field
    local _cur=true
    case "$1" in
        whitelist_enabled) cn_whitelist_enabled || _cur=false ;;
        suggested_enabled) cn_suggested_enabled || _cur=false ;;
        block_hktwmo) cn_block_hktwmo_enabled || _cur=false ;;
        ip_merge_apnic) cn_ip_merge_enabled || _cur=false ;;
        *) return 1 ;;
    esac
    local _new=true; [[ "$_cur" == 'true' ]] && _new=false
    # Legacy boolean fields map onto tiers.
    case "$1" in
        whitelist_enabled)
            if [[ "$_new" == 'true' ]]; then cn_whitelist_tier_set full || return 1
            else cn_whitelist_tier_set off || return 1; fi
            printf '%s' "$_new"; return 0 ;;
        suggested_enabled)
            if [[ "$_new" == 'true' ]]; then cn_whitelist_tier_set full || return 1
            else cn_whitelist_tier_set essential || return 1; fi
            printf '%s' "$_new"; return 0 ;;
    esac
    cn_policy_set_bool "$1" "$_new" || return 1
    if cn_block_enabled; then
        cn_derive_artifacts || return 1
        cn_block_sync_live || return 1
        cn_restart_affected || return 1
    fi
    printf '%s' "$_new"
}

cn_whitelist_toggle() { cn_whitelist_tier_cycle; }

cn_pack_toggle() { # $1=pack
    cn_pack_domains "$1" >/dev/null || return 1
    local _f _packs
    _f=$(cn_policy_file)
    _packs='[]'
    if [[ -f "$_f" ]]; then
        _packs=$(jq -c '.optional_packs // []' "$_f" 2>/dev/null) || _packs='[]'
    fi
    if cn_pack_enabled "$1"; then
        _packs=$(printf '%s' "$_packs" | jq -c --arg p "$1" 'map(select(. != $p))')
    else
        _packs=$(printf '%s' "$_packs" | jq -c --arg p "$1" '. + [$p] | unique')
    fi
    cn_policy_merge ".optional_packs = $_packs" || return 1
    if cn_block_enabled; then
        cn_block_sync_live || return 1
        cn_restart_affected || return 1
    fi
}

cn_block_status() {
    if cn_block_enabled; then
        msg "$(tr_msg cn_block_state_on)"
    else
        msg "$(tr_msg cn_block_state_off)"
    fi
    case "$(cn_whitelist_tier)" in
        essential) msg "$(tr_msg cn_block_tier_state_essential)" ;;
        off) msg "$(tr_msg cn_block_tier_state_off)" ;;
        *) msg "$(tr_msg cn_block_tier_state_full)" ;;
    esac
    if cn_block_hktwmo_enabled; then
        msg "$(tr_msg cn_block_hktwmo_state_on)"
    else
        msg "$(tr_msg cn_block_hktwmo_state_off)"
    fi
    if cn_ip_merge_enabled; then
        msg "$(tr_msg cn_block_ip_merge_state_on)"
    else
        msg "$(tr_msg cn_block_ip_merge_state_off)"
    fi
    local _p _packs_on=''
    for _p in $ABOX_CN_PACKS; do
        cn_pack_enabled "$_p" && _packs_on="$_packs_on $_p"
    done
    msg "$(tprintf cn_block_packs_state "${_packs_on:- -}")"
    if [[ -s "$(cn_block_dir)/.new-full-alert" ]]; then
        msg "${YELLOW}$(tprintf cn_block_full_alert "$(wc -l < "$(cn_block_dir)/.new-full-alert")")${NC}"
    fi
    msg "$(tr_msg cn_block_whitelist_explain)"
    msg "$(tr_msg cn_block_ss_weaker)"
}


cn_block_menu() {
    while true; do
        clear
        msg "${BOLD}${GREEN}$(tr_msg cn_block_title)（$(tr_msg cn_block_subtitle)）${NC}"
        msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
        cn_block_status
        msg "$(tr_msg cn_block_explain)"
        msg "${CYAN}1.${NC} $(tr_msg cn_block_enable_item)"
        msg "${CYAN}2.${NC} $(tr_msg cn_block_disable_item)"
        msg "${CYAN}3.${NC} $(tr_msg cn_block_refresh_item)"
        msg "${CYAN}4.${NC} $(tr_msg cn_block_tier_toggle_item)"
        msg "${CYAN}5.${NC} $(tr_msg cn_block_hktwmo_toggle_item)"
        msg "${CYAN}6.${NC} $(tr_msg cn_block_ip_merge_toggle_item)"
        msg "${CYAN}0.${NC} $(tr_msg back_to_parent)"
        local _choice
        read -r -p "$(tr_msg select_prompt) [0-6]: " _choice || return 0
        _choice=$(normalize_fa_ar_digits "${_choice:-}")
        case "$_choice" in
            1) cn_block_enable || true; pause_return ;;
            2) cn_block_disable || true; pause_return ;;
            3) cn_block_refresh && msg "${GREEN}$(tr_msg cn_block_enabled_done)${NC}" || msg "${RED}$(tr_msg cn_block_derive_fail)${NC}"; pause_return ;;
            4) cn_whitelist_tier_cycle || true; pause_return ;;
            5) cn_policy_toggle block_hktwmo >/dev/null || true; pause_return ;;
            6) cn_policy_toggle ip_merge_apnic >/dev/null || true; pause_return ;;
            ""|0) return 0 ;;
            *) msg "${RED}$(tr_msg invalid_input): $_choice${NC}"; sleep 1 ;;
        esac
    done
}

# Deploy-time opt-in question: only Chinese UIs are asked (default No);
# every language can toggle it later in the toolbox. Non-interactive
# deploys never prompt. An existing policy is kept.
cn_block_deploy_prompt() {
    case "${ABOX_LANG:-zh}" in zh|zh-tw) ;; *) return 0 ;; esac
    [[ -t 0 ]] || return 0
    [[ -f "$(cn_policy_file)" ]] && return 0
    msg "$(tr_msg cn_block_explain)"
    if confirm_yes_no "$(tr_msg cn_block_deploy_ask)"; then
        if cn_direct_rule_present; then
            msg "${RED}$(tr_msg cn_block_conflict_cn_direct)${NC}"
            cn_policy_write false >/dev/null 2>&1 || true
        else
            cn_policy_write true >/dev/null 2>&1 || true
            msg "${YELLOW}$(tr_msg cn_block_ss_weaker)${NC}"
        fi
    else
        cn_policy_write false >/dev/null 2>&1 || true
    fi
}

cn_sync_xray_live_restart_if_changed() {
    local _cfg="$1" _before='' _after=''
    [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 0
    _before=$(sha256sum -- "$_cfg" 2>/dev/null | awk '{print $1}')
    cn_sync_json_config xray "$_cfg" || return 1
    _after=$(sha256sum -- "$_cfg" 2>/dev/null | awk '{print $1}')
    if [[ -n "$_before" && "$_before" != "$_after" ]]; then
        restart_service_soft xray >/dev/null 2>&1 || return 1
    fi
}


# ================= routing editor v2 =================
# .routing-state stays version 1 on disk (every existing reader checks
# .version == 1); v2 adds per-rule id/owner/typed match/action/order plus
# persisted preset names. Migration is idempotent and lossless: legacy
# rules become owner "custom" with typed matches derived from domains[].

routing_validate_match_csv() {
    local _csv="$1" _tok _old_ifs="$IFS"
    [[ -n "${_csv//,/}" ]] || return 1
    IFS=',' read -ra _toks <<< "$_csv"
    IFS="$_old_ifs"
    local _n=${#_toks[@]}
    for _tok in "${_toks[@]}"; do
        [[ -n "$_tok" ]] || return 1
        case "$_tok" in
            all)
                (( _n == 1 )) || return 1 ;;
            geosite:*|geoip:*)
                [[ "${_tok#*:}" =~ ^[a-z0-9][a-z0-9_-]*(@[a-z0-9_-]+)?$ ]] || return 1 ;;
            full:*)
                routing_valid_domain "${_tok#full:}" || return 1 ;;
            keyword:*)
                [[ "${_tok#keyword:}" =~ ^[A-Za-z0-9._-]+$ ]] || return 1 ;;
            */*)
                routing_valid_cidr "$_tok" || return 1 ;;
            *)
                routing_valid_domain "$_tok" || return 1 ;;
        esac
    done
}

routing_valid_domain() {
    local _d="$1"
    [[ ${#_d} -ge 3 && ${#_d} -le 253 ]] || return 1
    [[ "$_d" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]
}

routing_valid_cidr() {
    local _c="$1" _ip="${1%/*}" _pfx="${1##*/}"
    [[ "$_pfx" =~ ^[0-9]{1,3}$ ]] || return 1
    if [[ "$_ip" == *:* ]]; then
        (( 10#$_pfx <= 128 )) || return 1
        [[ "$_ip" =~ ^[0-9A-Fa-f:]+$ ]]
    else
        (( 10#$_pfx <= 32 )) || return 1
        local _o1 _o2 _o3 _o4
        IFS='.' read -r _o1 _o2 _o3 _o4 <<< "$_ip"
        [[ "$_o1" =~ ^[0-9]{1,3}$ && "$_o2" =~ ^[0-9]{1,3}$ \
           && "$_o3" =~ ^[0-9]{1,3}$ && "$_o4" =~ ^[0-9]{1,3}$ ]] || return 1
        (( 10#$_o1 <= 255 && 10#$_o2 <= 255 && 10#$_o3 <= 255 && 10#$_o4 <= 255 ))
    fi
}

routing_state_migrate_v2() {
    routing_state_init || return 1
    local _tmp
    _tmp=$(mktemp) || return 1
    if ! jq '
        def typed: map(
            if . == "all" then {type:"all", value:.}
            elif startswith("geosite:") then {type:"geosite", value:ltrimstr("geosite:")}
            elif startswith("geoip:") then {type:"geoip", value:ltrimstr("geoip:")}
            elif startswith("full:") then {type:"domain_full", value:ltrimstr("full:")}
            elif startswith("keyword:") then {type:"domain_keyword", value:ltrimstr("keyword:")}
            elif test("/") then {type:"ip_cidr", value:.}
            else {type:"domain_suffix", value:.} end);
        .presets = (.presets // {warp:null, split:{}})
        | .rule_seq = (.rule_seq // (.rules | length))
        | .rules = [.rules | to_entries[] | .key as $i | .value
            | .id = (.id // ("r" + (($i + 1) | tostring)))
            | .owner = (.owner // "custom")
            | .match = (.match // ((.domains // []) | typed))
            | .action = (.action // .outbound)
            | .order = $i]
    ' "$ROUTING_STATE_FILE" > "$_tmp" 2>/dev/null; then
        rm -f -- "$_tmp"; return 1
    fi
    routing_state_put < "$_tmp"; local _rc=$?
    rm -f -- "$_tmp"; return $_rc
}

routing_rules_del_owner() {
    local _owner="$1" _tmp
    routing_state_init || return 1
    routing_state_migrate_v2 >/dev/null 2>&1 || true
    _tmp=$(mktemp) || return 1
    jq --arg o "$_owner" \
        '.rules |= map(select((.owner // "custom") != $o))
         | .rules = [.rules | to_entries[] | .key as $i | .value | .order = $i]' \
        "$ROUTING_STATE_FILE" > "$_tmp" 2>/dev/null \
        || { rm -f -- "$_tmp"; return 1; }
    routing_state_put < "$_tmp"; local _rc=$?
    rm -f -- "$_tmp"; return $_rc
}

# $1 = warp|split:<preset>, $2 = preset name (warp) or outbound (split)
routing_preset_record() {
    local _key="$1" _val="$2" _tmp
    routing_state_init || return 1
    routing_state_migrate_v2 >/dev/null 2>&1 || true
    _tmp=$(mktemp) || return 1
    if [[ "$_key" == 'warp' ]]; then
        jq --arg v "$_val" '.presets.warp = $v' "$ROUTING_STATE_FILE" > "$_tmp" 2>/dev/null \
            || { rm -f -- "$_tmp"; return 1; }
    else
        jq --arg k "${_key#split:}" --arg v "$_val" '.presets.split[$k] = $v' \
            "$ROUTING_STATE_FILE" > "$_tmp" 2>/dev/null \
            || { rm -f -- "$_tmp"; return 1; }
    fi
    routing_state_put < "$_tmp"; local _rc=$?
    rm -f -- "$_tmp"; return $_rc
}

routing_rule_move() {
    local _idx="$1" _dir="$2" _tmp
    [[ "$_idx" =~ ^[0-9]+$ ]] && decimal_fits_int64 "$_idx" || return 1
    _idx=$((10#$_idx))
    routing_state_migrate_v2 >/dev/null 2>&1 || true
    _tmp=$(mktemp) || return 1
    if ! jq --argjson i "$_idx" --arg d "$_dir" '
        (.rules | length) as $n
        | if $i >= $n then error("index out of range") else . end
        | (if $d == "up" then $i - 1 else $i + 1 end) as $j
        | if $j < 0 or $j >= $n then error("cannot move") else . end
        | .rules |= (.[$i] as $a | .[$j] as $b | .[$i] = $b | .[$j] = $a)
        | .rules = [.rules | to_entries[] | .key as $i | .value | .order = $i]
    ' "$ROUTING_STATE_FILE" > "$_tmp" 2>/dev/null; then
        rm -f -- "$_tmp"; return 1
    fi
    routing_state_put < "$_tmp"; local _rc=$?
    rm -f -- "$_tmp"; return $_rc
}

# Preview: current rules with owner, conflicts, coverage gaps, and the
# diff between state and each live config (managed rules present/absent).
routing_preview() {
    routing_state_migrate_v2 >/dev/null 2>&1 || true
    msg "${BOLD}$(tr_msg routing_editor_title)${NC}"
    jq -r '.presets | "presets: warp=\(.warp // "-") split=\(.split | tojson)"' \
        "$ROUTING_STATE_FILE" 2>/dev/null | while IFS= read -r _l; do msg "$_l"; done
    local _i=0 _line
    while IFS= read -r _line; do
        msg "$_i. $_line"; _i=$((_i + 1))
    done < <(jq -r '.rules[]? | "[\(.id)] (\(.owner)) \(.domains | join(",")) -> \(.action)"' \
        "$ROUTING_STATE_FILE" 2>/dev/null)
    (( _i == 0 )) && msg "$(tr_msg split_no_rules)"
    # Conflicts: an "all" rule shadows everything after it; the same match
    # token routed to two actions is a conflict (first match wins).
    jq -r '
        .rules as $r
        | ([$r | to_entries[] | select(.value.domains == ["all"]) | .key] | .[0] // null) as $all_at
        | (if $all_at != null and $all_at < (($r | length) - 1)
           then "conflict: rule \($all_at) (all) shadows \(($r | length) - $all_at - 1) later rule(s)"
           else empty end),
          ([$r[] | .domains[] as $d | {d:$d, a:.action}] | group_by(.d)
           | map(select((map(.a) | unique | length) > 1))
           | .[] | "conflict: \(.[0].d) routed to \(map(.a) | unique | join("/")) (first match wins)")
    ' "$ROUTING_STATE_FILE" 2>/dev/null | while IFS= read -r _l; do
        [[ -n "$_l" ]] && msg "${YELLOW}$_l${NC}"
    done
    if cn_block_enabled && cn_direct_rule_present; then
        msg "${RED}$(tr_msg cn_block_conflict_cn_direct)${NC}"
    fi
    # Coverage: split rules ride Xray/sing-box only; official Hy2 and
    # native SS sidecars are covered by the CN blacklist, not by split
    # rules. State the gap instead of implying full coverage.
    local _cov=''
    [[ -f /usr/local/etc/xray/config.json ]] && _cov="$_cov xray"
    [[ -f /etc/sing-box/config.json ]] && _cov="$_cov sing-box"
    msg "$(tprintf routing_coverage "${_cov:- none}")"
    if [[ -f /etc/hysteria/config.yaml || -f /etc/shadowsocks/config.json ]]; then
        msg "${YELLOW}$(tr_msg routing_coverage_gap)${NC}"
    fi
    # Diff vs live: state rules missing from live config (not yet applied).
    local _cfg _core
    for _core in xray singbox; do
        case "$_core" in
            xray) _cfg=/usr/local/etc/xray/config.json ;;
            singbox) _cfg=/etc/sing-box/config.json ;;
        esac
        [[ -f "$_cfg" && ! -L "$_cfg" ]] || continue
        local _missing
        _missing=$(jq -r --slurpfile st "$ROUTING_STATE_FILE" --arg core "$_core" '
            (if $core == "xray" then [.routing.rules[]?] else [.route.rules[]?] end) as $live
            | [$st[0].rules[]? | (if $core == "xray" then .xray_rule else .singbox_rule end)
               | select(. as $r | ($live | index($r)) == null)] | length
        ' "$_cfg" 2>/dev/null || echo '?')
        msg "$(tprintf routing_diff_live "$_core" "$_missing")"
    done
}

routing_editor_menu() {
    while true; do
        clear
        msg "$(tr_msg routing_editor_explain)"
        routing_preview
        msg "${CYAN}────────────────────────────────────────────────────────────────────────────────${NC}"
        msg "a. $(tr_msg split_rule_add)"
        msg "d. $(tr_msg split_rule_del)"
        msg "u. $(tr_msg routing_move_up)"
        msg "n. $(tr_msg routing_move_down)"
        msg "p. $(tr_msg routing_preview_item)"
        msg "${CYAN}0.${NC} $(tr_msg back_to_parent)"
        local _choice _idx
        read -r -p "$(tr_msg select_prompt) [a/d/u/n/p/0]: " _choice || return 0
        case "$_choice" in
            a|A) split_rule_add_interactive ;;
            d|D) split_rule_del_interactive ;;
            u|U|n|N)
                read -r -p "$(tr_msg split_rule_del_prompt): " _idx || continue
                local _dir=up; [[ "$_choice" == [nN] ]] && _dir=down
                if routing_rule_move "$_idx" "$_dir" && routing_apply_all_managed; then
                    msg "${GREEN}$(tr_msg split_rule_done)${NC}"
                else
                    msg "${RED}$(tr_msg split_rule_fail)${NC}"
                fi
                pause_return ;;
            p|P) pause_return ;;
            ""|0) return 0 ;;
            *) msg "${RED}$(tr_msg invalid_input): $_choice${NC}"; sleep 1 ;;
        esac
    done
}

# ================= core rollback history =================
# Current binary plus two retained generations per core, stored locally so
# rollback works offline. Retention hooks install_binary_atomically, so
# deploys and OTA upgrades both leave the replaced binary behind.
# Rollback prechecks the candidate (executes it, validates the live config
# with it where the core supports that), installs atomically, restarts,
# and pins the version so the next OTA does not silently re-upgrade.

core_history_dir() { printf '%s' "${ABOX_CORE_HISTORY_DIR:-/etc/ddr/core-history}"; }

core_name_for_path() {
    case "$1" in
        /usr/local/bin/xray) printf 'xray' ;;
        /usr/local/bin/sing-box) printf 'sing-box' ;;
        /usr/local/bin/hysteria) printf 'hysteria' ;;
        /usr/local/bin/ssserver) printf 'shadowsocks' ;;
        *) return 1 ;;
    esac
}

core_path_for_name() {
    case "$1" in
        xray) printf '/usr/local/bin/xray' ;;
        sing-box|singbox) printf '/usr/local/bin/sing-box' ;;
        hysteria) printf '/usr/local/bin/hysteria' ;;
        shadowsocks|ssserver) printf '/usr/local/bin/ssserver' ;;
        *) return 1 ;;
    esac
}

core_binary_version() {
    local _bin="$1" _out=''
    [[ -x "$_bin" ]] || return 1
    _out=$("$_bin" version 2>/dev/null | head -n 1) || _out=''
    [[ -n "$_out" ]] || _out=$("$_bin" --version 2>/dev/null | head -n 1) || _out=''
    printf '%s' "$_out" | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -n 1
}

# Retain the binary currently at $1 (a core path) as a new generation.
core_history_retain() {
    local _path="$1" _core _ver _dir _gen _tmp
    _core=$(core_name_for_path "$_path") || return 0
    [[ -f "$_path" && ! -L "$_path" && -x "$_path" ]] || return 0
    _ver=$(core_binary_version "$_path" 2>/dev/null || true)
    [[ -n "$_ver" ]] || _ver='unknown'
    _dir="$(core_history_dir)/$_core"
    install -d -m 755 -- "$_dir" || return 1
    _gen="$_dir/${_ver}-$(date +%s)-$$"
    _tmp=$(mktemp -d "$_dir/.gen.XXXXXX") || return 1
    if ! install -m 755 -- "$_path" "$_tmp/binary" 2>/dev/null; then
        rm -rf -- "$_tmp"; return 1
    fi
    jq -n --arg core "$_core" --arg ver "$_ver" \
        --arg sha "$(sha256sum -- "$_tmp/binary" 2>/dev/null | awk '{print $1}')" \
        '{core:$core, version:$ver, sha256:$sha, retained_at:(now|floor)}' \
        > "$_tmp/meta.json" 2>/dev/null || { rm -rf -- "$_tmp"; return 1; }
    chmod 644 "$_tmp/meta.json" || { rm -rf -- "$_tmp"; return 1; }
    mv -- "$_tmp" "$_gen" || { rm -rf -- "$_tmp"; return 1; }
    core_history_prune "$_core"
}

# Keep the newest two generations.
core_history_prune() {
    local _core="$1" _dir _n=0 _g
    _dir="$(core_history_dir)/$_core"
    [[ -d "$_dir" ]] || return 0
    while IFS= read -r _g; do
        _n=$((_n + 1))
        if (( _n > 2 )); then rm -rf -- "$_dir/$_g"; fi
    done < <(ls -1t -- "$_dir" 2>/dev/null | grep -v '^\.')
}

core_history_list() {
    local _core="$1" _dir _g
    _dir="$(core_history_dir)/$_core"
    [[ -d "$_dir" ]] || return 0
    ls -1t -- "$_dir" 2>/dev/null | grep -v '^\.' | while IFS= read -r _g; do
        printf '%s\t%s\n' "$_g" "$(jq -r '.version // "?"' "$_dir/$_g/meta.json" 2>/dev/null)"
    done
}

core_pin_file() { printf '%s/%s.pin' "$(core_history_dir)" "$1"; }

core_pin_get() {
    local _f; _f=$(core_pin_file "$1")
    [[ -f "$_f" && ! -L "$_f" ]] || return 1
    head -n 1 -- "$_f" 2>/dev/null | tr -d '[:space:]'
}

core_pin_set() {
    local _core="$1" _ver="$2" _dir
    _dir=$(core_history_dir)
    install -d -m 755 -- "$_dir" || return 1
    printf '%s\n' "$_ver" > "$(core_pin_file "$_core")" || return 1
    chmod 644 "$(core_pin_file "$_core")" || return 1
}

core_pin_clear() { rm -f -- "$(core_pin_file "$1")"; }

# Candidate precheck: execute it and, where supported, validate the live
# config with the candidate binary before anything is replaced.
core_candidate_precheck() {
    local _core="$1" _bin="$2"
    [[ -x "$_bin" ]] || return 1
    core_binary_version "$_bin" >/dev/null 2>&1 || return 1
    case "$_core" in
        xray)
            if [[ -f /usr/local/etc/xray/config.json ]]; then
                XRAY_LOCATION_ASSET="$(cn_geo_dir)" "$_bin" run -test \
                    -config /usr/local/etc/xray/config.json >/dev/null 2>&1 || return 1
            fi ;;
        sing-box)
            if [[ -f /etc/sing-box/config.json ]]; then
                "$_bin" check -c /etc/sing-box/config.json >/dev/null 2>&1 || return 1
            fi ;;
    esac
}

# $1 = core, $2 = generation dir name (default: newest retained)
core_rollback() {
    local _core="$1" _gen="${2:-}" _path _dir _bin _ver _srv
    _path=$(core_path_for_name "$_core") || return 1
    case "$_core" in singbox) _core='sing-box' ;; ssserver) _core='shadowsocks' ;; esac
    _dir="$(core_history_dir)/$_core"
    if [[ -z "$_gen" ]]; then
        _gen=$(ls -1t -- "$_dir" 2>/dev/null | grep -v '^\.' | head -n 1)
    fi
    [[ -n "$_gen" && "$_gen" != */* && -f "$_dir/$_gen/binary" ]] || {
        msg "${RED}$(tr_msg core_rollback_none)${NC}"; return 1; }
    _bin="$_dir/$_gen/binary"
    _ver=$(jq -r '.version // empty' "$_dir/$_gen/meta.json" 2>/dev/null)
    # Integrity: the retained binary must still match its recorded hash.
    local _sha _want
    _sha=$(sha256sum -- "$_bin" 2>/dev/null | awk '{print $1}')
    _want=$(jq -r '.sha256 // empty' "$_dir/$_gen/meta.json" 2>/dev/null)
    if [[ -n "$_want" && "$_sha" != "$_want" ]]; then
        msg "${RED}$(tr_msg core_rollback_hash_fail)${NC}"; return 1
    fi
    # Version floor: never roll back onto a known-dangerous build.
    if [[ -n "$_ver" ]] && ! core_version_floor_ok "$_core" "$_ver"; then
        msg "${RED}$(tprintf opt_audit_core_below "$_core" "$_ver" "$(core_version_floor "$_core")")${NC}"
        return 1
    fi
    chmod 755 "$_bin" 2>/dev/null || true
    if ! core_candidate_precheck "$_core" "$_bin"; then
        msg "${RED}$(tr_msg core_rollback_precheck_fail)${NC}"; return 1
    fi
    # Stage a copy first: install_binary_atomically retains the outgoing
    # binary and prunes to two generations, which would delete the
    # oldest generation -- possibly the very candidate being installed.
    local _stage_dir _stage_bin
    _stage_dir=$(mktemp -d) || return 1
    _stage_bin="$_stage_dir/binary"
    if ! install -m 755 -- "$_bin" "$_stage_bin" 2>/dev/null; then
        rm -rf -- "$_stage_dir"; return 1
    fi
    # install_binary_atomically retains the outgoing binary as a new
    # generation, so a rollback is itself reversible.
    if ! install_binary_atomically "$_stage_bin" "$_path"; then
        rm -rf -- "$_stage_dir"; return 1
    fi
    rm -rf -- "$_stage_dir"
    case "$_core" in
        xray) _srv=xray ;; sing-box) _srv=sing-box ;;
        hysteria) _srv=hysteria ;; shadowsocks) _srv=shadowsocks ;;
    esac
    if declare -F is_service_running >/dev/null 2>&1 && is_service_running "$_srv" 2>/dev/null; then
        restart_service_soft "$_srv" >/dev/null 2>&1 || return 1
    fi
    [[ -n "$_ver" ]] && core_pin_set "$_core" "$_ver"
    # A sing-box rollback may need the CN rule-set recompiled by the
    # rolled-back binary; refresh derived artifacts best-effort.
    cn_block_refresh >/dev/null 2>&1 || true
    msg "${GREEN}$(tprintf core_rollback_done "$_core" "${_ver:-$_gen}")${NC}"
}

core_rollback_menu() {
    while true; do
        clear
        msg "${BOLD}${GREEN}$(tr_msg core_rollback_title)${NC}"
        msg "$(tr_msg core_rollback_explain)"
        local _core _path _cur _pin
        for _core in xray sing-box hysteria shadowsocks; do
            _path=$(core_path_for_name "$_core")
            _cur=$(core_binary_version "$_path" 2>/dev/null || echo '-')
            _pin=$(core_pin_get "$_core" 2>/dev/null || echo '-')
            msg "$(tprintf core_rollback_line "$_core" "$_cur" "$_pin")"
            core_history_list "$_core" | while IFS=$'\t' read -r _g _v; do
                msg "    $_g ($_v)"
            done
        done
        msg "${CYAN}1.${NC} Xray  ${CYAN}2.${NC} sing-box  ${CYAN}3.${NC} Hysteria 2  ${CYAN}4.${NC} Shadowsocks-2022"
        msg "${CYAN}5.${NC} $(tr_msg core_pin_clear_item)"
        msg "${CYAN}0.${NC} $(tr_msg back_to_parent)"
        local _choice
        read -r -p "$(tr_msg select_prompt) [0-5]: " _choice || return 0
        _choice=$(normalize_fa_ar_digits "${_choice:-}")
        case "$_choice" in
            1) core_rollback xray || true; pause_return ;;
            2) core_rollback sing-box || true; pause_return ;;
            3) core_rollback hysteria || true; pause_return ;;
            4) core_rollback shadowsocks || true; pause_return ;;
            5)
                local _c
                for _c in xray sing-box hysteria shadowsocks; do core_pin_clear "$_c"; done
                msg "${GREEN}$(tr_msg core_pin_cleared)${NC}"; pause_return ;;
            ""|0) return 0 ;;
            *) msg "${RED}$(tr_msg invalid_input): $_choice${NC}"; sleep 1 ;;
        esac
    done
}

# ================= parameterized non-interactive CLI =================
# deploy|policy|upgrade --manifest FILE (--plan|--apply) [--json]
# Exit codes: 0 ok, 2 argv/manifest invalid, 3 precondition/conflict,
# 4 apply failed, 5 partial. argv and the manifest are fully validated
# before any side effect. Secrets never live in the manifest: they go in a
# separate 0600 file named by manifest.secrets_file. --plan is read-only.
# --apply is idempotent: re-running the same manifest converges to no-op.
# Uninstall is deliberately not parameterized (phase 2).

abox_answer_get() {
    local _key="$1"
    [[ -n "${ABOX_ANSWERS_FILE:-}" && -f "$ABOX_ANSWERS_FILE" ]] || return 1
    jq -er --arg k "$_key" 'if has($k) then .[$k] | tostring else empty end' \
        "$ABOX_ANSWERS_FILE" 2>/dev/null
}

# $1=key $2=varname $3=prompt
abox_answer_read() {
    local _key="$1" _var="$2" _prompt="$3" _val
    if _val=$(abox_answer_get "$_key"); then
        printf -v "$_var" '%s' "$_val"
        return 0
    fi
    local _input
    read -r -p "$_prompt" _input || return 1
    printf -v "$_var" '%s' "$_input"
}

fusion_cli_emit() {
    # $1=rc $2=action $3=detail; honors --json via ABOX_CLI_JSON
    if [[ "${ABOX_CLI_JSON:-0}" == '1' ]]; then
        jq -cn --argjson rc "$1" --arg action "$2" --arg detail "$3" \
            '{ok:($rc == 0), exit_code:$rc, action:$action, detail:$detail}'
    else
        msg "[$2] $3"
    fi
}

fusion_manifest_validate() {
    local _f="$1"
    [[ -f "$_f" && ! -L "$_f" ]] || return 2
    jq -e '
        type == "object" and .version == 1
        and ((.deploy // {}) | type == "object")
        and ((.policy // {}) | type == "object")
        and ((.upgrade // {}) | type == "object")
        and ([.. | objects | keys[] | select(. != "secrets_file")]
            | map(select(test("(?i)password|secret|token|private_key|uuid")))
            | length == 0)
        and ((.deploy.core // "xray") | IN("xray","singbox","hysteria","shadowsocks"))
        and ((.deploy.mode // "ALL") | IN("ALL","VISION","VLESS_SS","SS","HY2","XHTTP","SOCKS"))
        and (([(.deploy.core // "xray"), (.deploy.mode // "ALL")] | join(":"))
             | IN("xray:VISION","xray:XHTTP","xray:SS","xray:ALL","xray:VLESS_SS","xray:SOCKS",
                  "singbox:VISION","singbox:SS","singbox:VLESS_SS","singbox:HY2","singbox:ALL","singbox:SOCKS",
                  "hysteria:HY2","shadowsocks:SS"))
        and ((.deploy.cn_block // null) | IN(null,true,false))
        and ((.deploy.ports // {}) | type == "object"
             and ([.[] | select((type != "number") or (. != floor) or (. < 1) or (. > 65535))] | length == 0))
        and ((.deploy.sni // "") | type == "string")
        and ((.deploy.hy2_domain // "") | type == "string")
        and ((.policy.cn_block // null) | IN(null,true,false))
        and ((.policy.whitelist_enabled // null) | IN(null,true,false))
        and ((.deploy.whitelist_enabled // null) | IN(null,true,false))
        and ((.policy.suggested_enabled // null) | IN(null,true,false))
        and ((.policy.block_hktwmo // null) | IN(null,true,false))
        and ((.policy.ip_merge_apnic // null) | IN(null,true,false))
        and ((.policy.whitelist_tier // null) | IN(null,"essential","full","off"))
        and ((.policy.optional_packs // []) | type == "array"
             and ([.[] | select(IN("kaspersky","lenovo","hoyoverse","geetest","cnai") | not)] | length == 0))
        and ((.policy.preset.warp // null) | IN(null,"streaming","cn-direct","global"))
        and ((.policy.split_preset // null) == null
             or ((.policy.split_preset | type == "object")
                 and (.policy.split_preset.name | IN("ai","streaming","social"))
                 and ((.policy.split_preset.outbound // "") | type == "string" and length > 0)))
        and ((.policy.rules // []) | type == "array"
             and ([.[] | select((type != "object")
                 or ((.match // "") | type != "string" or length == 0)
                 or ((.action // "") | type != "string" or (test("^[A-Za-z0-9._-]+$") | not))
                 or (((.owner // "custom") | type != "string")
                     or ((.owner // "custom") | test("^[A-Za-z0-9:_-]+$") | not)))] | length == 0))
        and ((.upgrade.cores // []) | type == "array"
             and ([.[] | select(IN("xray","singbox","sing-box","hysteria","shadowsocks","ssserver") | not)] | length == 0))
        and ((.upgrade.rollback // null) | IN(null,"xray","singbox","sing-box","hysteria","shadowsocks","ssserver"))
        and ((.upgrade.pin // {}) | type == "object"
             and ([to_entries[] | select((.key | IN("xray","sing-box","singbox","hysteria","shadowsocks") | not)
                 or ((.value | type) != "string")
                 or ((.value | test("^(app/)?v?[0-9]+\\.[0-9]+\\.[0-9]+$")) | not))] | length == 0))
    ' "$_f" >/dev/null 2>&1 || return 2
    # Rule match tokens must pass the same typed validation as the editor.
    local _m
    while IFS= read -r _m; do
        [[ -n "$_m" ]] || continue
        routing_validate_match_csv "$_m" || return 2
    done < <(jq -r '.policy.rules[]?.match // empty' "$_f" 2>/dev/null)
    # Secrets file, when named, must be a regular 0600 file.
    local _sf
    _sf=$(jq -r '.secrets_file // empty' "$_f" 2>/dev/null)
    if [[ -n "$_sf" ]]; then
        [[ -f "$_sf" && ! -L "$_sf" ]] || return 2
        local _mode
        _mode=$(stat -c %a -- "$_sf" 2>/dev/null || stat -f %Lp -- "$_sf" 2>/dev/null)
        [[ "$_mode" == '600' ]] || return 2
        jq -e 'type == "object"' "$_sf" >/dev/null 2>&1 || return 2
    fi
    return 0
}

fusion_cli_plan() {
    local _cmd="$1" _f="$2" _detail=''
    case "$_cmd" in
        policy)
            local _want _cur _preset _rules
            _want=$(jq -r 'if .policy.cn_block == null then "keep" else (.policy.cn_block | tostring) end' "$_f")
            if cn_block_enabled; then _cur=true; else _cur=false; fi
            _preset=$(jq -r '.policy.preset.warp // "-"' "$_f")
            _rules=$(jq -r '(.policy.rules // []) | length' "$_f")
            local _wl_want
            _wl_want=$(jq -r 'if .policy.whitelist_enabled == null then "keep" else (.policy.whitelist_enabled | tostring) end' "$_f")
            _detail="cn_block: $_cur -> $_want; whitelist_enabled=$_wl_want; warp_preset=$_preset; rules_to_ensure=$_rules"
            if [[ "$_preset" == 'cn-direct' \
                  && ( "$_want" == 'true' || ( "$_want" == 'keep' && "$_cur" == 'true' ) ) ]] \
               || { [[ "$_want" == 'true' ]] && cn_direct_rule_present; }; then
                fusion_cli_emit 3 plan "$_detail; conflict: cn-direct vs cn_block"
                return 3
            fi
            ;;
        deploy)
            local _core _mode _cn
            _core=$(jq -r '.deploy.core // "xray"' "$_f")
            _mode=$(jq -r '.deploy.mode // "ALL"' "$_f")
            _cn=$(jq -r 'if .deploy.cn_block == null then "keep" else (.deploy.cn_block | tostring) end' "$_f")
            load_abox_env "${ABOX_ENV:-/etc/ddr/.env}" >/dev/null 2>&1 || true
            _detail="deploy $_core/$_mode (current ${CORE:-none}/${MODE:-none}); cn_block=$_cn"
            if [[ "$_cn" == 'true' ]] && cn_direct_rule_present; then
                fusion_cli_emit 3 plan "$_detail; conflict: cn-direct vs cn_block"
                return 3
            fi
            ;;
        upgrade)
            local _cores _c _v
            _cores=$(jq -r '(.upgrade.cores // []) | join(",")' "$_f")
            _detail="upgrade cores: ${_cores:-none}"
            for _c in $(jq -r '.upgrade.cores[]?' "$_f" 2>/dev/null); do
                _v=$(core_binary_version "$(core_path_for_name "$_c" 2>/dev/null)" 2>/dev/null || echo '-')
                _detail="$_detail; $_c current=$_v pin=$(core_pin_get "$_c" 2>/dev/null || echo '-')"
            done
            ;;
    esac
    fusion_cli_emit 0 plan "$_detail"
    return 0
}

# whitelist_enabled=false means strict preset-off, never a tier cycle
# (full -> essential would keep exemptions the manifest turned off);
# true only lifts preset-off back to full, essential stays essential.
fusion_cli_whitelist_converge() { # $1=true|false
    case "$1" in
        false)
            [[ "$(cn_whitelist_tier)" == 'off' ]] || cn_whitelist_tier_set off ;;
        true)
            [[ "$(cn_whitelist_tier)" == 'off' ]] || return 0
            cn_whitelist_tier_set full ;;
        *) return 1 ;;
    esac
}

fusion_cli_apply_policy() {
    local _f="$1" _rc=0 _partial=0
    local _want
    _want=$(jq -r 'if .policy.cn_block == null then "keep" else (.policy.cn_block | tostring) end' "$_f")
    if [[ "$_want" == 'true' ]] && ! cn_block_enabled; then
        cn_block_enable || _rc=4
    elif [[ "$_want" == 'false' ]] && cn_block_enabled; then
        cn_block_disable || _rc=4
    fi
    local _wl_want
    _wl_want=$(jq -r 'if .policy.whitelist_enabled == null then "keep" else (.policy.whitelist_enabled | tostring) end' "$_f")
    if [[ "$_wl_want" != 'keep' ]]; then
        fusion_cli_whitelist_converge "$_wl_want" || _rc=4
    fi
    local _field _want_f _cur_f
    for _field in suggested_enabled block_hktwmo ip_merge_apnic; do
        _want_f=$(jq -r --arg k "$_field" 'if .policy[$k] == null then "keep" else (.policy[$k] | tostring) end' "$_f")
        if [[ "$_want_f" != 'keep' ]]; then
            _cur_f=false
            case "$_field" in
                suggested_enabled) cn_suggested_enabled && _cur_f=true ;;
                block_hktwmo) cn_block_hktwmo_enabled && _cur_f=true ;;
                ip_merge_apnic) cn_ip_merge_enabled && _cur_f=true ;;
            esac
            if [[ "$_want_f" != "$_cur_f" ]]; then
                cn_policy_toggle "$_field" >/dev/null || _rc=4
            fi
        fi
    done
    if jq -e '.policy.optional_packs != null' "$_f" >/dev/null 2>&1; then
        local _pack
        for _pack in $ABOX_CN_PACKS; do
            if jq -e --arg p "$_pack" '.policy.optional_packs | index($p) != null' "$_f" >/dev/null 2>&1; then
                cn_pack_enabled "$_pack" || cn_pack_toggle "$_pack" || _rc=4
            else
                cn_pack_enabled "$_pack" && { cn_pack_toggle "$_pack" || _rc=4; }
            fi
        done
    fi
    local _tier_want
    _tier_want=$(jq -r '.policy.whitelist_tier // empty' "$_f")
    if [[ -n "$_tier_want" && "$_tier_want" != "$(cn_whitelist_tier)" ]]; then
        cn_whitelist_tier_set "$_tier_want" || _rc=4
    fi
    local _preset
    _preset=$(jq -r '.policy.preset.warp // empty' "$_f")
    if [[ -n "$_preset" ]]; then
        if [[ "$_preset" == 'cn-direct' ]] && cn_block_enabled; then
            fusion_cli_emit 3 apply 'conflict: cn-direct preset while cn_block is on'
            return 3
        fi
        # Idempotent: same preset already recorded and owned rules present.
        local _cur_preset=''
        [[ -f "$ROUTING_STATE_FILE" ]] && _cur_preset=$(jq -r '.presets.warp // empty' "$ROUTING_STATE_FILE" 2>/dev/null)
        if [[ "$_cur_preset" != "$_preset" ]]; then
            warp_apply_preset "$_preset" || _rc=4
        fi
    fi
    local _split_name _split_out
    _split_name=$(jq -r '.policy.split_preset.name // empty' "$_f")
    _split_out=$(jq -r '.policy.split_preset.outbound // empty' "$_f")
    if [[ -n "$_split_name" && -n "$_split_out" ]]; then
        local _cur_split=''
        [[ -f "$ROUTING_STATE_FILE" ]] && _cur_split=$(jq -r --arg k "$_split_name" '.presets.split[$k] // empty' "$ROUTING_STATE_FILE" 2>/dev/null)
        if [[ "$_cur_split" != "$_split_out" ]]; then
            split_apply_preset "$_split_name" "$_split_out" || _rc=4
        fi
    fi
    # Rules: ensure present (match+action+owner), never duplicate.
    local _match _action _owner _exists
    while IFS=$'\t' read -r _match _action _owner; do
        [[ -n "$_match" && -n "$_action" ]] || continue
        _owner="${_owner:-custom}"
        _exists=0
        if [[ -f "$ROUTING_STATE_FILE" ]]; then
            jq -e --arg m "$_match" --arg a "$_action" --arg o "$_owner" \
                '[.rules[]? | select((.domains | join(",")) == $m and .action == $a
                    and (.owner // "custom") == $o)] | length > 0' \
                "$ROUTING_STATE_FILE" >/dev/null 2>&1 && _exists=1
        fi
        if (( _exists == 0 )); then
            if ABOX_RULE_OWNER="$_owner" routing_rule_add "$_match" "$_action"; then
                routing_apply_all_managed || _partial=1
            else
                _rc=4
            fi
        fi
    done < <(jq -r '.policy.rules[]? | [.match, .action, (.owner // "custom")] | @tsv' "$_f" 2>/dev/null)
    if (( _rc != 0 )); then
        fusion_cli_emit 4 apply 'policy apply failed'
        return 4
    fi
    if (( _partial != 0 )); then
        fusion_cli_emit 5 apply 'policy state updated; live apply partial'
        return 5
    fi
    fusion_cli_emit 0 apply 'policy converged'
    return 0
}

fusion_cli_apply_deploy() {
    local _f="$1"
    local _core _mode _cn
    _core=$(jq -r '.deploy.core // "xray"' "$_f")
    _mode=$(jq -r '.deploy.mode // "ALL"' "$_f")
    _cn=$(jq -r 'if .deploy.cn_block == null then "keep" else (.deploy.cn_block | tostring) end' "$_f")
    load_abox_env "${ABOX_ENV:-/etc/ddr/.env}" >/dev/null 2>&1 || true
    # Idempotent no-op: same stack already deployed and policy already set.
    local _core_norm="$_core"; [[ "$_core_norm" == 'singbox' ]] && _core_norm='singbox'
    local _wl
    _wl=$(jq -r 'if .deploy.whitelist_enabled == null then "" else (.deploy.whitelist_enabled | tostring) end' "$_f")
    if [[ "${CORE:-}" == "$_core_norm" && "${MODE:-}" == "$_mode" \
          && "${ABOX_MANIFEST_FORCE:-0}" != '1' ]]; then
        # Same stack: converge policy only, never redeploy for a toggle.
        local _prc=0
        if [[ "$_cn" == 'true' ]] && ! cn_block_enabled; then
            cn_block_enable || _prc=4
        elif [[ "$_cn" == 'false' ]] && cn_block_enabled; then
            cn_block_disable || _prc=4
        fi
        if [[ -n "$_wl" ]]; then
            fusion_cli_whitelist_converge "$_wl" || _prc=4
        fi
        if (( _prc != 0 )); then
            fusion_cli_emit 4 apply 'policy converge failed'
            return 4
        fi
        fusion_cli_emit 0 apply "already deployed $_core/$_mode; policy converged"
        return 0
    fi
    if [[ "$_cn" != 'keep' ]]; then
        cn_policy_write "$_cn" "$_wl" || { fusion_cli_emit 4 apply 'policy write failed'; return 4; }
    elif [[ -n "$_wl" ]]; then
        local _cur_on=false; cn_block_enabled && _cur_on=true
        cn_policy_write "$_cur_on" "$_wl" || { fusion_cli_emit 4 apply 'policy write failed'; return 4; }
    fi
    # Answers file for the wizard prompts (no secrets in it).
    local _answers
    _answers=$(mktemp) || return 4
    jq -c '{
        vless_port:(.deploy.ports.vless // 443 | tostring),
        xhttp_port:(.deploy.ports.xhttp // 2053 | tostring),
        hy2_port:(.deploy.ports.hy2 // 443 | tostring),
        ss_port:(.deploy.ports.ss // 8443 | tostring),
        sni:(.deploy.sni // ""),
        sni_continue:"y",
        hy2_domain:(.deploy.hy2_domain // ""),
        hy2_acme_dns:(.deploy.hy2_acme_dns // "n"),
        hy2_hop:(.deploy.hy2_hop // "n"),
        hy2_down:(.deploy.hy2_down // 1000 | tostring),
        hy2_up:(.deploy.hy2_up // 100 | tostring),
        hy2_masq:(.deploy.hy2_masq // ""),
        ss_whitelist:(.deploy.ss_whitelist // ""),
        keepalive:(.deploy.keepalive // "n"),
        replace_choice:(.deploy.replace_choice // "1"),
        prune_confirm:"y"
    }' "$_f" > "$_answers" 2>/dev/null \
        || { rm -f -- "$_answers"; fusion_cli_emit 2 apply 'answers build failed'; return 2; }
    chmod 600 "$_answers"
    # Secrets: only into the environment slots the wizard already reads.
    local _sf _tok
    _sf=$(jq -r '.secrets_file // empty' "$_f" 2>/dev/null)
    if [[ -n "$_sf" ]]; then
        _tok=$(jq -r '.hy2_acme_cf_token // empty' "$_sf" 2>/dev/null)
        if [[ -n "$_tok" ]]; then
            ABOX_HY2_ACME_DNS_PROVIDER='cloudflare'
            ABOX_HY2_ACME_DNS_CF_API_TOKEN="$_tok"
            export ABOX_HY2_ACME_DNS_PROVIDER ABOX_HY2_ACME_DNS_CF_API_TOKEN
        fi
    fi
    local _impl_ss _impl_hy2
    _impl_ss=$(jq -r '.deploy.impl.ss // empty' "$_f")
    _impl_hy2=$(jq -r '.deploy.impl.hy2 // empty' "$_f")
    [[ -n "$_impl_ss" ]] && export ABOX_SS_IMPL="$_impl_ss"
    [[ -n "$_impl_hy2" ]] && export ABOX_HY2_IMPL="$_impl_hy2"
    ABOX_ANSWERS_FILE="$_answers"
    ABOX_FAST=1
    export ABOX_ANSWERS_FILE ABOX_FAST
    local _rc=0
    case "$_core" in
        xray)
            if [[ "$_mode" == 'SOCKS' ]]; then deploy_socks5_landing || _rc=4
            else deploy_xray "$_mode" || _rc=4; fi ;;
        singbox)
            if [[ "$_mode" == 'SOCKS' ]]; then deploy_singbox_socks5_landing || _rc=4
            else deploy_singbox "$_mode" || _rc=4; fi ;;
        hysteria) deploy_official_hy2 NORMAL || _rc=4 ;;
        shadowsocks) deploy_native_ss_standalone || _rc=4 ;;
    esac
    rm -f -- "$_answers"
    unset ABOX_ANSWERS_FILE
    if (( _rc != 0 )); then
        fusion_cli_emit 4 apply "deploy $_core/$_mode failed"
        return 4
    fi
    fusion_cli_emit 0 apply "deployed $_core/$_mode"
    return 0
}

fusion_cli_apply_upgrade() {
    local _f="$1" _rc=0 _partial=0 _c _pin
    # Pins first: a pinned core upgrades only to its pin.
    while IFS=$'\t' read -r _c _pin; do
        [[ -n "$_c" && -n "$_pin" ]] || continue
        core_pin_set "$_c" "$_pin" || _rc=4
    done < <(jq -r '(.upgrade.pin // {}) | to_entries[] | [.key, .value] | @tsv' "$_f" 2>/dev/null)
    local _rollback
    _rollback=$(jq -r '.upgrade.rollback // empty' "$_f")
    if [[ -n "$_rollback" ]]; then
        core_rollback "$_rollback" || _rc=4
    fi
    for _c in $(jq -r '.upgrade.cores[]?' "$_f" 2>/dev/null); do
        local _tag="$_c"
        [[ "$_tag" == 'sing-box' ]] && _tag='singbox'
        if core_upgrade_transaction_attempt "$_tag" upgrade_core_only_by_tag "$_tag"; then
            :
        else
            _partial=1
        fi
    done
    if (( _rc != 0 )); then
        fusion_cli_emit 4 apply 'upgrade failed'
        return 4
    fi
    if (( _partial != 0 )); then
        fusion_cli_emit 5 apply 'some cores failed to upgrade'
        return 5
    fi
    fusion_cli_emit 0 apply 'upgrade converged'
    return 0
}

# Entry: fusion_cli deploy|policy|upgrade --manifest FILE (--plan|--apply) [--json]
fusion_cli() {
    local _cmd="${1:-}"; shift || true
    local _manifest='' _mode='' _json=0 _arg
    # --json anywhere in argv means even argv errors answer in JSON.
    for _arg in "$@"; do [[ "$_arg" == '--json' ]] && _json=1; done
    ABOX_CLI_JSON="$_json"
    local _action='cli'
    case "$_cmd" in deploy|policy|upgrade) _action="$_cmd" ;; esac
    while (( $# > 0 )); do
        case "$1" in
            --manifest)
                [[ $# -ge 2 ]] || { fusion_cli_emit 2 "$_action" 'invalid arguments'; return 2; }
                _manifest="$2"; shift 2 ;;
            --plan)
                [[ -z "$_mode" ]] || { fusion_cli_emit 2 "$_action" 'invalid arguments'; return 2; }
                _mode=plan; shift ;;
            --apply)
                [[ -z "$_mode" ]] || { fusion_cli_emit 2 "$_action" 'invalid arguments'; return 2; }
                _mode=apply; shift ;;
            --json) shift ;;
            *) fusion_cli_emit 2 "$_action" 'invalid arguments'; return 2 ;;
        esac
    done
    case "$_cmd" in
        deploy|policy|upgrade) ;;
        *) fusion_cli_emit 2 cli 'invalid arguments'; return 2 ;;
    esac
    [[ -n "$_manifest" && -n "$_mode" ]] \
        || { fusion_cli_emit 2 "$_action" 'invalid arguments'; return 2; }
    fusion_manifest_validate "$_manifest" || {
        fusion_cli_emit 2 "$_mode" 'manifest invalid'
        return 2
    }
    if [[ "$_mode" == 'plan' ]]; then
        fusion_cli_plan "$_cmd" "$_manifest"
        return $?
    fi
    # Apply needs the runtime (lock, dirs, init detection) -- after argv
    # and manifest validation, never before.
    prepare_noninteractive_service_control
    case "$_cmd" in
        policy) fusion_cli_apply_policy "$_manifest" ;;
        deploy) fusion_cli_apply_deploy "$_manifest" ;;
        upgrade) fusion_cli_apply_upgrade "$_manifest" ;;
    esac
}

# SSH key-only hardening guide: verify a working key login exists
# before disabling password auth; never lock the operator out.
# A non-empty authorized_keys is not proof: every candidate line is
# parsed and the key blob validated, StrictModes writability is
# checked, and the effective config is re-read with sshd -T after
# the drop-in lands (first-obtained value wins in sshd, so the
# drop-in is 00- prefixed to beat any later-sorting user drop-in).
ssh_authorized_keys_has_valid() { # $1=authorized_keys path
    local _ak="$1" _line _tok _type='' _blob='' _tmp
    [[ -f "$_ak" && ! -L "$_ak" && -s "$_ak" ]] || return 1
    # StrictModes: home, ~/.ssh and the file itself must not be
    # group/world-writable, or sshd silently ignores the keys.
    local _dir _home _mode
    _dir=$(dirname -- "$_ak"); _home=$(dirname -- "$_dir")
    for _mode in "$_home" "$_dir" "$_ak"; do
        local _m
        _m=$(stat -c %a -- "$_mode" 2>/dev/null || stat -f %Lp -- "$_mode" 2>/dev/null) || return 1
        [[ "$_m" =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$_m & 8#022) == 0 )) || return 1
    done
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        _type=''; _blob=''
        for _tok in $_line; do
            case "$_tok" in
                ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com|ssh-ed25519-cert-v01@openssh.com|ssh-rsa-cert-v01@openssh.com|ecdsa-sha2-nistp256-cert-v01@openssh.com|ecdsa-sha2-nistp384-cert-v01@openssh.com|ecdsa-sha2-nistp521-cert-v01@openssh.com)
                    _type="$_tok" ;;
                *)
                    if [[ -n "$_type" && -z "$_blob" ]]; then _blob="$_tok"; fi ;;
            esac
        done
        [[ -n "$_type" && -n "$_blob" ]] || continue
        if command -v ssh-keygen >/dev/null 2>&1; then
            _tmp=$(mktemp) || return 1
            printf '%s %s\n' "$_type" "$_blob" > "$_tmp"
            if ssh-keygen -l -f "$_tmp" >/dev/null 2>&1; then
                rm -f -- "$_tmp"; return 0
            fi
            rm -f -- "$_tmp"
        elif command -v python3 >/dev/null 2>&1; then
            if python3 -I - "$_type" "$_blob" <<'PY_SSH_KEY_CHECK' 2>/dev/null
import base64, struct, sys
try:
    raw = base64.b64decode(sys.argv[2], validate=True)
    (ln,) = struct.unpack('>I', raw[:4])
    embedded = raw[4:4 + ln].decode('ascii')
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if embedded == sys.argv[1] and len(raw) > 4 + ln else 1)
PY_SSH_KEY_CHECK
            then
                return 0
            fi
        fi
    done < "$_ak"
    return 1
}

ssh_key_only_guide() {
    msg "$(tr_msg ssh_key_only_explain)"
    local _sshd=''
    _sshd=$(command -v sshd 2>/dev/null || true)
    [[ -n "$_sshd" && -x "$_sshd" ]] || _sshd=/usr/sbin/sshd
    [[ -x "$_sshd" ]] || _sshd=/usr/local/sbin/sshd
    local _ak='' _u _home
    for _u in "${SUDO_USER:-}" "${USER:-}" root; do
        [[ -n "$_u" ]] || continue
        _home=$(getent passwd "$_u" 2>/dev/null | cut -d: -f6)
        if [[ -n "$_home" ]] && ssh_authorized_keys_has_valid "$_home/.ssh/authorized_keys"; then
            _ak="$_home/.ssh/authorized_keys"; break
        fi
    done
    if [[ -z "$_ak" || ! -x "$_sshd" ]] \
       || ! "$_sshd" -T 2>/dev/null | grep -qi '^pubkeyauthentication yes'; then
        msg "${RED}$(tr_msg ssh_key_only_no_key)${NC}"
        return 1
    fi
    msg "$(tr_msg ssh_key_only_key_found)"
    confirm_yes_no "$(tr_msg ssh_key_only_confirm)" || return 0
    local _drop_dir="${ABOX_SSH_DROPIN_DIR:-/etc/ssh/sshd_config.d}"
    local _drop="$_drop_dir/00-a-box-key-only.conf"
    install -d -m 755 -- "$_drop_dir" || return 1
    [[ ! -L "$_drop" ]] || return 1
    printf '%s\n' '# Managed by A-Box' 'PasswordAuthentication no' \
        'KbdInteractiveAuthentication no' 'PubkeyAuthentication yes' > "$_drop" || return 1
    chmod 644 "$_drop" || return 1
    # Re-read the effective config: sshd -t alone cannot see a
    # Match block or an earlier drop-in overriding these values.
    local _eff
    _eff=$("$_sshd" -T 2>/dev/null) || _eff=''
    if ! "$_sshd" -t 2>/dev/null \
       || ! grep -qi '^passwordauthentication no' <<<"$_eff" \
       || ! grep -qi '^kbdinteractiveauthentication no' <<<"$_eff" \
       || ! grep -qi '^pubkeyauthentication yes' <<<"$_eff"; then
        rm -f -- "$_drop"
        msg "${RED}$(tr_msg ssh_key_only_failed)${NC}"
        return 1
    fi
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null \
        || rc-service sshd reload 2>/dev/null || rc-service ssh reload 2>/dev/null \
        || service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || true
    msg "${GREEN}$(tr_msg ssh_key_only_done)${NC}"
}

# Fusion i18n (six languages, protocol names untranslated)
_TR_MSG['zh:ssh_key_only_item']='SSH 只用密钥登录（关密码）'
_TR_MSG['en:ssh_key_only_item']='SSH key-only login (disable password)'
_TR_MSG['zh-tw:ssh_key_only_item']='SSH 只用金鑰登入（關密碼）'
_TR_MSG['zh:ssh_key_only_explain']='关掉 SSH 密码登录后，只有密钥能登，别人猜密码也进不来。关之前先确认你的密钥能正常登录，并保持当前连接不要断开。'
_TR_MSG['en:ssh_key_only_explain']='With SSH password login off, only your key can log in and password guessing is useless. First make sure your key login works, and keep this session open.'
_TR_MSG['zh-tw:ssh_key_only_explain']='關掉 SSH 密碼登入後，只有金鑰能登，別人猜密碼也進不來。關之前先確認你的金鑰能正常登入，並保持目前連線不要斷開。'
_TR_MSG['zh:ssh_key_only_no_key']='没找到可用的 SSH 公钥，已取消，没有改任何设置。先把公钥加到 authorized_keys 并测试能登录，再来关密码。'
_TR_MSG['en:ssh_key_only_no_key']='No usable SSH public key found; cancelled, nothing was changed. Add your public key to authorized_keys, test key login, then disable passwords.'
_TR_MSG['zh-tw:ssh_key_only_no_key']='沒找到可用的 SSH 公鑰，已取消，沒有改任何設定。先把公鑰加到 authorized_keys 並測試能登入，再來關密碼。'
_TR_MSG['zh:ssh_key_only_key_found']='已找到公钥。请先在新窗口用密钥登录一次确认能进，再继续。'
_TR_MSG['en:ssh_key_only_key_found']='Public key found. Please confirm key login works in a new window before continuing.'
_TR_MSG['zh-tw:ssh_key_only_key_found']='已找到公鑰。請先在新視窗用金鑰登入一次確認能進，再繼續。'
_TR_MSG['zh:ssh_key_only_confirm']='确认密钥能登录并关闭 SSH 密码登录？[y/n] （直接回车=否）：'
_TR_MSG['en:ssh_key_only_confirm']='Confirm key login works and disable SSH password login? [y/n] (Enter = No): '
_TR_MSG['zh-tw:ssh_key_only_confirm']='確認金鑰能登入並關閉 SSH 密碼登入？[y/n] （直接回車=否）：'
_TR_MSG['zh:ssh_key_only_failed']='SSH 配置校验失败，已撤销，没有改动生效。'
_TR_MSG['en:ssh_key_only_failed']='SSH config validation failed; rolled back, nothing took effect.'
_TR_MSG['zh-tw:ssh_key_only_failed']='SSH 設定校驗失敗，已撤銷，沒有改動生效。'
_TR_MSG['zh:ssh_key_only_done']='已关闭 SSH 密码登录，只保留密钥登录。当前连接不受影响。'
_TR_MSG['en:ssh_key_only_done']='SSH password login is off; key login only. This session is unaffected.'
_TR_MSG['zh-tw:ssh_key_only_done']='已關閉 SSH 密碼登入，只保留金鑰登入。目前連線不受影響。'
_TR_MSG['ru:ssh_key_only_item']='Вход только с помощью SSH-ключа (отключение пароля)'
_TR_MSG['ru:ssh_key_only_explain']='Если вход по паролю через SSH отключен, войти в систему можно только с помощью ключа, и подбор пароля бесполезен. Сначала убедитесь, что вход с помощью ключа работает, и оставьте этот сеанс открытым.'
_TR_MSG['ru:ssh_key_only_no_key']='Не найден подходящий открытый ключ SSH; операция отменена, изменения не внесены. Добавьте свой открытый ключ в файл `authorized_keys`, проверьте вход с помощью ключа, а затем отключите пароли.'
_TR_MSG['ru:ssh_key_only_key_found']='Общедоступный ключ найден. Перед тем как продолжить, пожалуйста, убедитесь, что вход с помощью ключа работает в новом окне.'
_TR_MSG['ru:ssh_key_only_confirm']='Подтвердить, что вход с помощью ключа работает, и отключить вход по паролю через SSH? [y/n] (Enter = «Нет»): '
_TR_MSG['ru:ssh_key_only_failed']='Проверка конфигурации SSH завершилась неудачно; изменения отменены, ничего не вступило в силу.'
_TR_MSG['ru:ssh_key_only_done']='Вход по паролю через SSH отключен; возможен только вход с помощью ключа. Это не затрагивает данный сеанс.'
_TR_MSG['fa:ssh_key_only_item']='ورود تنها با کلید SSH (غیرفعال کردن رمز عبور)'
_TR_MSG['fa:ssh_key_only_explain']='با غیرفعال کردن ورود با رمز عبور SSH، تنها کلید شما می‌تواند وارد شود و حدس زدن رمز عبور بی‌فایده است. ابتدا مطمئن شوید ورود با کلیدتان کار می‌کند و این جلسه را باز نگه دارید.'
_TR_MSG['fa:ssh_key_only_no_key']='هیچ کلید عمومی SSH قابل استفاده‌ای یافت نشد؛ لغو شد، هیچ تغییری اعمال نشد. کلید عمومی خود را به فایل authorized_keys اضافه کنید، ورود با کلید را آزمایش کنید، سپس رمزهای عبور را غیرفعال کنید.'
_TR_MSG['fa:ssh_key_only_key_found']='کلید عمومی یافت شد. لطفاً قبل از ادامه، تأیید کنید که ورود با کلید در پنجره‌ای جدید کار می‌کند.'
_TR_MSG['fa:ssh_key_only_confirm']='آیا ورود با کلید کار می‌کند و ورود با رمز عبور SSH را غیرفعال کنید؟ [y/n] (Enter = خیر): '
_TR_MSG['fa:ssh_key_only_failed']='اعتبارسنجی پیکربندی SSH ناموفق بود؛ بازگشت به حالت اولیه، هیچ تغییری اعمال نشد.'
_TR_MSG['fa:ssh_key_only_done']='ورود با رمز عبور SSH غیرفعال است؛ فقط ورود با کلید مجاز است. این جلسه تحت تأثیر قرار نمی‌گیرد.'
_TR_MSG['ja:ssh_key_only_item']='SSHキーのみによるログイン（パスワードを無効化）'
_TR_MSG['ja:ssh_key_only_explain']='SSHのパスワードログインを無効にすると、自分の鍵でのみログインできるようになり、パスワードの推測は無意味になります。まず、鍵によるログインが正常に機能することを確認し、このセッションを開いたままにしておいてください。'
_TR_MSG['ja:ssh_key_only_no_key']='使用可能なSSH公開鍵が見つかりませんでした。処理は中止され、変更は一切行われませんでした。公開鍵を`authorized_keys`に追加し、鍵によるログインをテストしてから、パスワード認証を無効にしてください。'
_TR_MSG['ja:ssh_key_only_key_found']='公開鍵が見つかりました。続行する前に、新しいウィンドウで鍵によるログインが正常に機能するかご確認ください。'
_TR_MSG['ja:ssh_key_only_confirm']='キーベースのログインが機能することを確認し、SSHのパスワードログインを無効にしますか？ [y/n] (Enter = いいえ): '
_TR_MSG['ja:ssh_key_only_failed']='SSHの設定検証に失敗しました。ロールバックされたため、変更は一切反映されませんでした。'
_TR_MSG['ja:ssh_key_only_done']='SSHのパスワードログインは無効になっており、鍵によるログインのみ可能です。このセッションには影響ありません。'
_TR_MSG['zh:cn_block_title']='屏蔽大陆域名与 IP'
_TR_MSG['en:cn_block_title']='Block mainland domains & IPs'
_TR_MSG['ru:cn_block_title']='Блокировка доменов и IP материка'
_TR_MSG['fa:cn_block_title']='مسدود کردن دامنه‌ها و IPهای سرزمین اصلی'
_TR_MSG['zh-tw:cn_block_title']='屏蔽大陸域名與 IP'
_TR_MSG['ja:cn_block_title']='本土ドメインとIPをブロック'
_TR_MSG['zh:cn_block_subtitle']='屏蔽偷偷向大陆服务器上报信息的域名与IP'
_TR_MSG['en:cn_block_subtitle']='Block domains and IPs that secretly report information to mainland servers'
_TR_MSG['ru:cn_block_subtitle']='Блокировка доменов и IP, тайно передающих информацию на серверы материка'
_TR_MSG['fa:cn_block_subtitle']='مسدود کردن دامنه‌ها و IPهایی که مخفیانه اطلاعات را به سرورهای سرزمین اصلی گزارش می‌کنند'
_TR_MSG['zh-tw:cn_block_subtitle']='屏蔽偷偷向大陸伺服器上報資訊的域名與IP'
_TR_MSG['ja:cn_block_subtitle']='大陸のサーバーに密かに情報を送信しているドメインとIPをブロック'
_TR_MSG['zh:cn_block_deploy_ask']='是否开启大陆黑名单？开启后所有协议将拦截大陆域名与 IP（默认关闭）[y/n] （直接回车=否）: '
_TR_MSG['en:cn_block_deploy_ask']='Enable the mainland blacklist? All protocols will block mainland domains and IPs (default off) [y/n] (Enter = No): '
_TR_MSG['ru:cn_block_deploy_ask']='Включить блокировку материкового Китая? Все протоколы будут блокировать домены и IP материка (по умолчанию выкл.) [y/n] (Enter = нет): '
_TR_MSG['fa:cn_block_deploy_ask']='مسدودسازی سرزمین اصلی فعال شود؟ همه پروتکل‌ها دامنه‌ها و IPهای سرزمین اصلی را مسدود می‌کنند (پیش‌فرض خاموش) [y/n] (Enter = خیر): '
_TR_MSG['zh-tw:cn_block_deploy_ask']='是否開啟大陸黑名單？開啟後所有協議將攔截大陸域名與 IP（預設關閉）[y/n] （直接回車=否）: '
_TR_MSG['ja:cn_block_deploy_ask']='本土ブラックリストを有効にしますか？全プロトコルで本土ドメインと IP を遮断します（既定オフ）[y/n] （Enter=いいえ）: '
_TR_MSG['zh:cn_block_enable_item']='开启大陆黑名单'
_TR_MSG['en:cn_block_enable_item']='Enable mainland blacklist'
_TR_MSG['ru:cn_block_enable_item']='Включить блокировку материка'
_TR_MSG['fa:cn_block_enable_item']='فعال‌سازی مسدودسازی سرزمین اصلی'
_TR_MSG['zh-tw:cn_block_enable_item']='開啟大陸黑名單'
_TR_MSG['ja:cn_block_enable_item']='本土ブラックリストを有効化'
_TR_MSG['zh:cn_block_disable_item']='关闭大陆黑名单'
_TR_MSG['en:cn_block_disable_item']='Disable mainland blacklist'
_TR_MSG['ru:cn_block_disable_item']='Выключить блокировку материка'
_TR_MSG['fa:cn_block_disable_item']='غیرفعال‌سازی مسدودسازی سرزمین اصلی'
_TR_MSG['zh-tw:cn_block_disable_item']='關閉大陸黑名單'
_TR_MSG['ja:cn_block_disable_item']='本土ブラックリストを無効化'
_TR_MSG['zh:cn_block_refresh_item']='立即更新 Geo 数据并重新派生'
_TR_MSG['en:cn_block_refresh_item']='Update Geo data and re-derive now'
_TR_MSG['ru:cn_block_refresh_item']='Обновить Geo и перестроить сейчас'
_TR_MSG['fa:cn_block_refresh_item']='به‌روزرسانی Geo و بازسازی اکنون'
_TR_MSG['zh-tw:cn_block_refresh_item']='立即更新 Geo 資料並重新派生'
_TR_MSG['ja:cn_block_refresh_item']='Geo データを更新して再生成'
_TR_MSG['zh:cn_block_state_on']='大陆黑名单：已开启'
_TR_MSG['en:cn_block_state_on']='Mainland blacklist: ON'
_TR_MSG['ru:cn_block_state_on']='Блокировка материка: ВКЛ'
_TR_MSG['fa:cn_block_state_on']='مسدودسازی سرزمین اصلی: روشن'
_TR_MSG['zh-tw:cn_block_state_on']='大陸黑名單：已開啟'
_TR_MSG['ja:cn_block_state_on']='本土ブラックリスト: オン'
_TR_MSG['zh:cn_block_state_off']='大陆黑名单：已关闭（默认）'
_TR_MSG['en:cn_block_state_off']='Mainland blacklist: OFF (default)'
_TR_MSG['ru:cn_block_state_off']='Блокировка материка: ВЫКЛ (по умолчанию)'
_TR_MSG['fa:cn_block_state_off']='مسدودسازی سرزمین اصلی: خاموش (پیش‌فرض)'
_TR_MSG['zh-tw:cn_block_state_off']='大陸黑名單：已關閉（預設）'
_TR_MSG['ja:cn_block_state_off']='本土ブラックリスト: オフ（既定）'
_TR_MSG['zh:cn_block_enabled_done']='大陆黑名单已开启并同步到全部协议。'
_TR_MSG['en:cn_block_enabled_done']='Mainland blacklist enabled and synced to all protocols.'
_TR_MSG['ru:cn_block_enabled_done']='Блокировка материка включена и синхронизирована со всеми протоколами.'
_TR_MSG['fa:cn_block_enabled_done']='مسدودسازی سرزمین اصلی فعال و با همه پروتکل‌ها همگام شد.'
_TR_MSG['zh-tw:cn_block_enabled_done']='大陸黑名單已開啟並同步到全部協議。'
_TR_MSG['ja:cn_block_enabled_done']='本土ブラックリストを有効化し全プロトコルに同期しました。'
_TR_MSG['zh:cn_block_disabled_done']='大陆黑名单已关闭，配置已恢复。'
_TR_MSG['en:cn_block_disabled_done']='Mainland blacklist disabled; configs restored.'
_TR_MSG['ru:cn_block_disabled_done']='Блокировка материка выключена; конфигурации восстановлены.'
_TR_MSG['fa:cn_block_disabled_done']='مسدودسازی سرزمین اصلی غیرفعال شد؛ پیکربندی‌ها بازگردانده شدند.'
_TR_MSG['zh-tw:cn_block_disabled_done']='大陸黑名單已關閉，配置已恢復。'
_TR_MSG['ja:cn_block_disabled_done']='本土ブラックリストを無効化し設定を復元しました。'
_TR_MSG['zh:cn_block_derive_fail']='Geo 数据派生失败：请确认 Loyalsoldier geoip/geosite.dat 已安装，旧配置保持不变。'
_TR_MSG['en:cn_block_derive_fail']='Geo derivation failed: ensure Loyalsoldier geoip/geosite.dat are installed; previous configs kept.'
_TR_MSG['ru:cn_block_derive_fail']='Ошибка вывода Geo: убедитесь, что Loyalsoldier geoip/geosite.dat установлены; прежние конфигурации сохранены.'
_TR_MSG['fa:cn_block_derive_fail']='مشتق‌سازی Geo ناموفق بود: از نصب Loyalsoldier geoip/geosite.dat مطمئن شوید؛ پیکربندی قبلی حفظ شد.'
_TR_MSG['zh-tw:cn_block_derive_fail']='Geo 資料派生失敗：請確認 Loyalsoldier geoip/geosite.dat 已安裝，舊配置保持不變。'
_TR_MSG['ja:cn_block_derive_fail']='Geo 生成に失敗しました。Loyalsoldier geoip/geosite.dat の有無を確認してください。旧設定は保持されます。'
_TR_MSG['zh:cn_block_conflict_cn_direct']='冲突：cn-direct 预设（大陆直连）与大陆黑名单互斥，请先切换预设或关闭黑名单。'
_TR_MSG['en:cn_block_conflict_cn_direct']='Conflict: the cn-direct preset and the mainland blacklist are mutually exclusive; switch preset or disable the blacklist first.'
_TR_MSG['ru:cn_block_conflict_cn_direct']='Конфликт: пресет cn-direct и блокировка материка взаимоисключающие; сначала смените пресет или выключите блокировку.'
_TR_MSG['fa:cn_block_conflict_cn_direct']='تعارض: پیش‌تنظیم cn-direct و مسدودسازی سرزمین اصلی ناسازگارند؛ ابتدا پیش‌تنظیم را عوض یا مسدودسازی را خاموش کنید.'
_TR_MSG['zh-tw:cn_block_conflict_cn_direct']='衝突：cn-direct 預設（大陸直連）與大陸黑名單互斥，請先切換預設或關閉黑名單。'
_TR_MSG['ja:cn_block_conflict_cn_direct']='競合: cn-direct プリセットと本土ブラックリストは排他的です。先にプリセット切替か無効化をしてください。'
_TR_MSG['zh:routing_editor_title']='分流规则编辑器'
_TR_MSG['en:routing_editor_title']='Split-routing rule editor'
_TR_MSG['ru:routing_editor_title']='Редактор правил разделения'
_TR_MSG['fa:routing_editor_title']='ویرایشگر قوانین تفکیک ترافیک'
_TR_MSG['zh-tw:routing_editor_title']='分流規則編輯器'
_TR_MSG['ja:routing_editor_title']='振り分けルールエディタ'
_TR_MSG['zh:routing_move_up']='上移规则'
_TR_MSG['en:routing_move_up']='Move rule up'
_TR_MSG['ru:routing_move_up']='Переместить правило вверх'
_TR_MSG['fa:routing_move_up']='انتقال قانون به بالا'
_TR_MSG['zh-tw:routing_move_up']='上移規則'
_TR_MSG['ja:routing_move_up']='ルールを上へ'
_TR_MSG['zh:routing_move_down']='下移规则'
_TR_MSG['en:routing_move_down']='Move rule down'
_TR_MSG['ru:routing_move_down']='Переместить правило вниз'
_TR_MSG['fa:routing_move_down']='انتقال قانون به پایین'
_TR_MSG['zh-tw:routing_move_down']='下移規則'
_TR_MSG['ja:routing_move_down']='ルールを下へ'
_TR_MSG['zh:routing_preview_item']='预览冲突与覆盖'
_TR_MSG['en:routing_preview_item']='Preview conflicts and coverage'
_TR_MSG['ru:routing_preview_item']='Предпросмотр конфликтов и покрытия'
_TR_MSG['fa:routing_preview_item']='پیش‌نمایش تعارض و پوشش'
_TR_MSG['zh-tw:routing_preview_item']='預覽衝突與覆蓋'
_TR_MSG['ja:routing_preview_item']='競合とカバレッジのプレビュー'
_TR_MSG['zh:routing_coverage']='分流规则覆盖核心：%s'
_TR_MSG['en:routing_coverage']='Split rules cover cores: %s'
_TR_MSG['ru:routing_coverage']='Правила разделения покрывают ядра: %s'
_TR_MSG['fa:routing_coverage']='قوانین تفکیک هسته‌ها را پوشش می‌دهند: %s'
_TR_MSG['zh-tw:routing_coverage']='分流規則覆蓋核心：%s'
_TR_MSG['ja:routing_coverage']='振り分けルールの対象コア: %s'
_TR_MSG['zh:routing_coverage_gap']='覆盖缺口：官方 Hysteria 2 / 原生 Shadowsocks-2022 旁路不承载分流规则（大陆黑名单可覆盖）。'
_TR_MSG['en:routing_coverage_gap']='Coverage gap: official Hysteria 2 / native Shadowsocks-2022 sidecars do not carry split rules (the mainland blacklist does cover them).'
_TR_MSG['ru:routing_coverage_gap']='Пробел покрытия: официальные Hysteria 2 / нативный Shadowsocks-2022 не несут правил разделения (блокировка материка их покрывает).'
_TR_MSG['fa:routing_coverage_gap']='شکاف پوشش: Hysteria 2 رسمی / Shadowsocks-2022 بومی قوانین تفکیک را حمل نمی‌کنند (مسدودسازی سرزمین اصلی پوشش می‌دهد).'
_TR_MSG['zh-tw:routing_coverage_gap']='覆蓋缺口：官方 Hysteria 2 / 原生 Shadowsocks-2022 旁路不承載分流規則（大陸黑名單可覆蓋）。'
_TR_MSG['ja:routing_coverage_gap']='カバレッジ不足: 公式 Hysteria 2 / ネイティブ Shadowsocks-2022 は振り分け対象外です（本土ブラックリストは対象）。'
_TR_MSG['zh:routing_diff_live']='与 %s 实时配置差异：%s 条规则尚未应用'
_TR_MSG['en:routing_diff_live']='Diff vs live %s config: %s rule(s) not yet applied'
_TR_MSG['ru:routing_diff_live']='Отличие от живой конфигурации %s: %s правил ещё не применено'
_TR_MSG['fa:routing_diff_live']='تفاوت با پیکربندی زنده %s: %s قانون هنوز اعمال نشده'
_TR_MSG['zh-tw:routing_diff_live']='與 %s 即時配置差異：%s 條規則尚未套用'
_TR_MSG['ja:routing_diff_live']='ライブ %s 設定との差分: 未適用ルール %s 件'
_TR_MSG['zh:core_rollback_title']='核心版本回退（本地保留两代）'
_TR_MSG['en:core_rollback_title']='Core version rollback (two local generations)'
_TR_MSG['ru:core_rollback_title']='Откат версии ядра (два локальных поколения)'
_TR_MSG['fa:core_rollback_title']='بازگردانی نسخه هسته (دو نسل محلی)'
_TR_MSG['zh-tw:core_rollback_title']='核心版本回退（本地保留兩代）'
_TR_MSG['ja:core_rollback_title']='コア版ロールバック（ローカル2世代）'
_TR_MSG['zh:core_rollback_line']='%s 当前 %s，钉版 %s'
_TR_MSG['en:core_rollback_line']='%s current %s, pin %s'
_TR_MSG['ru:core_rollback_line']='%s текущая %s, фиксация %s'
_TR_MSG['fa:core_rollback_line']='%s فعلی %s، پین %s'
_TR_MSG['zh-tw:core_rollback_line']='%s 目前 %s，釘版 %s'
_TR_MSG['ja:core_rollback_line']='%s 現在 %s、ピン %s'
_TR_MSG['zh:core_rollback_none']='没有可回退的保留版本。'
_TR_MSG['en:core_rollback_none']='No retained version to roll back to.'
_TR_MSG['ru:core_rollback_none']='Нет сохранённой версии для отката.'
_TR_MSG['fa:core_rollback_none']='نسخه نگه‌داشته‌شده‌ای برای بازگردانی نیست.'
_TR_MSG['zh-tw:core_rollback_none']='沒有可回退的保留版本。'
_TR_MSG['ja:core_rollback_none']='ロールバックできる保持版がありません。'
_TR_MSG['zh:core_rollback_hash_fail']='保留版本校验失败（哈希不一致），拒绝回退。'
_TR_MSG['en:core_rollback_hash_fail']='Retained version failed integrity check (hash mismatch); rollback refused.'
_TR_MSG['ru:core_rollback_hash_fail']='Сохранённая версия не прошла проверку целостности (хеш); откат отклонён.'
_TR_MSG['fa:core_rollback_hash_fail']='نسخه نگه‌داشته‌شده بررسی یکپارچگی را رد کرد (هش)؛ بازگردانی رد شد.'
_TR_MSG['zh-tw:core_rollback_hash_fail']='保留版本校驗失敗（雜湊不一致），拒絕回退。'
_TR_MSG['ja:core_rollback_hash_fail']='保持版の整合性チェックに失敗しました。ロールバックを拒否します。'
_TR_MSG['zh:core_rollback_precheck_fail']='候选版本预检失败（无法运行或配置校验不过），未做任何更改。'
_TR_MSG['en:core_rollback_precheck_fail']='Candidate precheck failed (cannot run or config check failed); nothing changed.'
_TR_MSG['ru:core_rollback_precheck_fail']='Предпроверка кандидата не пройдена (не запускается или проверка конфига); ничего не изменено.'
_TR_MSG['fa:core_rollback_precheck_fail']='پیش‌بررسی نامزد ناموفق بود (اجرا یا بررسی پیکربندی)؛ چیزی تغییر نکرد.'
_TR_MSG['zh-tw:core_rollback_precheck_fail']='候選版本預檢失敗（無法運行或配置校驗不過），未做任何更改。'
_TR_MSG['ja:core_rollback_precheck_fail']='候補の事前チェックに失敗しました。変更はありません。'
_TR_MSG['zh:core_rollback_done']='%s 已回退到 %s 并钉版（OTA 不会再自动升级，清除钉版后恢复）。'
_TR_MSG['en:core_rollback_done']='%s rolled back to %s and pinned (OTA will not auto-upgrade until the pin is cleared).'
_TR_MSG['ru:core_rollback_done']='%s откачено до %s и зафиксировано (OTA не обновит, пока фиксация не снята).'
_TR_MSG['fa:core_rollback_done']='%s به %s بازگردانده و پین شد (OTA تا حذف پین خودکار ارتقا نمی‌دهد).'
_TR_MSG['zh-tw:core_rollback_done']='%s 已回退到 %s 並釘版（OTA 不會再自動升級，清除釘版後恢復）。'
_TR_MSG['ja:core_rollback_done']='%s を %s にロールバックしピン留めしました（ピン解除まで OTA は自動更新しません）。'
_TR_MSG['zh:core_pin_clear_item']='清除全部钉版'
_TR_MSG['en:core_pin_clear_item']='Clear all pins'
_TR_MSG['ru:core_pin_clear_item']='Снять все фиксации'
_TR_MSG['fa:core_pin_clear_item']='حذف همه پین‌ها'
_TR_MSG['zh-tw:core_pin_clear_item']='清除全部釘版'
_TR_MSG['ja:core_pin_clear_item']='全ピンを解除'
_TR_MSG['zh:core_pin_cleared']='钉版已清除，OTA 恢复正常升级。'
_TR_MSG['en:core_pin_cleared']='Pins cleared; OTA upgrades normally again.'
_TR_MSG['ru:core_pin_cleared']='Фиксации сняты; OTA снова обновляет обычно.'
_TR_MSG['fa:core_pin_cleared']='پین‌ها حذف شدند؛ OTA دوباره عادی ارتقا می‌دهد.'
_TR_MSG['zh-tw:core_pin_cleared']='釘版已清除，OTA 恢復正常升級。'
_TR_MSG['ja:core_pin_cleared']='ピンを解除しました。OTA は通常更新に戻ります。'
_TR_MSG['zh:cn_block_explain']='白名单放行测速、推送、系统更新等必需域名。代价：大陆网站和 App 通过这个节点会打不开。必要域名已放行，不受影响。默认关闭，开启后屏蔽大陆生效。'
_TR_MSG['en:cn_block_explain']='The whitelist lets through essential domains for speed tests, push notifications and system updates. Cost: mainland websites and apps will not open through this node. Essential domains are let through and unaffected. Off by default; once enabled, mainland blocking takes effect.'
_TR_MSG['ru:cn_block_explain']='Белый список пропускает необходимые домены для проверки скорости, push-уведомлений и обновлений системы. Цена: сайты и приложения материка не будут открываться через этот узел. Необходимые домены пропущены и не затронуты. По умолчанию выключено; после включения блокировка материка вступает в силу.'
_TR_MSG['fa:cn_block_explain']='لیست سفید دامنه‌های ضروری تست سرعت، اعلان‌های پوش و به‌روزرسانی سیستم را مجاز می‌کند. هزینه: وب‌سایت‌ها و برنامه‌های سرزمین اصلی از طریق این نود باز نمی‌شوند. دامنه‌های ضروری مجاز شده‌اند و تحت تأثیر قرار نمی‌گیرند. به‌طور پیش‌فرض خاموش است؛ پس از فعال‌سازی، مسدودسازی سرزمین اصلی اعمال می‌شود.'
_TR_MSG['zh-tw:cn_block_explain']='白名單放行測速、推送、系統更新等必需域名。代價：大陸網站和 App 透過這個節點會打不開。必要域名已放行，不受影響。預設關閉，開啟後屏蔽大陸生效。'
_TR_MSG['ja:cn_block_explain']='ホワイトリストで速度測定、プッシュ通知、システム更新などに必要なドメインを通過させます。代償：このノード経由では本土のウェブサイトやアプリは開けません。必要なドメインは通過許可済みで影響を受けません。既定でオフ、有効化すると本土ブロックが効きます。'
_TR_MSG['zh:routing_editor_explain']='把某类网站指定走哪条路：直连、WARP、落地机，或直接拦掉。预设只动自己加的规则，你手加的不会被清掉；保存前能预览冲突和没覆盖到的协议。'
_TR_MSG['en:routing_editor_explain']='Send a kind of website down a chosen path: direct, WARP, a landing server, or block it outright. Presets only touch the rules they added; rules you added by hand are never wiped. Before saving you can preview conflicts and which protocols are not covered.'
_TR_MSG['ru:routing_editor_explain']='Укажите, каким путем должны проходить запросы к определенному типу сайтов: прямое соединение, WARP, промежуточный сервер или полный блокировка. По умолчанию применяются только добавленные вами правила, а добавленные вручную не будут удалены; перед сохранением можно просмотреть конфликты и протоколы, на которые не распространяются правила.'
_TR_MSG['fa:routing_editor_explain']='مشخص کنید که یک نوع خاص از وب‌سایت باید از کدام مسیر استفاده کند: اتصال مستقیم، WARP، سرور محلی یا مسدودسازی کامل. به‌طور پیش‌فرض، تنها قوانینی که خودتان اضافه کرده‌اید اعمال می‌شوند؛ هیچ‌یک از قوانینی که به‌صورت دستی اضافه کرده‌اید، بازنویسی نخواهند شد. می‌توانید قبل از ذخیره، هرگونه تداخل و پروتکلی را که قبلاً پوشش داده نشده‌اند، پیش‌نمایش کنید.'
_TR_MSG['zh-tw:routing_editor_explain']='把某類網站指定走哪條路：直連、WARP、落地機，或直接攔掉。預設只動自己加的規則，你手加的不會被清掉；儲存前能預覽衝突和沒覆蓋到的協議。'
_TR_MSG['ja:routing_editor_explain']='特定の種類のウェブサイトを、どの経路（ダイレクト接続、WARP、ローカルサーバー経由、またはブロック）で通過させるかを指定します。デフォルトでは、自分で追加したルールのみが適用され、手動で追加したルールは削除されません。保存前に、競合するルールや適用対象外のプロトコルをプレビューできます。'
_TR_MSG['zh:core_rollback_explain']='升级后不好用时，一键退回上一个版本（本机留了两代，不用联网）。退回后会钉住这个版本，不会又被自动升级回去；想恢复升级时清除钉版即可。'
_TR_MSG['en:core_rollback_explain']='If an upgrade misbehaves, roll back to the previous version in one step (two generations are kept on this machine; no network needed). The rolled-back version is pinned so OTA will not upgrade it again; clear the pin when you want upgrades back.'
_TR_MSG['ru:core_rollback_explain']='Если после обновления приложение работает некорректно, можно одним нажатием вернуться к предыдущей версии (на устройстве сохраняются две версии, подключение к Интернету не требуется). После возврата эта версия будет зафиксирована, и автоматическое обновление к ней больше не произойдет; чтобы возобновить обновление, достаточно отменить фиксацию версии.'
_TR_MSG['fa:core_rollback_explain']='اگر پس از به‌روزرسانی اپلیکیشن به‌درستی کار نکرد، می‌توانید با یک کلیک به نسخه قبلی بازگردید (دستگاه دو نسخه آخر را نگه می‌دارد؛ نیازی به اتصال اینترنت نیست). پس از بازگشت، این نسخه پین می‌شود و به‌طور خودکار دوباره به‌روزرسانی نخواهد شد؛ برای از سرگیری به‌روزرسانی‌ها، کافی است نسخه را از پین خارج کنید.'
_TR_MSG['zh-tw:core_rollback_explain']='升級後不好用時，一鍵退回上一個版本（本機留了兩代，不用聯網）。退回後會釘住這個版本，不會又被自動升級回去；想恢復升級時清除釘版即可。'
_TR_MSG['ja:core_rollback_explain']='アップデート後に正常に動作しない場合は、ワンクリックで前のバージョンに戻せます（端末には2世代分のバージョンが保存されており、インターネット接続は不要です）。戻した後はそのバージョンが固定され、自動的に元のバージョンに更新されることはありません。アップデートを再開したい場合は、バージョンの固定を解除してください。'
_TR_MSG['zh:cn_block_ss_weaker']='注意 Shadowsocks-2022 弱一档：放行名单在这个协议上做不到，推送、更新等域名走它时也可能被拦；其他协议不受影响。'
_TR_MSG['en:cn_block_ss_weaker']='Note: Shadowsocks-2022 is one tier weaker -- the let-through list cannot be done on that protocol, so push/update domains may be blocked when they go through it. Other protocols are unaffected.'
_TR_MSG['zh:cn_block_whitelist_toggle_item']='开关预置白名单（测速/推送/更新域名放行）'
_TR_MSG['en:cn_block_whitelist_toggle_item']='Toggle the preset whitelist (connectivity/push/update domains let through)'
_TR_MSG['zh-tw:cn_block_whitelist_toggle_item']='開關預置白名單（測速/推送/更新域名放行）'
_TR_MSG['zh:cn_block_whitelist_state_on']='预置白名单：开（必需 60 个域名放行）'
_TR_MSG['en:cn_block_whitelist_state_on']='Preset whitelist: on (60 essential domains let through)'
_TR_MSG['zh-tw:cn_block_whitelist_state_on']='預置白名單：開（必需 60 個域名放行）'
_TR_MSG['zh:cn_block_whitelist_state_off']='预置白名单：关（极致全拦）'
_TR_MSG['en:cn_block_whitelist_state_off']='Preset whitelist: off (strict block-everything)'
_TR_MSG['zh-tw:cn_block_whitelist_state_off']='預置白名單：關（極致全攔）'
_TR_MSG['zh:cn_block_whitelist_explain']='取舍：开预置白名单，日常不断网，但放行的域名仍可能连到大陆 IP；关掉它就是极致全拦，连测速、推送、系统更新的域名也拦，可能出现测速失败、推送延迟、系统更新异常。'
_TR_MSG['en:cn_block_whitelist_explain']='Trade-off: with the preset whitelist on, daily use keeps working, but the let-through domains may still reach mainland IPs. Turning it off blocks everything, including connectivity-check, push and system-update domains, which can cause failed connectivity checks, delayed push and broken system updates.'
_TR_MSG['zh-tw:cn_block_whitelist_explain']='取捨：開預置白名單，日常不斷網，但放行的域名仍可能連到大陸 IP；關掉它就是極致全攔，連測速、推送、系統更新的域名也攔，可能出現測速失敗、推送延遲、系統更新異常。'
_TR_MSG['zh:cn_block_whitelist_on_done']='预置白名单已开启。'
_TR_MSG['en:cn_block_whitelist_on_done']='Preset whitelist enabled.'
_TR_MSG['zh-tw:cn_block_whitelist_on_done']='預置白名單已開啟。'
_TR_MSG['zh:cn_block_whitelist_off_done']='预置白名单已关闭：极致全拦，测速/推送/系统更新可能异常。'
_TR_MSG['en:cn_block_whitelist_off_done']='Preset whitelist disabled: strict block-everything; connectivity checks, push and system updates may misbehave.'
_TR_MSG['zh-tw:cn_block_whitelist_off_done']='預置白名單已關閉：極致全攔，測速/推送/系統更新可能異常。'
_TR_MSG['ru:cn_block_whitelist_toggle_item']='Включить/выключить белый список предустановок (допускать доступ к доменам подключения, push-уведомлений и обновлений)'
_TR_MSG['ru:cn_block_whitelist_state_on']='Предварительно настроенный белый список: включен (доступ разрешен для 60 важных доменов)'
_TR_MSG['ru:cn_block_whitelist_state_off']='Предустановленный белый список: выключен (строгий режим — все блокируется)'
_TR_MSG['ru:cn_block_whitelist_explain']='Компромисс: при включенном предустановленном белом списке ежедневные функции продолжают работать, но домены, пропускаемые через него, по-прежнему могут обращаться к IP-адресам на материке. Отключение белого списка блокирует всё, включая домены для проверки подключения, push-уведомлений и обновлений системы, что может привести к сбоям при проверке подключения, задержкам push-уведомлений и сбоям при обновлении системы.'
_TR_MSG['ru:cn_block_whitelist_on_done']='Включен предварительно настроенный белый список.'
_TR_MSG['ru:cn_block_whitelist_off_done']='Предустановленный белый список отключен: действует режим строгой блокировки всего; проверки подключения, push-уведомления и системные обновления могут работать некорректно.'
_TR_MSG['fa:cn_block_whitelist_toggle_item']='فهرست سفید پیش‌تنظیم را فعال/غیرفعال کنید (دامنه‌های اتصال/پوش/به‌روزرسانی مجاز)'
_TR_MSG['fa:cn_block_whitelist_state_on']='فهرست سفید پیش‌تنظیم: روشن (۶۰ دامنهٔ ضروری مجاز)'
_TR_MSG['fa:cn_block_whitelist_state_off']='فهرست سفید پیش‌تنظیم: خاموش (مسدودسازی سخت‌گیرانه همه چیز)'
_TR_MSG['fa:cn_block_whitelist_explain']='تعادل: با فعال بودن لیست سفید پیش‌تنظیم، استفاده روزانه همچنان کار می‌کند، اما دامنه‌های مجاز ممکن است همچنان به IPهای سرزمین اصلی برسند. غیرفعال کردن آن همه چیز را مسدود می‌کند، از جمله دامنه‌های بررسی اتصال، پوش و به‌روزرسانی سیستم، که می‌تواند منجر به شکست بررسی‌های اتصال، تأخیر در پوش و خرابی به‌روزرسانی‌های سیستم شود.'
_TR_MSG['fa:cn_block_whitelist_on_done']='فهرست سفید پیش‌تنظیم فعال است.'
_TR_MSG['fa:cn_block_whitelist_off_done']='فهرست سفید پیش‌تنظیم غیرفعال است: مسدودسازی سخت‌گیرانه همه چیز؛ بررسی‌های اتصال، پوش و به‌روزرسانی‌های سیستم ممکن است دچار اختلال شوند.'
_TR_MSG['ja:cn_block_whitelist_toggle_item']='プリセットのホワイトリストを切り替える（connectivity/push/update ドメインを通過させる）'
_TR_MSG['ja:cn_block_whitelist_state_on']='ホワイトリストの事前設定：有効（60の必須ドメインを通過させる）'
_TR_MSG['ja:cn_block_whitelist_state_off']='事前設定されたホワイトリスト：オフ（すべてを厳格にブロック）'
_TR_MSG['ja:cn_block_whitelist_explain']='トレードオフ：プリセットのホワイトリストを有効にしている場合、日常的な利用には支障がありませんが、許可されたドメインからの通信が依然として中国本土のIPアドレスに到達する可能性があります。これを無効にすると、接続確認、プッシュ通知、システム更新用のドメインを含め、すべての通信がブロックされます。その結果、接続確認の失敗、プッシュ通知の遅延、システム更新の不具合が発生する可能性があります。'
_TR_MSG['ja:cn_block_whitelist_on_done']='ホワイトリストの事前設定が有効になっています。'
_TR_MSG['ja:cn_block_whitelist_off_done']='プリセットのホワイトリストが無効化されています：厳格な「すべてブロック」モードです。接続チェック、プッシュ通知、システムアップデートが正常に動作しない可能性があります。'
_TR_MSG['zh:cn_block_suggested_toggle_item']='开关建议白名单（商店/地图/天气等常用域名放行）'
_TR_MSG['en:cn_block_suggested_toggle_item']='Toggle the suggested whitelist (store/maps/weather and other common domains let through)'
_TR_MSG['zh-tw:cn_block_suggested_toggle_item']='開關建議白名單（商店/地圖/天氣等常用域名放行）'
_TR_MSG['zh:cn_block_suggested_state_on']='建议白名单：开（138 个常用域名放行）'
_TR_MSG['en:cn_block_suggested_state_on']='Suggested whitelist: on (138 common domains let through)'
_TR_MSG['zh-tw:cn_block_suggested_state_on']='建議白名單：開（138 個常用域名放行）'
_TR_MSG['zh:cn_block_suggested_state_off']='建议白名单：关'
_TR_MSG['en:cn_block_suggested_state_off']='Suggested whitelist: off'
_TR_MSG['zh-tw:cn_block_suggested_state_off']='建議白名單：關'
_TR_MSG['zh:cn_block_hktwmo_toggle_item']='开关同时屏蔽香港/台湾/澳门（默认不拦）'
_TR_MSG['en:cn_block_hktwmo_toggle_item']='Toggle also blocking Hong Kong / Taiwan / Macau (not blocked by default)'
_TR_MSG['zh-tw:cn_block_hktwmo_toggle_item']='開關同時屏蔽香港/台灣/澳門（預設不攔）'
_TR_MSG['zh:cn_block_hktwmo_state_on']='港澳台：同时屏蔽'
_TR_MSG['en:cn_block_hktwmo_state_on']='Hong Kong/Taiwan/Macau: also blocked'
_TR_MSG['zh-tw:cn_block_hktwmo_state_on']='港澳台：同時屏蔽'
_TR_MSG['zh:cn_block_hktwmo_state_off']='港澳台：不屏蔽（默认）'
_TR_MSG['en:cn_block_hktwmo_state_off']='Hong Kong/Taiwan/Macau: not blocked (default)'
_TR_MSG['zh-tw:cn_block_hktwmo_state_off']='港澳台：不屏蔽（預設）'
_TR_MSG['zh:cn_block_packs_state']='可选包已开：%s'
_TR_MSG['en:cn_block_packs_state']='Optional packs on: %s'
_TR_MSG['zh-tw:cn_block_packs_state']='可選包已開：%s'
_TR_MSG['zh:cn_block_full_alert']='提醒：大陆名单本周新增 %s 个精确域名，请复核白名单是否需要增补。'
_TR_MSG['en:cn_block_full_alert']='Note: the mainland list gained %s new exact domains this week; please review whether the whitelist needs additions.'
_TR_MSG['zh-tw:cn_block_full_alert']='提醒：大陸名單本週新增 %s 個精確域名，請複核白名單是否需要增補。'
_TR_MSG['ru:cn_block_suggested_toggle_item']='Включить/выключить предложенный белый список (допускается доступ к магазинам, картам, сайтам о погоде и другим распространенным доменам)'
_TR_MSG['ru:cn_block_suggested_state_on']='Рекомендуемый белый список: включен (доступ разрешен для 138 распространённых доменов)'
_TR_MSG['ru:cn_block_suggested_state_off']='Рекомендуемый белый список: отключен'
_TR_MSG['ru:cn_block_hktwmo_toggle_item']='Включить также блокировку Гонконга / Тайваня / Макао (по умолчанию не заблокировано)'
_TR_MSG['ru:cn_block_hktwmo_state_on']='Гонконг/Тайвань/Макао: также заблокировано'
_TR_MSG['ru:cn_block_hktwmo_state_off']='Гонконг/Тайвань/Макао: не заблокировано (по умолчанию)'
_TR_MSG['ru:cn_block_packs_state']='Дополнительные пакеты: %s'
_TR_MSG['ru:cn_block_full_alert']='Примечание: на этой неделе в список континентальных доменов было добавлено %s новых точных доменов; пожалуйста, проверьте, не требуется ли пополнить белый список.'
_TR_MSG['fa:cn_block_suggested_toggle_item']='فهرست سفید پیشنهادی را فعال/غیرفعال کنید (فهرست دامنه‌های رایجی مانند فروشگاه/نقشه‌ها/هوا و غیره که مجاز هستند)'
_TR_MSG['fa:cn_block_suggested_state_on']='فهرست سفید پیشنهادی: روشن (۱۳۸ دامنهٔ عمومی مجاز)'
_TR_MSG['fa:cn_block_suggested_state_off']='فهرست سفید پیشنهادی: خاموش'
_TR_MSG['fa:cn_block_hktwmo_toggle_item']='مسدود کردن هنگ‌کنگ/تایوان/ماکائو را نیز فعال/غیرفعال کنید (به طور پیش‌فرض مسدود نیست)'
_TR_MSG['fa:cn_block_hktwmo_state_on']='هنگ‌کنگ/تایوان/ماکائو: همچنین مسدود شده'
_TR_MSG['fa:cn_block_hktwmo_state_off']='هنگ‌کنگ/تایوان/ماکائو: مسدود نشده (پیش‌فرض)'
_TR_MSG['fa:cn_block_packs_state']='پک‌های اختیاری فعال: %s'
_TR_MSG['fa:cn_block_full_alert']='توجه: فهرست سرزمین اصلی این هفته %s دامنهٔ دقیق جدید کسب کرد؛ لطفاً بررسی کنید که آیا فهرست سفید نیاز به افزودن دارد.'
_TR_MSG['ja:cn_block_suggested_toggle_item']='推奨されるホワイトリストを有効／無効に切り替える（store、maps、weather などの一般的なドメインは通過させる）'
_TR_MSG['ja:cn_block_suggested_state_on']='推奨ホワイトリスト：有効（138の一般的なドメインを通過させる）'
_TR_MSG['ja:cn_block_suggested_state_off']='推奨されるホワイトリスト設定：オフ'
_TR_MSG['ja:cn_block_hktwmo_toggle_item']='香港・台湾・マカオもブロックするように切り替える（デフォルトではブロックされていません）'
_TR_MSG['ja:cn_block_hktwmo_state_on']='香港・台湾・マカオ：こちらもアクセスが制限されています'
_TR_MSG['ja:cn_block_hktwmo_state_off']='香港／台湾／マカオ：ブロックなし（デフォルト）'
_TR_MSG['ja:cn_block_packs_state']='有効なオプションパック：%s'
_TR_MSG['ja:cn_block_full_alert']='注：今週、本土のリストに %s 件の新しい完全一致ドメインが追加されました。ホワイトリストへの追加が必要かどうかご確認ください。'
_TR_MSG['zh:cn_block_ip_merge_toggle_item']='开关 IP 名单融合（APNIC 注册 + 地理补漏，默认开）'
_TR_MSG['en:cn_block_ip_merge_toggle_item']='Toggle IP list fusion (APNIC registration + geography fill, on by default)'
_TR_MSG['zh-tw:cn_block_ip_merge_toggle_item']='開關 IP 名單融合（APNIC 註冊 + 地理補漏，預設開）'
_TR_MSG['zh:cn_block_ip_merge_state_on']='IP 名单：Loyalsoldier + APNIC 大陆注册段合并'
_TR_MSG['en:cn_block_ip_merge_state_on']='IP list: Loyalsoldier + APNIC mainland-registered ranges merged'
_TR_MSG['zh-tw:cn_block_ip_merge_state_on']='IP 名單：Loyalsoldier + APNIC 大陸註冊段合併'
_TR_MSG['zh:cn_block_ip_merge_state_off']='IP 名单：仅 Loyalsoldier（默认）'
_TR_MSG['en:cn_block_ip_merge_state_off']='IP list: Loyalsoldier only (default)'
_TR_MSG['zh-tw:cn_block_ip_merge_state_off']='IP 名單：僅 Loyalsoldier（預設）'
_TR_MSG['ru:cn_block_ip_merge_toggle_item']='Включить/выключить объединение списков IP-адресов (регистрация в APNIC + географическое заполнение, включено по умолчанию)'
_TR_MSG['ru:cn_block_ip_merge_state_on']='Список IP-адресов: объединены диапазоны Loyalsoldier и зарегистрированные APNIC на материковой части'
_TR_MSG['ru:cn_block_ip_merge_state_off']='Список IP-адресов: только Loyalsoldier (по умолчанию)'
_TR_MSG['fa:cn_block_ip_merge_toggle_item']='فعال‌سازی ادغام لیست IP (ثبت‌نام APNIC + تکمیل جغرافیایی، به‌صورت پیش‌فرض فعال است)'
_TR_MSG['fa:cn_block_ip_merge_state_on']='فهرست IP: Loyalsoldier + محدوده‌های ثبت‌شده در سرزمین اصلی APNIC ادغام شدند'
_TR_MSG['fa:cn_block_ip_merge_state_off']='فهرست IP: فقط Loyalsoldier (پیش‌فرض)'
_TR_MSG['ja:cn_block_ip_merge_toggle_item']='IPリストの統合を切り替える（APNIC登録＋地理情報の補完、デフォルトでオン）'
_TR_MSG['ja:cn_block_ip_merge_state_on']='IPリスト：Loyalsoldier および APNIC の中国本土登録範囲を統合'
_TR_MSG['ja:cn_block_ip_merge_state_off']='IPリスト：Loyalsoldierのみ（デフォルト）'
_TR_MSG['zh:cn_block_tier_toggle_item']='切换白名单档位（必需档/大全档/关闭预置）'
_TR_MSG['en:cn_block_tier_toggle_item']='Cycle whitelist tier (essential / full / preset off)'
_TR_MSG['zh-tw:cn_block_tier_toggle_item']='切換白名單檔位（必需檔/大全檔/關閉預置）'
_TR_MSG['zh:cn_block_tier_state_essential']='白名单档位：必需档（60 个域名 + 已启用可选包放行，暴露面最小）'
_TR_MSG['en:cn_block_tier_state_essential']='Whitelist tier: essential (60 domains + enabled optional packs let through, smallest exposure)'
_TR_MSG['zh-tw:cn_block_tier_state_essential']='白名單檔位：必需檔（60 個域名 + 已啟用可選包放行，暴露面最小）'
_TR_MSG['zh:cn_block_tier_state_full']='白名单档位：大全档（198 个域名 + 已启用可选包放行，日常最不断网，能连到大陆 IP 的域名也最多）'
_TR_MSG['en:cn_block_tier_state_full']='Whitelist tier: full (198 domains + enabled optional packs let through; daily use breaks least, but the most domains may reach mainland IPs)'
_TR_MSG['zh-tw:cn_block_tier_state_full']='白名單檔位：大全檔（198 個域名 + 已啟用可選包放行，日常最不斷網，能連到大陸 IP 的域名也最多）'
_TR_MSG['zh:cn_block_tier_state_off']='白名单档位：关闭预置（极致全拦，测速/推送/系统更新可能异常）'
_TR_MSG['en:cn_block_tier_state_off']='Whitelist tier: preset off (strict block-everything; connectivity checks, push and system updates may misbehave)'
_TR_MSG['zh-tw:cn_block_tier_state_off']='白名單檔位：關閉預置（極致全攔，測速/推送/系統更新可能異常）'
_TR_MSG['ru:cn_block_tier_toggle_item']='Уровень белого списка цикла (необходимый / полный / отключен по умолчанию)'
_TR_MSG['ru:cn_block_tier_state_essential']='Уровень «белого списка»: обязательный (пропускается 60 доменов + включённые дополнительные пакеты, минимальный риск)'
_TR_MSG['ru:cn_block_tier_state_full']='Уровень «белого списка»: полный (пропускаются 198 доменов + включённые дополнительные пакеты; при ежедневном использовании нарушений происходит меньше всего, но наибольшее количество доменов может достигать IP-адресов на материке)'
_TR_MSG['ru:cn_block_tier_state_off']='Уровень «Белый список»: по умолчанию выключен (строгий режим «блокировать всё»; проверки подключения, push-уведомления и системные обновления могут работать некорректно)'
_TR_MSG['fa:cn_block_tier_toggle_item']='سطح لیست سفید چرخه (ضروری / کامل / پیش‌تنظیم خاموش)'
_TR_MSG['fa:cn_block_tier_state_essential']='سطح لیست سفید: ضروری (عبور ۶۰ دامنه + بسته‌های اختیاری فعال، کمترین میزان در معرض دید)'
_TR_MSG['fa:cn_block_tier_state_full']='سطح لیست سفید: کامل (۱۹۸ دامنه + بسته‌های اختیاری فعال مجاز؛ استفاده روزانه کمترین اختلال را ایجاد می‌کند، اما بیشترین دامنه‌ها ممکن است به آی‌پی‌های سرزمین اصلی برسند)'
_TR_MSG['fa:cn_block_tier_state_off']='سطح لیست سفید: پیش‌تنظیم خاموش (مسدودسازی سخت‌گیرانه همه‌چیز؛ بررسی‌های اتصال، به‌روزرسانی‌های پوش و سیستم ممکن است دچار اختلال شوند)'
_TR_MSG['ja:cn_block_tier_toggle_item']='サイクルホワイトリストのレベル（必須／完全／プリセットオフ）'
_TR_MSG['ja:cn_block_tier_state_essential']='ホワイトリストのレベル：必須（60ドメイン＋有効なオプションパックを通過させ、リスクが最小限）'
_TR_MSG['ja:cn_block_tier_state_full']='ホワイトリストのレベル：フル（198ドメイン＋有効なオプションパックが通過可能。日常的な利用では制限が最も少ないが、本土のIPアドレスに到達するドメイン数が最も多くなる可能性がある）'
_TR_MSG['ja:cn_block_tier_state_off']='ホワイトリストのレベル：プリセットオフ（すべてを厳格にブロック。接続チェック、プッシュ通知、システムアップデートが正常に動作しない場合があります）'
_TR_MSG['zh:cn_block_unmanaged_acl']='检测到 Hysteria 2 或 Shadowsocks-2022 配置里已有手工 ACL，未开启大陆黑名单，以免覆盖你的规则；请先移除手工 ACL 再开启。'
_TR_MSG['en:cn_block_unmanaged_acl']='A hand-written ACL already exists in the Hysteria 2 or Shadowsocks-2022 config, so the mainland blacklist was not enabled, to avoid overwriting your rules. Remove the hand-written ACL first, then enable it.'
_TR_MSG['zh-tw:cn_block_unmanaged_acl']='偵測到 Hysteria 2 或 Shadowsocks-2022 設定裡已有手工 ACL，未開啟大陸黑名單，以免覆蓋你的規則；請先移除手工 ACL 再開啟。'
_TR_MSG['ru:cn_block_unmanaged_acl']='В конфигурации Hysteria 2 или Shadowsocks-2022 уже присутствует ACL, введенный вручную, поэтому черный список для материкового Китая не был включен, чтобы избежать перезаписи ваших правил. Сначала удалите введенный вручную ACL, а затем включите его.'
_TR_MSG['fa:cn_block_unmanaged_acl']='یک ACL دستی در پیکربندی Hysteria 2 یا Shadowsocks-2022 از قبل وجود دارد، بنابراین لیست سیاه سرزمین اصلی برای جلوگیری از بازنویسی قوانین شما فعال نشده است. ابتدا ACL دستی را حذف کرده، سپس آن را فعال کنید.'
_TR_MSG['ja:cn_block_unmanaged_acl']='Hysteria 2 または Shadowsocks-2022 の設定ファイルには、すでに手動で記述された ACL が存在するため、ユーザーのルールを上書きしないよう、中国本土のブラックリストは有効化されていませんでした。まず手動で記述された ACL を削除してから、有効にしてください。'
_TR_MSG['ru:cn_block_ss_weaker']='Обратите внимание: Shadowsocks-2022 имеет более низкий уровень безопасности: в этом протоколе невозможно создать список разрешенных адресов, и домены, используемые для push-уведомлений, обновлений и т. п., также могут быть заблокированы; другие протоколы не затронуты.'
_TR_MSG['fa:cn_block_ss_weaker']='لطفاً توجه داشته باشید که Shadowsocks-2022 یک سطح امنیت کمتری دارد: لیست‌های سفید با این پروتکل قابل پیاده‌سازی نیستند و دامنه‌های مورد استفاده برای اعلان‌های پوش، به‌روزرسانی‌ها و اهداف مشابه نیز ممکن است هنگام استفاده از آن مسدود شوند؛ سایر پروتکل‌ها تحت تأثیر قرار نمی‌گیرند.'
_TR_MSG['zh-tw:cn_block_ss_weaker']='注意 Shadowsocks-2022 弱一檔：放行名單在這個協議上做不到，推送、更新等域名走它時也可能被攔；其他協議不受影響。'
_TR_MSG['ja:cn_block_ss_weaker']='注意：Shadowsocks-2022はセキュリティレベルが1段階低い：このプロトコルではホワイトリストの設定が不可能であり、プッシュ通知や更新などのドメインがこのプロトコルを経由する場合、ブロックされる可能性があります。他のプロトコルには影響ありません。'
# FUSION-END
