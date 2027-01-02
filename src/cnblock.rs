//! Phase5B mainland-blacklist engine (Bash 15-fusion semantics).
//!
//! Policy truth = etc/ddr/.cn-block-policy.json (schema.rs). Every
//! core artifact derives from the same Loyalsoldier geoip/geosite
//! .dat pair. Xray: private CIDRs, head rules, exact whitelist
//! (full:) plus shared suffix exemptions (domain:), then
//! geosite:cn and geoip:cn, then HK/TW/MO, IPOnDemand.
//! sing-box: private, whitelist (domain + domain_suffix), local
//! rule-set abox-cn and abox-hktwmo derived JSON rule-sets.
//! Hysteria2: acl inline direct(whitelist bare exact) plus
//! direct(suffix:shared table) before reject(geosite:cn) and
//! reject(geoip:cn), same .dat files.
//! - shadowsocks-rust: ss-cn.acl exported from the .dat pair with
//!   generation-time subtraction of whitelist/exempt domain rules,
//!   plus an outbound_allow_list for the .cn exempt families and
//!   complement regexes replacing the bare `cn` suffix (SS ACL
//!   checks block before allow and has no domain-before-IP order,
//!   so the CIDR layer can still block most exempt names
//!   resolving to a CN address: one tier weaker, stated not
//!   hidden)
//!
//! Inject/strip are idempotent: disabling restores the pre-inject
//! rule list exactly (segment shapes match Bash cn_seg/is_wl_rule).
//! NOTE (F6): cn-block OFF strips the whole private segment too,
//! leaving only the base loopback head -- an authenticated proxy
//! user can then reach LAN/metadata addresses. That is the
//! operator's explicit off choice, documented here, not a
//! silent default: keep cn-block on for private-space rejection.

use crate::cn_whitelist::{CN_PACKS, WHITELIST_ESSENTIAL, WHITELIST_SUGGESTED};
use crate::schema;
use crate::tx;
use serde_json::{json, Value};
use std::collections::BTreeSet;
#[cfg(test)]
use std::fs;
use std::fs::File;
use std::io;
use std::path::Path;

/// Non-routable / non-public destination space, rejected before
/// every whitelist rule on every core: a whitelist name resolving
/// into this space must still never be reached through the proxy.
/// 0.0.0.0/8 ("this host", incl. 0.0.0.0), ::/128 (unspecified),
/// 198.18.0.0/15 (benchmarking / fake-ip pools), 224.0.0.0/4 and
/// ff00::/8 (multicast) joined the RFC1918/loopback/link-local/
/// CGNAT/ULA set in v206.
pub const PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "198.18.0.0/15",
    "224.0.0.0/4",
    // F6/v207: reserved/documentation/translation space --
    // 240/4 (incl. broadcast), 192.0.0.0/24, TEST-NETs, and the
    // IPv4-embedding NAT64/6to4/Teredo prefixes (embedded
    // private/metadata addresses reachable via translation).
    "240.0.0.0/4",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "192.88.99.0/24",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:db8::/32",
    "2002::/16",
    // B-S02: IPv4-mapped private ranges (core may not normalize
    // ::ffff:127.0.0.1 to the v4 form before matching).
    "::ffff:0:0/104",
    "::ffff:7f00:0/104",
    "::ffff:a00:0/104",
    "::ffff:ac10:0/108",
    "::ffff:c0a8:0/112",
    "::ffff:a9fe:0/112",
    "::ffff:6440:0/106",
];
/// Xray private segment: PRIVATE_CIDRS minus the IPv4-mapped
/// entries. Xray parses ::ffff:a00:0/104 as an IPv4 rule and
/// refuses prefix > 32 ("illegal ip rule", S1 live 2026-12-25,
/// xray 26.11.9) -- the whole config fails to load. Xray
/// normalizes mapped destinations to IPv4 before matching, so
/// the v4 entries already cover ::ffff:127.0.0.1 etc.
pub const XRAY_PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "192.88.99.0/24",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:db8::/32",
    "2002::/16",
];
/// Pre-v206 private segment shape: strip/re-inject must still
/// recognise it or an upgraded config would stack segments and a
/// strip would leave the old private rule behind.
const PRIVATE_CIDRS_LEGACY: &[&str] = &[
    // v206 shape (pre-F6 expansion); strip/re-inject recognition.
    "0.0.0.0/8",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];
/// Pre-v206 shape, also recognised on strip.
const PRIVATE_CIDRS_LEGACY2: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];
/// sing-box private segment (shard-29 #3: loopback included --
/// a config without the generated head rule must still never
/// reach loopback through the proxy). Same set as every core.
const SB_PRIVATE_CIDRS: &[&str] = PRIVATE_CIDRS;
/// Pre-shard-29 segment shape (no loopback): strip must still
/// recognise it or a re-inject would stack segments.
const SB_PRIVATE_CIDRS_LEGACY: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
];

/// Local stub-resolver exception (v213): clients whose
/// resolv.conf points at systemd-resolved's 127.0.0.53 stub
/// send DNS to that address through the tunnel; the private
/// reject blackholes it and every lookup pays the resolver
/// timeout (~+8s). 127.0.0.53:53 direct, before the private
/// reject, on every core. Port-scoped where the core can
/// (xray/sing-box); Hy2 ACL and ss-rust ACL have no port
/// match (verified on hysteria acl test + ssserver 1.25.0
/// 2026-12-25: direct(127.0.0.53:53) never matches, SS
/// outbound_allow_list IP does not beat the block CIDR), so
/// those two exempt the /32 itself -- the stub binds only
/// :53, and SS does it by splitting 127.0.0.0/8 around the
/// /32 in the block list.
pub fn xray_local_dns_rule() -> Value {
    json!({"type":"field","ip":["127.0.0.53/32"],"port":"53",
           "network":"tcp,udp","outboundTag":"direct"})
}
/// Xray freedom finalRules stub allow: xray 26.x blackholes
/// private destinations in the freedom outbound itself
/// ("target blocked by a finalrule", S1 2026-12-25), so the
/// routing exception alone never reaches the stub.
pub fn xray_local_dns_final_rule() -> Value {
    json!({"action":"allow","ip":["127.0.0.53/32"],"port":"53"})
}

/// Xray outbound dialect (v227): 26.12.22 renamed freedom
/// `finalRules` to `firewall`, merged blackhole into
/// freedom+firewall-block, and moved domainStrategy to
/// streamSettings.sockopt (upstream PR #7281; old spellings
/// warn, removal version unpublished). CRITICAL: pre-26.12.22
/// cores silently IGNORE `firewall`, so a new-dialect block
/// outbound on an old core is plain freedom and leaks every
/// blocked destination. Generation therefore splits on the
/// INSTALLED core version; unknown/unparseable = Legacy
/// (extra warnings, never a leak).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrayDialect {
    Legacy,
    Firewall,
}

pub fn xray_dialect_for_version(version: Option<&str>) -> XrayDialect {
    // First dotted triple in the string ("Xray 26.12.22 ...",
    // "v26.12.22"); anything else is unknown = Legacy.
    let parse = |v: &str| -> Option<(u64, u64, u64)> {
        let b = v.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i].is_ascii_digit() {
                let mut parts: Vec<u64> = Vec::new();
                let mut cur = String::new();
                let mut j = i;
                while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.') {
                    if b[j] == b'.' {
                        parts.push(cur.parse().ok()?);
                        cur.clear();
                    } else {
                        cur.push(b[j] as char);
                    }
                    j += 1;
                }
                if !cur.is_empty() {
                    parts.push(cur.parse().ok()?);
                }
                if parts.len() == 3 && parts[0] < 1900 {
                    return Some((parts[0], parts[1], parts[2]));
                }
                i = if j > i + 1 { j } else { i + 1 };
            } else {
                i += 1;
            }
        }
        None
    };
    match version.and_then(parse) {
        Some(v) if v >= (26, 12, 22) => XrayDialect::Firewall,
        _ => XrayDialect::Legacy,
    }
}

pub fn xray_direct_outbound(dialect: XrayDialect) -> Value {
    match dialect {
        XrayDialect::Legacy => json!({"tag":"direct","protocol":"freedom",
            "settings":{"domainStrategy":"UseIPv4v6",
                        "finalRules":[xray_local_dns_final_rule()]}}),
        XrayDialect::Firewall => json!({"tag":"direct","protocol":"freedom",
            "settings":{"firewall":[xray_local_dns_final_rule()]},
            "streamSettings":{"sockopt":{"domainStrategy":"UseIPv4v6"}}}),
    }
}

pub fn xray_block_outbound(dialect: XrayDialect) -> Value {
    match dialect {
        XrayDialect::Legacy => json!({"tag":"block","protocol":"blackhole"}),
        XrayDialect::Firewall => json!({"tag":"block","protocol":"freedom",
            "settings":{"firewall":[{"action":"block","delay":"0","logLevel":"none"}]}}),
    }
}

/// True when `o` is a block outbound that actually drops on
/// SOME core: legacy blackhole, or freedom whose firewall
/// holds an unconditional block rule (no ip/port/domain
/// matchers). A freedom "block" without that rule forwards
/// blocked traffic and must be refused, never kept.
fn is_valid_block_outbound(o: &Value) -> bool {
    match o.get("protocol").and_then(|v| v.as_str()) {
        Some("blackhole") => true,
        Some("freedom") => o
            .pointer("/settings/firewall")
            .and_then(|v| v.as_array())
            .is_some_and(|rules| {
                rules.iter().any(|r| {
                    r.get("action").and_then(|v| v.as_str()) == Some("block")
                        && r.get("ip").is_none()
                        && r.get("port").is_none()
                        && r.get("domain").is_none()
                })
            }),
        _ => false,
    }
}
pub fn sb_local_dns_rule() -> Value {
    json!({"ip_cidr":["127.0.0.53/32"],"port":[53],"outbound":"direct"})
}
/// ::ffff:7f00:0/104 minus ::ffff:127.0.0.53, for SS block
/// list (ss-rust matches v4 destinations against the mapped
/// range too -- S1 bisect 2026-12-25).
const LOOPBACK_MAPPED_SPLIT_CIDRS: &[&str] = &[
    "::ffff:7f80:0/105",
    "::ffff:7f40:0/106",
    "::ffff:7f20:0/107",
    "::ffff:7f10:0/108",
    "::ffff:7f08:0/109",
    "::ffff:7f04:0/110",
    "::ffff:7f02:0/111",
    "::ffff:7f01:0/112",
    "::ffff:7f00:8000/113",
    "::ffff:7f00:4000/114",
    "::ffff:7f00:2000/115",
    "::ffff:7f00:1000/116",
    "::ffff:7f00:800/117",
    "::ffff:7f00:400/118",
    "::ffff:7f00:200/119",
    "::ffff:7f00:100/120",
    "::ffff:7f00:80/121",
    "::ffff:7f00:40/122",
    "::ffff:7f00:0/123",
    "::ffff:7f00:20/124",
    "::ffff:7f00:38/125",
    "::ffff:7f00:30/126",
    "::ffff:7f00:36/127",
    "::ffff:7f00:34/128",
];
/// 127.0.0.0/8 minus 127.0.0.53/32, for SS block list.
const LOOPBACK_SPLIT_CIDRS: &[&str] = &[
    "127.128.0.0/9",
    "127.64.0.0/10",
    "127.32.0.0/11",
    "127.16.0.0/12",
    "127.8.0.0/13",
    "127.4.0.0/14",
    "127.2.0.0/15",
    "127.1.0.0/16",
    "127.0.128.0/17",
    "127.0.64.0/18",
    "127.0.32.0/19",
    "127.0.16.0/20",
    "127.0.8.0/21",
    "127.0.4.0/22",
    "127.0.2.0/23",
    "127.0.1.0/24",
    "127.0.0.128/25",
    "127.0.0.64/26",
    "127.0.0.0/27",
    "127.0.0.32/28",
    "127.0.0.56/29",
    "127.0.0.48/30",
    "127.0.0.54/31",
    "127.0.0.52/32",
];

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// Effective exact-match whitelist under policy (Bash
/// cn_effective_whitelist): off = none, essential = 60,
/// full = essential+suggested+enabled optional packs.
pub fn effective_whitelist(policy: &Value) -> Vec<String> {
    match schema::whitelist_tier(policy) {
        "off" => Vec::new(),
        "essential" => WHITELIST_ESSENTIAL.iter().map(|s| s.to_string()).collect(),
        _ => {
            let mut out: Vec<String> = WHITELIST_ESSENTIAL
                .iter()
                .chain(WHITELIST_SUGGESTED.iter())
                .map(|s| s.to_string())
                .collect();
            let enabled: Vec<&str> = policy
                .get("optional_packs")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            for (name, domains) in CN_PACKS {
                if enabled.contains(name) {
                    out.extend(domains.iter().map(|s| s.to_string()));
                }
            }
            out
        }
    }
}

/// Every domain any whitelist variant may contain (strip universe).
fn whitelist_universe() -> BTreeSet<&'static str> {
    let mut s: BTreeSet<&'static str> = WHITELIST_ESSENTIAL
        .iter()
        .chain(WHITELIST_SUGGESTED.iter())
        .collect();
    for (_, domains) in CN_PACKS {
        s.extend(domains.iter());
    }
    s
}

/// Shared suffix exemptions (Tier 1, 2026-12-22 mis-kill audit):
/// geosite:cn is a "direct in mainland" list reused as a block
/// list, so it mis-includes global vendors' CDN/API/update/cert
/// families. Exact whitelist entries cannot save unlisted or
/// dynamically numbered subdomains, so these narrow suffixes are
/// exempted on ALL cores from this one table -- Xray `domain:`,
/// sing-box `domain_suffix`, Hy2 `direct(suffix:)`, SS by
/// generation-time subtraction. No core may widen beyond it.
///
/// Admission rule, evaluated per entry: every subdomain is the
/// same overseas vendor's global functional endpoint (CDN/API/
/// update/cert/font), no mainland service body, no third-party
/// or user-content registration under the suffix. Whole-vendor
/// domains (apple.com, microsoft.com, google.com, bing.com,
/// office.net) and shared-CDN alias domains (akadns/edgekey/
/// cdn.cloudflare.net) fail that rule and stay exact-only.
/// Accepted side effects, stated: apple-mapkit.com also passes
/// its cdn-cn* mainland map nodes and itunes.apple.com its
/// mainland store endpoints; cdn-apple.com passes cstat
/// telemetry. Function over zero-mainland-node purity, matching
/// the existing exact whitelist's trade-off.
/// Microsoft family: download.prss (per-product download
/// channels), dl.delivery.mp (Windows/Edge update, dynamic
/// msedge.* children the exact entry cannot save),
/// windowsupdate.com, cdn.office.net (not office.net itself).
/// GlobalSign: globalsign.com is CA-operated only (OCSP/CRL/
/// cacerts/secure/www), no customer subdomains.
/// Steam family: only steampipe.steamcontent.com (SteamPipe
/// depot CDN cache nodes assigned by Valve); steamcontent.com
/// as a whole and steamstatic.com have no geosite:cn mis-kill
/// evidence and are NOT exempted.
/// .cn families (2026-12-25 mis-kill audit): geosite:cn ships
/// the bare suffix `cn`, so EVERY .cn name is domain-blocked
/// and the 198 exact whitelist entries contain no .cn name at
/// all. Only the functional families are exempted, narrowly:
/// googleapis.cn / gstatic.cn are the .cn mirrors of the
/// admitted googleapis.com / gstatic.com families (fonts,
/// services, oauth2, www live under googleapis.cn; www, fonts,
/// ssl, csi, connectivitycheck under gstatic.cn, DNS-checked
/// 2026-12-25); idmsa.apple.com.cn is Apple ID authentication
/// (the .cn twin of exact-whitelisted idmsa.apple.com);
/// smoot.apple.com.cn and smoot.apple.cn are the Siri/search
/// api.smoot endpoints. NOT exempted: apple.com.cn / apple.cn
/// as a whole (mainland store, developer, find and Private
/// Relay gateway bodies, some on mainland addresses),
/// icloud.com.cn and apple-dns.cn (mainland iCloud operated
/// in China, resolving to mainland addresses -- kept blocked),
/// google.cn (mainland service body), ggpht.cn (user content),
/// doubleclick.cn (ads).
pub const EXEMPT_SUFFIXES: &[&str] = &[
    "googleapis.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
    "pki.goog",
    "recaptcha.net",
    "mzstatic.com",
    "cdn-apple.com",
    "aaplimg.com",
    "apple-mapkit.com",
    "itunes.apple.com",
    "download.prss.microsoft.com",
    "downloads.prss.microsoft.com",
    "dl.playstation.net",
    "update.playstation.net",
    "globalsign.net",
    "globalsigncdn.com",
    "alphassl.com",
    "dl.delivery.mp.microsoft.com",
    "windowsupdate.com",
    "cdn.office.net",
    "globalsign.com",
    "crashlytics.com",
    "steampipe.steamcontent.com",
    "googleapis.cn",
    "gstatic.cn",
    "idmsa.apple.com.cn",
    "smoot.apple.com.cn",
    "smoot.apple.cn",
];

/// Suffix exemptions under policy: tier=off exempts nothing on
/// any core; essential/full both carry the shared table (the
/// table is infrastructure families, not suggested extras).
pub fn effective_exempt_suffixes(policy: &Value) -> &'static [&'static str] {
    if schema::whitelist_tier(policy) == "off" {
        &[]
    } else {
        EXEMPT_SUFFIXES
    }
}

/// True when `host` is `suffix` itself or a subdomain of it
/// (dot-boundary: evilgoogleapis.com is not under googleapis.com,
/// googleapis.com.evil.example is not either).
fn under_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

// --------------------------------------------------------------- Xray

fn xray_segment() -> Vec<Value> {
    vec![
        json!({"type":"field","ip":XRAY_PRIVATE_CIDRS,"outboundTag":"block"}),
        json!({"type":"field","domain":["geosite:cn"],"outboundTag":"block"}),
        json!({"type":"field","ip":["geoip:cn"],"outboundTag":"block"}),
        json!({"type":"field","domain":["domain:hk","domain:tw","domain:mo"],"outboundTag":"block"}),
        json!({"type":"field","ip":["geoip:hk","geoip:tw","geoip:mo"],"outboundTag":"block"}),
    ]
}

/// Managed Xray segment shapes of every vintage (current +
/// pre-v206 private list), for strip/re-inject recognition.
fn is_xray_segment_rule(r: &Value) -> bool {
    xray_segment().contains(r)
        || *r == json!({"type":"field","ip":PRIVATE_CIDRS,"outboundTag":"block"})
        || *r == json!({"type":"field","ip":PRIVATE_CIDRS_LEGACY,"outboundTag":"block"})
        || *r == json!({"type":"field","ip":PRIVATE_CIDRS_LEGACY2,"outboundTag":"block"})
}

fn is_xray_wl_rule(r: &Value, universe: &BTreeSet<&str>) -> bool {
    if r.get("type").and_then(|v| v.as_str()) != Some("field")
        || r.get("outboundTag").and_then(|v| v.as_str()) != Some("direct")
    {
        return false;
    }
    let Some(obj) = r.as_object() else {
        return false;
    };
    let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
    keys.sort();
    if keys != ["domain", "outboundTag", "type"] {
        return false;
    }
    let Some(domains) = r.get("domain").and_then(|v| v.as_array()) else {
        return false;
    };
    // Exact full:<universe> and/or suffix domain:<shared table>,
    // mixed in one rule or either alone: a hand-written fleet
    // domain: exemption rule over the table is managed shape and
    // is replaced wholesale, never left behind the block segment
    // silently dead. domain: outside the table stays foreign.
    !domains.is_empty()
        && domains.iter().all(|d| {
            let Some(s) = d.as_str() else { return false };
            if let Some(d) = s.strip_prefix("full:") {
                universe.contains(d)
            } else if let Some(d) = s.strip_prefix("domain:") {
                EXEMPT_SUFFIXES.contains(&d)
            } else {
                false
            }
        })
}

fn is_xray_head(r: &Value) -> bool {
    *r == xray_local_dns_rule()
        || *r == json!({"type":"field","ip":["127.0.0.0/8","::1/128"],"outboundTag":"block"})
        || *r == json!({"type":"field","ip":XRAY_PRIVATE_CIDRS,"outboundTag":"block"})
        || *r == json!({"type":"field","ip":PRIVATE_CIDRS,"outboundTag":"block"})
        || *r == json!({"type":"field","inboundTag":["api"],"outboundTag":"api"})
}
fn is_xray_bittorrent_head(r: &Value) -> bool {
    *r == json!({"type":"field","protocol":["bittorrent"],"outboundTag":"block"})
        || *r == json!({"type":"field","domain":["geosite:category-ads-all"],"outboundTag":"block"})
}

/// B-C02: a present-but-wrong-typed container is foreign/corrupt
/// config, never an empty set to silently overwrite.
fn shape_gate(cfg: &Value, path: &[&str], want_array: bool, what: &str) -> io::Result<()> {
    let mut cur = cfg;
    for k in path {
        match cur.get(k) {
            Some(v) => cur = v,
            None => return Ok(()),
        }
    }
    let ok = if want_array {
        cur.is_array()
    } else {
        cur.is_object()
    };
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what} present but wrong type; refusing to overwrite foreign config"
        )))
    }
}

/// Inject (on=true) or strip (on=false) the CN segment in an Xray
/// config value. Pure function; caller persists.
/// Patch the managed direct freedom outbound: UseIPv4v6 plus
/// the stub finalRules allow (foreign keys/rules preserved).
fn patch_direct_outbound(cfg: &mut Value, dialect: XrayDialect) -> io::Result<()> {
    // Existing direct freedom: IPv4-preferred dual-stack egress
    // (UseIPv4v6, v211; mirrors Hy2 mode 46) + stub allow, in
    // the installed core's dialect (v227). Only the managed
    // direct tag is patched; foreign keys/rules survive --
    // rules written in the OTHER dialect are migrated into
    // this one (a new core ignores finalRules once firewall
    // is non-empty; an old core ignores firewall entirely),
    // so a half-migrated hand edit never silently loses or
    // leaks a rule.
    let (keep, drop) = match dialect {
        XrayDialect::Legacy => ("finalRules", "firewall"),
        XrayDialect::Firewall => ("firewall", "finalRules"),
    };
    if let Some(outs) = cfg.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
        for o in outs.iter_mut() {
            if o.get("tag").and_then(|v| v.as_str()) == Some("direct")
                && o.get("protocol").and_then(|v| v.as_str()) == Some("freedom")
            {
                // R2-2: settings present but not an object used
                // to panic on index-assign (rc101, policy already
                // persisted, rollback bypassed). Refuse cleanly.
                match o.get("settings") {
                    None => {
                        o["settings"] = json!({});
                    }
                    Some(v) if v.is_object() => {}
                    Some(_) => {
                        return Err(invalid(
                        "xray direct outbound settings is not an object; refusing cn-block inject",
                    ));
                    }
                }
                let mut rules: Vec<Value> = Vec::new();
                for key in [keep, drop] {
                    match o["settings"].get(key) {
                        None => {}
                        Some(Value::Array(rs)) => {
                            for r in rs {
                                if !rules.contains(r) {
                                    rules.push(r.clone());
                                }
                            }
                        }
                        Some(_) => {
                            return Err(invalid(format!(
                                "xray direct outbound settings.{key} is not an array; refusing cn-block inject"
                            )));
                        }
                    }
                }
                if !rules.contains(&xray_local_dns_final_rule()) {
                    rules.insert(0, xray_local_dns_final_rule());
                }
                o["settings"][keep] = json!(rules);
                if let Some(obj) = o["settings"].as_object_mut() {
                    obj.remove(drop);
                }
                match dialect {
                    XrayDialect::Legacy => {
                        o["settings"]["domainStrategy"] = json!("UseIPv4v6");
                    }
                    XrayDialect::Firewall => {
                        if let Some(obj) = o["settings"].as_object_mut() {
                            if obj.get("domainStrategy") == Some(&json!("UseIPv4v6")) {
                                obj.remove("domainStrategy");
                            }
                        }
                        match o.get("streamSettings") {
                            None => {
                                o["streamSettings"] =
                                    json!({"sockopt":{"domainStrategy":"UseIPv4v6"}});
                            }
                            Some(v) if v.is_object() => match o["streamSettings"].get("sockopt") {
                                None => {
                                    o["streamSettings"]["sockopt"] =
                                        json!({"domainStrategy":"UseIPv4v6"});
                                }
                                Some(sv) if sv.is_object() => {
                                    o["streamSettings"]["sockopt"]["domainStrategy"] =
                                        json!("UseIPv4v6");
                                }
                                Some(_) => {
                                    return Err(invalid(
                                            "xray direct outbound streamSettings.sockopt is not an object; refusing cn-block inject",
                                        ));
                                }
                            },
                            Some(_) => {
                                return Err(invalid(
                                    "xray direct outbound streamSettings is not an object; refusing cn-block inject",
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Ensure the managed block outbound exists AND matches the
/// installed core's dialect. A valid other-dialect block
/// (blackhole on a new core, freedom+firewall on an old one)
/// is converted in place -- the tag is managed and the intent
/// (drop) is unambiguous. A freedom "block" with no
/// unconditional firewall block rule forwards blocked traffic:
/// refuse, never keep (shard-29 #9, extended v227).
fn ensure_block_outbound(cfg: &mut Value, dialect: XrayDialect, create: bool) -> io::Result<()> {
    let mut outs = cfg
        .get("outbounds")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let hits: Vec<usize> = outs
        .iter()
        .enumerate()
        .filter(|(_, o)| o.get("tag").and_then(|v| v.as_str()) == Some("block"))
        .map(|(i, _)| i)
        .collect();
    if hits.len() > 1 {
        return Err(invalid(
            "duplicate outbound tag \"block\"; refusing cn-block inject",
        ));
    }
    match hits.first() {
        Some(&i) => {
            if !is_valid_block_outbound(&outs[i]) {
                return Err(invalid(
                    "outbound tag \"block\" exists but does not drop traffic                      (not blackhole, no unconditional firewall block rule); refusing to inject",
                ));
            }
            outs[i] = xray_block_outbound(dialect);
            cfg["outbounds"] = json!(outs);
        }
        None if create => {
            outs.push(xray_block_outbound(dialect));
            cfg["outbounds"] = json!(outs);
        }
        None => {}
    }
    Ok(())
}

#[cfg(test)]
pub fn inject_xray(cfg: &mut Value, on: bool, policy: &Value) -> io::Result<()> {
    // Unknown installed version: Legacy (safe on every core).
    inject_xray_dialect(cfg, on, policy, XrayDialect::Legacy)
}

pub fn inject_xray_dialect(
    cfg: &mut Value,
    on: bool,
    policy: &Value,
    dialect: XrayDialect,
) -> io::Result<()> {
    if !cfg.is_object() {
        return Err(invalid("xray config must be an object"));
    }
    let seg = xray_segment();
    let universe = whitelist_universe();
    shape_gate(cfg, &["routing"], false, "xray routing")?;
    shape_gate(cfg, &["routing", "rules"], true, "xray routing.rules")?;
    shape_gate(cfg, &["outbounds"], true, "xray outbounds")?;
    if cfg.get("routing").is_none() {
        cfg["routing"] = json!({"domainStrategy":"IPOnDemand","rules":[]});
    }
    let rules = cfg
        .pointer("/routing/rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let had_seg = rules.iter().any(is_xray_segment_rule);
    let had_dns = rules.iter().any(|r| *r == xray_local_dns_rule());
    let rest: Vec<Value> = rules
        .into_iter()
        .filter(|r| {
            !is_xray_segment_rule(r)
                && !is_xray_wl_rule(r, &universe)
                && *r != xray_local_dns_rule()
        })
        .collect();
    if !on {
        let mut rest = rest;
        if !schema::policy_bool(policy, "block_ads", false) {
            rest.retain(|r| {
                *r != json!({"type":"field","domain":["geosite:category-ads-all"],"outboundTag":"block"})
            });
        }
        // Private-space depth (v211): stripping cn-block leaves
        // the full private reject behind, after the head rules.
        if had_seg && !rest.iter().any(|r| *r == seg[0]) {
            let at = rest
                .iter()
                .position(|r| !is_xray_head(r))
                .unwrap_or(rest.len());
            rest.insert(at, seg[0].clone());
        }
        // v213: stub-resolver exception rides with the private
        // reject (re-added when the segment was present, kept
        // when the generator head already carried it).
        if had_seg || had_dns {
            if let Some(at) = rest.iter().position(|r| *r == seg[0]) {
                rest.insert(at, xray_local_dns_rule());
            } else if had_dns {
                let at = rest
                    .iter()
                    .position(|r| !is_xray_head(r))
                    .unwrap_or(rest.len());
                rest.insert(at, xray_local_dns_rule());
            }
        }
        cfg["routing"]["rules"] = json!(rest);
        // Inject forced IPOnDemand; strip restores the Xray
        // default so disabling cn-block does not leave the
        // strategy behind (ds127) -- but only when the CN
        // segment was actually present. A fresh deploy's base
        // config carries IPOnDemand for the loopback ip guard
        // (core.rs) with cn-block never on; stripping that
        // would silently weaken the guard.
        // H-03: never downgrade while a loopback ip head rule
        // survives the strip: under AsIs a domain is not resolved
        // for routing, so domain->loopback bypasses the ip rule
        // and freedom connects to loopback (SSRF).
        let loopback_head = rest.iter().any(|r| {
            r.get("ip").and_then(|v| v.as_array()).is_some_and(|ips| {
                ips.iter()
                    .any(|ip| matches!(ip.as_str(), Some("127.0.0.0/8") | Some("::1/128")))
            })
        });
        if had_seg && !loopback_head && cfg["routing"]["domainStrategy"] == json!("IPOnDemand") {
            cfg["routing"]["domainStrategy"] = json!("AsIs");
        }
        // v230 C2: also convert a direct outbound that carries
        // either dialect's keys (core downgrade/upgrade with
        // cn-block off): an old core silently ignores `firewall`,
        // a new core ignores `finalRules` once firewall exists.
        let direct_carries_dialect =
            cfg.get("outbounds")
                .and_then(|v| v.as_array())
                .is_some_and(|outs| {
                    outs.iter().any(|o| {
                        o.get("tag").and_then(|v| v.as_str()) == Some("direct")
                            && (o.pointer("/settings/firewall").is_some()
                                || o.pointer("/settings/finalRules").is_some())
                    })
                });
        if had_seg || had_dns || direct_carries_dialect {
            patch_direct_outbound(cfg, dialect)?;
        }
        ensure_block_outbound(cfg, dialect, false)?;
        return Ok(());
    }
    let wl = effective_whitelist(policy);
    let hktwmo = schema::policy_bool(policy, "block_hktwmo", false);
    // Ads mis-kill (v211): category-ads-all contains exempt
    // families (crashlytics.com); the ads head must sit AFTER
    // the whitelist rule, never before it.
    let ads_rule =
        json!({"type":"field","domain":["geosite:category-ads-all"],"outboundTag":"block"});
    let _had_ads = rest.contains(&ads_rule);
    let rest: Vec<Value> = rest.into_iter().filter(|r| *r != ads_rule).collect();
    let priv_at = rest
        .iter()
        .position(|r| !is_xray_head(r))
        .unwrap_or(rest.len());
    let head_len = rest[priv_at..]
        .iter()
        .position(|r| !is_xray_bittorrent_head(r))
        .unwrap_or(rest.len() - priv_at);
    let mut out: Vec<Value> = rest[..priv_at].to_vec();
    // v213: 127.0.0.53:53 direct before the private reject.
    // (rest[..priv_at] may hold a generator private head rule;
    // the dns rule must precede it, so insert before the
    // first private-shaped head, else append.)
    let dns_at = out
        .iter()
        .position(|r| {
            *r == seg[0]
                || *r
                    == json!({"type":"field","ip":["127.0.0.0/8","::1/128"],"outboundTag":"block"})
        })
        .unwrap_or(out.len());
    out.insert(dns_at, xray_local_dns_rule());
    if !out.contains(&seg[0]) {
        out.push(seg[0].clone());
    }
    out.extend(rest[priv_at..priv_at + head_len].iter().cloned());
    if !wl.is_empty() {
        // Private rule above, exemptions here, geosite:cn next:
        // exact full: plus the shared suffix table as domain:.
        let mut domains: Vec<String> = wl.iter().map(|d| format!("full:{d}")).collect();
        domains.extend(
            effective_exempt_suffixes(policy)
                .iter()
                .map(|s| format!("domain:{s}")),
        );
        out.push(json!({"type":"field",
            "domain": domains,
            "outboundTag":"direct"}));
    }
    // v229 B7: ads block is opt-in (policy block_ads, default
    // off, parity with the other cores); legacy had_ads alone
    // no longer keeps 218k ads rules silently in force.
    if schema::policy_bool(policy, "block_ads", false) {
        out.push(ads_rule);
    }
    out.push(seg[1].clone());
    out.push(seg[2].clone());
    if hktwmo {
        out.push(seg[3].clone());
        out.push(seg[4].clone());
    }
    out.extend(rest[priv_at + head_len..].iter().cloned());
    cfg["routing"]["rules"] = json!(out);
    cfg["routing"]["domainStrategy"] = json!("IPOnDemand");
    ensure_outbound(cfg, "direct", xray_direct_outbound(dialect), true)?;
    patch_direct_outbound(cfg, dialect)?;
    ensure_block_outbound(cfg, dialect, true)?;
    Ok(())
}

fn ensure_outbound(cfg: &mut Value, tag: &str, entry: Value, front: bool) -> io::Result<()> {
    let mut outs = cfg
        .get("outbounds")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if outs
        .iter()
        .filter(|o| o.get("tag").and_then(|v| v.as_str()) == Some(tag))
        .count()
        > 1
    {
        return Err(invalid(format!(
            "duplicate outbound tag {tag:?}; refusing cn-block inject"
        )));
    }
    if let Some(existing) = outs
        .iter()
        .find(|o| o.get("tag").and_then(|v| v.as_str()) == Some(tag))
    {
        // Shard-29 #9: a same-tag outbound of the wrong kind would
        // silently receive the block/whitelist traffic (e.g. a
        // freedom "block" forwards CN/private instead of dropping
        // it). Refuse rather than guess which one the operator
        // meant.
        for key in ["protocol", "type"] {
            if let Some(want) = entry.get(key).and_then(|v| v.as_str()) {
                let got = existing.get(key).and_then(|v| v.as_str());
                if got != Some(want) {
                    return Err(invalid(format!(
                        "outbound tag {tag:?} already exists with {key} {got:?}, \
                         cn-block requires {want:?}; refusing to inject"
                    )));
                }
            }
        }
        return Ok(());
    }
    if front {
        outs.insert(0, entry);
    } else {
        outs.push(entry);
    }
    cfg["outbounds"] = json!(outs);
    Ok(())
}

// ----------------------------------------------------------- sing-box

fn sb_segment() -> Vec<Value> {
    vec![
        json!({"ip_cidr":SB_PRIVATE_CIDRS,"action":"reject"}),
        json!({"rule_set":["abox-cn"],"action":"reject"}),
        json!({"rule_set":["abox-hktwmo"],"action":"reject"}),
    ]
}

/// Managed sing-box segment shapes of every vintage (current
/// private list, pre-v206 list, pre-shard-29 no-loopback list).
fn is_sb_segment_rule(r: &Value) -> bool {
    sb_segment().contains(r)
        || *r == json!({"ip_cidr":PRIVATE_CIDRS_LEGACY,"action":"reject"})
        || *r == json!({"ip_cidr":PRIVATE_CIDRS_LEGACY2,"action":"reject"})
        || *r == json!({"ip_cidr":SB_PRIVATE_CIDRS_LEGACY,"action":"reject"})
}

fn is_sb_wl_rule(r: &Value, universe: &BTreeSet<&str>) -> bool {
    if r.get("outbound").and_then(|v| v.as_str()) != Some("direct") {
        return false;
    }
    let Some(obj) = r.as_object() else {
        return false;
    };
    // {domain?, domain_suffix?, outbound} with at least one of
    // the two match lists present and non-empty; exact entries
    // from the universe, suffix entries from the shared table.
    // A hand-written domain_suffix exemption over the table is
    // managed shape, replaced wholesale instead of left dead
    // behind abox-cn.
    if !obj
        .keys()
        .all(|k| matches!(k.as_str(), "domain" | "domain_suffix" | "outbound"))
    {
        return false;
    }
    let check = |key: &str, ok: &dyn Fn(&str) -> bool| -> Option<bool> {
        match r.get(key) {
            None => Some(false),
            Some(v) => {
                let a = v.as_array()?;
                if a.is_empty() || !a.iter().all(|d| d.as_str().map(ok).unwrap_or(false)) {
                    return None;
                }
                Some(true)
            }
        }
    };
    let has_domain = check("domain", &|s| universe.contains(s));
    let has_suffix = check("domain_suffix", &|s| EXEMPT_SUFFIXES.contains(&s));
    matches!((has_domain, has_suffix), (Some(a), Some(b)) if a || b)
}

/// v230 C4: the managed head trio (tcp sniff, QUIC sniff,
/// resolve) must all be present before the private/cn segment:
/// without tcp sniff an IP-form TCP destination gets no SNI
/// domain judgement, and without resolve a domain-form
/// destination never matches the ip_cidr private/cn rules.
/// Skeleton/foreign configs lacking them are completed here;
/// generated configs already carry all three (no-op).
fn sb_ensure_heads(rules: &mut Vec<Value>, seg0: &Value) {
    let tcp = json!({"network":["tcp"],"action":"sniff"});
    let quic = json!({"network":["udp"],"port":[443],"action":"sniff","sniffer":["quic"]});
    let resolve = json!({"action":"resolve"});
    if !rules.contains(&tcp) {
        rules.insert(0, tcp.clone());
    }
    if !rules.contains(&quic) {
        let at = rules
            .iter()
            .position(|r| *r == tcp)
            .map(|i| i + 1)
            .unwrap_or(0);
        rules.insert(at, quic.clone());
    }
    if !rules.contains(&resolve) {
        let at = rules
            .iter()
            .position(|r| {
                *r == *seg0
                    || *r == sb_local_dns_rule()
                    || *r == json!({"ip_cidr":["127.0.0.0/8","::1/128"],"action":"reject"})
            })
            .unwrap_or(rules.len());
        rules.insert(at, resolve);
    }
}

pub fn inject_singbox(
    cfg: &mut Value,
    on: bool,
    policy: &Value,
    cn_dir_logical: &str,
) -> io::Result<()> {
    if !cfg.is_object() {
        return Err(invalid("sing-box config must be an object"));
    }
    let seg = sb_segment();
    let universe = whitelist_universe();
    shape_gate(cfg, &["route"], false, "sing-box route")?;
    shape_gate(cfg, &["route", "rules"], true, "sing-box route.rules")?;
    shape_gate(cfg, &["route", "rule_set"], true, "sing-box route.rule_set")?;
    shape_gate(cfg, &["outbounds"], true, "sing-box outbounds")?;
    if cfg.get("route").is_none() {
        cfg["route"] = json!({});
    }
    let rules = cfg
        .pointer("/route/rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let had_dns = rules.iter().any(|r| *r == sb_local_dns_rule());
    let rest: Vec<Value> = rules
        .into_iter()
        .filter(|r| {
            !is_sb_segment_rule(r) && !is_sb_wl_rule(r, &universe) && *r != sb_local_dns_rule()
        })
        .collect();
    let rs_rest: Vec<Value> = cfg
        .pointer("/route/rule_set")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter(|r| {
                    !matches!(
                        r.get("tag").and_then(|v| v.as_str()),
                        Some("abox-cn" | "abox-hktwmo")
                    )
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if !on {
        // Private-space depth (v211): strip leaves the full
        // private reject after the head rules.
        let mut rest = rest;
        let had_seg = cfg
            .pointer("/route/rules")
            .and_then(|v| v.as_array())
            .is_some_and(|rs| rs.iter().any(is_sb_segment_rule));
        if had_seg && !rest.iter().any(|r| *r == seg[0]) {
            let is_head = |r: &Value| {
                *r == json!({"network":["tcp"],"action":"sniff"})
                    || *r
                        == json!({"network":["udp"],"port":[443],"action":"sniff","sniffer":["quic"]})
                    || *r == json!({"action":"resolve"})
                    || *r == json!({"ip_cidr":["127.0.0.0/8","::1/128"],"action":"reject"})
                    || *r == seg[0]
            };
            let at = rest.iter().position(|r| !is_head(r)).unwrap_or(rest.len());
            rest.insert(at, seg[0].clone());
        }
        if had_seg || had_dns {
            sb_ensure_heads(&mut rest, &seg[0]);
        }
        // v213: stub-resolver exception rides with the private
        // reject, after sniff/resolve heads.
        if had_seg || had_dns {
            if let Some(at) = rest.iter().position(|r| *r == seg[0]) {
                rest.insert(at, sb_local_dns_rule());
            }
        }
        cfg["route"]["rules"] = json!(rest);
        if rs_rest.is_empty() {
            if let Some(route) = cfg["route"].as_object_mut() {
                route.remove("rule_set");
            }
        } else {
            cfg["route"]["rule_set"] = json!(rs_rest);
        }
        return Ok(());
    }
    let wl = effective_whitelist(policy);
    let hktwmo = schema::policy_bool(policy, "block_hktwmo", false);
    let is_head = |r: &Value| {
        *r == json!({"network":["tcp"],"action":"sniff"})
            || *r == json!({"network":["udp"],"port":[443],"action":"sniff","sniffer":["quic"]})
            || *r == json!({"action":"resolve"})
            || *r == json!({"ip_cidr":["127.0.0.0/8","::1/128"],"action":"reject"})
            || *r == json!({"ip_cidr":SB_PRIVATE_CIDRS,"action":"reject"})
    };
    let priv_at = rest.iter().position(|r| !is_head(r)).unwrap_or(rest.len());
    let head_len = rest[priv_at..]
        .iter()
        .position(|r| *r != json!({"protocol":"bittorrent","action":"reject"}))
        .unwrap_or(rest.len() - priv_at);
    let mut out: Vec<Value> = rest[..priv_at].to_vec();
    // v229 B5 + v230 C4: full head trio (tcp sniff, QUIC sniff,
    // resolve) before the segment.
    sb_ensure_heads(&mut out, &seg[0]);
    // v213: 127.0.0.53:53 direct before the private reject
    // (after sniff/resolve heads).
    let dns_at = out
        .iter()
        .position(|r| {
            *r == seg[0] || *r == json!({"ip_cidr":["127.0.0.0/8","::1/128"],"action":"reject"})
        })
        .unwrap_or(out.len());
    out.insert(dns_at, sb_local_dns_rule());
    if !out.contains(&seg[0]) {
        out.push(seg[0].clone());
    }
    out.extend(rest[priv_at..priv_at + head_len].iter().cloned());
    if !wl.is_empty() {
        // Private rule above, exemptions here, abox-cn next:
        // exact domain plus the shared table as domain_suffix.
        out.push(json!({"domain": wl,
            "domain_suffix": effective_exempt_suffixes(policy),
            "outbound": "direct"}));
    }
    out.push(seg[1].clone());
    if hktwmo {
        out.push(seg[2].clone());
    }
    out.extend(rest[priv_at + head_len..].iter().cloned());
    cfg["route"]["rules"] = json!(out);
    let mut rs = rs_rest;
    rs.push(json!({"type":"local","tag":"abox-cn","format":"source",
                   "path": format!("{cn_dir_logical}/abox-cn.json")}));
    if hktwmo {
        rs.push(json!({"type":"local","tag":"abox-hktwmo","format":"source",
                       "path": format!("{cn_dir_logical}/abox-hktwmo.json")}));
    }
    cfg["route"]["rule_set"] = json!(rs);
    ensure_outbound(cfg, "direct", json!({"type":"direct","tag":"direct"}), true)?;
    Ok(())
}

// ------------------------------------------------------------ Hysteria

const HY2_ACL_BEGIN: &str = "# A-Box cn-block begin (managed)\n";
/// H-04 base loopback ACL (literal twin of
/// core::HY2_BASE_ACL_YAML -- cnblock is mounted standalone by
/// some test crates without core, so no crate::core reference;
/// unit tests on both sides pin the exact bytes).
pub const HY2_BASE_ACL_BEGIN: &str = "# A-Box base ACL begin (managed)\n";
pub const HY2_BASE_ACL_END: &str = "# A-Box base ACL end\n";
/// Base ACL (cn-block off): the FULL private set, not loopback
/// only -- private-space rejection is depth that must not depend
/// on the cn toggle (v211).
pub fn hy2_base_acl_yaml() -> String {
    let mut out = String::from(
        "# A-Box base ACL begin (managed)\nacl:\n  inline:\n    - direct(127.0.0.53)\n",
    );
    for cidr in PRIVATE_CIDRS {
        out.push_str(&format!("    - reject({cidr})\n"));
    }
    out.push_str("    - direct(all)\n# A-Box base ACL end\n");
    out
}
/// Managed direct outbound, IPv4-preferred dual-stack (mode 46:
/// IPv4 when available, else IPv6) -- mirrors Xray freedom
/// UseIPv4v6 so family choice is consistent across cores (v211).
pub const HY2_OUTBOUNDS_BEGIN: &str = "# A-Box outbounds begin (managed)\n";
pub const HY2_OUTBOUNDS_END: &str = "# A-Box outbounds end\n";
pub const HY2_OUTBOUNDS_YAML: &str = concat!(
    "# A-Box outbounds begin (managed)\n",
    "outbounds:\n",
    "  - name: direct\n",
    "    type: direct\n",
    "    direct:\n",
    "      mode: 46\n",
    "# A-Box outbounds end\n",
);
const HY2_ACL_END: &str = "# A-Box cn-block end\n";
/// Suffix exemptions are the shared EXEMPT_SUFFIXES table,
/// rendered direct(suffix:<s>) -- Hy2 never widens on its own.
///
/// Hysteria2 acl block (yaml fragment) under policy.
pub fn hy2_acl_yaml(policy: &Value) -> String {
    let mut out = String::from(HY2_ACL_BEGIN);
    // Geo databases are pinned to the shared Loyalsoldier pair
    // (N-04): without explicit paths Hysteria auto-downloads its
    // own databases into the working directory (systemd cwd=/,
    // unwritable for abox-hysteria -> ACL load failure, or a
    // divergent dataset when writable).
    out.push_str(
        "acl:\n  geoip: /usr/local/share/xray/geoip.dat\n  \
         geosite: /usr/local/share/xray/geosite.dat\n  inline:\n",
    );
    // v213: stub-resolver exception first (Hy2 ACL has no
    // port match; the stub binds only :53).
    out.push_str("    - direct(127.0.0.53)\n");
    // Private/loopback/link-local reject FIRST (N-04): a Hy2
    // client must never reach loopback, LAN, or cloud metadata
    // (169.254.169.254) through the proxy, whitelist or not.
    for cidr in PRIVATE_CIDRS {
        out.push_str(&format!("    - reject({cidr})\n"));
    }
    // Hy2 legacy ACL address types are bare domain (exact),
    // suffix:, geoip:, geosite:, all -- there is no full: type
    // (that is Xray syntax). direct(full:<domain>) never
    // matched (hysteria v2.14.1 `acl test`, 2026-12-22), so the
    // whole whitelist silently fell through to geosite:cn.
    let wl = effective_whitelist(policy);
    for d in &wl {
        out.push_str(&format!("    - direct({d})\n"));
    }
    for suffix in effective_exempt_suffixes(policy) {
        out.push_str(&format!("    - direct(suffix:{suffix})\n"));
    }
    out.push_str("    - reject(geosite:cn)\n    - reject(geoip:cn)\n");
    if schema::policy_bool(policy, "block_hktwmo", false) {
        out.push_str("    - reject(suffix:hk)\n    - reject(suffix:tw)\n    - reject(suffix:mo)\n");
        out.push_str("    - reject(geoip:hk)\n    - reject(geoip:tw)\n    - reject(geoip:mo)\n");
    }
    out.push_str("    - direct(all)\n");
    out.push_str(HY2_ACL_END);
    out
}

/// Inject/strip the managed acl block in a hysteria config.yaml text.
/// A pre-existing unmanaged `acl:` section is never touched: inject
/// refuses (caller must resolve), strip only removes our block.
// R2-6: only a top-level acl:/outbounds: counts. A nested
// key (masquerade.proxy.acl, foo.outbounds) is not the
// hysteria top-level section; matching it refused cn-block
// on, or silently skipped the mode-46 outbounds. An indented
// acl: with no mapping ancestor (odd shape under a scalar
// key) still counts -- fail closed, never duplicate.
// Flow-mapping forms on a column-0 line still count.
fn has_top_level_key(text: &str, key: &str) -> bool {
    // Ancestor mapping keys (indent) currently open.
    let mut stack: Vec<usize> = Vec::new();
    for line in text.lines() {
        // R5-3: file-head BOM before the first key.
        let line = line.strip_prefix('\u{feff}').unwrap_or(line);
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with([' ', '\t']) && crate::domain::yaml_flow_key_present(line, key) {
            return true;
        }
        let indent = line.len() - trimmed.len();
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let body_indent = indent + (trimmed.len() - body.len());
        let Some((raw_key, value)) = body.split_once(':') else {
            continue;
        };
        let k = raw_key.trim().trim_matches(['"', '\'']);
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            continue;
        }
        while stack.last().is_some_and(|i| *i >= body_indent) {
            stack.pop();
        }
        if k == key && stack.is_empty() {
            return true;
        }
        // Only a key with an empty (or comment-only) value can
        // be a mapping ancestor for deeper keys.
        let v = value.trim();
        if v.is_empty() || v.starts_with('#') {
            stack.push(body_indent);
        }
    }
    false
}

fn has_acl_key(text: &str) -> bool {
    has_top_level_key(text, "acl")
}

fn has_outbounds_key(text: &str) -> bool {
    has_top_level_key(text, "outbounds")
}

/// Append the managed mode-46 direct outbound unless the config
/// already carries a foreign `outbounds:` section (never
/// duplicate the key; foreign egress choice stays the operator's).
fn push_hy2_outbounds(out: &mut String) {
    if has_outbounds_key(out) {
        return;
    }
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out.push_str(HY2_OUTBOUNDS_YAML);
}

pub fn inject_hy2_yaml(text: &str, on: bool, policy: &Value) -> io::Result<String> {
    // R8 whitelist gate: any non-generated YAML feature
    // (anchor/alias/tag/merge/block scalar/flow/explicit ?/
    // multi-line scalar/lone CR/...) refuses by name in both
    // directions before any strip/append: rewriting it
    // line-wise orphans tails, duplicates acl/outbounds, or
    // silently overrides foreign sections via merge.
    if let Some(shape) = crate::domain::yaml_hy2_whitelist_shape(text) {
        return Err(invalid(format!(
            "hysteria config has a non-generated YAML shape ({shape}); refusing to rewrite acl/outbounds"
        )));
    }
    let stripped = strip_hy2_block(text);
    // R6-3: any non-generated spelling of a top-level acl /
    // outbounds key that strip did not remove (explicit,
    // escaped/quoted, flow, BOM, spaced, indented-orphan,
    // anchored/tagged) refuses by name in both directions:
    // appending would duplicate the key, and silently leaving
    // it while claiming cn-block state changed would lie.
    // Plain exact foreign acl/outbounds keep their existing
    // handling below; clearly nested keys are not top-level.
    for key in ["acl", "outbounds"] {
        if let Some(shape) = crate::domain::yaml_suspicious_top_key(&stripped, key, true) {
            return Err(invalid(format!(
                "hysteria config has a suspicious {shape}; refusing to append a duplicate {key} key"
            )));
        }
    }
    if !on {
        // H-04: strip leaves the base loopback ACL, never a bare
        // config. A foreign unmanaged acl: is left exactly as
        // found (appending ours would duplicate the acl: key).
        if has_acl_key(&stripped) {
            return Ok(stripped);
        }
        let mut out = stripped;
        if !out.ends_with('\n') && !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&hy2_base_acl_yaml());
        push_hy2_outbounds(&mut out);
        return Ok(out);
    }
    if has_acl_key(&stripped) {
        // Name the foreign entries: a hand-written block that is
        // one suffix outside the shared table must be diagnosable
        // from the error, not a bare refusal.
        let universe = whitelist_universe();
        let foreign: Vec<&str> = stripped
            .lines()
            .filter_map(|l| l.trim().strip_prefix("- "))
            .map(|e| e.trim())
            .filter(|e| !hy2_entry_managed(e, &universe))
            .take(8)
            .collect();
        return Err(invalid(format!(
            "hysteria config has unmanaged acl: section; refusing to inject cn-block; \
             unrecognised entries: {}",
            if foreign.is_empty() {
                "(none; block lacks the cn reject shape)".to_string()
            } else {
                foreign.join(", ")
            }
        )));
    }
    let mut out = stripped;
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&hy2_acl_yaml(policy));
    push_hy2_outbounds(&mut out);
    Ok(out)
}

/// Is this top-level `acl:` block one of ours (any marker vintage)?
/// Bash wrote `acl: file: /etc/hysteria/abox-cn.acl`; older Rust
/// wrote an unmarked inline block; a truncated managed block may
/// have lost its end marker. All must strip cleanly or sync would
/// duplicate the `acl:` key / refuse forever. A genuinely unmanaged
/// acl (entries outside the cn-block shape) is left alone so the
/// caller can refuse.
/// One acl entry in managed cn-block shape, every vintage:
/// private reject (any subset of the current set -- the set only
/// grew, so old blocks stay recognised), cn/hktwmo rejects,
/// direct(all), and whitelist directs: pre-route-B
/// direct(full:<domain>) (never matched, but ours to
/// upgrade/strip; the fleet's 198-full: blocks), bare exact
/// direct(<domain>), and direct(suffix:<shared table>) (the
/// fleet's hand-written 15-suffix blocks are a subset of the
/// table). Anything else is foreign and stays unmanaged.
fn hy2_entry_managed(entry: &str, universe: &BTreeSet<&str>) -> bool {
    if entry == "direct(all)"
        || entry == "direct(127.0.0.53)"
        || PRIVATE_CIDRS
            .iter()
            .any(|c| entry == format!("reject({c})"))
        || matches!(
            entry,
            "reject(geosite:cn)"
                | "reject(geoip:cn)"
                | "reject(geoip:hk)"
                | "reject(geoip:tw)"
                | "reject(geoip:mo)"
                | "reject(suffix:hk)"
                | "reject(suffix:tw)"
                | "reject(suffix:mo)"
        )
    {
        return true;
    }
    if let Some(d) = entry
        .strip_prefix("direct(")
        .and_then(|x| x.strip_suffix(')'))
    {
        if let Some(suffix) = d.strip_prefix("suffix:") {
            return EXEMPT_SUFFIXES.contains(&suffix);
        }
        let bare = d.strip_prefix("full:").unwrap_or(d);
        return universe.contains(bare);
    }
    false
}

fn acl_block_is_managed(block: &str) -> bool {
    // R6-2 fail-closed ownership: only the exact generated
    // first line counts. Bash file forms are the single exact
    // line `acl: file: /etc/hysteria/abox-cn.acl` or the exact
    // two lines `acl:` + `  file: /etc/hysteria/abox-cn.acl`
    // with nothing else (blank separator lines aside); a file
    // line nested or parallel inside a foreign acl block, a
    // spaced/quoted header, a quoted path, or any extra
    // content line is foreign and must never be stripped.
    // Inline form is the exact head `acl:` plus only
    // generated structure lines (optional geoip/geosite, one
    // inline:, managed entries).
    let all: Vec<&str> = block.lines().collect();
    let Some((&first, rest)) = all.split_first() else {
        return false;
    };
    // R11-3: trailing comments are not content (`acl: # cn`,
    // `acl: file: ... # mine`); judging them foreign left
    // the cn reject active on cn-block off. Values/entries
    // below still must match exactly (R6-2).
    fn strip_comment(l: &str) -> &str {
        match l.find(" #") {
            Some(i) => crate::domain::yaml_trim_end(&l[..i]),
            None => crate::domain::yaml_trim_end(l),
        }
    }
    if strip_comment(first) == "acl: file: /etc/hysteria/abox-cn.acl" {
        return rest.iter().all(|l| {
            crate::domain::yaml_trim(l).is_empty()
                || l.trim_start_matches([' ', '\t']).starts_with('#')
        });
    }
    if strip_comment(first) != "acl:" {
        return false;
    }
    let content: Vec<&str> = rest
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    // R10-2: nested key spelling variants (`File:`,
    // `"inline" :`, `GeoIP:`) are the same fields to Hy2's
    // decoder; exact-spelling ownership judged our own
    // managed block foreign, leaving the cn reject active
    // on cn-block off. Values/entries stay exact (a quoted
    // path or foreign entry is still foreign, R6-2).
    // R12-4: ownership by relative indent level, not exact
    // space counts: indentless sequence entries (same
    // indent as `inline:`), a deeper-indented block, geo
    // lines after the inline entries, and `-  entry`
    // (extra spaces after the dash) are the same managed
    // acl; judging them foreign left cn reject active on
    // off and refused re-inject on on.
    let indent_of = |line: &str| line.len() - line.trim_start_matches([' ', '\t']).len();
    let nested = |line: &str, key: &str| -> Option<String> {
        crate::domain::yaml_nested_value(line, key).map(|v| strip_comment(&v).to_string())
    };
    if content.len() == 1
        && indent_of(content[0]) > 0
        && nested(content[0], "file").as_deref() == Some("/etc/hysteria/abox-cn.acl")
    {
        return true;
    }
    let universe = whitelist_universe();
    let mut saw_cn_reject = false;
    let mut saw_entry = false;
    // R2-5: base ACL shape (private rejects + direct(all), no
    // cn reject) is also ours -- a truncated base block that
    // lost its end marker must strip, not brick cn-block on.
    // A foreign block of exactly this shape is semantically
    // identical to the base block we re-add.
    let mut saw_private_reject = false;
    let mut saw_direct_all = false;
    let mut saw_inline = false;
    let mut saw_geoip = false;
    let mut saw_geosite = false;
    // Indent of the acl child mapping level (geo/inline
    // keys), set by its first key; entries sit at or deeper
    // than it (indentless sequence = equal).
    let mut child_indent: Option<usize> = None;
    // R13-3: the first entry sets the sequence indent;
    // a later entry at a different indent folds into the
    // previous plain scalar in YAML (one foreign entry),
    // so inconsistent entry indent is foreign, not managed.
    let mut seq_indent: Option<usize> = None;
    // R15-4: a child key after entries closes the entry
    // segment; later entries fold into that key's scalar
    // in YAML and are foreign, not managed.
    let mut entries_closed = false;
    for line in rest.iter().copied() {
        // R11-3: blank lines and indented comments inside the
        // block are not foreign content.
        if crate::domain::yaml_trim(line).is_empty()
            || line.trim_start_matches([' ', '\t']).starts_with('#')
        {
            continue;
        }
        let indent = indent_of(line);
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.starts_with("- ") || trimmed.starts_with("-\t") {
            let entry = strip_comment(trimmed[1..].trim_start_matches([' ', '\t']));
            if !saw_inline
                || entries_closed
                || seq_indent.is_some_and(|seq| seq != indent)
                || child_indent.is_none_or(|child| indent < child)
                || entry != crate::domain::yaml_trim(entry)
                || entry.contains(crate::domain::yaml_ws)
            {
                return false;
            }
            seq_indent = Some(indent);
            saw_entry = true;
            if entry.contains(":cn)") && hy2_entry_managed(entry, &universe) {
                saw_cn_reject = true;
            }
            if PRIVATE_CIDRS
                .iter()
                .any(|c| entry == format!("reject({c})"))
            {
                saw_private_reject = true;
            }
            if entry == "direct(all)" {
                saw_direct_all = true;
            }
            if !hy2_entry_managed(entry, &universe) {
                return false;
            }
            continue;
        }
        // Nested mapping key at the child level.
        if saw_entry {
            entries_closed = true;
        }
        if indent == 0 {
            return false;
        }
        match child_indent {
            None => child_indent = Some(indent),
            Some(child) if child != indent => return false,
            _ => {}
        }
        if !saw_geoip && nested(line, "geoip").as_deref() == Some("/usr/local/share/xray/geoip.dat")
        {
            saw_geoip = true;
        } else if !saw_geosite
            && nested(line, "geosite").as_deref() == Some("/usr/local/share/xray/geosite.dat")
        {
            saw_geosite = true;
        } else if !saw_inline
            && nested(line, "inline").is_some_and(|v| v.is_empty() || v.starts_with('#'))
        {
            saw_inline = true;
        } else {
            return false;
        }
    }
    saw_inline && saw_entry && (saw_cn_reject || (saw_private_reject && saw_direct_all))
}

/// Remove every managed acl block (marked, truncated-marked,
/// Bash file-form, or unmarked cn-shaped inline), preserving the
/// rest of the config byte-for-byte.
fn find_line_marker(text: &str, marker: &str) -> Option<usize> {
    if text.starts_with(marker) {
        return Some(0);
    }
    text.find(&format!("\n{marker}")).map(|i| i + 1)
}

fn strip_hy2_block(text: &str) -> String {
    let mut out = text.to_string();
    // H-04: marked base ACL block (core::hysteria_yaml) strips
    // like the cn block; inject re-adds exactly one acl:.
    while let Some(start) = find_line_marker(&out, HY2_OUTBOUNDS_BEGIN) {
        match find_line_marker(&out[start..], HY2_OUTBOUNDS_END) {
            Some(end_rel) => {
                let end = start + end_rel + HY2_OUTBOUNDS_END.len();
                out = format!("{}{}", &out[..start], &out[end..]);
            }
            None => {
                let line_end = out[start..]
                    .find('\n')
                    .map(|i| start + i + 1)
                    .unwrap_or(out.len());
                out = format!("{}{}", &out[..start], &out[line_end..]);
            }
        }
    }
    while let Some(start) = find_line_marker(&out, HY2_BASE_ACL_BEGIN) {
        match find_line_marker(&out[start..], HY2_BASE_ACL_END) {
            Some(end_rel) => {
                let end = start + end_rel + HY2_BASE_ACL_END.len();
                out = format!("{}{}", &out[..start], &out[end..]);
            }
            None => {
                let line_end = out[start..]
                    .find('\n')
                    .map(|i| start + i + 1)
                    .unwrap_or(out.len());
                out = format!("{}{}", &out[..start], &out[line_end..]);
            }
        }
    }
    // Complete marked blocks first.
    while let Some(start) = find_line_marker(&out, HY2_ACL_BEGIN) {
        match find_line_marker(&out[start..], HY2_ACL_END) {
            Some(end_rel) => {
                let end = start + end_rel + HY2_ACL_END.len();
                out = format!("{}{}", &out[..start], &out[end..]);
            }
            None => {
                // Truncated marker: drop the marker line; the acl
                // block below is judged by shape next.
                let line_end = out[start..]
                    .find('\n')
                    .map(|i| start + i + 1)
                    .unwrap_or(out.len());
                out = format!("{}{}", &out[..start], &out[line_end..]);
            }
        }
    }
    // Unmarked managed acl: blocks (Bash file-form / old inline).
    loop {
        let lines: Vec<&str> = out.split_inclusive('\n').collect();
        let mut removed = false;
        let mut i = 0;
        while i < lines.len() {
            // R6-2/R6-3: only the exact generated head `acl:`
            // at column 0 is a strip candidate, and
            // acl_block_is_managed then demands the exact
            // generated first line + structure. Variant heads
            // stay for inject_hy2_yaml's suspicious-key gate.
            if lines[i]
                .strip_prefix("acl:")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '\n', '\r']))
            {
                let mut j = i + 1;
                while j < lines.len()
                    && (lines[j].starts_with([' ', '\t']) || lines[j].trim().is_empty())
                {
                    j += 1;
                }
                let block: String = lines[i..j].concat();
                if acl_block_is_managed(&block) {
                    out = lines[..i].concat() + &lines[j..].concat();
                    removed = true;
                    break;
                }
            }
            i += 1;
        }
        if !removed {
            return out;
        }
    }
}

// ------------------------------------------------- .dat derivation

/// Parsed Loyalsoldier sets for one country code.
#[derive(Debug, Default)]
pub struct GeoSets {
    pub suffix: BTreeSet<String>,
    pub full: BTreeSet<String>,
    pub keyword: BTreeSet<String>,
    pub regex: BTreeSet<String>,
    pub cidrs: BTreeSet<String>,
    /// Entries dropped by audit19 D5 value validation.
    pub dropped: usize,
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        // 10th byte (shift 63) may only contribute bit 63; a larger
        // payload would overflow u64 and wrap to a small value.
        if shift == 63 && (b & 0x7f) > 1 {
            return None;
        }
        result |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

/// Iterate protobuf fields: (field_no, wire_type, payload slice).
/// N-29: strict -- a truncated/corrupt .dat is an error, never a
/// silently smaller blocklist. Shard-29 #10: streaming, not a
/// collected Vec -- a 256MiB .dat of 2-byte empty fields would
/// otherwise amplify into ~4GiB of (u64,u64,&[u8]) tuples before
/// any validation ran.
struct Fields<'a> {
    data: &'a [u8],
    pos: usize,
    done: bool,
}

fn fields(data: &[u8]) -> Fields<'_> {
    Fields {
        data,
        pos: 0,
        done: false,
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = io::Result<(u64, u64, &'a [u8])>;

    fn next(&mut self) -> Option<Self::Item> {
        fn bad() -> io::Error {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "geo .dat: truncated/corrupt protobuf",
            )
        }
        if self.done || self.pos >= self.data.len() {
            return None;
        }
        let step = (|| -> io::Result<(u64, u64, &'a [u8])> {
            let data = self.data;
            let tag = read_varint(data, &mut self.pos).ok_or_else(bad)?;
            let (no, wire) = (tag >> 3, tag & 7);
            if no == 0 {
                return Err(bad());
            }
            let payload = match wire {
                0 => {
                    let start = self.pos;
                    read_varint(data, &mut self.pos).ok_or_else(bad)?;
                    &data[start..self.pos]
                }
                2 => {
                    let len = read_varint(data, &mut self.pos).ok_or_else(bad)?;
                    let len = usize::try_from(len).map_err(|_| bad())?;
                    let end = self.pos.checked_add(len).ok_or_else(bad)?;
                    if end > data.len() {
                        return Err(bad());
                    }
                    let p = &data[self.pos..end];
                    self.pos = end;
                    p
                }
                5 | 1 => {
                    let n = if wire == 5 { 4 } else { 8 };
                    let end = self.pos.checked_add(n).ok_or_else(bad)?;
                    if end > data.len() {
                        return Err(bad());
                    }
                    let p = &data[self.pos..end];
                    self.pos = end;
                    p
                }
                _ => return Err(bad()),
            };
            Ok((no, wire, payload))
        })();
        if step.is_err() {
            self.done = true;
        }
        Some(step)
    }
}

fn varint_value(payload: &[u8]) -> u64 {
    let mut pos = 0;
    read_varint(payload, &mut pos).unwrap_or(0)
}

/// Entry code (field 1) as raw bytes, last one wins (protobuf
/// semantics, same as the old allocating parse). Scanning field
/// headers only: no allocation, so non-target categories in a
/// 200k-entry dat cost a byte scan, not 200k String allocations.
fn entry_code(entry: &[u8]) -> io::Result<&[u8]> {
    let mut code: &[u8] = b"";
    for item in fields(entry) {
        let (fno, fwire, payload) = item?;
        if fno == 1 && fwire == 2 {
            code = payload;
        }
    }
    Ok(code)
}

fn code_matches(entry_code: &[u8], code: &str) -> bool {
    entry_code.eq_ignore_ascii_case(code.as_bytes())
}

/// Parse geosite.dat (GeoSiteList) for `code` (e.g. "CN").
/// Domain types: 0 keyword, 1 regex, 2 suffix(domain), 3 full.
/// Single pass: the entry code is found by header scan first, so
/// non-target categories are structure-validated without decoding
/// a single domain string.
pub fn parse_geosite(data: &[u8], code: &str) -> io::Result<GeoSets> {
    let mut sets = GeoSets::default();
    for item in fields(data) {
        let (no, wire, entry) = item?;
        if no != 1 || wire != 2 {
            continue;
        }
        if !code_matches(entry_code(entry)?, code) {
            // Preserve fail-closed: malformed nested fields in a
            // non-target category still error, just without allocs.
            for item in fields(entry) {
                let (fno, fwire, payload) = item?;
                if fno == 2 && fwire == 2 {
                    for inner in fields(payload) {
                        inner?;
                    }
                }
            }
            continue;
        }
        for item in fields(entry) {
            let (fno, fwire, payload) = item?;
            if fno != 2 || fwire != 2 {
                continue;
            }
            let (mut ty, mut val) = (0u64, String::new());
            for item in fields(payload) {
                let (dno, dwire, dp) = item?;
                match (dno, dwire) {
                    (1, 0) => ty = varint_value(dp),
                    (2, 2) => val = String::from_utf8_lossy(dp).into_owned(),
                    // Domain attribute (@cn etc.) is an optional
                    // filter tag: bare geosite:<cat> matches ALL
                    // entries incl. attributed ones (Xray/Hy2
                    // semantics, v229 B2).
                    _ => {}
                }
            }
            if val.is_empty() {
                continue;
            }
            // Regex values are case-sensitive programs: lowercasing
            // turned \D into \d, silently inverting the rule.
            if ty != 1 {
                val.make_ascii_lowercase();
            }
            // Values land line-wise in the SS ACL / full.txt; an
            // unvalidated newline injected arbitrary ACL lines.
            if ty == u64::MAX {
                sets.dropped += 1;
                continue;
            }
            let ok = match ty {
                1 => {
                    let t = val.trim();
                    !val.chars().any(|c| c.is_control())
                        && !t.starts_with('#')
                        && !(t.len() >= 2 && t.starts_with('[') && t.ends_with(']'))
                }
                0 => !val.chars().any(|c| c.is_control()),
                2 | 3 => crate::domain::valid_domain(&val, crate::domain::STATE_SHAPE),
                _ => false,
            };
            if !ok {
                if ty <= 3 {
                    sets.dropped += 1;
                }
                continue;
            }
            match ty {
                0 => sets.keyword.insert(val),
                1 => sets.regex.insert(val),
                2 => sets.suffix.insert(val),
                3 => sets.full.insert(val),
                _ => false,
            };
        }
    }
    Ok(sets)
}

/// Parse geoip.dat (GeoIPList) for `code`: CIDR strings.
pub fn parse_geoip(data: &[u8], code: &str) -> io::Result<BTreeSet<String>> {
    Ok(parse_geoip_multi(data, &[code])?
        .into_iter()
        .next()
        .unwrap())
}

/// Single-pass multi-code geoip parse: one scan of the dat fills
/// every requested code's set (derived_files needs CN/HK/TW/MO;
/// the old code scanned and allocated the whole file 4 times).
pub fn parse_geoip_multi(data: &[u8], codes: &[&str]) -> io::Result<Vec<BTreeSet<String>>> {
    let mut outs: Vec<BTreeSet<String>> = codes.iter().map(|_| BTreeSet::new()).collect();
    for item in fields(data) {
        let (no, wire, entry) = item?;
        if no != 1 || wire != 2 {
            continue;
        }
        let ec = entry_code(entry)?;
        let targets: Vec<usize> = codes
            .iter()
            .enumerate()
            .filter(|(_, c)| code_matches(ec, c))
            .map(|(i, _)| i)
            .collect();
        if targets.is_empty() {
            for item in fields(entry) {
                let (fno, fwire, payload) = item?;
                if fno == 2 && fwire == 2 {
                    for inner in fields(payload) {
                        inner?;
                    }
                }
            }
            continue;
        }
        for item in fields(entry) {
            let (fno, fwire, payload) = item?;
            if fno != 2 || fwire != 2 {
                continue;
            }
            let (mut ip, mut prefix) = (&[][..], 0u64);
            for item in fields(payload) {
                let (cno, cwire, cp) = item?;
                match (cno, cwire) {
                    (1, 2) => ip = cp,
                    (2, 0) => prefix = varint_value(cp),
                    _ => {}
                }
            }
            if ip.is_empty() || prefix > (ip.len() as u64) * 8 {
                continue;
            }
            // Mask host bits: 1.2.3.4/24 is 1.2.3.0/24.
            let mut masked = [0u8; 16];
            if ip.len() != 4 && ip.len() != 16 {
                continue;
            }
            masked[..ip.len()].copy_from_slice(ip);
            for (i, byte) in masked[..ip.len()].iter_mut().enumerate() {
                let bit = (i as u64) * 8;
                if prefix <= bit {
                    *byte = 0;
                } else if prefix < bit + 8 {
                    *byte &= 0xffu8 << (bit + 8 - prefix);
                }
            }
            let addr = if ip.len() == 4 {
                std::net::IpAddr::from([masked[0], masked[1], masked[2], masked[3]]).to_string()
            } else {
                std::net::IpAddr::from(masked).to_string()
            };
            let cidr = format!("{addr}/{prefix}");
            for &t in &targets {
                outs[t].insert(cidr.clone());
            }
        }
    }
    Ok(outs)
}

fn regex_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if ".+*?()|[]{}^$#&-~\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// shadowsocks-rust ACL text (Bash write_ss_acl shape), no
/// exemptions. Production derivation goes through
/// ss_acl_text_exempt; this stays for shape-only tests.
#[cfg(test)]
pub fn ss_acl_text(
    sets: &GeoSets,
    extra_cidrs: &BTreeSet<String>,
    extra_suffixes: &[&str],
) -> String {
    ss_acl_text_exempt(sets, extra_cidrs, extra_suffixes, &[], &[]).0
}

/// Regex matching one DNS label that is none of `words`
/// (ss-rust's regex has no lookahead, so word exclusion is a
/// trie of diverge-at-position alternatives; the caller
/// anchors the label with `\.` after it, which is what makes
/// the proper-prefix alternatives exact). The empty
/// alternative matches an empty label: a malformed host is
/// blocked, never passed, by the patterns built on this.
fn label_ne_regex(words: &[&str]) -> String {
    fn inner(suffixes: &[String]) -> String {
        if suffixes.is_empty() {
            return "[^.]*".to_string();
        }
        let mut alts: Vec<String> = Vec::new();
        if !suffixes.iter().any(|s| s.is_empty()) {
            alts.push(String::new());
        }
        let mut firsts: std::collections::BTreeMap<char, Vec<String>> =
            std::collections::BTreeMap::new();
        for s in suffixes {
            let mut chars = s.chars();
            if let Some(c) = chars.next() {
                firsts.entry(c).or_default().push(chars.collect());
            }
        }
        if firsts.is_empty() {
            alts.push("[^.]+".to_string());
        } else {
            let class: String = firsts
                .keys()
                .map(|c| {
                    if matches!(c, '-' | ']' | '^' | '\\') {
                        format!("\\{c}")
                    } else {
                        c.to_string()
                    }
                })
                .collect();
            alts.push(format!("[^.{class}][^.]*"));
            for (c, subs) in &firsts {
                let sub = inner(subs);
                if sub.contains('|') {
                    alts.push(format!("{c}(?:{sub})"));
                } else {
                    alts.push(format!("{c}{sub}"));
                }
            }
        }
        alts.join("|")
    }
    let words: Vec<String> = words.iter().map(|s| s.to_string()).collect();
    format!("(?:{})", inner(&words))
}

/// Block patterns for a bare-TLD suffix (`cn`) that contains
/// exempt families: the exact complement of "under an exempt
/// suffix" within the TLD, as regex lines. For every
/// non-terminal node of the exempt label trie, hosts ending
/// at that node whose next label is none of the node's
/// children are blocked, plus the node's own apex; terminal
/// nodes (the exempt suffixes themselves) pass with their
/// whole subtree. Union of the patterns blocks every .cn
/// name except the exempt families -- verified against a
/// pass/block host matrix and real ssserver binaries
/// (1.23.0 and 1.25.0, 2026-12-25).
fn tld_complement_patterns(tld: &str, exempt_under: &[&str]) -> Vec<String> {
    #[derive(Default)]
    struct Node {
        children: std::collections::BTreeMap<String, Node>,
        terminal: bool,
    }
    let mut root = Node::default();
    for e in exempt_under {
        let labels: Vec<&str> = e.split('.').collect();
        // labels last is the TLD itself; insert the rest
        // right-to-left (com, then apple, then idmsa).
        let mut node = &mut root;
        for label in labels[..labels.len() - 1].iter().rev() {
            node = node.children.entry(label.to_string()).or_default();
        }
        node.terminal = true;
    }
    fn walk(node: &Node, path_rev: &[String], out: &mut Vec<String>) {
        if node.terminal {
            return;
        }
        let domain = path_rev.iter().rev().cloned().collect::<Vec<_>>().join(".");
        let escaped = domain.replace('.', "\\.");
        let children: Vec<&str> = node.children.keys().map(|s| s.as_str()).collect();
        out.push(format!(
            "^(.+\\.)?{}\\.{escaped}$",
            label_ne_regex(&children)
        ));
        out.push(format!("^{escaped}$"));
        for (label, child) in &node.children {
            let mut path = path_rev.to_vec();
            path.push(label.clone());
            walk(child, &path, out);
        }
    }
    let mut out = Vec::new();
    walk(&root, &[tld.to_string()], &mut out);
    out
}

/// SS ACL with generation-time subtraction. SS ACL is a flat
/// block list with no domain-before-IP ordering, so exemption
/// is mostly subtraction from the derived block list itself,
/// independently of the other cores' rule ordering.
/// Returns (text, (full_subtracted, suffix_subtracted)).
///
/// Subtraction, evaluated per rule kind:
/// - full |d: dropped when d is whitelist-exact or under a
///   shared exempt suffix.
/// - suffix ||d: dropped when d is at/under an exempt suffix,
///   or d is itself a whitelist-exact name (same-name suffix:
///   ||d would otherwise block the whitelisted host itself and
///   SS has no exact carve-out; dropping it also passes d's
///   subdomains, bounded to that whitelisted host's family).
///   A vendor suffix that merely CONTAINS a whitelist host
///   (||microsoft.com over download.microsoft.com) is kept --
///   dropping it would open the whole parent; that host stays
///   blocked on SS unless an exempt suffix covers it.
/// - bare-TLD suffix (geosite:cn ships `cn` itself) containing
///   exempt families: ||cn would nullify the .cn exemptions
///   and ss-rust checks the block list BEFORE the allow list
///   (verified in source and on ssserver 1.25.0, 2026-12-25:
///   ||cn plus an allow entry still blocks), so ||cn is
///   replaced by the exact complement regexes of
///   tld_complement_patterns, and the exempt families are
///   also emitted as an [outbound_allow_list] BEFORE the
///   block section. On ss-rust >= 1.23.5 the allow entry then
///   also wins over the geoip:cn CIDR stage (domain allow is
///   checked before IP resolution); on the 1.23.0 floor the
///   section is unknown and its entries fall into the default
///   bypass/client list, where domain rules never match a
///   client address -- the complement regexes alone carry the
///   exemption there (both verified on real binaries). The
///   allow-before-block order is load-bearing for that floor:
///   after the block section, 1.23.0 would read the allow
///   entries as block entries and re-block the exempt names.
/// - keyword/regex: kept unconditionally. A keyword matches by
///   substring and a regex by pattern; neither can be carved
///   around an exempt name (ss-rust's regex has no lookahead),
///   and dropping one opens its entire substring/pattern --
///   far wider than the exemption. geosite:cn currently ships
///   no keyword and only mainland-specific regexes, so this
///   costs nothing today; a future keyword/regex matching an
///   exempt name is an SS residual, not a silent widening.
/// - CIDRs (private + geoip:cn): never subtracted. An exempt
///   name resolving to a CN address is still blocked on SS
///   (except .cn exempt names on >= 1.23.5, via the allow
///   list above); that is the stated one-tier-weaker residual.
pub fn ss_acl_text_exempt(
    sets: &GeoSets,
    extra_cidrs: &BTreeSet<String>,
    extra_suffixes: &[&str],
    whitelist: &[String],
    exempt_suffixes: &[&str],
) -> (String, (usize, usize)) {
    let wl: BTreeSet<&str> = whitelist.iter().map(|s| s.as_str()).collect();
    let under_exempt = |d: &str| exempt_suffixes.iter().any(|s| under_suffix(d, s));
    // Bare-TLD suffixes in the derived set that contain exempt
    // families (geosite:cn's `cn` over the .cn exemptions).
    let tld_parents: Vec<&str> = sets
        .suffix
        .iter()
        .map(|s| s.as_str())
        .filter(|d| {
            !d.contains('.')
                && exempt_suffixes
                    .iter()
                    .any(|e| *e != *d && under_suffix(e, d))
        })
        .collect();
    let mut sub_full = 0usize;
    let mut sub_suffix = 0usize;
    let mut out = String::from(
        "# Managed by A-Box: mainland block, derived from Loyalsoldier geoip/geosite.dat\n\
         [accept_all]\n",
    );
    if !tld_parents.is_empty() {
        // Allow BEFORE block: load-bearing on ss-rust 1.23.0,
        // which has no outbound_allow_list section (see the
        // function doc). Only the exempt families under the
        // TLD go here, never the whole exempt table.
        out.push_str("[outbound_allow_list]\n");
        for e in exempt_suffixes {
            if tld_parents.iter().any(|t| under_suffix(e, t)) {
                out.push_str(&format!("||{e}\n"));
            }
        }
    }
    out.push_str("[outbound_block_list]\n");
    for c in PRIVATE_CIDRS {
        // v213: split 127.0.0.0/8 around the stub resolver
        // (allow-list IP does not beat the block CIDR on
        // ss-rust, verified 1.25.0).
        if *c == "127.0.0.0/8" || *c == "::ffff:7f00:0/104" {
            let splits = if *c == "127.0.0.0/8" {
                LOOPBACK_SPLIT_CIDRS
            } else {
                LOOPBACK_MAPPED_SPLIT_CIDRS
            };
            for split in splits {
                out.push_str(split);
                out.push('\n');
            }
        } else {
            out.push_str(c);
            out.push('\n');
        }
    }
    for c in &sets.cidrs {
        out.push_str(c);
        out.push('\n');
    }
    for c in extra_cidrs {
        out.push_str(c);
        out.push('\n');
    }
    for d in &sets.suffix {
        if wl.contains(d.as_str()) || under_exempt(d) {
            sub_suffix += 1;
            continue;
        }
        if tld_parents.contains(&d.as_str()) {
            // ||cn replaced by its exact complement over the
            // exempt families; every other .cn name stays
            // blocked. Not counted as subtracted: the TLD is
            // transformed, not dropped.
            let exempt_under: Vec<&str> = exempt_suffixes
                .iter()
                .copied()
                .filter(|e| *e != d.as_str() && under_suffix(e, d))
                .collect();
            for pattern in tld_complement_patterns(d, &exempt_under) {
                out.push_str(&pattern);
                out.push('\n');
            }
            continue;
        }
        out.push_str(&format!("||{d}\n"));
    }
    for d in &sets.full {
        if wl.contains(d.as_str()) || under_exempt(d) {
            sub_full += 1;
            continue;
        }
        out.push_str(&format!("|{d}\n"));
    }
    for d in &sets.keyword {
        out.push_str(&format!(".*{}.*\n", regex_escape(d)));
    }
    for r in &sets.regex {
        out.push_str(r);
        out.push('\n');
    }
    for d in extra_suffixes {
        out.push_str(&format!("||{d}\n"));
    }
    (out, (sub_full, sub_suffix))
}

/// APNIC delegated-stats CN allocations as CIDRs
/// (`apnic|CN|ipv4|1.0.1.0|256|date|allocated`,
/// `apnic|CN|ipv6|2001:200::|32|date|allocated`). IPv4 value is
/// an address count, decomposed into exact CIDRs; IPv6 value
/// is the prefix length. Malformed lines are skipped, never
/// guessed.
pub fn parse_apnic_delegated(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let f: Vec<&str> = line.trim().split('|').collect();
        // Only APNIC's own allocated/assigned CN records are
        // allocations: reserved/available space is not assigned
        // to CN, and a foreign registry's file must not be read
        // as APNIC truth (arena-c).
        if f.len() < 7
            || f[0] != "apnic"
            || f[1] != "CN"
            || !matches!(f[6], "allocated" | "assigned")
        {
            continue;
        }
        match f[2] {
            "ipv4" => {
                let Ok(start) = f[3].parse::<std::net::Ipv4Addr>() else {
                    continue;
                };
                let Ok(count) = f[4].parse::<u64>() else {
                    continue;
                };
                // audit19 D4: start+count past 2^32 wrapped into
                // bogus low CIDRs, and an astronomical count made
                // the decomposition loop hang / exhaust memory.
                // Malformed lines are skipped, never guessed.
                // Shard-29 #1: compare without adding -- a count
                // near u64::MAX overflowed start+count (panic with
                // overflow checks, wrap past the gate without).
                if count == 0 || count > (1u64 << 32) - u64::from(u32::from(start)) {
                    continue;
                }
                let mut addr = u32::from(start) as u64;
                let mut remaining = count;
                while remaining > 0 {
                    // Largest aligned block at addr fitting remaining.
                    let align = if addr == 0 {
                        1u64 << 32
                    } else {
                        addr & addr.wrapping_neg()
                    };
                    let mut size = align.min(1u64 << 32);
                    while size > remaining {
                        size >>= 1;
                    }
                    let prefix = 32 - size.trailing_zeros();
                    out.insert(format!(
                        "{}/{prefix}",
                        std::net::Ipv4Addr::from(addr as u32)
                    ));
                    addr += size;
                    remaining -= size;
                }
            }
            "ipv6" => {
                let Ok(addr) = f[3].parse::<std::net::Ipv6Addr>() else {
                    continue;
                };
                let Ok(prefix) = f[4].parse::<u32>() else {
                    continue;
                };
                if prefix <= 128 {
                    // Mask host bits: a non-network address is
                    // not the CIDR it claims to be.
                    let masked = if prefix == 0 {
                        0
                    } else {
                        u128::from(addr) & (u128::MAX << (128 - prefix))
                    };
                    out.insert(format!("{}/{prefix}", std::net::Ipv6Addr::from(masked)));
                }
            }
            _ => {}
        }
    }
    out
}

/// The derived artifact file set (rel, bytes), without writing:
/// etc/ddr/cn-block/{abox-cn.json,abox-hktwmo.json,ss-cn.acl,
/// ss-cn-hktwmo.acl,full.txt}. Callers that need atomicity fold
/// these into their own Tx (do_apply); derive_artifacts writes them.
pub type DerivedFiles = Vec<(String, Vec<u8>)>;

pub fn derived_files(root: &Path, geo_dir_rel: &str) -> io::Result<(DerivedFiles, String)> {
    let geosite = crate::safe_open::read_capped(
        root.join(geo_dir_rel).join("geosite.dat"),
        crate::safe_open::CAP_LARGE_BYTES,
    )
    .map_err(|e| io::Error::new(e.kind(), format!("geosite.dat unreadable: {e}")))?;
    let geoip = crate::safe_open::read_capped(
        root.join(geo_dir_rel).join("geoip.dat"),
        crate::safe_open::CAP_LARGE_BYTES,
    )
    .map_err(|e| io::Error::new(e.kind(), format!("geoip.dat unreadable: {e}")))?;
    let mut cn = parse_geosite(&geosite, "CN")?;
    let mut geoip_sets = parse_geoip_multi(&geoip, &["CN", "HK", "TW", "MO"])?.into_iter();
    cn.cidrs = geoip_sets.next().unwrap();
    // Shard-29 #2: the N-29 empty-set gate must judge the .dat
    // pair itself, before the APNIC union below can mask an
    // empty/corrupt geoip CN set with delegated-stats CIDRs.
    if cn.suffix.is_empty() || cn.cidrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "geosite/geoip CN sets empty; refusing to derive empty blocklist",
        ));
    }
    // N-24: ip_merge_apnic actually merges. When the policy
    // switch is on and an APNIC delegated-stats file sits in
    // the geo dir, its CN allocations union into the derived
    // CIDR set; absent file is reported, not silently claimed.
    if schema::cn_block_state(root) == "unknown" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cn-block policy exists but is unreadable/corrupt; refusing to derive from defaults",
        ));
    }
    let policy = schema::load_policy(root);
    let ip_merge = schema::policy_bool(&policy, "ip_merge_apnic", false);
    let mut apnic_note = "apnic=off".to_string();
    if ip_merge {
        let apnic_path = root.join(geo_dir_rel).join("delegated-apnic-latest");
        match crate::safe_open::read_capped_string(&apnic_path, crate::safe_open::CAP_LARGE_BYTES) {
            Ok(text) => {
                let extra = parse_apnic_delegated(&text);
                let before = cn.cidrs.len();
                cn.cidrs.extend(extra);
                apnic_note = format!("apnic_cidr=+{}", cn.cidrs.len() - before);
            }
            // Shard-29 #7: only a genuinely absent file is
            // "absent"; a present-but-unreadable/oversized/non-UTF8
            // file would silently shrink the CN set, so fail.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                apnic_note = "apnic=absent".to_string()
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("delegated-apnic-latest unreadable: {e}"),
                ))
            }
        }
    }
    // N-29 empty-set gate ran above, before the APNIC merge.
    let mut hktwmo_cidrs = BTreeSet::new();
    for set in geoip_sets {
        hktwmo_cidrs.extend(set);
    }
    if schema::policy_bool(&policy, "block_hktwmo", false) && hktwmo_cidrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "geoip HK/TW/MO sets empty while block_hktwmo is on; refusing incomplete blocklist",
        ));
    }
    let mut rule = json!({
        "domain_suffix": cn.suffix.iter().collect::<Vec<_>>(),
        "domain": cn.full.iter().collect::<Vec<_>>(),
        "ip_cidr": cn.cidrs.iter().collect::<Vec<_>>(),
    });
    if !cn.keyword.is_empty() {
        rule["domain_keyword"] = json!(cn.keyword.iter().collect::<Vec<_>>());
    }
    if !cn.regex.is_empty() {
        rule["domain_regex"] = json!(cn.regex.iter().collect::<Vec<_>>());
    }
    // SS subtraction follows the same policy as every core:
    // tier=off subtracts nothing.
    let wl = effective_whitelist(&policy);
    let exempt = effective_exempt_suffixes(&policy);
    let (ss_cn, ss_sub) = ss_acl_text_exempt(&cn, &BTreeSet::new(), &[], &wl, exempt);
    let (ss_hktwmo, _) = ss_acl_text_exempt(&cn, &hktwmo_cidrs, &["hk", "tw", "mo"], &wl, exempt);
    let dir = "etc/ddr/cn-block";
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{dir}/abox-cn.json"),
            format!("{}\n", json!({"version":1,"rules":[rule]})).into_bytes(),
        ),
        (
            format!("{dir}/abox-hktwmo.json"),
            format!(
                "{}\n",
                json!({"version":1,"rules":[{"domain_suffix":["hk","tw","mo"],
                    "ip_cidr": hktwmo_cidrs.iter().collect::<Vec<_>>()} ]})
            )
            .into_bytes(),
        ),
        (format!("{dir}/ss-cn.acl"), ss_cn.into_bytes()),
        (
            format!("{dir}/ss-base.acl"),
            ss_base_acl_text().into_bytes(),
        ),
        (format!("{dir}/ss-cn-hktwmo.acl"), ss_hktwmo.into_bytes()),
        (
            format!("{dir}/full.txt"),
            format!(
                "{}\n",
                cn.full.iter().cloned().collect::<Vec<_>>().join("\n")
            )
            .into_bytes(),
        ),
    ];
    let summary = format!(
        "derived suffix={} full={} keyword={} regex={} cidr={} hktwmo_cidr={} dropped={} \
         ss_sub_full={} ss_sub_suffix={} {apnic_note}",
        cn.suffix.len(),
        cn.full.len(),
        cn.keyword.len(),
        cn.regex.len(),
        cn.cidrs.len(),
        hktwmo_cidrs.len(),
        cn.dropped,
        ss_sub.0,
        ss_sub.1
    );
    Ok((files, summary))
}

/// Derive + write cn-block artifacts and record cn-block family
/// ownership, so uninstall/verify can prove the artifacts are ours.
pub fn derive_artifacts(root: &Path, geo_dir_rel: &str) -> io::Result<Vec<String>> {
    let (files, summary) = derived_files(root, geo_dir_rel)?;
    // H-15: etc/ddr 0711 traverse-only + cn-block 0755 exact, so
    // abox-* cores can always read the rule files (a 077 umask
    // must not lock them out) and nobody lists etc/ddr.
    crate::safe_open::ensure_state_dir(root)?;
    crate::safe_open::ensure_dir_mode(
        root,
        "etc/ddr/cn-block",
        &crate::safe_open::EnsureDir {
            mode: 0o755,
            chmod_existing: true,
            chown_root: true,
        },
    )?;
    let mut changed = Vec::new();
    for (rel, data) in &files {
        tx::atomic_write(&root.join(rel), data, 0o644)?;
        changed.push(format!("{rel} ({} bytes)", data.len()));
    }
    changed.push(summary);
    // Ownership record failure is not a note: artifacts without
    // a record cannot be proven ours at uninstall (B-S12).
    let notes = schema::record_family(root, "cn-block", schema::Init::detect(root))?;
    changed.extend(notes);
    Ok(changed)
}

pub const SS_BASE_ACL_REL: &str = "etc/ddr/cn-block/ss-base.acl";

/// v229 B3: private-space-only ACL, always wired for native
/// shadowsocks-rust even with cn-block off (SSRF/IMDS guard,
/// parity with the other three cores since v211).
pub fn ss_base_acl_text() -> String {
    ss_acl_text_exempt(&GeoSets::default(), &BTreeSet::new(), &[], &[], &[]).0
}

/// SS ACL file for the current policy (hktwmo variant when on).
pub fn ss_acl_rel(policy: &Value) -> &'static str {
    if schema::policy_bool(policy, "block_hktwmo", false) {
        "etc/ddr/cn-block/ss-cn-hktwmo.acl"
    } else {
        "etc/ddr/cn-block/ss-cn.acl"
    }
}

/// Wire/unwire `--acl <file>` in an existing shadowsocks unit
/// (systemd ExecStart sh -c line or OpenRC command_args). Returns
/// true when the file changed. No unit yet: apply_units wires it
/// from policy at write time (service.rs).
/// Strip every `--acl <path>` / `--acl=<path>` token (quoted or
/// not, any run of blanks) from unit text. Shard-29 #4: the old
/// scan stopped at the first blank/quote, so `--acl '/p'`,
/// `--acl  /p` and `--acl=/p` left the old path behind as a stray
/// positional argument.
fn strip_ss_acl(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("--acl") {
        let before_ok = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let after = &rest[i + 5..];
        let boundary = after
            .chars()
            .next()
            .is_some_and(|c| c == '=' || c == ' ' || c == '\t');
        if !before_ok || !boundary {
            out.push_str(&rest[..i + 5]);
            rest = after;
            continue;
        }
        out.push_str(&rest[..i]);
        let mut v = after;
        if let Some(stripped) = v.strip_prefix('=') {
            v = stripped;
        }
        v = v.trim_start_matches([' ', '\t']);
        if let Some(q) = v.chars().next().filter(|c| *c == '\'' || *c == '"') {
            // Quoted value: consume through the closing quote.
            match v[1..].find(q) {
                Some(j) => v = &v[j + 2..],
                None => v = "",
            }
        } else {
            let end = v
                .find(|c: char| c.is_whitespace() || c == '\'' || c == '"')
                .unwrap_or(v.len());
            v = &v[end..];
        }
        rest = v;
    }
    out.push_str(rest);
    out
}

/// (rel, bytes, mode, note) file set folded into one Tx.
type WiringFiles = Vec<(String, Vec<u8>, u32, String)>;

/// Compute SS unit --acl wiring without writing: (rel, new text,
/// mode, note) per changed unit. sync_configs folds these into its
/// single Tx (N-04 atomicity).
fn ss_unit_wiring(root: &Path, acl_arg: Option<&str>) -> io::Result<WiringFiles> {
    let mut out = Vec::new();
    for rel in [
        "etc/systemd/system/shadowsocks.service",
        "etc/init.d/shadowsocks",
    ] {
        let path = root.join(rel);
        // Shard-29 #5: a unit that exists but cannot be read (or
        // cannot be wired) is an error, never a silent "cn-block
        // on". Only a genuinely absent unit is skipped --
        // apply_units wires --acl from policy when it writes one.
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        let text = crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
            .map_err(|e| io::Error::new(e.kind(), format!("{rel} present but unreadable: {e}")))?;
        let stripped = strip_ss_acl(&text);
        let new_text = match acl_arg {
            Some(acl) => {
                // Insert after the ssserver config argument on a
                // real command line -- not in a comment, and not
                // silently nowhere when the argument shape differs.
                let needle = "-c /etc/shadowsocks/config.json";
                let mut at = None;
                let mut offset = 0;
                for line in stripped.split_inclusive('\n') {
                    let t = line.trim_start();
                    if !t.starts_with('#')
                        && !t.starts_with(';')
                        && (line.contains("ssserver")
                            || line.contains("command_args")
                            || line.contains("ExecStart"))
                    {
                        if let Some(j) = line.find(needle) {
                            at = Some(offset + j + needle.len());
                            break;
                        }
                    }
                    offset += line.len();
                }
                match at {
                    Some(at) => {
                        format!("{} --acl {}{}", &stripped[..at], acl, &stripped[at..])
                    }
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "{rel}: no ssserver command line with {needle:?}; \
                                 cannot wire --acl, refusing to report cn-block on"
                            ),
                        ))
                    }
                }
            }
            None => stripped,
        };
        if new_text != text {
            // OpenRC init scripts must stay executable (0755);
            // systemd units are plain config (0644). Writing both
            // 0644 silently breaks `rc-service shadowsocks start`.
            let mode = if rel.starts_with("etc/init.d/") {
                0o755
            } else {
                0o644
            };
            out.push((
                rel.to_string(),
                new_text.into_bytes(),
                mode,
                format!("{rel}: ss --acl {}", acl_arg.unwrap_or("removed")),
            ));
        }
    }
    Ok(out)
}

/// Back-compat wrapper (unit tests): compute + write immediately.
#[cfg(test)]
fn wire_ss_unit(root: &Path, acl_arg: Option<&str>) -> io::Result<Vec<String>> {
    let mut notes = Vec::new();
    for (rel, data, mode, note) in ss_unit_wiring(root, acl_arg)? {
        tx::atomic_write(&root.join(&rel), &data, mode)?;
        notes.push(note);
    }
    Ok(notes)
}

/// Geo pair gate for the Hy2 ACL (N-04): both databases must exist
/// as non-empty regular files readable by abox-hysteria. Missing
/// or unreadable geo data fails closed BEFORE any config write --
/// injecting an ACL that points at absent databases would leave
/// Hysteria unable to load (or auto-downloading its own pair).
pub fn check_hy2_geo_readable(root: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // Who must be able to read: abox-hysteria in production
    // (root == "/"); sandbox fixtures check any-bit shape, and a
    // production box without the account only passes on the
    // other-read bit (the service could not run as anyone else).
    enum Who {
        Any,
        Account(u32, u32),
        OtherOnly,
    }
    let who = if root == Path::new("/") {
        match tx::service_account("abox-hysteria") {
            Some((uid, gid)) => Who::Account(uid, gid),
            None => Who::OtherOnly,
        }
    } else {
        Who::Any
    };
    // Class-correct permission test: when the uid matches, only
    // the owner bits count (group/other bits are ignored by the
    // kernel), and likewise for the group class.
    let allows = |m: &std::fs::Metadata, owner_bit: u32| -> bool {
        let mode = m.permissions().mode();
        match &who {
            Who::Any => mode & (owner_bit | (owner_bit >> 3) | (owner_bit >> 6)) != 0,
            Who::OtherOnly => mode & (owner_bit >> 6) != 0,
            Who::Account(uid, gid) => {
                if m.uid() == *uid {
                    mode & owner_bit != 0
                } else if m.gid() == *gid {
                    mode & (owner_bit >> 3) != 0
                } else {
                    mode & (owner_bit >> 6) != 0
                }
            }
        }
    };
    // Shard-29 #12: every ancestor directory needs the search
    // (+x) bit for the service account, not just the file's read
    // bit -- a 0644 geoip.dat under a 0644 directory is still
    // unopenable and Hy2 would fail to load the ACL.
    let mut ancestors: Vec<String> = Vec::new();
    if root == Path::new("/") {
        ancestors.push(String::new());
    }
    for rel in [
        "usr",
        "usr/local",
        "usr/local/share",
        "usr/local/share/xray",
    ] {
        ancestors.push(rel.to_string());
    }
    for rel in &ancestors {
        let path = if rel.is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel)
        };
        let m = std::fs::metadata(&path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "cn-block on: {} missing ({e}); Hy2 ACL needs the geo pair -- \
                     run geo-update first",
                    if rel.is_empty() { "/" } else { rel }
                ),
            )
        })?;
        if !m.is_dir() || !allows(&m, 0o100) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cn-block on: {} (mode {:o}) is not searchable by abox-hysteria; refusing",
                    if rel.is_empty() { "/" } else { rel },
                    m.permissions().mode() & 0o777
                ),
            ));
        }
    }
    for name in ["geoip.dat", "geosite.dat"] {
        let rel = format!("usr/local/share/xray/{name}");
        let path = root.join(&rel);
        let m = std::fs::symlink_metadata(&path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "cn-block on: {rel} missing ({e}); Hy2 ACL needs the geo pair -- \
                     run geo-update first"
                ),
            )
        })?;
        if m.file_type().is_symlink() || !m.is_file() || m.len() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cn-block on: {rel} is a symlink/non-regular/empty file; refusing"),
            ));
        }
        if !allows(&m, 0o400) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cn-block on: {rel} (mode {:o}) is not readable by abox-hysteria; refusing",
                    m.permissions().mode() & 0o777
                ),
            ));
        }
    }
    Ok(())
}

/// Sync all present core configs to policy (Bash cn_block_sync_live,
/// file half; restart is caller's executor step). Core configs may
/// be JSONC (Bash writes comments) — parse via jsonc, never strict
/// JSON. Shadowsocks syncs its ACL artifact + unit --acl wiring.
///
/// Two-phase (N-04): every core's new content is computed and
/// validated first (including the Hy2 geo gate and derived
/// artifacts), then all writes land in ONE Tx. A failure on any
/// core leaves every config byte-identical -- never xray synced
/// and hy2 not.
fn parse_version_probe(v: &str) -> Option<(u64, u64, u64)> {
    // core_binary_version greps v?[0-9]+\.[0-9]+\.[0-9]+
    let bytes = v.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut parts = Vec::new();
            let mut cur = String::new();
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                if bytes[j] == b'.' {
                    parts.push(cur.clone());
                    cur.clear();
                } else {
                    cur.push(bytes[j] as char);
                }
                j += 1;
            }
            parts.push(cur);
            // B-C25: exactly 3 parts (a 4-part run is an IP),
            // first component not a calendar year (a date), and
            // overflow continues the scan instead of giving up.
            if parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 6) {
                if let (Ok(a), Ok(b), Ok(c)) = (
                    parts[0].parse::<u64>(),
                    parts[1].parse::<u64>(),
                    parts[2].parse::<u64>(),
                ) {
                    if a < 1900 {
                        return Some((a, b, c));
                    }
                }
            }
            // Skip the whole digit/dot run: rescanning inside
            // an IP/date finds a spurious 3-part tail.
            i = if j > start + 1 { j } else { start + 1 };
        } else {
            i += 1;
        }
    }
    None
}

/// Pinned-fd binary probe (moved from state.rs v229 B1 so
/// every sync caller shares the installed-core dialect).
fn open_pinned_binary(fs_root: &Path, bin: &str) -> Option<File> {
    use std::ffi::CString;
    use std::io::{Read as _, Seek as _};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let prod = fs_root == Path::new("/");
    let euid = unsafe { libc::geteuid() };
    let owner_ok = |uid: u32| uid == 0 || (!prod && uid == euid);
    let fstat = |fd: i32| -> Option<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return None;
        }
        Some(st)
    };
    // fs_root itself is the operator-chosen root ("/" in
    // production, a sandbox dir in tests) and is not
    // second-guessed for symlink-ness; everything under it is.
    let c = CString::new(fs_root.as_os_str().as_bytes()).ok()?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut cur = unsafe { File::from_raw_fd(fd) };
    for comp in ["usr", "local", "bin"] {
        let c = CString::new(comp).ok()?;
        let fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        cur = unsafe { File::from_raw_fd(fd) };
        let st = fstat(cur.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || !owner_ok(st.st_uid) {
            return None;
        }
    }
    let c = CString::new(bin).ok()?;
    let fd = unsafe {
        libc::openat(
            cur.as_raw_fd(),
            c.as_ptr(),
            // v207: O_NONBLOCK so a planted FIFO cannot hang the
            // open before the regular-file check rejects it.
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let st = fstat(file.as_raw_fd())?;
    // N-23: only a real ELF binary, executable, not
    // group/other-writable, acceptably owned, is executed; a
    // script or writable/foreign-owned file reports no version.
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_mode & 0o111 == 0
        || st.st_mode & 0o022 != 0
        || !owner_ok(st.st_uid)
    {
        return None;
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).ok()?;
    if &magic != b"\x7fELF" {
        return None;
    }
    file.seek(std::io::SeekFrom::Start(0)).ok()?;
    Some(file)
}

/// Reader thread for one probe pipe (ds109): non-blocking reads
/// so the thread always observes `cancel` and can be joined --
/// a grandchild inheriting the pipe and staying silent must
/// not leak the thread/fd. Forwarding is budget-capped across
/// both streams (`forwarded` never lets more than the retain
/// cap plus one chunk into the bounded channel), excess output
/// is read and dropped, and a full channel drops rather than
/// blocks. Spawn failure is an error, never a panic.
pub(crate) fn spawn_probe_reader(
    pipe: Box<dyn std::io::Read + Send>,
    pipe_fd: i32,
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    forwarded: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cap: usize,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use std::sync::atomic::Ordering;
    // O_NONBLOCK on the read end; the child's write end is a
    // separate file description and is unaffected.
    let flags = unsafe { libc::fcntl(pipe_fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(pipe_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    std::thread::Builder::new().spawn(move || {
        let mut pipe = pipe;
        let mut buf = [0u8; 8192];
        let mut pending: Vec<u8> = Vec::new();
        let mut pending_since = std::time::Instant::now();
        let flush = |pending: &mut Vec<u8>| {
            if pending.is_empty() {
                return;
            }
            // Budget: stop forwarding once the retain cap has
            // been sent; the rest is drained and dropped.
            if forwarded.fetch_add(pending.len(), Ordering::Relaxed) < cap {
                // Bounded channel: drop on full instead of
                // blocking past cancel.
                let _ = tx.try_send(std::mem::take(pending));
            } else {
                pending.clear();
            }
        };
        loop {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if pending.is_empty() {
                        pending_since = std::time::Instant::now();
                    }
                    pending.extend_from_slice(&buf[..n]);
                    if pending.len() >= 4096 {
                        flush(&mut pending);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if !pending.is_empty()
                        && pending_since.elapsed() >= std::time::Duration::from_millis(50)
                    {
                        flush(&mut pending);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if !cancel.load(Ordering::Relaxed) {
            flush(&mut pending);
        }
    })
}

/// Dialect of the xray binary installed under `root`
/// (safe pinned-fd version probe; absent = Legacy, v227).
pub fn xray_dialect_at(root: &Path) -> XrayDialect {
    xray_dialect_for_version(probe_binary_version(root, "xray", "xray").as_deref())
}

pub fn probe_binary_version(fs_root: &Path, core: &str, bin: &str) -> Option<String> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    // N31/N-23 checks happen on the pinned fd; exec goes
    // through /proc/self/fd/<fd> (CLOEXEC cleared in the child
    // via pre_exec) so the validated inode is what runs.
    let pinned = open_pinned_binary(fs_root, bin)?;
    // v207: dup to >=3 -- if a std descriptor was closed before
    // the open, the pinned fd can be 0/1/2 and child stdio setup
    // would overwrite it, exec'ing the wrong file.
    let dup_fd = unsafe { libc::fcntl(pinned.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup_fd < 0 {
        return None;
    }
    let pinned = unsafe { std::fs::File::from_raw_fd(dup_fd) };
    let pinned_fd = pinned.as_raw_fd();
    let prog = format!("/proc/self/fd/{pinned_fd}");
    let arg_sets: &[&[&str]] = if core == "shadowsocks" {
        &[&["--version"], &["-V"], &["version"]]
    } else {
        &[&["version"], &["--version"], &["-version"]]
    };
    const RETAIN_CAP: usize = 128 * 1024;
    for args in arg_sets {
        let mut cmd = crate::safe_open::hardened_command(&prog);
        cmd.args(*args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // Own process group: timeout killpg reaches
            // grandchildren holding the pipes too (H-04 shape).
            .process_group(0);
        unsafe {
            cmd.pre_exec(move || {
                let flags = libc::fcntl(pinned_fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(pinned_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().ok()?;
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
        let forwarded = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        let mut spawn_failed = false;
        for pipe in [
            child.stdout.take().map(|p| {
                let fd = p.as_raw_fd();
                (Box::new(p) as Box<dyn std::io::Read + Send>, fd)
            }),
            child.stderr.take().map(|p| {
                let fd = p.as_raw_fd();
                (Box::new(p) as Box<dyn std::io::Read + Send>, fd)
            }),
        ]
        .into_iter()
        .flatten()
        {
            match spawn_probe_reader(
                pipe.0,
                pipe.1,
                tx.clone(),
                Arc::clone(&forwarded),
                Arc::clone(&cancel),
                RETAIN_CAP,
            ) {
                Ok(h) => readers.push(h),
                Err(_) => spawn_failed = true,
            }
        }
        drop(tx);
        if spawn_failed {
            unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
            cancel.store(true, Ordering::Relaxed);
            for h in readers {
                let _ = h.join();
            }
            return None;
        }
        let mut retained: Vec<u8> = Vec::new();
        let drain_available = |retained: &mut Vec<u8>| {
            while let Ok(chunk) = rx.try_recv() {
                if retained.len() < RETAIN_CAP {
                    let take = (RETAIN_CAP - retained.len()).min(chunk.len());
                    retained.extend_from_slice(&chunk[..take]);
                }
            }
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let status = loop {
            drain_available(&mut retained);
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if std::time::Instant::now() >= deadline => {
                    // Kill the whole group before reaping: the
                    // un-reaped child pins the pgid against reuse.
                    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(1)),
                Err(_) => {
                    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        // N-60: a non-zero exit (glibc/loader error printing a
        // version-looking string) is not a version.
        let mut found = None;
        if status.is_some_and(|st| st.success()) {
            // Collect the tail the readers already pulled from
            // the pipes; one idle grace at most, never a hang.
            let grace_end = std::time::Instant::now() + std::time::Duration::from_millis(500);
            loop {
                let remain = grace_end.saturating_duration_since(std::time::Instant::now());
                if remain.is_zero() {
                    break;
                }
                match rx.recv_timeout(remain.min(std::time::Duration::from_millis(100))) {
                    Ok(chunk) => {
                        if retained.len() < RETAIN_CAP {
                            let take = (RETAIN_CAP - retained.len()).min(chunk.len());
                            retained.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(_) => break, // Disconnected or Timeout
                }
            }
            // Probe stdout is not a file: lossy decode for the
            // version grep is intended here.
            let text = String::from_utf8_lossy(&retained);
            if let Some((a, b, c)) = parse_version_probe(&text) {
                found = Some(format!("{a}.{b}.{c}"));
            }
        }
        // Always cancel + join: no detached reader threads or
        // pipe fds survive the probe, even if a grandchild
        // still holds a pipe open.
        cancel.store(true, Ordering::Relaxed);
        for h in readers {
            let _ = h.join();
        }
        if found.is_some() {
            return found;
        }
    }
    None
}

#[cfg(test)]
pub fn sync_configs(root: &Path) -> io::Result<Vec<String>> {
    sync_configs_dialect(root, XrayDialect::Legacy)
}

/// v230 C2: after an xray binary swap (install / downgrade /
/// rollback), convert the on-disk config to the NEW binary's
/// dialect before any restart (or manual restart later). A
/// Firewall-dialect config on a pre-26.12.22 core leaks every
/// blocked destination (freedom+firewall ignored); the reverse
/// only warns. No config = nothing to convert. Other cores
/// have no dialect split.
pub fn sync_after_core_swap(root: &Path, core_name: &str) -> io::Result<Vec<String>> {
    if core_name != "xray" {
        return Ok(Vec::new());
    }
    if !root.join("usr/local/etc/xray/config.json").is_file() {
        return Ok(Vec::new());
    }
    sync_configs_dialect(root, xray_dialect_at(root))
}

/// v229 B1: production callers pass the installed-core dialect;
/// the Legacy wrapper above is only for standalone tests. A
/// hardcoded Legacy here silently rolled Firewall configs back.
pub fn sync_configs_dialect(root: &Path, dialect: XrayDialect) -> io::Result<Vec<String>> {
    // v230 C3: recover any crashed tx journal BEFORE reading
    // policy/configs. Tx::begin also recovers, but that is too
    // late: writes computed from the half-applied state would
    // land after the rollback and desync policy from configs.
    tx::recover(root)?;
    // A policy file that exists but cannot be read/parsed is
    // "unknown", never "off": load_policy alone would strip the
    // block from every core on a corrupt policy (arena-c).
    if schema::cn_block_state(root) == "unknown" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cn-block policy exists but is unreadable/corrupt; refusing to sync",
        ));
    }
    let policy = schema::load_policy(root);
    let on = schema::policy_enabled(&policy);
    let mut notes = Vec::new();
    // (rel, bytes, mode)
    let mut writes: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let mut derived_needed = false;

    let xray_rel = "usr/local/etc/xray/config.json";
    let sb_rel = "etc/sing-box/config.json";
    let hy_rel = "etc/hysteria/config.yaml";
    let ss_rel = "etc/shadowsocks/config.json";
    // Presence is strict: a broken symlink, directory, or other
    // non-regular file at a core config path is an error, never
    // "core absent" silently skipped while sync reports success
    // for the remaining cores (arena-c). Only NotFound is absent.
    let present = |rel: &str| -> io::Result<bool> {
        match std::fs::symlink_metadata(root.join(rel)) {
            Ok(m) if m.file_type().is_file() => Ok(true),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel} exists but is not a regular file; refusing to skip it"),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    };
    let (xray_present, sb_present, hy_present, ss_present) = (
        present(xray_rel)?,
        present(sb_rel)?,
        present(hy_rel)?,
        present(ss_rel)?,
    );

    if on && hy_present {
        check_hy2_geo_readable(root)?;
    }
    // Derived artifacts are re-derived on every sync that needs
    // them and rewritten only when their bytes change: deriving
    // only when missing left a stale blocklist in force after a
    // geo update while sync reported "on" (arena-c).
    if on && (sb_present || ss_present) {
        let (files, summary) = derived_files(root, "usr/local/share/xray")?;
        for (rel, data) in files {
            let current =
                crate::safe_open::read_capped(root.join(&rel), crate::safe_open::CAP_LARGE_BYTES)
                    .ok();
            if current.as_deref() != Some(data.as_slice()) {
                notes.push(format!("{rel} ({} bytes)", data.len()));
                writes.push((rel, data, 0o644));
                derived_needed = true;
            }
        }
        notes.push(summary);
    }

    if xray_present {
        let mut cfg: Value = crate::jsonc::parse_jsonc(&crate::safe_open::read_capped_string(
            root.join(xray_rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let before = cfg.clone();
        inject_xray_dialect(&mut cfg, on, &policy, dialect)?;
        if cfg != before {
            writes.push((
                xray_rel.to_string(),
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
                )
                .into_bytes(),
                0o600,
            ));
        }
        notes.push(format!(
            "{xray_rel}: cn-block {}",
            if on { "on" } else { "off" }
        ));
    }
    if sb_present {
        let mut cfg: Value = crate::jsonc::parse_jsonc(&crate::safe_open::read_capped_string(
            root.join(sb_rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let before = cfg.clone();
        inject_singbox(&mut cfg, on, &policy, "/etc/ddr/cn-block")?;
        if cfg != before {
            writes.push((
                sb_rel.to_string(),
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
                )
                .into_bytes(),
                0o600,
            ));
        }
        notes.push(format!(
            "{sb_rel}: cn-block {}",
            if on { "on" } else { "off" }
        ));
    }
    if hy_present {
        let text = crate::safe_open::read_capped_string(
            root.join(hy_rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )?;
        let out = inject_hy2_yaml(&text, on, &policy)?;
        if out != text {
            writes.push((hy_rel.to_string(), out.into_bytes(), 0o600));
        }
        notes.push(format!(
            "{hy_rel}: cn-block {}",
            if on { "on" } else { "off" }
        ));
    }
    // shadowsocks-rust: ACL file + --acl unit wiring (the config
    // JSON cannot express it). On without a derivable ACL is an
    // error, never a silent "on" with no blocking.
    if ss_present {
        if on {
            let acl_rel = ss_acl_rel(&policy);
            let acl_present =
                root.join(acl_rel).is_file() || writes.iter().any(|(rel, _, _)| rel == acl_rel);
            if !acl_present {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("ss cn-block ACL {acl_rel} missing and underivable"),
                ));
            }
            let acl_arg = format!("/{acl_rel}");
            for (rel, data, mode, note) in ss_unit_wiring(root, Some(&acl_arg))? {
                writes.push((rel, data, mode));
                notes.push(note);
            }
            notes.push(format!("{ss_rel}: cn-block on (acl {acl_arg})"));
        } else {
            // v229 B3: off still wires the private-only base ACL.
            let base = ss_base_acl_text().into_bytes();
            let current = crate::safe_open::read_capped(
                root.join(SS_BASE_ACL_REL),
                crate::safe_open::CAP_LARGE_BYTES,
            )
            .ok();
            if current.as_deref() != Some(base.as_slice()) {
                writes.push((SS_BASE_ACL_REL.to_string(), base, 0o644));
            }
            for (rel, data, mode, note) in
                ss_unit_wiring(root, Some("/etc/ddr/cn-block/ss-base.acl"))?
            {
                writes.push((rel, data, mode));
                notes.push(note);
            }
            notes.push(format!("{ss_rel}: cn-block off (base acl)"));
        }
    }
    if notes.is_empty() {
        notes.push("no core configs present to sync".into());
    }
    // Single Tx for the whole sync.
    let mut tx = tx::Tx::begin(root)?;
    let r = (|| -> io::Result<()> {
        for (rel, data, mode) in &writes {
            // Shard-29 #11: service ownership lands inside the Tx
            // (write_owned fchowns the tmp before rename), so a
            // chown failure rolls every config back instead of
            // erroring after commit with bytes already changed.
            tx.write_owned(rel, data, *mode, tx::owned_for_rel(root, rel))?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            return Err(crate::tx::err_with_rollback(e, tx.rollback()));
        }
    }
    if derived_needed {
        let n = schema::record_family(root, "cn-block", schema::Init::detect(root))?;
        notes.extend(n);
    }
    // Configs/units just edited: refresh recorded ownership hashes.
    notes.extend(schema::refresh_recorded_families(
        root,
        &["xray", "sing-box", "hysteria", "shadowsocks", "cn-block"],
    ));
    if xray_present {
        crate::tx::publish_xray_desired(root);
    }
    Ok(notes)
}

#[cfg(test)]
mod leg_d_tests {
    use super::*;

    #[test]
    fn n24_apnic_delegated_parse() {
        let text = "2.3|apnic|20260101|10|20260101|20260101|+1000\n\
                    apnic|CN|ipv4|1.0.1.0|256|20110414|allocated\n\
                    apnic|CN|ipv4|1.0.2.0|768|20110414|allocated\n\
                    apnic|CN|ipv6|2001:200::|32|20110414|allocated\n\
                    apnic|JP|ipv4|1.0.3.0|256|20110414|allocated\n\
                    garbage line\n";
        let cidrs = parse_apnic_delegated(text);
        assert!(cidrs.contains("1.0.1.0/24"), "{cidrs:?}");
        assert!(cidrs.contains("1.0.2.0/23"), "{cidrs:?}");
        assert!(cidrs.contains("1.0.4.0/24"), "{cidrs:?}");
        assert!(cidrs.contains("2001:200::/32"), "{cidrs:?}");
        assert_eq!(cidrs.len(), 4, "{cidrs:?}");
    }

    use std::os::unix::fs::PermissionsExt;

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-cnblock-legd-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&r).unwrap();
        r
    }

    #[test]
    fn leg_d_wire_ss_unit_openrc_keeps_exec() {
        let root = temp_root("wire");
        let openrc = root.join("etc/init.d/shadowsocks");
        let systemd = root.join("etc/systemd/system/shadowsocks.service");
        fs::create_dir_all(openrc.parent().unwrap()).unwrap();
        fs::create_dir_all(systemd.parent().unwrap()).unwrap();
        let body =
            "command_args=\"-c /etc/shadowsocks/config.json --acl /etc/ddr/cn-block/ss-cn.acl\"\n";
        fs::write(&openrc, body).unwrap();
        fs::write(&systemd, body).unwrap();
        fs::set_permissions(&openrc, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&systemd, fs::Permissions::from_mode(0o644)).unwrap();
        wire_ss_unit(&root, None).unwrap();
        assert_eq!(
            fs::metadata(&openrc).unwrap().permissions().mode() & 0o777,
            0o755,
            "OpenRC init script must stay executable"
        );
        assert_eq!(
            fs::metadata(&systemd).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(
            !crate::safe_open::read_capped_string(&openrc, crate::safe_open::CAP_CONFIG_BYTES)
                .unwrap()
                .contains("--acl")
        );
        // Re-wire on: still 0755.
        wire_ss_unit(&root, Some("/etc/ddr/cn-block/ss-cn.acl")).unwrap();
        assert_eq!(
            fs::metadata(&openrc).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(
            crate::safe_open::read_capped_string(&openrc, crate::safe_open::CAP_CONFIG_BYTES)
                .unwrap()
                .contains("--acl")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leg_d_fields_integer_wrap_rejected() {
        // u64::MAX length: pos+len must not wrap/panic.
        let mut data = vec![0x0a];
        data.extend([0xff; 9]);
        data.push(0x01); // varint u64::MAX
        data.extend(b"abc");
        // N-29: corrupt input is an error, not an empty set.
        assert!(fields(&data).any(|f| f.is_err()));
        assert!(parse_geosite(&data, "CN").is_err());
        // Overflowing varint (10th byte 0x02: bits beyond u64) must
        // not wrap to a small length 3 and parse.
        let mut data = vec![0x0a, 0x83];
        data.extend([0x80; 8]);
        data.push(0x02);
        data.extend(b"abc");
        assert!(fields(&data).any(|f| f.is_err()), "overflow varint wrapped");
        // Legit u64::MAX varint still decodes.
        let mut pos = 0;
        let enc = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(read_varint(&enc, &mut pos), Some(u64::MAX));
    }

    #[test]
    fn leg_d_geoip_prefix_out_of_range_rejected() {
        // entry{ code="CN", cidr{ ip=1.2.3.4, prefix=u64::MAX } }
        let mut cidr = vec![0x0a, 4, 1, 2, 3, 4, 0x10];
        cidr.extend([0xff; 9]);
        cidr.push(0x01);
        let mut entry = vec![0x0a, 2, b'C', b'N', 0x12, cidr.len() as u8];
        entry.extend(&cidr);
        let mut data = vec![0x0a, entry.len() as u8];
        data.extend(&entry);
        assert!(parse_geoip(&data, "CN").unwrap().is_empty());
        // prefix 33 for IPv4 also invalid; 32 valid.
        let mk = |prefix: u8| {
            let cidr = [0x0a, 4, 1, 2, 3, 4, 0x10, prefix];
            let mut entry = vec![0x0a, 2, b'C', b'N', 0x12, cidr.len() as u8];
            entry.extend(cidr);
            let mut data = vec![0x0a, entry.len() as u8];
            data.extend(entry);
            data
        };
        assert!(parse_geoip(&mk(33), "CN").unwrap().is_empty());
        assert!(parse_geoip(&mk(32), "CN").unwrap().contains("1.2.3.4/32"));
    }
}

#[cfg(test)]
mod leg_d_fuzz_tests {
    use super::*;

    #[test]
    fn leg_d_fields_fuzz_no_panic() {
        // Deterministic xorshift fuzz: random protobuf-ish bytes
        // must never panic/wrap in fields/parse_geosite/parse_geoip.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..2000 {
            let len = (next() % 128) as usize;
            let data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            for f in fields(&data) {
                let _ = f;
            }
            let _ = parse_geosite(&data, "CN");
            let _ = parse_geoip(&data, "CN");
        }
        // All-0xFF / all-continuation varint walls.
        for data in [vec![0xff; 64], vec![0x0a; 64], vec![0x80; 64]] {
            for f in fields(&data) {
                let _ = f;
            }
            let _ = parse_geoip(&data, "CN");
        }
    }
}

// audit19 regression fixtures (were RED on v202, must stay green)
#[cfg(test)]
mod audit19_cnblock {
    use super::*;
    #[test]
    fn audit19_apnic_ipv4_count_no_wrap() {
        let out = parse_apnic_delegated("apnic|CN|ipv4|255.255.255.0|512|20260101|allocated\n");
        assert!(
            !out.iter().any(|c| c.starts_with("0.0.0.0/")),
            "wrapped past 2^32: {out:?}"
        );
    }
    #[test]
    fn audit19_geosite_suffix_newline_no_acl_injection() {
        fn field(no: u8, payload: &[u8]) -> Vec<u8> {
            let mut v = vec![(no << 3) | 2, payload.len() as u8];
            v.extend_from_slice(payload);
            v
        }
        let mut dom = vec![0x08, 2u8]; // type=2 suffix
        dom.extend(field(2, b"example.com\n[accept_all]"));
        let mut entry = field(1, b"CN");
        entry.extend(field(2, &dom));
        let data = field(1, &entry);
        let sets = parse_geosite(&data, "CN").unwrap();
        let acl = ss_acl_text(&sets, &std::collections::BTreeSet::new(), &[]);
        assert!(
            !acl.contains("\n[accept_all]\n[accept_all]")
                && !sets.suffix.iter().any(|s| s.contains('\n')),
            "newline suffix kept: {:?}",
            sets.suffix
        );
    }
}

// shard-29 (DeepSeek) regression fixtures: RED before the fix,
// must stay green after. Item 6 is the falsified one -- its
// fixture pins the already-correct Tx directory guarantee.
#[cfg(test)]
mod shard29_cnblock {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn root(tag: &str) -> std::path::PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-cnblock-s29-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&r).unwrap();
        r
    }
    fn fld(no: u8, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() < 128);
        let mut v = vec![(no << 3) | 2, payload.len() as u8];
        v.extend_from_slice(payload);
        v
    }
    fn geosite_cn(domains: &[(u8, &str)]) -> Vec<u8> {
        let mut entry = fld(1, b"CN");
        for (ty, val) in domains {
            let mut dom = vec![0x08, *ty];
            dom.extend(fld(2, val.as_bytes()));
            entry.extend(fld(2, &dom));
        }
        fld(1, &entry)
    }
    fn geoip_entry(code: &str, cidrs: &[([u8; 4], u8)]) -> Vec<u8> {
        let mut entry = fld(1, code.as_bytes());
        for (ip, prefix) in cidrs {
            let mut cidr = fld(1, ip);
            cidr.extend([0x10, *prefix]);
            entry.extend(fld(2, &cidr));
        }
        fld(1, &entry)
    }
    fn write_dat_pair(r: &Path, geoip: &[u8]) {
        let dir = r.join("usr/local/share/xray");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("geosite.dat"), geosite_cn(&[(2, "example.cn")])).unwrap();
        fs::write(dir.join("geoip.dat"), geoip).unwrap();
    }

    #[test]
    fn s29_1_apnic_count_overflow_skipped() {
        // start != 0 and count near u64::MAX: start+count must not
        // panic (debug) or wrap past the 2^32 gate (release).
        let out = parse_apnic_delegated(
            "apnic|CN|ipv4|1.0.0.0|18446744073709551615|20260101|allocated\n",
        );
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn s29_2_geoip_cn_empty_not_masked_by_apnic() {
        let r = root("geoipempty");
        write_dat_pair(&r, &geoip_entry("CN", &[]));
        fs::write(
            r.join("usr/local/share/xray/delegated-apnic-latest"),
            "apnic|CN|ipv4|1.0.1.0|256|20260101|allocated\n",
        )
        .unwrap();
        assert!(
            derived_files(&r, "usr/local/share/xray").is_err(),
            "APNIC union masked an empty geoip CN set"
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn s29_3_singbox_loopback_rejected_without_head() {
        let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"off"});
        let mut cfg = json!({"route":{"rules":[]},"outbounds":[]});
        inject_singbox(&mut cfg, true, &policy, "/etc/ddr/cn-block").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(
            rules.iter().any(|r| {
                r.get("action").and_then(|v| v.as_str()) == Some("reject")
                    && r.get("ip_cidr")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| {
                            a.iter().any(|c| c == "127.0.0.0/8") && a.iter().any(|c| c == "::1/128")
                        })
            }),
            "no loopback reject injected: {rules:?}"
        );
        // Strip removes the cn segment; v211 private depth stays.
        inject_singbox(&mut cfg, false, &policy, "/etc/ddr/cn-block").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5, "{cfg}"); // tcp+quic sniff + resolve + dns + private
        assert_eq!(rules[3], sb_local_dns_rule());
        assert_eq!(rules[4]["ip_cidr"], json!(PRIVATE_CIDRS));
        let mut legacy = json!({"route":{"rules":[
            {"ip_cidr":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16",
                        "169.254.0.0/16","100.64.0.0/10","fc00::/7","fe80::/10"],
             "action":"reject"}]},"outbounds":[]});
        inject_singbox(&mut legacy, false, &policy, "/etc/ddr/cn-block").unwrap();
        let rules = legacy["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5, "legacy upgraded to depth: {legacy}");
        assert_eq!(rules[4]["ip_cidr"], json!(PRIVATE_CIDRS));
    }

    #[test]
    fn s29_4_ss_acl_strip_quoted_and_spaced_forms() {
        for form in [
            "--acl '/old/ss.acl'",
            "--acl \"/old/ss.acl\"",
            "--acl  /old/ss.acl",
            "--acl=/old/ss.acl",
            "--acl='/old/ss.acl'",
        ] {
            let r = root("aclstrip");
            let unit = r.join("etc/systemd/system/shadowsocks.service");
            fs::create_dir_all(unit.parent().unwrap()).unwrap();
            fs::write(
                &unit,
                format!("ExecStart=/bin/sh -c 'exec /usr/local/bin/ssserver -c /etc/shadowsocks/config.json {form} >>/var/log/x.log 2>&1'\n"),
            )
            .unwrap();
            wire_ss_unit(&r, None).unwrap();
            let text = fs::read_to_string(&unit).unwrap();
            assert!(
                !text.contains("/old/ss.acl") && !text.contains("--acl"),
                "form {form:?} left residue: {text}"
            );
            // Re-wire on: exactly one --acl, the new path.
            wire_ss_unit(&r, Some("/etc/ddr/cn-block/ss-cn.acl")).unwrap();
            let text = fs::read_to_string(&unit).unwrap();
            assert_eq!(text.matches("--acl").count(), 1, "{text}");
            assert!(text.contains("--acl /etc/ddr/cn-block/ss-cn.acl"), "{text}");
            let _ = fs::remove_dir_all(&r);
        }
    }

    #[test]
    fn s29_5_ss_unit_unwirable_is_error_not_silent_on() {
        // Needle only in a comment / different config path.
        for body in [
            "# -c /etc/shadowsocks/config.json\nExecStart=/usr/local/bin/ssserver -c /etc/other.json\n",
            "ExecStart=/usr/local/bin/ssserver --config /etc/shadowsocks/config.json\n",
        ] {
            let r = root("ssneedle");
            let unit = r.join("etc/systemd/system/shadowsocks.service");
            fs::create_dir_all(unit.parent().unwrap()).unwrap();
            fs::write(&unit, body).unwrap();
            assert!(
                wire_ss_unit(&r, Some("/etc/ddr/cn-block/ss-cn.acl")).is_err(),
                "unwirable unit silently accepted: {body:?}"
            );
            let _ = fs::remove_dir_all(&r);
        }
        // Present but unreadable (a directory where the unit belongs).
        let r = root("ssunreadable");
        fs::create_dir_all(r.join("etc/systemd/system/shadowsocks.service")).unwrap();
        assert!(wire_ss_unit(&r, Some("/etc/ddr/cn-block/ss-cn.acl")).is_err());
        let _ = fs::remove_dir_all(&r);
        // No unit at all: apply_units wires at write time; not an error.
        let r = root("ssnounit");
        assert!(wire_ss_unit(&r, Some("/etc/ddr/cn-block/ss-cn.acl")).is_ok());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn s29_6_sync_derived_dirs_get_h15_modes() {
        // Falsified item: Tx::begin + Tx::write already guarantee
        // etc/ddr 0711 / cn-block 0755. Pin it end-to-end.
        let r = root("dirmodes");
        write_dat_pair(&r, &geoip_entry("CN", &[([1, 2, 3, 0], 24)]));
        fs::create_dir_all(r.join("etc/ddr/cn-block")).unwrap();
        fs::create_dir_all(r.join("etc/shadowsocks")).unwrap();
        fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
        fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true}",
        )
        .unwrap();
        fs::write(r.join("etc/shadowsocks/config.json"), "{}\n").unwrap();
        fs::write(
            r.join("etc/systemd/system/shadowsocks.service"),
            "ExecStart=/bin/sh -c 'exec /usr/local/bin/ssserver -c /etc/shadowsocks/config.json'\n",
        )
        .unwrap();
        fs::set_permissions(r.join("etc/ddr"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            r.join("etc/ddr/cn-block"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        sync_configs(&r).unwrap();
        let mode = |rel: &str| fs::metadata(r.join(rel)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("etc/ddr"), 0o711);
        assert_eq!(mode("etc/ddr/cn-block"), 0o755);
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn s29_7_apnic_unreadable_not_absent() {
        let r = root("apnicbad");
        write_dat_pair(&r, &geoip_entry("CN", &[([1, 2, 3, 0], 24)]));
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true,\"ip_merge_apnic\":true}",
        )
        .unwrap();
        // Present but not a readable regular file.
        fs::create_dir_all(r.join("usr/local/share/xray/delegated-apnic-latest")).unwrap();
        assert!(
            derived_files(&r, "usr/local/share/xray").is_err(),
            "unreadable APNIC file masked as absent"
        );
        let _ = fs::remove_dir_all(&r);
        // Genuinely absent stays a note, not an error.
        let r = root("apnicabsent");
        write_dat_pair(&r, &geoip_entry("CN", &[([1, 2, 3, 0], 24)]));
        let (_, summary) = derived_files(&r, "usr/local/share/xray").unwrap();
        // v229 B4: default off, no fake fusion claim.
        assert!(summary.contains("apnic=off"), "{summary}");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn s29_8_regex_section_header_dropped() {
        let data = geosite_cn(&[
            (2, "example.cn"),
            (1, "[bypass_list]"),
            (1, "#comment"),
            (1, " [proxy_list] "),
            (1, "^[a-z]+\\.cn$"),
        ]);
        let sets = parse_geosite(&data, "CN").unwrap();
        assert!(!sets.regex.contains("[bypass_list]"), "{:?}", sets.regex);
        assert!(!sets.regex.contains("#comment"), "{:?}", sets.regex);
        assert!(!sets.regex.contains(" [proxy_list] "), "{:?}", sets.regex);
        assert!(sets.regex.contains("^[a-z]+\\.cn$"), "{:?}", sets.regex);
        let acl = ss_acl_text(&sets, &BTreeSet::new(), &["hk", "tw", "mo"]);
        assert!(!acl.lines().any(|l| l == "[bypass_list]"), "{acl}");
        // hk/tw/mo stay in the outbound block list (after the header).
        let pos = acl.find("[outbound_block_list]").unwrap();
        assert!(acl[pos..].contains("||hk\n"), "{acl}");
    }

    #[test]
    fn s29_9_outbound_tag_collision_wrong_protocol() {
        let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"off"});
        let mut cfg = json!({"routing":{"rules":[]},
            "outbounds":[{"tag":"direct","protocol":"freedom"},
                         {"tag":"block","protocol":"freedom"}]});
        assert!(inject_xray(&mut cfg, true, &policy).is_err());
        let mut cfg = json!({"routing":{"rules":[]},
            "outbounds":[{"tag":"direct","protocol":"blackhole"},
                         {"tag":"block","protocol":"blackhole"}]});
        assert!(inject_xray(&mut cfg, true, &policy).is_err());
        let mut cfg = json!({"route":{"rules":[]},
            "outbounds":[{"type":"socks","tag":"direct"}]});
        assert!(inject_singbox(&mut cfg, true, &policy, "/etc/ddr/cn-block").is_err());
        // Correct existing outbounds still accepted.
        let mut cfg = json!({"routing":{"rules":[]},
            "outbounds":[{"tag":"direct","protocol":"freedom"},
                         {"tag":"block","protocol":"blackhole"}]});
        assert!(inject_xray(&mut cfg, true, &policy).is_ok());
    }

    #[test]
    fn s29_10_fields_streaming_no_collect() {
        // 100k empty wire-2 fields stream one by one; a corrupt
        // tail errors only when reached, and taking a prefix does
        // not materialise the rest.
        let mut data = Vec::new();
        for _ in 0..100_000 {
            data.extend([0x0a, 0x00]);
        }
        data.extend([0x0a, 0x05, b'x']);
        assert_eq!(fields(&data).take(3).filter(|f| f.is_ok()).count(), 3);
        let mut n_ok = 0;
        let mut saw_err = false;
        for f in fields(&data) {
            match f {
                Ok(_) => n_ok += 1,
                Err(_) => saw_err = true,
            }
        }
        assert_eq!(n_ok, 100_000);
        assert!(saw_err);
    }

    #[test]
    fn s29_12_hy2_geo_parent_without_search_bit_refused() {
        let r = root("hy2parent");
        write_dat_pair(&r, &geoip_entry("CN", &[([1, 2, 3, 0], 24)]));
        for name in ["geoip.dat", "geosite.dat"] {
            fs::set_permissions(
                r.join(format!("usr/local/share/xray/{name}")),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        assert!(check_hy2_geo_readable(&r).is_ok());
        fs::set_permissions(
            r.join("usr/local/share/xray"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let res = check_hy2_geo_readable(&r);
        fs::set_permissions(
            r.join("usr/local/share/xray"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(res.is_err(), "parent without +x passed the gate");
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod arena_c_tests {
    use super::*;
    fn field(no: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![(no << 3) | 2];
        let mut len = payload.len();
        loop {
            let b = (len & 0x7f) as u8;
            len >>= 7;
            if len == 0 {
                v.push(b);
                break;
            }
            v.push(b | 0x80);
        }
        v.extend_from_slice(payload);
        v
    }
    fn geosite(domains: &[(u8, &str)]) -> Vec<u8> {
        let mut entry = field(1, b"CN");
        for (ty, val) in domains {
            let mut dom = vec![0x08, *ty];
            dom.extend(field(2, val.as_bytes()));
            entry.extend(field(2, &dom));
        }
        field(1, &entry)
    }
    fn geoip(code: &str) -> Vec<u8> {
        let mut cidr = field(1, &[203, 0, 113, 0]);
        cidr.extend([0x10, 24]);
        let mut entry = field(1, code.as_bytes());
        entry.extend(field(2, &cidr));
        field(1, &entry)
    }
    fn tdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-arenac-cn-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    #[test]
    fn arena_c_regex_case_preserved() {
        let sets = parse_geosite(
            &geosite(&[
                (1, r"^\D+\.Example\.CN$"),
                (2, "EXAMPLE.COM"),
                (0, "FooBar"),
            ]),
            "CN",
        )
        .unwrap();
        assert!(
            sets.regex.contains(r"^\D+\.Example\.CN$"),
            "{:?}",
            sets.regex
        );
        assert!(sets.suffix.contains("example.com"));
        assert!(sets.keyword.contains("foobar"));
    }
    #[test]
    fn arena_c_apnic_registry_and_status() {
        let text = "apnic|CN|ipv4|1.0.1.0|256|20260101|allocated\n\
                    apnic|CN|ipv4|1.0.2.0|256|20260101|assigned\n\
                    apnic|CN|ipv4|1.0.3.0|256|20260101|reserved\n\
                    apnic|CN|ipv4|1.0.4.0|256|20260101|available\n\
                    ripencc|CN|ipv4|1.0.5.0|256|20260101|allocated\n\
                    apnic|CN|ipv6|2001:db8::|32|20260101|reserved\n";
        let out = parse_apnic_delegated(text);
        assert!(
            out.contains("1.0.1.0/24") && out.contains("1.0.2.0/24"),
            "{out:?}"
        );
        assert_eq!(out.len(), 2, "{out:?}");
    }
    #[test]
    fn arena_c_corrupt_policy_sync_refuses_and_keeps_block() {
        let r = tdir("policy");
        write(&r, "etc/ddr/.cn-block-policy.json", b"{corrupt");
        write(
            &r,
            "usr/local/etc/xray/config.json",
            br#"{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"domainStrategy":"IPOnDemand","rules":[{"type":"field","domain":["geosite:cn"],"outboundTag":"block"}]}}"#,
        );
        assert!(
            sync_configs(&r).is_err(),
            "corrupt policy must not read as off"
        );
        let x = std::fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(x.contains("geosite:cn"), "block stripped: {x}");
        let _ = std::fs::remove_dir_all(&r);
    }
    #[test]
    fn arena_c_broken_symlink_core_config_not_skipped() {
        let r = tdir("brokenlink");
        write(
            &r,
            "etc/ddr/.cn-block-policy.json",
            br#"{"version":1,"cn_block":true}"#,
        );
        std::fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
        std::os::unix::fs::symlink(
            "/nonexistent/xray.json",
            r.join("usr/local/etc/xray/config.json"),
        )
        .unwrap();
        assert!(sync_configs(&r).is_err());
        let _ = std::fs::remove_dir_all(&r);
    }
    #[test]
    fn arena_c_derived_artifacts_refreshed_when_geo_changes() {
        let r = tdir("fresh");
        write(
            &r,
            "etc/ddr/.cn-block-policy.json",
            br#"{"version":1,"cn_block":true}"#,
        );
        write(
            &r,
            "usr/local/share/xray/geosite.dat",
            &geosite(&[(2, "old.example")]),
        );
        write(&r, "usr/local/share/xray/geoip.dat", &geoip("CN"));
        write(&r, "etc/sing-box/config.json", br#"{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}"#);
        sync_configs(&r).unwrap();
        let a = std::fs::read_to_string(r.join("etc/ddr/cn-block/abox-cn.json")).unwrap();
        assert!(a.contains("old.example"), "{a}");
        write(
            &r,
            "usr/local/share/xray/geosite.dat",
            &geosite(&[(2, "new.example")]),
        );
        sync_configs(&r).unwrap();
        let b = std::fs::read_to_string(r.join("etc/ddr/cn-block/abox-cn.json")).unwrap();
        assert!(
            b.contains("new.example") && !b.contains("old.example"),
            "stale derived: {b}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }
}

// Route B (v206, user-approved): Hy2 legacy ACL has no `full:`
// address type (that is Xray syntax; official Hy2 docs list bare
// domain = exact, `suffix:`, `geoip:`, `geosite:`, `all`).
// Binary-verified 2026-12-22 with hysteria v2.14.1 `acl test`:
// direct(full:fonts.googleapis.com) never matched and fell
// through, direct(fonts.googleapis.com) matched exactly, and
// direct(suffix:googleapis.com) matched subdomains. Meanwhile
// geosite:cn includes google-cn, so fonts.googleapis.com /
// gstatic / gvt1 were rejected despite the whitelist. Fix:
// whitelist as bare exact domains plus googleapis/gstatic/gvt1
// suffix direct rules, all before reject(geosite:cn); old
// full:-shaped and new bare/suffix-shaped unmarked blocks both
// recognised as managed for upgrade/strip.
#[cfg(test)]
mod route_b_hy2_acl {
    use super::*;

    fn essential() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }

    #[test]
    fn route_b_hy2_bare_exact_and_google_suffix_before_geosite_cn() {
        let yaml = hy2_acl_yaml(&essential());
        assert!(
            !yaml.contains("direct(full:"),
            "full: is not Hy2 ACL syntax and never matches: {yaml}"
        );
        assert!(
            yaml.contains("    - direct(fonts.googleapis.com)\n"),
            "{yaml}"
        );
        assert!(yaml.contains("    - direct(fonts.gstatic.com)\n"), "{yaml}");
        let geosite_at = yaml.find("reject(geosite:cn)").unwrap();
        for suffix in ["googleapis.com", "gstatic.com", "gvt1.com"] {
            let rule = format!("    - direct(suffix:{suffix})\n");
            let at = yaml
                .find(&rule)
                .unwrap_or_else(|| panic!("missing {rule:?}: {yaml}"));
            assert!(at < geosite_at, "{rule:?} not before geosite:cn: {yaml}");
        }
        // Private reject precedes every whitelist direct (the
        // v213 stub direct(127.0.0.53) is the one exception);
        // whitelist exact rules precede geosite; direct(all) last.
        let first_direct = yaml.find("direct(fonts").unwrap();
        for cidr in PRIVATE_CIDRS {
            assert!(
                yaml.find(&format!("reject({cidr})")).unwrap() < first_direct,
                "private {cidr} after first direct: {yaml}"
            );
        }
        assert!(
            yaml.find("direct(fonts.googleapis.com)").unwrap() < geosite_at,
            "{yaml}"
        );
        let entries: Vec<&str> = yaml
            .lines()
            .filter_map(|l| l.trim().strip_prefix("- "))
            .collect();
        assert_eq!(entries.last(), Some(&"direct(all)"), "{yaml}");
    }

    #[test]
    fn route_b_hy2_whitelist_off_no_google_suffix_exemption() {
        // Tier off means no whitelist exemption on any core; the
        // google suffix rules are whitelist-family and follow it.
        let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"off"});
        let yaml = hy2_acl_yaml(&policy);
        assert!(!yaml.contains("direct(suffix:"), "{yaml}");
        assert!(!yaml.contains("fonts.googleapis.com"), "{yaml}");
        assert!(yaml.contains("reject(geosite:cn)"), "{yaml}");
    }

    #[test]
    fn route_b_hy2_old_full_block_upgrades_and_strips() {
        // Unmarked pre-route-B block (direct(full:...) shape) must
        // be recognised as managed: re-inject upgrades it in
        // place (single acl:, no full: left), strip removes it.
        let old = "listen: :443\nacl:\n  geoip: /usr/local/share/xray/geoip.dat\n  \
                   geosite: /usr/local/share/xray/geosite.dat\n  inline:\n    \
                   - reject(127.0.0.0/8)\n    - direct(full:fonts.googleapis.com)\n    \
                   - direct(full:www.gstatic.com)\n    - reject(geosite:cn)\n    \
                   - reject(geoip:cn)\n    - direct(all)\n";
        let out = inject_hy2_yaml(old, true, &essential()).unwrap();
        assert_eq!(out.matches("\nacl:").count(), 1, "{out}");
        assert!(!out.contains("direct(full:"), "{out}");
        assert!(out.contains("direct(fonts.googleapis.com)"), "{out}");
        assert!(out.contains("direct(suffix:gstatic.com)"), "{out}");
        assert_eq!(inject_hy2_yaml(&out, true, &essential()).unwrap(), out);
        assert_eq!(
            inject_hy2_yaml(old, false, &essential()).unwrap(),
            format!(
                "listen: :443\n{}{}",
                hy2_base_acl_yaml(),
                HY2_OUTBOUNDS_YAML
            )
        );
        assert_eq!(
            inject_hy2_yaml(&out, false, &essential()).unwrap(),
            format!(
                "listen: :443\n{}{}",
                hy2_base_acl_yaml(),
                HY2_OUTBOUNDS_YAML
            )
        );
    }

    #[test]
    fn route_b_hy2_new_unmarked_block_recognised() {
        // New-shape block that lost its markers (truncated copy)
        // must still strip/re-inject instead of refusing forever.
        let marked = inject_hy2_yaml("listen: :443\n", true, &essential()).unwrap();
        let unmarked = marked.replace(HY2_ACL_BEGIN, "").replace(HY2_ACL_END, "");
        assert_eq!(
            inject_hy2_yaml(&unmarked, true, &essential()).unwrap(),
            marked
        );
        assert_eq!(
            inject_hy2_yaml(&unmarked, false, &essential()).unwrap(),
            format!(
                "listen: :443\n{}{}",
                hy2_base_acl_yaml(),
                HY2_OUTBOUNDS_YAML
            )
        );
    }

    #[test]
    fn route_b_hy2_foreign_direct_entries_still_unmanaged() {
        // Bare/suffix direct entries outside our whitelist/google
        // suffix set are a genuinely unmanaged acl: refuse, never
        // silently swallow the operator's rules.
        for entry in [
            "direct(example.com)",
            "direct(suffix:example.com)",
            "direct(full:example.com)",
        ] {
            let text = format!(
                "listen: :443\nacl:\n  inline:\n    - {entry}\n    \
                 - reject(geosite:cn)\n    - direct(all)\n"
            );
            assert!(
                inject_hy2_yaml(&text, true, &essential()).is_err(),
                "foreign {entry} swallowed as managed"
            );
        }
    }
}

// Shared suffix exemptions + private-space completion + SS
// subtraction + fleet hand-written block compatibility
// (2026-12-22 mis-kill audit Tier 1). Fixtures simulate each
// core's first-match semantics over a geosite:cn stand-in that
// contains the mis-killed names and the must-stay-blocked ones.
#[cfg(test)]
mod exempt_suffix_tests {
    use super::*;

    fn full() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"full","block_ads":true})
    }
    fn off() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"off"})
    }
    /// geosite:cn stand-in: mis-killed functional names plus
    /// mainland/ad names that must stay blocked.
    fn geosite_cn_hit(host: &str) -> bool {
        const FULL: &[&str] = &[
            "fonts.googleapis.com",
            "csi.gstatic.com",
            "cl1.apple.com",
            "cn.bing.com",
            "doubleclick.net",
        ];
        const SUFFIX: &[&str] = &[
            "baidu.com",
            "googleapis.com",
            "gstatic.com",
            "dl.delivery.mp.microsoft.com",
            "download.prss.microsoft.com",
            "globalsign.com",
            "steampipe.steamcontent.com",
            "mzstatic.com",
            // geosite:cn ships the bare TLD suffix: every .cn
            // name hits it, exempt families included.
            "cn",
        ];
        FULL.contains(&host) || SUFFIX.iter().any(|s| under_suffix(host, s))
    }
    const PASS: &[&str] = &[
        "fonts.googleapis.com",
        "foo.googleapis.com",
        "csi.gstatic.com",
        "msedge.sf.dl.delivery.mp.microsoft.com",
        "vscode.download.prss.microsoft.com",
        "ocsp.globalsign.com",
        "cacerts.globalsign.com",
        "alibaba.cdn.steampipe.steamcontent.com",
        "is6-ssl.mzstatic.com",
        // .cn exempt families (2026-12-25): the known
        // mis-killed names plus apex/deep-subdomain shapes.
        "services.googleapis.cn",
        "fonts.googleapis.cn",
        "googleapis.cn",
        "www.gstatic.cn",
        "fonts.gstatic.cn",
        "idmsa.apple.com.cn",
        "api.smoot.apple.com.cn",
        "api.smoot.apple.cn",
        "api-cygni.smoot.apple.cn",
    ];
    const BLOCK: &[&str] = &[
        "www.baidu.com",
        "baidu.com",
        "cn.bing.com",
        "doubleclick.net",
        "evilgoogleapis.com",
        "googleapis.com.evil.example",
        "www.microsoft.com",
        "store.steampowered.com",
        // .cn names that stay blocked: mainland Apple/iCloud
        // bodies, apple-dns.cn, google.cn, ads/user-content,
        // and suffix lookalikes.
        "www.apple.com.cn",
        "store.apple.com.cn",
        "developer.apple.com.cn",
        "www.icloud.com.cn",
        "setup.icloud.com.cn",
        "apple-dns.cn",
        "setup.fe.apple-dns.cn",
        "www.google.cn",
        "doubleclick.cn",
        "lh3.ggpht.cn",
        "evilgoogleapis.cn",
        "googleapisx.cn",
        "evilsmoot.apple.cn",
        "ma-idmsa-prod.apple.com.cn",
        "www.baidu.com.cn",
    ];

    #[test]
    fn private_cidrs_complete() {
        for cidr in [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "198.18.0.0/15",
            "224.0.0.0/4",
            "::/128",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ] {
            assert!(PRIVATE_CIDRS.contains(&cidr), "missing {cidr}");
        }
        assert_eq!(PRIVATE_CIDRS.len(), 33); // B-S02 IPv4-mapped expansion
        assert_eq!(EXEMPT_SUFFIXES.len(), 29); // v229 +downloads/playstation/globalsign/alphassl // +.cn functional families
    }

    #[test]
    fn v211_private_depth_survives_cn_off_and_family_pref() {
        // Xray: on -> UseIPv4v6 patched; off -> private stays.
        let mut cfg = json!({"inbounds":[],"outbounds":[
            {"tag":"direct","protocol":"freedom"},
            {"tag":"block","protocol":"blackhole"}],
            "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":["geosite:category-ads-all"],"outboundTag":"block"}]}});
        inject_xray(&mut cfg, true, &full()).unwrap();
        assert_eq!(
            cfg["outbounds"][0]["settings"]["domainStrategy"],
            json!("UseIPv4v6")
        );
        // Ads rule sits after the whitelist (crashlytics.com
        // is in category-ads-all and must not be mis-killed).
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let wl_at = rules
            .iter()
            .position(|r| r.to_string().contains("domain:crashlytics.com"))
            .unwrap();
        let ads_at = rules
            .iter()
            .position(|r| r.to_string().contains("category-ads-all"))
            .unwrap();
        assert!(wl_at < ads_at, "ads before whitelist: {rules:?}");
        inject_xray(&mut cfg, false, &full()).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert!(
            rules.iter().any(|r| r["ip"] == json!(XRAY_PRIVATE_CIDRS)),
            "private must survive cn off: {rules:?}"
        );
        assert!(
            !rules.iter().any(|r| r.to_string().contains("geosite:cn")),
            "cn segment must be gone: {rules:?}"
        );
        // Re-on: exactly one private rule (no stacking).
        inject_xray(&mut cfg, true, &full()).unwrap();
        let n = cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["ip"] == json!(XRAY_PRIVATE_CIDRS))
            .count();
        assert_eq!(n, 1);
        // sing-box: off leaves private reject.
        let mut sb = json!({"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"final":"direct","rules":[
                {"network":["tcp"],"action":"sniff"},{"action":"resolve"}]}});
        inject_singbox(&mut sb, true, &full(), "/etc/ddr/cn-block").unwrap();
        inject_singbox(&mut sb, false, &full(), "/etc/ddr/cn-block").unwrap();
        let rules = sb["route"]["rules"].as_array().unwrap();
        assert!(
            rules.iter().any(|r| r["ip_cidr"] == json!(PRIVATE_CIDRS)),
            "sb private must survive cn off: {rules:?}"
        );
        // Hy2: base ACL full private + mode 46, on and off;
        // foreign outbounds never duplicated.
        let off_yaml = inject_hy2_yaml("listen: :443\n", false, &full()).unwrap();
        for cidr in PRIVATE_CIDRS {
            assert!(off_yaml.contains(&format!("reject({cidr})")), "{off_yaml}");
        }
        assert!(off_yaml.contains("mode: 46"), "{off_yaml}");
        let on_yaml = inject_hy2_yaml(&off_yaml, true, &full()).unwrap();
        assert_eq!(on_yaml.matches("\noutbounds:").count(), 1, "{on_yaml}");
        assert_eq!(on_yaml.matches("\nacl:").count(), 1, "{on_yaml}");
        let foreign = "listen: :443\noutbounds:\n  - name: mine\n    type: direct\n";
        let kept = inject_hy2_yaml(foreign, false, &full()).unwrap();
        assert_eq!(kept.matches("\noutbounds:").count(), 1, "{kept}");
        assert!(!kept.contains("mode: 46"), "{kept}");
    }

    #[test]
    fn xray_fonts_pass_baidu_blocked_private_first() {
        let mut cfg = json!({"routing":{"rules":[]},"outbounds":[]});
        inject_xray(&mut cfg, true, &full()).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        // Stub exception first, private rule complete next,
        // before any whitelist direct.
        assert_eq!(rules[0], xray_local_dns_rule());
        assert_eq!(rules[1]["ip"], json!(XRAY_PRIVATE_CIDRS));
        assert_eq!(rules[1]["outboundTag"], json!("block"));
        let verdict = |host: &str| -> &'static str {
            for r in rules {
                let Some(domains) = r.get("domain").and_then(|v| v.as_array()) else {
                    continue;
                };
                for d in domains.iter().filter_map(|v| v.as_str()) {
                    let hit = if let Some(f) = d.strip_prefix("full:") {
                        host == f
                    } else if let Some(s) = d.strip_prefix("domain:") {
                        under_suffix(host, s)
                    } else if d == "geosite:cn" {
                        geosite_cn_hit(host)
                    } else {
                        false
                    };
                    if hit {
                        return if r["outboundTag"] == json!("direct") {
                            "direct"
                        } else {
                            "block"
                        };
                    }
                }
            }
            "direct"
        };
        for host in PASS {
            assert_eq!(verdict(host), "direct", "{host} must pass");
        }
        for host in BLOCK {
            let want = if geosite_cn_hit(host) {
                "block"
            } else {
                "direct"
            };
            assert_eq!(verdict(host), want, "{host}");
        }
        assert_eq!(verdict("www.baidu.com"), "block");
        // Tier off: no exemption rule at all.
        let mut cfg = json!({"routing":{"rules":[]},"outbounds":[]});
        inject_xray(&mut cfg, true, &off()).unwrap();
        let text = cfg["routing"]["rules"].to_string();
        assert!(!text.contains("domain:googleapis.com"), "{text}");
        assert!(!text.contains("full:fonts"), "{text}");
        assert!(text.contains("geosite:cn"), "{text}");
    }

    #[test]
    fn singbox_fonts_pass_baidu_blocked_private_first() {
        let mut cfg = json!({"route":{"rules":[]},"outbounds":[]});
        inject_singbox(&mut cfg, true, &full(), "/etc/ddr/cn-block").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        // v230 C4 head trio: tcp sniff, quic sniff, resolve,
        // then stub exception + private reject.
        assert_eq!(rules[0], json!({"network":["tcp"],"action":"sniff"}));
        assert_eq!(rules[1]["sniffer"], json!(["quic"])); // v229 B5
        assert_eq!(rules[2], json!({"action":"resolve"}));
        assert_eq!(rules[3], sb_local_dns_rule());
        assert_eq!(rules[4]["ip_cidr"], json!(PRIVATE_CIDRS));
        assert_eq!(rules[4]["action"], json!("reject"));
        let wl_at = rules
            .iter()
            .position(|r| r.get("domain_suffix").is_some())
            .expect("suffix exemption rule");
        let cn_at = rules
            .iter()
            .position(|r| r.get("rule_set").is_some())
            .expect("abox-cn rule");
        assert!(wl_at < cn_at, "exemption after abox-cn: {rules:?}");
        let suffixes: Vec<&str> = rules[wl_at]["domain_suffix"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(suffixes, EXEMPT_SUFFIXES);
        let verdict = |host: &str| -> &'static str {
            for r in rules {
                if let Some(a) = r.get("domain").and_then(|v| v.as_array()) {
                    if a.iter().any(|d| d.as_str() == Some(host)) {
                        return "direct";
                    }
                }
                if let Some(a) = r.get("domain_suffix").and_then(|v| v.as_array()) {
                    if a.iter()
                        .filter_map(|v| v.as_str())
                        .any(|s| under_suffix(host, s))
                    {
                        return "direct";
                    }
                }
                if r.get("rule_set").is_some() && geosite_cn_hit(host) {
                    return "reject";
                }
            }
            "direct"
        };
        for host in PASS {
            assert_eq!(verdict(host), "direct", "{host} must pass");
        }
        assert_eq!(verdict("www.baidu.com"), "reject");
        assert_eq!(verdict("cn.bing.com"), "reject");
        // Tier off: no domain/domain_suffix exemption rule.
        let mut cfg = json!({"route":{"rules":[]},"outbounds":[]});
        inject_singbox(&mut cfg, true, &off(), "/etc/ddr/cn-block").unwrap();
        assert!(
            !cfg["route"]["rules"].to_string().contains("domain_suffix"),
            "{cfg}"
        );
    }

    #[test]
    fn hy2_same_table_no_wider_private_first() {
        let yaml = hy2_acl_yaml(&full());
        let entries: Vec<&str> = yaml
            .lines()
            .filter_map(|l| l.trim().strip_prefix("- "))
            .collect();
        // Private rejects complete and before the first
        // whitelist direct (stub exception is entry 0).
        assert_eq!(entries[0], "direct(127.0.0.53)");
        let first_direct = entries
            .iter()
            .position(|e| e.starts_with("direct(") && *e != "direct(127.0.0.53)")
            .unwrap();
        for cidr in PRIVATE_CIDRS {
            let rule = format!("reject({cidr})");
            let at = entries.iter().position(|e| *e == rule).expect(&rule);
            assert!(at < first_direct, "{rule} after direct");
        }
        // Suffix set exactly the shared table, before geosite:cn.
        let hy2_suffixes: Vec<&str> = entries
            .iter()
            .filter_map(|e| {
                e.strip_prefix("direct(suffix:")
                    .and_then(|x| x.strip_suffix(')'))
            })
            .collect();
        assert_eq!(hy2_suffixes, EXEMPT_SUFFIXES);
        let geosite_at = entries
            .iter()
            .position(|e| *e == "reject(geosite:cn)")
            .unwrap();
        assert!(entries[..geosite_at].contains(&"direct(fonts.googleapis.com)"));
        assert!(!entries.iter().any(|e| e.contains("baidu")));
        // Tier off emits no suffix exemption.
        assert!(!hy2_acl_yaml(&off()).contains("direct(suffix:"));
    }

    #[test]
    fn three_engines_same_suffix_table() {
        // Xray domain: set == sing-box domain_suffix set == Hy2
        // direct(suffix:) set == EXEMPT_SUFFIXES. Hy2 alone
        // widening (or any core drifting) fails here.
        let mut x = json!({"routing":{"rules":[]},"outbounds":[]});
        inject_xray(&mut x, true, &full()).unwrap();
        let xray: Vec<String> = x["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r.get("domain").and_then(|v| v.as_array()))
            .flatten()
            .filter_map(|d| {
                d.as_str()
                    .and_then(|s| s.strip_prefix("domain:"))
                    .map(|s| s.to_string())
            })
            .collect();
        let table: Vec<String> = EXEMPT_SUFFIXES.iter().map(|s| s.to_string()).collect();
        assert_eq!(xray, table);
    }

    #[test]
    fn ss_subtraction_fonts_out_baidu_kept() {
        let mut sets = GeoSets::default();
        for s in [
            "baidu.com",
            "cn",
            "dl.delivery.mp.microsoft.com",
            "googleapis.com",
            "microsoft.com",
            "steampipe.steamcontent.com",
        ] {
            sets.suffix.insert(s.to_string());
        }
        for f in [
            "fonts.googleapis.com",
            "csi.gstatic.com",
            "www.baidu.com",
            "download.microsoft.com",
            "ocsp.globalsign.com",
        ] {
            sets.full.insert(f.to_string());
        }
        sets.keyword.insert("google".to_string());
        sets.regex
            .insert(r"r[0-9]+---sn-\w+\.googlevideo\.com".to_string());
        sets.cidrs.insert("203.0.113.0/24".to_string());
        let wl = effective_whitelist(&full());
        let (acl, (sub_full, sub_suffix)) =
            ss_acl_text_exempt(&sets, &BTreeSet::new(), &[], &wl, EXEMPT_SUFFIXES);
        // Subtracted: fonts/csi (exempt suffix), download.microsoft
        // + ocsp.globalsign (whitelist exact / exempt suffix).
        for gone in [
            "|fonts.googleapis.com\n",
            "|csi.gstatic.com\n",
            "|download.microsoft.com\n",
            "|ocsp.globalsign.com\n",
            "||dl.delivery.mp.microsoft.com\n",
            "||googleapis.com\n",
            "||steampipe.steamcontent.com\n",
        ] {
            assert!(!acl.contains(gone), "{gone:?} not subtracted:\n{acl}");
        }
        assert_eq!((sub_full, sub_suffix), (4, 3));
        // Kept: baidu suffix+full, parent suffix containing a
        // whitelist host, keyword and regex (cannot carve),
        // geoip CIDR, complete private set before domain rules.
        for kept in [
            "||baidu.com\n",
            "|www.baidu.com\n",
            "||microsoft.com\n",
            ".*google.*\n",
            "googlevideo",
            "203.0.113.0/24\n",
        ] {
            assert!(acl.contains(kept), "{kept:?} missing:\n{acl}");
        }
        for cidr in PRIVATE_CIDRS {
            if *cidr == "127.0.0.0/8" {
                // v213 split around the stub resolver.
                assert!(!acl.lines().any(|l| l == *cidr), "{acl}");
                assert!(acl.contains("127.0.0.52/32\n"), "{acl}");
            } else if *cidr == "::ffff:7f00:0/104" {
                // v214 mapped split around the stub resolver.
                assert!(!acl.lines().any(|l| l == *cidr), "{acl}");
                assert!(acl.contains("::ffff:7f00:34/128\n"), "{acl}");
            } else {
                assert!(acl.contains(&format!("{cidr}\n")), "private {cidr}:\n{acl}");
            }
        }
        assert!(
            acl.find("224.0.0.0/4").unwrap() < acl.find("||baidu.com").unwrap(),
            "private not first:\n{acl}"
        );
        // .cn exempt families: allow section BEFORE the block
        // section (load-bearing on ss-rust 1.23.0), carrying
        // only the five .cn suffixes; ||cn itself replaced by
        // the complement regexes, never kept (block is checked
        // before allow, so a kept ||cn would nullify them).
        let allow_at = acl.find("[outbound_allow_list]").expect("allow section");
        let block_at = acl.find("[outbound_block_list]").expect("block section");
        assert!(allow_at < block_at, "allow after block:\n{acl}");
        for e in [
            "googleapis.cn",
            "gstatic.cn",
            "idmsa.apple.com.cn",
            "smoot.apple.com.cn",
            "smoot.apple.cn",
        ] {
            let at = acl.find(&format!("||{e}\n")).expect(e);
            assert!(allow_at < at && at < block_at, "{e} not in allow:\n{acl}");
        }
        assert!(!acl.contains("||googleapis.com\n"), "{acl}");
        assert!(!acl.contains("\n||cn\n"), "bare ||cn kept:\n{acl}");
        let patterns = tld_complement_patterns(
            "cn",
            &[
                "googleapis.cn",
                "gstatic.cn",
                "idmsa.apple.com.cn",
                "smoot.apple.com.cn",
                "smoot.apple.cn",
            ],
        );
        assert_eq!(patterns.len(), 8, "{patterns:?}");
        for p in &patterns {
            assert!(
                acl.contains(&format!("{p}\n")),
                "pattern {p} missing:\n{acl}"
            );
        }
        // Apex lines pin the complement shape: non-terminal
        // nodes blocked at apex, exempt apexes never emitted.
        for apex in [
            "^cn$\n",
            "^apple\\.cn$\n",
            "^com\\.cn$\n",
            "^apple\\.com\\.cn$\n",
        ] {
            assert!(acl.contains(apex), "apex {apex:?} missing:\n{acl}");
        }
        assert!(!acl.contains("^googleapis\\.cn$"), "{acl}");
        assert!(!acl.contains("^smoot\\.apple\\.cn$"), "{acl}");
        // Tier off subtracts nothing and emits no allow section:
        // ||cn stays as the plain TLD block.
        let (acl_off, sub_off) = ss_acl_text_exempt(
            &sets,
            &BTreeSet::new(),
            &[],
            &effective_whitelist(&off()),
            effective_exempt_suffixes(&off()),
        );
        assert_eq!(sub_off, (0, 0));
        assert!(acl_off.contains("|fonts.googleapis.com\n"), "{acl_off}");
        assert!(acl_off.contains("\n||cn\n"), "{acl_off}");
        assert!(!acl_off.contains("[outbound_allow_list]"), "{acl_off}");
    }

    #[test]
    fn ss_cn_complement_patterns_exact() {
        // Pin the generated complement: any drift here changes
        // which .cn names SS blocks, so it must be reviewed
        // against the pass/block matrix, not just re-blessed.
        let patterns = tld_complement_patterns(
            "cn",
            &[
                "googleapis.cn",
                "gstatic.cn",
                "idmsa.apple.com.cn",
                "smoot.apple.com.cn",
                "smoot.apple.cn",
            ],
        );
        assert_eq!(
            patterns,
            vec![
                r"^(.+\.)?(?:|[^.acg][^.]*|a(?:|[^.p][^.]*|p(?:|[^.p][^.]*|p(?:|[^.l][^.]*|l(?:|[^.e][^.]*|e[^.]+))))|c(?:|[^.o][^.]*|o(?:|[^.m][^.]*|m[^.]+))|g(?:|[^.os][^.]*|o(?:|[^.o][^.]*|o(?:|[^.g][^.]*|g(?:|[^.l][^.]*|l(?:|[^.e][^.]*|e(?:|[^.a][^.]*|a(?:|[^.p][^.]*|p(?:|[^.i][^.]*|i(?:|[^.s][^.]*|s[^.]+))))))))|s(?:|[^.t][^.]*|t(?:|[^.a][^.]*|a(?:|[^.t][^.]*|t(?:|[^.i][^.]*|i(?:|[^.c][^.]*|c[^.]+)))))))\.cn$",
                r"^cn$",
                r"^(.+\.)?(?:|[^.s][^.]*|s(?:|[^.m][^.]*|m(?:|[^.o][^.]*|o(?:|[^.o][^.]*|o(?:|[^.t][^.]*|t[^.]+)))))\.apple\.cn$",
                r"^apple\.cn$",
                r"^(.+\.)?(?:|[^.a][^.]*|a(?:|[^.p][^.]*|p(?:|[^.p][^.]*|p(?:|[^.l][^.]*|l(?:|[^.e][^.]*|e[^.]+)))))\.com\.cn$",
                r"^com\.cn$",
                r"^(.+\.)?(?:|[^.is][^.]*|i(?:|[^.d][^.]*|d(?:|[^.m][^.]*|m(?:|[^.s][^.]*|s(?:|[^.a][^.]*|a[^.]+))))|s(?:|[^.m][^.]*|m(?:|[^.o][^.]*|o(?:|[^.o][^.]*|o(?:|[^.t][^.]*|t[^.]+)))))\.apple\.com\.cn$",
                r"^apple\.com\.cn$",
            ]
        );
    }

    #[test]
    fn osaka_15_suffix_hy2_block_managed() {
        // Fleet hand-written block: bare exact + 15 suffixes
        // (Tier 1 minus globalsign/crashlytics/steampipe),
        // unmarked. Must upgrade in place, not refuse unmanaged.
        let osaka15 = &EXEMPT_SUFFIXES[..15];
        let mut text = String::from(
            "listen: :443\nacl:\n  geoip: /usr/local/share/xray/geoip.dat\n  \
             geosite: /usr/local/share/xray/geosite.dat\n  inline:\n    \
             - reject(127.0.0.0/8)\n    - reject(10.0.0.0/8)\n    \
             - direct(fonts.googleapis.com)\n",
        );
        for s in osaka15 {
            text.push_str(&format!("    - direct(suffix:{s})\n"));
        }
        text.push_str("    - reject(geosite:cn)\n    - reject(geoip:cn)\n    - direct(all)\n");
        let out = inject_hy2_yaml(&text, true, &full()).unwrap();
        assert_eq!(out.matches("\nacl:").count(), 1, "{out}");
        assert!(out.contains("direct(suffix:globalsign.com)"), "{out}");
        assert_eq!(inject_hy2_yaml(&out, true, &full()).unwrap(), out);
        assert_eq!(
            inject_hy2_yaml(&text, false, &full()).unwrap(),
            format!(
                "listen: :443\n{}{}",
                hy2_base_acl_yaml(),
                HY2_OUTBOUNDS_YAML
            )
        );
        assert_eq!(
            inject_hy2_yaml(&out, false, &full()).unwrap(),
            format!(
                "listen: :443\n{}{}",
                hy2_base_acl_yaml(),
                HY2_OUTBOUNDS_YAML
            )
        );
    }

    #[test]
    fn oregon_198_full_hy2_block_managed() {
        // Fleet legacy block: all 198 as direct(full:...) (never
        // matched in Hy2). Recognised, upgraded, stripped.
        let mut text = String::from("listen: :443\nacl:\n  inline:\n    - reject(127.0.0.0/8)\n");
        for d in WHITELIST_ESSENTIAL.iter().chain(WHITELIST_SUGGESTED.iter()) {
            text.push_str(&format!("    - direct(full:{d})\n"));
        }
        text.push_str("    - reject(geosite:cn)\n    - reject(geoip:cn)\n    - direct(all)\n");
        let out = inject_hy2_yaml(&text, true, &full()).unwrap();
        assert_eq!(out.matches("\nacl:").count(), 1, "{out}");
        assert!(!out.contains("direct(full:"), "{out}");
        assert!(out.contains("direct(fonts.googleapis.com)"), "{out}");
        assert_eq!(
            inject_hy2_yaml(&text, false, &full()).unwrap(),
            format!(
                "listen: :443\n{}{}",
                hy2_base_acl_yaml(),
                HY2_OUTBOUNDS_YAML
            )
        );
    }

    #[test]
    fn xray_manual_domain_rule_replaced_not_left_dead() {
        // Hand-written domain: exemption (plus a mixed full:)
        // sitting after an old block segment: inject replaces it
        // with the managed rule before geosite:cn; strip removes
        // every managed shape, leaving only foreign rules.
        let manual_domains: Vec<String> = EXEMPT_SUFFIXES[..15]
            .iter()
            .map(|s| format!("domain:{s}"))
            .chain(["full:fonts.googleapis.com".to_string()])
            .collect();
        let mut cfg = json!({"routing":{"domainStrategy":"IPOnDemand","rules":[
            {"type":"field","ip":PRIVATE_CIDRS_LEGACY,"outboundTag":"block"},
            {"type":"field","domain":["geosite:cn"],"outboundTag":"block"},
            {"type":"field","domain":manual_domains,"outboundTag":"direct"},
            {"type":"field","domain":["domain:example.org"],"outboundTag":"direct"}
        ]},"outbounds":[]});
        inject_xray(&mut cfg, true, &full()).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0], xray_local_dns_rule());
        assert_eq!(
            rules[1]["ip"],
            json!(XRAY_PRIVATE_CIDRS),
            "legacy private upgraded"
        );
        let wl_rules: Vec<&Value> = rules
            .iter()
            .filter(|r| r["outboundTag"] == json!("direct"))
            .collect();
        // Stub exception + managed exemption + foreign rule.
        assert_eq!(wl_rules.len(), 3, "{rules:?}");
        let geosite_at = rules
            .iter()
            .position(|r| r.to_string().contains("geosite:cn"))
            .unwrap();
        let managed_at = rules
            .iter()
            .position(|r| r.to_string().contains("domain:globalsign.com"))
            .unwrap();
        assert!(
            managed_at < geosite_at,
            "exemption dead behind block: {rules:?}"
        );
        inject_xray(&mut cfg, false, &full()).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        // v211: private depth stays; stub exception, private
        // reject, opt-in ads (block_ads in full()) and foreign.
        assert_eq!(rules.len(), 4, "strip left managed residue: {rules:?}");
        assert_eq!(rules[0], xray_local_dns_rule());
        assert_eq!(rules[1]["ip"], json!(XRAY_PRIVATE_CIDRS));
        assert!(rules.iter().any(|r| r.to_string().contains("example.org")));
    }

    #[test]
    fn singbox_manual_domain_suffix_and_legacy_private() {
        let mut cfg = json!({"route":{"rules":[
            {"ip_cidr":PRIVATE_CIDRS_LEGACY,"action":"reject"},
            {"rule_set":["abox-cn"],"action":"reject"},
            {"domain_suffix":EXEMPT_SUFFIXES[..15],"outbound":"direct"}
        ]},"outbounds":[]});
        inject_singbox(&mut cfg, true, &full(), "/etc/ddr/cn-block").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0], json!({"network":["tcp"],"action":"sniff"}));
        assert_eq!(rules[1]["sniffer"], json!(["quic"]));
        assert_eq!(rules[2], json!({"action":"resolve"}));
        assert_eq!(rules[3], sb_local_dns_rule());
        assert_eq!(rules[4]["ip_cidr"], json!(PRIVATE_CIDRS));
        assert_eq!(
            rules
                .iter()
                .filter(|r| r.get("domain_suffix").is_some())
                .count(),
            1,
            "manual suffix rule stacked: {rules:?}"
        );
        inject_singbox(&mut cfg, false, &full(), "/etc/ddr/cn-block").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5, "v211 private depth stays: {cfg}");
        assert_eq!(rules[4]["ip_cidr"], json!(PRIVATE_CIDRS));
    }

    #[test]
    fn hy2_foreign_suffix_error_names_entry() {
        let text = "listen: :443\nacl:\n  inline:\n    \
                    - direct(suffix:example.com)\n    \
                    - reject(geosite:cn)\n    - direct(all)\n";
        let err = inject_hy2_yaml(text, true, &full()).unwrap_err();
        assert!(
            err.to_string().contains("direct(suffix:example.com)"),
            "{err}"
        );
    }
}

#[cfg(test)]
mod neon_ch_tests {
    use super::*;

    #[test]
    fn h03_strip_keeps_ipondemand_with_loopback_head() {
        let mut cfg = json!({"routing":{"domainStrategy":"IPOnDemand","rules":[
            {"type":"field","ip":["127.0.0.0/8","::1/128"],"outboundTag":"block"},
            {"type":"field","domain":["geosite:cn"],"outboundTag":"block"}
        ]}});
        inject_xray(&mut cfg, false, &json!({})).unwrap();
        assert_eq!(
            cfg["routing"]["domainStrategy"],
            json!("IPOnDemand"),
            "H-03: AsIs would let domain->loopback bypass the ip head"
        );
    }

    #[test]
    fn h04_hy2_strip_leaves_base_acl_single_key() {
        let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"essential"});
        // Fresh native config shape (base ACL from core).
        let native = format!(
            "listen: :443\n{}{}",
            hy2_base_acl_yaml(),
            HY2_OUTBOUNDS_YAML
        );
        let on = inject_hy2_yaml(&native, true, &policy).unwrap();
        assert_eq!(on.matches("\nacl:").count(), 1, "{on}");
        assert!(on.contains("reject(geosite:cn)"), "{on}");
        let off = inject_hy2_yaml(&on, false, &policy).unwrap();
        assert_eq!(off, native, "strip must restore base ACL exactly");
        assert!(off.contains("reject(127.0.0.0/8)"), "{off}");
        // Bare config gains the base ACL on strip, idempotently.
        let off2 = inject_hy2_yaml("listen: :443\n", false, &policy).unwrap();
        assert_eq!(off2, native);
        assert_eq!(inject_hy2_yaml(&off2, false, &policy).unwrap(), off2);
        // Foreign acl untouched on strip.
        let foreign = "listen: :443\nacl:\n  inline:\n    - direct(all)\n";
        assert_eq!(inject_hy2_yaml(foreign, false, &policy).unwrap(), foreign);
    }
}

#[cfg(test)]
mod sweep_v210_b_cnblock {
    use super::*;
    #[test]
    fn bad_shapes_fail_closed() {
        let pol = json!({"enabled":true});
        for mut cfg in [
            json!({"routing":{"rules":"foreign"}}),
            json!({"routing":"foreign"}),
            json!({"outbounds":"foreign","routing":{"rules":[]}}),
        ] {
            let before = cfg.clone();
            assert!(inject_xray(&mut cfg, true, &pol).is_err(), "{before}");
        }
        for mut cfg in [
            json!({"route":{"rules":{}}}),
            json!({"route":{"rule_set":"foreign"}}),
            json!({"route":"foreign"}),
        ] {
            assert!(inject_singbox(&mut cfg, true, &pol, "/etc/ddr/cn-block").is_err());
        }
        // duplicate outbound tag
        let mut cfg = json!({"routing":{"rules":[]},
            "outbounds":[{"protocol":"freedom","tag":"direct"},
                         {"protocol":"freedom","tag":"direct"}]});
        assert!(inject_xray(&mut cfg, true, &pol).is_err());
    }
    #[test]
    fn hy2_acl_odd_shapes_refused_not_duplicated() {
        let pol = json!({"enabled":true});
        for text in [
            "listen: :443\n  acl:\n    inline: []\n",
            "listen: :443\n\"acl\":\n  inline: []\n",
        ] {
            assert!(inject_hy2_yaml(text, true, &pol).is_err(), "{text}");
        }
        // marker inside a comment/string is not a managed block
        let text = "listen: :443\n# see # A-Box cn-block begin (managed)\nfoo: bar\n";
        let out = inject_hy2_yaml(text, false, &pol).unwrap();
        assert!(out.contains("foo: bar"), "{out}");
        // path substring in comment does not make acl managed
        assert!(!acl_block_is_managed(
            "acl:\n  # /etc/hysteria/abox-cn.acl\n  inline:\n    - direct(all)\n"
        ));
    }
    #[test]
    fn geoip_host_bits_masked() {
        let cidr = [0x0a, 4, 1, 2, 3, 4, 0x10, 24];
        let mut entry = vec![0x0a, 2, b'C', b'N', 0x12, cidr.len() as u8];
        entry.extend(cidr);
        let mut data = vec![0x0a, entry.len() as u8];
        data.extend(entry);
        assert!(parse_geoip(&data, "CN").unwrap().contains("1.2.3.0/24"));
    }
}

#[cfg(test)]
mod round2_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r2_2_xray_direct_settings_nonobject_err_not_panic() {
        let mut cfg = json!({"routing":{"rules":[]},
            "outbounds":[{"protocol":"freedom","tag":"direct","settings":"x"}]});
        assert!(inject_xray(&mut cfg, true, &pol()).is_err());
        let mut cfg = json!({"routing":{"rules":[]},
            "outbounds":[{"protocol":"freedom","tag":"direct","settings":[]}]});
        assert!(inject_xray(&mut cfg, true, &pol()).is_err());
    }
    #[test]
    fn r2_5_truncated_base_acl_strips_and_reinjects() {
        let base = hy2_base_acl_yaml().replace(HY2_BASE_ACL_END, "");
        let text = format!("listen: :443\n{base}");
        let on = inject_hy2_yaml(&text, true, &pol()).unwrap();
        assert!(on.contains("reject(geosite:cn)"), "{on}");
        assert_eq!(on.matches("\nacl:").count(), 1, "{on}");
        let off = inject_hy2_yaml(&text, false, &pol()).unwrap();
        assert!(off.contains(HY2_BASE_ACL_END), "{off}");
    }
    #[test]
    fn r2_6_nested_acl_outbounds_keys_ignored() {
        let text = "listen: :443\nmasquerade:\n  proxy:\n    acl: x\nfoo:\n  outbounds: bar\n";
        let on = inject_hy2_yaml(text, true, &pol()).unwrap();
        assert!(on.contains("reject(geosite:cn)"), "{on}");
        assert!(on.contains("mode: 46"), "{on}");
        // Top-level foreign acl still refuses.
        let foreign = "listen: :443\nacl:\n  inline:\n    - direct(example.com)\n";
        assert!(inject_hy2_yaml(foreign, true, &pol()).is_err());
    }
}

#[cfg(test)]
mod local_dns_tests {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn local_dns_exception_all_cores() {
        // Xray on: dns rule before private, port-scoped, idempotent.
        let mut cfg = json!({"routing":{"rules":[]},"outbounds":[]});
        inject_xray(&mut cfg, true, &pol()).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let dns = rules
            .iter()
            .position(|r| *r == xray_local_dns_rule())
            .unwrap();
        let priv_at = rules
            .iter()
            .position(|r| {
                r.get("ip")
                    .is_some_and(|v| v.to_string().contains("127.0.0.0/8"))
            })
            .unwrap();
        assert!(dns < priv_at, "{rules:?}");
        assert_eq!(xray_local_dns_rule()["port"], json!("53"));
        let once = cfg.clone();
        inject_xray(&mut cfg, true, &pol()).unwrap();
        assert_eq!(cfg, once);
        // Off: exception stays with private reject.
        inject_xray(&mut cfg, false, &pol()).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert!(rules.contains(&xray_local_dns_rule()), "{rules:?}");
        // Xray freedom finalRules stub allow after inject.
        let direct = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "direct")
            .unwrap();
        assert_eq!(
            direct["settings"]["finalRules"][0],
            xray_local_dns_final_rule()
        );
        // Sing-box on/off.
        let mut cfg = json!({"route":{"rules":[]},"outbounds":[]});
        inject_singbox(&mut cfg, true, &pol(), "/etc/ddr/cn-block").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let dns = rules
            .iter()
            .position(|r| *r == sb_local_dns_rule())
            .unwrap();
        let priv_at = rules
            .iter()
            .position(|r| r.get("action").and_then(|v| v.as_str()) == Some("reject"))
            .unwrap();
        assert!(dns < priv_at, "{rules:?}");
        inject_singbox(&mut cfg, false, &pol(), "/etc/ddr/cn-block").unwrap();
        assert!(cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .contains(&sb_local_dns_rule()));
        // Hy2 base + cn: direct(127.0.0.53) before reject(127/8).
        for yaml in [hy2_base_acl_yaml(), hy2_acl_yaml(&pol())] {
            let d = yaml.find("direct(127.0.0.53)").unwrap();
            let r = yaml.find("reject(127.0.0.0/8)").unwrap();
            assert!(d < r, "{yaml}");
        }
        // SS: split, no bare 127.0.0.0/8, .52/.54 blocked.
        let sets = GeoSets::default();
        let (text, _) = ss_acl_text_exempt(&sets, &BTreeSet::new(), &[], &[], &[]);
        assert!(!text.lines().any(|l| l == "127.0.0.0/8"), "{text}");
        assert!(text.lines().any(|l| l == "127.0.0.52/32"));
        assert!(text.lines().any(|l| l == "127.0.0.54/31"));
        assert!(!text.lines().any(|l| l == "127.0.0.53/32"));
        // Mapped range split too (ss-rust v4 match).
        assert!(!text.lines().any(|l| l == "::ffff:7f00:0/104"), "{text}");
        assert!(text.lines().any(|l| l == "::ffff:7f00:34/128"));
        assert!(text.lines().any(|l| l == "::ffff:7f00:36/127"));
    }
}

#[cfg(test)]
mod round4_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r4_3_spaced_quoted_managed_acl_refused() {
        // R6-2/R6-3 supersede strip-like-plain: managed shape
        // under a spaced/quoted header is not ownership and
        // refuses by name; only the exact generated first
        // line strips.
        for head in ["acl :", "\"acl\" :", "'acl':"] {
            let text = format!(
                "listen: :443\n{head}\n  inline:\n    - reject(127.0.0.0/8)\n    - reject(geosite:cn)\n    - direct(all)\n"
            );
            let err = inject_hy2_yaml(&text, true, &pol()).unwrap_err();
            assert!(err.to_string().contains("acl"), "{head}: {err}");
        }
        // Foreign acl under spaced header still refuses.
        let foreign = "listen: :443\nacl :\n  inline:\n    - direct(example.com)\n";
        assert!(inject_hy2_yaml(foreign, true, &pol()).is_err());
    }
}

#[cfg(test)]
mod round5_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r5_2_comment_or_suffix_acl_not_managed() {
        // B-C27: a comment/suffix mentioning our acl path is
        // not ownership; foreign acl must refuse, not strip.
        for text in [
            "listen: :443\nacl: # file: /etc/hysteria/abox-cn.acl\n  inline:\n    - direct(example.com)\n",
            "listen: :443\nacl : # file: /etc/hysteria/abox-cn.acl\n  inline:\n    - direct(example.com)\n",
            "listen: :443\nacl: file: /etc/hysteria/abox-cn.acl.bak\n",
        ] {
            assert!(
                inject_hy2_yaml(text, true, &pol()).is_err(),
                "foreign acl must refuse: {text}"
            );
        }
        // R6-2: spaced/quoted file forms are not the exact
        // generated first line: refuse, never strip. (The
        // exact form stripping is pinned in round6.)
        for head in [
            "acl : file: /etc/hysteria/abox-cn.acl",
            "\"acl\": file: /etc/hysteria/abox-cn.acl",
            "acl: file: \"/etc/hysteria/abox-cn.acl\"",
        ] {
            let text = format!("listen: :443\n{head}\n");
            assert!(
                inject_hy2_yaml(&text, true, &pol()).is_err(),
                "variant file form must refuse: {head}"
            );
        }
    }
    #[test]
    fn r5_3_flow_comma_no_space_and_bom_acl_refuse() {
        // Foreign flow acl with no space after the comma, and
        // a BOM-headed foreign acl, must not get a second acl:.
        for text in [
            "{listen: \":443\",acl: {inline: [direct(example.com)]}}\n",
            "\u{feff}acl:\n  inline:\n    - direct(example.com)\nlisten: :443\n",
        ] {
            assert!(
                inject_hy2_yaml(text, true, &pol()).is_err(),
                "foreign acl must refuse: {text:?}"
            );
        }
    }
}

#[cfg(test)]
mod round6_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r6_2_file_line_position_not_ownership() {
        for text in [
            "listen: :443\nacl:\n  inline:\n    - direct(example.com)\n  other:\n    file: /etc/hysteria/abox-cn.acl\n",
            "listen: :443\nacl:\n  inline:\n    - direct(example.com)\n  file: /etc/hysteria/abox-cn.acl\n",
            "listen: :443\nacl: file: /etc/hysteria/abox-cn.acl\n  other: x\n",
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n    - direct(all)\n  other: x\n",
        ] {
            assert!(inject_hy2_yaml(text, true, &pol()).is_err(), "on: {text}");
            assert_eq!(inject_hy2_yaml(text, false, &pol()).unwrap(), text, "off: {text}");
        }
        // Exact generated file forms still strip: single-line
        // and the exact two-line Bash form with nothing else.
        for text in [
            "listen: :443\nacl: file: /etc/hysteria/abox-cn.acl\n",
            "listen: :443\nacl:\n  file: /etc/hysteria/abox-cn.acl\n",
        ] {
            let on = inject_hy2_yaml(text, true, &pol()).unwrap();
            assert_eq!(on.matches("\nacl:").count(), 1, "{on}");
            assert!(on.contains("reject(geoip:cn)"), "{on}");
        }
    }
    #[test]
    fn r6_3_acl_outbounds_variants_named_refuse() {
        for text in [
            "listen: :443\n? acl\n: {inline: [direct(example.com)]}\n",
            "listen: :443\n\"ac\\u006c\":\n  inline:\n    - direct(example.com)\n",
            "{listen: ':443', ? acl : {inline: [direct(example.com)]}}\n",
            "listen: :443\nacl :\n  inline:\n    - direct(example.com)\n",
            "listen: :443\n\"acl\":\n  inline:\n    - direct(example.com)\n",
            "\u{feff}acl:\n  inline:\n    - direct(example.com)\nlisten: :443\n",
            "listen: :443\n  acl:\n    inline: []\n",
        ] {
            for on in [true, false] {
                let err = inject_hy2_yaml(text, on, &pol()).unwrap_err();
                assert!(err.to_string().contains("acl"), "{on} {text:?}: {err}");
            }
        }
        for text in [
            "listen: :443\n? outbounds\n: []\n",
            "listen: :443\n\"out\\u0062ounds\": []\n",
            "{listen: ':443', ? outbounds : []}\n",
            "listen: :443\noutbounds : []\n",
            "listen: :443\n'outbounds': []\n",
            "\u{feff}outbounds: []\nlisten: :443\n",
            "listen: :443\n  outbounds: []\n",
        ] {
            for on in [true, false] {
                let err = inject_hy2_yaml(text, on, &pol()).unwrap_err();
                assert!(
                    err.to_string().contains("outbounds"),
                    "{on} {text:?}: {err}"
                );
            }
        }
        // Plain foreign outbounds still kept (no duplicate append);
        // clearly nested variant keys are not top-level.
        let text = "listen: :443\noutbounds:\n  - name: mine\n    type: direct\n";
        let on = inject_hy2_yaml(text, true, &pol()).unwrap();
        assert_eq!(on.matches("\noutbounds:").count(), 1, "{on}");
        let nested =
            "listen: :443\nmasquerade:\n  proxy:\n    \"acl\": x\nfoo:\n  'outbounds': bar\n";
        let on = inject_hy2_yaml(nested, true, &pol()).unwrap();
        assert!(on.contains("reject(geosite:cn)"), "{on}");
        assert!(on.contains("mode: 46"), "{on}");
    }
}

#[cfg(test)]
mod round7_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r7_hy2_exotic_shapes_named_refuse_both_directions() {
        for text in [
            "{listen: ':443', ?\nacl\n: {inline: ['direct(example.com)']}}\n",
            "{listen: ':443',\noutbounds: [{name: mine, type: direct}]}\n",
            "{listen: ':443',\nacl: {inline: ['direct(example.com)']}}\n",
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n# comment\n    - direct(all)\n",
            "{listen: ':443'}\n",
            "listen: :443\nbandwidth: {up: 1,\n  down: 2}\n",
            "listen: :443\n? outbounds\n: []\n",
        ] {
            for on in [true, false] {
                let err = inject_hy2_yaml(text, on, &pol()).unwrap_err();
                assert!(
                    err.to_string().contains("non-generated"),
                    "{on} {text:?}: {err}"
                );
            }
        }
        // Plain foreign outbounds + section comment still work.
        let text = "listen: :443\noutbounds:\n  - name: mine\n    type: direct\n# section comment\nbandwidth:\n  up: 1\n";
        let on = inject_hy2_yaml(text, true, &pol()).unwrap();
        assert_eq!(on.matches("\noutbounds:").count(), 1, "{on}");
        assert!(on.contains("# section comment"), "{on}");
    }
}
#[cfg(test)]
mod round8_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r8_whitelist_gate_named_refuse_both_directions() {
        // R8-1 outbounds/acl inside anchor multi-line scalar,
        // R8-2 lone CR acl/outbounds, R8-4 deep anchor + merge,
        // plus anchor/alias/tag/block/flow/explicit class.
        for (text, shape) in [
            ("listen: :443\nnote: &a \"x\noutbounds:\n  - name: mine\n    type: direct\"\n", "anchor"),
            ("listen: :443\nnote: &a \"x\nacl:\n  inline:\n    - reject(geosite:cn)\n    - direct(all)\"\n", "anchor"),
            ("listen: :443\racl: {inline: ['direct(all)']}\r", "lone CR"),
            ("listen: :443\routbounds: [{name: mine, type: direct}]\r", "lone CR"),
            ("listen: :443\nx:\n  y: &a\n    acl: {inline: ['direct(example.com)']}\n<<: *a\n", "anchor"),
            ("listen: :443\nx:\n  - &a\n    outbounds: [{name: mine, type: direct}]\n<<: *a\n", "anchor"),
            ("listen: :443\n<<: *a\n", "merge key"),
            ("listen: :443\nacl: *a\n", "alias"),
            ("listen: :443\nacl: &a\n  inline:\n    - direct(all)\n", "anchor"),
            ("listen: :443\noutbounds: !!seq []\n", "tag"),
            ("listen: :443\nnote: >\n  folded\n", "block scalar"),
            ("listen: :443\nacl: {inline: ['direct(all)']}\n", "flow"),
            ("listen: :443\n? acl\n: []\n", "explicit key"),
            ("listen: :443\nnote: \"x\nacl: []\"\n", "multi-line quoted"),
        ] {
            for on in [true, false] {
                let err = inject_hy2_yaml(text, on, &pol()).unwrap_err();
                assert!(
                    err.to_string().contains(shape),
                    "{on} {text:?}: want {shape:?} in {err}"
                );
            }
        }
    }
    #[test]
    fn r8_generated_and_common_shapes_still_inject() {
        // Nested masquerade.proxy.acl is not top-level; plain
        // foreign outbounds preserved; generated base+outbounds
        // round-trips; CRLF works.
        let text = "listen: :443\nmasquerade:\n  type: proxy\n  proxy:\n    url: \"https://example.com/?a=1&b=2\"\n    acl: keepme\noutbounds:\n  - name: mine\n    type: direct\n";
        let on = inject_hy2_yaml(text, true, &pol()).unwrap();
        assert!(on.contains("acl: keepme"), "{on}");
        assert_eq!(on.matches("\noutbounds:").count(), 1, "{on}");
        let off = inject_hy2_yaml("listen: :443\n", false, &pol()).unwrap();
        let on2 = inject_hy2_yaml(&off, true, &pol()).unwrap();
        let off2 = inject_hy2_yaml(&on2, false, &pol()).unwrap();
        assert_eq!(off2, off);
        let crlf = off.replace('\n', "\r\n");
        assert!(inject_hy2_yaml(&crlf, true, &pol()).is_ok());
        assert!(inject_hy2_yaml(&crlf, false, &pol()).is_ok());
    }
}
#[cfg(test)]
mod round9_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r9_whole_file_indent_and_case_variants_refuse() {
        for text in [
            "  listen: :443\n  tls:\n    cert: /x.crt\n    key: /x.key\n",
            "  listen: :443\n  x:\n    acl:\n      inline:\n        - direct(example.com)\n",
            "  - name: mine\n    type: direct\n",
            "  listen: :443\n  acl:\n    inline:\n      - direct(example.com)\n",
            "  listen: :443\n  outbounds:\n    - name: mine\n      type: direct\n",
            "listen: :443\nACL:\n  inline:\n    - direct(example.com)\n",
            "listen: :443\nOutbounds:\n  - name: mine\n    type: direct\n",
            "listen: :443\n  ACL:\n    inline:\n      - direct(example.com)\n",
        ] {
            for on in [true, false] {
                assert!(
                    inject_hy2_yaml(text, on, &pol()).is_err(),
                    "{on} {text:?} must refuse"
                );
            }
        }
    }
}
#[cfg(test)]
mod round10_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r10_nested_acl_key_spellings_managed() {
        // R10-2: nested `Inline:`/`"inline" :`/`File:` spellings
        // of our own managed acl block are the same field to
        // Hy2's decoder; judging them foreign left the cn
        // reject active on cn-block off and refused re-inject.
        for text in [
            "listen: :443\nacl:\n  Inline:\n    - reject(geosite:cn)\n    - direct(all)\n",
            "listen: :443\nacl:\n  \"inline\" :\n    - reject(geosite:cn)\n    - direct(all)\n",
            "listen: :443\nacl:\n  GeoIP: /usr/local/share/xray/geoip.dat\n  inline:\n    - reject(geosite:cn)\n    - direct(all)\n",
            "listen: :443\nacl:\n  File: /etc/hysteria/abox-cn.acl\n",
        ] {
            let off = inject_hy2_yaml(text, false, &pol()).unwrap();
            assert!(!off.contains("geosite:cn"), "{text:?} off: {off}");
            assert!(!off.contains("abox-cn.acl"), "{text:?} off: {off}");
            let on = inject_hy2_yaml(text, true, &pol()).unwrap();
            assert_eq!(on.matches("\nacl:").count() + on.starts_with("acl:") as usize, 1, "{text:?} on: {on}");
        }
        // Foreign entries under a variant nested key stay foreign.
        let foreign = "listen: :443\nacl:\n  Inline:\n    - direct(example.com)\n";
        assert!(inject_hy2_yaml(foreign, true, &pol()).is_err());
        let off = inject_hy2_yaml(foreign, false, &pol()).unwrap();
        assert!(off.contains("direct(example.com)"), "{off}");
    }
}
#[cfg(test)]
mod round11_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r11_managed_acl_comments_and_blanks() {
        // R11-3: blank/indented-comment lines and trailing
        // comments judged our unmarked managed acl foreign:
        // off returned Ok with cn reject still active.
        for text in [
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n\n    - direct(all)\n",
            "listen: :443\nacl:\n  inline:\n    # mine\n    - reject(geosite:cn)\n    - direct(all)\n",
            "listen: :443\nacl: # cn\n  inline:\n    - reject(geosite:cn)\n    - direct(all)\n",
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn) # cn\n    - direct(all)\n",
            "listen: :443\nacl:\n  geoip: /usr/local/share/xray/geoip.dat # geo\n  inline:\n    - reject(geosite:cn)\n    - direct(all)\n",
            "listen: :443\nacl: file: /etc/hysteria/abox-cn.acl # mine\n",
        ] {
            let off = inject_hy2_yaml(text, false, &pol()).unwrap();
            assert!(!off.contains("geosite:cn"), "{text:?} off: {off}");
            assert!(!off.contains("abox-cn.acl"), "{text:?} off: {off}");
            let on = inject_hy2_yaml(text, true, &pol()).unwrap();
            assert_eq!(
                on.matches("\nacl:").count() + on.starts_with("acl:") as usize,
                1,
                "{text:?} on: {on}"
            );
        }
        // Foreign entry with a comment stays foreign (R6-2).
        let foreign = "listen: :443\nacl:\n  inline:\n    - direct(example.com) # mine\n";
        assert!(inject_hy2_yaml(foreign, true, &pol()).is_err());
        let off = inject_hy2_yaml(foreign, false, &pol()).unwrap();
        assert!(off.contains("direct(example.com)"), "{off}");
    }
}

#[cfg(test)]
mod round12_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r12_managed_acl_indent_and_order_variants() {
        // R12-4: indentless entries / deep indent / geo
        // after entries / extra dash spaces judged foreign:
        // off returned Ok with cn reject still active.
        for text in [
            "listen: :443\nacl:\n  inline:\n  - reject(geosite:cn)\n  - direct(all)\n",
            "listen: :443\nacl:\n    inline:\n        - reject(geosite:cn)\n        - direct(all)\n",
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n    - direct(all)\n  geoip: /usr/local/share/xray/geoip.dat\n  geosite: /usr/local/share/xray/geosite.dat\n",
            "listen: :443\nacl:\n  inline:\n    -  reject(geosite:cn)\n    -  direct(all)\n",
            "listen: :443\nacl:\n    file: /etc/hysteria/abox-cn.acl\n",
        ] {
            let off = inject_hy2_yaml(text, false, &pol()).unwrap();
            assert!(!off.contains("geosite:cn"), "{text:?} off: {off}");
            assert!(!off.contains("abox-cn.acl"), "{text:?} off: {off}");
            let on = inject_hy2_yaml(text, true, &pol()).unwrap();
            assert_eq!(
                on.matches("\nacl:").count() + on.starts_with("acl:") as usize,
                1,
                "{text:?} on: {on}"
            );
        }
        // Foreign entries in the same indent variants stay
        // foreign (R6-2): refused on on, preserved on off.
        for foreign in [
            "listen: :443\nacl:\n  inline:\n  - direct(example.com)\n",
            "listen: :443\nacl:\n    inline:\n        -  direct(example.com)\n",
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n  geoip: /tmp/evil.dat\n",
        ] {
            assert!(
                inject_hy2_yaml(foreign, true, &pol()).is_err(),
                "{foreign:?}"
            );
            let off = inject_hy2_yaml(foreign, false, &pol()).unwrap();
            assert!(
                off.contains("direct(example.com)") || off.contains("/tmp/evil.dat"),
                "{foreign:?} off: {off}"
            );
        }
    }
}

#[cfg(test)]
mod round13_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r13_inconsistent_entry_indent_is_foreign() {
        // R13-3: a deeper-indented later entry folds into
        // the previous plain scalar in YAML (one foreign
        // entry), but ownership judged each line managed
        // and stripped the whole block.
        for text in [
            "listen: :443\nacl:\n  inline:\n  - reject(geosite:cn)\n    - direct(all)\n",
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n      - direct(all)\n",
        ] {
            assert!(inject_hy2_yaml(text, true, &pol()).is_err(), "{text:?}");
            let off = inject_hy2_yaml(text, false, &pol()).unwrap();
            assert!(off.contains("geosite:cn"), "{text:?} off: {off}");
        }
    }
}

#[cfg(test)]
mod round15_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r15_geo_between_entries_is_foreign() {
        for text in [
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n  geoip: /usr/local/share/xray/geoip.dat\n    - direct(all)\n",
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n  geosite: /usr/local/share/xray/geosite.dat\n    - direct(all)\n",
        ] {
            assert!(inject_hy2_yaml(text, true, &pol()).is_err(), "{text:?}");
            let off = inject_hy2_yaml(text, false, &pol()).unwrap();
            assert!(off.contains("geosite:cn"), "{text:?} off: {off}");
        }
    }
}

#[cfg(test)]
mod round16_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r16_unicode_geo_is_foreign() {
        let text = "listen: :443\nacl:\n  geoip: \u{a0}/usr/local/share/xray/geoip.dat\n  inline:\n    - reject(geosite:cn)\n    - direct(all)\n";
        assert!(inject_hy2_yaml(text, true, &pol()).is_err());
        let off = inject_hy2_yaml(text, false, &pol()).unwrap();
        assert!(off.contains("geosite:cn"), "{off}");
    }
}

#[cfg(test)]
mod round17_cnblock {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    #[test]
    fn r17_unicode_tail_is_foreign() {
        for text in [
            "listen: :443\nacl:\n  geoip: /usr/local/share/xray/geoip.dat\u{a0}\n  inline:\n    - reject(geosite:cn)\n    - direct(all)\n",
            "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\u{a0}\n    - direct(all)\n",
            "listen: :443\nacl:\n  inline: \u{a0}\n    - reject(geosite:cn)\n    - direct(all)\n",
        ] {
            assert!(inject_hy2_yaml(text, true, &pol()).is_err(), "{text:?}");
            let off = inject_hy2_yaml(text, false, &pol()).unwrap();
            assert!(off.contains("geosite:cn"), "{text:?} off: {off}");
        }
    }
}

#[cfg(test)]
mod xray_dialect_v227 {
    use super::*;
    fn pol() -> Value {
        json!({"version":1,"cn_block":true,"whitelist_tier":"essential"})
    }
    fn out(cfg: &Value, tag: &str) -> Value {
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == tag)
            .unwrap()
            .clone()
    }
    #[test]
    fn dialect_splits_on_installed_version() {
        assert_eq!(xray_dialect_for_version(None), XrayDialect::Legacy);
        assert_eq!(
            xray_dialect_for_version(Some("garbage")),
            XrayDialect::Legacy
        );
        assert_eq!(
            xray_dialect_for_version(Some("26.11.9")),
            XrayDialect::Legacy
        );
        assert_eq!(
            xray_dialect_for_version(Some("Xray 26.12.22 (Xray, Penetrates Everything.)")),
            XrayDialect::Firewall
        );
        assert_eq!(
            xray_dialect_for_version(Some("v26.12.22")),
            XrayDialect::Firewall
        );
        assert_eq!(
            xray_dialect_for_version(Some("v26.12.31")),
            XrayDialect::Firewall
        );
        assert_eq!(
            xray_dialect_for_version(Some("27.1.1")),
            XrayDialect::Firewall
        );
    }
    #[test]
    fn firewall_inject_shape_and_idempotent() {
        let mut cfg = json!({"routing":{"rules":[]},"outbounds":[]});
        inject_xray_dialect(&mut cfg, true, &pol(), XrayDialect::Firewall).unwrap();
        let direct = out(&cfg, "direct");
        assert_eq!(
            direct["settings"]["firewall"][0],
            xray_local_dns_final_rule()
        );
        assert!(direct["settings"].get("finalRules").is_none());
        assert!(direct["settings"].get("domainStrategy").is_none());
        assert_eq!(
            direct["streamSettings"]["sockopt"]["domainStrategy"],
            json!("UseIPv4v6")
        );
        let block = out(&cfg, "block");
        assert_eq!(block["protocol"], json!("freedom"));
        assert_eq!(block["settings"]["firewall"][0]["action"], json!("block"));
        let once = cfg.clone();
        inject_xray_dialect(&mut cfg, true, &pol(), XrayDialect::Firewall).unwrap();
        assert_eq!(cfg, once);
        // Off keeps the new dialect (private head still routes).
        inject_xray_dialect(&mut cfg, false, &pol(), XrayDialect::Firewall).unwrap();
        assert_eq!(out(&cfg, "block")["protocol"], json!("freedom"));
    }
    #[test]
    fn dialect_conversion_both_ways_preserves_foreign_rules() {
        // Legacy config with a foreign finalRule -> Firewall.
        let foreign = json!({"action":"block","ip":["203.0.113.0/24"]});
        let mut cfg = json!({"routing":{"rules":[]},
            "outbounds":[
                {"tag":"direct","protocol":"freedom",
                 "settings":{"domainStrategy":"UseIPv4v6",
                             "finalRules":[xray_local_dns_final_rule(), foreign.clone()]}},
                {"tag":"block","protocol":"blackhole"}]});
        inject_xray_dialect(&mut cfg, true, &pol(), XrayDialect::Firewall).unwrap();
        let direct = out(&cfg, "direct");
        assert!(direct["settings"]["firewall"]
            .as_array()
            .unwrap()
            .contains(&foreign));
        assert!(direct["settings"].get("finalRules").is_none());
        assert_eq!(out(&cfg, "block")["protocol"], json!("freedom"));
        // Downgrade back: firewall rules migrate to finalRules,
        // block returns to blackhole (old core ignores firewall).
        inject_xray_dialect(&mut cfg, true, &pol(), XrayDialect::Legacy).unwrap();
        let direct = out(&cfg, "direct");
        assert!(direct["settings"]["finalRules"]
            .as_array()
            .unwrap()
            .contains(&foreign));
        assert!(direct["settings"].get("firewall").is_none());
        assert_eq!(direct["settings"]["domainStrategy"], json!("UseIPv4v6"));
        assert_eq!(out(&cfg, "block")["protocol"], json!("blackhole"));
    }
    #[test]
    fn freedom_block_without_block_rule_refused() {
        for dialect in [XrayDialect::Legacy, XrayDialect::Firewall] {
            for block in [
                json!({"tag":"block","protocol":"freedom"}),
                json!({"tag":"block","protocol":"freedom",
                       "settings":{"firewall":[{"action":"block","ip":["10.0.0.0/8"]}]}}),
                json!({"tag":"block","protocol":"freedom",
                       "settings":{"firewall":[{"action":"allow"}]}}),
            ] {
                let mut cfg = json!({"routing":{"rules":[]},"outbounds":[block]});
                assert!(
                    inject_xray_dialect(&mut cfg, true, &pol(), dialect).is_err(),
                    "{dialect:?} {cfg}"
                );
            }
        }
    }
}

#[cfg(test)]
mod v229_audit_tests {
    use super::*;
    fn fld(no: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![(no << 3) | 2, payload.len() as u8];
        v.extend(payload);
        v
    }
    #[test]
    fn b2_attr_domains_kept() {
        // Domain with attribute field 3 (@cn) must be kept:
        // bare geosite:<cat> matches attributed entries too.
        let mut dom = vec![0x08, 2u8];
        dom.extend(fld(2, b"tiktok.example"));
        dom.extend(fld(3, &fld(1, b"cn")));
        let mut entry = fld(1, b"TIKTOK");
        entry.extend(fld(2, &dom));
        let sets = parse_geosite(&fld(1, &entry), "TIKTOK").unwrap();
        assert!(sets.suffix.contains("tiktok.example"), "{sets:?}");
        assert_eq!(sets.dropped, 0);
    }
    #[test]
    fn b3_ss_base_acl_private_only() {
        let acl = ss_base_acl_text();
        assert!(acl.contains("[outbound_block_list]"));
        assert!(acl.contains("169.254.0.0/16"));
        assert!(acl.contains("10.0.0.0/8"));
        assert!(!acl.contains("baidu"));
    }
    #[test]
    fn b7_ads_default_off_opt_in_on() {
        let mut cfg = json!({"routing":{"rules":[
            {"type":"field","domain":["geosite:category-ads-all"],"outboundTag":"block"}]},
            "outbounds":[]});
        inject_xray(&mut cfg, true, &json!({"cn_block":true})).unwrap();
        assert!(!cfg.to_string().contains("category-ads-all"), "{cfg}");
        inject_xray(&mut cfg, true, &json!({"cn_block":true,"block_ads":true})).unwrap();
        assert!(cfg.to_string().contains("category-ads-all"), "{cfg}");
    }
    #[test]
    fn b1_sync_dialect_firewall_not_rolled_back() {
        // sync_configs_dialect(Firewall) on a sandbox root with
        // only an xray config: no finalRules/blackhole appears.
        let r = std::env::temp_dir().join(format!("abox-v229-{}", std::process::id()));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true}",
        )
        .unwrap();
        fs::write(
            r.join("usr/local/etc/xray/config.json"),
            "{\"routing\":{\"rules\":[]},\"outbounds\":[]}",
        )
        .unwrap();
        sync_configs_dialect(&r, XrayDialect::Firewall).unwrap();
        let text = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(text.contains("firewall"), "{text}");
        assert!(!text.contains("finalRules"), "{text}");
        assert!(!text.contains("blackhole"), "{text}");
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod v230_tests {
    use super::*;

    fn v230_root(tag: &str) -> std::path::PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-v230-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&r).unwrap();
        r
    }

    #[test]
    fn v230_c4_singbox_inject_adds_tcp_sniff_and_resolve() {
        let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"off"});
        let mut cfg = json!({"route":{"rules":[]},"outbounds":[]});
        inject_singbox(&mut cfg, true, &policy, "/etc/ddr/cn-block").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap().clone();
        let pos = |want: &Value| rules.iter().position(|r| r == want);
        let tcp = pos(&json!({"network":["tcp"],"action":"sniff"}));
        let quic =
            pos(&json!({"network":["udp"],"port":[443],"action":"sniff","sniffer":["quic"]}));
        let resolve = pos(&json!({"action":"resolve"}));
        let private = rules
            .iter()
            .position(|r| r["ip_cidr"] == json!(PRIVATE_CIDRS));
        assert!(
            tcp.is_some() && quic.is_some() && resolve.is_some(),
            "missing tcp sniff/resolve: {rules:?}"
        );
        assert!(
            tcp < quic && quic < resolve && resolve < private,
            "head order wrong: {rules:?}"
        );
        // Strip keeps sniff/resolve + dns + private depth.
        inject_singbox(&mut cfg, false, &policy, "/etc/ddr/cn-block").unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5, "{cfg}");
        assert_eq!(rules[0], json!({"network":["tcp"],"action":"sniff"}));
        assert_eq!(rules[2], json!({"action":"resolve"}));
        assert_eq!(rules[3], sb_local_dns_rule());
        assert_eq!(rules[4]["ip_cidr"], json!(PRIVATE_CIDRS));
    }

    #[test]
    fn v230_c5_xray_head_only_exact_api_rule() {
        let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"off"});
        let foreign = json!({"type":"field","inboundTag":["direct"],"outboundTag":"direct"});
        let api = json!({"type":"field","inboundTag":["api"],"outboundTag":"api"});
        let mut cfg = json!({
            "inbounds":[],
            "outbounds":[xray_direct_outbound(XrayDialect::Legacy),
                         xray_block_outbound(XrayDialect::Legacy),
                         {"tag":"api","protocol":"freedom"}],
            "routing":{"domainStrategy":"IPOnDemand","rules":[api.clone(), foreign.clone()]}
        });
        inject_xray_dialect(&mut cfg, true, &policy, XrayDialect::Legacy).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let at = |want: &Value| rules.iter().position(|r| r == want).unwrap();
        let private = rules
            .iter()
            .position(|r| r["ip"] == json!(XRAY_PRIVATE_CIDRS))
            .unwrap();
        assert!(at(&api) < private, "api head must stay first: {rules:?}");
        assert!(
            private < at(&foreign),
            "foreign inboundTag==outboundTag rule bypasses private: {rules:?}"
        );
    }

    #[test]
    fn v230_c2_sync_after_core_swap_converts_dialect() {
        // Firewall-dialect config, no xray binary under root
        // (dialect probe = Legacy): sync-after-swap must convert
        // block to blackhole and direct to finalRules.
        let r = v230_root("c2");
        let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"off"});
        let mut cfg = json!({"inbounds":[],"outbounds":[],"routing":{"rules":[]}});
        inject_xray_dialect(&mut cfg, true, &policy, XrayDialect::Firewall).unwrap();
        assert!(cfg.to_string().contains("firewall"));
        fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        fs::write(
            r.join("usr/local/etc/xray/config.json"),
            serde_json::to_string_pretty(&cfg).unwrap(),
        )
        .unwrap();
        fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true,\"whitelist_tier\":\"off\"}",
        )
        .unwrap();
        sync_after_core_swap(&r, "xray").unwrap();
        let text = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(text.contains("blackhole"), "block not converted: {text}");
        assert!(text.contains("finalRules"), "direct not converted: {text}");
        assert!(!text.contains("\"firewall\""), "firewall residue: {text}");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn v230_c3_sync_recovers_journal_before_reading_policy() {
        // Crashed tx: policy flipped on->off on disk, journal
        // (backup = on) uncommitted, config still has segment.
        // Sync must recover FIRST, then read policy=on and keep
        // the segment; reading the half-applied off first strips
        // the segment and then recovers policy back to on.
        let r = v230_root("c3");
        let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"off"});
        let mut cfg = json!({"inbounds":[],"outbounds":[],"routing":{"rules":[]}});
        inject_xray_dialect(&mut cfg, true, &policy, XrayDialect::Legacy).unwrap();
        fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        fs::write(
            r.join("usr/local/etc/xray/config.json"),
            serde_json::to_string_pretty(&cfg).unwrap(),
        )
        .unwrap();
        fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true,\"whitelist_tier\":\"off\"}",
        )
        .unwrap();
        let mut tx = tx::Tx::begin(&r).unwrap();
        tx.write(
            "etc/ddr/.cn-block-policy.json",
            b"{\"version\":1,\"cn_block\":false}",
            0o600,
        )
        .unwrap();
        std::mem::forget(tx); // crash: journal left uncommitted
        sync_configs(&r).unwrap();
        let pol = fs::read_to_string(r.join("etc/ddr/.cn-block-policy.json")).unwrap();
        assert!(
            pol.contains("\"cn_block\":true"),
            "policy not recovered: {pol}"
        );
        let text = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(
            text.contains("geosite:cn"),
            "segment stripped under recovered-on policy: {text}"
        );
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod perf_bench_geo {
    use super::*;
    fn varint(mut n: u64, out: &mut Vec<u8>) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
    }
    fn fld(no: u64, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        varint((no << 3) | 2, &mut v);
        varint(payload.len() as u64, &mut v);
        v.extend_from_slice(payload);
        v
    }
    // Loyalsoldier-shaped: many categories, CN is one of them.
    fn geosite_dat(cats: usize, per: usize) -> Vec<u8> {
        let mut data = Vec::new();
        for c in 0..cats {
            let code = if c == 0 {
                "CN".to_string()
            } else {
                format!("CAT{c}")
            };
            let mut entry = fld(1, code.as_bytes());
            for i in 0..per {
                let mut dom = vec![0x08, 2u8];
                dom.extend(fld(2, format!("d{i}.example{c}.com").as_bytes()));
                entry.extend(fld(2, &dom));
            }
            data.extend(fld(1, &entry));
        }
        data
    }
    fn geoip_dat(codes: &[&str], per: usize) -> Vec<u8> {
        let mut data = Vec::new();
        for (ci, code) in codes.iter().enumerate() {
            let mut entry = fld(1, code.as_bytes());
            for i in 0..per {
                let ip = [10 + ci as u8, (i >> 8) as u8, i as u8, 0];
                let mut cidr = fld(1, &ip);
                cidr.extend([0x10, 24]);
                entry.extend(fld(2, &cidr));
            }
            data.extend(fld(1, &entry));
        }
        data
    }
    #[test]
    #[ignore = "perf bench: cargo test --release perf_bench_geo -- --ignored --nocapture"]
    fn perf_bench_geo_parse() {
        let site = geosite_dat(200, 1000); // 200k domains, CN=1k
        let ip = geoip_dat(
            &["CN", "HK", "TW", "MO", "US", "JP", "DE", "FR", "GB", "KR"],
            5000,
        );
        println!("geosite {} bytes, geoip {} bytes", site.len(), ip.len());
        for (name, f) in [
            (
                "parse_geosite CN",
                Box::new(|| parse_geosite(&site, "CN").unwrap().suffix.len())
                    as Box<dyn Fn() -> usize>,
            ),
            (
                "parse_geoip_multi 4 codes",
                Box::new(|| {
                    parse_geoip_multi(&ip, &["CN", "HK", "TW", "MO"])
                        .unwrap()
                        .iter()
                        .map(|s| s.len())
                        .sum()
                }),
            ),
        ] {
            let mut best = f64::MAX;
            let mut n = 0;
            for _ in 0..20 {
                let t = std::time::Instant::now();
                n = f();
                best = best.min(t.elapsed().as_secs_f64() * 1e3);
            }
            println!("{name}: best {best:.2}ms (n={n})");
        }
    }
    #[test]
    fn geo_single_pass_equivalence() {
        let site = geosite_dat(20, 100);
        let sets = parse_geosite(&site, "CN").unwrap();
        assert_eq!(sets.suffix.len(), 100);
        assert!(sets.suffix.contains("d0.example0.com"));
        assert_eq!(parse_geosite(&site, "cat3").unwrap().suffix.len(), 100);
        let ip = geoip_dat(&["CN", "HK", "TW", "MO", "US"], 50);
        let multi = parse_geoip_multi(&ip, &["CN", "HK", "TW", "MO"]).unwrap();
        for (i, code) in ["CN", "HK", "TW", "MO"].iter().enumerate() {
            assert_eq!(multi[i], parse_geoip(&ip, code).unwrap());
            assert_eq!(multi[i].len(), 50);
        }
        // Malformed nested field in a NON-target category must
        // still fail closed (structure validation kept).
        let mut entry = fld(1, b"US");
        entry.extend(fld(2, &[0x12, 0xff, 0xff, 0xff]));
        let data = fld(1, &entry);
        assert!(parse_geosite(&data, "CN").is_err());
        assert!(parse_geoip(&data, "CN").is_err());
        // Code field after domains (protobuf order not guaranteed).
        let mut dom = vec![0x08, 2u8];
        dom.extend(fld(2, b"Late.Example.COM"));
        let mut entry = fld(2, &dom);
        entry.extend(fld(1, b"cn"));
        let sets = parse_geosite(&fld(1, &entry), "CN").unwrap();
        assert!(sets.suffix.contains("late.example.com"));
    }
}
