//! Phase5 leg4: SNI candidate scoring/ranking, vnStat traffic quota,
//! diagnostic report structure, core health gate, speed-test stats.
//!
//! Pure judgement functions: no exec, no clock reads, and no I/O
//! except the one explicitly named production adapter
//! `default_route_iface` (reads `<root>/proc/net/route` and feeds
//! the pure `parse_default_route_iface`). Callers do
//! the probing (curl/openssl/vnstat/systemctl/ss/df) and feed the
//! observed values in; everything here is the judgement layer that
//! Bash spreads across src/03-validate.sh, src/08-argo-traffic.sh
//! (embedded traffic monitor), src/10-users-dns.sh (DNS benchmark),
//! src/11-dns-backup.sh (SNI radar + diagnostic bundle),
//! src/13-clients.sh (core_post_upgrade_health_gate) and
//! src/16-optbatch.sh (cert inventory / security audit).
//!
//! Dependencies: serde_json plus `crate::domain` (the single
//! `valid_domain` source of truth; not duplicated here). Test
//! crates mount it via `#[path]` together with a sibling
//! `#[path = "../src/domain.rs"] mod domain;`. Items
//! that are Rust-side judgement rather than Bash parity are marked
//! as such where they appear.

use serde_json::{json, Value};

// ============================================================ SNI scoring
// Bash: sni_domain_penalty / sni_org_cdn_penalty / sni_raw_score /
// sni_adjust_score / sni_probe_domain penalty tail /
// sni_verify_raw_report stage-2 adjustment + sort /
// sni_report_fit_tier (src/11-dns-backup.sh), is_apple_like_sni and
// valid_domain/valid_sni (src/03-validate.sh). Lower score is better;
// scores stay signed (clamping at 0 tied preferred domains).

/// Bash `valid_domain`: <=253 chars, dot-separated labels of
/// 1-63 chars (alnum, interior hyphens), final label either
/// 2-63 ASCII letters or an `xn--` punycode label.
pub fn valid_domain(domain: &str) -> bool {
    crate::domain::valid_domain(domain, crate::domain::STRICT)
}

pub fn valid_sni(domain: &str) -> bool {
    valid_domain(domain)
}

/// Bash `is_apple_like_sni` (case-insensitive).
pub fn is_apple_like_sni(sni: &str) -> bool {
    let s = sni.to_ascii_lowercase();
    s == "apple.com" || s.ends_with(".apple.com") || s == "icloud.com" || s.ends_with(".icloud.com")
}

/// Bash glob `*.suffix`: at least one label in front of `.suffix`.
fn has_subdomain_of(domain: &str, suffix: &str) -> bool {
    domain.len() > suffix.len() + 1 && domain.ends_with(suffix) && {
        let cut = domain.len() - suffix.len() - 1;
        domain.as_bytes()[cut] == b'.'
    }
}

const PENALTY_2400_SUFFIXES: &[&str] = &[
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "tiktok.com",
    "telegram.org",
    "whatsapp.com",
    "wikipedia.org",
    "wikimedia.org",
    "openai.com",
    "anthropic.com",
    "huggingface.co",
    "torproject.org",
    "nist.gov",
    "cisa.gov",
    "github.com",
    "apple.com",
    "icloud.com",
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
];
const BONUS_220_SUFFIXES: &[&str] = &[
    "apache.org",
    "ietf.org",
    "rfc-editor.org",
    "w3.org",
    "unicode.org",
    "icann.org",
    "iana.org",
    "iso.org",
    "itu.int",
    "nginx.org",
    "openssl.org",
    "curl.se",
    "kernel.org",
    "debian.org",
    "ubuntu.com",
    "linuxfoundation.org",
    "cncf.io",
];
const PENALTY_400_SUFFIXES: &[&str] = &["cloudflare.com", "akamai.com", "fastly.com"];
const BONUS_120_PREFIXES: &[&str] = &[
    "docs.",
    "developer.",
    "developers.",
    "learn.",
    "support.",
    "download.",
    "downloads.",
    "packages.",
    "repo.",
    "registry.",
    "resources.",
    "community.",
    "help.",
    "security.",
];
const BONUS_120_SUFFIXES: &[&str] = &[
    "mozilla.org",
    "confluent.io",
    "python.org",
    "rust-lang.org",
    "nodejs.org",
    "postgresql.org",
    "sqlite.org",
    "eclipse.org",
    "gnu.org",
    "git-scm.com",
    "cmake.org",
    "llvm.org",
    "mariadb.org",
    "mysql.com",
];
const BONUS_60_SUFFIXES: &[&str] = &[
    "samsung.com",
    "lenovo.com",
    "dell.com",
    "intel.com",
    "amd.com",
    "nvidia.com",
    "cisco.com",
    "huawei.com",
    "ericsson.com",
    "nokia.com",
    "siemens.com",
    "un.org",
    "who.int",
    "unesco.org",
    "cern.ch",
    "esa.int",
    "mit.edu",
    "stanford.edu",
    "berkeley.edu",
    "cam.ac.uk",
    "ox.ac.uk",
    "ethz.ch",
    "epfl.ch",
    "crossref.org",
    "orcid.org",
    "openstreetmap.org",
];

/// N-66 bare-domain penalty: a registrable domain with no
/// subdomain prefix (exactly two labels, e.g. `example.com`)
/// takes a small penalty so an otherwise-equal subdomain
/// (`www.example.com`) ranks first -- apex names more often
/// redirect or sit behind different edge behaviour than the
/// www host a Reality SNI wants to mimic. 60 is the smallest
/// step already in this table (the -60 bonus tier), far below
/// the +120/+350 probe penalties, the +400/+500 domain
/// penalties and the 300 CDN-risk tier threshold, and the
/// domain penalty never feeds the fit tier at all: a bare
/// domain stays fully usable and can still win on latency
/// (60 raw-score points is ~60ms of app-connect time), it just
/// loses ties. Two-label detection has no public-suffix list,
/// so a bare `example.co.uk` (three labels) is not penalised;
/// the embedded candidate library carries no such names.
pub const SNI_BARE_DOMAIN_PENALTY: i64 = 60;

/// Bash `sni_domain_penalty`: two `case` statements, first matching
/// branch wins in each, results add. microsoft/bing get no
/// preference; amazon is neutral (0). Pure CDN hostnames are not
/// rewarded in stage 1 (+400; stage 2 may add more). N-66 adds
/// the bare-domain penalty above on top of the Bash cases.
pub fn sni_domain_penalty(domain: &str) -> i64 {
    // No allocation on the common already-lowercase path (callers
    // in the ranked pool pass lowercased hosts); to_ascii_lowercase
    // only touches ASCII, so the check is exact.
    let owned;
    let d: &str = if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        owned = domain.to_ascii_lowercase();
        &owned
    } else {
        domain
    };
    let mut penalty: i64 = 0;
    // First case.
    if d == "www.apple.com" || d == "www.icloud.com" {
        penalty += 1800;
    } else if matches!(
        d,
        "www.nike.com"
            | "www.adidas.com"
            | "www.google.com"
            | "www.youtube.com"
            | "www.netflix.com"
    ) {
        penalty += 500;
    } else if matches!(d, "apple.com" | "icloud.com" | "github.com")
        || PENALTY_2400_SUFFIXES.iter().any(|s| has_subdomain_of(d, s))
    {
        penalty += 2400;
    }
    // Second case.
    if BONUS_220_SUFFIXES.iter().any(|s| has_subdomain_of(d, s)) {
        penalty -= 220;
    } else if PENALTY_400_SUFFIXES.iter().any(|s| has_subdomain_of(d, s)) {
        penalty += 400;
    } else if BONUS_120_PREFIXES.iter().any(|p| d.starts_with(p))
        || BONUS_120_SUFFIXES.iter().any(|s| has_subdomain_of(d, s))
    {
        penalty -= 120;
    } else if BONUS_60_SUFFIXES.iter().any(|s| has_subdomain_of(d, s)) {
        penalty -= 60;
    }
    // N-66: bare registrable domain (no subdomain prefix).
    if d.matches('.').count() == 1 {
        penalty += SNI_BARE_DOMAIN_PENALTY;
    }
    penalty
}

/// Bash `sni_org_cdn_penalty`: vendor names match as whole words in
/// the org string (non-alphanumerics are separators) and as whole
/// labels in the domain -- never as unbounded substrings, so an org
/// like "METANET AG" does not score as Meta. First branch wins.
pub fn sni_org_cdn_penalty(domain: &str, org: &str) -> i64 {
    let words = |s: &str, sep: char| -> Vec<String> {
        s.to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric() && c != sep)
            .flat_map(|part| part.split(sep))
            .filter(|w| !w.is_empty())
            .map(|w| w.to_string())
            .collect()
    };
    // Org: every non-alphanumeric is a separator. Domain: labels.
    let mut tokens = words(org, '\0');
    tokens.extend(
        domain
            .to_ascii_lowercase()
            .split('.')
            .filter(|w| !w.is_empty())
            .map(|w| w.to_string()),
    );
    let has = |names: &[&str]| tokens.iter().any(|t| names.contains(&t.as_str()));
    if has(&[
        "cloudflare",
        "cloudfront",
        "fastly",
        "akamai",
        "edgecast",
        "stackpath",
        "bunny",
        "cdn77",
    ]) {
        500
    } else if has(&[
        "google",
        "facebook",
        "meta",
        "telegram",
        "twitter",
        "openai",
        "anthropic",
        "huggingface",
        "apple",
        "icloud",
    ]) {
        1000
    } else if has(&["amazon", "aws"]) {
        220
    } else if has(&["microsoft", "verizon"]) {
        180
    } else {
        0
    }
}

/// Bash `sni_raw_score`: `int(app*1000 + start*220 + total*60 + p)`
/// (awk `int` truncates toward zero). `None` on non-finite input --
/// Bash only ever feeds it regex-validated decimal timings.
pub fn sni_raw_score(app_s: f64, start_s: f64, total_s: f64, penalty: i64) -> Option<i64> {
    if !app_s.is_finite()
        || !start_s.is_finite()
        || !total_s.is_finite()
        || app_s < 0.0
        || start_s < 0.0
        || total_s < 0.0
    {
        return None;
    }
    Some((app_s * 1000.0 + start_s * 220.0 + total_s * 60.0 + penalty as f64) as i64)
}

/// Bash `sni_probe_domain` penalty tail: domain penalty, +350 when
/// HTTP is not 2/3, +120 when the status code is not 2xx-4xx.
pub fn sni_probe_penalty(domain: &str, http_version: &str, http_code: u32) -> i64 {
    let mut penalty = sni_domain_penalty(domain);
    if http_version != "2" && http_version != "3" {
        penalty += 350;
    }
    if !(200..=499).contains(&http_code) {
        penalty += 120;
    }
    penalty
}

/// One stage-2 check outcome. `Unknown` is Bash's literal
/// `unknown` marker (stage 2 never ran / openssl unavailable):
/// unverified, not a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Yes,
    No,
    Unknown,
}

impl Check {
    /// Bash stage-2 strings: "1" / "0" / "unknown".
    pub fn parse(s: &str) -> Check {
        match s {
            "1" => Check::Yes,
            "unknown" => Check::Unknown,
            _ => Check::No,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Check::Yes => "1",
            Check::No => "0",
            Check::Unknown => "unknown",
        }
    }
}

/// Bash `sni_report_fit_tier`. A/B/C are the only safe fits
/// (auto-select takes nothing else); R = protocol checks passed but
/// CDN/org risk penalty >= 300; D = a protocol check failed;
/// U = unverified (any check unknown), never a safe fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniTier {
    A,
    B,
    C,
    D,
    R,
    U,
}

impl SniTier {
    pub fn as_char(&self) -> char {
        match self {
            SniTier::A => 'A',
            SniTier::B => 'B',
            SniTier::C => 'C',
            SniTier::D => 'D',
            SniTier::R => 'R',
            SniTier::U => 'U',
        }
    }
    pub fn is_safe_fit(&self) -> bool {
        matches!(self, SniTier::A | SniTier::B | SniTier::C)
    }
}

pub fn sni_fit_tier(
    tls13: Check,
    alpn: &str,
    san: Check,
    asn_match: bool,
    same_country: bool,
    cdn_penalty: i64,
) -> SniTier {
    // N-66: a definite failure (D) beats an unknown (U).
    if tls13 == Check::No || san == Check::No || (alpn != "unknown" && alpn != "h2") {
        SniTier::D
    } else if tls13 == Check::Unknown || alpn == "unknown" || san == Check::Unknown {
        SniTier::U
    } else if cdn_penalty >= 300 {
        SniTier::R
    } else if asn_match {
        SniTier::A
    } else if same_country {
        SniTier::B
    } else {
        SniTier::C
    }
}

/// One probed SNI candidate: stage-1 raw score plus the stage-2
/// verification fields (Bash's 17-column verified row).
#[derive(Debug, Clone, PartialEq)]
pub struct SniCandidate {
    pub domain: String,
    pub raw_score: i64,
    pub tls13: Check,
    pub alpn: String,
    pub san: Check,
    pub asn_match: bool,
    pub same_country: bool,
    pub cdn_penalty: i64,
}

impl SniCandidate {
    /// Bash stage-2 adjustment: +6000 per failed TLS1.3/SAN check
    /// (unknown counts as not-"1", exactly like the Bash string
    /// comparison), +700 when ALPN is not h2, + CDN penalty,
    /// -250 for same country. Same-ASN deliberately does NOT
    /// adjust the score (L13: it dwarfed measured latency); it is
    /// only a sort tie-break and a tier input.
    pub fn stage2_adjustment(&self) -> i64 {
        let mut add = 0i64;
        if self.tls13 != Check::Yes {
            add += 6000;
        }
        if self.san != Check::Yes {
            add += 6000;
        }
        if self.alpn != "h2" {
            add += 700;
        }
        add = add.saturating_add(self.cdn_penalty);
        if self.same_country {
            add = add.saturating_sub(250);
        }
        add
    }
    pub fn adjusted_score(&self) -> i64 {
        self.raw_score.saturating_add(self.stage2_adjustment())
    }
    pub fn tier(&self) -> SniTier {
        sni_fit_tier(
            self.tls13,
            &self.alpn,
            self.san,
            self.asn_match,
            self.same_country,
            self.cdn_penalty,
        )
    }
}

/// Rank candidates the Bash way (L13): adjusted score ascending,
/// then same-ASN, then same-country (both only break exact score
/// ties), then domain ascending for determinism (LC_ALL=C order).
pub fn rank_sni_candidates(mut cands: Vec<SniCandidate>) -> Vec<SniCandidate> {
    cands.sort_by(|a, b| {
        a.adjusted_score()
            .cmp(&b.adjusted_score())
            .then(b.asn_match.cmp(&a.asn_match))
            .then(b.same_country.cmp(&a.same_country))
            .then(a.domain.cmp(&b.domain))
    });
    cands
}

/// First safe-fit (A/B/C) candidate in ranked order. R/U/D rows
/// stay visible in the ranking but are never auto-selected.
pub fn select_sni(ranked: &[SniCandidate]) -> Option<&SniCandidate> {
    ranked.iter().find(|c| c.tier().is_safe_fit())
}

// ============================================================ vnStat traffic
// Bash: month_bytes + quota comparison in the embedded traffic
// monitor (src/08-argo-traffic.sh), valid_traffic_limit_gb
// (src/03-validate.sh), traffic_period_valid (src/05-firewall.sh).
// Fail-closed throughout: a structurally missing document is an
// error, never 0 bytes; only a named interface with a traffic
// object and an empty monthly series (fresh database) reads as 0.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthTraffic {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl MonthTraffic {
    /// Exact-integer sum (Bash shells out to python3 for this);
    /// u128 so two u64 counters can never wrap.
    pub fn total_bytes(&self) -> u128 {
        self.rx_bytes as u128 + self.tx_bytes as u128
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrafficError {
    /// Not JSON, or not the vnStat document shape.
    Malformed(String),
    /// No entry for the requested billing month (Bash falls through
    /// to the oneline read; a pure parser reports it instead).
    MonthNotFound { year: i64, month: u32 },
    /// rx/tx missing, negative, fractional or overflowing.
    BadCounter(String),
}

impl std::fmt::Display for TrafficError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrafficError::Malformed(m) => write!(f, "malformed vnstat document: {m}"),
            TrafficError::MonthNotFound { year, month } => {
                write!(f, "no vnstat entry for {year}-{month:02}")
            }
            TrafficError::BadCounter(m) => write!(f, "bad vnstat counter: {m}"),
        }
    }
}
impl std::error::Error for TrafficError {}

fn counter_u64(v: Option<&Value>, field: &str) -> Result<u64, TrafficError> {
    // Bash accepts only ^[0-9]+$ after `jq -r`: floats, negatives
    // and strings are all refused.
    match v {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| TrafficError::BadCounter(format!("{field}={n}"))),
        other => Err(TrafficError::BadCounter(format!(
            "{field}={}",
            other
                .map(|x| x.to_string())
                .unwrap_or_else(|| "null".into())
        ))),
    }
}

/// Interface name shape safe for a vnstat `-i` argv slot and for
/// matching a vnStat document entry: 1-64 chars of
/// `[A-Za-z0-9._-]`, never leading with `-` or `.` (option/path
/// injection shapes). Linux IFNAMSIZ is 16, but vnStat aliases and
/// bonded/VLAN names in fixtures stay legal under the wider cap.
pub fn valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['-', '.'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Default-route interface from `/proc/net/route` text (N-46):
/// rows whose Destination AND Mask are both `00000000` (a
/// `0.0.0.0/8` row has Destination zero but a nonzero Mask and
/// is not a default route), lowest Metric wins (first row wins
/// ties, matching kernel order). Rows with an unparseable Metric
/// are skipped, not treated as worst-case candidates. `None`
/// when there is no default route or no row parses -- callers
/// must then report usage unknown, never guess interfaces[0].
pub fn parse_default_route_iface(route_text: &str) -> Option<String> {
    let mut best: Option<(u64, String)> = None;
    for line in route_text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
        if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" || !valid_iface_name(f[0]) {
            continue;
        }
        let Ok(metric) = f[6].parse::<u64>() else {
            continue;
        };
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, f[0].to_string()));
        }
    }
    best.map(|(_, name)| name)
}

/// Default-route interface for `root` (production `/` reads the
/// real `/proc/net/route`; a sandbox root reads
/// `<root>/proc/net/route`, the fixture injection seam). This is
/// the module's one I/O adapter; the judgement itself is the
/// pure `parse_default_route_iface` above.
pub fn default_route_iface(root: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join("proc/net/route")).ok()?;
    parse_default_route_iface(&text)
}

/// Parse `vnstat -i IFACE --json m 1` output for one billing month.
///
/// vnStat 2.x: `interfaces[].traffic.month[]`, counters in bytes,
/// month identified by `date: {year, month}`. vnStat 1.x:
/// `traffic.months[]`, counters in KiB (normalized x1024), month
/// identified by flat `year`/`month` fields. Bash concatenates
/// both series (month first, months second) and takes the LAST
/// entry matching the month; so does this. `Some(name)` selects
/// by the `name` field. `iface: None` is only unambiguous with
/// exactly one interface in the document (N-46): with several
/// present it refuses visibly instead of reporting
/// `interfaces[0]` (often `lo`) as the quota interface -- live
/// callers resolve the default-route interface and pass it.
pub fn parse_vnstat_month(
    json_text: &str,
    iface: Option<&str>,
    year: i64,
    month: u32,
) -> Result<MonthTraffic, TrafficError> {
    let doc: Value =
        serde_json::from_str(json_text).map_err(|e| TrafficError::Malformed(e.to_string()))?;
    let interfaces = doc
        .get("interfaces")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| TrafficError::Malformed("no interfaces array".into()))?;
    let entry = match iface {
        None if interfaces.len() == 1 => &interfaces[0],
        None => {
            let names: Vec<&str> = interfaces
                .iter()
                .filter_map(|i| i.get("name").and_then(Value::as_str))
                .collect();
            return Err(TrafficError::Malformed(format!(
                "vnstat document has {} interfaces ({}) and none was selected;                  refusing to guess interfaces[0] -- pass the default-route interface",
                interfaces.len(),
                names.join(", ")
            )));
        }
        Some(name) => {
            let mut hits = interfaces
                .iter()
                .filter(|i| i.get("name").and_then(Value::as_str) == Some(name));
            let first = hits.next().ok_or_else(|| {
                TrafficError::Malformed(format!("interface {name} not in document"))
            })?;
            // Two entries with the selected name: which counter
            // is the quota is ambiguous; refuse, never guess [0].
            if hits.next().is_some() {
                return Err(TrafficError::Malformed(format!(
                    "vnstat document has duplicate interface {name}"
                )));
            }
            first
        }
    };
    // N-46: the selected entry must carry a real interface name;
    // a nameless entry is not a vnStat document at all.
    if entry
        .get("name")
        .and_then(Value::as_str)
        .is_none_or(|n| n.is_empty())
    {
        return Err(TrafficError::Malformed(
            "selected interface has no name".into(),
        ));
    }
    let traffic = entry
        .get("traffic")
        .filter(|t| t.is_object())
        .ok_or_else(|| TrafficError::Malformed("no traffic object".into()))?;
    // N-46: a present-but-non-array series (incl. null) is a
    // malformed document, never an empty one: swallowing it read
    // quota as 0 (fail-open) on version drift/corruption. Only an
    // absent key is the fresh-database empty series.
    let series = |key: &str| -> Result<Vec<&Value>, TrafficError> {
        match traffic.get(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(a)) => Ok(a.iter().collect()),
            Some(_) => Err(TrafficError::Malformed(format!(
                "traffic.{key} is not an array"
            ))),
        }
    };
    let month_series = series("month")?;
    let months_series = series("months")?;
    // R35b-M1: empty series + named interface + traffic object is a
    // fresh database and reads as 0. (The structural checks above
    // already refused the {} / no-interfaces shapes that must not.)
    if month_series.is_empty() && months_series.is_empty() {
        return Ok(MonthTraffic {
            rx_bytes: 0,
            tx_bytes: 0,
        });
    }
    let entry_ym = |e: &Value| -> (Option<i64>, Option<i64>) {
        let pick = |flat: &str| -> Option<i64> {
            e.get(flat).and_then(Value::as_i64).or_else(|| {
                e.get("date")
                    .and_then(|d| d.get(flat))
                    .and_then(Value::as_i64)
            })
        };
        (pick("year"), pick("month"))
    };
    // (entry, is_kib) in Bash concatenation order; last match wins.
    let mut found: Option<(&Value, bool)> = None;
    for (e, kib) in month_series
        .iter()
        .map(|e| (*e, false))
        .chain(months_series.iter().map(|e| (*e, true)))
    {
        let (y, m) = entry_ym(e);
        if y == Some(year) && m == Some(month as i64) {
            found = Some((e, kib));
        }
    }
    let (e, kib) = found.ok_or(TrafficError::MonthNotFound { year, month })?;
    let scale = |v: u64, field: &str| -> Result<u64, TrafficError> {
        if kib {
            v.checked_mul(1024)
                .ok_or_else(|| TrafficError::BadCounter(format!("{field} KiB overflow")))
        } else {
            Ok(v)
        }
    };
    Ok(MonthTraffic {
        rx_bytes: scale(counter_u64(e.get("rx"), "rx")?, "rx")?,
        tx_bytes: scale(counter_u64(e.get("tx"), "tx")?, "tx")?,
    })
}

/// Parse `vnstat -i IFACE --oneline [b]`: `;`-separated, field 8 is
/// the month stamp `yyyy-mm` and must equal the billing month (a
/// stalled daemon reporting last month must not read as current),
/// fields 9/10/11 are month rx/tx/total. With `b` they are plain
/// byte counts; without it real vnStat prints human units
/// (`70.05 GiB`, S1 live; `512 B` on a fresh box), so
/// B/KiB/MiB/GiB/TiB/PiB/EiB values are accepted
/// and converted to bytes. The total field is cross-checked
/// against rx+tx; Bash trusts it, refusing a mismatch is a
/// Rust-side hardening, noted here. Unit values are display-rounded
/// (2 decimals), so the cross-check allows the accumulated
/// rounding granularity; plain byte counts must match exactly.
pub fn parse_vnstat_oneline(
    line: &str,
    year: i64,
    month: u32,
) -> Result<MonthTraffic, TrafficError> {
    let f: Vec<&str> = line.trim().split(';').collect();
    if f.len() < 11 {
        return Err(TrafficError::Malformed(format!(
            "oneline has {} fields, want >= 11",
            f.len()
        )));
    }
    let want = format!("{year}-{month:02}");
    if f[7] != want {
        return Err(TrafficError::Malformed(format!(
            "oneline month {} != billing month {want}",
            f[7]
        )));
    }
    let (rx_bytes, rx_quantum, rx_unit) = parse_oneline_counter(f[8], "rx")?;
    let (tx_bytes, tx_quantum, tx_unit) = parse_oneline_counter(f[9], "tx")?;
    let (total, total_quantum, total_unit) = parse_oneline_counter(f[10], "total")?;
    let t = MonthTraffic { rx_bytes, tx_bytes };
    // Display rounding: each unit value may be off by half its
    // last-digit quantum, so rx+tx vs total may differ by half the
    // summed quanta (plus byte rounding). Plain byte counts are
    // exact and keep the strict equality.
    let tolerance: u128 = if rx_unit || tx_unit || total_unit {
        (rx_quantum + tx_quantum + total_quantum) / 2 / 1_000_000 + 2
    } else {
        0
    };
    if (total as u128).abs_diff(t.total_bytes()) > tolerance {
        return Err(TrafficError::BadCounter(format!(
            "total {total} != rx+tx {}",
            t.total_bytes()
        )));
    }
    Ok(t)
}

/// One oneline counter: plain byte count (`12345`, from
/// `--oneline b`) or human unit value (`70.05 GiB`, plain
/// `--oneline`). Returns (bytes, last-digit quantum in
/// micro-bytes, had_unit). Exact integer arithmetic, rounded to
/// the nearest byte; unknown units / bare decimals are refused.
fn parse_oneline_counter(s: &str, field: &str) -> Result<(u64, u128, bool), TrafficError> {
    let bad = || TrafficError::BadCounter(format!("{field}={s}"));
    let s = s.trim();
    // Longest suffix first so plain "B" never strips the tail of
    // KiB..EiB (N-46).
    let (num, multiplier, had_unit) = match ["EiB", "PiB", "TiB", "GiB", "MiB", "KiB", "B"]
        .iter()
        .enumerate()
        .find_map(|(i, unit)| {
            s.strip_suffix(unit)
                .map(|n| (n, 1024u128.pow(6 - i as u32)))
        }) {
        Some((n, m)) => (n.trim_end(), m, true),
        None => (s, 1, false),
    };
    let (int_part, frac_part) = match num.split_once('.') {
        Some((i, f)) if had_unit => (i, f),
        Some(_) => return Err(bad()),
        None => (num, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || frac_part.len() > 9
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
        || (num.contains('.') && frac_part.is_empty())
    {
        return Err(bad());
    }
    let mantissa: u128 = format!("{int_part}{frac_part}")
        .parse()
        .map_err(|_| bad())?;
    let denom = 10u128.pow(frac_part.len() as u32);
    let bytes = mantissa
        .checked_mul(multiplier)
        .and_then(|v| v.checked_add(denom / 2))
        .map(|v| v / denom)
        .ok_or_else(bad)?;
    let bytes = u64::try_from(bytes).map_err(|_| bad())?;
    let quantum_micro = multiplier * 1_000_000 / denom;
    Ok((bytes, quantum_micro, had_unit))
}

/// Bash `valid_traffic_limit_gb`: `^[1-9][0-9]{0,9}$` and
/// <= 8589934591 (so GB x 1024^3 still fits a signed 64-bit).
pub fn valid_traffic_limit_gb(input: &str) -> Option<u64> {
    if input.is_empty()
        || input.len() > 10
        || !input.bytes().all(|b| b.is_ascii_digit())
        || input.starts_with('0')
    {
        return None;
    }
    let v: u64 = input.parse().ok()?;
    (v <= 8_589_934_591).then_some(v)
}

/// Which counter the monthly limit applies to
/// (`TRAFFIC_LIMIT_MODE`; empty means total, anything else invalid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitMode {
    Total,
    Rx,
    Tx,
}

impl LimitMode {
    pub fn parse(s: &str) -> Option<LimitMode> {
        match s {
            "" | "total" => Some(LimitMode::Total),
            "rx" => Some(LimitMode::Rx),
            "tx" => Some(LimitMode::Tx),
            _ => None,
        }
    }
    pub fn used_bytes(&self, t: &MonthTraffic) -> u128 {
        match self {
            LimitMode::Total => t.total_bytes(),
            LimitMode::Rx => t.rx_bytes as u128,
            LimitMode::Tx => t.tx_bytes as u128,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaVerdict {
    /// No limit configured: Bash exits without blocking.
    NoLimit,
    Under {
        used_bytes: u128,
        limit_bytes: u128,
        percent_x100: u128,
    },
    /// used >= limit (Bash comparison is >=, equality blocks).
    Over {
        used_bytes: u128,
        limit_bytes: u128,
        percent_x100: u128,
    },
}

impl QuotaVerdict {
    pub fn is_over(&self) -> bool {
        matches!(self, QuotaVerdict::Over { .. })
    }
    /// The 80% early-warning line (optbatch notify: traffic at 80%).
    pub fn at_warning_level(&self) -> bool {
        match self {
            QuotaVerdict::Under { percent_x100, .. } => *percent_x100 >= 8000,
            QuotaVerdict::Over { .. } => true,
            QuotaVerdict::NoLimit => false,
        }
    }
}

/// Monthly quota judgement. `limit_gb` must already have passed
/// `valid_traffic_limit_gb`; an out-of-range value is treated as
/// over-quota fail-closed rather than silently unlimited.
pub fn assess_quota(t: &MonthTraffic, mode: LimitMode, limit_gb: Option<u64>) -> QuotaVerdict {
    let Some(gb) = limit_gb else {
        return QuotaVerdict::NoLimit;
    };
    let used = mode.used_bytes(t);
    if gb == 0 || gb > 8_589_934_591 {
        return QuotaVerdict::Over {
            used_bytes: used,
            limit_bytes: 0,
            percent_x100: u128::MAX,
        };
    }
    let limit = gb as u128 * 1024 * 1024 * 1024;
    let percent_x100 = used * 10_000 / limit;
    if used >= limit {
        QuotaVerdict::Over {
            used_bytes: used,
            limit_bytes: limit,
            percent_x100,
        }
    } else {
        QuotaVerdict::Under {
            used_bytes: used,
            limit_bytes: limit,
            percent_x100,
        }
    }
}

/// Bash `traffic_period_valid`: `YYYY-MM`, month 01-12.
pub fn valid_traffic_period(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7
        && b[..4].iter().all(|c| c.is_ascii_digit())
        && b[4] == b'-'
        && matches!(
            &s[5..],
            "01" | "02" | "03" | "04" | "05" | "06" | "07" | "08" | "09" | "10" | "11" | "12"
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockPeriodAction {
    /// Not blocked, or blocked in the current period: block stands
    /// for this period even if usage later reads lower (sticky).
    StayBlocked,
    /// Blocked period is earlier: monthly rollover, resume services.
    Rollover,
    /// Blocked period is LATER than current (clock moved
    /// backwards): keep the block, never rewrite the saved period.
    ClockBackwardsKeepBlock,
    /// No block period recorded.
    NotBlocked,
}

/// The traffic monitor's period logic (A08-18 / GPT-REV-G5b-02):
/// rollover only when the blocked period is strictly earlier.
/// Period strings compare lexicographically, which is chronological
/// for valid `YYYY-MM`. Invalid input fails closed as StayBlocked
/// when a block exists (Rust-side hardening; Bash validates the
/// persisted state before reaching here).
pub fn block_period_action(blocked: Option<&str>, current: &str) -> BlockPeriodAction {
    let Some(blocked) = blocked.filter(|b| !b.is_empty()) else {
        return BlockPeriodAction::NotBlocked;
    };
    if !valid_traffic_period(blocked) || !valid_traffic_period(current) {
        return BlockPeriodAction::StayBlocked;
    }
    match blocked.cmp(current) {
        std::cmp::Ordering::Less => BlockPeriodAction::Rollover,
        std::cmp::Ordering::Equal => BlockPeriodAction::StayBlocked,
        std::cmp::Ordering::Greater => BlockPeriodAction::ClockBackwardsKeepBlock,
    }
}

// ============================================================ diagnostics
// Structure for the checks Bash reports in the diagnostic bundle
// (src/11-dns-backup.sh export_diagnostic_bundle: system / network
// ss -lntup / status / firewall / cron / logs, with a per-file
// redaction record) and the security audit (src/16-optbatch.sh:
// cert days-left with a <14d alert, root-filesystem df line).
// Collection and secret redaction stay with the caller; this is
// the typed report those observations land in. Detail strings are
// caller-supplied and must already be redacted.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    /// Could not be determined. Never counts as passing.
    Unknown,
}

impl CheckStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
            CheckStatus::Unknown => "unknown",
        }
    }
    fn severity(&self) -> u8 {
        match self {
            CheckStatus::Pass => 0,
            CheckStatus::Unknown => 1,
            CheckStatus::Warn => 2,
            CheckStatus::Fail => 3,
        }
    }
    pub fn worst(a: CheckStatus, b: CheckStatus) -> CheckStatus {
        if a.severity() >= b.severity() {
            a
        } else {
            b
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PortCheck {
    pub port: u16,
    pub proto: Proto,
    /// `None` = listener state could not be determined.
    pub listening: Option<bool>,
    pub owner: Option<String>,
}

impl PortCheck {
    pub fn status(&self) -> CheckStatus {
        match self.listening {
            Some(true) => CheckStatus::Pass,
            Some(false) => CheckStatus::Fail,
            None => CheckStatus::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceCheck {
    pub name: String,
    pub active: Option<bool>,
    pub enabled: Option<bool>,
}

impl ServiceCheck {
    pub fn status(&self) -> CheckStatus {
        match self.active {
            Some(false) => CheckStatus::Fail,
            // Rust-side judgement: running but not enabled at boot
            // is a warning, not a failure.
            Some(true) if self.enabled == Some(false) => CheckStatus::Warn,
            Some(true) => CheckStatus::Pass,
            None => CheckStatus::Unknown,
        }
    }
}

/// Cert inventory: floor days = (not_after - now) div_euclid
/// 86400, alert when days < 14. Floor (not Bash truncating
/// division, N-45): a cert expired an hour ago is -1/Fail, not
/// 0/Warn; same convention as cert.rs and wallos_acme (N-25).
pub const CERT_WARN_DAYS: i64 = 14;

pub fn cert_days_left(not_after_epoch: i64, now_epoch: i64) -> i64 {
    not_after_epoch.saturating_sub(now_epoch).div_euclid(86_400)
}

#[derive(Debug, Clone, PartialEq)]
pub struct CertCheck {
    pub path: String,
    /// `None` = expiry could not be read (Bash prints '?').
    pub days_left: Option<i64>,
    pub san: Option<String>,
}

impl CertCheck {
    pub fn status(&self) -> CheckStatus {
        match self.days_left {
            None => CheckStatus::Unknown,
            Some(d) if d < 0 => CheckStatus::Fail,
            Some(d) if d < CERT_WARN_DAYS => CheckStatus::Warn,
            Some(_) => CheckStatus::Pass,
        }
    }
}

/// Disk thresholds are Rust-side judgement (Bash only prints the
/// df line): warn at >=85% used, fail at >=95%.
pub const DISK_WARN_PERCENT_X100: u128 = 8500;
pub const DISK_FAIL_PERCENT_X100: u128 = 9500;

#[derive(Debug, Clone, PartialEq)]
pub struct DiskCheck {
    pub mount: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

impl DiskCheck {
    pub fn used_percent_x100(&self) -> Option<u128> {
        if self.total_bytes == 0 || self.free_bytes > self.total_bytes {
            return None;
        }
        let used = (self.total_bytes - self.free_bytes) as u128;
        Some(used * 10_000 / self.total_bytes as u128)
    }
    pub fn status(&self) -> CheckStatus {
        match self.used_percent_x100() {
            None => CheckStatus::Unknown,
            Some(p) if p >= DISK_FAIL_PERCENT_X100 => CheckStatus::Fail,
            Some(p) if p >= DISK_WARN_PERCENT_X100 => CheckStatus::Warn,
            Some(_) => CheckStatus::Pass,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiagItem {
    pub section: String,
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DiagReport {
    pub ports: Vec<PortCheck>,
    pub services: Vec<ServiceCheck>,
    pub certs: Vec<CertCheck>,
    pub disks: Vec<DiskCheck>,
    /// Free-form extra checks (firewall, cron, versions, ...).
    pub items: Vec<DiagItem>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiagFinding {
    pub code: String,
    pub status: CheckStatus,
    pub subject: String,
    pub detail: String,
    pub next_action: String,
}

impl DiagReport {
    pub fn statuses(&self) -> Vec<CheckStatus> {
        let mut v: Vec<CheckStatus> = Vec::new();
        v.extend(self.ports.iter().map(PortCheck::status));
        v.extend(self.services.iter().map(ServiceCheck::status));
        v.extend(self.certs.iter().map(CertCheck::status));
        v.extend(self.disks.iter().map(DiskCheck::status));
        v.extend(self.items.iter().map(|i| i.status));
        v
    }

    /// Worst status present. An empty report is Unknown, never
    /// Pass: no evidence is not a green light.
    pub fn overall(&self) -> CheckStatus {
        self.statuses()
            .into_iter()
            .fold(None, |acc: Option<CheckStatus>, s| {
                Some(acc.map_or(s, |a| CheckStatus::worst(a, s)))
            })
            .unwrap_or(CheckStatus::Unknown)
    }

    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let (mut p, mut w, mut f, mut u) = (0, 0, 0, 0);
        for s in self.statuses() {
            match s {
                CheckStatus::Pass => p += 1,
                CheckStatus::Warn => w += 1,
                CheckStatus::Fail => f += 1,
                CheckStatus::Unknown => u += 1,
            }
        }
        (p, w, f, u)
    }

    /// Actionable conclusions derived only from recorded evidence.
    /// Unknown is reported as inconclusive, never as healthy or as
    /// proof that a port/IP is blocked externally.
    pub fn findings(&self) -> Vec<DiagFinding> {
        let mut out = Vec::new();
        let mut push = |code: &str, status, subject: String, detail: String, next: &str| {
            if status != CheckStatus::Pass {
                out.push(DiagFinding {
                    code: code.into(),
                    status,
                    subject,
                    detail,
                    next_action: next.into(),
                });
            }
        };
        for x in &self.ports {
            let subject = format!("{}/{}", x.port, x.proto.as_str());
            match x.listening {
                Some(false) => push(
                    "port_not_listening",
                    CheckStatus::Fail,
                    subject,
                    "configured port has no local listener".into(),
                    "check the core service and config; only then check host/cloud firewall rules",
                ),
                None => push(
                    "port_state_unknown",
                    CheckStatus::Unknown,
                    subject,
                    "local listener state was not probed".into(),
                    "rerun live diagnosis with --live + ABOX_RS_ALLOW_LIVE=1",
                ),
                Some(true) => {}
            }
        }
        for x in &self.services {
            match x.status() {
                CheckStatus::Fail => push(
                    "service_down",
                    CheckStatus::Fail,
                    x.name.clone(),
                    "service is not active".into(),
                    "inspect the service journal and core config, then restart the service",
                ),
                CheckStatus::Warn => push(
                    "service_not_enabled",
                    CheckStatus::Warn,
                    x.name.clone(),
                    "service is active but not enabled at boot".into(),
                    "enable the service for boot persistence",
                ),
                CheckStatus::Unknown => push(
                    "service_state_unknown",
                    CheckStatus::Unknown,
                    x.name.clone(),
                    "service state was not probed".into(),
                    "rerun live diagnosis with --live + ABOX_RS_ALLOW_LIVE=1",
                ),
                CheckStatus::Pass => {}
            }
        }
        for x in &self.certs {
            match x.status() {
                CheckStatus::Fail => push(
                    "certificate_expired",
                    CheckStatus::Fail,
                    x.path.clone(),
                    format!(
                        "certificate expired {} day(s) ago",
                        x.days_left.unwrap_or(0).unsigned_abs()
                    ),
                    "renew or replace the certificate and restart the affected core",
                ),
                CheckStatus::Warn => push(
                    "certificate_expiring",
                    CheckStatus::Warn,
                    x.path.clone(),
                    format!("certificate expires in {} day(s)", x.days_left.unwrap_or(0)),
                    "renew the certificate before expiry",
                ),
                CheckStatus::Unknown => push(
                    "certificate_state_unknown",
                    CheckStatus::Unknown,
                    x.path.clone(),
                    "certificate expiry could not be read".into(),
                    "inspect the certificate file and its SAN/expiry",
                ),
                CheckStatus::Pass => {}
            }
        }
        for x in &self.disks {
            match x.status() {
                CheckStatus::Fail => push(
                    "disk_full",
                    CheckStatus::Fail,
                    x.mount.clone(),
                    "disk usage is at least 95%".into(),
                    "free disk space before restarting or upgrading cores",
                ),
                CheckStatus::Warn => push(
                    "disk_low",
                    CheckStatus::Warn,
                    x.mount.clone(),
                    "disk usage is at least 85%".into(),
                    "free disk space and check log growth",
                ),
                CheckStatus::Unknown => push(
                    "disk_state_unknown",
                    CheckStatus::Unknown,
                    x.mount.clone(),
                    "disk usage could not be determined".into(),
                    "check filesystem capacity manually",
                ),
                CheckStatus::Pass => {}
            }
        }
        for x in &self.items {
            if x.status == CheckStatus::Pass {
                continue;
            }
            let code = format!(
                "{}_{}",
                x.section.replace(|c: char| !c.is_ascii_alphanumeric(), "_"),
                x.name.replace(|c: char| !c.is_ascii_alphanumeric(), "_")
            )
            .to_ascii_lowercase();
            // Unknown means no evidence: never hand out the
            // section's deterministic remediation (e.g. opening
            // firewall ports) for an unprobed check.
            let next = if x.status == CheckStatus::Unknown {
                "rerun live diagnosis with --live + ABOX_RS_ALLOW_LIVE=1 to collect evidence before acting on this check"
            } else {
                match x.section.as_str() {
                    "config" => "fix or redeploy the core config, then rerun diagnosis",
                    "deployment" => "deploy a node first, then rerun diagnosis",
                    "firewall" => {
                        "allow the configured TCP/UDP ports in both host and cloud firewalls"
                    }
                    "sni" => {
                        "run health probe-sni for the configured SNI and replace it if it fails"
                    }
                    "external" => {
                        "test from an external network; local checks cannot prove IP/port blocking"
                    }
                    _ => "inspect this check and rerun diagnosis",
                }
            };
            push(&code, x.status, x.name.clone(), x.detail.clone(), next);
        }
        // N-43: worst first (Fail > Warn > Unknown), stable within
        // a severity, so findings[0]/conclusion "first" names the
        // most severe issue instead of whichever section ran first.
        out.sort_by_key(|f| std::cmp::Reverse(f.status.severity()));
        out
    }

    pub fn conclusion(&self) -> String {
        let findings = self.findings();
        let (p, w, f, u) = self.counts();
        // Counts, not overall() severity (N-43): Warn outranks
        // Unknown in severity, but any undetermined check makes
        // the verdict inconclusive per the documented contract.
        if f > 0 {
            format!(
                "fault found: {} issue(s); first: {}",
                findings.len(),
                findings
                    .first()
                    .map(|x| x.code.as_str())
                    .unwrap_or("unknown")
            )
        } else if u > 0 || p + w + f + u == 0 {
            let warn_note = if w > 0 {
                format!("; {w} warning(s) also need attention")
            } else {
                String::new()
            };
            format!(
                "inconclusive: {u} check(s) could not be determined{warn_note}; do not treat this as healthy or as proof of external blocking"
            )
        } else if w > 0 {
            format!(
                "warning: {} issue(s) need attention; first: {}",
                findings.len(),
                findings
                    .first()
                    .map(|x| x.code.as_str())
                    .unwrap_or("unknown")
            )
        } else {
            "healthy: all recorded checks passed".into()
        }
    }

    /// Stable process exit mapping for `health diag`:
    /// pass/warn=0, fail=1, unknown/inconclusive=3. Any Unknown
    /// is inconclusive even beside a Warn (N-43); an empty report
    /// is inconclusive too (no evidence is not a green light).
    pub fn exit_code(&self) -> i32 {
        let (p, w, f, u) = self.counts();
        if f > 0 {
            1
        } else if u > 0 || p + w + f + u == 0 {
            3
        } else {
            0
        }
    }

    fn clean(s: &str) -> String {
        // One line per check: strip control + bidi/format chars
        // so a hostile detail cannot forge lines or spoof text.
        // Mask secret-shaped KEY=value, KEY: value (cross-token),
        // "Bearer <tok>" and URI userinfo (B-C15).
        let flat: String = s
            .chars()
            .map(|c| {
                if c.is_control()
                    || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                        | '\u{200e}' | '\u{200f}' | '\u{feff}')
                {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        let secretish = |k: &str| {
            let ku = k
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .to_ascii_uppercase();
            [
                "PASS",
                "SECRET",
                "PRIVATE",
                "TOKEN",
                "OBFS",
                "UUID",
                "SHORT_ID",
                "PSK",
                "CREDENTIAL",
                "APIKEY",
                "API_KEY",
                "AUTH",
            ]
            .iter()
            .any(|m| ku.contains(m))
        };
        let toks: Vec<&str> = flat.split(' ').collect();
        let mut out: Vec<String> = Vec::new();
        let mut mask_next = false;
        for tok in toks {
            if mask_next {
                out.push("***".to_string());
                mask_next = false;
                continue;
            }
            if tok.eq_ignore_ascii_case("bearer") {
                out.push(tok.to_string());
                mask_next = true;
                continue;
            }
            if let Some((k, _v)) = tok.split_once('=') {
                if secretish(k) {
                    out.push(format!("{k}=***"));
                    continue;
                }
            }
            // KEY: value / KEY:value forms
            if let Some((k, v)) = tok.split_once(':') {
                if secretish(k) && !k.contains('/') {
                    if v.is_empty() {
                        out.push(format!("{k}:"));
                        mask_next = true;
                    } else {
                        out.push(format!("{k}:***"));
                    }
                    continue;
                }
            }
            if let Some((scheme, rest)) = tok.split_once("://") {
                if let Some((_, host)) = rest.rsplit_once('@') {
                    out.push(format!("{scheme}://***@{host}"));
                    continue;
                }
            }
            out.push(tok.to_string());
        }
        out.join(" ")
    }

    pub fn render_text(&self) -> String {
        let mut out = String::new();
        for p in &self.ports {
            out.push_str(&format!(
                "[{}] port {}/{} listening={}{}\n",
                p.status().as_str(),
                p.port,
                p.proto.as_str(),
                match p.listening {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unknown",
                },
                p.owner
                    .as_deref()
                    .map(|o| format!(" owner={}", Self::clean(o)))
                    .unwrap_or_default()
            ));
        }
        for s in &self.services {
            out.push_str(&format!(
                "[{}] service {} active={} enabled={}\n",
                s.status().as_str(),
                Self::clean(&s.name),
                opt_bool(s.active),
                opt_bool(s.enabled)
            ));
        }
        for c in &self.certs {
            out.push_str(&format!(
                "[{}] cert {} days_left={}{}\n",
                c.status().as_str(),
                Self::clean(&c.path),
                c.days_left
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "?".into()),
                c.san
                    .as_deref()
                    .map(|s| format!(" san={}", Self::clean(s)))
                    .unwrap_or_default()
            ));
        }
        for d in &self.disks {
            out.push_str(&format!(
                "[{}] disk {} used={} free_bytes={} total_bytes={}\n",
                d.status().as_str(),
                Self::clean(&d.mount),
                d.used_percent_x100()
                    .map(|p| format!("{}.{:02}%", p / 100, p % 100))
                    .unwrap_or_else(|| "?".into()),
                d.free_bytes,
                d.total_bytes
            ));
        }
        for i in &self.items {
            out.push_str(&format!(
                "[{}] {} {} {}\n",
                i.status.as_str(),
                Self::clean(&i.section),
                Self::clean(&i.name),
                Self::clean(&i.detail)
            ));
        }
        let (p, w, f, u) = self.counts();
        out.push_str(&format!(
            "overall={} pass={p} warn={w} fail={f} unknown={u}\n",
            self.overall().as_str()
        ));
        out.push_str(&format!("conclusion={}\n", Self::clean(&self.conclusion())));
        for f in self.findings() {
            out.push_str(&format!(
                "finding [{}] {} {}: {}; next: {}\n",
                f.status.as_str(),
                Self::clean(&f.code),
                Self::clean(&f.subject),
                Self::clean(&f.detail),
                Self::clean(&f.next_action)
            ));
        }
        out
    }

    pub fn to_json(&self) -> Value {
        let (p, w, f, u) = self.counts();
        json!({
            "overall": self.overall().as_str(),
            "conclusion": Self::clean(&self.conclusion()),
            "exit_code": self.exit_code(),
            "findings": self.findings().iter().map(|x| json!({
                "code": Self::clean(&x.code), "status": x.status.as_str(),
                "subject": Self::clean(&x.subject), "detail": Self::clean(&x.detail),
                "next_action": Self::clean(&x.next_action),
            })).collect::<Vec<_>>(),
            "counts": {"pass": p, "warn": w, "fail": f, "unknown": u},
            "ports": self.ports.iter().map(|x| json!({
                "port": x.port, "proto": x.proto.as_str(),
                "listening": x.listening, "owner": x.owner.as_deref().map(Self::clean),
                "status": x.status().as_str(),
            })).collect::<Vec<_>>(),
            "services": self.services.iter().map(|x| json!({
                "name": Self::clean(&x.name), "active": x.active, "enabled": x.enabled,
                "status": x.status().as_str(),
            })).collect::<Vec<_>>(),
            "certs": self.certs.iter().map(|x| json!({
                "path": Self::clean(&x.path), "days_left": x.days_left, "san": x.san.as_deref().map(Self::clean),
                "status": x.status().as_str(),
            })).collect::<Vec<_>>(),
            "disks": self.disks.iter().map(|x| json!({
                "mount": Self::clean(&x.mount), "total_bytes": x.total_bytes,
                "free_bytes": x.free_bytes,
                "used_percent_x100": x.used_percent_x100().map(|v| v as u64),
                "status": x.status().as_str(),
            })).collect::<Vec<_>>(),
            "items": self.items.iter().map(|x| json!({
                "section": Self::clean(&x.section), "name": Self::clean(&x.name),
                "status": x.status.as_str(), "detail": Self::clean(&x.detail),
            })).collect::<Vec<_>>(),
        })
    }
}

fn opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

// ============================================================ health gate
// Bash: core_post_upgrade_health_gate (src/13-clients.sh). Green
// only when config check, service running and ports listening ALL
// pass, plus the TLS smoke probe unless ABOX_SKIP_TRAFFIC_PROBE=1.
// Hysteria has no standalone config-check command, so its config
// leg is binary+config existence only. Unknown is never green.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreKind {
    Xray,
    SingBox,
    Hysteria,
    Shadowsocks,
}

impl CoreKind {
    /// Gate argument names, aligned with core::CoreKind::parse
    /// (N-47: hy2 alias and shadowsocks were refused here while
    /// every other surface accepted them).
    pub fn parse(s: &str) -> Option<CoreKind> {
        match s {
            "xray" => Some(CoreKind::Xray),
            "singbox" | "sing-box" => Some(CoreKind::SingBox),
            "hysteria" | "hy2" => Some(CoreKind::Hysteria),
            "shadowsocks" | "ssserver" | "ss" => Some(CoreKind::Shadowsocks),
            _ => None,
        }
    }
    pub fn config_path(&self) -> &'static str {
        match self {
            CoreKind::Xray => "/usr/local/etc/xray/config.json",
            CoreKind::SingBox => "/etc/sing-box/config.json",
            CoreKind::Hysteria => "/etc/hysteria/config.yaml",
            CoreKind::Shadowsocks => "/etc/shadowsocks/config.json",
        }
    }
    pub fn binary_path(&self) -> &'static str {
        match self {
            CoreKind::Xray => "/usr/local/bin/xray",
            CoreKind::SingBox => "/usr/local/bin/sing-box",
            CoreKind::Hysteria => "/usr/local/bin/hysteria",
            CoreKind::Shadowsocks => "/usr/local/bin/ssserver",
        }
    }
    /// systemd/OpenRC unit name (singbox -> sing-box, P1-1).
    pub fn unit_name(&self) -> &'static str {
        match self {
            CoreKind::Xray => "xray",
            CoreKind::SingBox => "sing-box",
            CoreKind::Hysteria => "hysteria",
            CoreKind::Shadowsocks => "shadowsocks",
        }
    }
    /// Config-check argv the caller runs for the config leg;
    /// `None` for Hysteria/Shadowsocks (binary+config existence
    /// only: neither ships a standalone check subcommand the
    /// executor whitelist could run; offline the JSON config
    /// still parses through the caller's config leg).
    pub fn config_check_argv(&self) -> Option<Vec<&'static str>> {
        match self {
            CoreKind::Xray => Some(vec![
                "/usr/local/bin/xray",
                "run",
                "-test",
                "-config",
                "/usr/local/etc/xray/config.json",
            ]),
            CoreKind::SingBox => Some(vec![
                "/usr/local/bin/sing-box",
                "check",
                "-c",
                "/etc/sing-box/config.json",
            ]),
            CoreKind::Hysteria | CoreKind::Shadowsocks => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HealthGateInput {
    pub config_ok: Option<bool>,
    pub service_running: Option<bool>,
    pub ports_listening: Option<bool>,
    pub tls_smoke_ok: Option<bool>,
    /// ABOX_SKIP_TRAFFIC_PROBE=1: the TLS leg is not required.
    pub skip_tls_probe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthVerdict {
    Green,
    Red {
        failed: Vec<&'static str>,
        unknown: Vec<&'static str>,
    },
}

impl HealthVerdict {
    pub fn is_green(&self) -> bool {
        matches!(self, HealthVerdict::Green)
    }
}

pub fn health_gate(input: &HealthGateInput) -> HealthVerdict {
    let mut legs: Vec<(&'static str, Option<bool>)> = vec![
        ("config", input.config_ok),
        ("service", input.service_running),
        ("ports", input.ports_listening),
    ];
    if !input.skip_tls_probe {
        legs.push(("tls_smoke", input.tls_smoke_ok));
    }
    let failed: Vec<&'static str> = legs
        .iter()
        .filter(|(_, v)| *v == Some(false))
        .map(|(n, _)| *n)
        .collect();
    let unknown: Vec<&'static str> = legs
        .iter()
        .filter(|(_, v)| v.is_none())
        .map(|(n, _)| *n)
        .collect();
    if failed.is_empty() && unknown.is_empty() {
        HealthVerdict::Green
    } else {
        HealthVerdict::Red { failed, unknown }
    }
}

/// Collapse per-port observations into the gate's ports leg:
/// empty = unknown (no expected ports is not a pass), any known
/// not-listening = false, any unknown = unknown, else true.
pub fn ports_all_listening(ports: &[PortCheck]) -> Option<bool> {
    if ports.is_empty() {
        return None;
    }
    if ports.iter().any(|p| p.listening == Some(false)) {
        return Some(false);
    }
    if ports.iter().any(|p| p.listening.is_none()) {
        return None;
    }
    Some(true)
}

pub fn services_all_running(services: &[ServiceCheck]) -> Option<bool> {
    if services.is_empty() {
        return None;
    }
    if services.iter().any(|s| s.active == Some(false)) {
        return Some(false);
    }
    if services.iter().any(|s| s.active.is_none()) {
        return None;
    }
    Some(true)
}

/// Every core green; an empty set is not green.
pub fn all_cores_green(verdicts: &[HealthVerdict]) -> bool {
    !verdicts.is_empty() && verdicts.iter().all(HealthVerdict::is_green)
}

/// Local listening ports from `ss` output (N-33/N-34). The Local
/// column index depends on the invocation: single-protocol
/// `ss -uln`/`-tln` has no Netid column (Local is field 4,
/// 0-indexed 3), while `ss -tuln` prepends Netid (Local is
/// field 5, 0-indexed 4). Reading field 5 of `-uln` output reads
/// the Peer column: real UDP listeners judge down and a peer
/// token can fake a listener. The header, when present, pins the
/// column by the `Local` token position; headerless output falls
/// back to the first token shape (Netid word = shifted columns).
/// Only the Local column counts, never Peer.
pub fn ss_local_addrs(text: &str) -> Vec<(Option<std::net::IpAddr>, u16)> {
    let mut local_idx: Option<usize> = None;
    let mut out: Vec<(Option<std::net::IpAddr>, u16)> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        if local_idx.is_none() {
            if let Some(i) = fields.iter().position(|f| *f == "Local") {
                local_idx = Some(i);
                continue;
            }
        }
        let idx = match local_idx {
            Some(i) => i,
            None => {
                if matches!(
                    fields[0],
                    "udp" | "tcp" | "udp6" | "tcp6" | "u_dgr" | "u_str"
                ) {
                    4
                } else {
                    3
                }
            }
        };
        if let Some(local) = fields.get(idx) {
            if let Some((addr, port)) = local.rsplit_once(':') {
                if let Ok(port) = port.trim_end_matches(']').parse::<u16>() {
                    if port > 0 {
                        // M18: strip %scope (127.0.0.1%lo,
                        // [fe80::1%eth0]) before parsing; a scoped
                        // loopback previously parsed as None and
                        // counted as evidence for any address.
                        let ip = addr
                            .trim_matches(['[', ']'])
                            .split('%')
                            .next()
                            .unwrap_or("")
                            .parse::<std::net::IpAddr>()
                            .ok()
                            .map(|ip| match ip {
                                std::net::IpAddr::V6(v6) => v6
                                    .to_ipv4_mapped()
                                    .map(std::net::IpAddr::V4)
                                    .unwrap_or(std::net::IpAddr::V6(v6)),
                                v4 => v4,
                            });
                        let e = (ip, port);
                        if !out.contains(&e) {
                            out.push(e);
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn ss_local_ports(text: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    for (_, p) in ss_local_addrs(text) {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
}

/// UDP listener evidence for one expected socket (shard-80):
/// a configured specific listen IP is only proved by that exact
/// address or a wildcard bind; another address (or an unrelated
/// process) on the same port proves nothing. No configured
/// listen = any local address counts.
pub fn udp_socket_listening(
    addrs: &[(Option<std::net::IpAddr>, u16)],
    port: u16,
    listen: Option<std::net::IpAddr>,
) -> bool {
    addrs.iter().any(|(ip, p)| {
        *p == port
            && match (listen, ip) {
                (None, _) => true,
                // M18: wildcard proves only its own family
                // (0.0.0.0 never covers IPv6; :: may be v6-only),
                // unknown address proves nothing specific.
                (Some(want), Some(got)) => {
                    let want = match want {
                        std::net::IpAddr::V6(v6) => v6
                            .to_ipv4_mapped()
                            .map(std::net::IpAddr::V4)
                            .unwrap_or(std::net::IpAddr::V6(v6)),
                        v4 => v4,
                    };
                    *got == want || (got.is_unspecified() && got.is_ipv4() == want.is_ipv4())
                }
                (Some(_), None) => false,
            }
    })
}

/// Anchor ports of the top-level `listen:` values in a hysteria
/// config.yaml (N-34). Indented lines (trafficStats listen, a TCP
/// stats endpoint) are not inbounds and never count. Values may
/// be single/double-quoted, carry a trailing `#` comment, and use
/// port hopping `:443,20000-30000` (first port is the anchor the
/// socket binds). One shared parser for the upgrade health gate,
/// health diag, and probe expected-sockets so the copies cannot
/// drift apart again.
pub fn hy2_listen_ports(text: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    // R11-1: top-level in any legal document shape (flow /
    // whole-file-indented / explicit key); deeper nested
    // trafficStats.listen still never counts. Scalar decode
    // covers quoted/escaped/tag/anchor values and comments.
    for rest in crate::domain::yaml_top_values(text, "listen") {
        let rest = crate::domain::yaml_scalar_value(&rest);
        if rest
            .chars()
            .any(|c| !c.is_ascii_graphic() && !crate::domain::yaml_ws(c))
        {
            continue;
        }
        let anchor = crate::domain::yaml_trim(rest.split(',').next().unwrap_or(""));
        let anchor = anchor.trim_matches(|c| c == '"' || c == '\'');
        if let Some(p) = anchor
            .rsplit(':')
            .next()
            .and_then(|v| crate::domain::yaml_trim(v).parse::<u16>().ok())
        {
            if p > 0 && !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    ports
}

// ============================================================ speed stats
// Bash: DNS DoT/DoH/plain benchmark (src/10-users-dns.sh) -- three
// real queries per candidate, a timing counts only when it matches
// ^[0-9]+([.][0-9]+)?$, the reported figure is the median, the
// winner is most successes then lowest median, and the winner is
// applied only with >= 2 successes. Throughput helpers are the
// Rust-side equivalent for download-speed samples (bench.sh leg).

/// Bash timing acceptance: `^[0-9]+([.][0-9]+)?$`.
pub fn parse_timing_ms(s: &str) -> Option<f64> {
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    s.parse::<f64>().ok().filter(|v| v.is_finite())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpeedStats {
    pub attempts: usize,
    pub successes: usize,
    pub median_ms: Option<f64>,
    pub mean_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
}

impl SpeedStats {
    pub fn success_rate_x100(&self) -> Option<u128> {
        if self.attempts == 0 {
            return None;
        }
        Some(self.successes as u128 * 10_000 / self.attempts as u128)
    }
}

/// Median exactly as the Bash awk: odd count takes the middle
/// value, even count averages the two middle values.
pub fn median(values: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    if n % 2 == 1 {
        Some(v[n / 2])
    } else {
        Some((v[n / 2 - 1] + v[n / 2]) / 2.0)
    }
}

/// Stats over raw probe outcomes: `None` (or a non-finite /
/// negative value) is a failed attempt, mirroring Bash dropping
/// any timing that fails the decimal regex.
pub fn speed_stats(samples: &[Option<f64>]) -> SpeedStats {
    let ok: Vec<f64> = samples
        .iter()
        .filter_map(|s| *s)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    let n = ok.len();
    SpeedStats {
        attempts: samples.len(),
        successes: n,
        median_ms: median(&ok),
        mean_ms: (n > 0).then(|| ok.iter().sum::<f64>() / n as f64),
        min_ms: ok.iter().copied().reduce(f64::min),
        max_ms: ok.iter().copied().reduce(f64::max),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpeedCandidate {
    pub label: String,
    pub stats: SpeedStats,
}

/// Bash winner rule: strictly more successes wins; equal successes
/// go to the strictly lower median; first candidate keeps ties.
/// Candidates with zero successes never win, and the winner must
/// reach `min_successes` (Bash applies DNS changes only at >= 2).
pub fn select_best_speed(
    candidates: &[SpeedCandidate],
    min_successes: usize,
) -> Option<&SpeedCandidate> {
    let mut best: Option<&SpeedCandidate> = None;
    for c in candidates {
        if c.stats.successes == 0 {
            continue;
        }
        let wins = match best {
            None => true,
            Some(b) => {
                c.stats.successes > b.stats.successes
                    || (c.stats.successes == b.stats.successes
                        && match (c.stats.median_ms, b.stats.median_ms) {
                            (Some(cm), Some(bm)) => cm < bm,
                            _ => false,
                        })
            }
        };
        if wins {
            best = Some(c);
        }
    }
    best.filter(|b| b.stats.successes >= min_successes)
}

/// Throughput of one transfer sample in Mbit/s (decimal mega,
/// as speedtest tools report). `None` on a non-positive duration.
pub fn throughput_mbps(bytes: u64, seconds: f64) -> Option<f64> {
    if !seconds.is_finite() || seconds <= 0.0 {
        return None;
    }
    Some(bytes as f64 * 8.0 / seconds / 1_000_000.0)
}

/// Median throughput over transfer samples; failed samples
/// (zero/negative duration) are dropped, not averaged as zero.
pub fn median_throughput_mbps(samples: &[(u64, f64)]) -> Option<f64> {
    let rates: Vec<f64> = samples
        .iter()
        .filter_map(|(b, s)| throughput_mbps(*b, *s))
        .collect();
    median(&rates)
}

// ============================================================ Leg C: toolbox 1/2/3/8 judgement
// Pure layer for Bash toolbox items 1 (A-Check), 2 (benchmark),
// 3 (IP quality), 8 (IP / timezone / download-source). I/O and
// controlled execution live in toolbox.rs; everything here is
// deterministic judgement over bytes/values the caller fetched.

/// Bash IP protocol preference (.ip-pref: ipv4|ipv6|dual).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpPref {
    Ipv4,
    Ipv6,
    Dual,
}

impl IpPref {
    pub fn parse(s: &str) -> Option<IpPref> {
        match s.trim() {
            "ipv4" => Some(IpPref::Ipv4),
            "ipv6" => Some(IpPref::Ipv6),
            "dual" => Some(IpPref::Dual),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            IpPref::Ipv4 => "ipv4",
            IpPref::Ipv6 => "ipv6",
            IpPref::Dual => "dual",
        }
    }
    /// Listener address the preference implies for new deployments.
    pub fn listener(&self) -> &'static str {
        match self {
            IpPref::Ipv4 => "0.0.0.0",
            IpPref::Ipv6 | IpPref::Dual => "::",
        }
    }
}

fn v4_in(ip: u32, base: [u8; 4], prefix: u32) -> bool {
    let b = u32::from_be_bytes(base);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    ip & mask == b & mask
}

/// Bash `valid_public_ip` (python ipaddress is_global + explicit
/// blocked nets). Only globally routable unicast passes: private,
/// loopback, link-local, CGNAT, documentation, benchmarking,
/// multicast, reserved and IPv4-mapped forms are all refused.
/// IPv6 must additionally sit in 2000::/3 (global unicast); python
/// would call e.g. 4000::1 "global", which no echo endpoint should
/// ever answer, so Rust is deliberately stricter there.
pub fn valid_public_ip(s: &str) -> bool {
    let Ok(ip) = s.trim().parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let n = u32::from(v4);
            const BLOCKED: &[([u8; 4], u32)] = &[
                ([0, 0, 0, 0], 8),       // "this host"
                ([10, 0, 0, 0], 8),      // RFC1918
                ([100, 64, 0, 0], 10),   // CGNAT shared
                ([127, 0, 0, 0], 8),     // loopback
                ([169, 254, 0, 0], 16),  // link-local
                ([172, 16, 0, 0], 12),   // RFC1918
                ([192, 0, 0, 0], 24),    // IETF special (Bash explicit)
                ([192, 0, 2, 0], 24),    // TEST-NET-1
                ([192, 88, 99, 0], 24),  // 6to4 relay anycast (deprecated)
                ([192, 168, 0, 0], 16),  // RFC1918
                ([198, 18, 0, 0], 15),   // benchmarking
                ([198, 51, 100, 0], 24), // TEST-NET-2
                ([203, 0, 113, 0], 24),  // TEST-NET-3
                ([224, 0, 0, 0], 4),     // multicast
                ([240, 0, 0, 0], 4),     // reserved + broadcast
            ];
            !BLOCKED.iter().any(|(base, p)| v4_in(n, *base, *p))
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            if seg[0] & 0xe000 != 0x2000 {
                return false; // outside global unicast 2000::/3
            }
            // Special-purpose inside 2000::/3 (H-21): documentation
            // 2001:db8::/32 + 3fff::/16 (RFC 9637 /20 within),
            // benchmarking 2001:2::/48, Teredo 2001::/32, AMT
            // 2001:3::/32, ORCHIDv1 2001:10::/28, ORCHIDv2
            // 2001:20::/28. (NAT64 64:ff9b::/96 is outside
            // 2000::/3 and already refused above -- N-66 dead code
            // removed.)
            !(seg[0] == 0x3fff && seg[1] & 0xf000 == 0)
                && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
                && !(seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0)
                && !(seg[0] == 0x2001 && seg[1] == 0x0000)
                && !(seg[0] == 0x2001 && seg[1] == 0x0003)
                && !(seg[0] == 0x2001 && seg[1] & 0xfff0 == 0x0010)
                && !(seg[0] == 0x2001 && seg[1] & 0xfff0 == 0x0020)
        }
    }
}

/// Parse an IP-echo response body exactly as Bash __abox_try_v4/v6:
/// at most 4096 bytes, all whitespace stripped, family must match
/// the leg (`want_v6`: Some(true)=v6 only, Some(false)=v4 only,
/// None=either), and the result must be a valid public IP.
pub fn parse_public_ip_body(body: &[u8], want_v6: Option<bool>) -> Option<std::net::IpAddr> {
    if body.len() > 4096 {
        return None;
    }
    let text: String = body
        .iter()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| *b as char)
        .collect();
    let is_v6 = text.contains(':');
    if let Some(want) = want_v6 {
        if want != is_v6 {
            return None;
        }
    }
    if !valid_public_ip(&text) {
        return None;
    }
    text.parse().ok()
}

/// One SHA256SUMS entry, Bash awk parity: `$2==f || $2=="*"f`,
/// first match wins, digest must be 64 hex (returned lowercase).
pub fn sha256sums_entry(sums: &str, asset: &str) -> Option<String> {
    for line in sums.lines() {
        let mut it = line.split_whitespace();
        let (Some(digest), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        if name == asset || name == format!("*{asset}") {
            if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(digest.to_ascii_lowercase());
            }
            return None;
        }
    }
    None
}

/// A-Check Rust binary structural gate: sizeable ELF executable.
/// A-Check is Rust-only since v4.17.0 (2026-12-17); the toolbox
/// stages the signed-mirror `acheck-rs-<arch>` binary, never the
/// retired acheck.py. The Ed25519-signed SHA256SUMS is the trust
/// anchor; this gate only refuses obviously wrong bytes (HTML
/// error page, script, truncated download) before execution.
pub fn acheck_elf_ok(data: &[u8]) -> Result<(), String> {
    if data.len() < 100_000 {
        return Err(format!(
            "acheck-rs too small: {} bytes (<100000)",
            data.len()
        ));
    }
    if !data.starts_with(b"\x7fELF") {
        return Err("acheck-rs is not an ELF binary".into());
    }
    Ok(())
}

/// Bash `validate_test_script` structural half (bash -n is the
/// caller's controlled-exec step): 1000..=2000000 bytes, bash
/// shebang, no HTML in the first 25 lines.
pub fn test_script_structural_ok(data: &[u8]) -> Result<(), String> {
    if !(1000..=2_000_000).contains(&data.len()) {
        return Err(format!(
            "test script size {} outside 1000..=2000000",
            data.len()
        ));
    }
    let text = String::from_utf8_lossy(data);
    let first = text.lines().next().unwrap_or("");
    // ^#!.*(bash|env[[:space:]]+bash)([[:space:]]|$)
    // H-21: only the first interpreter counts; a trailing
    // comment mentioning bash does not make it a bash script.
    let shebang_ok = first.starts_with("#!") && {
        let mut toks = first[2..].split_whitespace();
        match toks.next() {
            Some(tok) if tok == "bash" || tok.ends_with("/bash") => true,
            Some(tok) if tok == "env" || tok.ends_with("/env") => toks
                .find(|t| !t.starts_with('-'))
                .is_some_and(|t| t == "bash" || t.ends_with("/bash")),
            _ => false,
        }
    };
    if !shebang_ok {
        return Err(format!("test script shebang is not bash: {first:?}"));
    }
    for line in text.lines().take(25) {
        let low = line.to_ascii_lowercase();
        if low.contains("<!doctype html") || low.contains("<html") {
            return Err("test script looks like an HTML error page".into());
        }
    }
    Ok(())
}

/// IP-quality facts from a geo/IP-info provider. Flags are
/// Option: a provider that does not report them yields None and
/// the verdict says "unknown" instead of inventing a score.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IpInfo {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub isp: String,
    pub org: String,
    pub asn: String,
    pub timezone: String,
    pub hosting: Option<bool>,
    pub proxy: Option<bool>,
    pub mobile: Option<bool>,
}

/// Parse ipwho.is / ip-api.com / ipapi.co JSON shapes (the fields
/// toolbox 3's built-in leg reports). None when no IP is present
/// or the provider reported failure.
pub fn parse_ip_info_json(text: &str) -> Option<IpInfo> {
    let v: Value = serde_json::from_str(text).ok()?;
    if v.get("success").and_then(Value::as_bool) == Some(false)
        || v.get("status").and_then(Value::as_str) == Some("fail")
    {
        return None;
    }
    let s = |keys: &[&str]| -> String {
        for k in keys {
            if let Some(x) = v.get(k).and_then(Value::as_str) {
                // Whitespace-only must not block the fallback key,
                // and padded values (ip especially) are trimmed.
                let x = x.trim();
                if !x.is_empty() {
                    return x.to_string();
                }
            }
        }
        String::new()
    };
    let ip = s(&["ip", "query"]);
    if ip.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let conn = v.get("connection").cloned().unwrap_or(Value::Null);
    let sec = v.get("security").cloned().unwrap_or(Value::Null);
    // Same flag at top level and under `security` merges with any
    // true winning: a top-level false must not mask a nested true
    // (and vice versa). Both false -> Some(false), absent -> None.
    let flag = |top: &str, nested: &Value, key: &str| -> Option<bool> {
        match (
            v.get(top).and_then(Value::as_bool),
            nested.get(key).and_then(Value::as_bool),
        ) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), _) | (_, Some(false)) => Some(false),
            (None, None) => None,
        }
    };
    let asn = match conn.get("asn") {
        // Only a non-negative integer is an ASN; -5 / 1.5 from a
        // drifting provider must not render as AS-5 / AS1.5.
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|a| format!("AS{a}"))
            .unwrap_or_else(|| s(&["asn", "as"])),
        _ => s(&["asn", "as"]),
    };
    Some(IpInfo {
        ip,
        country: s(&["country", "country_name"]),
        country_code: s(&["country_code", "countryCode"]),
        region: s(&["region", "regionName"]),
        city: s(&["city"]),
        isp: {
            let x = s(&["isp"]);
            if x.is_empty() {
                conn.get("isp").and_then(Value::as_str).unwrap_or("").into()
            } else {
                x
            }
        },
        org: {
            let x = s(&["org"]);
            if x.is_empty() {
                conn.get("org").and_then(Value::as_str).unwrap_or("").into()
            } else {
                x
            }
        },
        asn,
        timezone: {
            let x = s(&["timezone"]);
            if x.is_empty() {
                v.get("timezone")
                    .and_then(|t| t.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into()
            } else {
                x
            }
        },
        hosting: flag("hosting", &sec, "hosting"),
        // N-44: proxy/vpn/tor at top level and under security are
        // one combined flag; any true wins. The old or_else chain
        // short-circuited on proxy=false and never read vpn/tor
        // (top-level vpn/tor were not read at all).
        proxy: {
            let flags = [
                flag("proxy", &sec, "proxy"),
                flag("vpn", &sec, "vpn"),
                flag("tor", &sec, "tor"),
            ];
            if flags.contains(&Some(true)) {
                Some(true)
            } else if flags.contains(&Some(false)) {
                Some(false)
            } else {
                None
            }
        },
        mobile: flag("mobile", &sec, "mobile"),
    })
}

/// Datacenter-org keyword heuristic, used only when the provider
/// gives no hosting flag; the verdict labels it a heuristic.
pub fn org_looks_datacenter(org: &str) -> bool {
    // H-21: whole-token match (MyCloudy/Serverius/Notamazon are
    // not cloud/server/amazon).
    let tokens: Vec<String> = org
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect();
    const KEYS: &[&str] = &[
        "amazon",
        "google",
        "microsoft",
        "azure",
        "oracle",
        "digitalocean",
        "linode",
        "vultr",
        "hetzner",
        "ovh",
        "alibaba",
        "tencent",
        "cloud",
        "hosting",
        "datacenter",
        "server",
        "vps",
    ];
    tokens.iter().any(|t| KEYS.contains(&t.as_str()))
        || tokens
            .windows(2)
            .any(|w| w[0] == "data" && w[1] == "center")
}

/// Human verdict lines for toolbox 3's built-in leg. Streaming
/// unlock / route tests are NOT claimed here: those need the
/// Check.Place script (stage_test_script IpQuality).
pub fn ip_quality_lines(info: &IpInfo) -> Vec<String> {
    let yn = |b: Option<bool>| match b {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown (provider did not report)",
    };
    let hosting = match info.hosting {
        Some(_) => yn(info.hosting).to_string(),
        None if org_looks_datacenter(&format!("{} {}", info.org, info.isp)) => {
            "likely (org-name heuristic, provider gave no flag)".into()
        }
        None => yn(None).to_string(),
    };
    // Provider fields are remote-controlled: replace control
    // chars (newline/CR/tab/ESC/...) so a hostile or broken
    // response cannot forge extra verdict lines or inject
    // terminal escape sequences. One line per entry.
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    vec![
        format!("IP: {}", clean(&info.ip)),
        format!(
            "location: {} {} {} ({})",
            clean(&info.city),
            clean(&info.region),
            clean(&info.country),
            clean(&info.country_code)
        ),
        format!(
            "ISP/org: {} / {} {}",
            clean(&info.isp),
            clean(&info.org),
            clean(&info.asn)
        ),
        format!("timezone: {}", clean(&info.timezone)),
        format!("hosting/datacenter: {hosting}"),
        format!("proxy/VPN/Tor: {}", yn(info.proxy)),
        format!("mobile: {}", yn(info.mobile)),
        "streaming unlock / return-route: not measured by built-in leg; run Check.Place (toolbox 3 script)".into(),
    ]
}

/// Built-in benchmark result (toolbox 2 without bench.sh).
/// Net fields are None when no download leg ran — never faked.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct BenchReport {
    pub cpu_mops: f64,
    pub disk_write_mbps: f64,
    pub disk_read_mbps: f64,
    pub net_down_mbps: Option<f64>,
    pub net_latency_ms: Option<f64>,
}

impl BenchReport {
    pub fn render_lines(&self) -> Vec<String> {
        let mut out = vec![
            format!("CPU single-thread: {:.1} Mops/s", self.cpu_mops),
            format!("disk write: {:.1} MB/s", self.disk_write_mbps),
            format!("disk read: {:.1} MB/s", self.disk_read_mbps),
        ];
        match (self.net_down_mbps, self.net_latency_ms) {
            (Some(m), Some(ms)) => out.push(format!(
                "network download: {m:.1} Mbit/s (connect {ms:.0} ms)"
            )),
            (Some(m), None) => out.push(format!("network download: {m:.1} Mbit/s")),
            _ => out.push("network download: not measured".into()),
        }
        out
    }
    pub fn to_json(self) -> Value {
        json!({
            "cpu_mops": self.cpu_mops,
            "disk_write_mbps": self.disk_write_mbps,
            "disk_read_mbps": self.disk_read_mbps,
            "net_down_mbps": self.net_down_mbps,
            "net_latency_ms": self.net_latency_ms,
        })
    }
}

/// Bash `valid_timezone_name` shape half:
/// ^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$ (TZif existence is the
/// caller's root-relative check).
pub fn valid_timezone_name_shape(tz: &str) -> bool {
    !tz.is_empty()
        && tz.split('/').all(|part| {
            // H-21: a component may not start/end with '-' or be
            // all punctuation ("-Foo/Bar", "-", "Foo/-Bar").
            !part.is_empty()
                && part
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
        })
}

/// Bash `timezone_for_country` table (default zone per country).
pub fn timezone_for_country(code: &str) -> Option<&'static str> {
    Some(match code.to_ascii_uppercase().as_str() {
        "CN" => "Asia/Shanghai",
        "HK" => "Asia/Hong_Kong",
        "TW" => "Asia/Taipei",
        "SG" => "Asia/Singapore",
        "JP" => "Asia/Tokyo",
        "KR" => "Asia/Seoul",
        "IN" => "Asia/Kolkata",
        "ID" => "Asia/Jakarta",
        "TH" => "Asia/Bangkok",
        "VN" => "Asia/Ho_Chi_Minh",
        "MY" => "Asia/Kuala_Lumpur",
        "PH" => "Asia/Manila",
        "AU" => "Australia/Sydney",
        "NZ" => "Pacific/Auckland",
        "US" => "America/New_York",
        "CA" => "America/Toronto",
        "BR" => "America/Sao_Paulo",
        "MX" => "America/Mexico_City",
        "GB" | "UK" => "Europe/London",
        "IE" => "Europe/Dublin",
        "FR" => "Europe/Paris",
        "DE" => "Europe/Berlin",
        "NL" => "Europe/Amsterdam",
        "BE" => "Europe/Brussels",
        "CH" => "Europe/Zurich",
        "AT" => "Europe/Vienna",
        "SE" => "Europe/Stockholm",
        "NO" => "Europe/Oslo",
        "FI" => "Europe/Helsinki",
        "PL" => "Europe/Warsaw",
        "CZ" => "Europe/Prague",
        "ES" => "Europe/Madrid",
        "IT" => "Europe/Rome",
        "PT" => "Europe/Lisbon",
        "RU" => "Europe/Moscow",
        "TR" => "Europe/Istanbul",
        "AE" => "Asia/Dubai",
        "SA" => "Asia/Riyadh",
        "IL" => "Asia/Jerusalem",
        "ZA" => "Africa/Johannesburg",
        "EG" => "Africa/Cairo",
        "NG" => "Africa/Lagos",
        "AR" => "America/Argentina/Buenos_Aires",
        "CL" => "America/Santiago",
        _ => return None,
    })
}

/// Case-insensitive substring filter for the timezone picker.
pub fn filter_timezones(zones: &[String], query: &str) -> Vec<String> {
    let q = query.trim().to_ascii_lowercase();
    zones
        .iter()
        .filter(|z| q.is_empty() || z.to_ascii_lowercase().contains(&q))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(domain: &str, raw: i64) -> SniCandidate {
        SniCandidate {
            domain: domain.into(),
            raw_score: raw,
            tls13: Check::Yes,
            alpn: "h2".into(),
            san: Check::Yes,
            asn_match: false,
            same_country: false,
            cdn_penalty: 0,
        }
    }

    #[test]
    fn n33_ss_local_ports_real_formats_peer_never_counts() {
        // Real `ss -uln` (no Netid, Local = field 4).
        let uln = "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
                   UNCONN 0 0 127.0.0.1:18443 0.0.0.0:*\n\
                   UNCONN 0 0 0.0.0.0:9999 203.0.113.7:18444\n";
        assert_eq!(ss_local_ports(uln), vec![18443, 9999]);
        // Headerless single-protocol rows.
        assert_eq!(
            ss_local_ports("UNCONN 0 0 0.0.0.0:18443 0.0.0.0:*\n"),
            vec![18443]
        );
        // `ss -tuln` Netid shape (Local = field 5).
        let tuln = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
                    udp UNCONN 0 0 0.0.0.0:18443 0.0.0.0:*\n\
                    tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n";
        assert_eq!(ss_local_ports(tuln), vec![18443, 443]);
        assert_eq!(
            ss_local_ports("udp UNCONN 0 0 [::]:18443 [::]:*\n"),
            vec![18443]
        );
    }

    #[test]
    fn n34_hy2_listen_ports_top_level_quotes_hopping() {
        let yaml = "listen: ':18444,20000-20010' # main\n\
                    trafficStats:\n  listen: 127.0.0.1:29173\n\
                    auth:\n  type: password\n";
        assert_eq!(hy2_listen_ports(yaml), vec![18444]);
        assert_eq!(hy2_listen_ports("listen: :443\n"), vec![443]);
        assert_eq!(
            hy2_listen_ports("listen: \"0.0.0.0:8443\" # x\n"),
            vec![8443]
        );
        assert!(hy2_listen_ports("trafficStats:\n  listen: 127.0.0.1:29173\n").is_empty());
    }

    #[test]
    fn ds80_udp_listening_respects_configured_listen_addr() {
        let want: std::net::IpAddr = "203.0.113.1".parse().unwrap();
        let other = ss_local_addrs(
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
             UNCONN 0 0 127.0.0.1:443 0.0.0.0:*\n",
        );
        assert!(!udp_socket_listening(&other, 443, Some(want)));
        assert!(udp_socket_listening(&other, 443, None));
        let wild = ss_local_addrs("UNCONN 0 0 0.0.0.0:443 0.0.0.0:*\n");
        assert!(udp_socket_listening(&wild, 443, Some(want)));
        let exact = ss_local_addrs("UNCONN 0 0 203.0.113.1:443 0.0.0.0:*\n");
        assert!(udp_socket_listening(&exact, 443, Some(want)));
        // M18: wildcard proves only its own family.
        let v6wild = ss_local_addrs("udp UNCONN 0 0 [::]:443 [::]:*\n");
        assert!(!udp_socket_listening(&v6wild, 443, Some(want)));
        let want6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        assert!(udp_socket_listening(&v6wild, 443, Some(want6)));
        assert!(!udp_socket_listening(&wild, 443, Some(want6)));
        assert!(!udp_socket_listening(&exact, 8443, Some(want)));
        // Scoped loopback is loopback, not any-address evidence.
        let scoped = ss_local_addrs("UNCONN 0 0 127.0.0.1%lo:443 0.0.0.0:*\n");
        assert!(!udp_socket_listening(&scoped, 443, Some(want)));
        let scoped6 = ss_local_addrs("udp UNCONN 0 0 [fe80::1%eth0]:443 [::]:*\n");
        assert!(!udp_socket_listening(&scoped6, 443, Some(want6)));
        // v4-mapped bind proves the v4 address.
        let mapped = ss_local_addrs("udp UNCONN 0 0 [::ffff:203.0.113.1]:443 [::]:*\n");
        assert!(udp_socket_listening(&mapped, 443, Some(want)));
        // Unparseable local address proves nothing specific.
        assert!(!udp_socket_listening(&[(None, 443)], 443, Some(want)));
    }

    #[test]
    fn domain_penalty_matches_bash_cases() {
        assert_eq!(sni_domain_penalty("www.apple.com"), 1800);
        assert_eq!(sni_domain_penalty("foo.apple.com"), 2400);
        assert_eq!(sni_domain_penalty("apple.com"), 2460); // 2400 + bare 60 (N-66)
        assert_eq!(sni_domain_penalty("www.google.com"), 500);
        assert_eq!(sni_domain_penalty("mail.google.com"), 2400);
        assert_eq!(sni_domain_penalty("www.nike.com"), 500);
        assert_eq!(sni_domain_penalty("docs.example.com"), -120);
        assert_eq!(sni_domain_penalty("support.apple.com"), 2280);
        assert_eq!(sni_domain_penalty("www.apache.org"), -220);
        assert_eq!(sni_domain_penalty("apache.org"), 60); // *. bonus only, + bare 60 (N-66)
        assert_eq!(sni_domain_penalty("cdn.cloudflare.com"), 400);
        assert_eq!(sni_domain_penalty("www.samsung.com"), -60);
        assert_eq!(sni_domain_penalty("example.com"), 60); // bare-domain penalty (N-66)
        assert_eq!(sni_domain_penalty("WWW.APPLE.COM"), 1800);
    }

    #[test]
    fn org_cdn_penalty_whole_words_only() {
        assert_eq!(sni_org_cdn_penalty("example.com", "Cloudflare, Inc."), 500);
        assert_eq!(sni_org_cdn_penalty("example.com", "METANET AG"), 0);
        assert_eq!(sni_org_cdn_penalty("www.google.com", "Example ISP"), 1000);
        assert_eq!(sni_org_cdn_penalty("example.com", "Amazon.com, Inc."), 220);
        assert_eq!(
            sni_org_cdn_penalty("example.com", "Microsoft Corporation"),
            180
        );
        assert_eq!(sni_org_cdn_penalty("fastly.example.net", "Example"), 500);
        assert_eq!(sni_org_cdn_penalty("example.com", "unknown"), 0);
    }

    #[test]
    fn raw_and_probe_scores() {
        assert_eq!(sni_raw_score(0.03, 0.05, 0.08, -220), Some(-174));
        assert_eq!(sni_raw_score(f64::NAN, 0.0, 0.0, 0), None);
        assert_eq!(sni_probe_penalty("example.com", "1.1", 503), 530); // 60 bare + 350 + 120
        assert_eq!(sni_probe_penalty("example.com", "2", 200), 60);
        assert_eq!(sni_probe_penalty("example.com", "3", 404), 60);
        assert!(valid_sni("www.example.com"));
        assert!(!valid_sni("-bad.example.com"));
        assert!(!valid_sni("localhost"));
        assert!(is_apple_like_sni("CDN.Apple.com"));
        assert!(!is_apple_like_sni("notapple.com"));
    }

    #[test]
    fn fit_tier_precedence() {
        use Check::*;
        assert_eq!(sni_fit_tier(Unknown, "h2", Yes, true, true, 0), SniTier::U);
        assert_eq!(sni_fit_tier(Yes, "unknown", Yes, true, true, 0), SniTier::U);
        assert_eq!(sni_fit_tier(No, "h2", Yes, true, true, 0), SniTier::D);
        assert_eq!(
            sni_fit_tier(Yes, "http/1.1", Yes, true, true, 0),
            SniTier::D
        );
        assert_eq!(sni_fit_tier(Yes, "h2", Yes, true, true, 300), SniTier::R);
        assert_eq!(sni_fit_tier(Yes, "h2", Yes, true, false, 299), SniTier::A);
        assert_eq!(sni_fit_tier(Yes, "h2", Yes, false, true, 0), SniTier::B);
        assert_eq!(sni_fit_tier(Yes, "h2", Yes, false, false, 0), SniTier::C);
    }

    #[test]
    fn ranking_score_first_asn_tiebreak_only() {
        let mut a_tier = cand("a.example.com", 0);
        a_tier.asn_match = true;
        let mut b_tier = cand("b.example.com", 100);
        b_tier.same_country = true; // adjusted -150, outranks A on score
        let ranked = rank_sni_candidates(vec![a_tier, b_tier]);
        assert_eq!(ranked[0].domain, "b.example.com");
        assert_eq!(ranked[0].tier(), SniTier::B);

        // Exact score tie: asn_match, then same_country, then domain.
        let mut x = cand("x.example.com", 10);
        x.same_country = true;
        x.raw_score = 260; // adjusted 10
        let mut y = cand("y.example.com", 10);
        y.asn_match = true;
        let z = cand("a.example.com", 10);
        let ranked = rank_sni_candidates(vec![x, z, y]);
        let order: Vec<&str> = ranked.iter().map(|c| c.domain.as_str()).collect();
        assert_eq!(order, ["y.example.com", "x.example.com", "a.example.com"]);
    }

    #[test]
    fn select_skips_r_u_d() {
        let mut r = cand("r.example.com", -500);
        r.cdn_penalty = 500;
        let mut u = cand("u.example.com", -400);
        u.tls13 = Check::Unknown;
        u.alpn = "unknown".into();
        u.san = Check::Unknown;
        let c = cand("c.example.com", 0);
        let ranked = rank_sni_candidates(vec![c, u.clone(), r.clone()]);
        assert_eq!(select_sni(&ranked).unwrap().domain, "c.example.com");
        assert_eq!(r.tier(), SniTier::R);
        assert_eq!(u.tier(), SniTier::U);
        assert!(select_sni(&[r, u]).is_none());
    }

    const VN2: &str = r#"{"interfaces":[{"name":"eth0","traffic":{"month":[
        {"date":{"year":2026,"month":11},"rx":100,"tx":200},
        {"date":{"year":2026,"month":12},"rx":300,"tx":400}]}}]}"#;
    const VN1: &str = r#"{"interfaces":[{"name":"eth0","traffic":{"months":[
        {"year":2026,"month":12,"rx":10,"tx":20}]}}]}"#;

    #[test]
    fn vnstat_json_v2_v1_and_empty() {
        let t = parse_vnstat_month(VN2, None, 2026, 12).unwrap();
        assert_eq!(
            t,
            MonthTraffic {
                rx_bytes: 300,
                tx_bytes: 400
            }
        );
        assert_eq!(t.total_bytes(), 700);
        let t = parse_vnstat_month(VN1, Some("eth0"), 2026, 12).unwrap();
        assert_eq!(
            t,
            MonthTraffic {
                rx_bytes: 10 * 1024,
                tx_bytes: 20 * 1024
            }
        );
        // Fresh database: named interface, traffic object, no series.
        let empty = r#"{"interfaces":[{"name":"eth0","traffic":{}}]}"#;
        assert_eq!(
            parse_vnstat_month(empty, None, 2026, 12)
                .unwrap()
                .total_bytes(),
            0
        );
        // Structurally missing documents must not read as 0.
        assert!(parse_vnstat_month("{}", None, 2026, 12).is_err());
        assert!(parse_vnstat_month(r#"{"interfaces":[]}"#, None, 2026, 12).is_err());
        assert!(matches!(
            parse_vnstat_month(VN2, None, 2027, 1),
            Err(TrafficError::MonthNotFound { .. })
        ));
        let floaty = r#"{"interfaces":[{"traffic":{"month":[
            {"date":{"year":2026,"month":12},"rx":1.5,"tx":2}]}}]}"#;
        assert!(parse_vnstat_month(floaty, None, 2026, 12).is_err());
    }

    #[test]
    fn vnstat_oneline_month_must_match() {
        // fields: 1 ver,2 iface,3..7 day, 8 month stamp, 9/10/11 rx/tx/total
        let line = "1;eth0;2026-12-11;1;2;3;4;2026-12;100;200;300;5;6;7;8";
        let t = parse_vnstat_oneline(line, 2026, 12).unwrap();
        assert_eq!(t.total_bytes(), 300);
        assert!(parse_vnstat_oneline(line, 2027, 1).is_err());
        let bad_total = "1;eth0;2026-12-11;1;2;3;4;2026-12;100;200;999";
        assert!(parse_vnstat_oneline(bad_total, 2026, 12).is_err());
    }

    #[test]
    fn vnstat_oneline_human_units() {
        // Real `vnstat --oneline` (no `b`) prints human units
        // (S1 live: "70.05 GiB"); all four units convert to bytes.
        let gib = 1024 * 1024 * 1024u64;
        let line = "1;eth0;2026-12-11;1;2;3;4;2026-12;1.50 GiB;512.00 MiB;2.00 GiB;5;6;7;8";
        let t = parse_vnstat_oneline(line, 2026, 12).unwrap();
        assert_eq!(t.rx_bytes, 3 * gib / 2);
        assert_eq!(t.tx_bytes, gib / 2);
        assert_eq!(t.total_bytes(), 2 * gib as u128);
        let line = "1;eth0;2026-12-11;1;2;3;4;2026-12;1024.00 KiB;1.00 TiB;1.00 TiB";
        // total display-rounds the extra MiB away: within tolerance.
        let t = parse_vnstat_oneline(line, 2026, 12).unwrap();
        assert_eq!(t.rx_bytes, 1024 * 1024);
        assert_eq!(t.tx_bytes, 1024 * gib);
        // 70.05 GiB rounds to the nearest byte.
        let line = "1;eth0;2026-12-11;1;2;3;4;2026-12;70.05 GiB;0.01 GiB;70.07 GiB";
        let t = parse_vnstat_oneline(line, 2026, 12).unwrap();
        assert_eq!(t.rx_bytes, (7005 * gib + 50) / 100);
        // A total off by far more than display rounding still fails,
        // as do decimal units, bare decimals and junk.
        for bad in [
            "1;eth0;2026-12-11;1;2;3;4;2026-12;70.05 GiB;0.01 GiB;71.00 GiB",
            "1;eth0;2026-12-11;1;2;3;4;2026-12;70.05 GB;0.01 GB;70.06 GB",
            "1;eth0;2026-12-11;1;2;3;4;2026-12;70.05;1;71",
            "1;eth0;2026-12-11;1;2;3;4;2026-12;-1 GiB;1;0",
            "1;eth0;2026-12-11;1;2;3;4;2026-12;1.5.2 GiB;1;0",
        ] {
            assert!(parse_vnstat_oneline(bad, 2026, 12).is_err(), "{bad}");
        }
    }

    #[test]
    fn quota_limit_validation_and_verdict() {
        assert_eq!(valid_traffic_limit_gb("8589934591"), Some(8_589_934_591));
        assert_eq!(valid_traffic_limit_gb("8589934592"), None);
        assert_eq!(valid_traffic_limit_gb("0"), None);
        assert_eq!(valid_traffic_limit_gb("01"), None);
        assert_eq!(valid_traffic_limit_gb(""), None);
        assert_eq!(valid_traffic_limit_gb("10GB"), None);

        let gib = 1024 * 1024 * 1024u64;
        let exact = MonthTraffic {
            rx_bytes: 600 * 1024 * 1024,
            tx_bytes: 424 * 1024 * 1024,
        };
        assert!(assess_quota(&exact, LimitMode::Total, Some(1)).is_over()); // >= blocks
        assert!(!assess_quota(&exact, LimitMode::Rx, Some(1)).is_over());
        assert_eq!(
            assess_quota(&exact, LimitMode::Total, None),
            QuotaVerdict::NoLimit
        );
        let warn = MonthTraffic {
            rx_bytes: 858_993_460,
            tx_bytes: 0,
        };
        let v = assess_quota(&warn, LimitMode::Total, Some(1));
        assert!(!v.is_over() && v.at_warning_level());
        let half = MonthTraffic {
            rx_bytes: gib / 2,
            tx_bytes: 0,
        };
        assert!(!assess_quota(&half, LimitMode::Total, Some(1)).at_warning_level());
        assert_eq!(LimitMode::parse(""), Some(LimitMode::Total));
        assert_eq!(LimitMode::parse("both"), None);
    }

    #[test]
    fn block_period_logic() {
        assert_eq!(
            block_period_action(None, "2026-12"),
            BlockPeriodAction::NotBlocked
        );
        assert_eq!(
            block_period_action(Some("2026-12"), "2026-12"),
            BlockPeriodAction::StayBlocked
        );
        assert_eq!(
            block_period_action(Some("2026-11"), "2026-12"),
            BlockPeriodAction::Rollover
        );
        assert_eq!(
            block_period_action(Some("2026-12"), "2026-11"),
            BlockPeriodAction::ClockBackwardsKeepBlock
        );
        assert!(valid_traffic_period("2026-12"));
        assert!(!valid_traffic_period("2026-13"));
    }

    #[test]
    fn diag_report_statuses_and_render() {
        assert_eq!(DiagReport::default().overall(), CheckStatus::Unknown);
        let report = DiagReport {
            ports: vec![PortCheck {
                port: 443,
                proto: Proto::Tcp,
                listening: Some(true),
                owner: None,
            }],
            services: vec![ServiceCheck {
                name: "xray".into(),
                active: Some(true),
                enabled: Some(false),
            }],
            certs: vec![CertCheck {
                path: "/etc/hysteria/server.crt".into(),
                days_left: Some(13),
                san: None,
            }],
            disks: vec![DiskCheck {
                mount: "/".into(),
                total_bytes: 100,
                free_bytes: 4,
            }],
            items: vec![],
        };
        assert_eq!(report.overall(), CheckStatus::Fail); // disk 96%
        assert_eq!(report.counts(), (1, 2, 1, 0));
        let text = report.render_text();
        assert!(text.contains("port 443/tcp"));
        assert!(text.contains("overall=fail"));
        assert_eq!(report.to_json()["overall"], "fail");
        // Floor days (N-45): expired 25h ago is -2, was -1 under
        // truncating division.
        assert_eq!(cert_days_left(100_000 - 90_000, 100_000), -2);
        assert_eq!(
            CertCheck {
                path: "x".into(),
                days_left: Some(-1),
                san: None
            }
            .status(),
            CheckStatus::Fail
        );
    }

    #[test]
    fn health_gate_all_legs_must_pass() {
        let green = HealthGateInput {
            config_ok: Some(true),
            service_running: Some(true),
            ports_listening: Some(true),
            tls_smoke_ok: Some(true),
            skip_tls_probe: false,
        };
        assert!(health_gate(&green).is_green());
        let mut unknown = green;
        unknown.ports_listening = None;
        assert_eq!(
            health_gate(&unknown),
            HealthVerdict::Red {
                failed: vec![],
                unknown: vec!["ports"]
            }
        );
        let mut failed = green;
        failed.config_ok = Some(false);
        failed.tls_smoke_ok = None;
        assert_eq!(
            health_gate(&failed),
            HealthVerdict::Red {
                failed: vec!["config"],
                unknown: vec!["tls_smoke"]
            }
        );
        let mut skipped = green;
        skipped.tls_smoke_ok = None;
        skipped.skip_tls_probe = true;
        assert!(health_gate(&skipped).is_green());
        assert!(!all_cores_green(&[]));
        assert_eq!(ports_all_listening(&[]), None);
        assert_eq!(CoreKind::parse("singbox").unwrap().unit_name(), "sing-box");
        assert!(CoreKind::Hysteria.config_check_argv().is_none());
    }

    #[test]
    fn speed_stats_and_winner_rule() {
        assert_eq!(parse_timing_ms("12.3"), Some(12.3));
        assert_eq!(parse_timing_ms("12."), None);
        assert_eq!(parse_timing_ms(".5"), None);
        assert_eq!(parse_timing_ms("-1"), None);
        assert_eq!(parse_timing_ms("1e3"), None);
        assert_eq!(median(&[30.0, 10.0, 20.0]), Some(20.0));
        assert_eq!(median(&[10.0, 20.0]), Some(15.0));

        let mk = |label: &str, samples: &[Option<f64>]| SpeedCandidate {
            label: label.into(),
            stats: speed_stats(samples),
        };
        // More successes beats a lower median.
        let cands = vec![
            mk("fast-flaky", &[Some(5.0), None, None]),
            mk("slow-solid", &[Some(50.0), Some(60.0), Some(70.0)]),
        ];
        assert_eq!(select_best_speed(&cands, 2).unwrap().label, "slow-solid");
        // Equal successes: lower median wins; >=2 gate applies.
        let cands = vec![
            mk("a", &[Some(30.0), Some(30.0), None]),
            mk("b", &[Some(10.0), Some(20.0), None]),
        ];
        assert_eq!(select_best_speed(&cands, 2).unwrap().label, "b");
        assert!(select_best_speed(&cands, 3).is_none());
        let dead = vec![mk("dead", &[None, None, None])];
        assert!(select_best_speed(&dead, 0).is_none());
        let s = speed_stats(&[Some(10.0), None, Some(30.0)]);
        assert_eq!((s.attempts, s.successes), (3, 2));
        assert_eq!(s.median_ms, Some(20.0));
    }

    #[test]
    fn throughput_helpers() {
        assert_eq!(throughput_mbps(125_000_000, 10.0), Some(100.0));
        assert_eq!(throughput_mbps(100, 0.0), None);
        assert_eq!(
            median_throughput_mbps(&[(125_000_000, 10.0), (100, 0.0), (250_000_000, 10.0)]),
            Some(150.0)
        );
    }

    // ---- Neon round-2 fix batch B (N-43..N-47) regressions ----

    #[test]
    fn n43_diag_warn_plus_unknown_is_inconclusive_and_sorted() {
        // Warn (service not enabled) + Unknown (port not probed):
        // the documented contract is inconclusive=3, never exit 0.
        let report = DiagReport {
            ports: vec![PortCheck {
                port: 443,
                proto: Proto::Tcp,
                listening: None,
                owner: None,
            }],
            services: vec![ServiceCheck {
                name: "xray".into(),
                active: Some(true),
                enabled: Some(false),
            }],
            ..Default::default()
        };
        assert_eq!(report.exit_code(), 3);
        assert!(
            report.conclusion().contains("inconclusive"),
            "{}",
            report.conclusion()
        );
        // Findings sort Fail > Warn > Unknown (stable within a
        // severity); conclusion "first" names the worst finding.
        let findings = report.findings();
        let codes: Vec<&str> = findings.iter().map(|f| f.code.as_str()).collect();
        assert_eq!(codes, ["service_not_enabled", "port_state_unknown"]);
        let report = DiagReport {
            ports: vec![PortCheck {
                port: 443,
                proto: Proto::Tcp,
                listening: None,
                owner: None,
            }],
            services: vec![ServiceCheck {
                name: "xray".into(),
                active: Some(false),
                enabled: Some(true),
            }],
            ..Default::default()
        };
        assert_eq!(report.exit_code(), 1);
        assert!(
            report.conclusion().contains("first: service_down"),
            "{}",
            report.conclusion()
        );
        // Pure warn stays exit 0; empty stays inconclusive.
        let report = DiagReport {
            services: vec![ServiceCheck {
                name: "xray".into(),
                active: Some(true),
                enabled: Some(false),
            }],
            ..Default::default()
        };
        assert_eq!(report.exit_code(), 0);
        assert_eq!(DiagReport::default().exit_code(), 3);
    }

    #[test]
    fn n44_ip_info_proxy_vpn_tor_any_true_wins() {
        let info = parse_ip_info_json(
            r#"{"ip":"192.0.2.1","security":{"proxy":false,"vpn":true,"tor":false}}"#,
        )
        .unwrap();
        assert_eq!(info.proxy, Some(true));
        let info =
            parse_ip_info_json(r#"{"ip":"192.0.2.1","proxy":false,"security":{"tor":true}}"#)
                .unwrap();
        assert_eq!(info.proxy, Some(true));
        // Top-level vpn/tor are read too.
        let info = parse_ip_info_json(r#"{"ip":"192.0.2.1","vpn":true}"#).unwrap();
        assert_eq!(info.proxy, Some(true));
        let info = parse_ip_info_json(r#"{"ip":"192.0.2.1","tor":false,"proxy":false}"#).unwrap();
        assert_eq!(info.proxy, Some(false));
        let info = parse_ip_info_json(r#"{"ip":"192.0.2.1"}"#).unwrap();
        assert_eq!(info.proxy, None);
    }

    #[test]
    fn ds41_flag_top_level_false_does_not_mask_security_true() {
        // Same flag reported at top level and under `security`:
        // any true wins (N-44 merge semantics), a top-level false
        // must not short-circuit the nested true.
        let info = parse_ip_info_json(
            r#"{"ip":"192.0.2.1","proxy":false,"vpn":false,"tor":false,"hosting":false,"mobile":false,"security":{"proxy":true,"hosting":true,"mobile":true}}"#,
        )
        .unwrap();
        assert_eq!(info.proxy, Some(true));
        assert_eq!(info.hosting, Some(true));
        assert_eq!(info.mobile, Some(true));
        // Reverse direction: top-level true, nested false.
        let info = parse_ip_info_json(
            r#"{"ip":"192.0.2.1","proxy":true,"security":{"proxy":false,"vpn":false,"tor":false}}"#,
        )
        .unwrap();
        assert_eq!(info.proxy, Some(true));
        // Both false stays Some(false); absent stays None.
        let info = parse_ip_info_json(
            r#"{"ip":"192.0.2.1","hosting":false,"security":{"hosting":false}}"#,
        )
        .unwrap();
        assert_eq!(info.hosting, Some(false));
        assert_eq!(info.mobile, None);
    }

    #[test]
    fn ds41_ip_quality_lines_strip_remote_control_chars() {
        // Provider fields are remote-controlled: embedded newline /
        // CR / tab / ESC must not forge extra verdict lines or
        // inject terminal escape sequences. One line per entry,
        // no control chars anywhere in the output.
        let info = parse_ip_info_json(
            "{\"ip\":\"192.0.2.1\",\"city\":\"A\\nproxy/VPN/Tor: no\",\"region\":\"R\\rX\",\"country\":\"C\\tY\",\"country_code\":\"US\",\"isp\":\"E\\u001b[31mvil\",\"org\":\"O\\u0007rg\",\"as\":\"AS1\\n2\",\"timezone\":\"UTC\\nforged: yes\"}",
        )
        .unwrap();
        let lines = ip_quality_lines(&info);
        assert_eq!(lines.len(), 8);
        for line in &lines {
            assert!(
                !line.chars().any(|c| c.is_control()),
                "control char leaked into line: {line:?}"
            );
        }
    }

    #[test]
    fn n45_cert_days_left_floor_negative_and_saturating() {
        // Expired one hour ago is Fail (-1 floor days), not Warn (0).
        assert_eq!(cert_days_left(100_000 - 3_600, 100_000), -1);
        assert_eq!(
            CertCheck {
                path: "x".into(),
                days_left: Some(cert_days_left(100_000 - 3_600, 100_000)),
                san: None
            }
            .status(),
            CheckStatus::Fail
        );
        // Still-valid partial day floors toward zero days left.
        assert_eq!(cert_days_left(100_000 + 3_600, 100_000), 0);
        // Extremes saturate instead of overflowing (hardening).
        assert!(cert_days_left(i64::MIN, 1) < 0);
        assert!(cert_days_left(i64::MAX, -1) > 0);
        let report = DiagReport {
            certs: vec![CertCheck {
                path: "x".into(),
                days_left: Some(i64::MIN),
                san: None,
            }],
            ..Default::default()
        };
        assert!(report.findings()[0].detail.contains("9223372036854775808"));
    }

    #[test]
    fn n46_vnstat_units_and_malformed_month_fail_visible() {
        // Plain --oneline on a fresh box prints "512 B"; PiB/EiB
        // are real vnStat units too.
        let line = "1;eth0;2026-12-11;1;2;3;4;2026-12;512 B;512 B;1.00 KiB";
        let t = parse_vnstat_oneline(line, 2026, 12).unwrap();
        assert_eq!((t.rx_bytes, t.tx_bytes), (512, 512));
        let pib = 1024u64.pow(5);
        let line = "1;eth0;2026-12-11;1;2;3;4;2026-12;1.00 PiB;0 B;1.00 PiB";
        let t = parse_vnstat_oneline(line, 2026, 12).unwrap();
        assert_eq!(t.rx_bytes, pib);
        let line = "1;eth0;2026-12-11;1;2;3;4;2026-12;1.00 EiB;0 B;1.00 EiB";
        let t = parse_vnstat_oneline(line, 2026, 12).unwrap();
        assert_eq!(t.rx_bytes, 1024u64.pow(6));
        // Present-but-non-array month/months is malformed, never
        // a silent 0 (fail-open quota read).
        for bad in [
            r#"{"interfaces":[{"name":"eth0","traffic":{"month":"bad"}}]}"#,
            r#"{"interfaces":[{"name":"eth0","traffic":{"month":null}}]}"#,
            r#"{"interfaces":[{"name":"eth0","traffic":{"months":"bad","month":[]}}]}"#,
            // Selected interface without a name is not trusted.
            r#"{"interfaces":[{"traffic":{"month":[{"date":{"year":2026,"month":12},"rx":10,"tx":20}]}}]}"#,
        ] {
            assert!(parse_vnstat_month(bad, None, 2026, 12).is_err(), "{bad}");
        }
        // Absent series (fresh DB) still reads 0.
        let empty = r#"{"interfaces":[{"name":"eth0","traffic":{}}]}"#;
        assert_eq!(
            parse_vnstat_month(empty, None, 2026, 12)
                .unwrap()
                .total_bytes(),
            0
        );
    }

    #[test]
    fn n47_health_corekind_shadowsocks_and_hy2_alias() {
        let ss = CoreKind::parse("shadowsocks").unwrap();
        assert_eq!(ss.config_path(), "/etc/shadowsocks/config.json");
        assert_eq!(ss.binary_path(), "/usr/local/bin/ssserver");
        assert_eq!(ss.unit_name(), "shadowsocks");
        assert!(ss.config_check_argv().is_none());
        assert_eq!(CoreKind::parse("ss"), Some(ss));
        assert_eq!(CoreKind::parse("hy2"), Some(CoreKind::Hysteria));
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn n66_tier_no_beats_unknown_and_h21_hardening() {
        use Check::*;
        assert_eq!(sni_fit_tier(No, "unknown", Yes, true, true, 0), SniTier::D);
        assert_eq!(sni_fit_tier(Yes, "unknown", No, true, true, 0), SniTier::D);
        assert_eq!(
            sni_fit_tier(Unknown, "unknown", Yes, true, true, 0),
            SniTier::U
        );
        // H-18 saturating adjusted score
        let mut c = SniCandidate {
            domain: "example.com".into(),
            raw_score: i64::MAX - 10,
            tls13: Check::Yes,
            alpn: "h2".into(),
            san: Check::Yes,
            asn_match: false,
            same_country: false,
            cdn_penalty: 0,
        };
        c.tls13 = Check::No;
        assert_eq!(c.adjusted_score(), i64::MAX);
        // H-21 special IPv6
        for ip in [
            "2001::1",
            "2001:10::1",
            "2001:1f::1",
            "2001:3::1",
            "3fff::1",
            "2001:20::1",
        ] {
            assert!(!valid_public_ip(ip), "{ip}");
        }
        assert!(valid_public_ip("2606:4700:4700::1111"));
        // org whole-word
        assert!(!org_looks_datacenter("MyCloudy Ltd"));
        assert!(!org_looks_datacenter("Serverius"));
        assert!(!org_looks_datacenter("Notamazon"));
        assert!(org_looks_datacenter("Amazon.com, Inc."));
        assert!(org_looks_datacenter("Example Cloud Hosting"));
        // timezone shape
        assert!(!valid_timezone_name_shape("-Foo/Bar"));
        assert!(!valid_timezone_name_shape("-"));
        assert!(!valid_timezone_name_shape("Foo/-Bar"));
        assert!(valid_timezone_name_shape("America/Port-au-Prince"));
        assert!(valid_timezone_name_shape("Etc/GMT+12"));
        // shebang first interpreter only
        let mk = |s: &str| {
            let mut v = s.as_bytes().to_vec();
            v.resize(2000, b'x');
            v
        };
        assert!(test_script_structural_ok(&mk("#!/bin/bash\n")).is_ok());
        assert!(test_script_structural_ok(&mk("#!/usr/bin/env bash\n")).is_ok());
        assert!(test_script_structural_ok(&mk("#! /usr/bin/python3 # env bash\n")).is_err());
        assert!(test_script_structural_ok(&mk("#!/bin/sh # bash\n")).is_err());
    }
}

#[cfg(test)]
mod v199_batch1_tests {
    use super::*;

    // N-66: bare domain takes the smallest-step penalty, an
    // otherwise-equal subdomain ranks first, and the bare domain
    // is neither tier-D nor unselectable.
    #[test]
    fn n66_bare_domain_small_penalty_subdomain_first() {
        assert_eq!(SNI_BARE_DOMAIN_PENALTY, 60);
        assert_eq!(sni_domain_penalty("example.com"), 60);
        assert_eq!(sni_domain_penalty("www.example.com"), 0);
        assert_eq!(sni_domain_penalty("EXAMPLE.COM"), 60);
        // Brand penalties still dominate: bare google.com stays
        // ahead of the penalised www host, just less far ahead.
        assert_eq!(sni_domain_penalty("google.com"), 60);
        assert_eq!(sni_domain_penalty("www.google.com"), 500);
        // Same latency, same checks: subdomain ranks first, bare
        // second, and the bare candidate is still a safe fit.
        let mk = |domain: &str| SniCandidate {
            domain: domain.into(),
            raw_score: sni_raw_score(0.03, 0.05, 0.08, sni_domain_penalty(domain)).unwrap(),
            tls13: Check::Yes,
            alpn: "h2".into(),
            san: Check::Yes,
            asn_match: true,
            same_country: true,
            cdn_penalty: 0,
        };
        let ranked = rank_sni_candidates(vec![mk("example.com"), mk("www.example.com")]);
        assert_eq!(ranked[0].domain, "www.example.com");
        assert_eq!(ranked[1].domain, "example.com");
        assert_eq!(ranked[1].tier(), SniTier::A);
        assert!(ranked[1].tier().is_safe_fit());
        assert_eq!(
            select_sni(&ranked).map(|c| c.domain.as_str()),
            Some("www.example.com")
        );
        // Bare alone is still selected (penalty, not a ban).
        let only_bare = rank_sni_candidates(vec![mk("example.com")]);
        assert_eq!(
            select_sni(&only_bare).map(|c| c.domain.as_str()),
            Some("example.com")
        );
    }
}

#[cfg(test)]
mod arena_d_tests {
    use super::*;
    #[test]
    fn arena_d_ip_info_whitespace_fallback_and_bad_asn() {
        let info = parse_ip_info_json(
            r#"{"ip":" 203.0.113.7 ","country":" ","country_name":"Exampleland","connection":{"asn":-5}}"#,
        )
        .unwrap();
        assert_eq!(info.ip, "203.0.113.7");
        assert_eq!(info.country, "Exampleland");
        assert_eq!(info.asn, "");
        let info2 =
            parse_ip_info_json(r#"{"ip":"203.0.113.7","connection":{"asn":64500}}"#).unwrap();
        assert_eq!(info2.asn, "AS64500");
    }
    #[test]
    fn arena_d_vnstat_duplicate_iface_refused() {
        let doc = r#"{"interfaces":[
          {"name":"eth0","traffic":{"month":[{"date":{"year":2026,"month":12},"rx":1,"tx":2}]}},
          {"name":"eth0","traffic":{"month":[{"date":{"year":2026,"month":12},"rx":100,"tx":200}]}}
        ]}"#;
        assert!(parse_vnstat_month(doc, Some("eth0"), 2026, 12).is_err());
    }
}

#[cfg(test)]
mod sweep_v210_b_health {
    use super::*;
    #[test]
    fn clean_masks_colon_and_bearer() {
        assert_eq!(
            DiagReport::clean("password: hunter2 ok"),
            "password: *** ok"
        );
        assert_eq!(DiagReport::clean("token:abc"), "token:***");
        assert_eq!(
            DiagReport::clean("Authorization Bearer xyz end"),
            "Authorization Bearer *** end"
        );
        assert_eq!(DiagReport::clean("PASS=x"), "PASS=***");
        assert!(!DiagReport::clean("a\u{202e}b").contains('\u{202e}'));
        assert_eq!(
            DiagReport::clean("see https://u:p@h.example/x"),
            "see https://***@h.example/x"
        );
    }
}

#[cfg(test)]
mod round18_health {
    use super::*;
    #[test]
    fn r18_unicode_listen_not_counted() {
        assert!(hy2_listen_ports("listen: :8443\u{a0}\n").is_empty());
        assert!(hy2_listen_ports("listen: \u{a0}:8443\n").is_empty());
        assert_eq!(hy2_listen_ports("listen: 127.0.0.1:8443\n"), vec![8443]);
        assert_eq!(hy2_listen_ports("listen: [::]:8443\n"), vec![8443]);
    }
}

#[cfg(test)]
mod round19_health {
    use super::*;
    #[test]
    fn r19_format_char_host_not_counted() {
        for c in ['\u{200b}', '\u{feff}', '\u{2060}', '\u{ad}'] {
            let text = format!("listen: {c}:8443\n");
            assert!(hy2_listen_ports(&text).is_empty(), "{text:?}");
        }
        assert_eq!(hy2_listen_ports("listen: example.com:8443\n"), vec![8443]);
    }
}

#[cfg(test)]
mod round20_health {
    use super::*;
    #[test]
    fn r20_format_chars_not_counted() {
        for c in [
            '\u{202e}', '\u{200e}', '\u{2066}', '\u{61c}', '\u{34f}', '\u{2800}',
        ] {
            let text = format!("listen: {c}:8443\n");
            assert!(hy2_listen_ports(&text).is_empty(), "{text:?}");
        }
    }
}
