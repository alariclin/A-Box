//! Argo (cloudflared) / XHTTP-CDN / WARP split-routing: pure config
//! generation + validation, mirroring the Bash semantics in
//! `src/07-core-deploy.sh` (argo_deploy_ws, argo_unit_args,
//! argo_write_unit, abox_render_xhttp_cdn_inbound,
//! abox_validate_xhttp_cdn_cert), `src/08-argo-traffic.sh`
//! (deploy_argo_temp/fixed, argo_capture_domain, _argo_build_links,
//! warp_build_outbound_json, warp_apply_preset, split_apply_preset,
//! routing_rule_add) and `src/15-fusion.sh`
//! (routing_validate_match_csv).
//!
//! Pure functions, with one deliberate exception: the
//! `*_from_log_file` / `poll_capture_*` helpers read the cloudflared
//! log file (Bash `argo_capture_domain` polls the file itself:
//! 45 tries x 2s). No network, process or clock access; callers
//! pass the freshness anchor in. Callers own the rest of the IO
//! (state/profiles, openssl extraction, port-in-use probes, unit
//! install) and pass the facts in. JSON is
//! rendered as text with proper escaping (std-only, so this module
//! also compiles standalone under `rustc --test` before it is wired
//! into main.rs); secret material (tunnel token, wgcf private key,
//! CDN key PEM) is only ever placed in the rendered artifact the
//! caller asked for, never in an error message.

pub type Result<T> = std::result::Result<T, String>;

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(msg.into())
}

// ---------------------------------------------------------------------
// Shared validators (src/03-validate.sh)
// ---------------------------------------------------------------------

/// valid_domain: labels of alnum/hyphen, TLD alpha 2..=63 or xn--.
pub fn valid_domain(d: &str) -> bool {
    crate::domain::valid_domain(d, crate::domain::STRICT_ARGO)
}

/// valid_uuid (any version/variant shape).
pub fn valid_uuid(u: &str) -> bool {
    let p: Vec<&str> = u.split('-').collect();
    p.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&p)
            .all(|(n, s)| s.len() == *n && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Argo WS UUIDs must be version 4 / variant 8,9,a,b (argo_deploy_ws
/// regenerates anything else).
pub fn valid_uuid_v4(u: &str) -> bool {
    valid_uuid(u)
        && u.as_bytes()[14] == b'4'
        && matches!(u.as_bytes()[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B')
}

/// valid_port on the textual spelling (leading zeros allowed, as in
/// Bash; canonical form is a separate check).
pub fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u32 = s.parse().ok()?;
    if (1..=65535).contains(&v) {
        Some(v as u16)
    } else {
        None
    }
}

pub fn valid_canonical_port(s: &str) -> bool {
    parse_port(s).is_some_and(|p| p.to_string() == s)
}

/// is_reserved_port table (R3-NEW-02).
pub fn is_reserved_port(p: u16) -> bool {
    matches!(p, 22 | 53 | 68 | 80 | 123 | 161 | 323 | 10085)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_str(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

fn json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_str(s)).collect();
    format!("[{}]", inner.join(","))
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------
// Argo / cloudflared
// ---------------------------------------------------------------------

/// cloudflared tunnel transport (`_cf_protocol_get`): persisted value
/// is quic|http2; anything unreadable/illegal falls back to http2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfProtocol {
    Quic,
    Http2,
}

impl CfProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            CfProtocol::Quic => "quic",
            CfProtocol::Http2 => "http2",
        }
    }
    /// Strict parse for a user choice (`_cf_protocol_set`).
    pub fn parse_strict(s: &str) -> Result<Self> {
        match s.trim() {
            "quic" => Ok(CfProtocol::Quic),
            "http2" => Ok(CfProtocol::Http2),
            _ => err("cf protocol must be quic or http2"),
        }
    }
    /// Lenient parse of the persisted file content: whitespace is
    /// stripped wholesale (Bash `tr -d '[:space:]'`), unknown -> http2.
    pub fn parse_persisted(content: &str) -> Self {
        let stripped: String = content.chars().filter(|c| !c.is_whitespace()).collect();
        match stripped.as_str() {
            "quic" => CfProtocol::Quic,
            _ => CfProtocol::Http2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgoMode {
    Temp,
    Fixed,
}

impl ArgoMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ArgoMode::Temp => "temp",
            ArgoMode::Fixed => "fixed",
        }
    }
}

/// Desired Argo state (`.argo-state`). Temp carries one
/// trycloudflare domain per protocol; fixed carries the user's own
/// domain (the token lives separately in `.argo-token`, never here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgoConfig {
    pub mode: ArgoMode,
    pub uuid: String,
    pub vmess_port: u16,
    pub vless_port: u16,
    pub vmess_domain: Option<String>,
    pub vless_domain: Option<String>,
    pub fixed_domain: Option<String>,
    pub protocol: CfProtocol,
}

pub fn valid_trycloudflare_domain(d: &str) -> bool {
    match d.strip_suffix(".trycloudflare.com") {
        Some(sub) => {
            // DS17: a single DNS label: 1..=63 chars, alnum at both
            // ends (no leading/trailing hyphen, no embedded dot --
            // '.' is outside the charset below). The full name is
            // then at most 63 + ".trycloudflare.com".len() = 81.
            let b = sub.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && sub != "api"
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b.first().is_some_and(|c| c.is_ascii_alphanumeric())
                && b.last().is_some_and(|c| c.is_ascii_alphanumeric())
        }
        None => false,
    }
}

impl ArgoConfig {
    pub fn validate(&self) -> Result<()> {
        if !valid_uuid_v4(&self.uuid) {
            return err("argo: uuid must be a version-4 UUID");
        }
        if self.vmess_port == 0 || self.vless_port == 0 {
            return err("argo: ws ports must be 1-65535");
        }
        if self.vmess_port == self.vless_port {
            return err("argo: vmess and vless ws ports must differ");
        }
        match self.mode {
            ArgoMode::Temp => {
                for (name, d) in [
                    ("vmess_domain", &self.vmess_domain),
                    ("vless_domain", &self.vless_domain),
                ] {
                    match d {
                        Some(d) if valid_trycloudflare_domain(d) => {}
                        _ => {
                            return err(format!("argo: temp {name} must be a trycloudflare domain"))
                        }
                    }
                }
                if self.fixed_domain.is_some() {
                    return err("argo: temp mode must not carry a fixed domain");
                }
            }
            ArgoMode::Fixed => {
                // Arena-A: temp domains in fixed mode were silently
                // dropped by render_state; refuse instead.
                if self.vmess_domain.is_some() || self.vless_domain.is_some() {
                    return err("argo: fixed mode must not carry temp domains");
                }
                match &self.fixed_domain {
                    Some(d) if valid_domain(d) => {}
                    _ => return err("argo: fixed mode requires a valid domain"),
                }
            }
        }
        Ok(())
    }

    /// `.argo-state` content, exactly the Bash key order.
    pub fn render_state(&self) -> Result<String> {
        self.validate()?;
        let mut s = format!(
            "mode={}\nuuid={}\nvmess_port={}\nvless_port={}\n",
            self.mode.as_str(),
            self.uuid,
            self.vmess_port,
            self.vless_port
        );
        match self.mode {
            ArgoMode::Temp => s.push_str(&format!(
                "vmess_domain={}\nvless_domain={}\n",
                self.vmess_domain.as_deref().unwrap_or_default(),
                self.vless_domain.as_deref().unwrap_or_default()
            )),
            ArgoMode::Fixed => s.push_str(&format!(
                "domain={}\n",
                self.fixed_domain.as_deref().unwrap_or_default()
            )),
        }
        Ok(s)
    }

    /// Parse `.argo-state` (first occurrence of each key wins, as in
    /// `_argo_state_get`); every value is revalidated.
    pub fn parse_state(text: &str, protocol: CfProtocol) -> Result<Self> {
        let get = |k: &str| -> Option<String> {
            text.lines().find_map(|l| {
                let (key, v) = l.split_once('=')?;
                (key == k).then(|| v.to_string())
            })
        };
        let mode = match get("mode").as_deref() {
            Some("temp") => ArgoMode::Temp,
            Some("fixed") => ArgoMode::Fixed,
            _ => return err("argo state: mode must be temp or fixed"),
        };
        let port = |k: &str| -> Result<u16> {
            get(k)
                .and_then(|v| parse_port(&v))
                .ok_or_else(|| format!("argo state: {k} is not a valid port"))
        };
        let cfg = ArgoConfig {
            mode,
            uuid: get("uuid").unwrap_or_default(),
            vmess_port: port("vmess_port")?,
            vless_port: port("vless_port")?,
            vmess_domain: get("vmess_domain"),
            vless_domain: get("vless_domain"),
            fixed_domain: get("domain"),
            protocol,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// cloudflared argv (without the binary), single source as in
/// `argo_unit_args`. Unit names: argo-vmess | argo-vless | argo.
pub fn argo_unit_args(unit: &str, cfg: &ArgoConfig) -> Result<String> {
    let proto = cfg.protocol.as_str();
    match unit {
        "argo-vmess" => Ok(format!(
            "tunnel --no-autoupdate --edge-ip-version auto --protocol {proto} --url http://127.0.0.1:{}",
            cfg.vmess_port
        )),
        "argo-vless" => Ok(format!(
            "tunnel --no-autoupdate --edge-ip-version auto --protocol {proto} --url http://127.0.0.1:{}",
            cfg.vless_port
        )),
        "argo" => Ok(format!(
            "tunnel --no-autoupdate --edge-ip-version auto --protocol {proto} run"
        )),
        _ => err(format!("argo: unknown unit {unit}")),
    }
}

/// systemd unit text (`argo_write_unit`, mode 0600 at install time).
/// H-18: cloudflared runs as the dedicated abox-argo system
/// user (created by service::ensure_argo_identity before the
/// unit is written); systemd reads the EnvironmentFile and
/// opens the append log as root, then drops to User=, so the
/// token file stays root-owned 0600.
/// The fixed unit reads the token from the EnvironmentFile; the token
/// itself never appears in the unit.
pub fn render_argo_systemd_unit(unit: &str, cfg: &ArgoConfig) -> Result<String> {
    let args = argo_unit_args(unit, cfg)?;
    let env = if unit == "argo" {
        "EnvironmentFile=/etc/ddr/.argo-token\n"
    } else {
        ""
    };
    Ok(format!(
        "# Managed by A-Box\n[Unit]\nDescription=A-Box Argo Tunnel ({unit})\nAfter=network-online.target nss-lookup.target\nWants=network-online.target\n\n[Service]\n{env}User=abox-argo\nGroup=abox-argo\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nExecStart=/usr/local/bin/cloudflared {args}\nRestart=on-failure\nRestartSec=5\nStandardOutput=append:/etc/ddr/{unit}.log\nStandardError=append:/etc/ddr/{unit}.log\n\n[Install]\nWantedBy=multi-user.target\n"
    ))
}

/// OpenRC runscript text (mode 0755). NOTE divergence from the Bash
/// source as read in this tree, whose fixed-unit line is the literal
/// placeholder `export TUNNEL_TOKEN="<redacted>"`: here the token is
/// read from the 0600 token file at start, which is the only reading
/// under which a fixed tunnel can authenticate on OpenRC.
pub fn render_argo_openrc_unit(unit: &str, cfg: &ArgoConfig) -> Result<String> {
    let args = argo_unit_args(unit, cfg)?;
    // N-53: the token is read inside start_pre (never at runscript
    // top level, which OpenRC sources for status/stop too), an
    // unreadable/empty token fails the start visibly instead of
    // launching cloudflared with an empty token, and umask=077
    // matches the systemd unit's UMask=0077 for log/pid files.
    let start_pre = if unit == "argo" {
        "start_pre() {
	export TUNNEL_TOKEN=\"$(sed -n 's/^TUNNEL_TOKEN=//p' /etc/ddr/.argo-token 2>/dev/null)\"
	[ -n \"$TUNNEL_TOKEN\" ] || { eerror \"argo: tunnel token unreadable or empty (/etc/ddr/.argo-token)\"; return 1; }
}
"
    } else {
        ""
    };
    Ok(format!(
        "#!/sbin/openrc-run
# Managed by A-Box
description=\"A-Box Argo Tunnel ({unit})\"
command=\"/usr/local/bin/cloudflared\"
command_args=\"{args}\"
command_user=\"abox-argo:abox-argo\"
umask=077
command_background=\"yes\"
pidfile=\"/run/{unit}.pid\"
output_log=\"/etc/ddr/{unit}.log\"
error_log=\"/etc/ddr/{unit}.log\"
{start_pre}depend() {{ need net; }}
"
    ))
}

/// Fixed-tunnel token validation (`deploy_argo_fixed`): single line,
/// <=512 chars, charset [A-Za-z0-9_+/=.-]. The token value is never
/// echoed into the error.
pub fn validate_fixed_token(token: &str) -> Result<()> {
    if token.is_empty() || token.len() > 512 {
        return err("argo: tunnel token is empty or too long");
    }
    if token.chars().any(|c| c.is_control())
        || !token.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'/' | b'=' | b'.' | b'-')
        })
    {
        return err("argo: tunnel token has illegal characters");
    }
    Ok(())
}

/// `.argo-token` EnvironmentFile content (install mode 0600).
pub fn render_token_env_file(token: &str) -> Result<String> {
    validate_fixed_token(token)?;
    Ok(format!("TUNNEL_TOKEN={token}\n"))
}

/// The two sing-box WS inbounds merged by `argo_deploy_ws`
/// (loopback-only; cloudflared is the only way in).
pub fn render_argo_ws_inbounds_json(cfg: &ArgoConfig) -> Result<String> {
    if !valid_uuid_v4(&cfg.uuid) {
        return err("argo: uuid must be a version-4 UUID");
    }
    if cfg.vmess_port == 0 || cfg.vless_port == 0 || cfg.vmess_port == cfg.vless_port {
        return err("argo: ws ports must be valid and distinct");
    }
    Ok(format!(
        "[{{\"type\":\"vmess\",\"tag\":\"vmess-ws-in\",\"listen\":\"127.0.0.1\",\"listen_port\":{},\"users\":[{{\"uuid\":{},\"alterId\":0}}],\"transport\":{{\"type\":\"ws\",\"path\":{},\"max_early_data\":2560,\"early_data_header_name\":\"Sec-WebSocket-Protocol\"}}}},{{\"type\":\"vless\",\"tag\":\"vless-ws-in\",\"listen\":\"127.0.0.1\",\"listen_port\":{},\"users\":[{{\"uuid\":{}}}],\"transport\":{{\"type\":\"ws\",\"path\":{},\"max_early_data\":2560,\"early_data_header_name\":\"Sec-WebSocket-Protocol\"}}}}]",
        cfg.vmess_port,
        json_str(&cfg.uuid),
        json_str(&format!("/{}-vmess", cfg.uuid)),
        cfg.vless_port,
        json_str(&cfg.uuid),
        json_str(&format!("/{}-vless", cfg.uuid)),
    ))
}

/// Client links (`_argo_build_links`): VMess base64 JSON, then VLESS.
/// For fixed mode both domains are the fixed domain.
pub fn build_argo_links(
    vmess_domain: &str,
    vless_domain: &str,
    uuid: &str,
) -> Result<(String, String)> {
    if !valid_domain(vmess_domain) || !valid_domain(vless_domain) {
        return err("argo: link domains must be valid domains");
    }
    // Arena-A: server inbounds require v4; links must too, or a
    // v1 uuid renders links the server will never accept.
    if !valid_uuid_v4(uuid) {
        return err("argo: link uuid must be a version-4 UUID");
    }
    let vm = format!(
        "{{\"v\":\"2\",\"ps\":\"VMess-Argo\",\"add\":{},\"port\":\"443\",\"id\":{},\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"ws\",\"type\":\"none\",\"host\":{},\"path\":{},\"tls\":\"tls\",\"sni\":{},\"fp\":\"chrome\"}}",
        json_str(vmess_domain),
        json_str(uuid),
        json_str(vmess_domain),
        json_str(&format!("/{uuid}-vmess")),
        json_str(vmess_domain),
    );
    let vmess = format!("vmess://{}", base64_encode(vm.as_bytes()));
    let vless = format!(
        "vless://{uuid}@{vless_domain}:443?encryption=none&security=tls&sni={vless_domain}&type=ws&host={vless_domain}&path=%2F{uuid}-vless%3Fed%3D2560#VLESS-Argo"
    );
    Ok((vmess, vless))
}

// --- cloudflared log interpretation (pure over log text) ---

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Epoch of a leading ISO-8601 timestamp (`_argo_line_fresh`):
/// `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`. None if absent/invalid.
pub fn log_line_epoch(line: &str) -> Option<i64> {
    let b = line.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |a: usize, n: usize| -> Option<i64> {
        let s = line.get(a..a + n)?;
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let (y, mo, d) = (num(0, 4)?, num(5, 2)? as u32, num(8, 2)? as u32);
    let (h, mi, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    // N30 freshness filter: the date must exist on the calendar.
    // days_from_civil silently rolls 2026-02-31 over to Mar 3, so
    // a stale/malformed banner line could compute a future epoch
    // and pass the fresh-since filter. Leap years included;
    // second=60 (never emitted by cloudflared) is invalid too.
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in_month = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if d == 0 || d > days_in_month || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    let (offset, end): (i64, usize) = match b.get(i) {
        Some(b'Z') => (0, i + 1),
        Some(sign @ (b'+' | b'-')) => {
            let oh = num(i + 1, 2)?;
            if b.get(i + 3) != Some(&b':') {
                return None;
            }
            let om = num(i + 4, 2)?;
            // Real UTC offsets run -12:00..=+14:00; a larger
            // offset is a malformed line, and accepting e.g.
            // +23:59 would shift a stale line's epoch by a day
            // into the fresh window.
            // DS17: the bound is asymmetric (-12:00..=+14:00);
            // -13:00/-14:00 are as malformed as +15:00.
            let max_h = if *sign == b'-' { 12 } else { 14 };
            if oh > max_h || om > 59 || (oh == max_h && om != 0) {
                return None;
            }
            let v = oh * 3600 + om * 60;
            (if *sign == b'-' { -v } else { v }, i + 6)
        }
        _ => return None,
    };
    // Arena-A: trailing junk glued to Z/offset (`...Zjunk`) is a
    // malformed timestamp, not a fresh log line.
    if b.get(end).is_some_and(|c| !c.is_ascii_whitespace()) {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + sec - offset)
}

fn line_fresh(line: &str, fresh_since: i64) -> bool {
    log_line_epoch(line).is_some_and(|e| e >= fresh_since)
}

/// `argo_capture_domain` over log text: the LAST allocation banner
/// `https://<sub>.trycloudflare.com` (api.* excluded) whose line is
/// fresh at/after `fresh_since` (caller passes now-300 or the unit
/// start epoch). A stale banner from a dead tunnel never captures.
pub fn capture_trycloudflare_domain(log: &str, fresh_since: i64) -> Option<String> {
    let mut found = None;
    for line in log.lines() {
        let mut rest = line;
        while let Some(idx) = rest.find("https://") {
            let tail = &rest[idx + 8..];
            let sub_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
                .count();
            // N-53: tail boundary -- foo.trycloudflare.com.evil.com
            // is not an allocation banner for foo.trycloudflare.com.
            let after = tail
                .get(sub_len + ".trycloudflare.com".len()..)
                .and_then(|t| t.chars().next());
            // DS17: allowlist the boundary. A denylist accepted
            // '@' (userinfo: the real host is what follows it),
            // '%', '_' and non-ASCII host extensions. Only an
            // explicit URL/log delimiter proves the host ended.
            let tail_ok = after.is_none_or(|c| {
                matches!(
                    c,
                    ' ' | '\t'
                        | '\r'
                        | ':'
                        | '/'
                        | '?'
                        | '#'
                        | '"'
                        | '\''
                        | '`'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '|'
                        | ','
                        | ';'
                        | '\\'
                )
            });
            if sub_len > 0 && tail[sub_len..].starts_with(".trycloudflare.com") && tail_ok {
                let domain = &tail[..sub_len + ".trycloudflare.com".len()];
                if valid_trycloudflare_domain(domain) && line_fresh(line, fresh_since) {
                    found = Some(domain.to_string());
                }
            }
            // Advance one full char: a non-ASCII byte right after
            // https:// (lossy-decoded log junk) is multibyte, and
            // slicing at byte 1 panics on the char boundary.
            let step = tail.chars().next().map_or(0, char::len_utf8);
            rest = &tail[step.min(tail.len())..];
            if rest.is_empty() {
                break;
            }
        }
    }
    found
}

/// Bash `argo_capture_domain` default freshness anchor: now-300s
/// (the unit was just (re)started; a slow edge handshake can delay
/// the banner, but a dead tunnel's banner must not capture). The
/// refresh path passes the live process start minus grace instead.
pub fn argo_capture_fresh_since(now_epoch: i64) -> i64 {
    now_epoch.saturating_sub(300)
}

/// Bash poll bound: 45 tries x 2s (`ABOX_ARGO_CAPTURE_TRIES`).
pub const ARGO_CAPTURE_TRIES: u32 = 45;
pub const ARGO_CAPTURE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// One read of a cloudflared log file + banner capture. Binary
/// junk in the log is tolerated (Bash `grep -a`): bytes are
/// decoded lossily, so a stray non-UTF8 byte never hides the
/// banner. A missing/unreadable file is an error here; the
/// polling variant below tolerates a not-yet-created log.
pub fn capture_trycloudflare_domain_from_log_file(
    path: &std::path::Path,
    fresh_since: i64,
) -> std::io::Result<Option<String>> {
    // Tail read (N-51): the allocation banner is at the end; a
    // multi-MiB log must not fail capture by size.
    let (bytes, _total) = read_log_tail(path, ARGO_LOG_TAIL_BYTES)?.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{} not found", path.display()),
        )
    })?;
    Ok(capture_trycloudflare_domain(
        &String::from_utf8_lossy(&bytes),
        fresh_since,
    ))
}

/// Cloudflared log bounds (N-51): units append forever with no
/// rotation, so readers take a bounded tail and the probe tick
/// truncates past the max. The tail keeps the latest banner.
pub const ARGO_LOG_MAX_BYTES: u64 = 8 << 20;
pub const ARGO_LOG_TAIL_BYTES: u64 = 256 << 10;

/// Last `tail_bytes` of a regular non-symlink log file plus its
/// total length. None = absent; Err = present but unsafe or
/// unreadable (fail visible, never a silent skip).
pub fn read_log_tail(
    path: &std::path::Path,
    tail_bytes: u64,
) -> std::io::Result<Option<(Vec<u8>, u64)>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = match crate::cert::open_regular_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let total = f.metadata()?.len();
    f.seek(SeekFrom::Start(total.saturating_sub(tail_bytes)))?;
    let mut buf = Vec::new();
    f.take(tail_bytes).read_to_end(&mut buf)?;
    Ok(Some((buf, total)))
}

/// Copytruncate a log in place to its last `tail_bytes`: same
/// inode, so cloudflared's append fd (StandardOutput=append /
/// OpenRC output_log) keeps writing at the new EOF instead of
/// into an unlinked file. Lines written concurrently during the
/// truncate may be lost; the caller captures the banner first.
/// Returns the new length, None when absent.
pub fn truncate_log_to_tail(
    path: &std::path::Path,
    tail_bytes: u64,
) -> std::io::Result<Option<u64>> {
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    // DS17: one O_NOFOLLOW read+write handle for both the tail
    // read and the in-place rewrite. The old read-then-reopen by
    // path let a swapped-in regular file receive the old log's
    // tail and be truncated (O_NOFOLLOW only stops a final
    // symlink, not a regular-file replacement).
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // Preserve the old no-op for a small read-only log:
            // if it needs no truncation, that is not an error.
            // Nothing is written on this path, so the re-read
            // cannot redirect a write.
            return match read_log_tail(path, tail_bytes)? {
                Some((_, total)) if total <= tail_bytes => Ok(Some(total)),
                Some(_) => Err(e),
                None => Ok(None),
            };
        }
        Err(e) => return Err(e),
    };
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let total = f.metadata()?.len();
    if total <= tail_bytes {
        return Ok(Some(total));
    }
    f.seek(SeekFrom::Start(total - tail_bytes))?;
    let mut tail = Vec::new();
    std::io::Read::by_ref(&mut f)
        .take(tail_bytes)
        .read_to_end(&mut tail)?;
    f.seek(SeekFrom::Start(0))?;
    f.write_all(&tail)?;
    f.set_len(tail.len() as u64)?;
    Ok(Some(tail.len() as u64))
}

/// Poll `read` up to `tries` times (at least once), sleeping
/// `interval` between attempts, until it yields a domain. This is
/// the Bash `argo_capture_domain` loop with the read injected, so
/// the bound/interval policy is testable without real sleeps.
pub fn poll_capture_trycloudflare_domain<F>(
    tries: u32,
    interval: std::time::Duration,
    mut read: F,
) -> std::io::Result<Option<String>>
where
    F: FnMut() -> std::io::Result<Option<String>>,
{
    let tries = tries.max(1);
    for attempt in 0..tries {
        if let Some(d) = read()? {
            return Ok(Some(d));
        }
        if attempt + 1 < tries && !interval.is_zero() {
            std::thread::sleep(interval);
        }
    }
    Ok(None)
}

/// Poll a cloudflared log file for the fresh allocation banner
/// (Bash `argo_capture_domain <log> [anchor]`). A log file that
/// does not exist yet is not an error -- the unit may still be
/// starting -- it simply yields no capture that attempt; other
/// IO errors propagate.
pub fn poll_capture_trycloudflare_domain_from_log_file(
    path: &std::path::Path,
    fresh_since: i64,
    tries: u32,
    interval: std::time::Duration,
) -> std::io::Result<Option<String>> {
    poll_capture_trycloudflare_domain(tries, interval, || {
        match capture_trycloudflare_domain_from_log_file(path, fresh_since) {
            Ok(v) => Ok(v),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelReadiness {
    Ready,
    AuthFailed,
    Pending,
}

/// `argo_wait_temp_ready` / `argo_wait_fixed_ready` decision over log
/// text (unit-active is the caller's live check): among FRESH
/// lines, the LATEST decisive event wins -- a fresh
/// "Registered tunnel connection" proves readiness, a fresh
/// auth-failure line after it means the tunnel has since failed
/// to (re)authenticate and must not still report Ready from the
/// earlier registration (N30 freshness/order filter). Stale
/// lines never decide either way.
pub fn tunnel_readiness(log: &str, fresh_since: i64) -> TunnelReadiness {
    let mut state = TunnelReadiness::Pending;
    for line in log.lines() {
        if !line_fresh(line, fresh_since) {
            continue;
        }
        if line.contains("Registered tunnel connection") {
            state = TunnelReadiness::Ready;
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("authentication failed")
            || lower.contains("failed to authenticate")
            || lower.contains("unable to authenticate")
        {
            state = TunnelReadiness::AuthFailed;
        }
    }
    state
}

// ---------------------------------------------------------------------
// XHTTP-CDN (VLESS+XHTTP+TLS behind Cloudflare orange cloud)
// ---------------------------------------------------------------------

pub const XHTTP_CDN_DEFAULT_PORT: u16 = 2083;
pub const XHTTP_CDN_DEFAULT_PATH: &str = "/xhttp-cdn";
pub const XHTTP_CDN_TAG: &str = "xhttp-cdn";

/// Cloudflare SSL/TLS encryption mode for the origin leg. Only
/// Full (strict) is a supported CDN deployment: Flexible would send
/// plaintext to the origin and Full (non-strict) would not verify
/// the origin certificate, so both are refused, never downgraded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfSslMode {
    FullStrict,
}

impl CfSslMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full (strict)" | "full-strict" | "full_strict" | "strict" => Ok(CfSslMode::FullStrict),
            "flexible" | "full" | "off" => {
                err("xhttp-cdn: Cloudflare SSL/TLS mode must be Full (strict)")
            }
            _ => err("xhttp-cdn: unknown Cloudflare SSL/TLS mode (need Full (strict))"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XhttpCdnConfig {
    pub domain: String,
    pub uuid: String,
    /// Origin port (Cloudflare -> origin leg; clients dial 443).
    pub port: u16,
    pub path: String,
    /// "h2" (default, tested first) or "http/1.1".
    pub alpn: String,
    pub listen: String,
    pub ssl_mode: CfSslMode,
    pub enabled: bool,
}

impl XhttpCdnConfig {
    pub fn new(domain: &str, uuid: &str) -> Self {
        XhttpCdnConfig {
            domain: domain.to_string(),
            uuid: uuid.to_string(),
            port: XHTTP_CDN_DEFAULT_PORT,
            path: XHTTP_CDN_DEFAULT_PATH.to_string(),
            alpn: "h2".to_string(),
            listen: "0.0.0.0".to_string(),
            ssl_mode: CfSslMode::FullStrict,
            enabled: true,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !valid_domain(&self.domain) {
            return err(format!("xhttp-cdn: invalid domain: {}", self.domain));
        }
        if !valid_uuid(&self.uuid) {
            return err("xhttp-cdn: UUID is required and must be a UUID");
        }
        if self.port == 0 {
            return err("xhttp-cdn: invalid port: 0");
        }
        if is_reserved_port(self.port) {
            return err(format!("xhttp-cdn: reserved port: {}", self.port));
        }
        if !valid_xhttp_path(&self.path) {
            return err(format!("xhttp-cdn: invalid path: {}", self.path));
        }
        match self.alpn.as_str() {
            "h2" | "http/1.1" => {}
            _ => return err(format!("xhttp-cdn: invalid ALPN: {}", self.alpn)),
        }
        if self.listen.parse::<std::net::IpAddr>().is_err() {
            return err(format!(
                "xhttp-cdn: invalid listen address: {}",
                self.listen
            ));
        }
        Ok(())
    }

    /// state.env content (`_xhttp_cdn_state_write`), parsed never
    /// sourced, every value revalidated on read.
    pub fn render_state(&self) -> Result<String> {
        self.validate()?;
        // Arena-A: ALPN/LISTEN ride along or a round-trip silently
        // resets them to defaults.
        Ok(format!(
            "DOMAIN={}\nPORT={}\nPATH={}\nUUID={}\nENABLED={}\nALPN={}\nLISTEN={}\n",
            self.domain,
            self.port,
            self.path,
            self.uuid,
            if self.enabled { 1 } else { 0 },
            self.alpn,
            self.listen
        ))
    }

    pub fn parse_state(text: &str) -> Result<Self> {
        let get = |k: &str| -> Option<String> {
            text.lines().find_map(|l| {
                let (key, v) = l.split_once('=')?;
                (key == k).then(|| v.to_string())
            })
        };
        let port_s = get("PORT").unwrap_or_default();
        if !valid_canonical_port(&port_s) {
            return err("xhttp-cdn state: PORT is not a canonical port");
        }
        let enabled = match get("ENABLED").as_deref() {
            Some("0") => false,
            Some("1") => true,
            _ => return err("xhttp-cdn state: ENABLED must be 0 or 1"),
        };
        let mut cfg = XhttpCdnConfig::new(
            &get("DOMAIN").unwrap_or_default(),
            &get("UUID").unwrap_or_default(),
        );
        cfg.port = port_s.parse().unwrap_or(0);
        cfg.path = get("PATH").unwrap_or_default();
        cfg.enabled = enabled;
        // Legacy state without ALPN/LISTEN keeps defaults.
        if let Some(a) = get("ALPN") {
            cfg.alpn = a;
        }
        if let Some(l) = get("LISTEN") {
            cfg.listen = l;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Client link: always dials the Cloudflare domain on 443
    /// (`abox_render_xhttp_cdn_client` cdn profile), mode packet-up.
    pub fn client_link(&self) -> Result<String> {
        self.validate()?;
        Ok(format!(
            "vless://{}@{}:443?encryption=none&security=tls&sni={}&fp=chrome&alpn={}&type=xhttp&host={}&path={}&mode=packet-up#XHTTP-CDN",
            self.uuid,
            self.domain,
            self.domain,
            self.alpn.replace('/', "%2F"),
            self.domain,
            self.path.replace('/', "%2F"),
        ))
    }
}

/// Path shape `^(/[A-Za-z0-9._-]+)+$`.
pub fn valid_xhttp_path(p: &str) -> bool {
    !p.is_empty()
        && p.split('/').skip(1).all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
        && p.starts_with('/')
}

/// Render the single VLESS+XHTTP+TLS inbound JSON object
/// (`abox_render_xhttp_cdn_inbound`): mode packet-up, inline PEM
/// certificate/key (the validated bytes, not paths a later swap
/// could change). Port-in-use probing stays with the caller; a busy
/// port is refused there, never silently switched.
pub fn render_xhttp_cdn_inbound_json(
    cfg: &XhttpCdnConfig,
    cert_pem: &str,
    key_pem: &str,
) -> Result<String> {
    cfg.validate()?;
    if !cert_pem.contains("-----BEGIN CERTIFICATE-----")
        || !cert_pem.contains("-----END CERTIFICATE-----")
    {
        return err("xhttp-cdn: certificate PEM is missing or malformed");
    }
    // H-18: paired BEGIN/END, not a lone substring.
    let key_ok = ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"]
        .iter()
        .any(|k| {
            key_pem.contains(&format!("-----BEGIN {k}-----"))
                && key_pem.contains(&format!("-----END {k}-----"))
        });
    if !key_ok {
        return err("xhttp-cdn: key PEM is missing or malformed");
    }
    Ok(format!(
        "{{\"listen\":{},\"port\":{},\"protocol\":\"vless\",\"tag\":{},\"settings\":{{\"clients\":[{{\"id\":{},\"email\":\"xhttp-cdn/main\"}}],\"decryption\":\"none\"}},\"streamSettings\":{{\"network\":\"xhttp\",\"security\":\"tls\",\"xhttpSettings\":{{\"mode\":\"packet-up\",\"path\":{}}},\"tlsSettings\":{{\"alpn\":[{}],\"certificates\":[{{\"certificate\":[{}],\"key\":[{}]}}]}}}},\"sniffing\":{{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"],\"routeOnly\":true}}}}",
        json_str(&cfg.listen),
        cfg.port,
        json_str(XHTTP_CDN_TAG),
        json_str(&cfg.uuid),
        json_str(&cfg.path),
        json_str(&cfg.alpn),
        json_str(cert_pem),
        json_str(key_pem),
    ))
}

/// Host coverage (`_abox_cdn_host_covered`): exact SAN or one-label
/// wildcard SAN; CN rescues only when the SAN extension is
/// established absent (a present-but-DNS-empty SAN blocks the CN).
pub fn cert_host_covered(domain: &str, san_dns: &[String], cn: &str, san_present: bool) -> bool {
    // N-53: DNS names are case-insensitive, and a wildcard must
    // cover a registrable suffix (*.com never covers example.com).
    let domain = domain.trim().to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }
    for entry in san_dns {
        let entry = entry.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == domain {
            return true;
        }
        if let Some(rest) = entry.strip_prefix("*.") {
            if rest.contains('.') {
                if let Some(prefix) = domain.strip_suffix(rest).and_then(|p| p.strip_suffix('.')) {
                    if !prefix.is_empty() && !prefix.contains('.') {
                        return true;
                    }
                }
            }
        }
    }
    if !san_present && san_dns.iter().all(|e| e.trim().is_empty()) && !cn.trim().is_empty() {
        return cn.trim().eq_ignore_ascii_case(&domain);
    }
    false
}

/// Certificate facts extracted by the caller (SAN/CN/OUTSAN/
/// issuer/subject from `cert::cert_name_facts`, pure DER), judged by
/// `abox_validate_xhttp_cdn_cert` rules. No chain-of-trust check
/// beyond self-signed rejection exists in Bash either (no CA bundle
/// parameter); that boundary is preserved, not papered over.
#[derive(Clone, Debug)]
pub struct CdnCertFacts {
    pub domain: String,
    pub san_dns: Vec<String>,
    pub cn: String,
    pub san_present: bool,
    /// DNS-looking tokens found OUTSIDE the SAN extension
    /// (SAN-mimicking evidence, R4-07 OUTSAN): any token not in the
    /// SAN list rejects.
    pub outside_san_dns: Vec<String>,
    pub not_before_epoch: i64,
    pub not_after_epoch: i64,
    pub now_epoch: i64,
    pub ssl_server_yes: bool,
    pub is_ca: bool,
    pub issuer: String,
    pub subject: String,
    /// DS17: does the certificate signature verify under the
    /// certificate's own subject public key (`cert::
    /// cert_cdn_facts`)? `Some(true)` is a self-signed signature
    /// whatever the issuer DN claims; `None` = signature
    /// algorithm not verifiable here, which fails closed.
    pub signature_self_signed: Option<bool>,
    /// SHA-256 hex of the extracted public keys; must be 64-hex
    /// (a failed extraction hashing empty input must never compare
    /// equal, R4-08) and identical.
    pub cert_pubkey_sha256: String,
    pub key_pubkey_sha256: String,
}

/// Coverage + OUTSAN decision over extracted name facts
/// (`cert::cert_name_facts` output, Bash
/// `_abox_cdn_cert_covers_host`): any `DNS:` token outside the SAN
/// extension that is not itself a SAN entry rejects, then the
/// domain must be covered by a SAN entry (CN only when the SAN
/// extension is established absent). This is the check the
/// xhttp-cdn caller runs directly on the extracted facts;
/// `validate_cdn_cert_facts` adds validity/purpose/key checks.
pub fn validate_cdn_cert_coverage(
    domain: &str,
    san_dns: &[String],
    cn: &str,
    san_present: bool,
    outside_san_dns: &[String],
) -> Result<()> {
    for tok in outside_san_dns {
        // DS17: DNS names are case-insensitive (cert_host_covered
        // already normalizes); an OUTSAN token differing only in
        // case/whitespace from a SAN entry is that entry, not
        // mimicking evidence.
        let tok_norm = tok.trim().to_ascii_lowercase();
        if !tok_norm.is_empty()
            && !san_dns
                .iter()
                .any(|e| e.trim().eq_ignore_ascii_case(&tok_norm))
        {
            return err("xhttp-cdn: DNS name outside the SAN extension (mimicking evidence)");
        }
    }
    if !cert_host_covered(domain, san_dns, cn, san_present) {
        return err(format!(
            "xhttp-cdn: certificate does not cover hostname: {domain}"
        ));
    }
    Ok(())
}

pub fn validate_cdn_cert_facts(f: &CdnCertFacts) -> Result<()> {
    if !valid_domain(&f.domain) {
        return err(format!("xhttp-cdn: invalid domain: {}", f.domain));
    }
    if f.now_epoch > f.not_after_epoch {
        return err("xhttp-cdn: certificate is expired");
    }
    if f.not_before_epoch > f.now_epoch {
        return err("xhttp-cdn: certificate is not yet valid");
    }
    if !f.ssl_server_yes {
        return err("xhttp-cdn: certificate is not valid for TLS server authentication");
    }
    if f.is_ca {
        return err("xhttp-cdn: certificate is a CA certificate, not an end-entity certificate");
    }
    if f.issuer.is_empty() || f.subject.is_empty() {
        return err("xhttp-cdn: cannot read certificate issuer/subject");
    }
    if f.issuer == f.subject {
        return err("xhttp-cdn: self-signed certificate is not trusted");
    }
    // DS17: DN equality alone is bypassable -- a self-signed cert
    // can carry any issuer DN. The signature itself decides.
    match f.signature_self_signed {
        Some(true) => {
            return err("xhttp-cdn: self-signed certificate is not trusted");
        }
        Some(false) => {}
        None => {
            return err("xhttp-cdn: cannot verify certificate signature (unsupported algorithm)");
        }
    }
    validate_cdn_cert_coverage(
        &f.domain,
        &f.san_dns,
        &f.cn,
        f.san_present,
        &f.outside_san_dns,
    )?;
    // Arena-A: hex digests are case-insensitive; uppercase hex
    // from an extractor is the same digest, not unreadable.
    let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex64(&f.cert_pubkey_sha256) || !hex64(&f.key_pubkey_sha256) {
        return err("xhttp-cdn: cannot read public keys for comparison");
    }
    if !f
        .cert_pubkey_sha256
        .eq_ignore_ascii_case(&f.key_pubkey_sha256)
    {
        return err("xhttp-cdn: certificate and key do not match");
    }
    Ok(())
}

// ---------------------------------------------------------------------
// WARP (wgcf profile) + split-routing rules
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgcfProfile {
    pub private_key: String,
    pub peer_public_key: String,
    /// Endpoint as written (host:port or [v6]:port), kept verbatim
    /// for the Xray outbound.
    pub endpoint: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub address_v4: String,
    pub address_v6: Option<String>,
}

fn valid_wg_key(k: &str) -> bool {
    // 32-byte WireGuard key, base64: 44 chars, one '=' pad,
    // canonical pad bits in the last data char (B-C40).
    if k.len() != 44 || !k.ends_with('=') {
        return false;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let bytes = k.as_bytes();
    bytes[..43].iter().all(|&c| val(c).is_some())
        && val(bytes[42]).is_some_and(|v| v & 0x03 == 0)
}

fn valid_cidr(c: &str, v6: bool) -> bool {
    let Some((ip, pfx)) = c.split_once('/') else {
        return false;
    };
    if pfx.is_empty() || pfx.len() > 3 || !pfx.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let p: u32 = match pfx.parse() {
        Ok(p) => p,
        Err(_) => return false,
    };
    if v6 {
        p <= 128 && ip.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        p <= 32 && ip.parse::<std::net::Ipv4Addr>().is_ok()
    }
}

/// Parse a wgcf WireGuard profile (`warp_build_outbound_json`
/// extraction): first PrivateKey/PublicKey/Endpoint wins; every
/// Address line is read and classified by family (R9-01), first of
/// each family wins. Key material never appears in errors.
pub fn parse_wgcf_profile(text: &str) -> Result<WgcfProfile> {
    let (mut priv_k, mut peer, mut endpoint) = (None, None, None);
    let (mut addr4, mut addr6) = (None::<String>, None::<String>);
    let mut section = "";
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            section = line.trim_matches(|c| c == '[' || c == ']');
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        // Arena-A: wg-quick trailing comments (# / ;) are not
        // part of the value (Address lines especially).
        let value = value.split(['#', ';']).next().unwrap_or("").trim();
        let (key, value) = (key.trim(), value);
        match key {
            "PrivateKey" if priv_k.is_none() && section == "Interface" => {
                priv_k = Some(value.split_whitespace().next().unwrap_or("").to_string())
            }
            "PublicKey" if peer.is_none() && section == "Peer" => {
                peer = Some(value.split_whitespace().next().unwrap_or("").to_string())
            }
            "Endpoint" if endpoint.is_none() && section == "Peer" => {
                endpoint = Some(value.split_whitespace().next().unwrap_or("").to_string())
            }
            "Address" if section == "Interface" => {
                for tok in value.split(',') {
                    let tok = tok.trim();
                    if tok.is_empty() {
                        continue;
                    }
                    if tok.contains(':') {
                        if addr6.is_none() {
                            addr6 = Some(tok.to_string());
                        }
                    } else if addr4.is_none() {
                        addr4 = Some(tok.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let private_key = priv_k
        .filter(|k| valid_wg_key(k))
        .ok_or("warp: wgcf profile has no valid PrivateKey")?;
    let peer_public_key = peer
        .filter(|k| valid_wg_key(k))
        .ok_or("warp: wgcf profile has no valid PublicKey")?;
    let endpoint = endpoint
        .filter(|e| !e.is_empty())
        .ok_or("warp: wgcf profile has no Endpoint")?;
    let address_v4 = addr4
        .filter(|a| valid_cidr(a, false))
        .ok_or("warp: wgcf profile has no valid IPv4 Address")?;
    let address_v6 = match addr6 {
        Some(a) if valid_cidr(&a, true) => Some(a),
        Some(_) => return err("warp: wgcf profile IPv6 Address is not a valid CIDR"),
        None => None,
    };
    // Endpoint split: [v6]:port or host:port (last colon).
    let (host, port_s) = if let Some(rest) = endpoint.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return err("warp: wgcf Endpoint is malformed");
        };
        // Arena-A: brackets are IPv6-only syntax.
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return err("warp: wgcf Endpoint bracketed host is not IPv6");
        }
        (h.to_string(), p.to_string())
    } else {
        let Some((h, p)) = endpoint.rsplit_once(':') else {
            return err("warp: wgcf Endpoint is malformed");
        };
        // Arena-A: a colon left in the host is an unbracketed
        // IPv6 endpoint, ambiguous and written raw downstream.
        if h.contains(':') {
            return err("warp: wgcf Endpoint IPv6 host must be bracketed");
        }
        (h.to_string(), p.to_string())
    };
    if host.is_empty() || !(valid_domain(&host) || host.parse::<std::net::IpAddr>().is_ok()) {
        return err("warp: wgcf Endpoint host is invalid");
    }
    let endpoint_port = parse_port(&port_s).ok_or("warp: wgcf Endpoint port is invalid")?;
    Ok(WgcfProfile {
        private_key,
        peer_public_key,
        endpoint,
        endpoint_host: host,
        endpoint_port,
        address_v4,
        address_v6,
    })
}

impl WgcfProfile {
    fn addresses(&self) -> Vec<String> {
        let mut v = vec![self.address_v4.clone()];
        if let Some(a6) = &self.address_v6 {
            v.push(a6.clone());
        }
        v
    }

    /// Xray wireguard outbound (tag warp-out, mtu 1280, keepAlive 25).
    pub fn render_xray_outbound_json(&self) -> String {
        format!(
            "{{\"protocol\":\"wireguard\",\"tag\":\"warp-out\",\"settings\":{{\"secretKey\":{},\"address\":{},\"mtu\":1280,\"peers\":[{{\"publicKey\":{},\"endpoint\":{},\"keepAlive\":25}}]}}}}",
            json_str(&self.private_key),
            json_str_array(&self.addresses()),
            json_str(&self.peer_public_key),
            json_str(&self.endpoint),
        )
    }

    /// sing-box WireGuard endpoint object for the top-level
    /// `endpoints[]` array (endpoint host unbracketed). NOT an
    /// outbound: sing-box 1.14 removed the wireguard outbound
    /// type and rejects this shape under `outbounds[]`
    /// (`unknown field "address"`, verified 1.14.10
    /// 2026-12-22); splice via singbox_geo::splice_warp_endpoint.
    pub fn render_singbox_endpoint_json(&self) -> String {
        format!(
            "{{\"type\":\"wireguard\",\"tag\":\"warp-out\",\"address\":{},\"private_key\":{},\"mtu\":1280,\"peers\":[{{\"address\":{},\"port\":{},\"public_key\":{},\"persistent_keepalive_interval\":25,\"allowed_ips\":[\"0.0.0.0/0\",\"::/0\"]}}]}}",
            json_str_array(&self.addresses()),
            json_str(&self.private_key),
            json_str(&self.endpoint_host),
            self.endpoint_port,
            json_str(&self.peer_public_key),
        )
    }
}

/// One typed match token (`routing_validate_match_csv` grammar).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchToken {
    All,
    Geosite(String),
    Geoip(String),
    DomainFull(String),
    DomainKeyword(String),
    IpCidr(String),
    DomainSuffix(String),
}

impl MatchToken {
    pub fn type_name(&self) -> &'static str {
        match self {
            MatchToken::All => "all",
            MatchToken::Geosite(_) => "geosite",
            MatchToken::Geoip(_) => "geoip",
            // N30: unified with apply::routing_match_entry and
            // sing-box's exact-domain key; was "domain_full",
            // which no other reader/writer of the state file used.
            MatchToken::DomainFull(_) => "domain",
            MatchToken::DomainKeyword(_) => "domain_keyword",
            MatchToken::IpCidr(_) => "ip_cidr",
            MatchToken::DomainSuffix(_) => "domain_suffix",
        }
    }
    pub fn value(&self) -> &str {
        match self {
            MatchToken::All => "all",
            MatchToken::Geosite(v)
            | MatchToken::Geoip(v)
            | MatchToken::DomainFull(v)
            | MatchToken::DomainKeyword(v)
            | MatchToken::IpCidr(v)
            | MatchToken::DomainSuffix(v) => v,
        }
    }
}

/// routing_valid_domain: lowercase, >=3 chars, dotted labels.
fn valid_routing_domain(d: &str) -> bool {
    crate::domain::valid_domain(d, crate::domain::ROUTING)
}

fn valid_geo_name(v: &str) -> bool {
    // ^[a-z0-9][a-z0-9_-]*(@[a-z0-9_-]+)?$
    let (head, attr) = match v.split_once('@') {
        Some((h, a)) => (h, Some(a)),
        None => (v, None),
    };
    !head.is_empty()
        && head
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && head
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && attr.is_none_or(|a| {
            !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        })
}

/// Parse + validate a comma-separated match list. `all` must be the
/// sole token; empty tokens (incl. commas-only) reject, so no caller
/// can create an unconditional rule by accident (U41).
pub fn parse_match_csv(csv: &str) -> Result<Vec<MatchToken>> {
    if csv.chars().all(|c| c == ',') {
        return err("routing: match list is empty");
    }
    let toks: Vec<&str> = csv.split(',').collect();
    let mut out = Vec::with_capacity(toks.len());
    for tok in &toks {
        if tok.is_empty() {
            return err("routing: match list has an empty token");
        }
        let parsed = if *tok == "all" {
            if toks.len() != 1 {
                return err("routing: 'all' must be the only match token");
            }
            MatchToken::All
        } else if let Some(v) = tok.strip_prefix("geosite:") {
            if !valid_geo_name(v) {
                return err(format!("routing: invalid geosite token: {tok}"));
            }
            MatchToken::Geosite(v.to_string())
        } else if let Some(v) = tok.strip_prefix("geoip:") {
            if !valid_geo_name(v) {
                return err(format!("routing: invalid geoip token: {tok}"));
            }
            MatchToken::Geoip(v.to_string())
        } else if let Some(v) = tok.strip_prefix("full:") {
            if !valid_routing_domain(v) {
                return err(format!("routing: invalid full: domain: {tok}"));
            }
            MatchToken::DomainFull(v.to_string())
        } else if let Some(v) = tok.strip_prefix("keyword:") {
            if v.is_empty()
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return err(format!("routing: invalid keyword token: {tok}"));
            }
            MatchToken::DomainKeyword(v.to_string())
        } else if tok.contains('/') {
            // Bash routing_valid_cidr accepts any hex/colon IPv6
            // spelling; std parsing is stricter (rejects e.g. ":::").
            if !(valid_cidr(tok, false) || valid_cidr(tok, true)) {
                return err(format!("routing: invalid CIDR token: {tok}"));
            }
            MatchToken::IpCidr(tok.to_string())
        } else {
            if !valid_routing_domain(tok) {
                return err(format!("routing: invalid domain token: {tok}"));
            }
            MatchToken::DomainSuffix(tok.to_string())
        };
        out.push(parsed);
    }
    Ok(out)
}

pub fn valid_outbound_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A built routing rule: state metadata + per-core rule JSON,
/// mirroring the `routing_rule_add` jq construction field for field.
/// `block` is the pseudo-outbound (Xray blackhole / sing-box reject);
/// existence of any other outbound is the caller's live check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingRule {
    pub id: String,
    pub owner: String,
    pub tokens: Vec<MatchToken>,
    pub outbound: String,
    pub order: usize,
    pub xray_rule_json: String,
    pub singbox_rule_json: String,
}

pub fn build_routing_rule(
    csv: &str,
    outbound: &str,
    owner: &str,
    seq: u64,
    order: usize,
) -> Result<RoutingRule> {
    if !valid_outbound_tag(outbound) {
        return err(format!("routing: invalid outbound tag: {outbound}"));
    }
    if owner.is_empty() || owner.chars().any(|c| c.is_control() || c == '"') {
        return err("routing: invalid rule owner");
    }
    let tokens = parse_match_csv(csv)?;
    let (xray_rule_json, singbox_rule_json) = if tokens == [MatchToken::All] {
        let x = format!(
            "{{\"type\":\"field\",\"network\":\"tcp,udp\",\"outboundTag\":{}}}",
            json_str(outbound)
        );
        let s = if outbound == "block" {
            "{\"action\":\"reject\",\"network\":[\"tcp\",\"udp\"]}".to_string()
        } else {
            format!(
                "{{\"outbound\":{},\"network\":[\"tcp\",\"udp\"]}}",
                json_str(outbound)
            )
        };
        (x, s)
    } else {
        let pick = |f: &dyn Fn(&MatchToken) -> Option<String>| -> Vec<String> {
            tokens.iter().filter_map(f).collect()
        };
        let geo = pick(&|t| match t {
            MatchToken::Geosite(v) => Some(v.clone()),
            _ => None,
        });
        let gip = pick(&|t| match t {
            MatchToken::Geoip(v) => Some(v.clone()),
            _ => None,
        });
        let full = pick(&|t| match t {
            MatchToken::DomainFull(v) => Some(v.clone()),
            _ => None,
        });
        let kw = pick(&|t| match t {
            MatchToken::DomainKeyword(v) => Some(v.clone()),
            _ => None,
        });
        let cidr = pick(&|t| match t {
            MatchToken::IpCidr(v) => Some(v.clone()),
            _ => None,
        });
        let plain = pick(&|t| match t {
            MatchToken::DomainSuffix(v) => Some(v.clone()),
            _ => None,
        });

        let mut x = format!(
            "{{\"type\":\"field\",\"outboundTag\":{}",
            json_str(outbound)
        );
        let mut domain: Vec<String> = Vec::new();
        domain.extend(geo.iter().map(|v| format!("geosite:{v}")));
        domain.extend(full.iter().map(|v| format!("full:{v}")));
        domain.extend(kw.iter().map(|v| format!("keyword:{v}")));
        domain.extend(plain.iter().map(|v| format!("domain:{v}")));
        if !domain.is_empty() {
            x.push_str(&format!(",\"domain\":{}", json_str_array(&domain)));
        }
        let mut ip: Vec<String> = gip.iter().map(|v| format!("geoip:{v}")).collect();
        ip.extend(cidr.iter().cloned());
        if !ip.is_empty() {
            x.push_str(&format!(",\"ip\":{}", json_str_array(&ip)));
        }
        x.push('}');

        // sing-box semantics differ from Xray's grouping: Xray is
        // (domain tokens OR) AND (ip tokens OR), while a flat
        // sing-box rule ORs the whole destination group
        // (domain*/ip_cidr) and treats rule_set as its own
        // condition, so a mixed rule matched differently per
        // core. Emit an explicit logical rule encoding the Xray
        // grouping whenever token kinds mix; single-kind rules
        // (all presets) keep the flat shape byte for byte.
        let kind = |t: &MatchToken| match t {
            MatchToken::All => 0,
            MatchToken::Geosite(_) => 1,
            MatchToken::Geoip(_) => 2,
            MatchToken::DomainFull(_) => 3,
            MatchToken::DomainKeyword(_) => 4,
            MatchToken::IpCidr(_) => 5,
            MatchToken::DomainSuffix(_) => 6,
        };
        let same_kind = tokens.iter().all(|t| kind(t) == kind(&tokens[0]));
        let head = if outbound == "block" {
            "\"action\":\"reject\"".to_string()
        } else {
            format!("\"outbound\":{}", json_str(outbound))
        };
        let s = if same_kind {
            let mut s = format!("{{{head}");
            let mut rule_set: Vec<String> = geo.iter().map(|v| format!("geosite-{v}")).collect();
            rule_set.extend(gip.iter().map(|v| format!("geoip-{v}")));
            if !rule_set.is_empty() {
                s.push_str(&format!(",\"rule_set\":{}", json_str_array(&rule_set)));
            }
            if !plain.is_empty() {
                s.push_str(&format!(",\"domain_suffix\":{}", json_str_array(&plain)));
            }
            if !full.is_empty() {
                s.push_str(&format!(",\"domain\":{}", json_str_array(&full)));
            }
            if !kw.is_empty() {
                s.push_str(&format!(",\"domain_keyword\":{}", json_str_array(&kw)));
            }
            if !cidr.is_empty() {
                s.push_str(&format!(",\"ip_cidr\":{}", json_str_array(&cidr)));
            }
            s.push('}');
            s
        } else {
            let sub = |field: &str, v: &str| {
                format!("{{\"{field}\":{}}}", json_str_array(&[v.to_string()]))
            };
            let mut domain_subs: Vec<String> = Vec::new();
            domain_subs.extend(geo.iter().map(|v| sub("rule_set", &format!("geosite-{v}"))));
            domain_subs.extend(plain.iter().map(|v| sub("domain_suffix", v)));
            domain_subs.extend(full.iter().map(|v| sub("domain", v)));
            domain_subs.extend(kw.iter().map(|v| sub("domain_keyword", v)));
            let mut ip_subs: Vec<String> = Vec::new();
            ip_subs.extend(gip.iter().map(|v| sub("rule_set", &format!("geoip-{v}"))));
            ip_subs.extend(cidr.iter().map(|v| sub("ip_cidr", v)));
            let or_rule = |subs: &[String]| {
                if subs.len() == 1 {
                    subs[0].clone()
                } else {
                    format!(
                        "{{\"type\":\"logical\",\"mode\":\"or\",\"rules\":[{}]}}",
                        subs.join(",")
                    )
                }
            };
            if !domain_subs.is_empty() && !ip_subs.is_empty() {
                format!(
                    "{{{head},\"type\":\"logical\",\"mode\":\"and\",\"rules\":[{},{}]}}",
                    or_rule(&domain_subs),
                    or_rule(&ip_subs)
                )
            } else if !domain_subs.is_empty() {
                format!(
                    "{{{head},\"type\":\"logical\",\"mode\":\"or\",\"rules\":[{}]}}",
                    domain_subs.join(",")
                )
            } else {
                format!(
                    "{{{head},\"type\":\"logical\",\"mode\":\"or\",\"rules\":[{}]}}",
                    ip_subs.join(",")
                )
            }
        };
        (x, s)
    };
    Ok(RoutingRule {
        id: format!("r{seq}"),
        owner: owner.to_string(),
        tokens,
        outbound: outbound.to_string(),
        order,
        xray_rule_json,
        singbox_rule_json,
    })
}

impl RoutingRule {
    /// State-file rule object (editor-v2 shape).
    pub fn render_state_json(&self) -> String {
        let match_arr: Vec<String> = self
            .tokens
            .iter()
            .map(|t| {
                format!(
                    "{{\"type\":{},\"value\":{}}}",
                    json_str(t.type_name()),
                    json_str(t.value())
                )
            })
            .collect();
        // Arena-A: unified state format (apply::routing_rule_norm)
        // carries only plain/full domain values in `domains`;
        // typed tokens live in `match`.
        let domains: Vec<String> = self
            .tokens
            .iter()
            .filter_map(|t| match t {
                MatchToken::DomainFull(v) | MatchToken::DomainSuffix(v) => Some(v.clone()),
                _ => None,
            })
            .collect();
        format!(
            "{{\"id\":{},\"owner\":{},\"match\":[{}],\"action\":{},\"order\":{},\"domains\":{},\"outbound\":{},\"xray_rule\":{},\"singbox_rule\":{}}}",
            json_str(&self.id),
            json_str(&self.owner),
            match_arr.join(","),
            json_str(&self.outbound),
            self.order,
            json_str_array(&domains),
            json_str(&self.outbound),
            self.xray_rule_json,
            self.singbox_rule_json,
        )
    }
}

/// WARP presets (`warp_apply_preset`): (match_csv, outbound) pairs,
/// owner "preset:warp". cn-direct conflicts with the mainland
/// blacklist and is refused while it is enabled.
pub fn warp_preset(name: &str, cn_block_enabled: bool) -> Result<Vec<(String, String)>> {
    let pair = |csv: &str, out: &str| (csv.to_string(), out.to_string());
    match name {
        "streaming" => Ok(vec![pair(
            "geosite:netflix,geosite:disney,geosite:youtube,geosite:primevideo,geosite:hbo",
            "warp-out",
        )]),
        "cn-direct" => {
            if cn_block_enabled {
                return err("warp: cn-direct preset conflicts with the mainland blacklist");
            }
            Ok(vec![
                pair("geosite:netflix,geosite:disney,geosite:youtube", "warp-out"),
                pair("geosite:cn", "direct"),
            ])
        }
        "global" => Ok(vec![pair("all", "warp-out")]),
        _ => err(format!("warp: unknown preset: {name}")),
    }
}

/// Landing-machine split presets (`split_apply_preset`), owner
/// "preset:split:<name>".
pub fn split_preset(name: &str, outbound: &str) -> Result<(String, String)> {
    if !valid_outbound_tag(outbound) {
        return err(format!("routing: invalid outbound tag: {outbound}"));
    }
    let csv = match name {
        "streaming" => "geosite:netflix,geosite:disney,geosite:hbo,geosite:hulu,geosite:primevideo,geosite:dazn",
        "social" => "geosite:tiktok,geosite:twitter,geosite:instagram,geosite:facebook,geosite:telegram",
        "ai" => "geosite:openai",
        _ => return err(format!("split: unknown preset: {name}")),
    };
    Ok((csv.to_string(), outbound.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID4: &str = "123e4567-e89b-42d3-a456-426614174000";
    const WG_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn temp_cfg() -> ArgoConfig {
        ArgoConfig {
            mode: ArgoMode::Temp,
            uuid: UUID4.into(),
            vmess_port: 28080,
            vless_port: 28081,
            vmess_domain: Some("calm-river-1234.trycloudflare.com".into()),
            vless_domain: Some("bold-lake-5678.trycloudflare.com".into()),
            fixed_domain: None,
            protocol: CfProtocol::Quic,
        }
    }

    #[test]
    fn cf_protocol_strict_and_persisted_fallback() {
        assert_eq!(CfProtocol::parse_strict("quic").unwrap(), CfProtocol::Quic);
        assert!(CfProtocol::parse_strict("bogus").is_err());
        assert_eq!(CfProtocol::parse_persisted(" quic\n"), CfProtocol::Quic);
        assert_eq!(CfProtocol::parse_persisted("bogus"), CfProtocol::Http2);
        assert_eq!(CfProtocol::parse_persisted(""), CfProtocol::Http2);
    }

    #[test]
    fn argo_unit_args_exact() {
        let c = temp_cfg();
        assert_eq!(
            argo_unit_args("argo-vmess", &c).unwrap(),
            "tunnel --no-autoupdate --edge-ip-version auto --protocol quic --url http://127.0.0.1:28080"
        );
        assert_eq!(
            argo_unit_args("argo-vless", &c).unwrap(),
            "tunnel --no-autoupdate --edge-ip-version auto --protocol quic --url http://127.0.0.1:28081"
        );
        assert_eq!(
            argo_unit_args("argo", &c).unwrap(),
            "tunnel --no-autoupdate --edge-ip-version auto --protocol quic run"
        );
        assert!(argo_unit_args("nope", &c).is_err());
    }

    #[test]
    fn argo_state_round_trip_temp_and_fixed() {
        let c = temp_cfg();
        let text = c.render_state().unwrap();
        assert_eq!(ArgoConfig::parse_state(&text, CfProtocol::Quic).unwrap(), c);
        let fixed = ArgoConfig {
            mode: ArgoMode::Fixed,
            vmess_domain: None,
            vless_domain: None,
            fixed_domain: Some("argo.example.invalid".into()),
            protocol: CfProtocol::Http2,
            ..temp_cfg()
        };
        let text = fixed.render_state().unwrap();
        assert!(text.contains("domain=argo.example.invalid\n"));
        assert_eq!(
            ArgoConfig::parse_state(&text, CfProtocol::Http2).unwrap(),
            fixed
        );
    }

    #[test]
    fn argo_validate_rejects_bad_shapes() {
        let mut c = temp_cfg();
        c.vless_port = c.vmess_port;
        assert!(c.validate().is_err());
        let mut c = temp_cfg();
        c.uuid = "123e4567-e89b-12d3-a456-426614174000".into(); // v1
        assert!(c.validate().is_err());
        let mut c = temp_cfg();
        c.vmess_domain = Some("api.trycloudflare.com".into());
        assert!(c.validate().is_err());
        let mut c = temp_cfg();
        c.fixed_domain = Some("x.example.invalid".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn argo_units_marker_and_token_handling() {
        let c = temp_cfg();
        let u = render_argo_systemd_unit("argo-vmess", &c).unwrap();
        assert!(u.starts_with("# Managed by A-Box\n"));
        assert!(!u.contains("EnvironmentFile"));
        let u = render_argo_systemd_unit("argo", &c).unwrap();
        assert!(u.contains("EnvironmentFile=/etc/ddr/.argo-token\n"));
        assert!(u.contains("UMask=0077"));
        let rc = render_argo_openrc_unit("argo", &c).unwrap();
        assert!(rc.contains("export TUNNEL_TOKEN="));
        assert!(rc.contains("/etc/ddr/.argo-token"));
        let rc = render_argo_openrc_unit("argo-vless", &c).unwrap();
        assert!(!rc.contains("TUNNEL_TOKEN"));
    }

    #[test]
    fn fixed_token_validation_and_env_file() {
        assert!(validate_fixed_token("abcDEF123_+/=.-").is_ok());
        assert!(validate_fixed_token("").is_err());
        assert!(validate_fixed_token("has space").is_err());
        assert!(validate_fixed_token("semi;colon").is_err());
        assert!(validate_fixed_token(&"a".repeat(513)).is_err());
        assert_eq!(
            render_token_env_file("tok123").unwrap(),
            "TUNNEL_TOKEN=tok123\n"
        );
        // Error must never echo the token.
        let e = validate_fixed_token("bad token!").unwrap_err();
        assert!(!e.contains("bad"));
    }

    #[test]
    fn argo_ws_inbounds_shape() {
        let j = render_argo_ws_inbounds_json(&temp_cfg()).unwrap();
        assert!(j.contains("\"tag\":\"vmess-ws-in\""));
        assert!(j.contains("\"listen\":\"127.0.0.1\""));
        assert!(j.contains("\"listen_port\":28080"));
        assert!(j.contains(&format!("\"path\":\"/{UUID4}-vmess\"")));
        assert!(j.contains("\"max_early_data\":2560"));
        assert!(j.contains("\"alterId\":0"));
    }

    #[test]
    fn argo_links_shape() {
        let (vm, vl) = build_argo_links(
            "calm-river-1234.trycloudflare.com",
            "bold-lake-5678.trycloudflare.com",
            UUID4,
        )
        .unwrap();
        assert!(vm.starts_with("vmess://"));
        assert_eq!(
            vl,
            format!("vless://{UUID4}@bold-lake-5678.trycloudflare.com:443?encryption=none&security=tls&sni=bold-lake-5678.trycloudflare.com&type=ws&host=bold-lake-5678.trycloudflare.com&path=%2F{UUID4}-vless%3Fed%3D2560#VLESS-Argo")
        );
        assert!(build_argo_links("bad_domain", "x.example.invalid", UUID4).is_err());
    }

    #[test]
    fn log_epoch_parsing() {
        assert_eq!(log_line_epoch("1970-01-01T00:00:00Z x"), Some(0));
        assert_eq!(log_line_epoch("1970-01-01T01:00:00+01:00 x"), Some(0));
        assert_eq!(log_line_epoch("1970-01-01T00:00:00.500Z x"), Some(0));
        assert_eq!(log_line_epoch("no timestamp"), None);
        assert_eq!(log_line_epoch("2026-13-01T00:00:00Z"), None);
    }

    #[test]
    fn capture_domain_freshness_and_api_excluded() {
        let log = "\
2026-12-11T10:00:00Z INF https://old-one.trycloudflare.com
2026-12-11T10:05:00Z INF https://api.trycloudflare.com
2026-12-11T10:06:00Z INF Your quick Tunnel: https://new-one-42.trycloudflare.com
";
        let anchor = log_line_epoch("2026-12-11T10:04:00Z").unwrap();
        assert_eq!(
            capture_trycloudflare_domain(log, anchor).as_deref(),
            Some("new-one-42.trycloudflare.com")
        );
        // Everything stale relative to a later anchor: no capture.
        let late = log_line_epoch("2026-12-11T11:00:00Z").unwrap();
        assert_eq!(capture_trycloudflare_domain(log, late), None);
        // Arena-A: api.* banner LAST must not capture (previously
        // a later real banner masked a broken exclusion).
        let api_last = "2026-12-11T10:05:00Z INF https://old-one.trycloudflare.com\n2026-12-11T10:06:00Z INF https://api.trycloudflare.com\n";
        assert_eq!(
            capture_trycloudflare_domain(api_last, anchor).as_deref(),
            Some("old-one.trycloudflare.com")
        );
        // A mere mention without the https:// banner does not capture.
        let mention = "2026-12-11T10:06:00Z INF see other.trycloudflare.com docs\n";
        assert_eq!(capture_trycloudflare_domain(mention, anchor), None);
    }

    #[test]
    fn capture_from_log_file_and_polling() {
        use std::time::Duration;
        let anchor = log_line_epoch("2026-12-11T10:04:00Z").unwrap();
        // Bash default anchor: now-300s.
        assert_eq!(argo_capture_fresh_since(1_000), 700);
        let dir = std::env::temp_dir().join(format!("abox-argo-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("argo-vmess.log");
        // Binary junk in the log (Bash grep -a) must not break capture.
        let mut bytes = b"\xff\xfe junk\n".to_vec();
        bytes.extend_from_slice(
            b"2026-12-11T10:00:00Z INF https://old-one.trycloudflare.com\n\
              2026-12-11T10:06:00Z INF https://new-one-42.trycloudflare.com\n",
        );
        std::fs::write(&log, &bytes).unwrap();
        assert_eq!(
            capture_trycloudflare_domain_from_log_file(&log, anchor)
                .unwrap()
                .as_deref(),
            Some("new-one-42.trycloudflare.com")
        );
        // Missing file: single read errors; polling tolerates it
        // (the unit may not have created the log yet, Bash polls on).
        let missing = dir.join("nope.log");
        assert!(capture_trycloudflare_domain_from_log_file(&missing, anchor).is_err());
        assert_eq!(
            poll_capture_trycloudflare_domain_from_log_file(&missing, anchor, 3, Duration::ZERO)
                .unwrap(),
            None
        );
        // Poll: succeeds on the attempt the banner appears, and
        // stops at the try bound without extra reads.
        let mut calls = 0;
        let got = poll_capture_trycloudflare_domain(45, Duration::ZERO, || {
            calls += 1;
            Ok(if calls >= 3 {
                Some("new-one-42.trycloudflare.com".to_string())
            } else {
                None
            })
        })
        .unwrap();
        assert_eq!(got.as_deref(), Some("new-one-42.trycloudflare.com"));
        assert_eq!(calls, 3);
        let mut calls = 0;
        let got = poll_capture_trycloudflare_domain(4, Duration::ZERO, || {
            calls += 1;
            Ok(None)
        })
        .unwrap();
        assert_eq!(got, None);
        assert_eq!(calls, 4);
        // File poll picks up a banner appended between attempts.
        let log2 = dir.join("argo-vless.log");
        std::fs::write(&log2, "2026-12-11T10:00:00Z INF starting\n").unwrap();
        let mut calls = 0;
        let got = poll_capture_trycloudflare_domain(5, Duration::ZERO, || {
            calls += 1;
            if calls == 2 {
                // Arena-A: really append (was fs::write truncate,
                // which never exercised append growth).
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&log2)
                    .unwrap();
                f.write_all(b"2026-12-11T10:07:00Z INF https://bold-lake-5678.trycloudflare.com\n")
                    .unwrap();
            }
            capture_trycloudflare_domain_from_log_file(&log2, anchor)
        })
        .unwrap();
        assert_eq!(got.as_deref(), Some("bold-lake-5678.trycloudflare.com"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_readiness_states() {
        let anchor = log_line_epoch("2026-12-11T10:00:00Z").unwrap();
        let ready = "2026-12-11T10:01:00Z INF Registered tunnel connection connIndex=0\n";
        assert_eq!(tunnel_readiness(ready, anchor), TunnelReadiness::Ready);
        let auth = "2026-12-11T10:01:00Z ERR Failed to authenticate tunnel\n";
        assert_eq!(tunnel_readiness(auth, anchor), TunnelReadiness::AuthFailed);
        let stale = "2026-12-11T09:00:00Z INF Registered tunnel connection\n";
        assert_eq!(tunnel_readiness(stale, anchor), TunnelReadiness::Pending);
        assert_eq!(tunnel_readiness("", anchor), TunnelReadiness::Pending);
    }

    // --- XHTTP-CDN ---

    fn cdn_cfg() -> XhttpCdnConfig {
        XhttpCdnConfig::new("cdn.example.invalid", UUID4)
    }

    #[test]
    fn xhttp_defaults_and_validate() {
        let c = cdn_cfg();
        assert_eq!(c.port, 2083);
        assert_eq!(c.path, "/xhttp-cdn");
        assert_eq!(c.alpn, "h2");
        assert!(c.validate().is_ok());
        let mut bad = cdn_cfg();
        bad.port = 80;
        assert!(bad.validate().is_err()); // reserved
        let mut bad = cdn_cfg();
        bad.path = "xhttp-cdn".into();
        assert!(bad.validate().is_err());
        let mut bad = cdn_cfg();
        bad.path = "/a b".into();
        assert!(bad.validate().is_err());
        let mut bad = cdn_cfg();
        bad.alpn = "h3".into();
        assert!(bad.validate().is_err());
        let mut ok = cdn_cfg();
        ok.alpn = "http/1.1".into();
        ok.path = "/a/b-c_d.e".into();
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn cf_ssl_mode_only_full_strict() {
        assert_eq!(
            CfSslMode::parse("Full (strict)").unwrap(),
            CfSslMode::FullStrict
        );
        assert!(CfSslMode::parse("Flexible").is_err());
        assert!(CfSslMode::parse("Full").is_err());
        assert!(CfSslMode::parse("Off").is_err());
    }

    #[test]
    fn xhttp_inbound_json_packet_up() {
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n";
        let j = render_xhttp_cdn_inbound_json(&cdn_cfg(), cert, key).unwrap();
        assert!(j.contains("\"tag\":\"xhttp-cdn\""));
        assert!(j.contains("\"port\":2083"));
        assert!(j.contains("\"network\":\"xhttp\",\"security\":\"tls\""));
        assert!(j.contains("\"xhttpSettings\":{\"mode\":\"packet-up\",\"path\":\"/xhttp-cdn\"}"));
        assert!(j.contains("\"alpn\":[\"h2\"]"));
        assert!(j.contains("\"email\":\"xhttp-cdn/main\""));
        assert!(j.contains("BEGIN CERTIFICATE"));
        assert!(render_xhttp_cdn_inbound_json(&cdn_cfg(), "nope", key).is_err());
        assert!(render_xhttp_cdn_inbound_json(&cdn_cfg(), cert, "nope").is_err());
    }

    #[test]
    fn xhttp_state_round_trip_and_client_link() {
        let c = cdn_cfg();
        let text = c.render_state().unwrap();
        assert_eq!(XhttpCdnConfig::parse_state(&text).unwrap(), c);
        assert!(XhttpCdnConfig::parse_state(
            "DOMAIN=cdn.example.invalid\nPORT=02083\nPATH=/xhttp-cdn\nUUID=123e4567-e89b-42d3-a456-426614174000\nENABLED=1\n"
        )
        .is_err()); // non-canonical port
        let link = c.client_link().unwrap();
        assert!(link.starts_with(&format!("vless://{UUID4}@cdn.example.invalid:443?")));
        assert!(link.contains("type=xhttp"));
        assert!(link.contains("mode=packet-up"));
        assert!(link.contains("path=%2Fxhttp-cdn"));
    }

    #[test]
    fn cert_host_coverage_rules() {
        let san = vec!["*.example.invalid".to_string()];
        assert!(cert_host_covered("cdn.example.invalid", &san, "", true));
        assert!(!cert_host_covered("a.b.example.invalid", &san, "", true));
        assert!(!cert_host_covered("example.invalid", &san, "", true));
        // CN fallback only when SAN extension established absent.
        assert!(cert_host_covered(
            "cdn.example.invalid",
            &[],
            "cdn.example.invalid",
            false
        ));
        assert!(!cert_host_covered(
            "cdn.example.invalid",
            &[],
            "cdn.example.invalid",
            true
        ));
        // SAN present: CN cannot rescue a mismatch.
        let san = vec!["other.example.invalid".to_string()];
        assert!(!cert_host_covered(
            "cdn.example.invalid",
            &san,
            "cdn.example.invalid",
            true
        ));
    }

    fn good_facts() -> CdnCertFacts {
        CdnCertFacts {
            domain: "cdn.example.invalid".into(),
            san_dns: vec!["cdn.example.invalid".into()],
            cn: "cdn.example.invalid".into(),
            san_present: true,
            outside_san_dns: vec![],
            not_before_epoch: 100,
            not_after_epoch: 200,
            now_epoch: 150,
            ssl_server_yes: true,
            is_ca: false,
            issuer: "CN=Origin CA".into(),
            subject: "CN=cdn.example.invalid".into(),
            signature_self_signed: Some(false),
            cert_pubkey_sha256: "a".repeat(64),
            key_pubkey_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn cert_facts_validation() {
        assert!(validate_cdn_cert_facts(&good_facts()).is_ok());
        let mut f = good_facts();
        f.now_epoch = 201;
        assert!(validate_cdn_cert_facts(&f).is_err()); // expired
        let mut f = good_facts();
        f.now_epoch = 99;
        assert!(validate_cdn_cert_facts(&f).is_err()); // not yet valid
        let mut f = good_facts();
        f.is_ca = true;
        assert!(validate_cdn_cert_facts(&f).is_err());
        let mut f = good_facts();
        f.issuer = f.subject.clone();
        assert!(validate_cdn_cert_facts(&f).is_err()); // self-signed DN
        let mut f = good_facts();
        f.signature_self_signed = Some(true);
        assert!(validate_cdn_cert_facts(&f).is_err()); // fake-issuer self-signed
        let mut f = good_facts();
        f.signature_self_signed = None;
        assert!(validate_cdn_cert_facts(&f).is_err()); // unverifiable signature
        let mut f = good_facts();
        f.outside_san_dns = vec!["evil.example.invalid".into()];
        assert!(validate_cdn_cert_facts(&f).is_err()); // OUTSAN
        let mut f = good_facts();
        f.key_pubkey_sha256 = "b".repeat(64);
        assert!(validate_cdn_cert_facts(&f).is_err()); // key mismatch
        let mut f = good_facts();
        f.cert_pubkey_sha256 = String::new();
        f.key_pubkey_sha256 = String::new();
        assert!(validate_cdn_cert_facts(&f).is_err()); // empty-hash trap
    }

    #[test]
    fn cert_coverage_from_extracted_facts() {
        // Shape cert::cert_name_facts returns; coverage + OUTSAN
        // judged without the rest of CdnCertFacts.
        let san = vec!["*.example.invalid".to_string()];
        assert!(validate_cdn_cert_coverage("cdn.example.invalid", &san, "", true, &[]).is_ok());
        // OUTSAN token not in the SAN list rejects even when covered.
        assert!(validate_cdn_cert_coverage(
            "cdn.example.invalid",
            &san,
            "",
            true,
            &["evil.example.invalid".to_string()]
        )
        .is_err());
        // IP-only SAN (present, DNS-empty) blocks the CN fallback;
        // established SAN absence allows it.
        assert!(validate_cdn_cert_coverage(
            "cdn.example.invalid",
            &[],
            "cdn.example.invalid",
            true,
            &[]
        )
        .is_err());
        assert!(validate_cdn_cert_coverage(
            "cdn.example.invalid",
            &[],
            "cdn.example.invalid",
            false,
            &[]
        )
        .is_ok());
    }

    // --- WARP / routing ---

    fn wgcf_text() -> String {
        format!(
            "[Interface]\nPrivateKey = {WG_KEY}\nAddress = 172.16.0.2/32\nAddress = 2606:4700:110:8a36:df92:102a:9602:fa18/128\nDNS = 1.1.1.1\nMTU = 1280\n[Peer]\nPublicKey = {WG_KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408\n"
        )
    }

    #[test]
    fn wgcf_parse_split_address_lines() {
        let p = parse_wgcf_profile(&wgcf_text()).unwrap();
        assert_eq!(p.address_v4, "172.16.0.2/32");
        assert!(p.address_v6.is_some());
        assert_eq!(p.endpoint_host, "engage.cloudflareclient.com");
        assert_eq!(p.endpoint_port, 2408);
    }

    #[test]
    fn wgcf_parse_one_line_addresses_and_v6_endpoint() {
        let text = format!(
            "[Interface]\nPrivateKey = {WG_KEY}\nAddress = 172.16.0.2/32, 2606:4700::2/128\n[Peer]\nPublicKey = {WG_KEY}\nEndpoint = [2606:4700:d0::a29f:c001]:2408\n"
        );
        let p = parse_wgcf_profile(&text).unwrap();
        assert_eq!(p.endpoint_host, "2606:4700:d0::a29f:c001");
        assert_eq!(p.endpoint, "[2606:4700:d0::a29f:c001]:2408");
        let s = p.render_singbox_endpoint_json();
        assert!(s.contains("\"address\":\"2606:4700:d0::a29f:c001\""));
        let x = p.render_xray_outbound_json();
        assert!(x.contains("\"endpoint\":\"[2606:4700:d0::a29f:c001]:2408\""));
    }

    #[test]
    fn wgcf_parse_rejects_bad_profiles_without_leaking_key() {
        assert!(parse_wgcf_profile("[Interface]\nAddress = 172.16.0.2/32\n").is_err());
        let bad_addr = wgcf_text().replace("172.16.0.2/32", "999.16.0.2/32");
        assert!(parse_wgcf_profile(&bad_addr).is_err());
        // Arena-A: WG_KEY stays in the input (valid private key)
        // while the peer key is bad, so the no-leak assert can
        // actually fail (previously replace removed WG_KEY first).
        let bad_key = format!(
            "[Interface]\nPrivateKey = {WG_KEY}\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = short\nEndpoint = engage.cloudflareclient.com:2408\n"
        );
        let e = parse_wgcf_profile(&bad_key).unwrap_err();
        assert!(!e.contains(WG_KEY), "{e}");
    }

    #[test]
    fn warp_outbound_json_shape() {
        let p = parse_wgcf_profile(&wgcf_text()).unwrap();
        let x = p.render_xray_outbound_json();
        assert!(x.contains("\"protocol\":\"wireguard\",\"tag\":\"warp-out\""));
        assert!(x.contains("\"mtu\":1280"));
        assert!(x.contains("\"keepAlive\":25"));
        let s = p.render_singbox_endpoint_json();
        assert!(s.contains("\"type\":\"wireguard\",\"tag\":\"warp-out\""));
        assert!(s.contains("\"persistent_keepalive_interval\":25"));
        assert!(s.contains("\"allowed_ips\":[\"0.0.0.0/0\",\"::/0\"]"));
    }

    #[test]
    fn match_csv_validation() {
        assert!(parse_match_csv("geosite:openai,full:api.example.com,10.0.0.0/8").is_ok());
        assert!(parse_match_csv("https://bad.example/path").is_err());
        assert!(parse_match_csv(",,").is_err());
        assert!(parse_match_csv("all,geosite:cn").is_err());
        assert!(parse_match_csv("geosite:CN").is_err()); // lowercase only
                                                         // Arena-A: each grammar asserted separately (the old ||
                                                         // passed if either worked).
        assert!(parse_match_csv("geoip:cn").is_ok());
        assert!(parse_match_csv("geosite:cn@ads").is_ok());
        assert!(parse_match_csv("geoip:cn@!cn").is_err());
        assert!(parse_match_csv("keyword:tracker").is_ok());
        assert!(parse_match_csv("2001:db8::/32").is_ok());
        assert!(parse_match_csv("10.0.0.0/33").is_err());
        assert!(parse_match_csv("EXAMPLE.com").is_err()); // routing domains lowercase
        assert!(parse_match_csv("example.com").is_ok());
    }

    #[test]
    fn routing_rule_mixed_tokens() {
        let r = build_routing_rule(
            "geosite:netflix,full:api.example.com,keyword:tracker,example.org,geoip:us,10.0.0.0/8",
            "warp-out",
            "custom",
            7,
            0,
        )
        .unwrap();
        assert_eq!(r.id, "r7");
        assert!(r.xray_rule_json.contains(
            "\"domain\":[\"geosite:netflix\",\"full:api.example.com\",\"keyword:tracker\",\"domain:example.org\"]"
        ));
        assert!(r
            .xray_rule_json
            .contains("\"ip\":[\"geoip:us\",\"10.0.0.0/8\"]"));
        // sing-box must encode the same grouping as Xray:
        // (domain tokens OR) AND (ip tokens OR), via logical
        // rules -- a flat rule would OR domain with ip_cidr and
        // treat rule_set as a separate condition.
        assert_eq!(
            r.singbox_rule_json,
            "{\"outbound\":\"warp-out\",\"type\":\"logical\",\"mode\":\"and\",\"rules\":[{\"type\":\"logical\",\"mode\":\"or\",\"rules\":[{\"rule_set\":[\"geosite-netflix\"]},{\"domain_suffix\":[\"example.org\"]},{\"domain\":[\"api.example.com\"]},{\"domain_keyword\":[\"tracker\"]}]},{\"type\":\"logical\",\"mode\":\"or\",\"rules\":[{\"rule_set\":[\"geoip-us\"]},{\"ip_cidr\":[\"10.0.0.0/8\"]}]}]}"
        );
        let state = r.render_state_json();
        assert!(state.contains("\"owner\":\"custom\""));
        assert!(state.contains("\"type\":\"geosite\",\"value\":\"netflix\""));
        // geosite+geoip: Xray domain AND ip, so sing-box logical and.
        let r = build_routing_rule("geosite:ads,geoip:cn", "block", "custom", 8, 0).unwrap();
        assert_eq!(
            r.singbox_rule_json,
            "{\"action\":\"reject\",\"type\":\"logical\",\"mode\":\"and\",\"rules\":[{\"rule_set\":[\"geosite-ads\"]},{\"rule_set\":[\"geoip-cn\"]}]}"
        );
        // Domain-side kinds only: OR, matching Xray's domain array.
        let r = build_routing_rule("full:api.example.com,example.org", "direct", "custom", 9, 0)
            .unwrap();
        assert!(r.singbox_rule_json.contains("\"mode\":\"or\""));
        assert!(!r.singbox_rule_json.contains("\"mode\":\"and\""));
        // IP-side kinds only: OR, matching Xray's ip array.
        let r = build_routing_rule("geoip:us,10.0.0.0/8", "direct", "custom", 10, 0).unwrap();
        assert!(r.singbox_rule_json.contains("\"mode\":\"or\""));
        assert!(!r.singbox_rule_json.contains("\"mode\":\"and\""));
        // Single-kind rules (every preset) keep the flat shape.
        let r = build_routing_rule(
            "geosite:netflix,geosite:youtube",
            "warp-out",
            "preset:warp",
            11,
            0,
        )
        .unwrap();
        assert_eq!(
            r.singbox_rule_json,
            "{\"outbound\":\"warp-out\",\"rule_set\":[\"geosite-netflix\",\"geosite-youtube\"]}"
        );
    }

    #[test]
    fn routing_rule_all_and_block() {
        let r = build_routing_rule("all", "warp-out", "preset:warp", 1, 0).unwrap();
        assert_eq!(
            r.xray_rule_json,
            "{\"type\":\"field\",\"network\":\"tcp,udp\",\"outboundTag\":\"warp-out\"}"
        );
        assert_eq!(
            r.singbox_rule_json,
            "{\"outbound\":\"warp-out\",\"network\":[\"tcp\",\"udp\"]}"
        );
        let r = build_routing_rule("geosite:ads", "block", "custom", 2, 1).unwrap();
        assert!(r.singbox_rule_json.starts_with("{\"action\":\"reject\""));
        assert!(r.xray_rule_json.contains("\"outboundTag\":\"block\""));
        assert!(build_routing_rule("geosite:ads", "bad tag!", "custom", 2, 1).is_err());
    }

    #[test]
    fn warp_and_split_presets() {
        let s = warp_preset("streaming", false).unwrap();
        assert_eq!(s.len(), 1);
        assert!(s[0].0.contains("geosite:netflix"));
        assert_eq!(s[0].1, "warp-out");
        let cn = warp_preset("cn-direct", false).unwrap();
        assert_eq!(cn.len(), 2);
        assert_eq!(cn[1], ("geosite:cn".to_string(), "direct".to_string()));
        assert!(warp_preset("cn-direct", true).is_err());
        assert_eq!(warp_preset("global", false).unwrap()[0].0, "all");
        assert!(warp_preset("nope", false).is_err());
        // Every preset csv must itself pass match validation.
        for name in ["streaming", "cn-direct", "global"] {
            for (csv, out) in warp_preset(name, false).unwrap() {
                assert!(build_routing_rule(&csv, &out, "preset:warp", 1, 0).is_ok());
            }
        }
        for name in ["streaming", "social", "ai"] {
            let (csv, out) = split_preset(name, "socks-land1").unwrap();
            assert!(build_routing_rule(&csv, &out, &format!("preset:split:{name}"), 1, 0).is_ok());
        }
        assert!(split_preset("nope", "socks-land1").is_err());
    }

    #[test]
    fn shared_validators() {
        assert!(valid_domain("cdn.example.invalid"));
        assert!(valid_domain("xn--nxasmq6b.example"));
        assert!(!valid_domain("-bad.example.com"));
        assert!(!valid_domain("localhost"));
        assert!(!valid_domain("a.b"));
        assert!(valid_uuid(UUID4) && valid_uuid_v4(UUID4));
        assert_eq!(parse_port("0443"), Some(443));
        assert!(!valid_canonical_port("0443"));
        assert!(valid_canonical_port("443"));
        assert!(is_reserved_port(10085) && !is_reserved_port(2083));
    }

    #[test]
    fn n30_full_type_name_unified() {
        let toks = parse_match_csv("full:exact.example.org").unwrap();
        assert_eq!(toks[0].type_name(), "domain");
        let rule = build_routing_rule("full:exact.example.org", "direct", "custom", 1, 0).unwrap();
        let state = rule.render_state_json();
        assert!(state.contains(r#""type":"domain""#), "{state}");
        assert!(!state.contains("domain_full"), "{state}");
    }

    #[test]
    fn n30_freshness_rejects_impossible_dates_and_offsets() {
        // Impossible calendar dates must not roll over into a
        // future epoch that passes the fresh-since filter.
        assert_eq!(log_line_epoch("2026-02-31T10:00:00Z x"), None);
        assert_eq!(log_line_epoch("2026-02-29T10:00:00Z x"), None); // not leap
        assert!(log_line_epoch("2028-02-29T10:00:00Z x").is_some()); // leap
        assert_eq!(log_line_epoch("2026-04-31T10:00:00Z x"), None);
        assert_eq!(log_line_epoch("2026-12-11T23:59:60Z x"), None);
        assert_eq!(log_line_epoch("2026-12-11T10:00:00+23:59 x"), None);
        assert_eq!(log_line_epoch("2026-12-11T10:00:00+14:01 x"), None);
        assert!(log_line_epoch("2026-12-11T10:00:00+14:00 x").is_some());
        // A banner on an impossible date never captures, even
        // though its rolled-over epoch would be "fresh".
        let anchor = log_line_epoch("2026-02-01T00:00:00Z").unwrap();
        let log = "2026-02-31T10:00:00Z INF https://stale-one.trycloudflare.com\n";
        assert_eq!(capture_trycloudflare_domain(log, anchor), None);
    }

    #[test]
    fn n30_readiness_latest_fresh_event_wins() {
        let anchor = log_line_epoch("2026-12-11T10:00:00Z").unwrap();
        // Registered, then a fresh auth failure: not Ready.
        let log = "2026-12-11T10:01:00Z INF Registered tunnel connection\n\
                   2026-12-11T10:02:00Z ERR Failed to authenticate tunnel\n";
        assert_eq!(tunnel_readiness(log, anchor), TunnelReadiness::AuthFailed);
        // Auth failure, then registered: Ready.
        let log = "2026-12-11T10:01:00Z ERR Failed to authenticate tunnel\n\
                   2026-12-11T10:02:00Z INF Registered tunnel connection\n";
        assert_eq!(tunnel_readiness(log, anchor), TunnelReadiness::Ready);
        // A stale auth failure after a fresh registration (log
        // clock/order junk) does not override: stale never decides.
        let log = "2026-12-11T10:01:00Z INF Registered tunnel connection\n\
                   2026-12-11T09:00:00Z ERR Failed to authenticate tunnel\n";
        assert_eq!(tunnel_readiness(log, anchor), TunnelReadiness::Ready);
    }
}

#[cfg(test)]
mod leg_d_tests {
    use super::*;

    #[test]
    fn leg_d_capture_non_ascii_log_no_panic() {
        let anchor = log_line_epoch("2026-12-11T10:04:00Z").unwrap();
        let log = "2026-12-11T10:06:00Z INF https://\u{e9}junk https://\u{fffd} https://new-one-42.trycloudflare.com\n";
        assert_eq!(
            capture_trycloudflare_domain(log, anchor).as_deref(),
            Some("new-one-42.trycloudflare.com")
        );
        // Only non-ASCII after https:// : no capture, no panic.
        let log2 = "2026-12-11T10:06:00Z INF https://\u{4e2d}\u{6587}.trycloudflare.com\n";
        assert_eq!(capture_trycloudflare_domain(log2, anchor), None);
    }
}

#[cfg(test)]
mod leg_d_fuzz_tests {
    use super::*;

    #[test]
    fn leg_d_capture_fuzz_no_panic() {
        let mut x: u64 = 0x1234_5678_9abc_def0;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..1000 {
            let len = (next() % 256) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let mut log = String::from_utf8_lossy(&bytes).into_owned();
            log.push_str(" https://");
            log.push_str(&String::from_utf8_lossy(&bytes));
            let _ = capture_trycloudflare_domain(&log, 0);
        }
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn n53_openrc_token_in_start_pre_and_cert_case() {
        let cfg = ArgoConfig {
            mode: ArgoMode::Fixed,
            uuid: "123e4567-e89b-42d3-a456-426614174000".into(),
            vmess_port: 28080,
            vless_port: 28081,
            vmess_domain: None,
            vless_domain: None,
            fixed_domain: Some("argo.example.invalid".into()),
            protocol: CfProtocol::Quic,
        };
        let unit = render_argo_openrc_unit("argo", &cfg).unwrap();
        assert!(unit.contains("start_pre()"), "{unit}");
        assert!(unit.contains("umask=077"), "{unit}");
        // No top-level export: the token line lives in start_pre.
        let pre = unit.find("start_pre()").unwrap();
        let exp = unit.find("export TUNNEL_TOKEN").unwrap();
        assert!(exp > pre, "{unit}");
        // Arena-A: scope, not just order: no export before
        // start_pre, and the export sits inside its brace block
        // (before depend()).
        assert!(!unit[..pre].contains("export TUNNEL_TOKEN"), "{unit}");
        let close = unit[pre..].find("\n}\n").map(|i| pre + i).unwrap();
        assert!(exp < close, "{unit}");
        assert_eq!(unit.matches("export TUNNEL_TOKEN").count(), 1, "{unit}");
        assert!(unit.contains("[ -n \"$TUNNEL_TOKEN\" ]"), "{unit}");
        assert!(cert_host_covered(
            "example.com",
            &["Example.COM".into()],
            "",
            true
        ));
        assert!(cert_host_covered("example.com", &[], "EXAMPLE.com", false));
        assert!(!cert_host_covered(
            "example.com",
            &["*.com".into()],
            "",
            true
        ));
        assert!(cert_host_covered(
            "www.example.com",
            &["*.Example.COM".into()],
            "",
            true
        ));
        // trycloudflare tail boundary
        let log = "2026-12-16T00:00:00Z https://foo.trycloudflare.com.evil.com\n";
        assert_eq!(capture_trycloudflare_domain(log, 0), None);
        let log2 = "2026-12-16T00:00:00Z https://foo.trycloudflare.com/path\n";
        assert_eq!(
            capture_trycloudflare_domain(log2, 0).as_deref(),
            Some("foo.trycloudflare.com")
        );
    }
    #[test]
    fn h18_key_pem_paired_and_fresh_saturating() {
        assert_eq!(argo_capture_fresh_since(i64::MIN + 100), i64::MIN);
        let cfg = XhttpCdnConfig::new("example.com", "123e4567-e89b-42d3-a456-426614174000");
        let cert = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n";
        assert!(render_xhttp_cdn_inbound_json(&cfg, cert, "junk PRIVATE KEY----- junk").is_err());
        assert!(render_xhttp_cdn_inbound_json(
            &cfg,
            cert,
            "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n"
        )
        .is_ok());
    }

    #[test]
    fn ds17_capture_boundary_rejects_userinfo_and_host_chars() {
        for bad in [
            "2026-12-16T00:00:00Z https://foo.trycloudflare.com@evil.example\n",
            "2026-12-16T00:00:00Z https://foo.trycloudflare.com%2eevil.example\n",
            "2026-12-16T00:00:00Z https://foo.trycloudflare.com_evil\n",
            "2026-12-16T00:00:00Z https://foo.trycloudflare.com\u{00e9}vil\n",
        ] {
            assert_eq!(capture_trycloudflare_domain(bad, 0), None, "{bad:?}");
        }
        for good in [
            "2026-12-16T00:00:00Z https://foo.trycloudflare.com\n",
            "2026-12-16T00:00:00Z | https://foo.trycloudflare.com |\n",
            "2026-12-16T00:00:00Z \"https://foo.trycloudflare.com\"\n",
            "2026-12-16T00:00:00Z https://foo.trycloudflare.com:443/x\n",
            "2026-12-16T00:00:00Z https://foo.trycloudflare.com?x=1\n",
            "2026-12-16T00:00:00Z https://foo.trycloudflare.com#x\n",
            "2026-12-16T00:00:00Z (https://foo.trycloudflare.com)\n",
        ] {
            assert_eq!(
                capture_trycloudflare_domain(good, 0).as_deref(),
                Some("foo.trycloudflare.com"),
                "{good:?}"
            );
        }
    }

    #[test]
    fn ds17_outsan_case_insensitive() {
        let san = vec!["example.com".to_string()];
        assert!(validate_cdn_cert_coverage(
            "example.com",
            &san,
            "",
            true,
            &[" Example.COM ".to_string()]
        )
        .is_ok());
        assert!(validate_cdn_cert_coverage(
            "example.com",
            &san,
            "",
            true,
            &["evil.example.com".to_string()]
        )
        .is_err());
    }

    #[test]
    fn ds17_log_epoch_negative_offset_bound() {
        assert!(log_line_epoch("2026-12-16T00:00:00-12:00 x").is_some());
        assert_eq!(log_line_epoch("2026-12-16T00:00:00-12:01 x"), None);
        assert_eq!(log_line_epoch("2026-12-16T00:00:00-13:00 x"), None);
        assert_eq!(log_line_epoch("2026-12-16T00:00:00-14:00 x"), None);
        assert!(log_line_epoch("2026-12-16T00:00:00+14:00 x").is_some());
        assert_eq!(log_line_epoch("2026-12-16T00:00:00+14:01 x"), None);
    }

    #[test]
    fn ds17_trycloudflare_label_shape() {
        assert!(valid_trycloudflare_domain("foo-bar1.trycloudflare.com"));
        assert!(!valid_trycloudflare_domain("-foo.trycloudflare.com"));
        assert!(!valid_trycloudflare_domain("foo-.trycloudflare.com"));
        assert!(!valid_trycloudflare_domain("-.trycloudflare.com"));
        assert!(!valid_trycloudflare_domain(&format!(
            "{}.trycloudflare.com",
            "a".repeat(64)
        )));
        assert!(valid_trycloudflare_domain(&format!(
            "{}.trycloudflare.com",
            "a".repeat(63)
        )));
        // Multi-label subdomains are not a single allocation label.
        assert!(!valid_trycloudflare_domain("a.b.trycloudflare.com"));
    }

    #[test]
    fn ds17_truncate_log_tail_basic_and_symlink() {
        let dir = std::env::temp_dir().join(format!("abox-ds17-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("a.log");
        std::fs::write(&log, b"0123456789ABCDEF").unwrap();
        assert_eq!(truncate_log_to_tail(&log, 4).unwrap(), Some(4));
        assert_eq!(std::fs::read(&log).unwrap(), b"CDEF");
        let target = dir.join("target.log");
        std::fs::write(&target, b"0123456789ABCDEF").unwrap();
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(truncate_log_to_tail(&link, 4).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"0123456789ABCDEF");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod arena_a_tests {
    use super::*;
    const U4: &str = "123e4567-e89b-42d3-a456-426614174000";
    const U1: &str = "123e4567-e89b-12d3-a456-426614174000";
    #[test]
    fn arena_a_fixed_mode_rejects_temp_domains() {
        let cfg = ArgoConfig {
            mode: ArgoMode::Fixed,
            uuid: U4.into(),
            vmess_port: 28080,
            vless_port: 28081,
            vmess_domain: Some("calm-river-1234.trycloudflare.com".into()),
            vless_domain: None,
            fixed_domain: Some("argo.example.invalid".into()),
            protocol: CfProtocol::Quic,
        };
        assert!(cfg.validate().is_err());
        assert!(cfg.render_state().is_err());
    }
    #[test]
    fn arena_a_links_require_uuid_v4() {
        assert!(build_argo_links("a.example.invalid", "b.example.invalid", U1).is_err());
        assert!(build_argo_links("a.example.invalid", "b.example.invalid", U4).is_ok());
    }
    #[test]
    fn arena_a_timestamp_trailing_junk_rejected() {
        assert_eq!(log_line_epoch("1970-01-01T00:00:00Zjunk"), None);
        assert_eq!(log_line_epoch("1970-01-01T00:00:00+00:00junk"), None);
        assert_eq!(log_line_epoch("1970-01-01T00:00:00Z INF"), Some(0));
        assert_eq!(log_line_epoch("1970-01-01T00:00:00.5Z"), Some(0));
    }
    #[test]
    fn arena_a_xhttp_state_round_trip_alpn_listen() {
        let mut c = XhttpCdnConfig::new("cdn.example.invalid", U4);
        c.alpn = "http/1.1".into();
        c.listen = "127.0.0.1".into();
        let text = c.render_state().unwrap();
        assert_eq!(XhttpCdnConfig::parse_state(&text).unwrap(), c);
        // Legacy state without the new keys still parses with defaults.
        let legacy = format!(
            "DOMAIN=cdn.example.invalid\nPORT=2083\nPATH=/xhttp-cdn\nUUID={U4}\nENABLED=1\n"
        );
        let p = XhttpCdnConfig::parse_state(&legacy).unwrap();
        assert_eq!(p.alpn, "h2");
        assert_eq!(p.listen, "0.0.0.0");
    }
    #[test]
    fn arena_a_pubkey_digest_uppercase_hex() {
        let mut f = CdnCertFacts {
            domain: "cdn.example.invalid".into(),
            san_dns: vec!["cdn.example.invalid".into()],
            cn: "cdn.example.invalid".into(),
            san_present: true,
            outside_san_dns: vec![],
            not_before_epoch: 100,
            not_after_epoch: 200,
            now_epoch: 150,
            ssl_server_yes: true,
            is_ca: false,
            issuer: "CN=Origin CA".into(),
            subject: "CN=cdn.example.invalid".into(),
            signature_self_signed: Some(false),
            cert_pubkey_sha256: "AB".repeat(32),
            key_pubkey_sha256: "ab".repeat(32),
        };
        assert!(validate_cdn_cert_facts(&f).is_ok());
        f.key_pubkey_sha256 = "cd".repeat(32);
        assert!(validate_cdn_cert_facts(&f).is_err());
    }
    #[test]
    fn arena_a_wgcf_trailing_comments_and_endpoint_brackets() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let text = format!(
            "[Interface]\nPrivateKey = {key} # mine\nAddress = 172.16.0.2/32 # v4\nAddress = 2606:4700::2/128 ; v6\n[Peer]\nPublicKey = {key} ; peer\nEndpoint = engage.cloudflareclient.com:2408 # ep\n"
        );
        let p = parse_wgcf_profile(&text).unwrap();
        assert_eq!(p.address_v4, "172.16.0.2/32");
        assert_eq!(p.address_v6.as_deref(), Some("2606:4700::2/128"));
        assert_eq!(p.endpoint, "engage.cloudflareclient.com:2408");
        // Unbracketed IPv6 and bracketed non-IPv6 endpoints refused.
        let bad1 = text.replace("engage.cloudflareclient.com:2408", "2606:4700::1:2408");
        assert!(
            parse_wgcf_profile(&bad1).is_err(),
            "unbracketed v6 accepted"
        );
        let bad2 = text.replace(
            "engage.cloudflareclient.com:2408",
            "[engage.cloudflareclient.com]:2408",
        );
        assert!(
            parse_wgcf_profile(&bad2).is_err(),
            "bracketed domain accepted"
        );
    }
    #[test]
    fn arena_a_domains_field_plain_and_full_only() {
        let r = build_routing_rule(
            "geosite:netflix,full:api.example.com,keyword:tracker,example.org,geoip:us,10.0.0.0/8",
            "warp-out",
            "custom",
            7,
            0,
        )
        .unwrap();
        let state = r.render_state_json();
        assert!(
            state.contains(r#""domains":["api.example.com","example.org"]"#),
            "{state}"
        );
    }
}

#[cfg(test)]
mod sweep_v210_b_argo {
    use super::*;
    #[test]
    fn path_and_wg_key_edges() {
        assert!(valid_xhttp_path("/abc/def-1"));
        assert!(!valid_xhttp_path("/../etc"));
        assert!(!valid_xhttp_path("/./x"));
        assert!(valid_wg_key(&format!("{}=", "A".repeat(43))));
        assert!(!valid_wg_key(&format!("{}B=", "A".repeat(42))));
    }
}
