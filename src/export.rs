//! v232 unified client export layer.
//!
//! One canonical node model collected from the live truth
//! (registries + live inbound tags + .env/secrets + argo /
//! xhttp-cdn state + certificate fingerprints), rendered to
//! every client format with an explicit per-node outcome:
//! Exact, Lossy (rendered with named omissions) or Skipped
//! (omission recorded, never a silently broken node).
//!
//! Fail-closed rules: a present-but-corrupt core config or
//! registry aborts the whole export; a node that cannot be
//! rendered faithfully for a format is omitted for that
//! format with a machine-readable reason. The manifest never
//! carries credentials (asserted against every loaded secret
//! before anything is written). No online subscription is
//! served by this version; exports are local files only.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::core;
use crate::ops::yaml_quote;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    #[default]
    Vless,
    VlessXhttp,
    VlessEnc,
    XhttpCdn,
    ArgoVless,
    ArgoVmess,
    TrojanReality,
    AnyTlsReality,
    Tuic,
    Hy2,
    Ss,
    ShadowTls,
    Snell,
    Socks,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Vless => "VLESS-Vision-Reality",
            Kind::VlessXhttp => "VLESS-XHTTP-Reality",
            Kind::VlessEnc => "VLESS-ENC",
            Kind::XhttpCdn => "XHTTP-CDN",
            Kind::ArgoVless => "VLESS-Argo",
            Kind::ArgoVmess => "VMess-Argo",
            Kind::TrojanReality => "Trojan-Reality",
            Kind::AnyTlsReality => "AnyTLS-Reality",
            Kind::Tuic => "TUIC",
            Kind::Hy2 => "Hysteria2",
            Kind::Ss => "SS-2022",
            Kind::ShadowTls => "ShadowTLS",
            Kind::Snell => "Snell-V6",
            Kind::Socks => "SOCKS5",
        }
    }
}

/// Canonical export node (intermediate representation).
#[derive(Debug, Clone, Default)]
pub struct CanonicalNode {
    pub name: String,
    pub owner: String,
    pub core: String,
    pub tag: String,
    pub kind: Kind,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub login: String,
    /// Primary secret: password / psk / ss password (iPSK:uPSK
    /// already joined for multi-user SS2022).
    pub secret: String,
    pub method: String,
    pub sni: String,
    pub public_key: String,
    pub short_id: String,
    pub flow: String,
    pub network: String,
    pub path: String,
    pub host: String,
    pub mode: String,
    pub encryption: String,
    /// Explicit TLS trust: true = self-signed (skip + pin).
    pub insecure: bool,
    pub fingerprint: String,
    pub obfs_password: String,
    /// Hy2 port-hopping range "20000-30000".
    pub ports: String,
    /// Hy2 client-perspective bandwidth caps (Mbps): up =
    /// client->server, down = server->client. 0 = unknown.
    /// Server-side sources cross: sing-box inbound / native
    /// yaml `up` is server->client, so it lands in down here.
    pub hy2_up_mbps: u32,
    pub hy2_down_mbps: u32,
    pub congestion_control: String,
    /// ShadowTLS outer password / handshake SNI.
    pub shadow_password: String,
    pub shadow_sni: String,
    /// Snell userkey (when the inbound carries one).
    pub userkey: String,
    /// Inline public certificate PEM (self-signed Hy2/TUIC);
    /// never a private key (asserted at render).
    pub cert_pem: String,
    pub cert_ed25519: bool,
}

pub type ExportNode = CanonicalNode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportOutcome {
    Exact,
    Lossy { omissions: Vec<String> },
    Skipped { reason: String },
}

#[derive(Debug, Clone)]
pub struct Omission {
    pub owner: String,
    pub node: String,
    pub format: String,
    pub reason: String,
}

pub struct Collected {
    pub nodes: Vec<CanonicalNode>,
    pub omissions: Vec<Omission>,
    /// Every loaded credential substring, for the manifest
    /// no-credential assertion. Never serialized.
    pub secrets: Vec<String>,
}

// ------------------------------------------------------------ helpers

fn host_for_link(server: &str) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]")
    } else {
        server.to_string()
    }
}

fn pct(s: &str) -> String {
    core::pct_encode(s)
}

fn read_opt(root: &Path, rel: &str) -> io::Result<Option<String>> {
    match crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(invalid(format!("{rel} unreadable: {e}"))),
    }
}

fn read_config(root: &Path, rel: &str) -> io::Result<Option<Value>> {
    match read_opt(root, rel)? {
        None => Ok(None),
        Some(t) => {
            let v = crate::jsonc::parse_jsonc(&t)
                .map_err(|e| invalid(format!("{rel} corrupt ({e}); export refused")))?;
            if !v.is_object() {
                return Err(invalid(format!(
                    "{rel} is not a JSON object; export refused"
                )));
            }
            if let Some(ib) = v.get("inbounds") {
                if !ib.is_array() {
                    return Err(invalid(format!(
                        "{rel} inbounds is not an array; export refused"
                    )));
                }
            }
            Ok(Some(v))
        }
    }
}

fn inbounds(cfg: &Option<Value>) -> Vec<Value> {
    cfg.as_ref()
        .and_then(|c| c.get("inbounds"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

fn ib_port(ib: &Value) -> Option<u16> {
    ib.get("port")
        .or_else(|| ib.get("listen_port"))
        .and_then(|v| v.as_u64())
        .filter(|n| (1..=65535).contains(n))
        .map(|n| n as u16)
}

fn s(v: Option<&Value>) -> String {
    v.and_then(|x| x.as_str()).unwrap_or_default().to_string()
}

/// Certificate facts for a self-signed leg: fingerprint pin,
/// inline public PEM, Ed25519 detection (sing-box Chrome
/// parrot refuses Ed25519 certs; export disables it there).
fn cert_facts(root: &Path, rel: &str) -> (String, String, bool) {
    if rel.is_empty()
        || rel
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return (String::new(), String::new(), false);
    }
    let path = root.join(rel);
    let fp = crate::cert::hy2_cert_pin_colon(&path).unwrap_or_default();
    let pem = crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
        .unwrap_or_default();
    // Only a public CERTIFICATE block may be inlined.
    let pem = if pem.contains("BEGIN CERTIFICATE") && !pem.contains("PRIVATE KEY") {
        pem.trim().to_string()
    } else {
        String::new()
    };
    let ed = cert_is_ed25519(&pem);
    (fp, pem, ed)
}

/// Ed25519 X.509: SPKI algorithm OID 1.3.101.112 encodes as
/// 06 03 2b 65 70 in the DER.
pub fn cert_is_ed25519(pem: &str) -> bool {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    match core::base64_decode(&body) {
        Some(der) => der.windows(5).any(|w| w == [0x06, 0x03, 0x2b, 0x65, 0x70]),
        None => false,
    }
}

fn reality_pubkey(ib: &Value, secrets: &core::Secrets) -> String {
    let priv_key = s(ib.pointer("/streamSettings/realitySettings/privateKey"))
        .if_empty_then(|| s(ib.pointer("/tls/reality/private_key")));
    if let Some(raw) = core::base64_decode(&priv_key) {
        if let Ok(seed) = <[u8; 32]>::try_from(raw.as_slice()) {
            return core::base64_encode(&crate::ed25519::x25519_public(&seed))
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_string();
        }
    }
    secrets.reality_public_key.clone()
}

trait IfEmpty {
    fn if_empty_then(self, f: impl FnOnce() -> String) -> String;
}
impl IfEmpty for String {
    fn if_empty_then(self, f: impl FnOnce() -> String) -> String {
        if self.is_empty() {
            f()
        } else {
            self
        }
    }
}

// ------------------------------------------------------------ collect

struct Ctx {
    // Per-collect invariants: one inbound's Reality public key and
    // one certificate's facts do not change between its users.
    // Computing them per node was O(users) X25519 scalar
    // multiplications and certificate reads for one answer.
    pubkey_memo: std::cell::RefCell<std::collections::HashMap<String, String>>,
    cert_memo: std::cell::RefCell<std::collections::HashMap<String, (String, String, bool)>>,
    root: PathBuf,
    server: String,
    env: crate::envfile::EnvFile,
    secrets: core::Secrets,
    xray: Vec<Value>,
    singbox: Vec<Value>,
    hy2_yaml: String,
    hop_ports: String,
}

impl Ctx {
    fn live(&self, core_name: &str, tag: &str) -> Option<Value> {
        let list = match core_name {
            "xray" => &self.xray,
            "sing-box" => &self.singbox,
            _ => return None,
        };
        list.iter()
            .find(|ib| ib.get("tag").and_then(|v| v.as_str()) == Some(tag))
            .cloned()
    }
    fn pubkey(&self, core_name: &str, tag: &str, ib: &Value) -> String {
        let key = format!("{core_name}/{tag}");
        if let Some(v) = self.pubkey_memo.borrow().get(&key) {
            return v.clone();
        }
        let v = reality_pubkey(ib, &self.secrets);
        self.pubkey_memo.borrow_mut().insert(key, v.clone());
        v
    }
    fn cert(&self, rel: &str) -> (String, String, bool) {
        if let Some(v) = self.cert_memo.borrow().get(rel) {
            return v.clone();
        }
        let v = cert_facts(&self.root, rel);
        self.cert_memo
            .borrow_mut()
            .insert(rel.to_string(), v.clone());
        v
    }
    fn env_port(&self, key: &str, default: u16) -> u16 {
        self.env
            .get(key)
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .unwrap_or(default)
    }
}

/// Build one canonical node. Err(reason) = omission reason.
#[allow(clippy::too_many_arguments)]
fn build_node(
    ctx: &Ctx,
    core_name: &str,
    tag: &str,
    protocol: &str,
    owner: &str,
    uuid: &str,
    secret: &str,
    login: &str,
    reg: Option<&Value>,
) -> Result<CanonicalNode, String> {
    let ib = ctx.live(core_name, tag);
    let proto = protocol.to_ascii_lowercase();
    let mut n = CanonicalNode {
        owner: owner.to_string(),
        core: core_name.to_string(),
        tag: tag.to_string(),
        server: ctx.server.clone(),
        uuid: uuid.to_string(),
        secret: secret.to_string(),
        login: if login.is_empty() {
            owner.to_string()
        } else {
            login.to_string()
        },
        ..Default::default()
    };
    let ibv = ib.clone().unwrap_or(Value::Null);
    let network = s(ibv.pointer("/streamSettings/network"))
        .if_empty_then(|| s(ibv.pointer("/transport/type")));
    let security = s(ibv.pointer("/streamSettings/security")).if_empty_then(|| {
        if ibv
            .pointer("/tls/reality/enabled")
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            "reality".into()
        } else if ibv.pointer("/tls/enabled").and_then(|v| v.as_bool()) == Some(true) {
            "tls".into()
        } else {
            String::new()
        }
    });
    n.sni = s(ibv.pointer("/streamSettings/realitySettings/serverNames/0"))
        .if_empty_then(|| s(ibv.pointer("/tls/server_name")))
        .if_empty_then(|| s(ibv.pointer("/tls/reality/handshake/server")))
        .if_empty_then(|| ctx.env.get("VLESS_SNI").to_string())
        .if_empty_then(|| "www.microsoft.com".into());
    n.short_id = s(ibv.pointer("/streamSettings/realitySettings/shortIds/0"))
        .if_empty_then(|| s(ibv.pointer("/tls/reality/short_id/0")))
        .if_empty_then(|| ctx.secrets.reality_short_id.clone());
    n.public_key = ctx.pubkey(core_name, tag, &ibv);
    n.flow = "xtls-rprx-vision".into();
    n.network = if network.is_empty() {
        "tcp".into()
    } else {
        network.clone()
    };
    n.path = s(ibv.pointer("/streamSettings/xhttpSettings/path"))
        .if_empty_then(|| s(ibv.pointer("/streamSettings/wsSettings/path")))
        .if_empty_then(|| s(ibv.pointer("/transport/path")));
    n.host = s(ibv.pointer("/streamSettings/xhttpSettings/host"))
        .if_empty_then(|| s(ibv.pointer("/transport/headers/Host")))
        .if_empty_then(|| n.sni.clone());
    n.mode =
        s(ibv.pointer("/streamSettings/xhttpSettings/mode")).if_empty_then(|| "stream-one".into());
    if n.mode == "auto" {
        n.mode = "stream-one".into();
    }

    // Argo WS legs: domain + main-uuid path from .argo-state.
    if matches!(tag, "vless-ws-in" | "vmess-ws-in") {
        let text = read_opt(&ctx.root, "etc/ddr/.argo-state")
            .map_err(|e| e.to_string())?
            .ok_or("argo_state_missing")?;
        let cfg =
            crate::argo_cdn::ArgoConfig::parse_state(&text, crate::argo_cdn::CfProtocol::Http2)
                .map_err(|_| "argo_state_invalid".to_string())?;
        let is_vmess = tag == "vmess-ws-in";
        let domain = match cfg.mode {
            crate::argo_cdn::ArgoMode::Temp => {
                if is_vmess {
                    cfg.vmess_domain.clone()
                } else {
                    cfg.vless_domain.clone()
                }
            }
            crate::argo_cdn::ArgoMode::Fixed => cfg.fixed_domain.clone(),
        }
        .ok_or("argo_state_no_domain")?;
        n.kind = if is_vmess {
            Kind::ArgoVmess
        } else {
            Kind::ArgoVless
        };
        n.server = domain.clone();
        n.port = 443;
        n.sni = domain.clone();
        n.host = domain;
        n.network = "ws".into();
        n.flow = String::new();
        if n.path.is_empty() {
            n.path = format!("/{}-{}", cfg.uuid, if is_vmess { "vmess" } else { "vless" });
        }
        return finish(n);
    }

    if proto.contains("vless") {
        let decryption = s(ibv.pointer("/settings/decryption"));
        if tag == "xhttp-cdn" {
            let text = read_opt(&ctx.root, "etc/ddr/xhttp-cdn/state.env")
                .map_err(|e| e.to_string())?
                .ok_or("xhttp_cdn_state_missing")?;
            let cfg = crate::argo_cdn::XhttpCdnConfig::parse_state(&text)
                .map_err(|_| "xhttp_cdn_state_invalid".to_string())?;
            if !cfg.enabled {
                return Err("xhttp_cdn_disabled".into());
            }
            n.kind = Kind::XhttpCdn;
            n.server = cfg.domain.clone();
            n.port = 443;
            n.sni = cfg.domain.clone();
            n.host = cfg.domain;
            n.path = cfg.path;
            n.mode = "packet-up".into();
            n.network = "xhttp".into();
            n.flow = String::new();
        } else if !decryption.is_empty() && decryption != "none" {
            // VLESS native encryption: descriptor from pair file.
            let pair = read_opt(&ctx.root, "etc/ddr/.vless-enc-pair")
                .map_err(|e| e.to_string())?
                .ok_or("vless_enc_pair_missing")?;
            let get = |k: &str| {
                pair.lines()
                    .find_map(|l| l.strip_prefix(k))
                    .unwrap_or_default()
                    .trim()
                    .to_string()
            };
            if get("decryption=") != decryption || get("encryption=").is_empty() {
                return Err("vless_enc_pair_mismatch".into());
            }
            n.encryption = get("encryption=");
            n.kind = Kind::VlessEnc;
            n.port = ib
                .as_ref()
                .and_then(ib_port)
                .unwrap_or(ctx.env_port("VLESS_PORT", 443));
            if n.network == "xhttp" {
                n.flow = String::new();
                if n.path.is_empty() {
                    n.path = "/xhttp".into();
                }
            }
        } else if n.network == "xhttp" {
            n.kind = Kind::VlessXhttp;
            n.flow = String::new();
            n.port = ib
                .as_ref()
                .and_then(ib_port)
                .unwrap_or(ctx.env_port("XHTTP_PORT", 2053));
            if n.path.is_empty() {
                n.path = "/xhttp".into();
            }
        } else {
            n.kind = Kind::Vless;
            n.port = ib
                .as_ref()
                .and_then(ib_port)
                .unwrap_or(ctx.env_port("VLESS_PORT", 443));
            if security == "none" {
                n.public_key = String::new();
            }
        }
        if n.uuid.is_empty() {
            return Err("missing_credential".into());
        }
    } else if proto.contains("trojan") {
        n.kind = Kind::TrojanReality;
        n.port = ib
            .as_ref()
            .and_then(ib_port)
            .unwrap_or(ctx.env_port("TROJAN_PORT", 443));
        if n.secret.is_empty() {
            return Err("missing_credential".into());
        }
    } else if proto.contains("anytls") {
        n.kind = Kind::AnyTlsReality;
        n.port = ib.as_ref().and_then(ib_port).unwrap_or(443);
        if n.secret.is_empty() {
            return Err("missing_credential".into());
        }
    } else if proto.contains("tuic") {
        n.kind = Kind::Tuic;
        n.port = ib.as_ref().and_then(ib_port).unwrap_or(443);
        n.congestion_control = s(ibv.get("congestion_control")).if_empty_then(|| "bbr".into());
        let cert_rel = s(ibv.pointer("/tls/certificate_path"))
            .trim_start_matches('/')
            .to_string();
        let (fp, pem, ed) = ctx.cert(&cert_rel);
        n.fingerprint = fp;
        n.cert_pem = pem;
        n.cert_ed25519 = ed;
        n.insecure = true;
        if n.uuid.is_empty() || n.secret.is_empty() {
            return Err("missing_credential".into());
        }
        if n.fingerprint.is_empty() && n.cert_pem.is_empty() {
            return Err("missing_pin".into());
        }
    } else if proto.contains("hysteria") || proto == "hy2" {
        n.kind = Kind::Hy2;
        // Native Hy2: the live yaml listen port wins over a
        // stale .env HY2_BASE_PORT.
        n.port = ib
            .as_ref()
            .and_then(ib_port)
            .or_else(|| {
                (core_name == "hy2")
                    .then(|| crate::ops::hy2_yaml_listen_port(&ctx.hy2_yaml))
                    .flatten()
            })
            .unwrap_or(ctx.env_port("HY2_BASE_PORT", 443));
        // Client-perspective bandwidth. Live server config
        // first, .env fallback per direction. Server-side
        // up/down cross: sing-box inbound up_mbps and native
        // yaml bandwidth.up are server->client (= client
        // download); their down is client upload. .env
        // HY2_UP/HY2_DOWN are already client-perspective.
        let valid = |v: Option<u64>| v.filter(|n| (1..=100_000).contains(n)).map(|n| n as u32);
        if let Some(ib) = &ib {
            n.hy2_down_mbps = valid(ib.get("up_mbps").and_then(|v| v.as_u64())).unwrap_or(0);
            n.hy2_up_mbps = valid(ib.get("down_mbps").and_then(|v| v.as_u64())).unwrap_or(0);
        }
        if core_name == "hy2" {
            let (yaml_up, yaml_down) = crate::ops::hy2_yaml_bandwidth(&ctx.hy2_yaml);
            if let Some(v) = yaml_up {
                n.hy2_down_mbps = v;
            }
            if let Some(v) = yaml_down {
                n.hy2_up_mbps = v;
            }
        }
        if n.hy2_up_mbps == 0 {
            n.hy2_up_mbps = ctx
                .env
                .get("HY2_UP")
                .parse::<u64>()
                .ok()
                .and_then(|v| valid(Some(v)))
                .unwrap_or(0);
        }
        if n.hy2_down_mbps == 0 {
            n.hy2_down_mbps = ctx
                .env
                .get("HY2_DOWN")
                .parse::<u64>()
                .ok()
                .and_then(|v| valid(Some(v)))
                .unwrap_or(0);
        }
        n.obfs_password = ctx.env.get("HY2_OBFS").to_string();
        n.ports = ctx.hop_ports.clone();
        let domain = ctx.env.get("HY2_DOMAIN").to_string();
        let acme = !domain.is_empty()
            && (core_name != "sing-box" || !ctx.env.get("HY2_ACME_TYPE").is_empty());
        if acme {
            n.server = domain.clone();
            n.sni = domain;
            n.insecure = false;
        } else {
            n.sni = if domain.is_empty() {
                "localhost".into()
            } else {
                domain
            };
            n.insecure = true;
            let (fp, pem, ed) = ctx.cert(core::HY2_CERT_REL);
            n.fingerprint = fp;
            n.cert_pem = pem;
            n.cert_ed25519 = ed;
            if n.fingerprint.is_empty() && n.cert_pem.is_empty() {
                return Err("missing_pin".into());
            }
        }
        if n.secret.is_empty() {
            return Err("missing_credential".into());
        }
    } else if proto.contains("shadowtls") {
        n.kind = Kind::ShadowTls;
        let outer_tag = tag.strip_suffix("-ss").unwrap_or("shadowtls-in");
        let outer = ctx
            .live(core_name, outer_tag)
            .ok_or("shadowtls_outer_missing")?;
        n.port = ib_port(&outer).unwrap_or(443);
        n.shadow_password = s(outer.pointer("/users/0/password"));
        n.shadow_sni = s(outer.pointer("/handshake/server")).if_empty_then(|| n.sni.clone());
        // Inner SS leg: detour inbound (live main row is the
        // outer; registry tag is the inner `<outer>-ss`).
        let inner = ctx
            .live(core_name, &s(outer.get("detour")))
            .or_else(|| ctx.live(core_name, tag));
        let inner_v = inner.unwrap_or(Value::Null);
        n.method = s(inner_v.get("method"))
            .if_empty_then(|| s(ibv.get("method")))
            .if_empty_then(|| "2022-blake3-aes-128-gcm".into());
        let server_secret = reg
            .map(|r| s(r.get("server_secret")))
            .unwrap_or_default()
            .if_empty_then(|| s(inner_v.get("password")));
        let user_secret = if secret == n.shadow_password {
            server_secret.as_str()
        } else {
            secret
        };
        n.secret = join_ss_secret(&n.method, &server_secret, user_secret);
        if n.secret.is_empty() || n.shadow_password.is_empty() {
            return Err("missing_credential".into());
        }
    } else if proto.contains("shadowsocks") || proto == "ss" {
        n.kind = Kind::Ss;
        n.port = ib
            .as_ref()
            .and_then(ib_port)
            .unwrap_or(ctx.env_port("SS_PORT", 8443));
        n.method = s(ibv.get("method"))
            .if_empty_then(|| reg.map(|r| s(r.get("method"))).unwrap_or_default())
            .if_empty_then(|| match core::base64_decode(secret).map(|b| b.len()) {
                Some(16) => "2022-blake3-aes-128-gcm".into(),
                _ => "2022-blake3-aes-256-gcm".into(),
            });
        let server_secret = reg
            .map(|r| s(r.get("server_secret")))
            .unwrap_or_default()
            .if_empty_then(|| s(ibv.get("password")));
        n.secret = join_ss_secret(&n.method, &server_secret, secret);
        if n.secret.is_empty() {
            return Err("missing_credential".into());
        }
    } else if proto.contains("snell") {
        n.kind = Kind::Snell;
        n.port = ib.as_ref().and_then(ib_port).unwrap_or(443);
        n.mode = s(ibv.get("mode")).if_empty_then(|| "default".into());
        n.userkey = s(ibv.pointer("/users/0/userkey")).if_empty_then(|| s(ibv.get("userkey")));
        if n.secret.is_empty() {
            n.secret = s(ibv.get("psk"));
        }
        if n.secret.is_empty() {
            return Err("missing_credential".into());
        }
    } else if proto.contains("socks") || proto.contains("mixed") {
        n.kind = Kind::Socks;
        n.port = ib
            .as_ref()
            .and_then(ib_port)
            .unwrap_or(ctx.env_port("SOCKS_PORT", 1080));
        if n.secret.is_empty() {
            return Err("missing_credential".into());
        }
    } else {
        return Err("unsupported_protocol".into());
    }
    finish(n)
}

fn join_ss_secret(method: &str, server_secret: &str, user_secret: &str) -> String {
    if method.starts_with("2022-")
        && !server_secret.is_empty()
        && !user_secret.is_empty()
        && server_secret != user_secret
    {
        format!("{server_secret}:{user_secret}")
    } else if !user_secret.is_empty() {
        user_secret.to_string()
    } else {
        server_secret.to_string()
    }
}

fn finish(mut n: CanonicalNode) -> Result<CanonicalNode, String> {
    if n.server.is_empty() || n.server == "N/A" {
        return Err("missing_server".into());
    }
    if n.port == 0 {
        return Err("invalid_port".into());
    }
    let base = n.kind.label();
    n.name = if n.owner == "main" {
        base.to_string()
    } else {
        format!("{}-{base}", n.owner)
    };
    Ok(n)
}

/// Collect canonical nodes from live truth. `server` empty =
/// LINK_IP from .env. Structural corruption aborts (Err);
/// per-node problems become omissions.
pub fn collect(root: &Path, server: &str) -> io::Result<Collected> {
    let env = crate::envfile::parse_env(&read_opt(root, "etc/ddr/.env")?.unwrap_or_default());
    let server = if server.is_empty() {
        env.get("LINK_IP").to_string()
    } else {
        server.to_string()
    };
    if server.is_empty() || server == "N/A" {
        return Err(invalid(
            "export: --server HOST required (no LINK_IP in .env)",
        ));
    }
    let xcfg = read_config(root, "usr/local/etc/xray/config.json")?;
    let scfg = read_config(root, "etc/sing-box/config.json")?;
    let hy2_yaml = read_opt(root, "etc/hysteria/config.yaml")?.unwrap_or_default();
    let ctx = Ctx {
        pubkey_memo: Default::default(),
        cert_memo: Default::default(),
        root: root.to_path_buf(),
        server,
        hop_ports: crate::ops::hy2_hop_ports(env.get("HY2_CLASH_PORTS"), &hy2_yaml)
            .unwrap_or_default(),
        env,
        secrets: core::load_secrets(root),
        xray: inbounds(&xcfg),
        singbox: inbounds(&scfg),
        hy2_yaml,
    };
    let mut nodes: Vec<CanonicalNode> = Vec::new();
    let mut omissions: Vec<Omission> = Vec::new();
    let mut secret_subs: Vec<String> = Vec::new();
    let note_secret = |v: &str, subs: &mut Vec<String>| {
        if v.len() >= 8 && !subs.iter().any(|x| x == v) {
            subs.push(v.to_string());
        }
    };
    note_secret(&ctx.secrets.uuid.clone(), &mut secret_subs);
    note_secret(&ctx.secrets.password.clone(), &mut secret_subs);
    note_secret(&ctx.secrets.hy2_password.clone(), &mut secret_subs);

    // 1) Registry users (multi-user truth).
    let registries = crate::users::list_registries(root)?;
    let mut covered: Vec<(String, String, String)> = Vec::new(); // core,tag,owner
    for reg in &registries {
        let core_name = s(reg.get("core"));
        let tag = s(reg.get("tag"));
        let protocol = s(reg.get("protocol"));
        let users = reg
            .get("users")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for u in &users {
            if u.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
                continue;
            }
            let name = s(u.get("name"));
            if name.is_empty() {
                return Err(invalid(format!(
                    "registry {core_name}/{tag}: user with empty name; export refused"
                )));
            }
            let uuid = s(u.get("uuid"));
            let secret = s(u.get("secret"));
            let login = s(u.get("login"));
            note_secret(&uuid, &mut secret_subs);
            note_secret(&secret, &mut secret_subs);
            // Snell is single-psk: only main exports.
            if protocol.contains("snell") && name != "main" {
                omissions.push(Omission {
                    owner: name.clone(),
                    node: Kind::Snell.label().into(),
                    format: "*".into(),
                    reason: "snell_single_psk".into(),
                });
                continue;
            }
            covered.push((core_name.clone(), tag.clone(), name.clone()));
            match build_node(
                &ctx,
                &core_name,
                &tag,
                &protocol,
                &name,
                &uuid,
                &secret,
                &login,
                Some(reg),
            ) {
                Ok(n) => nodes.push(n),
                Err(reason) => omissions.push(Omission {
                    owner: name,
                    node: format!("{core_name}/{tag}"),
                    format: "*".into(),
                    reason,
                }),
            }
        }
    }

    // 2) Live inbound main/add-on nodes not covered by a
    // registry row (standalone protocols, main legs).
    // (core, tag, protocol, owner, uuid, secret, login)
    let mut live_rows: Vec<(String, String, String, String, String, String, String)> = Vec::new();
    for (core_name, list) in [("xray", &ctx.xray), ("sing-box", &ctx.singbox)] {
        for ib in list {
            let tag = s(ib.get("tag"));
            if tag.is_empty() || tag == "api" {
                continue;
            }
            let proto = s(ib.get("protocol"))
                .if_empty_then(|| s(ib.get("type")))
                .to_ascii_lowercase();
            if proto.is_empty() || proto == "dokodemo-door" {
                continue;
            }
            // Inner SS detour of ShadowTLS is not a node itself.
            if proto == "shadowsocks" && ctx.singbox.iter().any(|o| s(o.get("detour")) == tag) {
                continue;
            }
            let proto_norm = match proto.as_str() {
                "hysteria2" => "hysteria2",
                "shadowsocks" => "shadowsocks",
                "socks" | "mixed" => "socks",
                other => other,
            };
            // Credential rows from the inbound itself.
            let mut rows: Vec<(String, String, String, String)> = Vec::new();
            if let Some(clients) = ib.pointer("/settings/clients").and_then(|v| v.as_array()) {
                for c in clients {
                    let email = s(c.get("email"));
                    let owner = email
                        .rsplit('/')
                        .next()
                        .filter(|o| !o.is_empty())
                        .unwrap_or("main")
                        .to_string();
                    rows.push((owner, s(c.get("id")), s(c.get("password")), String::new()));
                }
            }
            if let Some(users) = ib.get("users").and_then(|v| v.as_array()) {
                for u in users {
                    rows.push((
                        s(u.get("name")).if_empty_then(|| "main".into()),
                        s(u.get("uuid")),
                        s(u.get("password")),
                        s(u.get("username")),
                    ));
                }
            }
            // Xray socks/mixed accounts: user/pass, no owner
            // identity; the login must survive to the node.
            if let Some(accounts) = ib.pointer("/settings/accounts").and_then(|v| v.as_array()) {
                for a in accounts {
                    rows.push((
                        "main".into(),
                        String::new(),
                        s(a.get("pass")),
                        s(a.get("user")),
                    ));
                }
            }
            if rows.is_empty() {
                let secret = s(ib.get("password"))
                    .if_empty_then(|| s(ib.get("psk")))
                    .if_empty_then(|| {
                        if proto_norm == "shadowsocks" {
                            ctx.secrets.password.clone()
                        } else {
                            String::new()
                        }
                    });
                let uuid = if proto_norm == "vless" {
                    ctx.secrets.uuid.clone()
                } else {
                    String::new()
                };
                rows.push(("main".into(), uuid, secret, String::new()));
            }
            for (owner, uuid, secret, login) in rows {
                live_rows.push((
                    core_name.into(),
                    tag.clone(),
                    proto_norm.into(),
                    owner,
                    uuid,
                    if secret.is_empty() && proto_norm == "hysteria2" {
                        ctx.secrets.hy2_password.clone()
                    } else {
                        secret
                    },
                    login,
                ));
            }
        }
    }
    // Standalone Hy2 (official core yaml) when no registry /
    // sing-box hy2-in covered it.
    if ctx.hy2_yaml.contains("listen:")
        && !covered.iter().any(|(c, _, _)| c == "hy2")
        && !live_rows
            .iter()
            .any(|(_, _, p, _, _, _, _)| p == "hysteria2")
    {
        live_rows.push((
            "hy2".into(),
            "hy2-in".into(),
            "hysteria2".into(),
            "main".into(),
            String::new(),
            ctx.secrets.hy2_password.clone(),
            String::new(),
        ));
    }
    // Standalone shadowsocks-rust config.
    if let Some(cfg) = read_config(root, "etc/shadowsocks/config.json")? {
        if !live_rows
            .iter()
            .any(|(_, _, p, _, _, _, _)| p == "shadowsocks")
        {
            let secret = s(cfg.get("password"));
            note_secret(&secret, &mut secret_subs);
            live_rows.push((
                "shadowsocks".into(),
                "ss-in".into(),
                "shadowsocks".into(),
                "main".into(),
                String::new(),
                secret,
                String::new(),
            ));
        }
    }
    for (core_name, tag, protocol, owner, uuid, secret, login) in live_rows {
        if covered
            .iter()
            .any(|(c, t, o)| c == &core_name && t == &tag && o == &owner)
        {
            continue;
        }
        note_secret(&uuid, &mut secret_subs);
        note_secret(&secret, &mut secret_subs);
        match build_node(
            &ctx, &core_name, &tag, &protocol, &owner, &uuid, &secret, &login, None,
        ) {
            Ok(n) => {
                // Dedup identical credential+kind+server nodes.
                if nodes.iter().any(|x| {
                    x.kind == n.kind
                        && x.tag == n.tag
                        && x.owner == n.owner
                        && x.server == n.server
                        && x.port == n.port
                        && x.uuid == n.uuid
                        && x.secret == n.secret
                        && x.login == n.login
                }) {
                    continue;
                }
                nodes.push(n);
            }
            Err(reason) => omissions.push(Omission {
                owner,
                node: format!("{core_name}/{tag}"),
                format: "*".into(),
                reason,
            }),
        }
    }

    // Disambiguate duplicate names within an owner: suffix
    // the core (both cores offering one protocol), then the
    // inbound tag (same owner+kind+core, e.g. two VLESS
    // inbounds on xray), then a sequence number. Client
    // formats key nodes by name; duplicates are ambiguous.
    let dup_names = |nodes: &[CanonicalNode]| -> Vec<(String, String)> {
        let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        for n in nodes {
            *counts.entry((n.owner.clone(), n.name.clone())).or_default() += 1;
        }
        counts
            .into_iter()
            .filter(|(_, c)| *c > 1)
            .map(|(k, _)| k)
            .collect()
    };
    let dups = dup_names(&nodes);
    for n in &mut nodes {
        if dups.contains(&(n.owner.clone(), n.name.clone())) {
            n.name = format!("{}-{}", n.name, n.core);
        }
    }
    let dups = dup_names(&nodes);
    for n in &mut nodes {
        if dups.contains(&(n.owner.clone(), n.name.clone())) && !n.tag.is_empty() {
            n.name = format!("{}-{}", n.name, n.tag);
        }
    }
    // Final pass: sequence-number any still-duplicate names
    // (same tag, different credentials), skipping names that
    // already exist for the owner.
    let mut taken: Vec<(String, String)> = nodes
        .iter()
        .map(|n| (n.owner.clone(), n.name.clone()))
        .collect();
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for n in &mut nodes {
        let key = (n.owner.clone(), n.name.clone());
        let count = seen.entry(key).or_default();
        *count += 1;
        if *count > 1 {
            let mut seq = *count;
            loop {
                let cand = format!("{}-{seq}", n.name);
                if !taken.contains(&(n.owner.clone(), cand.clone())) {
                    taken.push((n.owner.clone(), cand.clone()));
                    n.name = cand;
                    break;
                }
                seq += 1;
            }
        }
    }
    if nodes.is_empty() {
        return Err(invalid(
            "export: no exportable nodes found (no live inbounds/registries); refusing empty export",
        ));
    }
    Ok(Collected {
        nodes,
        omissions,
        secrets: secret_subs,
    })
}

// ------------------------------------------------------------ URI

pub fn render_uri(n: &ExportNode) -> Result<(String, Vec<String>), String> {
    let host = host_for_link(&n.server);
    let frag = pct(&n.name);
    let mut lossy = Vec::new();
    let link = match n.kind {
        Kind::Vless => format!(
            "vless://{}@{host}:{}?encryption=none&flow={}&security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=tcp&headerType=none#{frag}",
            pct(&n.uuid), n.port, pct(&n.flow), pct(&n.sni), pct(&n.public_key), pct(&n.short_id)
        ),
        Kind::VlessXhttp | Kind::XhttpCdn => {
            let sec = if n.kind == Kind::XhttpCdn {
                format!("security=tls&sni={}&fp=chrome", pct(&n.sni))
            } else {
                format!(
                    "security=reality&sni={}&fp=chrome&pbk={}&sid={}",
                    pct(&n.sni),
                    pct(&n.public_key),
                    pct(&n.short_id)
                )
            };
            format!(
                "vless://{}@{host}:{}?encryption=none&{sec}&type=xhttp&host={}&path={}&mode={}#{frag}",
                pct(&n.uuid), n.port, pct(&n.host), pct(&n.path), pct(&n.mode)
            )
        }
        Kind::VlessEnc => format!(
            "vless://{}@{host}:{}?encryption={}&security=reality&sni={}&fp=chrome&pbk={}&sid={}&type={}&host={}&path={}&mode={}#{frag}",
            pct(&n.uuid),
            n.port,
            pct(&n.encryption),
            pct(&n.sni),
            pct(&n.public_key),
            pct(&n.short_id),
            pct(&n.network),
            pct(&n.host),
            pct(if n.path.is_empty() { "/xhttp" } else { &n.path }),
            pct(&n.mode)
        ),
        Kind::ArgoVless => format!(
            "vless://{}@{host}:443?encryption=none&security=tls&sni={}&fp=chrome&type=ws&host={}&path={}#{frag}",
            pct(&n.uuid),
            pct(&n.sni),
            pct(&n.host),
            pct(&format!("{}?ed=2560", n.path))
        ),
        Kind::ArgoVmess => {
            let vm = json!({
                "v":"2","ps":n.name,"add":n.server,"port":"443","id":n.uuid,
                "aid":"0","scy":"auto","net":"ws","type":"none","host":n.host,
                "path":n.path,"tls":"tls","sni":n.sni,"fp":"chrome"
            });
            format!("vmess://{}", core::base64_encode(vm.to_string().as_bytes()))
        }
        Kind::TrojanReality => format!(
            "trojan://{}@{host}:{}?security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=tcp#{frag}",
            pct(&n.secret), n.port, pct(&n.sni), pct(&n.public_key), pct(&n.short_id)
        ),
        Kind::AnyTlsReality => format!(
            "anytls://{}@{host}:{}?security=reality&sni={}&fp=chrome&pbk={}&sid={}#{frag}",
            pct(&n.secret), n.port, pct(&n.sni), pct(&n.public_key), pct(&n.short_id)
        ),
        Kind::Tuic => {
            lossy.push("tuic_pcs_not_in_shadowrocket_surge".into());
            format!(
                "tuic://{}:{}@{host}:{}?congestion_control={}&alpn=h3&sni={}&allow_insecure=1&pcs={}#{frag}",
                pct(&n.uuid),
                pct(&n.secret),
                n.port,
                pct(&n.congestion_control),
                pct(&n.sni),
                pct(&n.fingerprint)
            )
        }
        Kind::Hy2 => {
            // Auth form pct(login):pct(secret): the retained
            // colon suits two-field parsers (Shadowrocket /
            // v2rayN class); opaque-auth clients differ.
            lossy.push("hy2_auth_client_difference".into());
            if n.hy2_up_mbps > 0 || n.hy2_down_mbps > 0 {
                lossy.push("hy2_bandwidth_not_in_uri".into());
            }
            if !n.ports.is_empty() {
                lossy.push("mport_lossy_official_cli".into());
            }
            let obfs_q = if n.obfs_password.is_empty() {
                String::new()
            } else {
                format!("&obfs=salamander&obfs-password={}", pct(&n.obfs_password))
            };
            let mport_q = if n.ports.is_empty() {
                String::new()
            } else {
                format!("&mport={}", n.ports)
            };
            if n.insecure {
                format!(
                    "hysteria2://{}:{}@{host}:{}?sni={}&insecure=1&pinSHA256={}{obfs_q}{mport_q}#{frag}",
                    pct(&n.login),
                    pct(&n.secret),
                    n.port,
                    pct(&n.sni),
                    pct(&n.fingerprint)
                )
            } else {
                format!(
                    "hysteria2://{}:{}@{host}:{}?sni={}&insecure=0{obfs_q}{mport_q}#{frag}",
                    pct(&n.login),
                    pct(&n.secret),
                    n.port,
                    pct(&n.sni)
                )
            }
        }
        Kind::Ss => format!(
            "ss://{}@{host}:{}#{frag}",
            core::ss_link_userinfo(&n.method, &n.secret),
            n.port
        ),
        Kind::ShadowTls => {
            lossy.push("shadowtls_shadowrocket_dialect".into());
            let plugin = pct(&core::base64_encode(
                json!({"version":"3","host":n.shadow_sni,"password":n.shadow_password})
                    .to_string()
                    .as_bytes(),
            ));
            format!(
                "ss://{}@{host}:{}?shadow-tls={plugin}#{frag}",
                core::ss_link_userinfo(&n.method, &n.secret),
                n.port
            )
        }
        Kind::Snell => {
            lossy.push("snell_v6_client_unconfirmed".into());
            format!(
                "snell://{}@{host}:{}?version=6&reuse=true&mode={}#{frag}",
                pct(&n.secret),
                n.port,
                pct(&n.mode)
            )
        }
        Kind::Socks => format!(
            "socks5://{}:{}@{host}:{}#{frag}",
            pct(&n.login),
            pct(&n.secret),
            n.port
        ),
    };
    Ok((link, lossy))
}

// ------------------------------------------------------------ Mihomo

pub fn render_mihomo_node(n: &ExportNode) -> Result<(String, Vec<String>), String> {
    let mut out = String::new();
    let mut lossy = Vec::new();
    let head = |out: &mut String, ty: &str| {
        out.push_str(&format!(
            "  - name: {}\n    type: {ty}\n    server: {}\n    port: {}\n",
            yaml_quote(&n.name),
            yaml_quote(&n.server),
            n.port
        ));
    };
    match n.kind {
        Kind::AnyTlsReality => return Err("unsupported_combo_anytls_reality_mihomo".into()),
        Kind::VlessEnc => return Err("unsupported_vless_enc_mihomo".into()),
        Kind::Vless | Kind::VlessXhttp | Kind::XhttpCdn | Kind::ArgoVless => {
            head(&mut out, "vless");
            out.push_str(&format!(
                "    uuid: {}\n    udp: true\n    tls: true\n    servername: {}\n    client-fingerprint: chrome\n    encryption: \"\"\n",
                yaml_quote(&n.uuid),
                yaml_quote(&n.sni)
            ));
            match n.kind {
                Kind::Vless => out.push_str(&format!(
                    "    network: tcp\n    flow: {}\n    packet-encoding: xudp\n",
                    yaml_quote(&n.flow)
                )),
                Kind::ArgoVless => out.push_str(&format!(
                    "    network: ws\n    ws-opts:\n      path: {}\n      headers:\n        Host: {}\n",
                    yaml_quote(&format!("{}?ed=2560", n.path)),
                    yaml_quote(&n.host)
                )),
                _ => out.push_str(&format!(
                    "    network: xhttp\n    alpn:\n      - h2\n    xhttp-opts:\n      path: {}\n      host: {}\n      mode: {}\n",
                    yaml_quote(&n.path),
                    yaml_quote(&n.host),
                    yaml_quote(&n.mode)
                )),
            }
            if n.kind != Kind::ArgoVless && n.kind != Kind::XhttpCdn && !n.public_key.is_empty() {
                out.push_str(&format!(
                    "    reality-opts:\n      public-key: {}\n      short-id: {}\n      support-x25519mlkem768: true\n",
                    yaml_quote(&n.public_key),
                    yaml_quote(&n.short_id)
                ));
            }
            out.push_str("    smux:\n      enabled: false\n");
        }
        Kind::ArgoVmess => {
            head(&mut out, "vmess");
            out.push_str(&format!(
                "    uuid: {}\n    alterId: 0\n    cipher: auto\n    udp: true\n    tls: true\n    servername: {}\n    client-fingerprint: chrome\n    network: ws\n    ws-opts:\n      path: {}\n      headers:\n        Host: {}\n",
                yaml_quote(&n.uuid),
                yaml_quote(&n.sni),
                yaml_quote(&n.path),
                yaml_quote(&n.host)
            ));
        }
        Kind::TrojanReality => {
            head(&mut out, "trojan");
            out.push_str(&format!(
                "    password: {}\n    udp: true\n    sni: {}\n    client-fingerprint: chrome\n    reality-opts:\n      public-key: {}\n      short-id: {}\n      support-x25519mlkem768: true\n",
                yaml_quote(&n.secret),
                yaml_quote(&n.sni),
                yaml_quote(&n.public_key),
                yaml_quote(&n.short_id)
            ));
        }
        Kind::Tuic => {
            head(&mut out, "tuic");
            out.push_str(&format!(
                "    uuid: {}\n    password: {}\n    udp: true\n    sni: {}\n    alpn:\n      - h3\n    congestion-controller: {}\n    skip-cert-verify: true\n    fingerprint: {}\n",
                yaml_quote(&n.uuid),
                yaml_quote(&n.secret),
                yaml_quote(&n.sni),
                yaml_quote(&n.congestion_control),
                yaml_quote(&n.fingerprint)
            ));
        }
        Kind::Hy2 => {
            // Same auth-form caveat as every other format:
            // Mihomo Hy2 must not report Exact.
            lossy.push("hy2_auth_client_difference".into());
            if n.hy2_up_mbps == 0 && n.hy2_down_mbps == 0 {
                lossy.push("hy2_bandwidth_unknown".into());
            }
            head(&mut out, "hysteria2");
            if !n.ports.is_empty() {
                out.push_str(&format!(
                    "    ports: {}\n    hop-interval: 30\n",
                    yaml_quote(&n.ports)
                ));
            }
            if n.hy2_up_mbps > 0 {
                out.push_str(&format!(
                    "    up: {}\n",
                    yaml_quote(&format!("{} Mbps", n.hy2_up_mbps))
                ));
            }
            if n.hy2_down_mbps > 0 {
                out.push_str(&format!(
                    "    down: {}\n",
                    yaml_quote(&format!("{} Mbps", n.hy2_down_mbps))
                ));
            }
            // Multi-user auth rides as login:secret password.
            let pw = format!("{}:{}", n.login, n.secret);
            out.push_str(&format!(
                "    password: {}\n    alpn:\n      - h3\n    sni: {}\n",
                yaml_quote(&pw),
                yaml_quote(&n.sni)
            ));
            if n.insecure {
                // Mihomo self-signed: skip + fingerprint only.
                // (Inline PEM is mTLS semantics there; never.)
                out.push_str(&format!(
                    "    skip-cert-verify: true\n    fingerprint: {}\n",
                    yaml_quote(&n.fingerprint)
                ));
            }
            if !n.obfs_password.is_empty() {
                out.push_str(&format!(
                    "    obfs: salamander\n    obfs-password: {}\n",
                    yaml_quote(&n.obfs_password)
                ));
            }
        }
        Kind::Ss | Kind::ShadowTls => {
            head(&mut out, "ss");
            out.push_str(&format!(
                "    cipher: {}\n    password: {}\n    udp: true\n",
                yaml_quote(&n.method),
                yaml_quote(&n.secret)
            ));
            if n.kind == Kind::ShadowTls {
                out.push_str(&format!(
                    "    plugin: shadow-tls\n    client-fingerprint: chrome\n    plugin-opts:\n      host: {}\n      password: {}\n      version: 3\n",
                    yaml_quote(&n.shadow_sni),
                    yaml_quote(&n.shadow_password)
                ));
            }
            out.push_str("    smux:\n      enabled: false\n");
        }
        Kind::Snell => {
            head(&mut out, "snell");
            out.push_str(&format!(
                "    psk: {}\n    version: 6\n    udp: true\n",
                yaml_quote(&n.secret)
            ));
            if !n.userkey.is_empty() {
                out.push_str(&format!("    userkey: {}\n", yaml_quote(&n.userkey)));
            }
            if !n.mode.is_empty() && n.mode != "default" {
                out.push_str(&format!("    mode: {}\n", yaml_quote(&n.mode)));
            }
        }
        Kind::Socks => {
            head(&mut out, "socks5");
            out.push_str(&format!(
                "    username: {}\n    password: {}\n    udp: true\n",
                yaml_quote(&n.login),
                yaml_quote(&n.secret)
            ));
        }
    }
    Ok((out, lossy))
}

pub fn render_mihomo_proxies(nodes: &[CanonicalNode]) -> (String, Vec<Omission>, Vec<String>) {
    let mut out = String::from("proxies:\n");
    let mut omissions = Vec::new();
    let mut names = Vec::new();
    for n in nodes {
        match render_mihomo_node(n) {
            Ok((y, lossy)) => {
                out.push_str(&y);
                names.push(n.name.clone());
                for reason in lossy {
                    omissions.push(Omission {
                        owner: n.owner.clone(),
                        node: n.name.clone(),
                        format: "mihomo".into(),
                        reason,
                    });
                }
            }
            Err(reason) => omissions.push(Omission {
                owner: n.owner.clone(),
                node: n.name.clone(),
                format: "mihomo".into(),
                reason,
            }),
        }
    }
    (out, omissions, names)
}

/// Minimal complete Mihomo config with neutral DNS (no
/// fake-ip intrusion; the legacy render_clash_yaml keeps its
/// historical shape for compatibility).
pub fn render_mihomo_full(nodes: &[CanonicalNode]) -> (String, Vec<Omission>) {
    let (proxies, omissions, names) = render_mihomo_proxies(nodes);
    let mut out = String::from(
        "mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: true\n\ndns:\n  enable: true\n  ipv6: true\n  default-nameserver:\n    - 1.1.1.1\n    - 8.8.8.8\n  nameserver:\n    - https://dns.google/dns-query\n    - https://cloudflare-dns.com/dns-query\n\n",
    );
    out.push_str(&proxies);
    out.push_str("\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n");
    for name in &names {
        out.push_str(&format!("      - {}\n", yaml_quote(name)));
    }
    out.push_str("      - DIRECT\n\nrules:\n  - GEOIP,LAN,DIRECT\n  - MATCH,PROXY\n");
    (out, omissions)
}

// ------------------------------------------------------------ sing-box

fn tls_reality(n: &CanonicalNode) -> Value {
    json!({
        "enabled": true,
        "server_name": n.sni,
        "utls": {"enabled": true, "fingerprint": "chrome"},
        "reality": {"enabled": true, "public_key": n.public_key, "short_id": n.short_id}
    })
}

fn tls_self_signed(n: &CanonicalNode) -> (Value, Vec<String>) {
    let mut lossy = Vec::new();
    let mut tls = json!({
        "enabled": true,
        "server_name": n.sni,
        "alpn": ["h3"]
    });
    if !n.cert_pem.is_empty() {
        // Inline public PEM only. (certificate_public_key_sha256
        // is mutually exclusive with certificate; never both.
        // TUIC pcs= does not map into sing-box either.)
        assert!(
            n.cert_pem.contains("BEGIN CERTIFICATE") && !n.cert_pem.contains("PRIVATE KEY"),
            "inline PEM must be a public certificate"
        );
        tls["certificate"] = json!(n.cert_pem.lines().collect::<Vec<_>>());
        if n.cert_ed25519 {
            // sing-box >=1.14 Chrome parrot rejects Ed25519.
            tls["disable_chrome_parrot"] = json!(true);
        }
    } else {
        tls["insecure"] = json!(true);
        lossy.push("singbox_no_inline_cert_insecure".into());
    }
    (tls, lossy)
}

pub fn render_singbox_outbounds(
    nodes: &[CanonicalNode],
) -> (Vec<Value>, Vec<Omission>, Vec<String>) {
    let mut outs: Vec<Value> = Vec::new();
    let mut omissions = Vec::new();
    let mut names = Vec::new();
    for n in nodes {
        let (vals, lossy): (Vec<Value>, Vec<String>) = match n.kind {
            Kind::VlessXhttp | Kind::XhttpCdn => {
                omissions.push(om(n, "sing-box", "unsupported_xhttp_singbox"));
                continue;
            }
            Kind::VlessEnc => {
                omissions.push(om(n, "sing-box", "unsupported_vless_enc_singbox"));
                continue;
            }
            Kind::Snell => {
                omissions.push(om(n, "sing-box", "unsupported_snell_singbox"));
                continue;
            }
            Kind::Vless => (
                vec![json!({
                    "type":"vless","tag":n.name,"server":n.server,"server_port":n.port,
                    "uuid":n.uuid,"flow":n.flow,"tls":tls_reality(n)
                })],
                vec![],
            ),
            Kind::ArgoVless => (
                vec![json!({
                    "type":"vless","tag":n.name,"server":n.server,"server_port":443,
                    "uuid":n.uuid,
                    "tls":{"enabled":true,"server_name":n.sni,"utls":{"enabled":true,"fingerprint":"chrome"}},
                    "transport":{"type":"ws","path":format!("{}?ed=2560", n.path),
                                 "headers":{"Host":n.host},"max_early_data":2560,
                                 "early_data_header_name":"Sec-WebSocket-Protocol"}
                })],
                vec![],
            ),
            Kind::ArgoVmess => (
                vec![json!({
                    "type":"vmess","tag":n.name,"server":n.server,"server_port":443,
                    "uuid":n.uuid,"security":"auto","alter_id":0,
                    "tls":{"enabled":true,"server_name":n.sni,"utls":{"enabled":true,"fingerprint":"chrome"}},
                    "transport":{"type":"ws","path":n.path,"headers":{"Host":n.host}}
                })],
                vec![],
            ),
            Kind::TrojanReality => (
                vec![json!({
                    "type":"trojan","tag":n.name,"server":n.server,"server_port":n.port,
                    "password":n.secret,"tls":tls_reality(n)
                })],
                vec![],
            ),
            Kind::AnyTlsReality => (
                vec![json!({
                    "type":"anytls","tag":n.name,"server":n.server,"server_port":n.port,
                    "password":n.secret,"tls":tls_reality(n)
                })],
                vec![],
            ),
            Kind::Tuic => {
                let (tls, lossy) = tls_self_signed(n);
                (
                    vec![json!({
                        "type":"tuic","tag":n.name,"server":n.server,"server_port":n.port,
                        "uuid":n.uuid,"password":n.secret,
                        "congestion_control":n.congestion_control,"tls":tls
                    })],
                    lossy,
                )
            }
            Kind::Hy2 => {
                let (tls, mut lossy) = if n.insecure {
                    tls_self_signed(n)
                } else {
                    (
                        json!({"enabled":true,"server_name":n.sni,"alpn":["h3"]}),
                        vec![],
                    )
                };
                let mut v = json!({
                    "type":"hysteria2","tag":n.name,"server":n.server,
                    "password":format!("{}:{}", n.login, n.secret),"tls":tls
                });
                // server_port / server_ports are mutually
                // exclusive: emit exactly one.
                if n.ports.is_empty() {
                    v["server_port"] = json!(n.port);
                } else {
                    v["server_ports"] = json!([n.ports.replace('-', ":")]);
                }
                if !n.obfs_password.is_empty() {
                    v["obfs"] = json!({"type":"salamander","password":n.obfs_password});
                }
                // Outbound up/down are client-perspective
                // (no cross on this side).
                if n.hy2_up_mbps > 0 {
                    v["up_mbps"] = json!(n.hy2_up_mbps);
                }
                if n.hy2_down_mbps > 0 {
                    v["down_mbps"] = json!(n.hy2_down_mbps);
                }
                if n.hy2_up_mbps == 0 && n.hy2_down_mbps == 0 {
                    lossy.push("hy2_bandwidth_unknown".into());
                }
                lossy.push("hy2_auth_client_difference".into());
                (vec![v], lossy)
            }
            Kind::Ss => (
                vec![json!({
                    "type":"shadowsocks","tag":n.name,"server":n.server,"server_port":n.port,
                    "method":n.method,"password":n.secret
                })],
                vec![],
            ),
            Kind::ShadowTls => {
                let inner_tag = format!("{}-ss", n.name);
                (
                    vec![
                        json!({
                            "type":"shadowtls","tag":n.name,"server":n.server,"server_port":n.port,
                            "version":3,"password":n.shadow_password,
                            "tls":{"enabled":true,"server_name":n.shadow_sni,
                                   "utls":{"enabled":true,"fingerprint":"chrome"}},
                            "detour":inner_tag
                        }),
                        json!({
                            "type":"shadowsocks","tag":inner_tag,
                            "method":n.method,"password":n.secret,
                            "multiplex":{"enabled":true,"padding":true}
                        }),
                    ],
                    vec![],
                )
            }
            Kind::Socks => (
                vec![json!({
                    "type":"socks","tag":n.name,"server":n.server,"server_port":n.port,
                    "version":"5","username":n.login,"password":n.secret
                })],
                vec![],
            ),
        };
        names.push(n.name.clone());
        outs.extend(vals);
        for reason in lossy {
            omissions.push(om(n, "sing-box", &reason));
        }
    }
    (outs, omissions, names)
}

fn om(n: &CanonicalNode, format: &str, reason: &str) -> Omission {
    Omission {
        owner: n.owner.clone(),
        node: n.name.clone(),
        format: format.into(),
        reason: reason.into(),
    }
}

/// Minimal sing-box >=1.12 client config: local+https DNS
/// (https detours via PROXY), tun+mixed inbounds, selector,
/// sniff/hijack-dns/private-direct route, and the mandatory
/// default_domain_resolver. No block/dns outbounds, no legacy
/// dns address fields.
pub fn render_singbox_full(nodes: &[CanonicalNode]) -> (Value, Vec<Omission>) {
    let (mut outs, omissions, names) = render_singbox_outbounds(nodes);
    let mut selector = json!({"type":"selector","tag":"PROXY","outbounds":names});
    if names.is_empty() {
        selector["outbounds"] = json!(["direct"]);
    }
    let mut all = vec![selector];
    all.append(&mut outs);
    all.push(json!({"type":"direct","tag":"direct"}));
    let cfg = json!({
        "log": {"level": "info"},
        "dns": {
            "servers": [
                {"type":"local","tag":"local"},
                {"type":"https","tag":"remote","server":"1.1.1.1","detour":"PROXY"}
            ],
            "final": "remote"
        },
        "inbounds": [
            {"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"auto_route":true,"strict_route":true},
            {"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}
        ],
        "outbounds": all,
        "route": {
            "rules": [
                {"action":"sniff"},
                {"protocol":"dns","action":"hijack-dns"},
                {"ip_is_private":true,"outbound":"direct"}
            ],
            "final": "PROXY",
            "auto_detect_interface": true,
            "default_domain_resolver": "local"
        }
    });
    (cfg, omissions)
}

// ------------------------------------------------------------ Surge / QX

fn fp_hex(fp: &str) -> String {
    fp.replace(':', "").to_ascii_lowercase()
}

pub fn render_surge_node(n: &ExportNode) -> Result<(String, Vec<String>), String> {
    let mut lossy = Vec::new();
    let line = match n.kind {
        Kind::AnyTlsReality => return Err("unsupported_anytls_surge".into()),
        Kind::TrojanReality => return Err("unsupported_trojan_reality_surge".into()),
        Kind::VlessXhttp | Kind::XhttpCdn => return Err("unsupported_xhttp_surge".into()),
        Kind::VlessEnc => return Err("unsupported_vless_enc_surge".into()),
        Kind::Vless => format!(
            "{} = vless, {}, {}, username={}, tls=true, sni={}, reality-public-key={}, reality-short-id={}, udp-relay=true",
            n.name, n.server, n.port, n.uuid, n.sni, n.public_key, n.short_id
        ),
        Kind::ArgoVless => format!(
            "{} = vless, {}, 443, username={}, tls=true, sni={}, ws=true, ws-path={}?ed=2560, ws-headers=Host:{}, udp-relay=true",
            n.name, n.server, n.uuid, n.sni, n.path, n.host
        ),
        Kind::ArgoVmess => format!(
            "{} = vmess, {}, 443, username={}, tls=true, sni={}, ws=true, ws-path={}, ws-headers=Host:{}, udp-relay=true",
            n.name, n.server, n.uuid, n.sni, n.path, n.host
        ),
        Kind::Tuic => {
            lossy.push("tuic_no_fingerprint_pin_surge".into());
            format!(
                "{} = tuic, {}, {}, uuid={}, password={}, sni={}, alpn=h3, skip-cert-verify=true, udp-relay=true",
                n.name, n.server, n.port, n.uuid, n.secret, n.sni
            )
        }
        Kind::Hy2 => {
            lossy.push("hy2_auth_client_difference".into());
            let mut l = format!(
                "{} = hysteria2, {}, {}, password={}:{}, sni={}",
                n.name, n.server, n.port, n.login, n.secret, n.sni
            );
            if n.insecure {
                l.push_str(&format!(
                    ", skip-cert-verify=true, server-cert-fingerprint-sha256={}",
                    fp_hex(&n.fingerprint)
                ));
            }
            if !n.ports.is_empty() {
                l.push_str(&format!(", port-hopping={}", n.ports));
            }
            if !n.obfs_password.is_empty() {
                l.push_str(&format!(
                    ", obfs=salamander, obfs-password={}",
                    n.obfs_password
                ));
            }
            if n.hy2_down_mbps > 0 {
                l.push_str(&format!(", download-bandwidth={}", n.hy2_down_mbps));
            }
            if n.hy2_up_mbps > 0 {
                l.push_str(&format!(", upload-bandwidth={}", n.hy2_up_mbps));
            }
            if n.hy2_up_mbps == 0 && n.hy2_down_mbps == 0 {
                lossy.push("hy2_bandwidth_unknown".into());
            }
            l.push_str(", udp-relay=true");
            l
        }
        Kind::Ss => format!(
            "{} = ss, {}, {}, encrypt-method={}, password={}, udp-relay=true",
            n.name, n.server, n.port, n.method, n.secret
        ),
        Kind::ShadowTls => format!(
            "{} = ss, {}, {}, encrypt-method={}, password={}, shadow-tls-password={}, shadow-tls-sni={}, shadow-tls-version=3, udp-relay=true",
            n.name, n.server, n.port, n.method, n.secret, n.shadow_password, n.shadow_sni
        ),
        Kind::Snell => {
            let mut l = format!(
                "{} = snell, {}, {}, psk={}, version=6, reuse=true, mode={}",
                n.name, n.server, n.port, n.secret, n.mode
            );
            if !n.userkey.is_empty() {
                l.push_str(&format!(", userkey={}", n.userkey));
            }
            l
        }
        Kind::Socks => format!(
            "{} = socks5, {}, {}, username={}, password={}, udp-relay=true",
            n.name, n.server, n.port, n.login, n.secret
        ),
    };
    Ok((line, lossy))
}

pub fn render_qx_node(n: &ExportNode) -> Result<(String, Vec<String>), String> {
    let mut lossy = Vec::new();
    let line = match n.kind {
        Kind::VlessXhttp | Kind::XhttpCdn => return Err("unsupported_xhttp_qx".into()),
        Kind::VlessEnc => return Err("unsupported_vless_enc_qx".into()),
        Kind::Snell => return Err("snell_v6_client_unconfirmed".into()),
        Kind::Vless => format!(
            "vless={}:{}, method=none, password={}, obfs=over-tls, obfs-host={}, reality-base64-pubkey={}, reality-hex-shortid={}, fast-open=false, udp-relay=true, tag={}",
            n.server, n.port, n.uuid, n.sni, n.public_key, n.short_id, n.name
        ),
        Kind::ArgoVless => format!(
            "vless={}:443, method=none, password={}, obfs=wss, obfs-host={}, obfs-uri={}?ed=2560, fast-open=false, udp-relay=true, tag={}",
            n.server, n.uuid, n.host, n.path, n.name
        ),
        Kind::ArgoVmess => format!(
            "vmess={}:443, method=none, password={}, obfs=wss, obfs-host={}, obfs-uri={}, fast-open=false, udp-relay=true, tag={}",
            n.server, n.uuid, n.host, n.path, n.name
        ),
        Kind::TrojanReality => format!(
            "trojan={}:{}, password={}, over-tls=true, tls-host={}, reality-base64-pubkey={}, reality-hex-shortid={}, fast-open=false, udp-relay=true, tag={}",
            n.server, n.port, n.secret, n.sni, n.public_key, n.short_id, n.name
        ),
        Kind::AnyTlsReality => format!(
            "anytls={}:{}, password={}, over-tls=true, tls-host={}, reality-base64-pubkey={}, reality-hex-shortid={}, fast-open=false, udp-relay=true, tag={}",
            n.server, n.port, n.secret, n.sni, n.public_key, n.short_id, n.name
        ),
        Kind::Tuic => {
            lossy.push("tuic_no_fingerprint_pin_qx".into());
            format!(
                "tuic={}:{}, password={}:{}, obfs-host={}, alpn=h3, tls-verification=false, fast-open=false, udp-relay=true, tag={}",
                n.server, n.port, n.uuid, n.secret, n.sni, n.name
            )
        }
        Kind::Hy2 => {
            lossy.push("hy2_auth_client_difference".into());
            if n.hy2_up_mbps > 0 || n.hy2_down_mbps > 0 {
                lossy.push("hy2_bandwidth_not_in_qx".into());
            }
            let mut l = format!(
                "hysteria2={}:{}, password={}:{}, obfs-host={}",
                n.server, n.port, n.login, n.secret, n.sni
            );
            if n.insecure {
                l.push_str(&format!(
                    ", tls-verification=false, tls-cert-sha256={}",
                    fp_hex(&n.fingerprint)
                ));
            }
            if !n.obfs_password.is_empty() {
                l.push_str(&format!(", obfs-password={}", n.obfs_password));
            }
            l.push_str(&format!(
                ", fast-open=false, udp-relay=true, tag={}",
                n.name
            ));
            l
        }
        Kind::Ss => format!(
            "shadowsocks={}:{}, method={}, password={}, fast-open=false, udp-relay=true, tag={}",
            n.server, n.port, n.method, n.secret, n.name
        ),
        Kind::ShadowTls => format!(
            "shadowsocks={}:{}, method={}, password={}, obfs=shadow-tls, obfs-host={}, obfs-password={}, shadow-tls-version=3, fast-open=false, udp-relay=true, tag={}",
            n.server, n.port, n.method, n.secret, n.shadow_sni, n.shadow_password, n.name
        ),
        Kind::Socks => format!(
            "socks5={}:{}, username={}, password={}, fast-open=false, udp-relay=true, tag={}",
            n.server, n.port, n.login, n.secret, n.name
        ),
    };
    Ok((line, lossy))
}

type LineRenderer = fn(&CanonicalNode) -> Result<(String, Vec<String>), String>;

fn render_lines(
    nodes: &[CanonicalNode],
    format: &str,
    f: LineRenderer,
) -> (Vec<String>, Vec<Omission>) {
    let mut lines = Vec::new();
    let mut omissions = Vec::new();
    for n in nodes {
        match f(n) {
            Ok((line, lossy)) => {
                lines.push(line);
                for reason in lossy {
                    omissions.push(om(n, format, &reason));
                }
            }
            Err(reason) => omissions.push(om(n, format, &reason)),
        }
    }
    (lines, omissions)
}

// ------------------------------------------------------------ bundle

pub struct Artifact {
    pub rel: String,
    pub bytes: Vec<u8>,
    pub format: String,
    pub owner: String,
    pub node_count: usize,
    pub outcome: ExportOutcome,
}

impl ExportOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            ExportOutcome::Exact => "exact",
            ExportOutcome::Lossy { .. } => "lossy",
            ExportOutcome::Skipped { .. } => "skipped",
        }
    }
}

fn owner_dir(owner: &str) -> io::Result<String> {
    // Username sanitization: no path separators, no dot
    // segments, no leading dot/dash tricks.
    if owner.is_empty()
        || owner == "."
        || owner == ".."
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || owner.starts_with('.')
    {
        return Err(invalid(format!(
            "export: unsafe user name {owner:?}; refusing"
        )));
    }
    Ok(if owner == "main" {
        "etc/ddr/export/main".into()
    } else {
        format!("etc/ddr/export/users/{owner}")
    })
}

fn bundle_for(
    owner: &str,
    nodes: &[CanonicalNode],
    omissions: &mut Vec<Omission>,
) -> io::Result<Vec<Artifact>> {
    let dir = owner_dir(owner)?;
    let mut arts: Vec<Artifact> = Vec::new();
    let mut push = |name: &str, text: String, format: &str, count: usize, lossy: bool| {
        arts.push(Artifact {
            rel: format!("{dir}/{name}"),
            bytes: text.into_bytes(),
            format: format.into(),
            owner: owner.into(),
            node_count: count,
            outcome: if count == 0 {
                ExportOutcome::Skipped {
                    reason: "no nodes rendered for format".into(),
                }
            } else if lossy {
                ExportOutcome::Lossy {
                    omissions: vec!["see omissions".into()],
                }
            } else {
                ExportOutcome::Exact
            },
        });
    };
    // URI list + base64 subscription.
    let mut links = Vec::new();
    let mut uri_lossy = false;
    for n in nodes {
        match render_uri(n) {
            Ok((link, lossy)) => {
                links.push(link);
                if !lossy.is_empty() {
                    uri_lossy = true;
                }
                for reason in lossy {
                    omissions.push(om(n, "uri", &reason));
                }
            }
            Err(reason) => omissions.push(om(n, "uri", &reason)),
        }
    }
    let uri_text = format!("{}\n", links.join("\n"));
    // Read-back verification: Exact only when the artifact
    // re-reads as the same node set, else downgrade to Lossy.
    let uri_ok = uri_text.lines().count() == links.len()
        && links.iter().all(|l| uri_text.contains(l.as_str()));
    push(
        "nodes.uri.txt",
        uri_text.clone(),
        "uri",
        links.len(),
        uri_lossy || !uri_ok,
    );
    push(
        "subscription.base64.txt",
        format!("{}\n", core::base64_encode(uri_text.as_bytes())),
        "base64",
        links.len(),
        uri_lossy || !uri_ok,
    );
    // Mihomo proxies + full.
    let (proxies, mut o1, names) = render_mihomo_proxies(nodes);
    let mihomo_lossy = !o1.is_empty();
    omissions.append(&mut o1);
    let proxies_ok = names.iter().all(|n| proxies.contains(&yaml_quote(n)));
    push(
        "mihomo-proxies.yaml",
        proxies,
        "mihomo-proxies",
        names.len(),
        mihomo_lossy || !proxies_ok,
    );
    let (full, mut o2) = render_mihomo_full(nodes);
    omissions.append(&mut o2);
    push(
        "mihomo.yaml",
        full,
        "mihomo",
        names.len(),
        mihomo_lossy || !proxies_ok,
    );
    // sing-box outbounds + full.
    let (outs, mut o3, sb_names) = render_singbox_outbounds(nodes);
    let sb_lossy = !o3.is_empty();
    omissions.append(&mut o3);
    let outs_json =
        serde_json::to_string_pretty(&json!({"outbounds": outs})).map_err(io::Error::other)?;
    let outs_ok = serde_json::from_str::<Value>(&outs_json).is_ok();
    push(
        "sing-box-outbounds.json",
        format!("{outs_json}\n"),
        "sing-box-outbounds",
        sb_names.len(),
        sb_lossy || !outs_ok,
    );
    let (cfg, mut o4) = render_singbox_full(nodes);
    omissions.append(&mut o4);
    let cfg_json = serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?;
    let cfg_ok = serde_json::from_str::<Value>(&cfg_json).is_ok();
    push(
        "sing-box.json",
        format!("{cfg_json}\n"),
        "sing-box",
        sb_names.len(),
        sb_lossy || !cfg_ok,
    );
    // Surge / QX fragments.
    let (surge, mut o5) = render_lines(nodes, "surge", render_surge_node);
    let surge_lossy = !o5.is_empty();
    omissions.append(&mut o5);
    push(
        "surge.conf",
        format!("[Proxy]\n{}\n", surge.join("\n")),
        "surge",
        surge.len(),
        surge_lossy,
    );
    let (qx, mut o6) = render_lines(nodes, "quantumultx", render_qx_node);
    let qx_lossy = !o6.is_empty();
    omissions.append(&mut o6);
    push(
        "quantumultx.conf",
        format!(
            "# Quantumult X >= 1.9.0 for Hysteria2 (1.9.1 current), >= 1.6.0 for AnyTLS/Reality; SS2022 supported (2022-blake3-*)\n[server_local]\n{}\n",
            qx.join("\n")
        ),
        "quantumultx",
        qx.len(),
        qx_lossy,
    );
    Ok(arts)
}

/// Create/tighten every directory level of `rel` under
/// `base` to exactly 0700, shallow first. `create_dir_all`
/// plus a leaf chmod left intermediate levels (users/) at
/// the umask default (0755 under 022), leaking the user
/// list; ensure_private_dir per prefix fchmods each level
/// exact and refuses symlinked components.
fn ensure_private_tree(base: &Path, rel: &Path) -> io::Result<()> {
    let mut prefix = PathBuf::new();
    for comp in rel.components() {
        let std::path::Component::Normal(name) = comp else {
            return Err(invalid(format!(
                "export: unsafe artifact path {}; refusing",
                rel.display()
            )));
        };
        prefix.push(name);
        crate::safe_open::ensure_private_dir(base, &prefix.to_string_lossy())?;
    }
    Ok(())
}

pub struct ExportReport {
    pub notes: Vec<String>,
    pub omissions: Vec<Omission>,
    pub artifacts: usize,
}

/// Copy an existing export tree into staging for a
/// single-user merge export. Symlinks and non-regular files
/// refuse (never follow a planted link out of the tree);
/// modes are tightened to 0700/0600 on the copies.
fn copy_export_tree(src: &Path, staging: &Path, rel: &Path) -> io::Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let child_rel = rel.join(&name);
        let md = fs::symlink_metadata(entry.path())?;
        if md.file_type().is_symlink() {
            return Err(invalid(format!(
                "export: {} is a symlink; refusing merge export",
                child_rel.display()
            )));
        }
        if md.is_dir() {
            ensure_private_tree(staging, &child_rel)?;
            copy_export_tree(&entry.path(), staging, &child_rel)?;
        } else if md.is_file() {
            if let Some(parent) = child_rel.parent() {
                if !parent.as_os_str().is_empty() {
                    ensure_private_tree(staging, parent)?;
                }
            }
            let bytes =
                crate::safe_open::read_capped(entry.path(), crate::safe_open::CAP_CONFIG_BYTES)?;
            crate::tx::atomic_write(&staging.join(&child_rel), &bytes, 0o600)?;
        } else {
            return Err(invalid(format!(
                "export: {} is not a regular file; refusing merge export",
                child_rel.display()
            )));
        }
    }
    Ok(())
}

/// Generate the full export tree under etc/ddr/export/:
/// main/ for the administrator (all nodes), users/<name>/
/// per user (isolated). Staging directory + atomic replace;
/// manifest.json written last inside staging, carrying
/// schema/tool version and per-file SHA-256. A full export
/// reconciles the whole tree (stale users / protocols
/// disappear, revoked users lose their exports). A
/// single-user export (`only_user`) merges: every other
/// bundle (including main) is preserved byte-for-byte and
/// only the target bundle is replaced; an existing tree
/// whose manifest is missing/corrupt refuses rather than
/// guessing which bundles to keep.
pub fn run_export(root: &Path, server: &str, only_user: Option<&str>) -> io::Result<ExportReport> {
    let collected = collect(root, server)?;
    let mut omissions = collected.omissions.clone();
    let mut owners: Vec<String> = Vec::new();
    for n in &collected.nodes {
        if !owners.contains(&n.owner) {
            owners.push(n.owner.clone());
        }
    }
    if let Some(u) = only_user {
        if !owners.iter().any(|o| o == u) {
            return Err(invalid(format!("export: no nodes for user {u:?}")));
        }
    }
    let mut artifacts: Vec<Artifact> = Vec::new();
    // Administrator bundle: every node (names already carry
    // the user prefix for non-main owners).
    if only_user.is_none() {
        artifacts.extend(bundle_for("main", &collected.nodes, &mut omissions)?);
    }
    for owner in &owners {
        if owner == "main" {
            continue;
        }
        if let Some(u) = only_user {
            if u != owner {
                continue;
            }
        }
        let mine: Vec<CanonicalNode> = collected
            .nodes
            .iter()
            .filter(|n| &n.owner == owner)
            .cloned()
            .collect();
        artifacts.extend(bundle_for(owner, &mine, &mut omissions)?);
    }
    if let Some(u) = only_user {
        if u == "main" {
            let mine: Vec<CanonicalNode> = collected
                .nodes
                .iter()
                .filter(|n| n.owner == "main")
                .cloned()
                .collect();
            artifacts.extend(bundle_for("main", &mine, &mut omissions)?);
        }
    }
    // Dedup omissions (admin + per-user bundles repeat them).
    omissions.sort_by(|a, b| {
        (&a.owner, &a.node, &a.format, &a.reason).cmp(&(&b.owner, &b.node, &b.format, &b.reason))
    });
    omissions.dedup_by(|a, b| {
        a.owner == b.owner && a.node == b.node && a.format == b.format && a.reason == b.reason
    });

    // Single-user merge: preserved manifest entries for every
    // other owner. The old manifest is the inventory of what
    // must survive; without a readable one, refuse.
    let export_dir = root.join("etc/ddr/export");
    let mut preserved_artifacts: Vec<Value> = Vec::new();
    let mut merge_existing = false;
    if let Some(u) = only_user {
        match fs::symlink_metadata(&export_dir) {
            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                let text = crate::safe_open::read_capped_string(
                    export_dir.join("manifest.json"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map_err(|e| {
                    invalid(format!(
                        "export: existing etc/ddr/export/manifest.json unreadable ({e}); \
                         refusing single-user export that would drop other bundles \
                         (run a full export to reconcile)"
                    ))
                })?;
                let old: Value = serde_json::from_str(&text).map_err(|e| {
                    invalid(format!(
                        "export: existing manifest.json corrupt ({e}); refusing \
                         single-user export (run a full export to reconcile)"
                    ))
                })?;
                let old_arts =
                    old.get("artifacts")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            invalid(
                                "export: existing manifest.json has no artifacts array; \
                             refusing single-user export",
                            )
                        })?;
                preserved_artifacts = old_arts
                    .iter()
                    .filter(|a| a.get("owner").and_then(|v| v.as_str()) != Some(u))
                    .cloned()
                    .collect();
                if let Some(old_omissions) = old.get("omissions").and_then(|v| v.as_array()) {
                    for o in old_omissions {
                        let owner = s(o.get("owner"));
                        if owner != u && !owner.is_empty() {
                            omissions.push(Omission {
                                owner,
                                node: s(o.get("node")),
                                format: s(o.get("format")),
                                reason: s(o.get("reason")),
                            });
                        }
                    }
                    omissions.sort_by(|a, b| {
                        (&a.owner, &a.node, &a.format, &a.reason)
                            .cmp(&(&b.owner, &b.node, &b.format, &b.reason))
                    });
                    omissions.dedup_by(|a, b| {
                        a.owner == b.owner
                            && a.node == b.node
                            && a.format == b.format
                            && a.reason == b.reason
                    });
                }
                merge_existing = true;
            }
            Ok(_) => {
                return Err(invalid(
                    "export: etc/ddr/export is not a real directory; refusing",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let mut manifest_artifacts: Vec<Value> = artifacts
        .iter()
        .map(|a| {
            json!({
                "path": a.rel,
                "format": a.format,
                "owner": a.owner,
                "nodes": a.node_count,
                "outcome": a.outcome.label(),
                "bytes": a.bytes.len(),
                "sha256": crate::tx::sha256_hex(&a.bytes)
            })
        })
        .collect();
    manifest_artifacts.extend(preserved_artifacts);
    let total_artifacts = manifest_artifacts.len() + 1;

    let generated_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let manifest = json!({
        "schema_version": 1,
        "generated_at": generated_at,
        "tool": format!("A-Box {}", crate::state::BUILD),
        "online_subscription": "disabled: not included in this version (local files only)",
        "client_notes": [
            "Mihomo baseline 1.19.36; sing-box >= 1.12 (default_domain_resolver required in 1.14.12)",
            "Snell v6: Surge/Mihomo only here; Loon is v4/v5, Shadowrocket/v2rayN/Karing/Quantumult X v6 unconfirmed (omitted)",
            "TUIC pcs= pin is not honoured by Shadowrocket/Surge; sing-box uses inline certificate PEM",
            "Streisand removed TUIC and has no AnyTLS; no Streisand-specific file is emitted",
            "Hysteria2 auth login:secret colon form suits two-field parsers; opaque-auth clients may differ",
            "mport= port hopping is a Shadowrocket/v2rayN/Surge extension; the official Hysteria2 CLI ignores it",
            "ShadowTLS ss:// shadow-tls= parameter is the Shadowrocket dialect",
            "Xray core pin raised to v26.12.31 after config + live cross-version tests; upstream release notes still pending, recheck issues after 48h"
        ],
        "artifacts": manifest_artifacts,
        "omissions": omissions.iter().map(|o| json!({
            "owner": o.owner, "node": o.node, "format": o.format, "reason": o.reason
        })).collect::<Vec<_>>()
    });
    let manifest_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest).map_err(io::Error::other)?
    );
    // Manifest must never carry a credential substring.
    for secret in &collected.secrets {
        if manifest_text.contains(secret.as_str()) {
            return Err(invalid(
                "export: manifest would contain a credential; refusing",
            ));
        }
    }

    // Staging write (0700 dirs, 0600 files), manifest last,
    // then atomic directory replace with rollback.
    crate::safe_open::ensure_state_dir(root)?;
    let staging_rel = format!(
        "etc/ddr/.export-staging-{}-{}",
        std::process::id(),
        generated_at
    );
    let staging = crate::safe_open::ensure_private_dir(root, &staging_rel)?;
    if merge_existing {
        // Preserve every other bundle byte-for-byte; drop
        // only the target bundle so stale files inside it
        // cannot survive the replacement.
        let merged = (|| -> io::Result<()> {
            copy_export_tree(&export_dir, &staging, Path::new(""))?;
            let u = only_user.unwrap_or_default();
            let target = if u == "main" {
                staging.join("main")
            } else {
                staging.join("users").join(u)
            };
            match fs::symlink_metadata(&target) {
                Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                    fs::remove_dir_all(&target)
                }
                Ok(_) => Err(invalid(
                    "export: existing target bundle is not a real directory; refusing",
                )),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        })();
        if let Err(e) = merged {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    }
    let write_all = |staging: &Path| -> io::Result<()> {
        for a in &artifacts {
            let rel = a.rel.strip_prefix("etc/ddr/export/").unwrap_or(&a.rel);
            let dest = staging.join(rel);
            // Every level (main/, users/, users/<name>/) exact
            // 0700 before the file lands; atomic_write's parent
            // walk then finds them existing and leaves modes.
            if let Some(parent) = Path::new(rel).parent() {
                ensure_private_tree(staging, parent)?;
            }
            crate::tx::atomic_write(&dest, &a.bytes, 0o600)?;
        }
        crate::tx::atomic_write(
            &staging.join("manifest.json"),
            manifest_text.as_bytes(),
            0o600,
        )
    };
    if let Err(e) = write_all(&staging) {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }
    let old_rel = format!(
        "etc/ddr/.export-old-{}-{}",
        std::process::id(),
        generated_at
    );
    let old_dir = root.join(&old_rel);
    let had_old = export_dir.exists();
    if had_old {
        // Refuse to replace a symlinked export dir.
        let md = fs::symlink_metadata(&export_dir)?;
        if md.file_type().is_symlink() || !md.is_dir() {
            let _ = fs::remove_dir_all(&staging);
            return Err(invalid(
                "export: etc/ddr/export is not a real directory; refusing",
            ));
        }
        fs::rename(&export_dir, &old_dir)?;
    }
    match fs::rename(&staging, &export_dir) {
        Ok(()) => {
            let _ = fs::set_permissions(&export_dir, fs::Permissions::from_mode(0o700));
            if had_old {
                let _ = fs::remove_dir_all(&old_dir);
            }
        }
        Err(e) => {
            if had_old {
                let _ = fs::rename(&old_dir, &export_dir);
            }
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    }
    let mut notes = vec![
        format!(
            "export written: etc/ddr/export/ ({} artifacts, {} omissions)",
            total_artifacts,
            omissions.len()
        ),
        "export/main/ = administrator bundle; export/users/<name>/ = per-user bundle".into(),
        "online subscription: disabled (not included in this version)".into(),
    ];
    if merge_existing {
        notes.push(format!(
            "single-user export for {:?}: other bundles preserved as-is \
             (run a full export to refresh the administrator bundle / reconcile revoked users)",
            only_user.unwrap_or_default()
        ));
    }
    for o in &omissions {
        notes.push(format!(
            "omission: {}/{} [{}] {}",
            o.owner, o.node, o.format, o.reason
        ));
    }
    Ok(ExportReport {
        notes,
        omissions,
        artifacts: total_artifacts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(kind: Kind) -> CanonicalNode {
        CanonicalNode {
            name: kind.label().into(),
            owner: "main".into(),
            core: "xray".into(),
            tag: "t".into(),
            kind,
            server: "203.0.113.7".into(),
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111".into(),
            login: "main".into(),
            secret: "s3cret+/=".into(),
            method: "2022-blake3-aes-128-gcm".into(),
            sni: "www.microsoft.com".into(),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            short_id: "0123456789abcdef".into(),
            flow: "xtls-rprx-vision".into(),
            network: "tcp".into(),
            path: "/xhttp".into(),
            host: "www.microsoft.com".into(),
            mode: "stream-one".into(),
            encryption: "mlkem768x25519plus.native.0rtt.abc".into(),
            insecure: true,
            fingerprint: vec!["AA"; 32].join(":"),
            obfs_password: String::new(),
            ports: "20000-30000".into(),
            hy2_up_mbps: 0,
            hy2_down_mbps: 0,
            congestion_control: "bbr".into(),
            shadow_password: "shadowpw".into(),
            shadow_sni: "example.com".into(),
            userkey: String::new(),
            cert_pem: String::new(),
            cert_ed25519: false,
        }
    }

    #[test]
    fn v232_ss2022_plain_and_hy2_pct() {
        let mut ss = node(Kind::Ss);
        ss.secret = "a+b/c=:d+e/f=".into();
        let (link, _) = render_uri(&ss).unwrap();
        assert_eq!(
            link,
            "ss://2022-blake3-aes-128-gcm:a%2Bb%2Fc%3D:d%2Be%2Ff%3D@203.0.113.7:443#SS-2022"
        );
        let mut hy2 = node(Kind::Hy2);
        hy2.login = "al ice".into();
        hy2.secret = "p@ss:word".into();
        let (link, lossy) = render_uri(&hy2).unwrap();
        assert!(
            link.starts_with("hysteria2://al%20ice:p%40ss%3Aword@"),
            "{link}"
        );
        assert!(link.contains("&mport=20000-30000"), "{link}");
        assert!(lossy.iter().any(|r| r.contains("mport")));
    }

    #[test]
    fn v232_format_omissions() {
        // AnyTLS+Reality: Mihomo unsupported, sing-box ok, Surge/QX split.
        let a = node(Kind::AnyTlsReality);
        assert!(render_mihomo_node(&a).is_err());
        assert!(render_surge_node(&a).is_err());
        assert!(render_qx_node(&a).is_ok());
        let (outs, _, names) = render_singbox_outbounds(&[a]);
        assert_eq!(names.len(), 1);
        assert_eq!(outs[0]["type"], "anytls");
        // Trojan-Reality: Mihomo ok, Surge omitted.
        let t = node(Kind::TrojanReality);
        assert!(render_mihomo_node(&t).unwrap().0.contains("type: trojan"));
        assert!(render_surge_node(&t).is_err());
        // XHTTP / ENC omissions.
        assert!(render_qx_node(&node(Kind::VlessXhttp)).is_err());
        assert!(render_mihomo_node(&node(Kind::VlessEnc)).is_err());
        let (_, o, _) = render_singbox_outbounds(&[node(Kind::VlessXhttp), node(Kind::Snell)]);
        assert_eq!(o.len(), 2);
        // Snell v6: Surge/Mihomo ok, QX omitted.
        assert!(render_surge_node(&node(Kind::Snell))
            .unwrap()
            .0
            .contains("version=6"));
        assert!(render_mihomo_node(&node(Kind::Snell))
            .unwrap()
            .0
            .contains("version: 6"));
        assert!(render_qx_node(&node(Kind::Snell)).is_err());
    }

    #[test]
    fn v232_singbox_structure() {
        let mut hy2 = node(Kind::Hy2);
        hy2.cert_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into();
        hy2.cert_ed25519 = true;
        let (cfg, _) = render_singbox_full(&[hy2, node(Kind::Vless)]);
        let text = cfg.to_string();
        assert!(!text.contains("\"block\""), "{text}");
        assert_eq!(cfg["route"]["default_domain_resolver"], "local");
        let hy2o = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["type"] == "hysteria2")
            .unwrap()
            .clone();
        assert!(hy2o.get("server_port").is_none(), "{hy2o}");
        assert_eq!(hy2o["server_ports"][0], "20000:30000");
        assert_eq!(hy2o["tls"]["disable_chrome_parrot"], true);
        assert!(hy2o["tls"].get("certificate_public_key_sha256").is_none());
        assert!(hy2o["tls"]["certificate"].is_array());
    }

    #[test]
    fn v232_mihomo_full_neutral_dns() {
        let (y, _) = render_mihomo_full(&[node(Kind::Vless), node(Kind::Ss)]);
        assert!(y.contains("mixed-port: 7890"));
        assert!(y.contains("GEOIP,LAN,DIRECT"));
        assert!(y.contains("MATCH,PROXY"));
        assert!(!y.contains("fake-ip"), "{y}");
    }

    #[test]
    fn v232_export_isolation_and_manifest() {
        let root = std::env::temp_dir().join(format!("abox-export-v232-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/ddr/users.d")).unwrap();
        fs::create_dir_all(root.join("usr/local/etc/xray")).unwrap();
        fs::write(
            root.join("etc/ddr/.env"),
            "LINK_IP=203.0.113.7\nUUID=11111111-1111-4111-8111-111111111111\nPUBLIC_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nSHORT_ID=0123456789abcdef\n",
        )
        .unwrap();
        fs::write(
            root.join("usr/local/etc/xray/config.json"),
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"vless-in/main"}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":["www.microsoft.com"],"shortIds":["0123456789abcdef"]}}}]}"#,
        )
        .unwrap();
        let reg = json!({"core":"xray","tag":"vless-in","protocol":"vless","users":[
            {"name":"alice","uuid":"22222222-2222-4222-8222-222222222222","secret":"alice-secret-1","disabled":false},
            {"name":"bob","uuid":"33333333-3333-4333-8333-333333333333","secret":"bob-secret-22","disabled":false}
        ]});
        crate::users::write_registry(&root, &reg).unwrap();
        let report = run_export(&root, "", None).unwrap();
        assert!(report.artifacts >= 17, "{}", report.artifacts);
        let alice =
            fs::read_to_string(root.join("etc/ddr/export/users/alice/nodes.uri.txt")).unwrap();
        assert!(alice.contains("22222222"), "{alice}");
        assert!(!alice.contains("33333333"), "bob leaked into alice bundle");
        assert!(!alice.contains("bob-secret"), "bob secret leaked");
        let manifest = fs::read_to_string(root.join("etc/ddr/export/manifest.json")).unwrap();
        for secret in [
            "22222222-2222",
            "33333333-3333",
            "alice-secret",
            "bob-secret",
        ] {
            assert!(!manifest.contains(secret), "manifest carries {secret}");
        }
        let mv: Value = serde_json::from_str(&manifest).unwrap();
        assert_eq!(mv["schema_version"], 1);
        assert!(mv["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["sha256"].as_str().is_some_and(|h| h.len() == 64)));
        // File modes 0600, dir 0700.
        let mode = fs::metadata(root.join("etc/ddr/export/users/alice/nodes.uri.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = fs::metadata(root.join("etc/ddr/export"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700);
        // Revoked user: re-export without bob cleans his tree.
        let reg2 = json!({"core":"xray","tag":"vless-in","protocol":"vless","users":[
            {"name":"alice","uuid":"22222222-2222-4222-8222-222222222222","secret":"alice-secret-1","disabled":false}
        ]});
        crate::users::write_registry(&root, &reg2).unwrap();
        run_export(&root, "", None).unwrap();
        assert!(
            !root.join("etc/ddr/export/users/bob").exists(),
            "stale bob export kept"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn v233_export_intermediate_dirs_0700_under_umask022() {
        // Regression: write_all create_dir_all'ed the leaf
        // parent and chmod'ed only that leaf, so the
        // intermediate export/users/ landed at the umask
        // default (0755 under 022) and leaked the user list.
        // Every directory in the staging tree (export/,
        // export/main/, export/users/, export/users/<name>/)
        // must be exactly 0700 regardless of umask.
        let root = std::env::temp_dir().join(format!("abox-export-v233-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/ddr/users.d")).unwrap();
        fs::create_dir_all(root.join("usr/local/etc/xray")).unwrap();
        fs::write(
            root.join("etc/ddr/.env"),
            "LINK_IP=203.0.113.7\nUUID=11111111-1111-4111-8111-111111111111\nPUBLIC_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nSHORT_ID=0123456789abcdef\n",
        )
        .unwrap();
        fs::write(
            root.join("usr/local/etc/xray/config.json"),
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"vless-in/main"}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":["www.microsoft.com"],"shortIds":["0123456789abcdef"]}}}]}"#,
        )
        .unwrap();
        let reg = json!({"core":"xray","tag":"vless-in","protocol":"vless","users":[
            {"name":"alice","uuid":"22222222-2222-4222-8222-222222222222","secret":"alice-secret-1","disabled":false}
        ]});
        crate::users::write_registry(&root, &reg).unwrap();
        // Pin umask 022 for the export itself (process-global;
        // restored immediately after, and every mode-exact
        // writer fchmods, so concurrent tests are unaffected
        // in what they assert).
        let old_umask = unsafe { libc::umask(0o022) };
        let result = run_export(&root, "", None);
        unsafe { libc::umask(old_umask) };
        result.unwrap();
        for rel in [
            "etc/ddr/export",
            "etc/ddr/export/main",
            "etc/ddr/export/users",
            "etc/ddr/export/users/alice",
        ] {
            let mode = fs::metadata(root.join(rel)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{rel} mode {mode:o}, want 700");
        }
        let _ = fs::remove_dir_all(&root);
    }

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "abox-export-{name}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/ddr/users.d")).unwrap();
        root
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    const FAKE_CERT: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUFAKE\n-----END CERTIFICATE-----\n";

    #[test]
    fn hy2_bandwidth_collected_crossed_and_rendered() {
        // sing-box inbound up_mbps is server->client (= client
        // download), down_mbps client->server (= client upload):
        // collection must cross them. Live inbound beats .env.
        let root = scratch("hy2bw");
        write(
            &root,
            "etc/ddr/.env",
            "LINK_IP=203.0.113.7\nHY2_PASS=hy2-secret-1\nHY2_UP=100\nHY2_DOWN=1000\n",
        );
        write(&root, "etc/hysteria/server.crt", FAKE_CERT);
        write(
            &root,
            "etc/sing-box/config.json",
            r#"{"inbounds":[{"type":"hysteria2","tag":"hy2-in","listen_port":8443,"up_mbps":500,"down_mbps":50,"users":[{"name":"main","password":"hy2-secret-1"}]}]}"#,
        );
        let collected = collect(&root, "").unwrap();
        let n = collected
            .nodes
            .iter()
            .find(|n| n.kind == Kind::Hy2)
            .expect("hy2 node");
        assert_eq!(n.hy2_up_mbps, 50, "client up = inbound down_mbps");
        assert_eq!(n.hy2_down_mbps, 500, "client down = inbound up_mbps");
        let (mihomo, lossy) = render_mihomo_node(n).unwrap();
        assert!(mihomo.contains("up: \"50 Mbps\""), "{mihomo}");
        assert!(mihomo.contains("down: \"500 Mbps\""), "{mihomo}");
        assert!(
            lossy.iter().any(|r| r == "hy2_auth_client_difference"),
            "mihomo hy2 must not claim Exact: {lossy:?}"
        );
        let (outs, _, _) = render_singbox_outbounds(std::slice::from_ref(n));
        assert_eq!(outs[0]["up_mbps"], 50);
        assert_eq!(outs[0]["down_mbps"], 500);
        let (surge, _) = render_surge_node(n).unwrap();
        assert!(surge.contains("download-bandwidth=500"), "{surge}");
        assert!(surge.contains("upload-bandwidth=50"), "{surge}");
        let (_, uri_lossy) = render_uri(n).unwrap();
        assert!(
            uri_lossy.iter().any(|r| r == "hy2_bandwidth_not_in_uri"),
            "{uri_lossy:?}"
        );
        let (_, qx_lossy) = render_qx_node(n).unwrap();
        assert!(
            qx_lossy.iter().any(|r| r == "hy2_bandwidth_not_in_qx"),
            "{qx_lossy:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hy2_bandwidth_from_env_and_native_yaml_port_wins() {
        // Native Hy2: yaml listen port beats stale .env
        // HY2_BASE_PORT; bandwidth from yaml (up=server->client
        // = client download) beats .env.
        let root = scratch("hy2native");
        write(
            &root,
            "etc/ddr/.env",
            "LINK_IP=203.0.113.7\nHY2_PASS=hy2-secret-1\nHY2_BASE_PORT=443\nHY2_UP=100\nHY2_DOWN=1000\n",
        );
        write(&root, "etc/hysteria/server.crt", FAKE_CERT);
        write(
            &root,
            "etc/hysteria/config.yaml",
            "listen: :8443\nbandwidth:\n  up: 500 mbps\n  down: 50 mbps\n",
        );
        let collected = collect(&root, "").unwrap();
        let n = collected
            .nodes
            .iter()
            .find(|n| n.kind == Kind::Hy2)
            .expect("hy2 node");
        assert_eq!(n.port, 8443, "yaml listen wins over .env");
        assert_eq!(n.hy2_up_mbps, 50);
        assert_eq!(n.hy2_down_mbps, 500);
        let _ = fs::remove_dir_all(&root);

        // No yaml bandwidth: .env HY2_UP/HY2_DOWN are already
        // client-perspective.
        let root = scratch("hy2env");
        write(
            &root,
            "etc/ddr/.env",
            "LINK_IP=203.0.113.7\nHY2_PASS=hy2-secret-1\nHY2_UP=80\nHY2_DOWN=500\n",
        );
        write(&root, "etc/hysteria/server.crt", FAKE_CERT);
        write(&root, "etc/hysteria/config.yaml", "listen: :443\n");
        let collected = collect(&root, "").unwrap();
        let n = collected
            .nodes
            .iter()
            .find(|n| n.kind == Kind::Hy2)
            .expect("hy2 node");
        assert_eq!((n.hy2_up_mbps, n.hy2_down_mbps), (80, 500));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_only_user_preserves_other_bundles() {
        let root = scratch("onlyuser");
        write(
            &root,
            "etc/ddr/.env",
            "LINK_IP=203.0.113.7\nUUID=11111111-1111-4111-8111-111111111111\nPUBLIC_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nSHORT_ID=0123456789abcdef\n",
        );
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"vless-in/main"}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":["www.microsoft.com"],"shortIds":["0123456789abcdef"]}}}]}"#,
        );
        let reg = json!({"core":"xray","tag":"vless-in","protocol":"vless","users":[
            {"name":"alice","uuid":"22222222-2222-4222-8222-222222222222","secret":"alice-secret-1","disabled":false},
            {"name":"bob","uuid":"33333333-3333-4333-8333-333333333333","secret":"bob-secret-22","disabled":false}
        ]});
        crate::users::write_registry(&root, &reg).unwrap();
        run_export(&root, "", None).unwrap();
        let bob_before =
            fs::read_to_string(root.join("etc/ddr/export/users/bob/nodes.uri.txt")).unwrap();
        let main_before =
            fs::read_to_string(root.join("etc/ddr/export/main/nodes.uri.txt")).unwrap();
        run_export(&root, "", Some("alice")).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("etc/ddr/export/users/bob/nodes.uri.txt")).unwrap(),
            bob_before,
            "--user alice deleted/changed bob bundle"
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/ddr/export/main/nodes.uri.txt")).unwrap(),
            main_before,
            "--user alice deleted/changed main bundle"
        );
        let manifest = fs::read_to_string(root.join("etc/ddr/export/manifest.json")).unwrap();
        let mv: Value = serde_json::from_str(&manifest).unwrap();
        let owners: Vec<&str> = mv["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["owner"].as_str())
            .collect();
        for want in ["main", "alice", "bob"] {
            assert!(owners.contains(&want), "manifest lost {want}: {owners:?}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn live_inbound_login_preserved() {
        // sing-box socks users carry username; xray socks
        // accounts carry user. Neither may collapse to owner.
        let root = scratch("login");
        write(&root, "etc/ddr/.env", "LINK_IP=203.0.113.7\n");
        write(
            &root,
            "etc/sing-box/config.json",
            r#"{"inbounds":[{"type":"socks","tag":"socks-in","listen_port":1080,"users":[{"username":"sockuser","password":"sock-secret-1"}]}]}"#,
        );
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"socks-x","protocol":"socks","port":1081,"settings":{"auth":"password","accounts":[{"user":"xrayuser","pass":"xray-secret-1"}]}}]}"#,
        );
        let collected = collect(&root, "").unwrap();
        let logins: Vec<&str> = collected.nodes.iter().map(|n| n.login.as_str()).collect();
        assert!(logins.contains(&"sockuser"), "{logins:?}");
        assert!(logins.contains(&"xrayuser"), "{logins:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_names_same_owner_kind_core_disambiguated() {
        let root = scratch("dupname");
        write(
            &root,
            "etc/ddr/.env",
            "LINK_IP=203.0.113.7\nUUID=11111111-1111-4111-8111-111111111111\nPUBLIC_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nSHORT_ID=0123456789abcdef\n",
        );
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[
              {"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"vless-in/main"}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":["www.microsoft.com"],"shortIds":["0123456789abcdef"]}}},
              {"tag":"vless-alt","protocol":"vless","port":8443,"settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"vless-alt/main"}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":["www.microsoft.com"],"shortIds":["0123456789abcdef"]}}}
            ]}"#,
        );
        let collected = collect(&root, "").unwrap();
        let mut names: Vec<&str> = collected.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 2, "duplicate names survive: {names:?}");
        let _ = fs::remove_dir_all(&root);
    }
}
