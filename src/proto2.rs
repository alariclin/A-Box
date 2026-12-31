//! Phase5 equivalence leg 3: TUIC / AnyTLS / ShadowTLS / Snell
//! (sing-box inbounds) + VLESS native encryption (ENC, Xray).
//!
//! Pure functions only: parameter validation, inbound JSON
//! generation and share-link generation. No file IO, no service
//! control, no merging into a live config -- the caller owns
//! apply/rollback/firewall, exactly as `proto.rs` splits
//! Trojan/SOCKS5 generation from `apply_*`.
//!
//! Bash reference (~/workspace/a-box-repo/src/07-core-deploy.sh):
//!   deploy_singbox_tuic       -> TuicSpec      (tag tuic-in)
//!   deploy_singbox_anytls     -> AnyTlsSpec    (tag anytls-in)
//!   deploy_singbox_shadowtls  -> ShadowTlsSpec (tag shadowtls-in
//!                                + detour shadowtls-ss)
//!   deploy_singbox_snell      -> SnellSpec     (tag snell-in, v6)
//!   snell_links_for           -> SnellSpec::links
//!   _vless_enc_* / build_xray_config vision_enc/xhttp_enc defs
//!                             -> VlessEncSpec / EncPair
//!   10-users-dns.sh vision-enc/xhttp-enc link shapes
//!                             -> VlessEncSpec::links
//!
//! Validators shared with proto.rs (valid_domain /
//! valid_reality_key / valid_short_id) and argo_cdn.rs
//! (valid_uuid) are reused, not copied; check_secret stays local
//! because its rule (<=512, no control chars) differs from
//! proto.rs (newline/NUL only).

use crate::argo_cdn::valid_uuid;
use crate::core::{base64_decode, base64_encode, pct_encode};
use crate::proto::{valid_domain, valid_reality_key, valid_short_id};
use serde_json::{json, Value};
use std::io;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

// ------------------------------------------------------------ shared checks

fn check_sni(proto: &str, sni: &str) -> io::Result<String> {
    let lower = sni.to_ascii_lowercase();
    if !valid_domain(&lower) {
        return Err(invalid(format!(
            "{proto} sni {sni:?} is not a valid domain"
        )));
    }
    Ok(lower)
}

/// Bash valid_single_line_secret: non-empty, <=512, no control chars.
fn check_secret(name: &str, v: &str) -> io::Result<()> {
    if v.is_empty() || v.len() > 512 || v.chars().any(|c| c.is_control()) {
        return Err(invalid(format!(
            "{name} missing, too long, or contains control characters"
        )));
    }
    Ok(())
}

fn check_port(proto: &str, port: u16) -> io::Result<()> {
    if port == 0 {
        return Err(invalid(format!("{proto} port must be 1-65535")));
    }
    Ok(())
}

fn check_listen(listen: &str) -> io::Result<()> {
    if listen.parse::<std::net::IpAddr>().is_err() {
        return Err(invalid(format!("listen {listen:?} is not an IP literal")));
    }
    Ok(())
}

/// Deploy tag (ABOX_DEPLOY_TAG): also becomes a registry/file stem
/// downstream, so keep it to a conservative charset.
fn check_tag(proto: &str, tag: &str) -> io::Result<()> {
    let ok = !tag.is_empty()
        && tag.len() <= 64
        && tag
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        return Err(invalid(format!("{proto} tag {tag:?} is invalid")));
    }
    Ok(())
}

fn check_uuid(proto: &str, v: &str) -> io::Result<()> {
    if !valid_uuid(v) {
        return Err(invalid(format!("{proto} uuid {v:?} is not a UUID")));
    }
    Ok(())
}

fn check_reality(proto: &str, private: &str, public: &str, short_id: &str) -> io::Result<()> {
    for (name, key) in [
        ("reality_private_key", private),
        ("reality_public_key", public),
    ] {
        if !valid_reality_key(key) {
            return Err(invalid(format!(
                "{proto} {name} missing/invalid: supply base64url X25519 key"
            )));
        }
    }
    if !valid_short_id(short_id) {
        return Err(invalid(format!(
            "{proto} short_id must be even-length hex, <=16 chars"
        )));
    }
    Ok(())
}

/// Host for a share-link authority / Clash scalar: an IP literal
/// (bare IPv6 bracketed) or a STATE_SHAPE domain (single label,
/// mixed case and trailing dot allowed), mirroring proto.rs
/// (ds101; this copy was the weaker residual). Anything else --
/// control/URI/YAML metacharacters, host:port (previously
/// mis-wrapped as IPv6), already-bracketed forms -- is rejected
/// rather than embedded raw (ds103).
fn uri_host(server: &str) -> io::Result<String> {
    if let Ok(ip) = server.parse::<std::net::IpAddr>() {
        return Ok(match ip {
            std::net::IpAddr::V6(_) => format!("[{server}]"),
            std::net::IpAddr::V4(_) => server.to_string(),
        });
    }
    if crate::domain::valid_domain(server, crate::domain::STATE_SHAPE) {
        return Ok(server.to_string());
    }
    Err(invalid(format!(
        "server {server:?} is not a valid IP or domain host"
    )))
}

// ------------------------------------------------------------ TUIC

pub const TUIC_TAG: &str = "tuic-in";
pub const TUIC_CONGESTION_CONTROLS: [&str; 3] = ["bbr", "cubic", "new_reno"];

/// Per-tag self-signed cert paths, mirroring deploy_singbox_tuic:
/// tag sanitized to [A-Za-z0-9_-] plus an 8-hex sha256 suffix so
/// distinct tags never collide on one file (clients pin/skip-verify
/// per node). Returns (key_path, certificate_path).
pub fn tuic_cert_paths(tag: &str) -> (String, String) {
    let sanitized: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let suffix = &crate::tx::sha256_hex(tag.as_bytes())[..8];
    (
        format!("/etc/sing-box/tuic-{sanitized}-{suffix}.key"),
        format!("/etc/sing-box/tuic-{sanitized}-{suffix}.crt"),
    )
}

#[derive(Clone, Debug)]
pub struct TuicSpec {
    pub tag: String,
    pub port: u16, // UDP; Bash prompt default 443
    pub uuid: String,
    pub password: String,
    /// bbr | cubic | new_reno (Bash menu 1/2/3, default bbr).
    pub congestion_control: String,
    pub sni: String,
    /// Self-signed cert/key the caller generated for this tag
    /// (see tuic_cert_paths); TUIC requires TLS.
    pub certificate_path: String,
    pub key_path: String,
    pub listen: String,
    pub server: String, // for the share link; may be empty
    /// Whole-certificate SHA256 fingerprint (colon-hex) of the
    /// self-signed cert, when the caller has generated/read it.
    /// Emitted as the TUIC link `pcs=` pin (Mihomo/Surge/Chute/
    /// Exclave verify it alongside allow_insecure; clients that
    /// ignore pcs behave exactly as before -- never claim every
    /// client is MITM-proof).
    pub cert_pin: Option<String>,
    /// Base64 SPKI SHA256 for sing-box client export
    /// (`certificate_public_key_sha256`); a different value
    /// from `cert_pin`, computed separately by the caller.
    pub spki_pin: Option<String>,
}

impl TuicSpec {
    pub fn new(port: u16, uuid: String, password: String, sni: String) -> Self {
        let (key_path, certificate_path) = tuic_cert_paths(TUIC_TAG);
        TuicSpec {
            tag: TUIC_TAG.into(),
            port,
            uuid,
            password,
            congestion_control: "bbr".into(),
            sni,
            certificate_path,
            key_path,
            listen: "::".into(),
            server: String::new(),
            cert_pin: None,
            spki_pin: None,
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        check_tag("tuic", &self.tag)?;
        check_port("tuic", self.port)?;
        check_uuid("tuic", &self.uuid)?;
        check_secret("tuic password", &self.password)?;
        if !TUIC_CONGESTION_CONTROLS.contains(&self.congestion_control.as_str()) {
            return Err(invalid(format!(
                "tuic congestion_control {:?} not in bbr|cubic|new_reno",
                self.congestion_control
            )));
        }
        check_sni("tuic", &self.sni)?;
        for (name, path) in [
            ("certificate_path", &self.certificate_path),
            ("key_path", &self.key_path),
        ] {
            if !path.starts_with('/') || path.chars().any(|c| c.is_control()) {
                return Err(invalid(format!(
                    "tuic {name} {path:?} must be an absolute path"
                )));
            }
        }
        // F3/v207: pin format gate -- a garbage pin emitted raw
        // lets clients silently ignore it and fall back to
        // unverified allow_insecure while notes claim a pin.
        if let Some(pin) = &self.cert_pin {
            if !pin.trim().is_empty() && crate::cert::normalize_pin(pin.trim()).is_none() {
                return Err(invalid(
                    "tuic cert_pin is not a SHA256 colon-hex fingerprint",
                ));
            }
        }
        if let Some(pin) = &self.spki_pin {
            let p = pin.trim();
            let ok = p.len() == 44
                && p.ends_with('=')
                && p[..43]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
            if !p.is_empty() && !ok {
                return Err(invalid("tuic spki_pin is not a base64 SHA256 (44 chars)"));
            }
        }
        // L7: server (link/outbound host) and cert!=key, spki pin
        // must really decode to 32 bytes (shape alone let a
        // non-canonical pin through).
        if !self.server.is_empty() {
            uri_host(&self.server)?;
        }
        if self.certificate_path == self.key_path {
            return Err(invalid("tuic certificate_path == key_path"));
        }
        if let Some(pin) = &self.spki_pin {
            let p = pin.trim();
            if !p.is_empty() && crate::core::base64_decode(p).map(|b| b.len()) != Some(32) {
                return Err(invalid("tuic spki_pin does not decode to 32 bytes"));
            }
        }
        check_listen(&self.listen)
    }

    /// Inbound object identical in shape to the Bash jq generator.
    pub fn inbound(&self) -> io::Result<Value> {
        self.validate()?;
        Ok(json!({
            "type": "tuic",
            "tag": self.tag,
            "listen": self.listen,
            "listen_port": self.port,
            "users": [{"uuid": self.uuid, "password": self.password}],
            "congestion_control": self.congestion_control,
            "tls": {
                "enabled": true,
                "server_name": self.sni.to_ascii_lowercase(),
                "alpn": ["h3"],
                "certificate_path": self.certificate_path,
                "key_path": self.key_path
            }
        }))
    }

    /// tuic://<uuid>:<pass>@<host>:<port>?congestion_control=<cc>
    /// &alpn=h3&sni=<sni>&allow_insecure=1[&pcs=<cert-pin>]#TUIC
    /// allow_insecure because the cert is self-signed; pcs pins
    /// the certificate fingerprint for clients that verify it
    /// (Hy2 insecure=1+pinSHA256 parity, v206 decision).
    pub fn link(&self) -> io::Result<Option<String>> {
        self.validate()?;
        if self.server.is_empty() {
            return Ok(None);
        }
        let pcs = match &self.cert_pin {
            Some(pin) if !pin.trim().is_empty() => format!(
                "&pcs={}",
                pct_encode(&crate::cert::normalize_pin(pin.trim()).unwrap_or_default())
            ),
            _ => String::new(),
        };
        Ok(Some(format!(
            "tuic://{}:{}@{}:{}?congestion_control={}&alpn=h3&sni={}&allow_insecure=1{pcs}#TUIC",
            self.uuid,
            pct_encode(&self.password),
            uri_host(&self.server)?,
            self.port,
            self.congestion_control,
            self.sni.to_ascii_lowercase()
        )))
    }

    /// sing-box client outbound for this node. Self-signed TLS
    /// stays `insecure: true` (no CA chain to verify) but the
    /// SPKI pin anchors the exact key when known; without a
    /// known pin the field is omitted, never faked from the
    /// certificate fingerprint.
    pub fn singbox_outbound(&self) -> io::Result<Value> {
        self.validate()?;
        let mut tls = json!({
            "enabled": true,
            "server_name": self.sni.to_ascii_lowercase(),
            "insecure": true,
            "alpn": ["h3"]
        });
        if let Some(pin) = &self.spki_pin {
            if !pin.trim().is_empty() {
                tls["certificate_public_key_sha256"] = json!([pin.trim()]);
            }
        }
        Ok(json!({
            "type": "tuic",
            "tag": "tuic-out",
            "server": self.server,
            "server_port": self.port,
            "uuid": self.uuid,
            "password": self.password,
            "congestion_control": self.congestion_control,
            "tls": tls
        }))
    }
}

// ------------------------------------------------------------ AnyTLS

pub const ANYTLS_TAG: &str = "anytls-in";

/// AnyTLS + REALITY (sing-box only; Xray has no AnyTLS inbound).
/// No padding_scheme is emitted: Bash relies on the sing-box
/// default scheme, and the share link carries none either.
#[derive(Clone, Debug)]
pub struct AnyTlsSpec {
    pub tag: String,
    pub port: u16, // TCP; Bash prompt default 443
    pub password: String,
    pub sni: String,
    pub reality_private_key: String,
    pub reality_public_key: String, // link only
    pub short_id: String,
    pub listen: String,
    pub server: String,
}

impl AnyTlsSpec {
    pub fn validate(&self) -> io::Result<()> {
        check_tag("anytls", &self.tag)?;
        check_port("anytls", self.port)?;
        check_secret("anytls password", &self.password)?;
        check_sni("anytls", &self.sni)?;
        check_reality(
            "anytls",
            &self.reality_private_key,
            &self.reality_public_key,
            &self.short_id,
        )?;
        check_listen(&self.listen)
    }

    pub fn inbound(&self) -> io::Result<Value> {
        self.validate()?;
        let sni = self.sni.to_ascii_lowercase();
        Ok(json!({
            "type": "anytls",
            "tag": self.tag,
            "listen": self.listen,
            "listen_port": self.port,
            "users": [{"name": "main", "password": self.password}],
            "tls": {
                "enabled": true,
                "server_name": sni,
                "reality": {
                    "enabled": true,
                    "handshake": {"server": sni, "server_port": 443},
                    "private_key": self.reality_private_key,
                    "short_id": [self.short_id]
                }
            }
        }))
    }

    /// anytls://<pass>@<host>:<port>?security=reality&sni=<sni>
    /// &fp=chrome&pbk=<pbk>&sid=<sid>#AnyTLS-Reality
    pub fn link(&self) -> io::Result<Option<String>> {
        self.validate()?;
        if self.server.is_empty() {
            return Ok(None);
        }
        Ok(Some(format!(
            "anytls://{}@{}:{}?security=reality&sni={}&fp=chrome&pbk={}&sid={}#AnyTLS-Reality",
            pct_encode(&self.password),
            uri_host(&self.server)?,
            self.port,
            self.sni.to_ascii_lowercase(),
            pct_encode(&self.reality_public_key),
            pct_encode(&self.short_id)
        )))
    }
}

// ------------------------------------------------------------ ShadowTLS

pub const SHADOWTLS_TAG: &str = "shadowtls-in";
pub const SHADOWTLS_SS_METHOD: &str = "2022-blake3-aes-128-gcm";

/// ShadowTLS v3 (strict_mode) detouring to a loopback-only
/// SS-2022 inbound with no listen_port of its own (reachable only
/// through the detour). Two inbounds, generated as a pair.
#[derive(Clone, Debug)]
pub struct ShadowTlsSpec {
    pub tag: String,
    pub port: u16, // TCP; Bash prompt default 443
    /// ShadowTLS user password (plugin password in the link).
    pub password: String,
    /// Inner SS-2022 password: base64 of exactly 16 bytes
    /// (Bash: openssl rand -base64 16), as aes-128 requires.
    pub inner_password: String,
    /// Handshake SNI (real TLS site the handshake mimics).
    pub sni: String,
    pub listen: String,
    pub server: String,
}

impl ShadowTlsSpec {
    /// Bash: shadowtls-in -> shadowtls-ss, any other tag T -> T-ss.
    pub fn inner_tag(&self) -> String {
        if self.tag == SHADOWTLS_TAG {
            "shadowtls-ss".into()
        } else {
            format!("{}-ss", self.tag)
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        check_tag("shadowtls", &self.tag)?;
        check_port("shadowtls", self.port)?;
        check_secret("shadowtls password", &self.password)?;
        match base64_decode(&self.inner_password).map(|b| b.len()) {
            Some(16) => {}
            _ => {
                return Err(invalid(
                    "shadowtls inner_password must be base64 of 16 bytes (2022-blake3-aes-128-gcm)",
                ))
            }
        }
        check_sni("shadowtls", &self.sni)?;
        check_listen(&self.listen)
    }

    /// [shadowtls inbound, shadowsocks detour inbound], Bash shape.
    pub fn inbounds(&self) -> io::Result<Vec<Value>> {
        self.validate()?;
        Ok(vec![
            json!({
                "type": "shadowtls",
                "tag": self.tag,
                "listen": self.listen,
                "listen_port": self.port,
                "version": 3,
                "strict_mode": true,
                "users": [{"password": self.password}],
                "handshake": {
                    "server": self.sni.to_ascii_lowercase(),
                    "server_port": 443
                },
                "detour": self.inner_tag()
            }),
            json!({
                "type": "shadowsocks",
                "tag": self.inner_tag(),
                "listen": "127.0.0.1",
                "network": "tcp",
                "method": SHADOWTLS_SS_METHOD,
                "password": self.inner_password,
                "multiplex": {"enabled": true, "padding": true}
            }),
        ])
    }

    /// ss://method:pct(inner)@host:port
    ///   ?shadow-tls=base64({"version":"3","host":sni,"password":pw})
    ///   #ShadowTLS
    /// v232: plain SIP002 SS2022 userinfo. The `shadow-tls=`
    /// plugin parameter is the Shadowrocket dialect (other
    /// clients use plugin=shadow-tls;... or native fields).
    /// The plugin JSON is built by hand to keep Bash's jq key
    /// order (version, host, password) byte-for-byte.
    pub fn link(&self) -> io::Result<Option<String>> {
        self.validate()?;
        if self.server.is_empty() {
            return Ok(None);
        }
        let userinfo = format!(
            "{}@{}:{}",
            crate::core::ss_link_userinfo(SHADOWTLS_SS_METHOD, &self.inner_password),
            uri_host(&self.server)?,
            self.port
        );
        let plugin_json = format!(
            "{{\"version\":\"3\",\"host\":{},\"password\":{}}}",
            serde_json::to_string(&self.sni.to_ascii_lowercase()).map_err(io::Error::other)?,
            serde_json::to_string(&self.password).map_err(io::Error::other)?
        );
        let plugin_b64 = base64_encode(plugin_json.as_bytes());
        Ok(Some(format!(
            "ss://{userinfo}?shadow-tls={plugin_b64}#ShadowTLS"
        )))
    }

    /// The Clash line Bash prints next to the link (single-quoted
    /// YAML scalars, embedded quotes doubled).
    pub fn clash_line(&self) -> io::Result<Option<String>> {
        self.validate()?;
        if self.server.is_empty() {
            return Ok(None);
        }
        let q = |v: &str| format!("'{}'", v.replace('\'', "''"));
        // Same host validation as the share link, then single-quoted
        // like every other scalar: a bare server containing YAML
        // flow metacharacters (`,`/`}`/newline) would otherwise
        // break or inject into the flow mapping, and a bare IPv6
        // literal would parse as a flow sequence.
        // M11: Clash server is a bare host; IPv6 must not carry
        // the URI brackets uri_host adds for share links.
        let host = uri_host(&self.server)?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(&host)
            .to_string();
        Ok(Some(format!(
            "Clash: - {{name: \"ShadowTLS\", type: ss, server: {}, port: {}, \
             cipher: {SHADOWTLS_SS_METHOD}, password: {}, plugin: shadow-tls, \
             client-fingerprint: chrome, plugin-opts: {{host: {}, password: {}, version: 3}}}}",
            q(&host),
            self.port,
            q(&self.inner_password),
            q(&self.sni.to_ascii_lowercase()),
            q(&self.password)
        )))
    }
}

// ------------------------------------------------------------ Snell

pub const SNELL_TAG: &str = "snell-in";
/// Snell v6 inbound needs sing-box >= 1.14.0 (Bash refuses older).
pub const SNELL_MIN_SINGBOX: &str = "1.14.0";

/// Snell v6 (sing-box only). Single-user PSK auth, no TLS cert;
/// listens on TCP and UDP on the same port. Clients on Snell
/// v1-v4 cannot connect (different wire protocol).
#[derive(Clone, Debug)]
pub struct SnellSpec {
    pub tag: String,
    pub port: u16, // TCP+UDP; Bash offers a random 20000-55000 default
    /// PSK, 12..=255 bytes (v6 range; Bash generates a UUID).
    pub psk: String,
    pub listen: String,
    pub server: String,
}

impl SnellSpec {
    pub fn validate(&self) -> io::Result<()> {
        check_tag("snell", &self.tag)?;
        check_port("snell", self.port)?;
        if !(12..=255).contains(&self.psk.len())
            || self
                .psk
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid(
                "snell psk must be 12-255 bytes without whitespace/control",
            ));
        }
        check_listen(&self.listen)
    }

    pub fn inbound(&self) -> io::Result<Value> {
        self.validate()?;
        Ok(json!({
            "type": "snell",
            "tag": self.tag,
            "listen": self.listen,
            "listen_port": self.port,
            "version": 6,
            "psk": self.psk,
            "mode": "default"
        }))
    }

    /// Bash snell_links_for: [standard snell:// URI (Throne /
    /// sing-box clients), base64 form Shadowrocket expects].
    /// The PSK is percent-encoded in line 1 (identity for the
    /// UUID PSKs Bash generates) and raw inside line 2's base64.
    pub fn links(&self) -> io::Result<Option<[String; 2]>> {
        self.validate()?;
        if self.server.is_empty() {
            return Ok(None);
        }
        let host = uri_host(&self.server)?;
        let line1 = format!(
            "snell://{}@{}:{}?version=6&reuse=true&mode=default#Snell-V6",
            pct_encode(&self.psk),
            host,
            self.port
        );
        let b64 = base64_encode(
            format!("chacha20-ietf-poly1305:{}@{}:{}", self.psk, host, self.port).as_bytes(),
        );
        let line2 = format!("snell://{b64}?tfo=1&version=6&reuse=1&mode=default&udp=1#Snell-V6");
        Ok(Some([line1, line2]))
    }
}

// ------------------------------------------------------------ VLESS ENC

/// ML-KEM-768 native-encryption descriptor pair from
/// `xray vlessenc` (2nd pair; the 1st is the X25519 short key
/// and must not be mixed in). Generated once by the installed
/// Xray binary, never rotated; disable removes only inbounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncPair {
    /// Server side: mlkem768x25519plus.native.600s.<key>
    pub decryption: String,
    /// Client side: mlkem768x25519plus.native.0rtt.<key>
    pub encryption: String,
}

/// Bash _vless_enc_desc_valid.
pub fn vless_enc_desc_valid(value: &str, kind: &str) -> bool {
    let prefix = match kind {
        "600s" => "mlkem768x25519plus.native.600s.",
        "0rtt" => "mlkem768x25519plus.native.0rtt.",
        _ => return false,
    };
    match value.strip_prefix(prefix) {
        Some(rest) => {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }
        None => false,
    }
}

impl EncPair {
    pub fn validate(&self) -> io::Result<()> {
        if !vless_enc_desc_valid(&self.decryption, "600s") {
            return Err(invalid(
                "vless-enc decryption descriptor invalid (want mlkem768x25519plus.native.600s.*)",
            ));
        }
        if !vless_enc_desc_valid(&self.encryption, "0rtt") {
            return Err(invalid(
                "vless-enc encryption descriptor invalid (want mlkem768x25519plus.native.0rtt.*)",
            ));
        }
        Ok(())
    }

    /// Pair-file body (/etc/ddr/.vless-enc-pair, mode 600).
    pub fn render_pair_file(&self) -> io::Result<String> {
        self.validate()?;
        Ok(format!(
            "decryption={}\nencryption={}\n",
            self.decryption, self.encryption
        ))
    }

    /// Bash vless_enc_load_pair parsing: first decryption= /
    /// encryption= line wins, both must be well-formed.
    pub fn parse_pair_file(text: &str) -> io::Result<EncPair> {
        let get = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or_default()
                .to_string()
        };
        let pair = EncPair {
            decryption: get("decryption="),
            encryption: get("encryption="),
        };
        pair.validate()?;
        Ok(pair)
    }

    /// Bash _vless_enc_pick_pair: the 2nd `"decryption": "..."` /
    /// `"encryption": "..."` occurrence in `xray vlessenc` output.
    pub fn pick_from_vlessenc_output(output: &str) -> io::Result<EncPair> {
        fn nth_value(output: &str, key: &str, n: usize) -> Option<String> {
            let needle = format!("\"{key}\": \"");
            let mut rest = output;
            for _ in 0..n {
                // Re-searching from the previous value start is safe:
                // a descriptor contains no quote, so it cannot
                // contain the needle (matching Bash grep -o).
                let at = rest.find(&needle)? + needle.len();
                rest = &rest[at..];
            }
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        }
        let pair = EncPair {
            decryption: nth_value(output, "decryption", 2).unwrap_or_default(),
            encryption: nth_value(output, "encryption", 2).unwrap_or_default(),
        };
        pair.validate()?;
        Ok(pair)
    }
}

/// VLESS native encryption, explicit opt-in only: separate
/// vision-enc / xhttp-enc inbounds on distinct ports. The
/// existing decryption:"none" inbounds and their compatible
/// links are never touched; ENC links are Xray-only (no Clash
/// block -- Mihomo unverified).
#[derive(Clone, Debug)]
pub struct VlessEncSpec {
    pub uuid: String,
    pub sni: String,
    pub reality_private_key: String,
    pub reality_public_key: String, // links only
    pub short_id: String,
    pub listen: String,
    pub server: String,
    pub pair: EncPair,
    /// Vision-ENC leg port; None = leg not built (e.g. no
    /// VISION/ALL/VLESS_SS template in the live config).
    pub vision_port: Option<u16>,
    /// XHTTP-ENC leg port; None = leg not built.
    pub xhttp_port: Option<u16>,
    /// XHTTP path; Bash default /xhttp (live inbound may differ).
    pub xhttp_path: String,
}

impl VlessEncSpec {
    pub fn validate(&self) -> io::Result<()> {
        check_uuid("vless-enc", &self.uuid)?;
        check_sni("vless-enc", &self.sni)?;
        check_reality(
            "vless-enc",
            &self.reality_private_key,
            &self.reality_public_key,
            &self.short_id,
        )?;
        check_listen(&self.listen)?;
        self.pair.validate()?;
        if self.vision_port.is_none() && self.xhttp_port.is_none() {
            return Err(invalid(
                "vless-enc needs at least one leg (vision_port or xhttp_port)",
            ));
        }
        for (name, port) in [
            ("vision_port", self.vision_port),
            ("xhttp_port", self.xhttp_port),
        ] {
            if port == Some(0) {
                return Err(invalid(format!("vless-enc {name} must be 1-65535")));
            }
        }
        if self.vision_port.is_some() && self.vision_port == self.xhttp_port {
            return Err(invalid("vless-enc vision_port and xhttp_port must differ"));
        }
        if !self.xhttp_path.starts_with('/')
            || self
                .xhttp_path
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\\'))
        {
            return Err(invalid(format!(
                "vless-enc xhttp_path {:?} is invalid",
                self.xhttp_path
            )));
        }
        Ok(())
    }

    fn reality_stream(&self, network: &str) -> Value {
        let sni = self.sni.to_ascii_lowercase();
        let mut ss = json!({
            "network": network,
            "security": "reality",
            "realitySettings": {
                "target": format!("{sni}:443"),
                "serverNames": [sni],
                "privateKey": self.reality_private_key,
                "shortIds": [self.short_id],
                "minClientVer": "1.8.2"
            }
        });
        if network == "xhttp" {
            ss["xhttpSettings"] = json!({"mode": "auto", "path": self.xhttp_path});
        }
        ss
    }

    /// [vision-enc?, xhttp-enc?] in Bash build_xray_config shape.
    pub fn inbounds(&self) -> io::Result<Vec<Value>> {
        self.validate()?;
        let sniffing = json!({
            "enabled": true,
            "destOverride": ["http", "tls", "quic"],
            "routeOnly": true
        });
        let mut out = Vec::new();
        if let Some(port) = self.vision_port {
            out.push(json!({
                "listen": self.listen,
                "port": port,
                "protocol": "vless",
                "tag": "vision-enc",
                "settings": {
                    "clients": [{
                        "id": self.uuid,
                        "flow": "xtls-rprx-vision",
                        "email": "vision-enc/main"
                    }],
                    "decryption": self.pair.decryption
                },
                "streamSettings": self.reality_stream("tcp"),
                "sniffing": sniffing
            }));
        }
        if let Some(port) = self.xhttp_port {
            out.push(json!({
                "listen": self.listen,
                "port": port,
                "protocol": "vless",
                "tag": "xhttp-enc",
                "settings": {
                    "clients": [{"id": self.uuid, "email": "xhttp-enc/main"}],
                    "decryption": self.pair.decryption
                },
                "streamSettings": self.reality_stream("xhttp"),
                "sniffing": sniffing
            }));
        }
        Ok(out)
    }

    /// Share links in 10-users-dns.sh shape (encryption=<client
    /// descriptor> instead of none; fragment <tag>-<name>).
    pub fn links(&self, name: &str) -> io::Result<Option<Vec<String>>> {
        self.validate()?;
        if self.server.is_empty() {
            return Ok(None);
        }
        let host = uri_host(&self.server)?;
        let sni = self.sni.to_ascii_lowercase();
        let enc = pct_encode(&self.pair.encryption);
        let mut out = Vec::new();
        if let Some(port) = self.vision_port {
            out.push(format!(
                "vless://{}@{}:{}?encryption={enc}&flow=xtls-rprx-vision&security=reality\
                 &sni={sni}&fp=chrome&pbk={}&sid={}&type=tcp#vision-enc-{}",
                pct_encode(&self.uuid),
                host,
                port,
                self.reality_public_key,
                self.short_id,
                pct_encode(name)
            ));
        }
        if let Some(port) = self.xhttp_port {
            out.push(format!(
                "vless://{}@{}:{}?encryption={enc}&security=reality&sni={sni}&fp=chrome\
                 &pbk={}&sid={}&type=xhttp&host={sni}&path={}&mode=stream-one#xhttp-enc-{}",
                pct_encode(&self.uuid),
                host,
                port,
                self.reality_public_key,
                self.short_id,
                pct_encode(&self.xhttp_path),
                pct_encode(name)
            ));
        }
        Ok(Some(out))
    }
}

/// Bash _vless_enc_build_inbounds: clone the live config's exact
/// `vision` / `xhttp` inbounds (same Reality keypair/SNI/short-id
/// and every other field), retag to vision-enc / xhttp-enc, set
/// the ENC port, pair decryption and enc email. A leg whose port
/// is None or whose template is absent is skipped. The input
/// config is never mutated. Deviation (fail-closed): a template
/// without settings.clients[0] is an error here, where Bash jq
/// would synthesize the structure and let `xray -test` reject it.
pub fn build_enc_inbounds_from_templates(
    cfg: &Value,
    pair: &EncPair,
    vision_port: Option<u16>,
    xhttp_port: Option<u16>,
) -> io::Result<Vec<Value>> {
    pair.validate()?;
    if vision_port == Some(0) || xhttp_port == Some(0) {
        return Err(invalid("vless-enc port must be 1-65535"));
    }
    if vision_port.is_some() && vision_port == xhttp_port {
        return Err(invalid("vless-enc vision_port and xhttp_port must differ"));
    }
    let inbounds = cfg
        .get("inbounds")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "xray config has no inbounds array",
            )
        })?;
    let mut out = Vec::new();
    // Bash tag is `vision`; the Rust deploy writes `vless-in`.
    for (template_tags, enc_tag, port) in [
        (&["vision", "vless-in"][..], "vision-enc", vision_port),
        (&["xhttp"][..], "xhttp-enc", xhttp_port),
    ] {
        let Some(port) = port else { continue };
        let Some(template) = inbounds.iter().find(|i| {
            i.get("tag")
                .and_then(|v| v.as_str())
                .is_some_and(|tag| template_tags.contains(&tag))
        }) else {
            continue;
        };
        let template_tag = template_tags[0];
        if template.get("protocol").and_then(|v| v.as_str()) != Some("vless") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{template_tag} template inbound is not vless; refusing ENC clone"),
            ));
        }
        let mut inbound = template.clone();
        let obj = inbound.as_object_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{template_tag} inbound is not an object"),
            )
        })?;
        obj.insert("tag".into(), json!(enc_tag));
        obj.insert("port".into(), json!(port));
        let settings = obj
            .get_mut("settings")
            .and_then(|v| v.as_object_mut())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{template_tag} inbound has no settings object"),
                )
            })?;
        let clients = settings
            .get_mut("clients")
            .and_then(|v| v.as_array_mut())
            .filter(|c| !c.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{template_tag} inbound has no settings.clients[0]"),
                )
            })?;
        // N-20: clone ONLY the main client. Registry users on
        // the template inbound must not silently gain ENC
        // access (their uuids/emails rode along verbatim).
        let mut main_client = clients[0].clone();
        let first = main_client.as_object_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{template_tag} settings.clients[0] is not an object"),
            )
        })?;
        first.insert("email".into(), json!(format!("{enc_tag}/main")));
        settings.insert("clients".into(), json!([main_client]));
        settings.insert("decryption".into(), json!(pair.decryption));
        out.push(inbound);
    }
    Ok(out)
}

// ------------------------------------------------------------ WARP routing merge
//
// Foreign-rule preservation for WARP/split routing, mirroring Bash
// routing_apply_live (08-argo-traffic.sh) + routing_rules_del_owner
// (15-fusion.sh). Two layers, both pure:
//
// 1. State layer (`merge_routing_state_rules`): the routing-state
//    rule list carries an `owner` per rule ("preset:warp",
//    "preset:split:<name>", "custom", "manual", ...). Re-applying a
//    preset replaces only that owner's rules; every foreign rule
//    keeps its content and relative order.
// 2. Config layer (`merge_managed_config_rules`): live Xray
//    routing.rules / sing-box route.rules carry no owner, so managed
//    rules are identified by exact JSON equality against the
//    previously-applied set -- exactly Bash's $prevr mechanism.
//    Anything not previously applied by us is foreign and survives,
//    including a hand-written rule that happens to equal a new
//    managed rule (Bash audit G5-9 "absorbed" set).
//
// The caller owns IO: read state + live configs, call these, write
// back, persist `absorbed` alongside the applied record and pass it
// in again next time (without it, an absorbed hand-written rule is
// indistinguishable from a managed one on the next apply).

/// Owners the WARP/split presets manage. Exact-owner replacement
/// still applies per owner (re-applying "preset:warp" must not eat
/// "preset:split:ai" rules); this predicate is for callers deciding
/// whether a rule is preset-managed at all.
pub fn is_warp_managed_owner(owner: &str) -> bool {
    owner == "preset:warp" || owner.starts_with("preset:split:")
}

/// State-layer merge: replace `owner`'s rules with `new_rules`,
/// spliced in where the first replaced rule sat (appended when the
/// owner had none). Foreign rules (any other owner, or a missing
/// owner field = Bash "custom") keep content and relative order.
/// `order` is renumbered to position, as Bash does after
/// routing_rules_del_owner / routing_rule_move. Empty `new_rules`
/// removes just that owner (WARP undeploy).
pub fn merge_routing_state_rules(
    existing: &[Value],
    owner: &str,
    new_rules: &[Value],
) -> Vec<Value> {
    let is_owned = |r: &Value| r.get("owner").and_then(|v| v.as_str()) == Some(owner);
    let splice = existing.iter().position(&is_owned);
    let mut kept: Vec<Value> = existing.iter().filter(|r| !is_owned(r)).cloned().collect();
    // All rules before the first owned one are foreign, so the
    // splice index in `existing` is also the index in `kept`.
    let at = splice.unwrap_or(kept.len()).min(kept.len());
    for (i, r) in new_rules.iter().enumerate() {
        kept.insert(at + i, r.clone());
    }
    for (i, r) in kept.iter_mut().enumerate() {
        if let Some(o) = r.as_object_mut() {
            o.insert("order".into(), json!(i));
        }
    }
    kept
}

/// Result of a config-layer merge: the new rule list for the live
/// config plus the updated absorbed set to persist.
#[derive(Debug, Clone, PartialEq)]
pub struct RoutingMerge {
    pub rules: Vec<Value>,
    pub absorbed: Vec<Value>,
}

/// Config-layer merge (Bash routing_apply_live rules splice):
///
/// - `existing`: live config rules (Xray routing.rules or sing-box
///   route.rules), in first-match order.
/// - `prev_managed`: rule JSON we applied last time (from the prior
///   state/applied record); these are ours to retire.
/// - `new_managed`: rule JSON for the full new managed set (all
///   owners, as rendered into this core's shape).
/// - `absorbed`: hand-written rules previously found equal to a
///   managed rule; they are foreign and must survive even when the
///   managed set later drops them. Pass the persisted set in, store
///   the returned one.
/// - `retired_outbounds`: outbound tags being retired (e.g.
///   "warp-out" on undeploy); rules pointing at them are removed
///   even if foreign, matching Bash -- the outbound is going away.
/// - `outbound_key`: "outboundTag" (Xray) or "outbound" (sing-box).
///
/// Foreign rules keep content and relative order; the new managed
/// rules splice in where the first removed rule sat. A new managed
/// rule already present as a kept foreign rule is not duplicated.
pub fn merge_managed_config_rules(
    existing: &[Value],
    prev_managed: &[Value],
    new_managed: &[Value],
    absorbed: &[Value],
    retired_outbounds: &[&str],
    outbound_key: &str,
) -> RoutingMerge {
    let is_retired = |r: &Value| -> bool {
        r.get(outbound_key)
            .and_then(|v| v.as_str())
            .map(|t| retired_outbounds.contains(&t))
            .unwrap_or(false)
    };
    // v207: occurrence-count accounting. Boolean content
    // membership lost a hand-written duplicate of an already
    // managed rule (both copies removed, one reinserted, hand
    // copy unabsorbed and gone after later managed removal).
    let count_in = |list: &[Value], r: &Value| list.iter().filter(|x| *x == r).count();
    let mut distinct: Vec<Value> = Vec::new();
    for r in existing
        .iter()
        .chain(prev_managed)
        .chain(new_managed)
        .chain(absorbed)
    {
        if !distinct.contains(r) {
            distinct.push(r.clone());
        }
    }
    // Absorbed count per distinct rule: prune stale (admin deleted
    // it / outbound retired), absorb surplus hand copies.
    let mut absorbed_all: Vec<Value> = Vec::new();
    let mut absorbed_count: Vec<usize> = Vec::new();
    for r in &distinct {
        let a = if is_retired(r) {
            0
        } else {
            let e = count_in(existing, r);
            let prev = count_in(prev_managed, r);
            let new = count_in(new_managed, r);
            let kept_absorbed = count_in(absorbed, r).min(e);
            kept_absorbed.max(e.saturating_sub(prev).min(new))
        };
        absorbed_count.push(a);
        for _ in 0..a {
            absorbed_all.push(r.clone());
        }
    }
    let idx_of = |r: &Value| distinct.iter().position(|x| x == r).unwrap_or(usize::MAX);
    // Kept quota per distinct rule.
    let mut kept_quota: Vec<usize> = distinct
        .iter()
        .enumerate()
        .map(|(i, r)| {
            if is_retired(r) {
                0
            } else {
                let e = count_in(existing, r);
                let prev = count_in(prev_managed, r);
                e.saturating_sub(prev).max(absorbed_count[i].min(e))
            }
        })
        .collect();
    let mut kept: Vec<Value> = Vec::new();
    let mut splice: Option<usize> = None;
    for r in existing {
        let i = idx_of(r);
        if i != usize::MAX && kept_quota[i] > 0 {
            kept_quota[i] -= 1;
            kept.push(r.clone());
        } else if splice.is_none() {
            splice = Some(kept.len());
        }
    }
    let at = splice.unwrap_or(kept.len()).min(kept.len());
    // Fresh managed copies: desired live = absorbed + new, minus
    // the overlap when a pre-existing hand copy first satisfies a
    // newly managed rule (prev == 0); retired never reinserted.
    let mut fresh: Vec<Value> = Vec::new();
    for (i, r) in distinct.iter().enumerate() {
        if is_retired(r) {
            continue;
        }
        let new = count_in(new_managed, r);
        if new == 0 {
            continue;
        }
        let prev = count_in(prev_managed, r);
        let e = count_in(existing, r);
        let kept_n = e.saturating_sub(prev).max(absorbed_count[i].min(e)).min(e);
        // M10 idempotent desired count. First introduction over a
        // hand copy (prev == 0) shares that copy with the managed
        // slot (overlap); afterwards live = foreign surplus +
        // new managed, never below new or the absorbed hand count
        // still present. The old absorbed+new formula duplicated
        // the rule on every re-apply after absorption.
        let overlap = if prev == 0 {
            e.saturating_sub(prev).min(new)
        } else {
            0
        };
        let desired = new
            .max(e + new - prev.min(e + new) - overlap)
            .max(absorbed_count[i].min(e));
        for _ in kept_n..desired {
            fresh.push(r.clone());
        }
    }
    // Preserve new_managed order for fresh inserts.
    let mut fresh_ordered: Vec<Value> = Vec::new();
    for r in new_managed {
        if let Some(pos) = fresh.iter().position(|x| x == r) {
            fresh_ordered.push(fresh.remove(pos));
        }
    }
    for (i, r) in fresh_ordered.into_iter().enumerate() {
        kept.insert(at + i, r);
    }
    RoutingMerge {
        rules: kept,
        absorbed: absorbed_all,
    }
}

// ------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "11111111-2222-4333-8444-555555555555";

    fn tuic() -> TuicSpec {
        let mut s = TuicSpec::new(443, UUID.into(), "p@ss word".into(), "Example.COM".into());
        s.server = "203.0.113.7".into();
        s
    }

    #[test]
    fn tuic_inbound_and_link_match_bash() {
        let s = tuic();
        let v = s.inbound().unwrap();
        assert_eq!(v["type"], json!("tuic"));
        assert_eq!(v["tag"], json!("tuic-in"));
        assert_eq!(v["listen"], json!("::"));
        assert_eq!(v["listen_port"], json!(443));
        assert_eq!(v["users"], json!([{"uuid": UUID, "password": "p@ss word"}]));
        assert_eq!(v["congestion_control"], json!("bbr"));
        assert_eq!(v["tls"]["server_name"], json!("example.com"));
        assert_eq!(v["tls"]["alpn"], json!(["h3"]));
        assert!(v["tls"]["certificate_path"]
            .as_str()
            .unwrap()
            .starts_with("/etc/sing-box/tuic-tuic-in-"));
        assert_eq!(
            s.link().unwrap().unwrap(),
            format!(
                "tuic://{UUID}:p%40ss%20word@203.0.113.7:443\
                 ?congestion_control=bbr&alpn=h3&sni=example.com&allow_insecure=1#TUIC"
            )
        );
        // Cert paths: sanitized tag + 8-hex suffix, distinct per tag.
        let (k1, c1) = tuic_cert_paths("tuic-in");
        let (k2, _) = tuic_cert_paths("tuic-in-2");
        assert!(k1.ends_with(".key") && c1.ends_with(".crt"));
        assert_ne!(k1, k2);
        let (k3, _) = tuic_cert_paths("weird/tag");
        assert!(k3.contains("tuic-weird_tag-"), "{k3}");
    }

    #[test]
    fn tuic_link_pcs_and_singbox_spki_pin() {
        // v206 TUIC decision: self-signed + fingerprint pin,
        // Hy2 parity. Link carries pcs=<cert fingerprint>;
        // sing-box outbound carries the SPKI pin (different
        // value, base64) -- never the cert fingerprint copied.
        let mut s = tuic();
        s.cert_pin = Some(vec!["AA"; 32].join(":"));
        s.spki_pin = Some(format!("{}=", "A".repeat(43)));
        let link = s.link().unwrap().unwrap();
        assert!(link.contains("&allow_insecure=1&pcs=AA%3AAA%3A"), "{link}");
        let out = s.singbox_outbound().unwrap();
        assert_eq!(out["type"], json!("tuic"));
        assert_eq!(out["tls"]["insecure"], json!(true));
        assert_eq!(
            out["tls"]["certificate_public_key_sha256"],
            json!([format!("{}=", "A".repeat(43))])
        );
        // Garbage pin: refused, never emitted raw (F3).
        let mut bad = tuic();
        bad.cert_pin = Some("AA:BB:CC".into());
        assert!(bad.link().is_err());
        bad.cert_pin = None;
        bad.spki_pin = Some("dGVzdA==".into());
        assert!(bad.singbox_outbound().is_err());
        // No pin known: link stays allow_insecure-only (compat),
        // outbound omits the SPKI field rather than faking it.
        let s2 = tuic();
        assert!(!s2.link().unwrap().unwrap().contains("pcs="));
        assert!(s2.singbox_outbound().unwrap()["tls"]
            .get("certificate_public_key_sha256")
            .is_none());
    }

    #[test]
    fn tuic_validation() {
        for cc in ["bbr", "cubic", "new_reno"] {
            let mut s = tuic();
            s.congestion_control = cc.into();
            assert!(s.inbound().is_ok(), "{cc}");
        }
        let mut s = tuic();
        s.congestion_control = "reno".into();
        assert!(s.inbound().is_err());
        let mut s = tuic();
        s.uuid = "not-a-uuid".into();
        assert!(s.inbound().is_err());
        let mut s = tuic();
        s.port = 0;
        assert!(s.inbound().is_err());
        let mut s = tuic();
        s.certificate_path = "relative.crt".into();
        assert!(s.inbound().is_err());
        let mut s = tuic();
        s.server = String::new();
        assert_eq!(s.link().unwrap(), None);
        let mut s = tuic();
        s.server = "2001:db8::1".into();
        assert!(s.link().unwrap().unwrap().contains("@[2001:db8::1]:443"));
    }

    fn anytls() -> AnyTlsSpec {
        AnyTlsSpec {
            tag: ANYTLS_TAG.into(),
            port: 443,
            password: "p@ss".into(),
            sni: "Example.COM".into(),
            reality_private_key: "A".repeat(43),
            reality_public_key: "B".repeat(43),
            short_id: "0123abcd".into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
        }
    }

    #[test]
    fn anytls_inbound_and_link_match_bash() {
        let s = anytls();
        let v = s.inbound().unwrap();
        assert_eq!(v["type"], json!("anytls"));
        assert_eq!(v["users"], json!([{"name": "main", "password": "p@ss"}]));
        assert!(v.get("padding_scheme").is_none());
        assert_eq!(
            v["tls"]["reality"],
            json!({
                "enabled": true,
                "handshake": {"server": "example.com", "server_port": 443},
                "private_key": "A".repeat(43),
                "short_id": ["0123abcd"]
            })
        );
        assert_eq!(
            s.link().unwrap().unwrap(),
            format!(
                "anytls://p%40ss@203.0.113.7:443?security=reality&sni=example.com\
                 &fp=chrome&pbk={}&sid=0123abcd#AnyTLS-Reality",
                "B".repeat(43)
            )
        );
        let mut bad = anytls();
        bad.reality_private_key = "short".into();
        assert!(bad.inbound().is_err());
        let mut bad = anytls();
        bad.short_id = "abc".into();
        assert!(bad.inbound().is_err());
    }

    fn shadowtls() -> ShadowTlsSpec {
        ShadowTlsSpec {
            tag: SHADOWTLS_TAG.into(),
            port: 443,
            password: "shadow-pw".into(),
            // base64 of 16 zero bytes
            inner_password: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
            sni: "Example.COM".into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
        }
    }

    #[test]
    fn shadowtls_pair_and_link_match_bash() {
        let s = shadowtls();
        let v = s.inbounds().unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["type"], json!("shadowtls"));
        assert_eq!(v[0]["version"], json!(3));
        assert_eq!(v[0]["strict_mode"], json!(true));
        assert_eq!(v[0]["detour"], json!("shadowtls-ss"));
        assert_eq!(
            v[0]["handshake"],
            json!({"server": "example.com", "server_port": 443})
        );
        assert_eq!(v[1]["type"], json!("shadowsocks"));
        assert_eq!(v[1]["tag"], json!("shadowtls-ss"));
        assert_eq!(v[1]["listen"], json!("127.0.0.1"));
        assert!(v[1].get("listen_port").is_none());
        assert_eq!(v[1]["method"], json!("2022-blake3-aes-128-gcm"));
        assert_eq!(v[1]["multiplex"], json!({"enabled": true, "padding": true}));
        // Decode the link back: userinfo and plugin JSON.
        let link = s.link().unwrap().unwrap();
        let (userinfo, rest) = link
            .strip_prefix("ss://")
            .unwrap()
            .split_once("?shadow-tls=")
            .unwrap();
        let plugin_b64 = rest.strip_suffix("#ShadowTLS").unwrap();
        // v232 plain SIP002: method:pct(psk)@host:port (== -> %3D%3D)
        assert_eq!(
            userinfo,
            "2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@203.0.113.7:443"
        );
        assert_eq!(
            String::from_utf8(base64_decode(plugin_b64).unwrap()).unwrap(),
            r#"{"version":"3","host":"example.com","password":"shadow-pw"}"#
        );
        assert!(s
            .clash_line()
            .unwrap()
            .unwrap()
            .contains("plugin: shadow-tls"));
        // Custom tag detours to <tag>-ss.
        let mut s2 = shadowtls();
        s2.tag = "shadowtls-in-2".into();
        assert_eq!(s2.inner_tag(), "shadowtls-in-2-ss");
        assert_eq!(
            s2.inbounds().unwrap()[0]["detour"],
            json!("shadowtls-in-2-ss")
        );
        // Inner password must be base64-16 (aes-128), not 32.
        let mut bad = shadowtls();
        bad.inner_password = base64_encode(&[0u8; 32]);
        assert!(bad.inbounds().is_err());
        let mut bad = shadowtls();
        bad.inner_password = "!!!not-base64!!!".into();
        assert!(bad.inbounds().is_err());
    }

    fn snell() -> SnellSpec {
        SnellSpec {
            tag: SNELL_TAG.into(),
            port: 35152,
            psk: UUID.into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
        }
    }

    #[test]
    fn snell_inbound_and_links_match_bash() {
        assert_eq!(SNELL_MIN_SINGBOX, "1.14.0");
        let s = snell();
        assert_eq!(
            s.inbound().unwrap(),
            json!({
                "type": "snell", "tag": "snell-in", "listen": "::",
                "listen_port": 35152, "version": 6, "psk": UUID,
                "mode": "default"
            })
        );
        let [l1, l2] = s.links().unwrap().unwrap();
        assert_eq!(
            l1,
            format!("snell://{UUID}@203.0.113.7:35152?version=6&reuse=true&mode=default#Snell-V6")
        );
        let b64 = l2
            .strip_prefix("snell://")
            .unwrap()
            .split('?')
            .next()
            .unwrap();
        assert_eq!(
            String::from_utf8(base64_decode(b64).unwrap()).unwrap(),
            format!("chacha20-ietf-poly1305:{UUID}@203.0.113.7:35152")
        );
        assert!(l2.ends_with("?tfo=1&version=6&reuse=1&mode=default&udp=1#Snell-V6"));
        for psk in ["short", &"x".repeat(256), "has space in psk!!"] {
            let mut bad = snell();
            bad.psk = psk.into();
            assert!(bad.inbound().is_err(), "psk {psk:?}");
        }
    }

    fn pair() -> EncPair {
        EncPair {
            decryption: "mlkem768x25519plus.native.600s.SERVERKEY_-1".into(),
            encryption: "mlkem768x25519plus.native.0rtt.CLIENTKEY_-2".into(),
        }
    }

    #[test]
    fn enc_pair_parse_pick_render() {
        let p = pair();
        assert_eq!(
            EncPair::parse_pair_file(&p.render_pair_file().unwrap()).unwrap(),
            p
        );
        // First line wins; junk lines ignored (Bash grep|head -1).
        let text = format!(
            "note=x\ndecryption={}\ndecryption=mlkem768x25519plus.native.600s.OTHER\nencryption={}\n",
            p.decryption, p.encryption
        );
        assert_eq!(EncPair::parse_pair_file(&text).unwrap(), p);
        // Swapped 600s/0rtt and the 1st (X25519) pair shape refuse.
        let swapped = EncPair {
            decryption: p.encryption.clone(),
            encryption: p.decryption.clone(),
        };
        assert!(swapped.validate().is_err());
        assert!(!vless_enc_desc_valid(
            "mlkem768x25519plus.native.600s.",
            "600s"
        ));
        assert!(!vless_enc_desc_valid(&p.decryption, "bogus"));
        // Pick the 2nd pair out of `xray vlessenc`-shaped output.
        let out = format!(
            "{{\n  \"decryption\": \"mlkem768x25519plus.native.600s.FIRST\",\n\
             \x20 \"encryption\": \"mlkem768x25519plus.native.0rtt.FIRST\"\n}}\n\
             {{\n  \"decryption\": \"{}\",\n  \"encryption\": \"{}\"\n}}\n",
            p.decryption, p.encryption
        );
        assert_eq!(EncPair::pick_from_vlessenc_output(&out).unwrap(), p);
        // Only one pair present: refuse, never fall back to the 1st.
        let one = format!(
            "\"decryption\": \"{}\"\n\"encryption\": \"{}\"",
            p.decryption, p.encryption
        );
        assert!(EncPair::pick_from_vlessenc_output(&one).is_err());
    }

    fn enc_spec() -> VlessEncSpec {
        VlessEncSpec {
            uuid: UUID.into(),
            sni: "Example.COM".into(),
            reality_private_key: "A".repeat(43),
            reality_public_key: "B".repeat(43),
            short_id: "0123abcd".into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
            pair: pair(),
            vision_port: Some(23456),
            xhttp_port: Some(34567),
            xhttp_path: "/xhttp".into(),
        }
    }

    #[test]
    fn vless_enc_inbounds_and_links_match_bash() {
        let s = enc_spec();
        let v = s.inbounds().unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["tag"], json!("vision-enc"));
        assert_eq!(v[0]["port"], json!(23456));
        assert_eq!(v[0]["protocol"], json!("vless"));
        assert_eq!(
            v[0]["settings"]["clients"][0],
            json!({"id": UUID, "flow": "xtls-rprx-vision", "email": "vision-enc/main"})
        );
        assert_eq!(v[0]["settings"]["decryption"], json!(pair().decryption));
        assert_eq!(v[0]["streamSettings"]["network"], json!("tcp"));
        assert_eq!(v[1]["tag"], json!("xhttp-enc"));
        assert_eq!(
            v[1]["settings"]["clients"][0]["email"],
            json!("xhttp-enc/main")
        );
        assert!(v[1]["settings"]["clients"][0].get("flow").is_none());
        assert_eq!(
            v[1]["streamSettings"]["xhttpSettings"],
            json!({"mode": "auto", "path": "/xhttp"})
        );
        let links = s.links("main").unwrap().unwrap();
        assert_eq!(
            links[0],
            format!(
                "vless://{UUID}@203.0.113.7:23456?encryption={}&flow=xtls-rprx-vision\
                 &security=reality&sni=example.com&fp=chrome&pbk={}&sid=0123abcd\
                 &type=tcp#vision-enc-main",
                pair().encryption,
                "B".repeat(43)
            )
        );
        assert!(
            links[1].contains(
                "&type=xhttp&host=example.com&path=%2Fxhttp&mode=stream-one#xhttp-enc-main"
            ),
            "{}",
            links[1]
        );
        // Single-leg and validation gates.
        let mut one = enc_spec();
        one.xhttp_port = None;
        assert_eq!(one.inbounds().unwrap().len(), 1);
        let mut none = enc_spec();
        none.vision_port = None;
        none.xhttp_port = None;
        assert!(none.inbounds().is_err());
        let mut dup = enc_spec();
        dup.xhttp_port = dup.vision_port;
        assert!(dup.inbounds().is_err());
        let mut bad = enc_spec();
        bad.pair.encryption = "none".into();
        assert!(bad.inbounds().is_err());
    }

    #[test]
    fn enc_from_templates_clones_and_never_mutates() {
        let cfg = json!({"inbounds": [
            {"tag": "vision", "port": 443, "protocol": "vless",
             "settings": {"clients": [
                 {"id": UUID, "flow": "xtls-rprx-vision", "email": "vision/main"},
                 {"id": UUID, "email": "vision/alice"}],
                 "decryption": "none"},
             "streamSettings": {"network": "tcp", "security": "reality"}},
            {"tag": "ss", "port": 8443, "protocol": "shadowsocks"}
        ]});
        let before = cfg.clone();
        let out =
            build_enc_inbounds_from_templates(&cfg, &pair(), Some(23456), Some(34567)).unwrap();
        // xhttp template absent: that leg is skipped, not an error.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["tag"], json!("vision-enc"));
        assert_eq!(out[0]["port"], json!(23456));
        assert_eq!(out[0]["settings"]["decryption"], json!(pair().decryption));
        assert_eq!(
            out[0]["settings"]["clients"][0]["email"],
            json!("vision-enc/main")
        );
        // N-20: registry clients do NOT ride along into ENC.
        assert_eq!(out[0]["settings"]["clients"].as_array().unwrap().len(), 1);
        assert_eq!(cfg, before, "input config must not be mutated");
        // No legs requested: empty, templates not consulted.
        assert!(build_enc_inbounds_from_templates(&cfg, &pair(), None, None)
            .unwrap()
            .is_empty());
        // Broken template fails closed.
        let broken = json!({"inbounds": [{"tag": "vision", "port": 443}]});
        assert!(build_enc_inbounds_from_templates(&broken, &pair(), Some(1), None).is_err());
        assert!(build_enc_inbounds_from_templates(&json!({}), &pair(), Some(1), None).is_err());
    }

    // ---- WARP foreign routing-rule preservation (leg B) ----
    fn srule(id: &str, owner: &str) -> Value {
        json!({"id": id, "owner": owner, "order": 99,
               "xray_rule": {"type":"field","outboundTag":owner},
               "singbox_rule": {"outbound": owner}})
    }
    fn ids(rules: &[Value]) -> Vec<&str> {
        rules.iter().map(|r| r["id"].as_str().unwrap()).collect()
    }

    #[test]
    fn warp_state_merge_replaces_only_owner_foreign_order_kept() {
        let cur = vec![
            srule("f1", "custom"),
            srule("w1", "preset:warp"),
            srule("f2", "preset:split:ai"),
            srule("w2", "preset:warp"),
            srule("f3", "manual"),
        ];
        let out = merge_routing_state_rules(&cur, "preset:warp", &[srule("w3", "preset:warp")]);
        // New managed spliced where the first old managed rule sat;
        // foreign rules keep content and relative order.
        assert_eq!(ids(&out), vec!["f1", "w3", "f2", "f3"]);
        assert_eq!(out[0]["xray_rule"], cur[0]["xray_rule"]);
        assert_eq!(out[2]["owner"], json!("preset:split:ai"));
        // order renumbered to position (Bash routing_rules_del_owner).
        for (i, r) in out.iter().enumerate() {
            assert_eq!(r["order"], json!(i));
        }
        // Empty new set = remove only that owner (warp undeploy).
        let out = merge_routing_state_rules(&cur, "preset:warp", &[]);
        assert_eq!(ids(&out), vec!["f1", "f2", "f3"]);
        // Owner not present: appended, foreign untouched.
        let out =
            merge_routing_state_rules(&cur[..1], "preset:warp", &[srule("w9", "preset:warp")]);
        assert_eq!(ids(&out), vec!["f1", "w9"]);
        // Missing owner field counts as foreign "custom", never eaten.
        let anon = json!({"id": "a1", "xray_rule": {"outboundTag": "direct"}});
        let out = merge_routing_state_rules(&[anon], "preset:warp", &[]);
        assert_eq!(ids(&out), vec!["a1"]);
        assert!(is_warp_managed_owner("preset:warp"));
        assert!(is_warp_managed_owner("preset:split:ai"));
        assert!(!is_warp_managed_owner("custom"));
        assert!(!is_warp_managed_owner("manual"));
    }

    #[test]
    fn warp_config_merge_preserves_foreign_rules_xray_and_singbox() {
        let f1 = json!({"type":"field","domain":["domain:keep.example"],"outboundTag":"direct"});
        let f2 = json!({"type":"field","ip":["geoip:cn"],"outboundTag":"block"});
        let old_w = json!({"type":"field","domain":["geosite:netflix"],"outboundTag":"warp-out"});
        let new_w = json!({"type":"field","network":"tcp,udp","outboundTag":"warp-out"});
        let existing = vec![f1.clone(), old_w.clone(), f2.clone()];
        let m = merge_managed_config_rules(
            &existing,
            &[old_w],
            std::slice::from_ref(&new_w),
            &[],
            &[],
            "outboundTag",
        );
        assert_eq!(m.rules, vec![f1.clone(), new_w, f2.clone()]);
        assert!(m.absorbed.is_empty());
        // sing-box key + retired outbound: foreign warp-out rule goes
        // only when its outbound is retired (undeploy), else kept.
        let sf = json!({"domain_suffix":["keep.example"],"outbound":"warp-out"});
        let m =
            merge_managed_config_rules(std::slice::from_ref(&sf), &[], &[], &[], &[], "outbound");
        assert_eq!(m.rules, vec![sf.clone()]);
        let m = merge_managed_config_rules(&[sf], &[], &[], &[], &["warp-out"], "outbound");
        assert!(m.rules.is_empty());
    }

    #[test]
    fn warp_config_merge_absorbed_hand_duplicate_survives() {
        // Admin hand-wrote a rule identical to the new managed rule:
        // kept once (not duplicated), recorded absorbed, and survives
        // a later apply that drops the managed rule (Bash G5-9).
        let hand = json!({"type":"field","domain":["geosite:netflix"],"outboundTag":"warp-out"});
        let f = json!({"type":"field","outboundTag":"direct","domain":["domain:x.example"]});
        let m = merge_managed_config_rules(
            &[f.clone(), hand.clone()],
            &[],
            std::slice::from_ref(&hand),
            &[],
            &[],
            "outboundTag",
        );
        assert_eq!(m.rules, vec![f.clone(), hand.clone()]);
        assert_eq!(m.absorbed, vec![hand.clone()]);
        let m2 = merge_managed_config_rules(
            &m.rules,
            std::slice::from_ref(&hand),
            &[],
            &m.absorbed,
            &[],
            "outboundTag",
        );
        assert_eq!(m2.rules, vec![f, hand]);
        // Idempotent re-apply: prev == new == live managed set.
        let w = json!({"type":"field","domain":["geosite:youtube"],"outboundTag":"warp-out"});
        let live = vec![w.clone()];
        let m3 = merge_managed_config_rules(
            &live,
            std::slice::from_ref(&w),
            std::slice::from_ref(&w),
            &[],
            &[],
            "outboundTag",
        );
        assert_eq!(m3.rules, live);
    }

    #[test]
    fn v207_absorbed_hand_duplicate_of_managed_survives() {
        // Live has managed copy + hand duplicate; prev=new=1.
        let hand = json!({"type":"field","domain":["geosite:netflix"],"outboundTag":"warp-out"});
        let m = merge_managed_config_rules(
            &[hand.clone(), hand.clone()],
            std::slice::from_ref(&hand),
            std::slice::from_ref(&hand),
            &[],
            &[],
            "outboundTag",
        );
        assert_eq!(m.rules.len(), 2, "{m:?}");
        assert_eq!(m.absorbed, vec![hand.clone()]);
        // Later managed removal: hand copy survives.
        let m2 = merge_managed_config_rules(
            &m.rules,
            std::slice::from_ref(&hand),
            &[],
            &m.absorbed,
            &[],
            "outboundTag",
        );
        assert_eq!(m2.rules, vec![hand]);
    }

    #[test]
    fn ds103_retired_new_managed_not_reinserted_or_absorbed() {
        let f = json!({"type":"field","outboundTag":"direct"});
        let hand = json!({"type":"field","domain":["geosite:netflix"],"outboundTag":"warp-out"});
        // Hand rule equal to a new managed rule, but its outbound is
        // being retired: removed, not re-inserted via fresh, and not
        // recorded absorbed.
        let m = merge_managed_config_rules(
            &[f.clone(), hand.clone()],
            &[],
            std::slice::from_ref(&hand),
            &[],
            &["warp-out"],
            "outboundTag",
        );
        assert_eq!(m.rules, vec![f.clone()]);
        assert!(m.absorbed.is_empty());
        // Pure managed rule pointing at a retired outbound: never
        // spliced in even when absent from live.
        let m = merge_managed_config_rules(
            std::slice::from_ref(&f),
            &[],
            std::slice::from_ref(&hand),
            &[],
            &["warp-out"],
            "outboundTag",
        );
        assert_eq!(m.rules, vec![f]);
        assert!(m.absorbed.is_empty());
    }

    #[test]
    fn ds103_stale_absorbed_pruned() {
        let f = json!({"type":"field","outboundTag":"direct"});
        let hand = json!({"type":"field","domain":["geosite:netflix"],"outboundTag":"warp-out"});
        let m = merge_managed_config_rules(
            &[f.clone(), hand.clone()],
            &[],
            std::slice::from_ref(&hand),
            &[],
            &[],
            "outboundTag",
        );
        assert_eq!(m.absorbed, vec![hand.clone()]);
        // Admin deletes the hand rule from live: the absorbed record
        // must be pruned, not kept forever.
        let m2 = merge_managed_config_rules(
            std::slice::from_ref(&f),
            std::slice::from_ref(&hand),
            &[],
            &m.absorbed,
            &[],
            "outboundTag",
        );
        assert_eq!(m2.rules, vec![f.clone()]);
        assert!(m2.absorbed.is_empty());
        // Same rule later issued purely as managed, then dropped:
        // it must disappear (stale absorbed must not resurrect it).
        let m3 = merge_managed_config_rules(
            std::slice::from_ref(&f),
            &[],
            std::slice::from_ref(&hand),
            &m2.absorbed,
            &[],
            "outboundTag",
        );
        assert!(m3.rules.contains(&hand));
        assert!(m3.absorbed.is_empty());
        let m4 = merge_managed_config_rules(
            &m3.rules,
            std::slice::from_ref(&hand),
            &[],
            &m3.absorbed,
            &[],
            "outboundTag",
        );
        assert_eq!(m4.rules, vec![f]);
        // Absorbed rule removed because its outbound retired: the
        // absorbed record goes with it.
        let m5 = merge_managed_config_rules(
            std::slice::from_ref(&hand),
            &[],
            &[],
            std::slice::from_ref(&hand),
            &["warp-out"],
            "outboundTag",
        );
        assert!(m5.rules.is_empty());
        assert!(m5.absorbed.is_empty());
    }

    #[test]
    fn m10_merge_idempotent_after_absorption() {
        // The reported case: hand copy absorbed on first apply,
        // re-apply with prev == new must not duplicate it.
        let a = json!({"type":"field","domain":["geosite:netflix"],"outboundTag":"warp-out"});
        let m = merge_managed_config_rules(
            std::slice::from_ref(&a),
            &[],
            std::slice::from_ref(&a),
            &[],
            &[],
            "outboundTag",
        );
        assert_eq!(m.rules, vec![a.clone()]);
        assert_eq!(m.absorbed, vec![a.clone()]);
        let m2 = merge_managed_config_rules(
            &m.rules,
            std::slice::from_ref(&a),
            std::slice::from_ref(&a),
            &m.absorbed,
            &[],
            "outboundTag",
        );
        assert_eq!(m2.rules, vec![a.clone()], "re-apply duplicated");
        assert_eq!(m2.absorbed, m.absorbed);
        // Exhaustive single-rule counts: second apply (prev=new,
        // absorbed carried) is a fixed point in count + absorbed.
        for e in 0..=4usize {
            for prev in 0..=4usize {
                for new in 0..=4usize {
                    for ab in 0..=4usize {
                        let rep = |n: usize| vec![a.clone(); n];
                        let m = merge_managed_config_rules(
                            &rep(e),
                            &rep(prev),
                            &rep(new),
                            &rep(ab),
                            &[],
                            "outboundTag",
                        );
                        let m2 = merge_managed_config_rules(
                            &m.rules,
                            &rep(new),
                            &rep(new),
                            &m.absorbed,
                            &[],
                            "outboundTag",
                        );
                        assert_eq!(
                            (m2.rules.len(), m2.absorbed.len()),
                            (m.rules.len(), m.absorbed.len()),
                            "e={e} prev={prev} new={new} absorbed={ab}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn ds103_clash_line_server_validated_and_quoted() {
        let mut s = shadowtls();
        // YAML-breaking / authority-breaking servers are rejected,
        // same as the share link path.
        // Includes the ds101 residual: proto2 uri_host must match
        // proto.rs (IP literal or STATE_SHAPE domain only), so
        // host:port, bracketed forms and flow metacharacters fail.
        for bad in [
            "a,b}evil: 1",
            "host\nname",
            "ho st",
            "user@host",
            "a/b",
            "a#b",
            "a,b}'c",
            "example.com:443",
            "[2001:db8::1]",
            "-bad-.example.com",
        ] {
            s.server = bad.into();
            assert!(s.clash_line().is_err(), "server {bad:?} must be rejected");
        }
        // Normal host is single-quoted YAML scalar.
        s.server = "203.0.113.7".into();
        let line = s.clash_line().unwrap().unwrap();
        assert!(line.contains("server: '203.0.113.7',"), "{line}");
        // M11: bare IPv6, quoted (Clash server takes no URI
        // brackets; quoting keeps YAML from reading a flow seq).
        s.server = "2001:db8::1".into();
        let line = s.clash_line().unwrap().unwrap();
        assert!(line.contains("server: '2001:db8::1',"), "{line}");
        // Valid domain / localhost / trailing dot still pass.
        for good in ["example.com", "localhost", "Example.COM."] {
            s.server = good.into();
            let line = s.clash_line().unwrap().unwrap();
            assert!(line.contains(&format!("server: '{good}',")), "{line}");
        }
    }
}
