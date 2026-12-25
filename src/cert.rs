//! Minimal X.509 validity extraction (PEM or DER), no external deps,
//! plus hy2 self-signed certificate generation and pinSHA256
//! fingerprinting at Bash parity:
//! - `generate_self_signed_cert_atomically` mirrors Bash
//!   `src/07-core-deploy.sh` of the same name: EC prime256v1 key,
//!   `openssl req -x509 -days 3650`, SANs always
//!   `DNS:localhost,IP:127.0.0.1` plus CN / extra host, key+cert
//!   generated in a private temp dir inside the target directory,
//!   public-key match verified, mode 0600, old pair backed up and
//!   restored if the second rename (or final chmod) fails.
//!   Generation shells out to `openssl` by argv (no shell), exactly
//!   like Bash; there is no P-256/ECDSA in the frozen dep set
//!   (serde_json + libc). When `openssl` is absent (minimal
//!   containers in the 14-system matrix: deploy failed outright),
//!   generation falls back to a pure-Rust Ed25519 self-signed
//!   certificate with the same CN/SAN/3650-day shape and a PKCS#8
//!   PEM key (`generate_into_pure`), and `key_matches_cert` gains a
//!   matching pure-Rust check so an Ed25519 pair is reused instead
//!   of regenerated (pin churn) on every deploy. An openssl-made
//!   EC pair on a now-openssl-less box cannot be pure-checked and
//!   is regenerated once as Ed25519, then reused. Any openssl
//!   failure other than "not found" still aborts (fail-closed).
//! - The pin is the whole-certificate SHA256 fingerprint in
//!   colon-hex (Bash `hy2_cert_pin_colon`, src/13-clients.sh), NOT
//!   the SPKI hash. It is computed here from the DER bytes so it
//!   can be taken from an in-memory cert as well as a file.
//!
//! Single crate-root instance (leg3 dedup, 2026-12-13): core.rs
//! re-exports `crate::cert` instead of mounting a second #[path]
//! copy, and the Ed25519 fallback uses `crate::ed25519` instead of
//! a nested duplicate. Test harnesses declare the crate-root
//! modules. No blanket dead-code allowance: the compiler now
//! proves every item reachable from the binary.
use crate::ed25519;

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    // B-C40: strict padding -- '=' only as final 1-2 chars,
    // total length multiple of 4, no garbage after padding.
    let clean: Vec<u8> = s
        .bytes()
        .filter(|c| !matches!(c, b'\n' | b'\r' | b' ' | b'\t'))
        .collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }
    let pad = clean.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 || clean[..clean.len() - pad].contains(&b'=') {
        return None;
    }
    let mut vals = Vec::new();
    for c in &clean[..clean.len() - pad] {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    // Canonical pad bits.
    if let Some(&last) = vals.last() {
        if (pad == 1 && last & 0x03 != 0) || (pad == 2 && last & 0x0f != 0) {
            return None;
        }
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let n = ((chunk[0] as u32) << 18)
            | ((chunk[1] as u32) << 12)
            | ((*chunk.get(2).unwrap_or(&0) as u32) << 6)
            | (*chunk.get(3).unwrap_or(&0) as u32);
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub fn pem_to_der(text: &str) -> Option<Vec<u8>> {
    let start = text.find("-----BEGIN CERTIFICATE-----")? + 27;
    let end = text[start..].find("-----END CERTIFICATE-----")? + start;
    b64_decode(&text[start..end])
}

/// Read one DER TLV at `pos`; returns (tag, content_start, content_end).
fn tlv(d: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    if pos + 2 > d.len() {
        return None;
    }
    let tag = d[pos];
    let first_len = d[pos + 1];
    let (len, hdr) = if first_len < 0x80 {
        (first_len as usize, 2)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 || n > 4 || pos + 2 + n > d.len() {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | d[pos + 2 + i] as usize;
        }
        (l, 2 + n)
    };
    let start = pos + hdr;
    let end = start.checked_add(len)?;
    if end > d.len() {
        return None;
    }
    Some((tag, start, end))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    // Howard Hinnant's algorithm.
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse UTCTime (tag 0x17, YYMMDDHHMMSSZ) or GeneralizedTime (0x18).
/// Strict shape (H-09): exactly the digit field plus a trailing Z
/// (or fractional seconds then Z for GeneralizedTime), with real
/// calendar ranges -- a month-13 / hour-99 / trailing-garbage time
/// is not a validity epoch.
fn parse_time(tag: u8, s: &str) -> Option<i64> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    let tail = &s[digits.len()..];
    let tail_ok = tail == "Z"
        || (tag == 0x18
            && tail.len() > 2
            && tail.starts_with('.')
            && tail.ends_with('Z')
            && tail[1..tail.len() - 1].bytes().all(|b| b.is_ascii_digit()));
    if !tail_ok {
        return None;
    }
    let (year, rest) = match tag {
        0x17 => {
            if digits.len() < 12 {
                return None;
            }
            let yy: i64 = digits[0..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
        }
        0x18 => {
            if digits.len() < 14 {
                return None;
            }
            (digits[0..4].parse().ok()?, &digits[4..])
        }
        _ => return None,
    };
    if rest.len() != 10 {
        return None;
    }
    let mo: u32 = rest[0..2].parse().ok()?;
    let da: u32 = rest[2..4].parse().ok()?;
    let hh: i64 = rest[4..6].parse().ok()?;
    let mi: i64 = rest[6..8].parse().ok()?;
    let ss: i64 = rest[8..10].parse().ok()?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if da == 0 || da > dim || hh > 23 || mi > 59 || ss > 59 {
        return None;
    }
    Some(days_from_civil(year, mo, da) * 86400 + hh * 3600 + mi * 60 + ss)
}

/// Returns (not_before_epoch, not_after_epoch).
pub fn validity_epochs(der: &[u8]) -> Option<(i64, i64)> {
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version?,
    // serial, signature, issuer, validity SEQUENCE {nb, na}, ... } }
    // DS-26: every parent boundary is enforced (tbs_fields): the
    // outer SEQUENCE must consume the whole DER and the two Time
    // TLVs must tile the Validity SEQUENCE exactly -- a notAfter
    // sitting outside Validity is not a validity window.
    let (fields, i) = tbs_fields(der)?;
    let validity = fields[i + 3];
    let times = der_children(der, validity.2, validity.3)?;
    if times.len() != 2 {
        return None;
    }
    let nb = parse_time(
        times[0].0,
        std::str::from_utf8(&der[times[0].2..times[0].3]).ok()?,
    )?;
    let na = parse_time(
        times[1].0,
        std::str::from_utf8(&der[times[1].2..times[1].3]).ok()?,
    )?;
    Some((nb, na))
}

pub fn cert_days_remaining(pem_or_der: &[u8], now_epoch: i64) -> Option<i64> {
    let der = match std::str::from_utf8(pem_or_der) {
        Ok(text) if text.contains("BEGIN CERTIFICATE") => pem_to_der(text)?,
        _ => pem_or_der.to_vec(),
    };
    let (_, na) = validity_epochs(&der)?;
    // Floor division (N-25): expired 60s ago is -1 day, not the
    // truncating 0 that also means "expires today".
    Some((na - now_epoch).div_euclid(86400))
}

// ------------------------------------------------- name facts (XHTTP-CDN)

/// Certificate name facts for the XHTTP-CDN coverage decision
/// (Bash `_abox_cdn_cert_covers_host`, which extracts these with
/// openssl; here they come straight from the DER, no openssl
/// needed). Field names match `argo_cdn::CdnCertFacts` so the
/// caller can move them across 1:1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertNameFacts {
    /// dNSName entries of the SAN extension, in order. IP/URI/
    /// other GeneralNames are not DNS entries and never count.
    pub san_dns: Vec<String>,
    /// First subject CN ("" when the subject has none).
    pub cn: String,
    /// The SAN extension is present at all. A present-but-DNS-empty
    /// SAN (e.g. IP-only) blocks the legacy CN fallback; only
    /// established absence allows it.
    pub san_present: bool,
    /// `DNS:<token>` strings found OUTSIDE the SAN extension
    /// (subject/issuer attribute values, other extensions):
    /// SAN-mimicking evidence (R4-07 OUTSAN). A token that is not
    /// itself a SAN DNS entry rejects in the coverage check.
    pub outside_san_dns: Vec<String>,
    /// Rendered issuer/subject names (`CN=..., O=...`), for the
    /// self-signed check. Rendering equality is the test, so two
    /// encodings of the same name still compare equal; values are
    /// RFC 4514-escaped (DS-26) so a value containing ", O=" can
    /// never render identically to a genuinely two-RDN name.
    pub issuer: String,
    pub subject: String,
}

/// One DER TLV: (tag, header_start, content_start, content_end).
type Tlv = (u8, usize, usize, usize);

fn tlv_full(d: &[u8], pos: usize) -> Option<Tlv> {
    let (tag, start, end) = tlv(d, pos)?;
    Some((tag, pos, start, end))
}

/// Children of a constructed value's content range; `None` unless
/// they tile the range exactly.
fn der_children(d: &[u8], start: usize, end: usize) -> Option<Vec<Tlv>> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        let t = tlv_full(d, pos)?;
        if t.3 > end {
            return None;
        }
        pos = t.3;
        out.push(t);
    }
    if pos != end {
        return None;
    }
    Some(out)
}

/// TBS field list of a structurally sound Certificate: outer
/// SEQUENCE consuming the whole DER, exactly {tbs, signature
/// AlgorithmIdentifier, signature BIT STRING}, TBS children tiling
/// exactly, and the six core fields (serial INTEGER, signature,
/// issuer, validity, subject, SPKI -- all SEQUENCEs after the
/// serial) present with the right tags. Returns (fields, index of
/// the serial, i.e. 1 when the [0] version is present).
/// DS-26: partial parsers that discarded parent ends accepted
/// trailing garbage and fields escaping their parent SEQUENCE.
fn tbs_fields(d: &[u8]) -> Option<(Vec<Tlv>, usize)> {
    let cert = tlv_full(d, 0)?;
    if cert.0 != 0x30 || cert.3 != d.len() {
        return None;
    }
    let cert_children = der_children(d, cert.2, cert.3)?;
    if cert_children.len() != 3
        || cert_children[0].0 != 0x30
        || cert_children[1].0 != 0x30
        || cert_children[2].0 != 0x03
    {
        return None;
    }
    let tbs = cert_children[0];
    let fields = der_children(d, tbs.2, tbs.3)?;
    let i = usize::from(fields.first().map(|f| f.0) == Some(0xa0));
    if fields.len() < i + 6 {
        return None;
    }
    // serial, signature, issuer, validity, subject, SPKI.
    for (k, tag) in [0x02u8, 0x30, 0x30, 0x30, 0x30, 0x30].iter().enumerate() {
        if fields[i + k].0 != *tag {
            return None;
        }
    }
    Some((fields, i))
}

/// Extensions of one [3] EXPLICIT wrapper: exactly one SEQUENCE,
/// non-empty (Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension),
/// every entry a SEQUENCE.
fn extension_list(d: &[u8], field: Tlv) -> Option<Vec<Tlv>> {
    let wrapper = der_children(d, field.2, field.3)?;
    if wrapper.len() != 1 || wrapper[0].0 != 0x30 {
        return None;
    }
    let exts = der_children(d, wrapper[0].2, wrapper[0].3)?;
    if exts.is_empty() || exts.iter().any(|e| e.0 != 0x30) {
        return None;
    }
    Some(exts)
}

/// One Extension ::= SEQUENCE { extnID OID, critical BOOLEAN
/// DEFAULT FALSE, extnValue OCTET STRING }: (OID, value bytes).
/// DS-26: the three-element form must carry a real BOOLEAN, and in
/// DER the only legal critical encoding is TRUE = 0xFF (explicit
/// FALSE violates the DEFAULT rule) -- anything else is malformed,
/// not "critical-ish".
fn parse_extension(d: &[u8], ext: Tlv) -> Option<(String, &[u8])> {
    let parts = der_children(d, ext.2, ext.3)?;
    if parts.len() < 2 || parts.len() > 3 || parts[0].0 != 0x06 {
        return None;
    }
    if parts.len() == 3 {
        let b = parts[1];
        if b.0 != 0x01 || b.3 - b.2 != 1 || d[b.2] != 0xff {
            return None;
        }
    }
    let value = parts[parts.len() - 1];
    if value.0 != 0x04 {
        return None;
    }
    let oid = oid_string(&d[parts[0].2..parts[0].3])?;
    Some((oid, &d[value.2..value.3]))
}

fn oid_string(content: &[u8]) -> Option<String> {
    // Every subidentifier is minimal base-128 DER: a leading 0x80
    // group is non-minimal and rejected. The first subidentifier
    // packs arc0*40+arc1 and is itself multi-byte when arc0=2 and
    // arc1 >= 48 (e.g. 2.999 encodes as 0x88 0x37), so it must be
    // decoded as a whole, not from the first byte alone (arena-c).
    let mut subs: Vec<u64> = Vec::new();
    let mut val: u64 = 0;
    let mut open = false;
    for &b in content {
        if !open && b == 0x80 {
            return None;
        }
        val = val.checked_shl(7)?.checked_add((b & 0x7f) as u64)?;
        open = b & 0x80 != 0;
        if !open {
            subs.push(val);
            val = 0;
        }
    }
    if open || subs.is_empty() {
        return None;
    }
    let first = subs[0];
    let (arc0, arc1) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut parts = vec![arc0.to_string(), arc1.to_string()];
    parts.extend(subs[1..].iter().map(|v| v.to_string()));
    Some(parts.join("."))
}

/// Decode an X.501 string value by tag; lossy where the encoding
/// has no exact Rust counterpart (Teletex ~ Latin-1).
fn der_string(tag: u8, content: &[u8]) -> String {
    match tag {
        0x0c => String::from_utf8_lossy(content).into_owned(),
        0x1e => {
            // BMPString: UTF-16BE.
            let units: Vec<u16> = content
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        }
        0x1c => {
            // UniversalString: UTF-32BE.
            content
                .as_chunks::<4>()
                .0
                .iter()
                .filter_map(|c| char::from_u32(u32::from_be_bytes(*c)))
                .collect()
        }
        _ => content.iter().map(|&b| b as char).collect(),
    }
}

/// RFC 4514 section 2.4 escaping of one attribute value, so the
/// rendered Name is unambiguous: separators inside a value are
/// backslash-escaped and can never forge extra RDNs/attributes.
fn escape_dn_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for (idx, c) in v.char_indices() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '#' if idx == 0 => out.push_str("\\#"),
            ' ' if idx == 0 || idx + 1 == v.len() => out.push_str("\\ "),
            '\0'..='\u{1f}' | '\u{7f}' => {
                out.push_str(&format!("\\{:02X}", c as u32));
            }
            _ => out.push(c),
        }
    }
    out
}

fn attr_short_name(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.42" => "GN",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => oid,
    }
}

/// Parse an RDNSequence Name: rendered form, first CN, and every
/// attribute value (for the OUTSAN scan).
fn parse_name(d: &[u8], name: Tlv) -> Option<(String, String, Vec<String>)> {
    if name.0 != 0x30 {
        return None;
    }
    let mut rendered = Vec::new();
    let mut cn = String::new();
    let mut values = Vec::new();
    for rdn in der_children(d, name.2, name.3)? {
        if rdn.0 != 0x31 {
            return None;
        }
        let mut parts = Vec::new();
        for atv in der_children(d, rdn.2, rdn.3)? {
            if atv.0 != 0x30 {
                return None;
            }
            let kv = der_children(d, atv.2, atv.3)?;
            if kv.len() != 2 || kv[0].0 != 0x06 {
                return None;
            }
            let oid = oid_string(&d[kv[0].2..kv[0].3])?;
            let value = der_string(kv[1].0, &d[kv[1].2..kv[1].3]);
            if oid == "2.5.4.3" && cn.is_empty() {
                cn = value.clone();
            }
            values.push(value.clone());
            parts.push(format!(
                "{}={}",
                attr_short_name(&oid),
                escape_dn_value(&value)
            ));
        }
        rendered.push(parts.join("+"));
    }
    Some((rendered.join(", "), cn, values))
}

/// Collect `DNS:<token>` occurrences in a text (Bash OUTSAN grep,
/// token = hostname characters after the prefix).
fn dns_tokens(text: &str, out: &mut Vec<String>) {
    let mut rest = text;
    while let Some(idx) = rest.find("DNS:") {
        let tail = &rest[idx + 4..];
        let tok_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'*'))
            .count();
        let tok = tail[..tok_len].trim_end_matches('.');
        if !tok.is_empty() && !out.iter().any(|e| e == tok) {
            out.push(tok.to_string());
        }
        // Advance past the token, or one full char when the next
        // byte is non-ASCII (lossy-decoded junk is U+FFFD, 3 bytes:
        // slicing at byte 1 panics on the char boundary).
        let step = if tok_len > 0 {
            tok_len
        } else {
            tail.chars().next().map_or(0, char::len_utf8)
        };
        rest = &tail[step.min(tail.len())..];
        if rest.is_empty() {
            break;
        }
    }
}

/// Extract SAN DNS names, CN, SAN presence, OUTSAN tokens and
/// issuer/subject from a certificate (PEM or DER), pure Rust.
/// `None` on any structural malformation -- callers fail closed,
/// an unparseable cert never reads as "SAN absent".
pub fn cert_name_facts(pem_or_der: &[u8]) -> Option<CertNameFacts> {
    let der = der_of(pem_or_der)?;
    let (fields, i) = tbs_fields(&der)?;
    let issuer_tlv = fields[i + 2];
    let subject_tlv = fields[i + 4];
    let (issuer, _, issuer_values) = parse_name(&der, issuer_tlv)?;
    let (subject, cn, subject_values) = parse_name(&der, subject_tlv)?;
    let mut outside: Vec<String> = Vec::new();
    for v in issuer_values.iter().chain(&subject_values) {
        dns_tokens(v, &mut outside);
    }
    let mut san_dns: Vec<String> = Vec::new();
    let mut san_present = false;
    // DS-26: exactly one [3] Extensions wrapper, no duplicate
    // extnID of any kind (RFC 5280: an extension type MUST NOT
    // appear more than once).
    let mut extensions_seen = false;
    let mut seen_oids: Vec<String> = Vec::new();
    for field in &fields[i + 6..] {
        match field.0 {
            0x81 | 0x82 => {} // issuer/subject unique IDs
            0xa3 => {
                if extensions_seen {
                    return None;
                }
                extensions_seen = true;
                for ext in extension_list(&der, *field)? {
                    let (oid, value_bytes) = parse_extension(&der, ext)?;
                    if seen_oids.contains(&oid) {
                        return None;
                    }
                    seen_oids.push(oid.clone());
                    if oid == "2.5.29.17" {
                        if san_present {
                            return None; // duplicate SAN extension
                        }
                        san_present = true;
                        let seq = tlv_full(value_bytes, 0)?;
                        if seq.0 != 0x30 || seq.3 != value_bytes.len() {
                            return None;
                        }
                        for gn in der_children(value_bytes, seq.2, seq.3)? {
                            if gn.0 == 0x82 {
                                // dNSName [2] IA5String.
                                let name =
                                    String::from_utf8_lossy(&value_bytes[gn.2..gn.3]).into_owned();
                                if name.is_empty() {
                                    return None;
                                }
                                san_dns.push(name);
                            }
                            // Other GeneralNames (IP, URI, ...) are
                            // inside the extension: never OUTSAN.
                        }
                    } else {
                        dns_tokens(&String::from_utf8_lossy(value_bytes), &mut outside);
                    }
                }
            }
            _ => return None,
        }
    }
    Some(CertNameFacts {
        san_dns,
        cn,
        san_present,
        outside_san_dns: outside,
        issuer,
        subject,
    })
}

// ------------------------------------------------------------- pinSHA256

/// Incremental SHA-256 (FIPS 180-4): feed arbitrarily large input
/// in chunks, constant memory. Same algorithm as tx::sha256_hex,
/// duplicated because this file is self-contained (see header).
/// Q7: whole-file hashing must stream, never `fs::read` a
/// potentially 512 MiB archive just to digest it.
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            let mut b = [0u8; 64];
            b.copy_from_slice(block);
            self.compress(&b);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append length without counting it in `total` again:
        // feed the 8 length bytes through the block buffer directly.
        self.buf[56..64].copy_from_slice(&bitlen.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, v) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, chunk: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (
            self.h[0], self.h[1], self.h[2], self.h[3], self.h[4], self.h[5], self.h[6], self.h[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (hi, v) in self.h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Streaming SHA-256 hex of a reader (64 KiB chunks, constant
/// memory). Callers hashing files must use this, not whole reads.
pub fn sha256_hex_reader<R: io::Read>(mut reader: R) -> io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Open a regular file without following a final symlink, and
/// verify regularity on the open handle (no check-then-read race:
/// a swap between metadata check and read cannot redirect us).
pub fn open_regular_nofollow(path: &Path) -> io::Result<fs::File> {
    // DS-26: O_NONBLOCK so opening a FIFO (or device) cannot block
    // forever before the regularity check below gets to refuse it;
    // O_NOCTTY so a tty device never becomes our controlling tty.
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    // Proven regular: restore blocking semantics for the caller
    // (O_NONBLOCK is a no-op for regular-file reads, but the flag
    // must not leak into dup/exec consumers' expectations).
    use std::os::unix::io::AsRawFd;
    let fd = f.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

/// Read a regular file (symlink refused) with a hard size cap,
/// from the O_NOFOLLOW handle.
pub fn read_regular_nofollow_capped(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    use io::Read as _;
    let mut f = open_regular_nofollow(path)?;
    if f.metadata()?.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} too large", path.display()),
        ));
    }
    let mut out = Vec::new();
    io::Read::by_ref(&mut f)
        .take(max + 1)
        .read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} too large", path.display()),
        ));
    }
    Ok(out)
}

fn colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn der_of(pem_or_der: &[u8]) -> Option<Vec<u8>> {
    match std::str::from_utf8(pem_or_der) {
        Ok(text) if text.contains("BEGIN CERTIFICATE") => pem_to_der(text),
        _ => Some(pem_or_der.to_vec()),
    }
}

/// Whole-certificate SHA256 fingerprint in colon-hex, the exact
/// value hysteria2 `pinSHA256` expects (Bash `hy2_cert_pin_colon`).
/// `None` unless the input parses as one X.509 certificate (outer
/// SEQUENCE consuming the whole DER, readable validity window), so
/// a pin is never minted for garbage bytes.
pub fn cert_pin_colon(pem_or_der: &[u8]) -> Option<String> {
    let der = der_of(pem_or_der)?;
    let (tag, _, end) = tlv(&der, 0)?;
    if tag != 0x30 || end != der.len() {
        return None;
    }
    validity_epochs(&der)?;
    Some(colon_hex(&sha256(&der)))
}

/// Standard base64 (local: standalone test harnesses mount
/// cert.rs without the core module).
fn base64_encode_local(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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

/// SPKI pin for sing-box clients: base64 SHA-256 of the
/// subjectPublicKeyInfo TLV (`certificate_public_key_sha256`).
/// This is a DIFFERENT value from the whole-certificate
/// fingerprint (`cert_pin_colon` / TUIC link `pcs=` / Mihomo
/// `fingerprint`): copying one into the other's field pins
/// nothing. `None` unless the input parses as one X.509
/// certificate with a well-formed SPKI.
pub fn cert_spki_sha256_base64(pem_or_der: &[u8]) -> Option<String> {
    let der = der_of(pem_or_der)?;
    let (tag, _, end) = tlv(&der, 0)?;
    if tag != 0x30 || end != der.len() {
        return None;
    }
    validity_epochs(&der)?;
    let (fields, i) = tbs_fields(&der)?;
    let spki = fields[i + 5];
    if spki.0 != 0x30 {
        return None;
    }
    let spki_parts = der_children(&der, spki.2, spki.3)?;
    if spki_parts.len() != 2 || spki_parts[0].0 != 0x30 || spki_parts[1].0 != 0x03 {
        return None;
    }
    if spki_parts[1].3 - spki_parts[1].2 < 2 || der[spki_parts[1].2] > 7 {
        return None;
    }
    Some(base64_encode_local(&sha256(&der[spki.1..spki.3])))
}

/// File form of [`cert_spki_sha256_base64`]; symlinks and
/// non-regular files are refused, never followed.
pub fn cert_file_spki_sha256_base64(path: &Path) -> Option<String> {
    let bytes = read_regular_nofollow_capped(path, 1 << 20).ok()?;
    cert_spki_sha256_base64(&bytes)
}

/// Accept a pin as colon-hex or as the plain 64-hex form stored in
/// Bash `.env` (`HY2_CERT_SHA256_FP`); return canonical colon-hex.
/// Anything else is `None` (callers must refuse, not emit it raw).
pub fn normalize_pin(pin: &str) -> Option<String> {
    let hex: String = pin.chars().filter(|c| *c != ':').collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // A colon form must be exactly XX:XX:... (32 groups of 2);
    // a plain form must have none. Trailing-colon padding to the
    // same total length is rejected (H-21).
    if pin.contains(':') {
        let groups: Vec<&str> = pin.split(':').collect();
        if groups.len() != 32
            || !groups
                .iter()
                .all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return None;
        }
    }
    let bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect::<Option<_>>()?;
    Some(colon_hex(&bytes))
}

/// Bash `hy2_cert_pin_colon <path>`: pin of a live certificate file.
/// Symlinks and non-regular files are refused, never followed.
pub fn hy2_cert_pin_colon(path: &Path) -> Option<String> {
    // O_NOFOLLOW + handle check: no symlink_metadata-then-read race.
    // A certificate is a few KiB; cap the read.
    let bytes = read_regular_nofollow_capped(path, 1 << 20).ok()?;
    cert_pin_colon(&bytes)
}

/// Complete certificate facts for the XHTTP-CDN origin-cert gate
/// (`argo_cdn::CdnCertFacts` minus domain/now/key-side hash, which
/// only the caller knows): name facts + validity window + EKU
/// ssl-server purpose + BasicConstraints CA flag + SPKI public-key
/// hash, all from the DER in one fail-closed parse. Field names
/// match `CdnCertFacts` so the caller moves them across 1:1
/// instead of re-walking the DER for EKU/CA or hashing the whole
/// certificate as a stand-in pubkey hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertCdnFacts {
    pub san_dns: Vec<String>,
    pub cn: String,
    pub san_present: bool,
    pub outside_san_dns: Vec<String>,
    pub issuer: String,
    pub subject: String,
    /// DS17: signature verifies under the subject public key
    /// (self-signed signature, whatever the issuer DN claims);
    /// `None` = unsupported signature algorithm, fail closed.
    pub signature_self_signed: Option<bool>,
    pub not_before_epoch: i64,
    pub not_after_epoch: i64,
    /// EKU extension OIDs in order (empty = extension absent).
    pub eku_oids: Vec<String>,
    /// TLS serverAuth purpose: no EKU extension = valid for all
    /// purposes (RFC 5280 / openssl -purpose sslserver); with EKU,
    /// serverAuth (1.3.6.1.5.5.7.3.1) or anyEKU (2.5.29.37.0).
    pub ssl_server_yes: bool,
    /// BasicConstraints cA (absent extension / absent BOOLEAN =
    /// not a CA, the RFC 5280 default).
    pub is_ca: bool,
    /// SHA-256 hex (lowercase) of the subjectPublicKeyInfo TLV --
    /// the public key, NOT the whole certificate (that is the
    /// pinSHA256 fingerprint). Never empty-input hash: a missing
    /// or malformed SPKI fails the whole parse.
    pub cert_pubkey_sha256: String,
}

/// Extract [`CertCdnFacts`] from a certificate (PEM or DER).
/// `None` on any structural malformation, duplicate SAN/EKU/BC
/// extension, or unreadable validity/SPKI -- callers fail closed.
pub fn cert_cdn_facts(pem_or_der: &[u8]) -> Option<CertCdnFacts> {
    let name = cert_name_facts(pem_or_der)?;
    let der = der_of(pem_or_der)?;
    let (not_before_epoch, not_after_epoch) = validity_epochs(&der)?;
    let (fields, i) = tbs_fields(&der)?;
    let spki = fields[i + 5];
    if spki.0 != 0x30 {
        return None;
    }
    let spki_parts = der_children(&der, spki.2, spki.3)?;
    if spki_parts.len() != 2 || spki_parts[0].0 != 0x30 || spki_parts[1].0 != 0x03 {
        return None;
    }
    // BIT STRING content: unused-bits byte + key bytes; empty key
    // material must never hash-compare equal to anything.
    if spki_parts[1].3 - spki_parts[1].2 < 2 || der[spki_parts[1].2] > 7 {
        return None;
    }
    let cert_pubkey_sha256 = sha256(&der[spki.1..spki.3])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut eku_oids: Vec<String> = Vec::new();
    let mut eku_seen = false;
    let mut is_ca = false;
    let mut bc_seen = false;
    // DS-26: same strictness as cert_name_facts (which already ran
    // above; kept here so this parser is sound on its own).
    let mut extensions_seen = false;
    let mut seen_oids: Vec<String> = Vec::new();
    for field in &fields[i + 6..] {
        match field.0 {
            0x81 | 0x82 => {} // issuer/subject unique IDs
            0xa3 => {
                if extensions_seen {
                    return None;
                }
                extensions_seen = true;
                for ext in extension_list(&der, *field)? {
                    let (oid, value_bytes) = parse_extension(&der, ext)?;
                    if seen_oids.contains(&oid) {
                        return None;
                    }
                    seen_oids.push(oid.clone());
                    match oid.as_str() {
                        "2.5.29.37" => {
                            if eku_seen {
                                return None; // duplicate EKU
                            }
                            eku_seen = true;
                            let seq = tlv_full(value_bytes, 0)?;
                            if seq.0 != 0x30 || seq.3 != value_bytes.len() {
                                return None;
                            }
                            let oids = der_children(value_bytes, seq.2, seq.3)?;
                            if oids.is_empty() {
                                return None;
                            }
                            for o in oids {
                                if o.0 != 0x06 {
                                    return None;
                                }
                                eku_oids.push(oid_string(&value_bytes[o.2..o.3])?);
                            }
                        }
                        "2.5.29.19" => {
                            if bc_seen {
                                return None; // duplicate BC
                            }
                            bc_seen = true;
                            let seq = tlv_full(value_bytes, 0)?;
                            if seq.0 != 0x30 || seq.3 != value_bytes.len() {
                                return None;
                            }
                            let bc = der_children(value_bytes, seq.2, seq.3)?;
                            // SEQUENCE { cA BOOLEAN DEFAULT FALSE,
                            // pathLenConstraint INTEGER OPTIONAL }
                            if bc.len() > 2 {
                                return None;
                            }
                            let mut rest = bc.iter();
                            if let Some(first) = rest.next() {
                                if first.0 == 0x01 {
                                    if first.3 - first.2 != 1 {
                                        return None;
                                    }
                                    is_ca = value_bytes[first.2] != 0;
                                } else if first.0 != 0x02 {
                                    return None;
                                }
                            }
                            if let Some(second) = rest.next() {
                                if second.0 != 0x02 {
                                    return None;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => return None,
        }
    }
    let ssl_server_yes = !eku_seen
        || eku_oids
            .iter()
            .any(|o| o == "1.3.6.1.5.5.7.3.1" || o == "2.5.29.37.0");
    Some(CertCdnFacts {
        san_dns: name.san_dns,
        cn: name.cn,
        san_present: name.san_present,
        outside_san_dns: name.outside_san_dns,
        issuer: name.issuer,
        subject: name.subject,
        signature_self_signed: cert_signature_self_signed(&der),
        not_before_epoch,
        not_after_epoch,
        eku_oids,
        ssl_server_yes,
        is_ca,
        cert_pubkey_sha256,
    })
}

// ------------------------------------------------- DS17 self-signature check
//
// The XHTTP-CDN gate rejects self-signed origin certificates, but
// issuer/subject DN equality does not prove a certificate is not
// self-signed: the issuer DN is attacker-chosen text inside the
// TBS, and a self-signed cert can claim any issuer. This section
// verifies the certificate signature under the certificate's own
// subject public key, pure Rust (the frozen dep set has no crypto
// crate and no P-256/ECDSA/RSA verifier existed in-tree).
//
// Supported signature algorithms: RSA PKCS#1 v1.5 and RSASSA-PSS
// with SHA-256/384/512, ECDSA with SHA-256/384/512 on
// P-256/P-384/P-521, and Ed25519. Anything else (SHA-1/MD5
// signatures, Ed448, DSA, unknown curves) returns `None` and the
// caller fails closed. This is NOT chain-of-trust validation: a
// cert signed by a *different* key the presenter controls still
// passes, exactly the pre-existing boundary documented on
// `argo_cdn::CdnCertFacts`; it only makes the self-signed
// rejection itself sound.
//
// All inputs are public (certificate bytes), so variable-time
// arithmetic is acceptable here; never reuse this for secrets.

/// Little-endian base-2^32 limbs, normalized (no trailing zero
/// limbs; zero is the empty vec).
type Big = Vec<u32>;

fn big_norm(mut v: Big) -> Big {
    while v.last() == Some(&0) {
        v.pop();
    }
    v
}

fn big_from_be(bytes: &[u8]) -> Big {
    let mut out = vec![0u32; bytes.len().div_ceil(4)];
    for (i, &b) in bytes.iter().rev().enumerate() {
        out[i / 4] |= u32::from(b) << (8 * (i % 4));
    }
    big_norm(out)
}

fn big_from_hex(s: &str) -> Big {
    let bytes: Vec<u8> = (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("curve constant hex"))
        .collect();
    big_from_be(&bytes)
}

fn big_to_be_padded(a: &Big, len: usize) -> Option<Vec<u8>> {
    let need = a.len() * 4;
    if need > len && a.iter().skip(len / 4).any(|&l| l != 0) {
        return None;
    }
    let mut out = vec![0u8; len];
    for (i, byte) in out.iter_mut().rev().enumerate() {
        if i / 4 < a.len() {
            *byte = (a[i / 4] >> (8 * (i % 4))) as u8;
        }
    }
    // Reject values that do not fit (nonzero bits above len).
    if big_from_be(&out) != *a {
        return None;
    }
    Some(out)
}

fn big_bit_len(a: &Big) -> usize {
    match a.last() {
        None => 0,
        Some(&top) => (a.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
    }
}

fn big_bit(a: &Big, i: usize) -> bool {
    a.get(i / 32).is_some_and(|l| (l >> (i % 32)) & 1 == 1)
}

fn big_cmp(a: &Big, b: &Big) -> std::cmp::Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn big_add(a: &Big, b: &Big) -> Big {
    let mut out = Vec::with_capacity(a.len().max(b.len()) + 1);
    let mut carry = 0u64;
    for i in 0..a.len().max(b.len()) {
        let s = u64::from(*a.get(i).unwrap_or(&0)) + u64::from(*b.get(i).unwrap_or(&0)) + carry;
        out.push(s as u32);
        carry = s >> 32;
    }
    if carry != 0 {
        out.push(carry as u32);
    }
    big_norm(out)
}

/// `a - b`; caller guarantees `a >= b`.
fn big_sub(a: &Big, b: &Big) -> Big {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i64;
    for (i, &ai) in a.iter().enumerate() {
        let d = i64::from(ai) - i64::from(*b.get(i).unwrap_or(&0)) - borrow;
        if d < 0 {
            out.push((d + (1i64 << 32)) as u32);
            borrow = 1;
        } else {
            out.push(d as u32);
            borrow = 0;
        }
    }
    debug_assert_eq!(borrow, 0);
    big_norm(out)
}

fn big_mul(a: &Big, b: &Big) -> Big {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &y) in b.iter().enumerate() {
            let s = u64::from(out[i + j]) + u64::from(x) * u64::from(y) + carry;
            out[i + j] = s as u32;
            carry = s >> 32;
        }
        let mut k = i + b.len();
        while carry != 0 {
            let s = u64::from(out[k]) + carry;
            out[k] = s as u32;
            carry = s >> 32;
            k += 1;
        }
    }
    big_norm(out)
}

fn big_shl_bits(a: &Big, shift: usize) -> Big {
    if a.is_empty() {
        return Vec::new();
    }
    let (limbs, bits) = (shift / 32, shift % 32);
    let mut out = vec![0u32; limbs];
    if bits == 0 {
        out.extend_from_slice(a);
    } else {
        let mut carry = 0u32;
        for &l in a {
            out.push((l << bits) | carry);
            carry = l >> (32 - bits);
        }
        if carry != 0 {
            out.push(carry);
        }
    }
    big_norm(out)
}

fn big_shr_bits(a: &Big, shift: usize) -> Big {
    let (limbs, bits) = (shift / 32, shift % 32);
    if limbs >= a.len() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len() - limbs);
    for i in limbs..a.len() {
        let lo = a[i] >> bits;
        let hi = if bits == 0 {
            0
        } else {
            a.get(i + 1).map_or(0, |l| l << (32 - bits))
        };
        out.push(lo | hi);
    }
    big_norm(out)
}

/// Quotient and remainder (Knuth TAOCP 4.3.1 Algorithm D).
/// `den` must be nonzero.
fn big_divmod(num: &Big, den: &Big) -> (Big, Big) {
    use std::cmp::Ordering;
    debug_assert!(!den.is_empty());
    if big_cmp(num, den) == Ordering::Less {
        return (Vec::new(), num.clone());
    }
    if den.len() == 1 {
        let d = u64::from(den[0]);
        let mut rem = 0u64;
        let mut q = vec![0u32; num.len()];
        for i in (0..num.len()).rev() {
            let cur = (rem << 32) | u64::from(num[i]);
            q[i] = (cur / d) as u32;
            rem = cur % d;
        }
        return (big_norm(q), big_norm(vec![rem as u32]));
    }
    let shift = den.last().unwrap().leading_zeros() as usize;
    let v = big_shl_bits(den, shift);
    let mut u = big_shl_bits(num, shift);
    let n = v.len();
    // u needs one extra limb above the quotient range.
    while u.len() < num.len() + 1 {
        u.push(0);
    }
    let m = u.len() - 1 - n;
    let mut q = vec![0u32; m + 1];
    let v_top = u64::from(v[n - 1]);
    let v_next = u64::from(v[n - 2]);
    for j in (0..=m).rev() {
        let num2 = (u64::from(u[j + n]) << 32) | u64::from(u[j + n - 1]);
        let mut qhat = num2 / v_top;
        let mut rhat = num2 % v_top;
        loop {
            if qhat >= (1u64 << 32) || qhat * v_next > ((rhat << 32) | u64::from(u[j + n - 2])) {
                qhat -= 1;
                rhat += v_top;
                if rhat < (1u64 << 32) {
                    continue;
                }
            }
            break;
        }
        // u[j..=j+n] -= qhat * v
        let mut borrow = 0i64;
        let mut carry = 0u64;
        for i in 0..n {
            let p = qhat * u64::from(v[i]) + carry;
            carry = p >> 32;
            let d = i64::from(u[j + i]) - (p as u32 as i64) - borrow;
            if d < 0 {
                u[j + i] = (d + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                u[j + i] = d as u32;
                borrow = 0;
            }
        }
        let d = i64::from(u[j + n]) - carry as i64 - borrow;
        if d < 0 {
            // qhat was one too large: add v back.
            u[j + n] = (d + (1i64 << 32)) as u32;
            qhat -= 1;
            let mut carry = 0u64;
            for i in 0..n {
                let s = u64::from(u[j + i]) + u64::from(v[i]) + carry;
                u[j + i] = s as u32;
                carry = s >> 32;
            }
            u[j + n] = (u64::from(u[j + n]) + carry) as u32;
        } else {
            u[j + n] = d as u32;
        }
        q[j] = qhat as u32;
    }
    let rem = big_shr_bits(&big_norm(u[..n].to_vec()), shift);
    (big_norm(q), rem)
}

fn big_mod(a: &Big, m: &Big) -> Big {
    big_divmod(a, m).1
}

fn big_addmod(a: &Big, b: &Big, m: &Big) -> Big {
    let s = big_add(a, b);
    if big_cmp(&s, m) != std::cmp::Ordering::Less {
        big_sub(&s, m)
    } else {
        s
    }
}

fn big_submod(a: &Big, b: &Big, m: &Big) -> Big {
    if big_cmp(a, b) == std::cmp::Ordering::Less {
        big_sub(&big_add(a, m), b)
    } else {
        big_sub(a, b)
    }
}

fn big_mulmod(a: &Big, b: &Big, m: &Big) -> Big {
    big_mod(&big_mul(a, b), m)
}

fn big_powmod(base: &Big, exp: &Big, m: &Big) -> Big {
    let mut result = vec![1u32];
    let mut b = big_mod(base, m);
    for i in 0..big_bit_len(exp) {
        if big_bit(exp, i) {
            result = big_mulmod(&result, &b, m);
        }
        if i + 1 < big_bit_len(exp) {
            b = big_mulmod(&b, &b, m);
        }
    }
    result
}

/// Inverse modulo a prime `p` (Fermat). `a` must be in `1..p`.
fn big_inv_mod_prime(a: &Big, p: &Big) -> Big {
    let exp = big_sub(p, &vec![2]);
    big_powmod(a, &exp, p)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => sha256(data).to_vec(),
            HashAlg::Sha384 => ed25519::sha384(data).to_vec(),
            HashAlg::Sha512 => ed25519::sha512(data).to_vec(),
        }
    }
    fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            "2.16.840.1.101.3.4.2.1" => Some(HashAlg::Sha256),
            "2.16.840.1.101.3.4.2.2" => Some(HashAlg::Sha384),
            "2.16.840.1.101.3.4.2.3" => Some(HashAlg::Sha512),
            _ => None,
        }
    }
    /// DigestInfo prefix (RFC 8017) for RSA PKCS#1 v1.5.
    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            HashAlg::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            HashAlg::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            HashAlg::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

/// AlgorithmIdentifier: OID plus optional parameters TLV.
fn alg_id(d: &[u8], t: Tlv) -> Option<(String, Option<Tlv>)> {
    if t.0 != 0x30 {
        return None;
    }
    let parts = der_children(d, t.2, t.3)?;
    if parts.is_empty() || parts.len() > 2 || parts[0].0 != 0x06 {
        return None;
    }
    let oid = oid_string(&d[parts[0].2..parts[0].3])?;
    Some((oid, parts.get(1).copied()))
}

fn params_absent_or_null(d: &[u8], params: Option<Tlv>) -> bool {
    match params {
        None => true,
        Some(t) => t.0 == 0x05 && t.2 == t.3 && d[t.1..t.3] == [0x05, 0x00],
    }
}

/// Non-negative DER INTEGER content as a Big; rejects negative and
/// non-minimal encodings.
fn der_uint(content: &[u8]) -> Option<Big> {
    if content.is_empty() || content[0] & 0x80 != 0 {
        return None;
    }
    if content.len() > 1 && content[0] == 0 && content[1] & 0x80 == 0 {
        return None;
    }
    Some(big_from_be(content))
}

fn rsa_public_key(spki_bits: &[u8]) -> Option<(Big, Big)> {
    let seq = tlv_full(spki_bits, 0)?;
    if seq.0 != 0x30 || seq.3 != spki_bits.len() {
        return None;
    }
    let parts = der_children(spki_bits, seq.2, seq.3)?;
    if parts.len() != 2 || parts.iter().any(|p| p.0 != 0x02) {
        return None;
    }
    let n = der_uint(&spki_bits[parts[0].2..parts[0].3])?;
    let e = der_uint(&spki_bits[parts[1].2..parts[1].3])?;
    // Sanity bounds only (self-signature detection, not key
    // strength policy): odd modulus, odd exponent >= 3, e < n,
    // and a modulus size cap so a hostile cert cannot make the
    // modexp unbounded (certs are already size-capped on read).
    if n.is_empty()
        || n[0] & 1 == 0
        || big_bit_len(&n) > 16384
        || big_cmp(&e, &vec![3]) == std::cmp::Ordering::Less
        || e[0] & 1 == 0
        || big_cmp(&e, &n) != std::cmp::Ordering::Less
    {
        return None;
    }
    Some((n, e))
}

fn rsa_pkcs1_verify(n: &Big, e: &Big, hash: HashAlg, tbs: &[u8], sig: &[u8]) -> Option<bool> {
    let k = big_bit_len(n).div_ceil(8);
    if sig.len() != k {
        return Some(false);
    }
    let s = big_from_be(sig);
    if big_cmp(&s, n) != std::cmp::Ordering::Less {
        return Some(false);
    }
    let em = big_to_be_padded(&big_powmod(&s, e, n), k)?;
    let digest = hash.digest(tbs);
    let prefix = hash.digest_info_prefix();
    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 {
        return Some(false);
    }
    let mut expected = vec![0x00, 0x01];
    expected.resize(k - t_len - 1, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(prefix);
    expected.extend_from_slice(&digest);
    Some(em == expected)
}

fn mgf1(hash: HashAlg, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hash.digest(&input));
        counter += 1;
    }
    out.truncate(len);
    out
}

fn rsa_pss_verify(
    n: &Big,
    e: &Big,
    hash: HashAlg,
    mgf_hash: HashAlg,
    salt_len: usize,
    tbs: &[u8],
    sig: &[u8],
) -> Option<bool> {
    let mod_bits = big_bit_len(n);
    let k = mod_bits.div_ceil(8);
    if sig.len() != k {
        return Some(false);
    }
    let s = big_from_be(sig);
    if big_cmp(&s, n) != std::cmp::Ordering::Less {
        return Some(false);
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let em = big_to_be_padded(&big_powmod(&s, e, n), em_len)?;
    let m_hash = hash.digest(tbs);
    let h_len = m_hash.len();
    if em_len < h_len + salt_len + 2 || em[em_len - 1] != 0xbc {
        return Some(false);
    }
    let (masked_db, rest) = em.split_at(em_len - h_len - 1);
    let h = &rest[..h_len];
    let top_bits = 8 * em_len - em_bits;
    if top_bits > 0 && masked_db[0] >> (8 - top_bits) != 0 {
        return Some(false);
    }
    let mask = mgf1(mgf_hash, h, masked_db.len());
    let mut db: Vec<u8> = masked_db.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
    if top_bits > 0 {
        db[0] &= 0xff >> top_bits;
    }
    let ps_len = em_len - h_len - salt_len - 2;
    if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
        return Some(false);
    }
    let salt = &db[ps_len + 1..];
    let mut m_prime = vec![0u8; 8];
    m_prime.extend_from_slice(&m_hash);
    m_prime.extend_from_slice(salt);
    Some(hash.digest(&m_prime).as_slice() == h)
}

/// RSASSA-PSS-params (RFC 8017): all fields optional with SHA-1
/// defaults, which this verifier does not support (fail closed).
fn pss_params(d: &[u8], params: Option<Tlv>) -> Option<(HashAlg, HashAlg, usize)> {
    let t = params?;
    if t.0 != 0x30 {
        return None;
    }
    let (mut hash, mut mgf_hash, mut salt_len) = (None, None, None);
    // L7: DER SEQUENCE fields appear once, in tag order
    // ([0] hash, [1] mgf, [2] salt, [3] trailer). A repeated
    // field previously overwrote the earlier value (last-wins)
    // instead of being refused as malformed DER.
    let mut last_tag = 0u8;
    for field in der_children(d, t.2, t.3)? {
        if field.0 <= last_tag {
            return None;
        }
        last_tag = field.0;
        let inner = der_children(d, field.2, field.3)?;
        if inner.len() != 1 {
            return None;
        }
        let v = inner[0];
        match field.0 {
            0xa0 => {
                let (oid, p) = alg_id(d, v)?;
                if !params_absent_or_null(d, p) {
                    return None;
                }
                hash = Some(HashAlg::from_oid(&oid)?);
            }
            0xa1 => {
                let (oid, p) = alg_id(d, v)?;
                if oid != "1.2.840.113549.1.1.8" {
                    return None; // not MGF1
                }
                let (h_oid, hp) = alg_id(d, p?)?;
                if !params_absent_or_null(d, hp) {
                    return None;
                }
                mgf_hash = Some(HashAlg::from_oid(&h_oid)?);
            }
            0xa2 => {
                if v.0 != 0x02 {
                    return None;
                }
                let v = der_uint(&d[v.2..v.3])?;
                // Big is little-endian u32 limbs: one limb holds
                // any plausible salt_len (incl. >255, legal for
                // large RSA keys). Cap it sanely; the verify leg
                // still bounds it against em_len.
                if v.len() > 1 {
                    return None;
                }
                let n = v.first().copied().unwrap_or(0) as usize;
                if n > 4096 {
                    return None;
                }
                salt_len = Some(n);
            }
            0xa3 => {
                // trailerField must be 1 (0xbc).
                if v.0 != 0x02 || der_uint(&d[v.2..v.3])? != vec![1] {
                    return None;
                }
            }
            _ => return None,
        }
    }
    // Absent hash/mgf fields default to SHA-1: unsupported.
    Some((hash?, mgf_hash?, salt_len.unwrap_or(20)))
}

struct Curve {
    p: Big,
    b: Big,
    gx: Big,
    gy: Big,
    n: Big,
    coord_len: usize,
}

fn curve_by_oid(oid: &str) -> Option<Curve> {
    // SEC 2 parameters; a = p - 3 for all three curves.
    let (p, b, gx, gy, n, coord_len) = match oid {
        "1.2.840.10045.3.1.7" => (
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            32,
        ),
        "1.3.132.0.34" => (
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            48,
        ),
        "1.3.132.0.35" => (
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
            "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
            "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            66,
        ),
        _ => return None,
    };
    Some(Curve {
        p: big_from_hex(p),
        b: big_from_hex(b),
        gx: big_from_hex(gx),
        gy: big_from_hex(gy),
        n: big_from_hex(n),
        coord_len,
    })
}

/// Jacobian point (X, Y, Z); Z = 0 is infinity.
type Jac = (Big, Big, Big);

fn jac_double(c: &Curve, pt: &Jac) -> Jac {
    let (x, y, z) = pt;
    if z.is_empty() || y.is_empty() {
        return (vec![1], vec![1], Vec::new());
    }
    let p = &c.p;
    // a = -3: alpha = 3 (X - Z^2)(X + Z^2)
    let z2 = big_mulmod(z, z, p);
    let alpha = {
        let t = big_mulmod(&big_submod(x, &z2, p), &big_addmod(x, &z2, p), p);
        big_addmod(&big_addmod(&t, &t, p), &t, p)
    };
    let beta = big_mulmod(x, &big_mulmod(y, y, p), p);
    let beta4 = {
        let b2 = big_addmod(&beta, &beta, p);
        big_addmod(&b2, &b2, p)
    };
    let x3 = big_submod(
        &big_mulmod(&alpha, &alpha, p),
        &big_addmod(&beta4, &beta4, p),
        p,
    );
    let y4 = big_mulmod(&big_mulmod(y, y, p), &big_mulmod(y, y, p), p);
    let y4_8 = {
        let t = big_addmod(&y4, &y4, p);
        let t = big_addmod(&t, &t, p);
        big_addmod(&t, &t, p)
    };
    let y3 = big_submod(
        &big_mulmod(&alpha, &big_submod(&beta4, &x3, p), p),
        &y4_8,
        p,
    );
    let z3 = {
        let yz = big_mulmod(y, z, p);
        big_addmod(&yz, &yz, p)
    };
    (x3, y3, z3)
}

fn jac_add(c: &Curve, p1: &Jac, p2: &Jac) -> Jac {
    let p = &c.p;
    if p1.2.is_empty() {
        return p2.clone();
    }
    if p2.2.is_empty() {
        return p1.clone();
    }
    let z1z1 = big_mulmod(&p1.2, &p1.2, p);
    let z2z2 = big_mulmod(&p2.2, &p2.2, p);
    let u1 = big_mulmod(&p1.0, &z2z2, p);
    let u2 = big_mulmod(&p2.0, &z1z1, p);
    let s1 = big_mulmod(&p1.1, &big_mulmod(&p2.2, &z2z2, p), p);
    let s2 = big_mulmod(&p2.1, &big_mulmod(&p1.2, &z1z1, p), p);
    if u1 == u2 {
        if s1 != s2 {
            return (vec![1], vec![1], Vec::new());
        }
        return jac_double(c, p1);
    }
    let h = big_submod(&u2, &u1, p);
    let h2 = big_addmod(&h, &h, p);
    let i = big_mulmod(&h2, &h2, p);
    let j = big_mulmod(&h, &i, p);
    let r = {
        let t = big_submod(&s2, &s1, p);
        big_addmod(&t, &t, p)
    };
    let v = big_mulmod(&u1, &i, p);
    let x3 = big_submod(
        &big_submod(&big_mulmod(&r, &r, p), &j, p),
        &big_addmod(&v, &v, p),
        p,
    );
    let y3 = big_submod(
        &big_mulmod(&r, &big_submod(&v, &x3, p), p),
        &{
            let t = big_mulmod(&s1, &j, p);
            big_addmod(&t, &t, p)
        },
        p,
    );
    let z3 = {
        let t = big_addmod(&p1.2, &p2.2, p);
        let t = big_submod(&big_mulmod(&t, &t, p), &big_addmod(&z1z1, &z2z2, p), p);
        big_mulmod(&t, &h, p)
    };
    (x3, y3, z3)
}

fn jac_mul(c: &Curve, k: &Big, pt: &Jac) -> Jac {
    let mut result: Jac = (vec![1], vec![1], Vec::new());
    for i in (0..big_bit_len(k)).rev() {
        result = jac_double(c, &result);
        if big_bit(k, i) {
            result = jac_add(c, &result, pt);
        }
    }
    result
}

fn ecdsa_verify(
    curve: &Curve,
    spki_bits: &[u8],
    hash: HashAlg,
    tbs: &[u8],
    sig: &[u8],
) -> Option<bool> {
    let p = &curve.p;
    // Subject point: uncompressed or compressed SEC 1 form.
    let (qx, qy) = match spki_bits.first() {
        Some(0x04) if spki_bits.len() == 1 + 2 * curve.coord_len => (
            big_from_be(&spki_bits[1..1 + curve.coord_len]),
            big_from_be(&spki_bits[1 + curve.coord_len..]),
        ),
        Some(tag @ (0x02 | 0x03)) if spki_bits.len() == 1 + curve.coord_len => {
            let x = big_from_be(&spki_bits[1..]);
            if big_cmp(&x, p) != std::cmp::Ordering::Less {
                return Some(false);
            }
            // y^2 = x^3 - 3x + b; p % 4 == 3 on all three curves.
            let rhs = big_addmod(
                &big_submod(
                    &big_mulmod(&big_mulmod(&x, &x, p), &x, p),
                    &big_addmod(&big_addmod(&x, &x, p), &x, p),
                    p,
                ),
                &curve.b,
                p,
            );
            let exp = big_shr_bits(&big_add(p, &vec![1]), 2);
            let mut y = big_powmod(&rhs, &exp, p);
            if big_mulmod(&y, &y, p) != rhs {
                return Some(false);
            }
            if (y.first().copied().unwrap_or(0) & 1 == 1) != (*tag == 0x03) {
                y = big_submod(&Vec::new(), &y, p);
            }
            (x, y)
        }
        _ => return Some(false),
    };
    if big_cmp(&qx, p) != std::cmp::Ordering::Less || big_cmp(&qy, p) != std::cmp::Ordering::Less {
        return Some(false);
    }
    // Q on curve: y^2 == x^3 - 3x + b (mod p).
    let lhs = big_mulmod(&qy, &qy, p);
    let rhs = big_addmod(
        &big_submod(
            &big_mulmod(&big_mulmod(&qx, &qx, p), &qx, p),
            &big_addmod(&big_addmod(&qx, &qx, p), &qx, p),
            p,
        ),
        &curve.b,
        p,
    );
    if lhs != rhs {
        return Some(false);
    }
    // Signature: SEQUENCE { r, s }.
    let seq = tlv_full(sig, 0)?;
    if seq.0 != 0x30 || seq.3 != sig.len() {
        return Some(false);
    }
    let parts = der_children(sig, seq.2, seq.3)?;
    if parts.len() != 2 || parts.iter().any(|t| t.0 != 0x02) {
        return Some(false);
    }
    let (Some(r), Some(s)) = (
        der_uint(&sig[parts[0].2..parts[0].3]),
        der_uint(&sig[parts[1].2..parts[1].3]),
    ) else {
        return Some(false);
    };
    let n = &curve.n;
    if r.is_empty()
        || s.is_empty()
        || big_cmp(&r, n) != std::cmp::Ordering::Less
        || big_cmp(&s, n) != std::cmp::Ordering::Less
    {
        return Some(false);
    }
    // e = leftmost bitlen(n) bits of the digest.
    let digest = hash.digest(tbs);
    let mut e = big_from_be(&digest);
    let excess = (digest.len() * 8).saturating_sub(big_bit_len(n));
    if excess > 0 {
        e = big_shr_bits(&e, excess);
    }
    let w = big_inv_mod_prime(&s, n);
    let u1 = big_mulmod(&e, &w, n);
    let u2 = big_mulmod(&r, &w, n);
    let g: Jac = (curve.gx.clone(), curve.gy.clone(), vec![1]);
    let q: Jac = (qx, qy, vec![1]);
    let pt = jac_add(curve, &jac_mul(curve, &u1, &g), &jac_mul(curve, &u2, &q));
    if pt.2.is_empty() {
        return Some(false);
    }
    let z_inv = big_inv_mod_prime(&pt.2, p);
    let x_affine = big_mulmod(&pt.0, &big_mulmod(&z_inv, &z_inv, p), p);
    Some(big_mod(&x_affine, n) == r)
}

/// Does the certificate signature verify under the certificate's
/// own subject public key? `Some(true)` = self-signed signature
/// (whatever the issuer DN claims), `Some(false)` = signature
/// does not verify under the subject key, `None` = malformed or
/// unsupported signature algorithm (caller fails closed).
fn cert_signature_self_signed(der: &[u8]) -> Option<bool> {
    let cert = tlv_full(der, 0)?;
    if cert.0 != 0x30 || cert.3 != der.len() {
        return None;
    }
    let children = der_children(der, cert.2, cert.3)?;
    if children.len() != 3 || children[0].0 != 0x30 || children[2].0 != 0x03 {
        return None;
    }
    let (tbs, outer_alg, sig_tlv) = (children[0], children[1], children[2]);
    // Signature BIT STRING: unused-bits byte must be 0.
    if sig_tlv.3 - sig_tlv.2 < 1 || der[sig_tlv.2] != 0 {
        return None;
    }
    let sig = &der[sig_tlv.2 + 1..sig_tlv.3];
    let fields = der_children(der, tbs.2, tbs.3)?;
    let mut i = 0;
    if fields.first().map(|f| f.0) == Some(0xa0) {
        i += 1;
    }
    // serial, signature, issuer, validity, subject, SPKI.
    if fields.len() < i + 6 {
        return None;
    }
    // RFC 5280: TBS signature algorithm must equal the outer one.
    if der[fields[i + 1].1..fields[i + 1].3] != der[outer_alg.1..outer_alg.3] {
        return None;
    }
    let (sig_oid, sig_params) = alg_id(der, outer_alg)?;
    let spki = fields[i + 5];
    if spki.0 != 0x30 {
        return None;
    }
    let spki_parts = der_children(der, spki.2, spki.3)?;
    if spki_parts.len() != 2 || spki_parts[1].0 != 0x03 {
        return None;
    }
    let (spki_oid, spki_params) = alg_id(der, spki_parts[0])?;
    let bits_tlv = spki_parts[1];
    if bits_tlv.3 - bits_tlv.2 < 1 || der[bits_tlv.2] != 0 {
        return None;
    }
    let spki_bits = &der[bits_tlv.2 + 1..bits_tlv.3];
    let tbs_bytes = &der[tbs.1..tbs.3];

    let rsa_hash = match sig_oid.as_str() {
        "1.2.840.113549.1.1.11" => Some(HashAlg::Sha256),
        "1.2.840.113549.1.1.12" => Some(HashAlg::Sha384),
        "1.2.840.113549.1.1.13" => Some(HashAlg::Sha512),
        _ => None,
    };
    if let Some(hash) = rsa_hash {
        if !params_absent_or_null(der, sig_params) {
            return None;
        }
        if spki_oid != "1.2.840.113549.1.1.1" {
            return Some(false);
        }
        if !params_absent_or_null(der, spki_params) {
            return None;
        }
        let (n, e) = rsa_public_key(spki_bits)?;
        return rsa_pkcs1_verify(&n, &e, hash, tbs_bytes, sig);
    }
    if sig_oid == "1.2.840.113549.1.1.10" {
        // RSASSA-PSS. SPKI may be rsaEncryption or the restricted
        // RSASSA-PSS key type. L7: a restricted key's parameters,
        // when present, must not contradict the signature
        // parameters (previously claimed in this comment but
        // never checked); unparseable restricted parameters
        // fail closed via pss_params returning None.
        let (hash, mgf_hash, salt_len) = pss_params(der, sig_params)?;
        if spki_oid != "1.2.840.113549.1.1.1" && spki_oid != "1.2.840.113549.1.1.10" {
            return Some(false);
        }
        if spki_oid == "1.2.840.113549.1.1.10" && spki_params.is_some() {
            let restricted = pss_params(der, spki_params)?;
            if restricted != (hash, mgf_hash, salt_len) {
                return Some(false);
            }
        }
        if spki_oid == "1.2.840.113549.1.1.1" && !params_absent_or_null(der, spki_params) {
            return None;
        }
        let (n, e) = rsa_public_key(spki_bits)?;
        return rsa_pss_verify(&n, &e, hash, mgf_hash, salt_len, tbs_bytes, sig);
    }
    let ecdsa_hash = match sig_oid.as_str() {
        "1.2.840.10045.4.3.2" => Some(HashAlg::Sha256),
        "1.2.840.10045.4.3.3" => Some(HashAlg::Sha384),
        "1.2.840.10045.4.3.4" => Some(HashAlg::Sha512),
        _ => None,
    };
    if let Some(hash) = ecdsa_hash {
        if sig_params.is_some() {
            return None;
        }
        if spki_oid != "1.2.840.10045.2.1" {
            return Some(false);
        }
        // Curve parameters must be a namedCurve OID we support;
        // explicit parameters / implicitCA fail closed.
        let curve_tlv = spki_params?;
        if curve_tlv.0 != 0x06 {
            return None;
        }
        let curve_oid = oid_string(&der[curve_tlv.2..curve_tlv.3])?;
        let curve = curve_by_oid(&curve_oid)?;
        return ecdsa_verify(&curve, spki_bits, hash, tbs_bytes, sig);
    }
    if sig_oid == "1.3.101.112" {
        // Ed25519 (RFC 8410): parameters must be absent.
        if sig_params.is_some() {
            return None;
        }
        if spki_oid != "1.3.101.112" {
            return Some(false);
        }
        if spki_params.is_some() {
            return None;
        }
        let pubkey: &[u8; 32] = spki_bits.try_into().ok()?;
        let signature: &[u8; 64] = sig.try_into().ok()?;
        return Some(ed25519::verify(pubkey, tbs_bytes, signature));
    }
    None
}

// ------------------------------------------------- self-signed generation

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// CN / extra-host shape Bash callers pass: `localhost`, a domain, a
/// single label, or an IPv4 literal. Anything else (whitespace,
/// `/`, `,`, `=`, newlines) is refused before it can reach the
/// openssl config file or `-subj` argument (config injection).
fn valid_cert_host(v: &str) -> bool {
    if v.is_empty() || v.len() > 253 {
        return false;
    }
    if v.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return v.parse::<std::net::Ipv4Addr>().is_ok();
    }
    v.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// Subject CN actually encoded: X.520 ub-common-name is 64, and
/// openssl refuses a longer CN outright (maxsize=64), which made
/// every >64-char hy2 domain undeployable on the openssl path
/// while the pure path emitted a non-conforming name. The full
/// host stays in the SAN (san_entries); the CN is informational
/// for a pinned self-signed pair, so cap it at 64 bytes (the
/// validated host shape is ASCII, so this is a char boundary).
fn subject_cn(cn: &str) -> &str {
    if cn.len() > 64 {
        &cn[..64]
    } else {
        cn
    }
}

fn is_ipv4(v: &str) -> bool {
    v.parse::<std::net::Ipv4Addr>().is_ok()
}

/// One subjectAltName entry: a DNS name or an IPv4 literal.
struct SanEntry {
    is_ip: bool,
    value: String,
}

/// Bash SAN construction: always `DNS:localhost,IP:127.0.0.1`,
/// then CN (IP or DNS, skipped when already present), then extra
/// host (deduped the same way). Single source for both the openssl
/// config string ([`san_list`]) and the pure-Rust DER encoding, so
/// the two generation paths cannot drift apart.
fn san_entries(cn: &str, extra_host: &str) -> io::Result<Vec<SanEntry>> {
    if !valid_cert_host(cn) {
        return Err(invalid(format!("cert CN {cn:?} is not a host/IP")));
    }
    if !extra_host.is_empty() && !valid_cert_host(extra_host) {
        return Err(invalid(format!(
            "cert extra host {extra_host:?} is not a host/IP"
        )));
    }
    let mut entries = vec![
        SanEntry {
            is_ip: false,
            value: "localhost".to_string(),
        },
        SanEntry {
            is_ip: true,
            value: "127.0.0.1".to_string(),
        },
    ];
    let mut push = |value: &str| {
        let entry = SanEntry {
            is_ip: is_ipv4(value),
            value: value.to_string(),
        };
        if !entries
            .iter()
            .any(|e| e.is_ip == entry.is_ip && e.value == entry.value)
        {
            entries.push(entry);
        }
    };
    push(cn);
    if !extra_host.is_empty() {
        push(extra_host);
    }
    Ok(entries)
}

/// [`san_entries`] in openssl config form, byte for byte as Bash.
pub fn san_list(cn: &str, extra_host: &str) -> io::Result<String> {
    Ok(san_entries(cn, extra_host)?
        .iter()
        .map(|e| format!("{}:{}", if e.is_ip { "IP" } else { "DNS" }, e.value))
        .collect::<Vec<_>>()
        .join(","))
}

#[cfg(test)] // test oracle; production uses run_openssl_prog
fn run_openssl(args: &[&str], stdin_data: Option<&[u8]>) -> io::Result<Vec<u8>> {
    run_openssl_prog("openssl", args, stdin_data)
}

/// `prog` is a parameter only so tests can simulate a missing
/// openssl (a nonexistent path) without mutating the process PATH,
/// which parallel tests share. Production always passes "openssl".
fn run_openssl_prog(prog: &str, args: &[&str], stdin_data: Option<&[u8]>) -> io::Result<Vec<u8>> {
    // Bounded concurrent drain + deadline (leg2 residual 2: the
    // old write-stdin-then-wait_with_output shape could pipe-
    // deadlock on large input+output and buffered without cap).
    // Cert/key material is KiB-scale; 4 MiB is generous.
    let (code, stdout, stderr) = crate::safe_open::run_bounded(
        prog,
        args,
        stdin_data,
        std::time::Duration::from_secs(60),
        4 << 20,
        1 << 20,
    )
    .map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "openssl {}: {e} (openssl is required for hy2 self-signed certs)",
                args.first().copied().unwrap_or("")
            ),
        )
    })?;
    if code != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "openssl {} failed: {}",
                args.first().copied().unwrap_or(""),
                String::from_utf8_lossy(&stderr).trim()
            ),
        ));
    }
    Ok(stdout)
}

/// Bash pub1/pub2 check: the key's public half and the certificate's
/// public key hash identically (DER form). False on any error.
/// Without openssl, falls back to [`key_matches_cert_pure`] so a
/// pure-Rust-generated Ed25519 pair is reused across deploys.
pub fn key_matches_cert(key: &Path, cert: &Path) -> bool {
    key_matches_cert_prog(key, cert, "openssl")
}

fn key_matches_cert_prog(key: &Path, cert: &Path, prog: &str) -> bool {
    // N31: read both files ourselves through O_NOFOLLOW handles
    // and feed openssl via stdin. Passing paths (`-in <path>`)
    // let openssl follow a symlinked key/cert -- and a swap
    // between any pre-check and openssl's open redirected it.
    let (Ok(key_bytes), Ok(cert_bytes)) = (
        read_regular_nofollow_capped(key, 1 << 20),
        read_regular_nofollow_capped(cert, 1 << 20),
    ) else {
        return false;
    };
    key_matches_cert_bytes_prog(&key_bytes, &cert_bytes, prog)
}

/// Match check on already-read snapshots: validity, pin and the
/// public-key comparison in `existing_pair_pin` must all describe
/// the same bytes, never a cert swapped in between a first read
/// and a by-path re-read.
fn key_matches_cert_bytes_prog(key_bytes: &[u8], cert_bytes: &[u8], prog: &str) -> bool {
    // Transient openssl spawn failures under load must not read as
    // a mismatched pair; retry a few times before giving up. The
    // retries reuse the same snapshot bytes.
    for attempt in 0..3 {
        if key_matches_cert_once_bytes(key_bytes, cert_bytes, prog) {
            return true;
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    false
}

fn key_matches_cert_once_bytes(key_bytes: &[u8], cert_bytes: &[u8], prog: &str) -> bool {
    let from_key = run_openssl_prog(
        prog,
        &["pkey", "-pubout", "-outform", "der"],
        Some(key_bytes),
    );
    let cert_pub_pem = run_openssl_prog(prog, &["x509", "-pubkey", "-noout"], Some(cert_bytes));
    let (from_key, cert_pub_pem) = match (from_key, cert_pub_pem) {
        (Ok(k), Ok(c)) => (k, c),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => {
            return key_matches_cert_pure_bytes(key_bytes, cert_bytes);
        }
        _ => return false,
    };
    match run_openssl_prog(
        prog,
        &["pkey", "-pubin", "-outform", "der"],
        Some(&cert_pub_pem),
    ) {
        Ok(from_cert) => !from_key.is_empty() && sha256(&from_key) == sha256(&from_cert),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            key_matches_cert_pure_bytes(key_bytes, cert_bytes)
        }
        Err(_) => false,
    }
}

/// Decode one PEM block (`-----BEGIN <label>-----`) to DER.
fn pem_block_der(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = text[start..].find(&end)? + start;
    b64_decode(&text[start..stop])
}

/// Ed25519 AlgorithmIdentifier / SPKI building blocks (RFC 8410):
/// OID 1.3.101.112 with parameters absent (MUST NOT be present).
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

fn ed25519_spki_der(pubkey: &[u8; 32]) -> Vec<u8> {
    let alg = der_tlv(0x30, OID_ED25519);
    let mut bits = vec![0u8]; // BIT STRING unused-bits count
    bits.extend_from_slice(pubkey);
    der_tlv(0x30, &[alg, der_tlv(0x03, &bits)].concat())
}

/// Raw subjectPublicKeyInfo TLV bytes out of a certificate DER:
/// TBS children are [0] version?, serial, signature, issuer,
/// validity, subject, SPKI.
fn cert_spki_der(der: &[u8]) -> Option<&[u8]> {
    // DS-26: full structural validation (tbs_fields) plus SPKI
    // children -- trailing garbage or a pseudo-certificate must
    // not yield a "matching" SPKI.
    let (fields, i) = tbs_fields(der)?;
    let spki = fields[i + 5];
    let parts = der_children(der, spki.2, spki.3)?;
    if parts.len() != 2 || parts[0].0 != 0x30 || parts[1].0 != 0x03 {
        return None;
    }
    // BIT STRING: unused-bits byte (0..=7) + key bytes.
    if parts[1].3 - parts[1].2 < 2 || der[parts[1].2] > 7 {
        return None;
    }
    Some(&der[spki.1..spki.3])
}

/// Seed out of an unencrypted Ed25519 PKCS#8 PEM key
/// (`BEGIN PRIVATE KEY`): SEQUENCE { INTEGER 0, algId,
/// OCTET STRING { OCTET STRING seed } }. Anything else (EC SEC1
/// keys from openssl, encrypted keys, other algorithms) is `None`.
fn ed25519_seed_from_pkcs8_pem(text: &str) -> Option<[u8; 32]> {
    let der = pem_block_der(text, "PRIVATE KEY")?;
    let (tag, start, end) = tlv(&der, 0)?;
    if tag != 0x30 || end != der.len() {
        return None;
    }
    let (tag, _, pos) = tlv(&der, start)?; // version INTEGER
    if tag != 0x02 {
        return None;
    }
    let (tag, alg_start, alg_end) = tlv(&der, pos)?;
    if tag != 0x30 || &der[alg_start..alg_end] != OID_ED25519 {
        return None;
    }
    let (tag, oct_start, oct_end) = tlv(&der, alg_end)?;
    if tag != 0x04 || oct_end != der.len() {
        return None;
    }
    let inner = &der[oct_start..oct_end];
    let (tag, seed_start, seed_end) = tlv(inner, 0)?;
    if tag != 0x04 || seed_end != inner.len() {
        return None;
    }
    inner[seed_start..seed_end].try_into().ok()
}

/// Pure-Rust pub1/pub2 check for Ed25519 PKCS#8 keys: derive the
/// public key from the seed and compare its SPKI encoding with the
/// certificate's SPKI byte for byte. False on any parse failure.
fn key_matches_cert_pure(key: &Path, cert: &Path) -> bool {
    // N31: symlinked key/cert refused, never followed.
    let (Ok(key_bytes), Ok(cert_bytes)) = (
        read_regular_nofollow_capped(key, 1 << 20),
        read_regular_nofollow_capped(cert, 1 << 20),
    ) else {
        return false;
    };
    key_matches_cert_pure_bytes(&key_bytes, &cert_bytes)
}

fn key_matches_cert_pure_bytes(key_bytes: &[u8], cert_bytes: &[u8]) -> bool {
    let Ok(key_text) = std::str::from_utf8(key_bytes) else {
        return false;
    };
    let Some(seed) = ed25519_seed_from_pkcs8_pem(key_text) else {
        return false;
    };
    let Some(der) = der_of(cert_bytes) else {
        return false;
    };
    match cert_spki_der(&der) {
        Some(spki) => spki == ed25519_spki_der(&ed25519::public_key(&seed)).as_slice(),
        None => false,
    }
}

/// Generate key.pem/cert.pem inside an existing private directory
/// (Bash tmp-dir body). Returns the cert pin. openssl first (EC
/// P-256, Bash parity); only a missing openssl binary falls back
/// to the pure-Rust Ed25519 pair, every other failure aborts.
fn generate_into(dir: &Path, cn: &str, extra_host: &str) -> io::Result<String> {
    generate_into_prog(dir, cn, extra_host, "openssl")
}

fn generate_into_prog(dir: &Path, cn: &str, extra_host: &str, prog: &str) -> io::Result<String> {
    match generate_into_openssl(dir, cn, extra_host, prog) {
        Ok(pin) => Ok(pin),
        Err(e) if e.kind() == io::ErrorKind::NotFound => generate_into_pure(dir, cn, extra_host),
        Err(e) => Err(e),
    }
}

fn generate_into_openssl(dir: &Path, cn: &str, extra_host: &str, prog: &str) -> io::Result<String> {
    let san = san_list(cn, extra_host)?;
    let key_tmp = dir.join("key.pem");
    let cert_tmp = dir.join("cert.pem");
    let cnf = dir.join("openssl.cnf");
    let (key_s, cert_s, cnf_s) = (
        key_tmp
            .to_str()
            .ok_or_else(|| invalid("non-UTF8 cert dir"))?,
        cert_tmp
            .to_str()
            .ok_or_else(|| invalid("non-UTF8 cert dir"))?,
        cnf.to_str().ok_or_else(|| invalid("non-UTF8 cert dir"))?,
    );
    run_openssl_prog(
        prog,
        &["ecparam", "-genkey", "-name", "prime256v1", "-out", key_s],
        None,
    )?;
    // Config file, not -addext, so it works on OpenSSL and LibreSSL
    // (Bash SYD-B2 E15 note). CN/SAN were validated above.
    let cnf_text = format!(
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_req\nprompt = no\n[dn]\n[v3_req]\nsubjectAltName = {san}\n"
    );
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cnf)?;
        f.write_all(cnf_text.as_bytes())?;
        f.sync_all()?;
    }
    run_openssl_prog(
        prog,
        &[
            "req",
            "-new",
            "-x509",
            "-days",
            "3650",
            "-key",
            key_s,
            "-out",
            cert_s,
            "-subj",
            &format!("/CN={}", subject_cn(cn)),
            "-config",
            cnf_s,
            "-extensions",
            "v3_req",
        ],
        None,
    )?;
    run_openssl_prog(prog, &["x509", "-in", cert_s, "-noout"], None)?;
    if !key_matches_cert_prog(&key_tmp, &cert_tmp, prog) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "generated key/cert public keys do not match",
        ));
    }
    for p in [&key_tmp, &cert_tmp] {
        let f = open_regular_nofollow(p)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.sync_all()?;
    }
    hy2_cert_pin_colon(&cert_tmp)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "generated cert has no pin"))
}

// ------------------------------------------- pure-Rust Ed25519 fallback

/// One DER TLV with definite length (short or long form).
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let len = content.len().to_be_bytes();
        let first = len
            .iter()
            .position(|b| *b != 0)
            .expect("else branch: content.len() >= 0x80, so length bytes are nonzero");
        out.push(0x80 | (len.len() - first) as u8);
        out.extend_from_slice(&len[first..]);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &parts.concat())
}

/// Inverse of `days_from_civil` (Howard Hinnant's algorithm):
/// days since 1970-01-01 -> (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// X.509 validity time: UTCTime through 2049, GeneralizedTime from
/// 2050 (RFC 5280 section 4.1.2.5), always Zulu.
fn der_time(epoch: i64) -> Vec<u8> {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    let (hh, mi, ss) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if (1950..=2049).contains(&y) {
        der_tlv(
            0x17,
            format!("{:02}{mo:02}{d:02}{hh:02}{mi:02}{ss:02}Z", y % 100).as_bytes(),
        )
    } else {
        der_tlv(
            0x18,
            format!("{y:04}{mo:02}{d:02}{hh:02}{mi:02}{ss:02}Z").as_bytes(),
        )
    }
}

/// Name with a single CN RDN, as openssl `-subj /CN=<cn>` emits:
/// SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String } } }.
fn der_name_cn(cn: &str) -> Vec<u8> {
    der_seq(&[der_tlv(
        0x31,
        &der_seq(&[
            vec![0x06, 0x03, 0x55, 0x04, 0x03],
            der_tlv(0x0c, cn.as_bytes()),
        ]),
    )])
}

/// Minimal DER INTEGER content for a non-negative big-endian
/// value: strip leading zero bytes (a leading 0x00 is only legal
/// when the next byte has its high bit set), keep one zero for 0,
/// and pad with 0x00 when the top bit would read as negative.
fn der_integer_minimal(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let body = &bytes[first..];
    if body.is_empty() {
        return vec![0];
    }
    if body[0] & 0x80 != 0 {
        let mut out = vec![0u8];
        out.extend_from_slice(body);
        out
    } else {
        body.to_vec()
    }
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = ed25519::base64_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 output is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn urandom_bytes<const N: usize>() -> io::Result<[u8; N]> {
    // Key material: no clock/pid fallback, ever. A box without
    // /dev/urandom fails closed instead of minting a guessable key.
    let mut buf = [0u8; N];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut buf))
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cannot read /dev/urandom for cert key: {e}"),
            )
        })?;
    Ok(buf)
}

/// Build (key PKCS#8 PEM, cert PEM) for a fresh Ed25519 seed:
/// v3 self-signed, CN = issuer = subject, SAN extension only
/// (openssl-config parity: no BasicConstraints/KeyUsage), validity
/// now .. now + 3650 days, random 16-byte positive serial.
fn ed25519_self_signed_pems(
    seed: &[u8; 32],
    serial: [u8; 16],
    cn: &str,
    extra_host: &str,
    now_epoch: i64,
) -> io::Result<(String, String)> {
    let entries = san_entries(cn, extra_host)?;
    let pubkey = ed25519::public_key(seed);
    let alg_id = der_tlv(0x30, OID_ED25519);
    let name = der_name_cn(subject_cn(cn));
    let san_seq = der_seq(
        &entries
            .iter()
            .map(|e| {
                if e.is_ip {
                    let ip: std::net::Ipv4Addr = e
                        .value
                        .parse()
                        .expect("is_ip is set only by is_ipv4(value) or the 127.0.0.1 literal");
                    der_tlv(0x87, &ip.octets()) // [7] iPAddress
                } else {
                    der_tlv(0x82, e.value.as_bytes()) // [2] dNSName IA5String
                }
            })
            .collect::<Vec<_>>(),
    );
    let extensions = der_tlv(
        0xa3, // [3] EXPLICIT Extensions
        &der_seq(&[der_seq(&[
            vec![0x06, 0x03, 0x55, 0x1d, 0x11], // OID 2.5.29.17 subjectAltName
            der_tlv(0x04, &san_seq),
        ])]),
    );
    let tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[2])), // [0] version v3
        der_tlv(0x02, &der_integer_minimal(&serial)),
        alg_id.clone(),
        name.clone(),
        der_seq(&[der_time(now_epoch), der_time(now_epoch + 3650 * 86_400)]),
        name,
        ed25519_spki_der(&pubkey),
        extensions,
    ]);
    let sig = ed25519::sign(seed, &tbs);
    // Self-check before anything is written: the signature must
    // verify under the public key embedded above.
    if !ed25519::verify(&pubkey, &tbs, &sig) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pure-Rust cert signature does not verify",
        ));
    }
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(&sig);
    let cert_der = der_seq(&[tbs, alg_id, der_tlv(0x03, &sig_bits)]);
    // PKCS#8 PrivateKeyInfo: SEQUENCE { 0, algId, OCTET STRING {
    // OCTET STRING seed } } (RFC 8410 section 7).
    let key_der = der_seq(&[
        der_tlv(0x02, &[0]),
        der_tlv(0x30, OID_ED25519),
        der_tlv(0x04, &der_tlv(0x04, seed)),
    ]);
    Ok((
        pem_encode("PRIVATE KEY", &key_der),
        pem_encode("CERTIFICATE", &cert_der),
    ))
}

/// Pure-Rust twin of the openssl body above, for boxes without
/// openssl. Same files, modes, match check and pin contract.
fn generate_into_pure(dir: &Path, cn: &str, extra_host: &str) -> io::Result<String> {
    // Validate before touching the filesystem (openssl-path parity).
    san_entries(cn, extra_host)?;
    let seed = urandom_bytes::<32>()?;
    let mut serial = urandom_bytes::<16>()?;
    serial[0] &= 0x7f; // positive INTEGER without a pad byte
    if serial.iter().all(|b| *b == 0) {
        serial[15] = 1;
    }
    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("system clock: {e}")))?;
    let (key_pem, cert_pem) = ed25519_self_signed_pems(&seed, serial, cn, extra_host, now_epoch)?;
    let key_tmp = dir.join("key.pem");
    let cert_tmp = dir.join("cert.pem");
    // The openssl attempt may have left key.pem/openssl.cnf behind
    // if the binary vanished mid-run; the temp dir is private and
    // ours, so clear its known names before create_new writes.
    for name in ["key.pem", "cert.pem", "openssl.cnf"] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    for (path, pem) in [(&key_tmp, &key_pem), (&cert_tmp, &cert_pem)] {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(pem.as_bytes())?;
        f.sync_all()?;
    }
    if !key_matches_cert_pure(&key_tmp, &cert_tmp) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "generated key/cert public keys do not match",
        ));
    }
    hy2_cert_pin_colon(&cert_tmp)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "generated cert has no pin"))
}

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        // Only remove the real directory we created; if it was
        // swapped for a symlink, unlink the link, never follow it
        // into a foreign tree.
        match fs::symlink_metadata(&self.0) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
                let _ = fs::remove_dir_all(&self.0);
            }
            Ok(_) => {
                let _ = fs::remove_file(&self.0);
            }
            Err(_) => {}
        }
    }
}

/// Private temp dir inside `parent` (same filesystem, so the final
/// renames are atomic), Bash `mktemp -d "$dir/.A-Box-cert.XXXXXX"`.
///
/// Uniqueness must not rest on the wall clock alone: the old
/// pid+nanos name collided for concurrent same-process callers
/// (parallel tests/threads) whenever the clock granularity was
/// coarser than the retry loop, and 64 spin retries could all
/// recompute the same name and fail `AlreadyExists` — the cert
/// flake. A process-wide atomic counter makes every attempt in
/// this process distinct by construction; /dev/urandom bytes
/// (Bash mktemp's randomness) separate processes and keep the
/// name unpredictable. The clock is only a fallback mixer.
fn make_tmp_dir(parent: &Path) -> io::Result<TmpDir> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    for _ in 0..64 {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let mut rand = [0u8; 8];
        let rand = match fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut rand))
        {
            Ok(()) => u64::from_le_bytes(rand),
            Err(_) => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0),
        };
        let dir = parent.join(format!(
            ".A-Box-cert.{}-{seq:x}-{rand:016x}",
            std::process::id()
        ));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(TmpDir(dir)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot create cert temp dir",
    ))
}

/// A freshly generated pair held in memory (key PEM, cert PEM, pin).
/// The temp dir is created under `tmp_parent` and always removed.
#[cfg(test)] // in-memory pair is a test fixture; production writes atomically
pub struct GeneratedPair {
    pub key_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub pin_colon: String,
}

#[cfg(test)]
pub fn generate_self_signed_pair(
    cn: &str,
    extra_host: &str,
    tmp_parent: &Path,
) -> io::Result<GeneratedPair> {
    // N31: the private key is generated under tmp_parent; a
    // symlinked ancestor would redirect it outside the intended
    // tree. Refuse before creating anything.
    check_dir_chain(tmp_parent)?;
    let tmp = make_tmp_dir(tmp_parent)?;
    let pin_colon = generate_into(&tmp.0, cn, extra_host)?;
    Ok(GeneratedPair {
        key_pem: read_regular_nofollow_capped(&tmp.0.join("key.pem"), 1 << 20)?,
        cert_pem: read_regular_nofollow_capped(&tmp.0.join("cert.pem"), 1 << 20)?,
        pin_colon,
    })
}

/// Existing components of `dir`'s chain must be real directories
/// (Bash `path_parent_chain_safe`, reduced to what generation
/// needs): a symlinked ancestor would redirect the key write.
fn check_dir_chain(dir: &Path) -> io::Result<()> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(invalid(format!(
                    "cert dir chain symlinked at {}",
                    cur.display()
                )));
            }
            Ok(m) if !m.is_dir() => {
                return Err(invalid(format!(
                    "cert dir chain not a directory: {}",
                    cur.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn check_target(path: &Path) -> io::Result<Option<(u32, u32, u32)>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => Ok(Some((m.uid(), m.gid(), m.mode() & 0o7777))),
        Ok(_) => Err(invalid(format!(
            "cert target {} is not a regular file (symlink refused)",
            path.display()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn fsync_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(invalid(format!(
                "cert dir {} is not a real directory (symlink refused)",
                dir.display()
            )))
        }
        Err(e) => return Err(e),
    }
    fs::File::open(dir)?.sync_all()
}

/// Back up one old file with its content, owner and mode, so a
/// rollback rename restores the pair the service could read --
/// a plain 0600 process-owned copy would turn a root:service
/// 0640 cert into a process-only file on restore. Metadata and
/// content come from the same O_NOFOLLOW handle. The backup is
/// created 0600 and only widened to the original mode after the
/// write, inside the 0700 temp dir. Owner restoration mirrors
/// the replacement chown above: root must succeed (failure
/// aborts before any rename); a non-root process can only hand
/// the group over when it belongs to it, so that part is
/// best-effort and never blocks regeneration.
fn backup_file(src: &Path, bak: &Path) -> io::Result<()> {
    use io::Read as _;
    let mut src_f = open_regular_nofollow(src)?;
    let m = src_f.metadata()?;
    if m.len() > 4 << 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} too large", src.display()),
        ));
    }
    let mut data = Vec::new();
    io::Read::by_ref(&mut src_f)
        .take((4 << 20) + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > 4 << 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} too large", src.display()),
        ));
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(bak)?;
    f.write_all(&data)?;
    {
        use std::os::unix::io::AsRawFd;
        let bm = f.metadata()?;
        if (bm.uid(), bm.gid()) != (m.uid(), m.gid()) {
            let root = unsafe { libc::geteuid() } == 0;
            // Non-root: uid -1 (unchanged), group only.
            let (uid, gid) = if root {
                (m.uid(), m.gid())
            } else {
                (u32::MAX, m.gid())
            };
            if unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 && root {
                return Err(io::Error::last_os_error());
            }
        }
    }
    // chmod after chown (chown clears setuid/setgid bits).
    f.set_permissions(fs::Permissions::from_mode(m.mode() & 0o7777))?;
    f.sync_all()
}

/// Restore one backed-up file (or remove the target when there was
/// no old file). Bash `restore_file_or_remove`.
fn restore_or_remove(backup: Option<&Path>, target: &Path) -> io::Result<()> {
    match backup {
        Some(bak) => fs::rename(bak, target),
        None => match fs::remove_file(target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    }
}

/// DS2-03: crash journal for the pair install. Two renames
/// cannot be atomic for non-cooperating readers, and a
/// SIGKILL/power loss between them left a mismatched pair
/// with backups only in a temp dir. The journal lives in the
/// cert dir: backups + READY are fsynced before the first
/// rename, COMMITTED after the second; recovery (next
/// generate / existing_pair_pin, under the dir flock)
/// restores the old pair when READY without COMMITTED, and
/// just cleans up otherwise. Readers between the renames can
/// still observe the transient mismatch -- only the service
/// reloading after A-Box returns is protected.
const PAIR_JOURNAL: &str = ".abox-pair-journal";

fn pair_journal_recover(dir: &Path, key: &Path, cert: &Path) -> io::Result<()> {
    let journal = dir.join(PAIR_JOURNAL);
    match fs::symlink_metadata(&journal) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(invalid(format!(
                "cert pair journal {} is not a real directory; refusing",
                journal.display()
            )))
        }
    }
    let ready = journal.join("READY").exists();
    let committed = journal.join("COMMITTED").exists();
    if ready && !committed {
        for (bak, target) in [
            (journal.join("key.old"), key),
            (journal.join("cert.old"), cert),
        ] {
            let slot = if bak.exists() {
                Some(bak.as_path())
            } else {
                None
            };
            restore_or_remove(slot, target)?;
        }
        fsync_dir(dir)?;
    }
    fs::remove_dir_all(&journal)?;
    fsync_dir(dir)
}

fn pair_journal_marker(journal: &Path, name: &str) -> io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(journal.join(name))?;
    f.write_all(b"ok\n")?;
    f.sync_all()?;
    fsync_dir(journal)
}

/// Bash `generate_self_signed_cert_atomically <key> <cert> <cn>
/// [extra_host]`, returning the new cert's pinSHA256 colon-hex.
///
/// Key and cert must share a directory; the directory is created
/// 0700 when missing (production ownership/mode normalization to
/// root:service-group 0750/0640 is the caller's wiring, as in Bash
/// `prepare_abox_runtime_permissions`). An existing pair's owner is
/// preserved on the replacements so a service-readable old pair
/// never becomes root-only. On any failure after the first rename
/// the old pair is restored; if even that fails, the backups are
/// kept in the temp dir and its path is named in the error.
pub fn generate_self_signed_cert_atomically(
    key: &Path,
    cert: &Path,
    cn: &str,
    extra_host: &str,
) -> io::Result<String> {
    // A bare relative filename has parent "" -- that is ".", not
    // a missing directory.
    let dir_of = |p: &Path| -> PathBuf {
        match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        }
    };
    let dir = dir_of(key);
    if dir_of(cert) != dir {
        return Err(invalid("cert key/cert must share a directory"));
    }
    if key == cert {
        return Err(invalid("cert key and cert are the same path"));
    }
    // Validate CN/extra before touching the filesystem.
    san_list(cn, extra_host)?;
    check_dir_chain(&dir)?;
    if fs::symlink_metadata(&dir).is_err() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        // recursive create applies the mode to every level; only
        // the leaf is ours to tighten, parents keep it too (0700
        // ancestors are the safe side for a key directory).
        // Re-validate the chain we just created (a racing symlink
        // swap must not redirect the key write).
        check_dir_chain(&dir)?;
    }
    // Serialize installs into this directory: two concurrent
    // generators each rename key then cert, and an interleave
    // lands one pair's key beside the other's cert (pin returned
    // for a cert whose key is gone). An flock on the directory
    // itself leaves no lock-file residue and dies with the
    // process. Held until return via _dir_lock.
    let _dir_lock = {
        use std::os::unix::io::AsRawFd;
        let f = fs::File::open(&dir)?;
        if !f.metadata()?.is_dir() {
            return Err(invalid("cert dir is not a directory"));
        }
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        f
    };
    // DS2-03: a previous crashed install is rolled back
    // before anything reads the pair as current.
    pair_journal_recover(&dir, key, cert)?;
    let key_owner = check_target(key)?;
    let cert_owner = check_target(cert)?;
    if key_owner.is_some() && cert_owner.is_some() {
        use std::os::unix::fs::MetadataExt;
        let (km, cm) = (fs::symlink_metadata(key)?, fs::symlink_metadata(cert)?);
        if km.dev() == cm.dev() && km.ino() == cm.ino() {
            return Err(invalid("cert key and cert are the same file"));
        }
    }

    let tmp = make_tmp_dir(&dir)?;
    let pin = generate_into(&tmp.0, cn, extra_host)?;
    let key_tmp = tmp.0.join("key.pem");
    let cert_tmp = tmp.0.join("cert.pem");

    // Preserve an existing pair's ownership (see doc comment).
    // Best-effort only when it would actually change something and
    // we are root; a failed chown aborts before any rename.
    if unsafe { libc::geteuid() } == 0 {
        for (tmp_file, owner) in [(&key_tmp, key_owner), (&cert_tmp, cert_owner)] {
            if let Some((uid, gid, _mode)) = owner {
                // fchown on an O_NOFOLLOW handle: path chown would
                // follow a tmp file swapped for a symlink.
                let f = open_regular_nofollow(tmp_file)?;
                let m = f.metadata()?;
                if (m.uid(), m.gid()) != (uid, gid) {
                    use std::os::unix::io::AsRawFd;
                    if unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
        }
    }

    // Back up the old pair into the crash journal (DS2-03),
    // READY fsynced before the first rename.
    let journal = dir.join(PAIR_JOURNAL);
    fs::DirBuilder::new().mode(0o700).create(&journal)?;
    let mut key_bak = None;
    let mut cert_bak = None;
    // Backups are read through O_NOFOLLOW handles: fs::copy would
    // follow a key/cert swapped for a symlink after check_target.
    let backup_res = (|| -> io::Result<()> {
        for (src, owner, name, slot) in [
            (key, key_owner, "key.old", &mut key_bak),
            (cert, cert_owner, "cert.old", &mut cert_bak),
        ] {
            if owner.is_some() {
                let bak = journal.join(name);
                backup_file(src, &bak)?;
                *slot = Some(bak);
            }
        }
        pair_journal_marker(&journal, "READY")?;
        fsync_dir(&dir)
    })();
    if let Err(e) = backup_res {
        let _ = fs::remove_dir_all(&journal);
        return Err(e);
    }

    // Key is always 0600; the cert keeps its previous mode (N-25:
    // a 0640 group-readable cert must not be tightened under the
    // service that reads it via the group). Fresh pair: 0600 both.
    let cert_mode = cert_owner.map(|(_, _, m)| m).unwrap_or(0o600);
    // The installed-pin re-derivation is part of the commit: any
    // failure after the first rename -- including an unreadable
    // landed cert -- restores the old pair instead of reporting
    // failure over a half-trusted new pair with the backups
    // dropped by the temp-dir destructor.
    let commit = (|| -> io::Result<String> {
        // Exact modes on the tmp files BEFORE the renames: the
        // landed pair never sits at a wider tmp mode.
        for (p, mode) in [(&key_tmp, 0o600), (&cert_tmp, cert_mode)] {
            let f = open_regular_nofollow(p)?;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            f.sync_all()?;
        }
        fs::rename(&key_tmp, key)?;
        fs::rename(&cert_tmp, cert)?;
        // chmod through O_NOFOLLOW handles: path chmod would
        // follow a target swapped for a symlink after the rename.
        for (p, mode) in [(key, 0o600), (cert, cert_mode)] {
            let f = open_regular_nofollow(p)?;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            f.sync_all()?;
        }
        fsync_dir(&dir)?;
        // Re-derive the pin from the landed cert: what clients
        // pin must be what is on disk, not what was in the temp
        // dir.
        let landed = hy2_cert_pin_colon(cert).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("installed cert unreadable (temp pin was {pin})"),
            )
        })?;
        fsync_dir(&dir)?;
        // DS2-03: pair landed durably; journal recovery must
        // not restore the old pair over it.
        pair_journal_marker(&journal, "COMMITTED")?;
        Ok(landed)
    })();
    if let Err(e) = commit {
        // Every rollback step runs (N-25): a failed key restore
        // must not skip the cert restore.
        let mut rb: io::Result<()> = Ok(());
        for step in [
            restore_or_remove(key_bak.as_deref(), key),
            restore_or_remove(cert_bak.as_deref(), cert),
            fsync_dir(&dir),
        ] {
            if let Err(se) = step {
                rb = match rb {
                    Ok(()) => Err(se),
                    Err(prev) => Err(io::Error::new(prev.kind(), format!("{prev}; also {se}"))),
                };
            }
        }
        return match rb {
            Ok(()) => {
                let _ = fs::remove_dir_all(&journal);
                let _ = fsync_dir(&dir);
                Err(e)
            }
            Err(rb_e) => Err(io::Error::new(
                e.kind(),
                format!(
                    "cert install failed ({e}); rollback incomplete ({rb_e}); \
                     old key/cert backups kept in {} (key.old/cert.old)",
                    journal.display()
                ),
            )),
        };
    }
    // Committed: drop the journal (a crash here leaves
    // COMMITTED behind and recovery only cleans up).
    let _ = fs::remove_dir_all(&journal);
    let _ = fsync_dir(&dir);
    commit
}

/// Pin of an existing pair worth reusing: both regular non-symlink
/// files, cert currently valid (notBefore <= now < notAfter), and
/// key/cert public halves match. `None` means regenerate.
pub fn existing_pair_pin(key: &Path, cert: &Path, now_epoch: i64) -> Option<String> {
    // DS2 suspicion 2: take the same dir flock the generator
    // holds and run crash recovery first, so the pin never
    // describes a pair mid-install or left mismatched by a
    // crashed one. Failure = regenerate (which surfaces it).
    if let (Some(kdir), Some(cdir)) = (key.parent(), cert.parent()) {
        if kdir == cdir && !kdir.as_os_str().is_empty() {
            use std::os::unix::io::AsRawFd;
            let f = fs::File::open(kdir).ok()?;
            if !f.metadata().ok()?.is_dir() {
                return None;
            }
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return None;
            }
            pair_journal_recover(kdir, key, cert).ok()?;
            // _lock held to end of scope via f.
            return existing_pair_pin_locked(key, cert, now_epoch, &f);
        }
    }
    existing_pair_pin_locked(key, cert, now_epoch, &())
}

fn existing_pair_pin_locked(
    key: &Path,
    cert: &Path,
    now_epoch: i64,
    _lock: &dyn std::any::Any,
) -> Option<String> {
    // One snapshot per file: validity, key match and the returned
    // pin all describe the same cert bytes. Re-reading the cert
    // by path for the match check would let a concurrently
    // swapped-in expired/not-yet-valid cert pass on the old
    // snapshot's validity while the pin named the old cert.
    let key_bytes = read_regular_nofollow_capped(key, 1 << 20).ok()?;
    if key_bytes.is_empty() {
        return None;
    }
    let bytes = read_regular_nofollow_capped(cert, 1 << 20).ok()?;
    let der = der_of(&bytes)?;
    let (nb, na) = validity_epochs(&der)?;
    if now_epoch < nb || now_epoch >= na {
        return None;
    }
    if !key_matches_cert_bytes_prog(&key_bytes, &bytes, "openssl") {
        return None;
    }
    cert_pin_colon(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-cert-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    #[test]
    fn sha256_and_pin_normalize() {
        // FIPS 180-4 example: SHA256("abc").
        assert_eq!(
            colon_hex(&sha256(b"abc")),
            "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:\
             B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
        );
        let plain = "a".repeat(64);
        assert_eq!(normalize_pin(&plain).unwrap(), vec!["AA"; 32].join(":"));
        assert_eq!(
            normalize_pin(&vec!["aa"; 32].join(":")).unwrap(),
            vec!["AA"; 32].join(":")
        );
        for bad in ["", "zz", &"a".repeat(63), &"a".repeat(65), "AA:BB", "a:b"] {
            assert!(normalize_pin(bad).is_none(), "{bad:?}");
        }
        assert!(cert_pin_colon(b"not a cert").is_none());
        assert!(cert_pin_colon(
            b"-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
        )
        .is_none());
    }

    #[test]
    fn spki_pin_matches_openssl_and_differs_from_cert_pin() {
        // sing-box certificate_public_key_sha256 is the SPKI
        // hash, NOT the whole-cert fingerprint: both values
        // must exist and must differ, and the SPKI value must
        // equal openssl's pubkey-DER SHA256 (base64).
        let root = tempdir("spki");
        let pin = generate_into_pure(&root, "tuic.example.com", "").unwrap();
        let cert = root.join("cert.pem");
        let spki = cert_file_spki_sha256_base64(&cert).unwrap();
        assert_eq!(spki.len(), 44, "{spki}");
        assert_ne!(spki, pin);
        let pubkey_pem = run_openssl(
            &["x509", "-in", cert.to_str().unwrap(), "-pubkey", "-noout"],
            None,
        )
        .unwrap();
        let spki_der =
            run_openssl(&["pkey", "-pubin", "-outform", "der"], Some(&pubkey_pem)).unwrap();
        assert_eq!(
            spki,
            base64_encode_local(&sha256(&spki_der)),
            "SPKI pin must be the openssl pubkey DER hash"
        );
        assert!(cert_spki_sha256_base64(b"not a cert").is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn san_list_bash_parity_and_injection_refused() {
        assert_eq!(
            san_list("localhost", "").unwrap(),
            "DNS:localhost,IP:127.0.0.1"
        );
        assert_eq!(
            san_list("localhost", "203.0.113.7").unwrap(),
            "DNS:localhost,IP:127.0.0.1,IP:203.0.113.7"
        );
        assert_eq!(
            san_list("hy2.example.com", "203.0.113.7").unwrap(),
            "DNS:localhost,IP:127.0.0.1,DNS:hy2.example.com,IP:203.0.113.7"
        );
        // Dedup: CN/extra already in the base list or each other.
        assert_eq!(
            san_list("127.0.0.1", "localhost").unwrap(),
            "DNS:localhost,IP:127.0.0.1"
        );
        assert_eq!(
            san_list("203.0.113.7", "203.0.113.7").unwrap(),
            "DNS:localhost,IP:127.0.0.1,IP:203.0.113.7"
        );
        assert!(san_list("", "").is_err(), "empty cn");
        for bad in [
            "a/b",
            "a b",
            "a,b",
            "x\ny",
            "-bad.com",
            "bad-.com",
            "999.1.1.1",
            "a=b",
        ] {
            assert!(san_list(bad, "").is_err(), "cn {bad:?}");
            assert!(san_list("localhost", bad).is_err(), "extra {bad:?}");
        }
    }

    #[test]
    fn generate_atomic_pair_pin_and_reuse() {
        let root = tempdir("gen");
        let dir = root.join("etc/hysteria");
        let key = dir.join("server.key");
        let cert = dir.join("server.crt");
        let pin =
            generate_self_signed_cert_atomically(&key, &cert, "localhost", "203.0.113.7").unwrap();
        // Pin shape + equals openssl's own fingerprint (Bash source).
        assert_eq!(pin.len(), 95);
        let fp = run_openssl(
            &[
                "x509",
                "-in",
                cert.to_str().unwrap(),
                "-noout",
                "-fingerprint",
                "-sha256",
            ],
            None,
        )
        .unwrap();
        let fp = String::from_utf8(fp).unwrap();
        assert_eq!(pin, fp.trim().split('=').nth(1).unwrap());
        assert_eq!(hy2_cert_pin_colon(&cert).unwrap(), pin);
        // Modes 0600, EC P-256 key, SANs, ~3650 days.
        for p in [&key, &cert] {
            assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let text = run_openssl(
            &["x509", "-in", cert.to_str().unwrap(), "-noout", "-text"],
            None,
        )
        .unwrap();
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.contains("CN = localhost") || text.contains("CN=localhost"),
            "{text}"
        );
        assert!(text.contains("DNS:localhost"), "{text}");
        assert!(text.contains("IP Address:127.0.0.1"), "{text}");
        assert!(text.contains("IP Address:203.0.113.7"), "{text}");
        assert!(
            text.contains("prime256v1") || text.contains("NIST P-256"),
            "{text}"
        );
        let days = cert_days_remaining(
            &crate::safe_open::read_capped(&cert, crate::safe_open::CAP_LARGE_BYTES).unwrap(),
            now(),
        )
        .unwrap();
        assert!((3640..=3650).contains(&days), "days {days}");
        assert!(key_matches_cert(&key, &cert));
        // No temp residue.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        // Reuse verdict + expiry/mismatch rejection.
        assert_eq!(existing_pair_pin(&key, &cert, now()).unwrap(), pin);
        assert!(existing_pair_pin(&key, &cert, now() + 4000 * 86400).is_none());
        // Regeneration rotates the pair and the pin.
        let pin2 = generate_self_signed_cert_atomically(&key, &cert, "localhost", "").unwrap();
        assert_ne!(pin, pin2);
        assert_eq!(existing_pair_pin(&key, &cert, now()).unwrap(), pin2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pure_ed25519_pair_openssl_parses_and_pin_matches() {
        // The openssl-less fallback pair must be a real X.509 cert:
        // openssl (present here) is the independent parser/verifier.
        let root = tempdir("pure");
        let pin = generate_into_pure(&root, "hy2.example.com", "203.0.113.7").unwrap();
        let key = root.join("key.pem");
        let cert = root.join("cert.pem");
        for p in [&key, &cert] {
            assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(
            crate::safe_open::read_capped_string(&key, crate::safe_open::CAP_CONFIG_BYTES)
                .unwrap()
                .starts_with("-----BEGIN PRIVATE KEY-----")
        );
        // Pin equals openssl's whole-cert SHA256 fingerprint.
        let fp = run_openssl(
            &[
                "x509",
                "-in",
                cert.to_str().unwrap(),
                "-noout",
                "-fingerprint",
                "-sha256",
            ],
            None,
        )
        .unwrap();
        assert_eq!(
            pin,
            String::from_utf8(fp)
                .unwrap()
                .trim()
                .split('=')
                .nth(1)
                .unwrap()
        );
        assert_eq!(hy2_cert_pin_colon(&cert).unwrap(), pin);
        // CN/SAN/Ed25519 shape + self-signature verifies as its own CA.
        let text = run_openssl(
            &["x509", "-in", cert.to_str().unwrap(), "-noout", "-text"],
            None,
        )
        .unwrap();
        let text = String::from_utf8_lossy(&text);
        assert!(
            text.contains("CN = hy2.example.com") || text.contains("CN=hy2.example.com"),
            "{text}"
        );
        assert!(text.contains("DNS:localhost"), "{text}");
        assert!(text.contains("DNS:hy2.example.com"), "{text}");
        assert!(text.contains("IP Address:127.0.0.1"), "{text}");
        assert!(text.contains("IP Address:203.0.113.7"), "{text}");
        assert!(text.contains("ED25519"), "{text}");
        let verify = run_openssl(
            &[
                "verify",
                "-CAfile",
                cert.to_str().unwrap(),
                cert.to_str().unwrap(),
            ],
            None,
        )
        .unwrap();
        assert!(
            String::from_utf8_lossy(&verify).contains(": OK"),
            "{verify:?}"
        );
        let pkey = run_openssl(
            &["pkey", "-in", key.to_str().unwrap(), "-text", "-noout"],
            None,
        )
        .unwrap();
        assert!(
            String::from_utf8_lossy(&pkey).contains("ED25519"),
            "{pkey:?}"
        );
        // Exactly 3650 days of validity, starting about now.
        let der = pem_to_der(
            &crate::safe_open::read_capped_string(&cert, crate::safe_open::CAP_CONFIG_BYTES)
                .unwrap(),
        )
        .unwrap();
        let (nb, na) = validity_epochs(&der).unwrap();
        assert_eq!(na - nb, 3650 * 86_400);
        assert!((now() - nb).abs() <= 120, "nb {nb} now {}", now());
        // Match check both ways: openssl present and openssl missing.
        assert!(key_matches_cert(&key, &cert));
        assert!(key_matches_cert_prog(&key, &cert, "/nonexistent/openssl"));
        assert!(key_matches_cert_pure(&key, &cert));
        // A different pure pair's key must not match this cert.
        let root2 = tempdir("pure2");
        generate_into_pure(&root2, "localhost", "").unwrap();
        assert!(!key_matches_cert_pure(&root2.join("key.pem"), &cert));
        assert!(!key_matches_cert_prog(
            &root2.join("key.pem"),
            &cert,
            "/nonexistent/openssl"
        ));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn missing_openssl_dispatches_to_pure_fallback() {
        let root = tempdir("noopenssl");
        let pin = generate_into_prog(&root, "localhost", "", "/nonexistent/openssl").unwrap();
        assert_eq!(pin.len(), 95);
        assert_eq!(hy2_cert_pin_colon(&root.join("cert.pem")).unwrap(), pin);
        // No openssl.cnf residue from the failed attempt.
        let mut names: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["cert.pem", "key.pem"]);
        // Bad CN is still refused on the pure path, writing nothing.
        let root2 = tempdir("noopenssl-bad");
        assert!(generate_into_pure(&root2, "evil\nx", "").is_err());
        assert_eq!(fs::read_dir(&root2).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn cert_name_facts_san_cn_outside() {
        // Pure-Rust generated cert: CN + SAN DNS/IP shape.
        let root = tempdir("facts");
        generate_into_pure(&root, "cdn.example.invalid", "203.0.113.7").unwrap();
        let pem =
            crate::safe_open::read_capped(root.join("cert.pem"), crate::safe_open::CAP_LARGE_BYTES)
                .unwrap();
        let f = cert_name_facts(&pem).unwrap();
        assert_eq!(f.cn, "cdn.example.invalid");
        assert!(f.san_present);
        assert_eq!(
            f.san_dns,
            ["localhost", "cdn.example.invalid"],
            "SAN DNS only, IP entries excluded"
        );
        assert!(f.outside_san_dns.is_empty(), "{:?}", f.outside_san_dns);
        assert_eq!(f.issuer, f.subject, "self-signed");
        assert!(
            f.subject.contains("CN=cdn.example.invalid"),
            "{}",
            f.subject
        );
        // DER input works too; garbage fails closed.
        let der = pem_to_der(std::str::from_utf8(&pem).unwrap()).unwrap();
        assert_eq!(cert_name_facts(&der).unwrap().san_dns, f.san_dns);
        assert!(cert_name_facts(b"not a cert").is_none());
        assert!(cert_name_facts(&der[..der.len() - 4]).is_none());
        let _ = fs::remove_dir_all(&root);

        // openssl fixtures: SAN-mimicking OU, IP-only SAN, no SAN.
        let root = tempdir("facts-ssl");
        let mk = |name: &str, subj: &str, ext: Option<&str>| -> Vec<u8> {
            let key = root.join(format!("{name}.key"));
            let crt = root.join(format!("{name}.crt"));
            let mut args = vec![
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "30",
                "-subj",
                subj,
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                crt.to_str().unwrap(),
            ];
            if let Some(e) = ext {
                args.push("-addext");
                args.push(e);
            }
            run_openssl(&args, None).unwrap();
            crate::safe_open::read_capped(&crt, crate::safe_open::CAP_LARGE_BYTES).unwrap()
        };
        // OU holds DNS: text outside the SAN extension (OUTSAN),
        // while the real SAN covers a different name; a URI SAN
        // containing DNS: text is inside the extension, not outside.
        let pem = mk(
            "mimic",
            "/CN=real.example.invalid/OU=DNS:evil.example.invalid",
            Some("subjectAltName=DNS:real.example.invalid,URI:https://x.invalid/DNS:uri.example.invalid"),
        );
        let f = cert_name_facts(&pem).unwrap();
        assert_eq!(f.cn, "real.example.invalid");
        assert_eq!(f.san_dns, ["real.example.invalid"]);
        assert!(f.san_present);
        assert_eq!(f.outside_san_dns, ["evil.example.invalid"]);
        // IP-only SAN: present but DNS-empty (blocks CN fallback).
        let pem = mk(
            "iponly",
            "/CN=cdn.example.invalid",
            Some("subjectAltName=IP:203.0.113.7"),
        );
        let f = cert_name_facts(&pem).unwrap();
        assert!(f.san_present);
        assert!(f.san_dns.is_empty());
        assert_eq!(f.cn, "cdn.example.invalid");
        // No SAN extension at all: established absence.
        let pem = mk("nosan", "/CN=cdn.example.invalid", None);
        let f = cert_name_facts(&pem).unwrap();
        assert!(!f.san_present);
        assert!(f.san_dns.is_empty());
        assert_eq!(f.cn, "cdn.example.invalid");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn der_time_and_civil_roundtrip() {
        for epoch in [0i64, 1_700_000_000, 1_767_225_600, 2_524_608_000] {
            let days = epoch.div_euclid(86_400);
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "epoch {epoch}");
        }
        // 2026-01-01T00:00:00Z is UTCTime; 2050-01-01 GeneralizedTime.
        assert_eq!(der_time(1_767_225_600)[0], 0x17);
        assert_eq!(der_time(2_524_608_000)[0], 0x18);
        let der = der_time(2_524_608_000);
        assert_eq!(&der[2..], b"20500101000000Z");
    }

    #[test]
    fn generate_refuses_symlink_and_bad_cn_without_touching() {
        let root = tempdir("refuse");
        let dir = root.join("hysteria");
        fs::create_dir_all(&dir).unwrap();
        let victim = root.join("victim");
        fs::write(&victim, b"keep me").unwrap();
        let key = dir.join("server.key");
        let cert = dir.join("server.crt");
        std::os::unix::fs::symlink(&victim, &cert).unwrap();
        assert!(generate_self_signed_cert_atomically(&key, &cert, "localhost", "").is_err());
        assert_eq!(
            crate::safe_open::read_capped(&victim, crate::safe_open::CAP_LARGE_BYTES).unwrap(),
            b"keep me"
        );
        assert!(!key.exists(), "no key written on refusal");
        fs::remove_file(&cert).unwrap();
        assert!(generate_self_signed_cert_atomically(
            &key,
            &cert,
            "evil\nsubjectAltName=DNS:x",
            ""
        )
        .is_err());
        assert!(!key.exists() && !cert.exists());
        // Key/cert in different dirs refused.
        assert!(
            generate_self_signed_cert_atomically(&key, &root.join("x.crt"), "localhost", "")
                .is_err()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn backup_preserves_mode_through_rollback() {
        // DeepSeek shard-27: a 0640 group-readable cert backed up
        // as a 0600 process-owned copy came back unreadable to
        // the service group after a rollback rename.
        let root = tempdir("bakmode");
        let cert = root.join("server.crt");
        fs::write(&cert, b"old cert").unwrap();
        fs::set_permissions(&cert, fs::Permissions::from_mode(0o640)).unwrap();
        let bak = root.join("cert.old");
        backup_file(&cert, &bak).unwrap();
        let bm = fs::metadata(&bak).unwrap();
        assert_eq!(bm.permissions().mode() & 0o7777, 0o640);
        assert_eq!(
            (bm.uid(), bm.gid()),
            (
                fs::metadata(&cert).unwrap().uid(),
                fs::metadata(&cert).unwrap().gid()
            )
        );
        // Simulate the landed new cert, then roll back.
        fs::write(&cert, b"new cert").unwrap();
        fs::set_permissions(&cert, fs::Permissions::from_mode(0o600)).unwrap();
        restore_or_remove(Some(&bak), &cert).unwrap();
        assert_eq!(fs::read(&cert).unwrap(), b"old cert");
        assert_eq!(
            fs::metadata(&cert).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[test]
    fn ds2_03_pair_journal_recovers_crashed_install() {
        let dir = tempdir("ds203");
        let key = dir.join("key.pem");
        let cert = dir.join("cert.pem");
        let pin = generate_self_signed_cert_atomically(&key, &cert, "example.com", "").unwrap();
        let old_key = fs::read(&key).unwrap();
        let old_cert = fs::read(&cert).unwrap();
        assert!(
            !dir.join(PAIR_JOURNAL).exists(),
            "journal cleaned after commit"
        );
        // Simulate crash between renames: journal READY with
        // old backups, key already replaced by garbage.
        let journal = dir.join(PAIR_JOURNAL);
        fs::create_dir(&journal).unwrap();
        fs::write(journal.join("key.old"), &old_key).unwrap();
        fs::write(journal.join("cert.old"), &old_cert).unwrap();
        fs::write(journal.join("READY"), b"ok\n").unwrap();
        fs::write(&key, b"garbage-new-key").unwrap();
        // existing_pair_pin recovers first, then pins the old pair.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert_eq!(existing_pair_pin(&key, &cert, now).unwrap(), pin);
        assert_eq!(fs::read(&key).unwrap(), old_key);
        assert!(!journal.exists());
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn key_match_and_pair_pin_use_one_snapshot() {
        // DeepSeek shard-27: match/validity/pin must describe the
        // same bytes, not a by-path re-read.
        let root = tempdir("snapshot");
        let pair = generate_self_signed_pair("localhost", "", &root).unwrap();
        let other = generate_self_signed_pair("localhost", "", &root).unwrap();
        assert!(key_matches_cert_bytes_prog(
            &pair.key_pem,
            &pair.cert_pem,
            "openssl"
        ));
        assert!(!key_matches_cert_bytes_prog(
            &pair.key_pem,
            &other.cert_pem,
            "openssl"
        ));
        let key = root.join("server.key");
        let cert = root.join("server.crt");
        fs::write(&key, &pair.key_pem).unwrap();
        fs::write(&cert, &pair.cert_pem).unwrap();
        assert_eq!(
            existing_pair_pin(&key, &cert, now()).unwrap(),
            pair.pin_colon
        );
        // Swapped-in mismatched cert: no pin, even though the key
        // file itself is untouched.
        fs::write(&cert, &other.cert_pem).unwrap();
        assert_eq!(existing_pair_pin(&key, &cert, now()), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_generation_same_parent_no_tmp_collision() {
        // Regression for the cert flake: temp-dir names used to be
        // pid+wall-clock-nanos only, so concurrent same-process
        // generation could collide and exhaust the retry loop.
        let root = tempdir("conc");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let parent = root.clone();
                std::thread::spawn(move || {
                    generate_self_signed_pair("localhost", "", &parent).map(|p| p.pin_colon)
                })
            })
            .collect();
        let mut pins = Vec::new();
        for h in handles {
            pins.push(h.join().unwrap().unwrap());
        }
        pins.sort();
        pins.dedup();
        assert_eq!(pins.len(), 8, "every concurrent pair distinct");
        // All temp dirs cleaned up.
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod leg_d_tests {
    use super::*;

    #[test]
    fn leg_d_dns_tokens_non_ascii_no_panic() {
        // Lossy-decoded 0xFF extension byte becomes U+FFFD (3 bytes).
        let text =
            String::from_utf8_lossy(b"DNS:\xff DNS:ok.example DNS:\xc3\xa9xample DNS:b.example")
                .into_owned();
        let mut out = Vec::new();
        dns_tokens(&text, &mut out);
        assert_eq!(out, ["ok.example", "b.example"]);
    }

    #[test]
    fn leg_d_serial_minimal_der() {
        for (serial, want) in [
            (
                [0u8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
                vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
            ),
            (
                [0x80u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
                vec![0u8, 0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            ),
            ([0u8; 16], vec![0u8]),
        ] {
            let (_key, cert) =
                ed25519_self_signed_pems(&[7u8; 32], serial, "localhost", "", 1_700_000_000)
                    .unwrap();
            let der = pem_to_der(&cert).unwrap();
            let cert_tlv = tlv_full(&der, 0).unwrap();
            let children = der_children(&der, cert_tlv.2, cert_tlv.3).unwrap();
            let tbs = children[0];
            let fields = der_children(&der, tbs.2, tbs.3).unwrap();
            let serial_tlv = fields[1]; // [0] version, serial
            assert_eq!(&der[serial_tlv.2..serial_tlv.3], want.as_slice());
        }
    }
}

#[cfg(test)]
mod leg_d_tests2 {
    use super::*;

    #[test]
    fn leg_d_sha256_streaming_chunk_boundaries() {
        // Equivalence with one-shot at every padding boundary, fed
        // in awkward chunk sizes.
        for len in [
            0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 1000, 65537,
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let want = sha256(&data);
            for chunk in [1usize, 3, 63, 64, 65, 4096] {
                let mut h = Sha256::new();
                for part in data.chunks(chunk) {
                    h.update(part);
                }
                assert_eq!(h.finalize(), want, "len={len} chunk={chunk}");
            }
            let hex = sha256_hex_reader(&data[..]).unwrap();
            assert_eq!(hex.len(), 64);
            assert_eq!(
                hex,
                want.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        }
        // Known vector through the reader path.
        assert_eq!(
            sha256_hex_reader(&b"abc"[..]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn leg_d_pin_symlink_refused() {
        let dir = std::env::temp_dir().join(format!(
            "abox-cert-legd-pin-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let pair = generate_self_signed_pair("localhost", "", &dir).unwrap();
        let cert = dir.join("server.crt");
        fs::write(&cert, &pair.cert_pem).unwrap();
        assert_eq!(
            hy2_cert_pin_colon(&cert).as_deref(),
            Some(pair.pin_colon.as_str())
        );
        let link = dir.join("link.crt");
        std::os::unix::fs::symlink(&cert, &link).unwrap();
        assert_eq!(hy2_cert_pin_colon(&link), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn n31_key_matches_and_generate_refuse_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "abox-cert-n31-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let pair = generate_self_signed_pair("localhost", "", &dir).unwrap();
        let key = dir.join("key.pem");
        let cert = dir.join("cert.pem");
        fs::write(&key, &pair.key_pem).unwrap();
        fs::write(&cert, &pair.cert_pem).unwrap();
        // Real pair matches via the openssl-via-stdin path. (The
        // pure path is Ed25519-only; an openssl EC pair reads
        // false there by design, covered by existing tests.)
        assert!(key_matches_cert(&key, &cert));
        // Symlinked key or cert: refused, never followed, even
        // though the target pair genuinely matches.
        let key_link = dir.join("key-link.pem");
        let cert_link = dir.join("cert-link.pem");
        std::os::unix::fs::symlink(&key, &key_link).unwrap();
        std::os::unix::fs::symlink(&cert, &cert_link).unwrap();
        assert!(!key_matches_cert(&key_link, &cert));
        assert!(!key_matches_cert(&key, &cert_link));
        assert!(!key_matches_cert_pure(&key_link, &cert));
        assert!(!key_matches_cert_pure(&key, &cert_link));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert_eq!(existing_pair_pin(&key_link, &cert, now), None);
        assert_eq!(existing_pair_pin(&key, &cert_link, now), None);
        // Symlinked tmp_parent: generation refused up front.
        let parent_link = dir.join("parent-link");
        std::os::unix::fs::symlink(&dir, &parent_link).unwrap();
        assert!(generate_self_signed_pair("localhost", "", &parent_link).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod leg_g_tests {
    use super::*;

    #[test]
    fn leg_g_cert_cdn_facts_complete() {
        let dir = std::env::temp_dir().join(format!(
            "abox-cert-legg-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let pair = generate_self_signed_pair("cdn.example.com", "", &dir).unwrap();
        let f = cert_cdn_facts(&pair.cert_pem).unwrap();
        // Name facts ride along.
        assert!(f.san_dns.iter().any(|s| s == "cdn.example.com"), "{f:?}");
        assert_eq!(f.cn, "cdn.example.com");
        assert!(f.san_present);
        assert_eq!(f.issuer, f.subject, "self-signed fixture");
        // Validity window sane and ordered.
        assert!(f.not_before_epoch < f.not_after_epoch, "{f:?}");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(
            f.not_before_epoch <= now && now < f.not_after_epoch,
            "{f:?}"
        );
        // Self-signed openssl req -x509: CA:TRUE basicConstraints
        // (or absent => not CA); either way the flag is extracted,
        // and EKU absence means ssl-server purpose allowed.
        assert!(f.ssl_server_yes, "{f:?}");
        // Pubkey hash: 64-hex SPKI hash, NOT the whole-cert pin.
        assert_eq!(f.cert_pubkey_sha256.len(), 64, "{f:?}");
        assert!(
            f.cert_pubkey_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{f:?}"
        );
        let der = pem_to_der(std::str::from_utf8(&pair.cert_pem).unwrap()).unwrap();
        let whole = sha256(&der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_ne!(f.cert_pubkey_sha256, whole, "SPKI hash, not cert hash");
        // DER input gives identical facts; garbage fails closed.
        assert_eq!(cert_cdn_facts(&der).unwrap(), f);
        assert!(cert_cdn_facts(b"not a cert").is_none());
        assert!(cert_cdn_facts(&der[..der.len() / 2]).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn h21_normalize_pin_colon_groups() {
        let hex = "ab".repeat(32);
        assert!(normalize_pin(&hex).is_some());
        let colon = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        assert!(normalize_pin(&colon).is_some());
        let trailing = format!("{hex}{}", ":".repeat(31));
        assert_eq!(normalize_pin(&trailing), None);
        let short_group = format!("A:{}", "AB:".repeat(30));
        assert_eq!(normalize_pin(&short_group), None);
    }
    const DS17_RSA_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIIDKTCCAhGgAwIBAgIUHYGDj9qt3dKaUc7Kr/K6dh/MOsEwDQYJKoZIhvcNAQELBQAwGTEXMBUG
A1UEAwwORmFrZSBPcmlnaW4gQ0EwHhcNMjYxMjIwMDQ0NTAzWhcNMzYxMjE3MDQ0NTAzWjAeMRww
GgYDVQQDDBNjZG4uZXhhbXBsZS5pbnZhbGlkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAwrmlpJhOIVsk1UjAyX4KO18GQvn9qwFlRoYyb+kyR1YREMMKttt50I4TND5091z+y/Z5S722
Pbsw+N9BuQ6LbUHtj8bp7q6Onu+xUwdo8bbIMu+HMV3ZVN8V+5kw7kHNKw8U4niYEj2PZNYqh2mi
nw8eLgHinn6jl3pdvqvoMMSdPMKVU+D2sdNjELTVIHP+H3Dg0bRAgGRed9h++TJl5+NQ1PWSm84D
9sa89nltNpo5dh8v9mia/aGLCOcPNC+ui11Llw6cyj4t5Ii34e5uJbJ6S0IarNjV8QMFW3SJ7FLc
fR/hzdak2tiTkNzwbKMFkQ55/2Q86HTFD9NZjmys1QIDAQABo2QwYjAeBgNVHREEFzAVghNjZG4u
ZXhhbXBsZS5pbnZhbGlkMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB/wQCMAAwHQYDVR0O
BBYEFNttqPwHomgig7pjaHdVwRrWrqi2MA0GCSqGSIb3DQEBCwUAA4IBAQBvICbn4Dnw8HEifeJm
FB9Bbpr16c9CSTneM4n9mALkBYeFfzPliST9mQQpy/+F9NYaXMOEKSXK4Xvu9MtmIBNA75ix7uAc
u++yEP6beKvR/icx+mJbQ0ub33GSo30+bxtTZlNhhXcNkNWojXgEY7wbha7w7ItCc2EMMnlqZz6y
aZjPI2YberaYC4x6evB25g0Zs6xTfw+qN0stAXmRVXs94gdbBIi/fQcErjNJKQZ+4xDjOrXU+Mdw
Q+i3i2GNTANndqdfhTwZhl/XxOSBV0DLp0pdqsqq/e67OHtxsV7Kb5rHSrLGgBgBrMFWsmhyCLYS
RzuF+yeBQYGmiAIF2yNZ
-----END CERTIFICATE-----
";
    const DS17_PSS_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIIDkTCCAkWgAwIBAgIUejzs8zULcUzt9vZk6/CpV7CCZgUwQQYJKoZIhvcNAQEKMDSgDzANBglg
hkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAKIDAgEgMBkxFzAVBgNVBAMM
DkZha2UgT3JpZ2luIENBMB4XDTI2MTIyMDA0NDUwNVoXDTM2MTIxNzA0NDUwNVowHjEcMBoGA1UE
AwwTY2RuLmV4YW1wbGUuaW52YWxpZDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAIpn
jP7hHuNZQIObopdq2a75+rZxZNFTrF/PQxFUpFyESyimfb7q4ysXvgAmq9aHho+X1v2fR8m/x5c8
4pywBAtNJHl9U+uDfp0PCkSEaHXqDHcDxfKqItetp0tjcJ5wcp2MP/6fFW0FIsjHDHq8xNEb/Z77
+Rk1M3PLH2eEZFQfbZ2iLuAT4YBZcxuCWe8kpC+EuGkYrsfgJgZQFzsOxDLOQKhd8WMS0234gHzC
UzliP8vaAJ1rXhrq6Zj5W7q1wQjy85JTLdIjI7rihpPrYDMNw9GkCqH+I5nRtvbh10pnISNKM6bD
tyz9qPpKLk0Yufk3zreXctubr5BYHyOsgaUCAwEAAaNkMGIwHgYDVR0RBBcwFYITY2RuLmV4YW1w
bGUuaW52YWxpZDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQZ
bHTwLLu5xUaDFxoLuSK6fuxdbjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUAoRwwGgYJ
KoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASADggEBAFRq4TbwUKgn1Wvyt8GZ+n1NA5vUp45z
LggcS6uRMajUKbMCnCwzl9W+K48D3R1ZQ6YJdZfsj+ejRqYxpfXoIVcguz8330tbaxeJ01JrCsBk
81ys/RpCmQ87eyUQiEs2Xo9QNh6SkTZhCFJuuXlRUMgjdNDKEP+HxDrzcUuGnaO1f7oIEQFNi3OX
7rlJkSWVzqfzxCNSa9zPQ83AWmJ6rFbm40cDcFPzO5SozFJVxvF3bfy88vbaWGMVq+1xkLXOGaC/
fZwFuIAyOqiFVOjJAzAZxMhXi+u+f1j5FHgKGJFMfWYT/WHVH8KS1Unh2uinwEGOfLl3f7f/seYi
JpRdIIk=
-----END CERTIFICATE-----
";
    const DS17_P256_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIIBnTCCAUOgAwIBAgIUK7VdflU2OhVLxcIhQDub7ZqInbwwCgYIKoZIzj0EAwIwGTEXMBUGA1UE
AwwORmFrZSBPcmlnaW4gQ0EwHhcNMjYxMjIwMDQ0NTA2WhcNMzYxMjE3MDQ0NTA2WjAeMRwwGgYD
VQQDDBNjZG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYmyVkizM
/+nJw/PqLLhiUx9nJNPZqH9Yk5tAn/XnTZuP1iPKQCbB8zaAFCkHely2iw8kfQGSq5vrBGkr60Gi
OqNkMGIwHgYDVR0RBBcwFYITY2RuLmV4YW1wbGUuaW52YWxpZDATBgNVHSUEDDAKBggrBgEFBQcD
ATAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBTt/wpjR3ENTRERlywcRBpv1Vm8jDAKBggqhkjOPQQD
AgNIADBFAiBjtxT+0maS3yjAxd5QMIn/mAgMxoO+dHIeBbl7StybvwIhAMka4ZjlKjp8Y8kVHfaE
WpiauRg/8pI0Mk2uE8Bn/VRu
-----END CERTIFICATE-----
";
    const DS17_P384_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIIB2zCCAWCgAwIBAgIUM5agNApKUsrppObmL+xZjb1mt/cwCgYIKoZIzj0EAwMwGTEXMBUGA1UE
AwwORmFrZSBPcmlnaW4gQ0EwHhcNMjYxMjIwMDQ0NTA2WhcNMzYxMjE3MDQ0NTA2WjAeMRwwGgYD
VQQDDBNjZG4uZXhhbXBsZS5pbnZhbGlkMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE+JSrvy3O/AE9
/iGZREyMB9hzoPc+snWNWwwLCQw5nLZBbXD4HMl7AVRTqgb5PtSPd2Dz6KNq6KSCyNehDLq7mO/c
OHJrfi3lw2J82NDfw+5cXCPnWzjBkbYLciqs/Uofo2QwYjAeBgNVHREEFzAVghNjZG4uZXhhbXBs
ZS5pbnZhbGlkMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFGpH
1cEEucg1S2+uq/rk4eUjI6KrMAoGCCqGSM49BAMDA2kAMGYCMQDkAkf5Ccul75sP2N2H5ysM5ni+
QxinoFA0n1mjsVn5V36TDvHepDGOtXvy9f/n5mgCMQDRnH++Oh3L9DKU/yAbRCaLkO2RNCRQmn+R
r3iWpClq2Zd2JOjodgZjIhIl7R3m1QU=
-----END CERTIFICATE-----
";
    const DS17_P521_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIICJDCCAYagAwIBAgIUYvnDvsqf9oCwSK99U4HpZAIhxlowCgYIKoZIzj0EAwQwGTEXMBUGA1UE
AwwORmFrZSBPcmlnaW4gQ0EwHhcNMjYxMjIwMDQ0NTA3WhcNMzYxMjE3MDQ0NTA3WjAeMRwwGgYD
VQQDDBNjZG4uZXhhbXBsZS5pbnZhbGlkMIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQASSjmT2a5
seiew1XHmRepL6X4hS110q1UXsb488PxatDXtv+D5//S94P0V7LX6LCNcMDi33EOohO/N7o5BOPO
MTUB3kPBhBUGJ1BQA9WyhgdQJ0lDc8xhr5p+ZiJHhbeqzgyMjSFg7lHg4xpe6GMYjRX2laNzIEfg
TBhHGUQb/rBah+ajZDBiMB4GA1UdEQQXMBWCE2Nkbi5leGFtcGxlLmludmFsaWQwEwYDVR0lBAww
CgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQU4m+jyRQWLEonLvz7/dmGHz/wNyQw
CgYIKoZIzj0EAwQDgYsAMIGHAkFmsaEze8emXviRC4XrzpgmrmOc47yu2hZSn+CxDCpHluhiRsaY
BuSFH0nd2z9Q3rqrqx2os6z7x7iOcW0qeVz3agJCARwnODYD14AeRUe/MAxVRW2fVQ6A72lBpLMx
znMAXWiPnOiJRIuFJktFuLVBo14066EE0XM47TOScHZSzYzG5fJn
-----END CERTIFICATE-----
";
    const DS17_ED_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIIBXTCCAQ+gAwIBAgIUCeWWdxG1Z5qpRrXft4rYa3eEdv8wBQYDK2VwMBkxFzAVBgNVBAMMDkZh
a2UgT3JpZ2luIENBMB4XDTI2MTIyMDA0NDUwN1oXDTM2MTIxNzA0NDUwN1owHjEcMBoGA1UEAwwT
Y2RuLmV4YW1wbGUuaW52YWxpZDAqMAUGAytlcAMhAEUVaKfZwG4REpV1yHRW3IE/pO9o2aZCS17k
T+i+2Mswo2QwYjAeBgNVHREEFzAVghNjZG4uZXhhbXBsZS5pbnZhbGlkMBMGA1UdJQQMMAoGCCsG
AQUFBwMBMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFGPrjR87oElqNIMEZEtYVclmhW+cMAUGAytl
cANBAOSw4zhJKPMCoqPmyWYeymYjDBga0+F6hO7J62ECf6sDoVUUwFCo8Z3z8z1bRNBZshYP2lQf
wYsBKqXHaHohvA8=
-----END CERTIFICATE-----
";
    const DS17_RSA_LEAF: &str = "-----BEGIN CERTIFICATE-----
MIIDTDCCAjSgAwIBAgIUEVmTIXKyfwykDGFUjE8Gwhoufv4wDQYJKoZIhvcNAQEL
BQAwGTEXMBUGA1UEAwwOUmVhbCBPcmlnaW4gQ0EwHhcNMjYxMjIwMDQ0NTExWhcN
MzYxMjE3MDQ0NTExWjAeMRwwGgYDVQQDDBNjZG4uZXhhbXBsZS5pbnZhbGlkMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx5pC9IscWpgcJ+VRfOxiyso9
3/iaCDBuatw9/2TF5aBvZ91OWG69Ap88pybG9XL1WQ2rMN5XzVJZSCP7UrMBfyzn
Q2xFhixClqsBEYYSYg8O9LQXbb337qIhQqIhmnblUkuZCUBp5JE4JX2KCUcKhHhX
kACTSs/sab+V4IXkfRC2IEZ6zuwpm48VtcmkQx+ok9Gz5GBYmc6GylKnCCKDH33l
PzymD7QFfmbxT1PC07LJ5bKmOy4DayIWZ0UgT4fZ7HK/aVImhvWHDnlEI6UP4vzl
ZlKOZy+SipRTSD+ua/aQAibpAdx8h8TCo18jZY81UWPHaRaQCIWWbZyaX1WS5QID
AQABo4GGMIGDMB4GA1UdEQQXMBWCE2Nkbi5leGFtcGxlLmludmFsaWQwEwYDVR0l
BAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUZvx50d1AIP9q
CE3vXJNWRgJMXvowHwYDVR0jBBgwFoAUXTs50WyOMncjveNMw31Dx0lOdvEwDQYJ
KoZIhvcNAQELBQADggEBANQ4xNzW0ukAePdox4cnBenOaPADaibGNTNdfYcqd5me
+5ZlBTTUc7amEHf+NPrDhWRODrkbzNcUvH2ECCT0wxB5zmEe77aSCnImTIAiK/x6
G2G/wpoT0Umw7sqbX+h+axJjuaYKra7H6KnEe7skJ6p1Fjmyt6mydqgctyikczfn
v31RccHfnKaW75hcmYxMFLAo0HQUhCybJ/AD/JXHp1DMEQebSQh8h9MjhLQ8qmXF
uVgzCXLVsCO9G9lxGLaQOEClR9oGfWRy2Xm4fJxGdoWgctnqu4DhHcqz2jKU8GIt
7kP6t2Sn1qz+h2FGlK9FLQjTrZq3TXaYj3LvMQ/YjCw=
-----END CERTIFICATE-----
";
    const DS17_P256_LEAF: &str = "-----BEGIN CERTIFICATE-----
MIIBwDCCAWagAwIBAgIUPTBWBAnYqJiNsgc4S8/0nywP/kUwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOUmVhbCBPcmlnaW4gQ0EwHhcNMjYxMjIwMDQ0NTEyWhcNMzYx
MjE3MDQ0NTEyWjAeMRwwGgYDVQQDDBNjZG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAE/uqmOWXIQeeT+4A0xfla/eL1IwvaXEOeHV65
wujEzS1VpuJTPHk27dgbkX7Ys4XPIyCv/Rmh+5SPfJlkHUvLQ6OBhjCBgzAeBgNV
HREEFzAVghNjZG4uZXhhbXBsZS5pbnZhbGlkMBMGA1UdJQQMMAoGCCsGAQUFBwMB
MAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFCQe/3OqU/JxwEjAAV3FkXcoTF6bMB8G
A1UdIwQYMBaAFO7Gl5o0YeER0yoeVRj2R9RQ+jWBMAoGCCqGSM49BAMCA0gAMEUC
IQDF3JePNxwaHnV66LmrBEz0eNpA0DhJTNKi1800ip9XNgIgCh0BECsWNEYEF62q
K6KYOTPJ1IzULsC4b2NkY5KDq9s=
-----END CERTIFICATE-----
";

    #[test]
    fn ds17_big_divmod_property() {
        // Deterministic LCG limbs; q*d + r == n and r < d.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 32) as u32
        };
        for case in 0..200 {
            let n_len = 1 + (next() as usize % 20);
            let d_len = 1 + (next() as usize % 12);
            let num = big_norm((0..n_len).map(|_| next()).collect());
            let mut den = big_norm((0..d_len).map(|_| next()).collect());
            if den.is_empty() {
                den = vec![1];
            }
            let (q, r) = big_divmod(&num, &den);
            assert_eq!(
                big_add(&big_mul(&q, &den), &r),
                num,
                "case {case} reconstruction"
            );
            assert_eq!(
                big_cmp(&r, &den),
                std::cmp::Ordering::Less,
                "case {case} remainder bound"
            );
        }
        // SHA-384 FIPS vector (DS17 hash addition).
        let hex: String = ed25519::sha384(b"abc")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    const DS17_RSA512_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIIDKDCCAhCgAwIBAgITY4nap/AJ+gIGpDRwlcggzijJZzANBgkqhkiG9w0BAQ0FADAZMRcwFQYD
VQQDDA5GYWtlIE9yaWdpbiBDQTAeFw0yNjEyMjAwNDU0NTZaFw0zNjEyMTcwNDU0NTZaMB4xHDAa
BgNVBAMME2Nkbi5leGFtcGxlLmludmFsaWQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIB
AQD8Czb6iIz2bb1gO/er1tUaB6qpM2IxBNhd2XZbtculO+l1/lPC8Rw3w1Q0Wejjhx3EKCnWbZuC
j+zye5mDKwWcsDdP8M2YzQvgz6h8kMAMmzdub/Gb4uOrO2fFNHjle/veTPmSo+mmvi+SqjIhf/lo
+wTVFa639bPKqc6qR3dDTMw3lLPjsnidPOVCohIiJYkQYPeMD3hW+kXQrYgvhvASjNojeTXjhGoO
I7sJUL6OAM+LXGzh2caoFBPKZv5N9rj5rl/4PvTLkrDnF9vgbdkyXEMNif+bAQ2io+jdYdYipQfg
W6PrsgLtXB7Z4D8VVHxJCV8KE5DhptEYvNJhJjkTAgMBAAGjZDBiMB4GA1UdEQQXMBWCE2Nkbi5l
eGFtcGxlLmludmFsaWQwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAdBgNVHQ4E
FgQUn3/Jk8EWT5eBu2krhCAevbBKJgMwDQYJKoZIhvcNAQENBQADggEBAAPxgCguY8hvfVVfi+BT
kpYMH+Bs1UcyuPthm6TfHOrM4HO+dPc7C8XK7hYCqe/Rkp15CDETxeJ3uQz+fi+uoE5Uhl5oJjO0
iVA3LMLSprvOOe0SA/wTcPuwJB/jgC6yNgwvwhRefRIIUAYFmE2olwkokedBkHIJFBphjAL0a3OU
o0XqB0OW/W4b25G4VX+yJ7ySRnyRhlzP/eRsUVEGmK+qALq+U8t+kK/pxehcHYUtmkxHs4RW1Mub
/czz7nwve7dtL552yPD9nbHXinLoqSoeTKtSwzee8QbBiILyqsb9uQLwuYOpVXBwDY0LwNNDJxwm
zAimW/6wSNZ0RZbHUSo=
-----END CERTIFICATE-----
";
    const DS17_PSS384_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIIDkTCCAkWgAwIBAgIUbE1XwzqdgzV39hy8dEdyqrFsoaMwQQYJKoZIhvcNAQEKMDSgDzANBglg
hkgBZQMEAgIFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgIFAKIDAgEwMBkxFzAVBgNVBAMM
DkZha2UgT3JpZ2luIENBMB4XDTI2MTIyMDA0NTQ1OVoXDTM2MTIxNzA0NTQ1OVowHjEcMBoGA1UE
AwwTY2RuLmV4YW1wbGUuaW52YWxpZDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL7F
FAPstQiYpv9pIbJZVqiYvRhyvy6C/VJItHaTjXdzHM+FvNkiEl2SZ9vooDNhqUceUZlTUnMGSMDT
NRblStm0O2ArFKD+ZHG3HqmylL9o5bIDseZLTZOgsT//ZYcRIKgWF9/6gaHaKh7j0infs7mt98mT
gzH9lm8ZFGtSFzlK2kyW33axT4uEjVzuWSIvQJ6sLAjDQMjBXPbZ/FswcI8X0lEXU+vwsjS1PhgC
J9YhqNOqEexP1cM9/DMnJ74cJ2zU8tcHR2zDsymlevkhIhanhSHT/LcBJoLYR7WDzHMk52qIuVLP
+T9sMizteTQOE/tiYJDUh9TvCh658gvm5r8CAwEAAaNkMGIwHgYDVR0RBBcwFYITY2RuLmV4YW1w
bGUuaW52YWxpZDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQT
mcAD8RH+ey3j6X/4+qvBRVtIOjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUAoRwwGgYJ
KoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATADggEBAAicWawBekEW0VKKQN+FKPQ95L3VNr2n
ha270dn0dNwKOg/JN4BRL6I4g3IAMxZCj3GHMAXxsz8Wijjh/WGH3AK2FdOytG2celWuq2GhtqMc
5swJ+KyJxn8MzPpGZzv3OTm2vXUCSNKlA+vcbGl/DbIkQLMoWyZUogJu5drQ2UtqsVCWyIEaa42k
TTHPooYNpNUbnkPW6Z/hIHHovfR58hWgrWVaANRQCcJb3xEYJH8urndGRYPHHRpLwNPSE/11TNJU
2dSJSvb9QW+Dv71SH5M14DFrXpY22EG0FkAC9yw3CQl0dn0GX/cz53Mo0t4gCFjNs4CypPZ+ahF7
6Nlm6CU=
-----END CERTIFICATE-----
";
    const DS17_P256_512_FAKE: &str = "-----BEGIN CERTIFICATE-----
MIIBnDCCAUOgAwIBAgIUAX9I/uwkF8u9yhIvw1HMQmQZy7kwCgYIKoZIzj0EAwQwGTEXMBUGA1UE
AwwORmFrZSBPcmlnaW4gQ0EwHhcNMjYxMjIwMDQ1NTAwWhcNMzYxMjE3MDQ1NTAwWjAeMRwwGgYD
VQQDDBNjZG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErGOwoksX
FboutEIN1KYtrZgFBgTPXe29b6YOWbkQn7O9h2U5/nGbwb0Qury85k45lUDDN7mHyCka1+V/xGWs
saNkMGIwHgYDVR0RBBcwFYITY2RuLmV4YW1wbGUuaW52YWxpZDATBgNVHSUEDDAKBggrBgEFBQcD
ATAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQG3OjbkJuIMWi5nSHAE84SlWMYtjAKBggqhkjOPQQD
BANHADBEAiBw8c4cpH2uihpvb4jatpdhdJR7VMqlgWx48I6PvOIWDwIgEBJnaZDobQTRuSLTrESX
X6CIQbL1SLOU/eolyXSA/pI=
-----END CERTIFICATE-----
";
    const DS17_SHA1_SELF: &str = "-----BEGIN CERTIFICATE-----
MIIDLjCCAhagAwIBAgIUH/PdYJxtg6JNmkON7xnPvHlX7xEwDQYJKoZIhvcNAQEF
BQAwHjEcMBoGA1UEAwwTY2RuLmV4YW1wbGUuaW52YWxpZDAeFw0yNjEyMjAwNDU1
MDJaFw0zNjEyMTcwNDU1MDJaMB4xHDAaBgNVBAMME2Nkbi5leGFtcGxlLmludmFs
aWQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCtJypDl3vACG/2pL01
FZg4DSgFeSBk5+/79Yjx1ETHJRz5GdynIGxXN0osB+eCyo46QcjXP6FalfQHUGqv
zrMHllgZr8qZeEel0I5XiL0pxVrFqrwano0LIr8Nu1LME7844CVZsREZEo+eLF+j
pCImFJZ53cvrxuT7j7+YsCCtHLELWbRmd8LzFFUc+vBIArpNK7OQGTHlYl7uG84f
GUbaUr0+imI1xdwKP1Y7UdtUvMTV269aMwagEFEpHTvqqLKlb/Oc4dUcyYlw9qVm
1MyQ1964mqD/HFBjH7QVMvZxOOQagqbW66c/z8yhWbknoUzVl/NQiDORWE/Gisv0
POH/AgMBAAGjZDBiMB4GA1UdEQQXMBWCE2Nkbi5leGFtcGxlLmludmFsaWQwEwYD
VR0lBAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUyF6Nw7nd
6MoOTXyVCu9DuxlkUSAwDQYJKoZIhvcNAQEFBQADggEBAIO4IwC8NtjapwP1Rfy+
NebkkRGgxquGooz1+1v5pznZ+FDENtB5BqsHby6JddUOBiA3gZJlnzcOXBbAkrTl
yIKMMyKnM924UQKURIu7/EORquym2XgIvxeWAiJkOwZ5NXXVIlI9+kdZs1KDFhMa
99bfh2KowAO+0RUcMv7UVLDjvK4yVXyv6eEYEMXpjVSxk4pr8lHA2puD2fYzgbve
/W7LOScjzZ3qiy0GjK21yAzjHZAUNwOti+c1A2nL6Fy34pI9ovJb3j+ZTUoDRmuX
mCovufgmCJP6PVQJYRhh4IoM68Q61Q/xQToZ7mZSOe81aAON8BLQKq2WvFUrPimR
75M=
-----END CERTIFICATE-----
";
    #[test]
    fn ds17_fake_issuer_self_signed_detected() {
        // Fixtures: subject CN=cdn.example.invalid, SAN same,
        // issuer CN=Fake Origin CA, but signed with the subject
        // key itself (openssl-generated, issuer DN rewritten and
        // TBS re-signed). DN comparison passes these; the
        // signature check must not.
        for (name, pem) in [
            ("rsa", DS17_RSA_FAKE),
            ("pss", DS17_PSS_FAKE),
            ("p256", DS17_P256_FAKE),
            ("p384", DS17_P384_FAKE),
            ("p521", DS17_P521_FAKE),
            ("ed25519", DS17_ED_FAKE),
            ("rsa-sha512", DS17_RSA512_FAKE),
            ("pss-sha384", DS17_PSS384_FAKE),
            ("p256-sha512", DS17_P256_512_FAKE),
        ] {
            let f = cert_cdn_facts(pem.as_bytes()).unwrap_or_else(|| panic!("{name} parse"));
            assert_ne!(f.issuer, f.subject, "{name} fixture issuer");
            assert_eq!(f.signature_self_signed, Some(true), "{name}");
            assert_eq!(f.san_dns, ["cdn.example.invalid"], "{name}");
            assert!(!f.is_ca && f.ssl_server_yes, "{name}");
        }
        // Genuine CA-issued leaves: signature does not verify
        // under the leaf key.
        for (name, pem) in [("rsa-leaf", DS17_RSA_LEAF), ("p256-leaf", DS17_P256_LEAF)] {
            let f = cert_cdn_facts(pem.as_bytes()).unwrap_or_else(|| panic!("{name} parse"));
            assert_eq!(f.signature_self_signed, Some(false), "{name}");
        }
        // Tampered signature byte: no longer verifies.
        let der = pem_to_der(DS17_RSA_FAKE).unwrap();
        let mut bad = der.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(cert_signature_self_signed(&bad), Some(false));
        // Truncated / garbage fails closed as None.
        assert_eq!(cert_signature_self_signed(&der[..der.len() - 4]), None);
        assert_eq!(cert_signature_self_signed(b"junk"), None);
        // SHA-1 signature algorithm: unsupported, fail closed.
        let f = cert_cdn_facts(DS17_SHA1_SELF.as_bytes()).unwrap();
        assert_eq!(f.signature_self_signed, None);
        // Compressed SEC 1 subject point verifies too: rebuild
        // the P-256 fixture's SPKI bits in compressed form and
        // check the same TBS/signature against it directly.
        let der = pem_to_der(DS17_P256_FAKE).unwrap();
        let cert = tlv_full(&der, 0).unwrap();
        let children = der_children(&der, cert.2, cert.3).unwrap();
        let tbs = children[0];
        let sig = &der[children[2].2 + 1..children[2].3];
        let fields = der_children(&der, tbs.2, tbs.3).unwrap();
        let spki = der_children(&der, fields[6].2, fields[6].3).unwrap();
        let bits = &der[spki[1].2 + 1..spki[1].3];
        assert_eq!(bits[0], 0x04);
        let mut compressed = vec![if bits[64] & 1 == 1 { 0x03 } else { 0x02 }];
        compressed.extend_from_slice(&bits[1..33]);
        let curve = curve_by_oid("1.2.840.10045.3.1.7").unwrap();
        assert_eq!(
            ecdsa_verify(
                &curve,
                &compressed,
                HashAlg::Sha256,
                &der[tbs.1..tbs.3],
                sig
            ),
            Some(true)
        );
    }
}

#[cfg(test)]
mod ds26_tests {
    use super::*;

    fn oid(bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x06, bytes)
    }
    fn atv(oid_bytes: &[u8], value: &str) -> Vec<u8> {
        der_seq(&[oid(oid_bytes), der_tlv(0x0c, value.as_bytes())])
    }
    fn name(rdns: Vec<Vec<u8>>) -> Vec<u8> {
        der_seq(
            &rdns
                .into_iter()
                .map(|a| der_tlv(0x31, &a))
                .collect::<Vec<_>>(),
        )
    }
    fn cn_name(cn: &str) -> Vec<u8> {
        name(vec![atv(&[0x55, 0x04, 0x03], cn)])
    }
    fn ext(oid_bytes: &[u8], middle: Option<Vec<u8>>, value: &[u8]) -> Vec<u8> {
        let mut parts = vec![oid(oid_bytes)];
        if let Some(m) = middle {
            parts.push(m);
        }
        parts.push(der_tlv(0x04, value));
        der_seq(&parts)
    }
    fn san_value() -> Vec<u8> {
        der_seq(&[der_tlv(0x82, b"cdn.example.invalid")])
    }
    fn extensions(exts: Vec<Vec<u8>>) -> Vec<u8> {
        der_tlv(0xa3, &der_seq(&exts))
    }
    fn cert_with(issuer: Vec<u8>, subject: Vec<u8>, tail: Vec<Vec<u8>>) -> Vec<u8> {
        let alg = der_seq(&[oid(&[0x2b, 0x65, 0x70])]);
        let validity = der_seq(&[der_time(1_767_225_600), der_time(1_798_761_600)]);
        let mut fields = vec![
            der_tlv(0xa0, &der_tlv(0x02, &[2])),
            der_tlv(0x02, &[1]),
            alg.clone(),
            issuer,
            validity,
            subject,
            ed25519_spki_der(&[7u8; 32]),
        ];
        fields.extend(tail);
        der_seq(&[der_seq(&fields), alg, der_tlv(0x03, &[0, 1])])
    }
    fn plain_cert() -> Vec<u8> {
        cert_with(cn_name("a"), cn_name("a"), vec![])
    }

    #[test]
    fn ds26_fifo_open_does_not_block() {
        let dir = std::env::temp_dir().join(format!("abox-ds26-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let p = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(open_regular_nofollow(&p).map(|_| ()));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("open_regular_nofollow blocked on FIFO");
        assert!(r.is_err(), "FIFO must be refused as non-regular");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds26_name_rendering_no_collision() {
        // Issuer: one RDN CN="a, O=b". Subject: two RDNs CN=a, O=b.
        let issuer = cn_name("a, O=b");
        let subject = name(vec![
            atv(&[0x55, 0x04, 0x03], "a"),
            atv(&[0x55, 0x04, 0x0a], "b"),
        ]);
        let f = cert_name_facts(&cert_with(issuer, subject, vec![])).unwrap();
        assert_ne!(
            f.issuer, f.subject,
            "distinct Names rendered equal: {}",
            f.issuer
        );
        // Identical names still render equal (self-signed check).
        let f = cert_name_facts(&plain_cert()).unwrap();
        assert_eq!(f.issuer, f.subject);
    }

    #[test]
    fn ds26_extension_shape_strict() {
        let san_oid = [0x55, 0x1d, 0x11];
        // Positive controls: no critical, and DER critical TRUE.
        for middle in [None, Some(der_tlv(0x01, &[0xff]))] {
            let c = cert_with(
                cn_name("a"),
                cn_name("a"),
                vec![extensions(vec![ext(&san_oid, middle, &san_value())])],
            );
            assert!(cert_name_facts(&c).is_some(), "valid extension refused");
        }
        // Middle element not BOOLEAN.
        let c = cert_with(
            cn_name("a"),
            cn_name("a"),
            vec![extensions(vec![ext(
                &san_oid,
                Some(der_tlv(0x04, b"x")),
                &san_value(),
            )])],
        );
        assert!(
            cert_name_facts(&c).is_none(),
            "non-BOOLEAN critical accepted"
        );
        assert!(cert_cdn_facts(&c).is_none());
        // Explicit BOOLEAN FALSE: DER DEFAULT must be omitted.
        let c = cert_with(
            cn_name("a"),
            cn_name("a"),
            vec![extensions(vec![ext(
                &san_oid,
                Some(der_tlv(0x01, &[0x00])),
                &san_value(),
            )])],
        );
        assert!(cert_name_facts(&c).is_none(), "explicit FALSE accepted");
        // Two [3] Extensions wrappers.
        let unknown = [0x55, 0x1d, 0x0e];
        let c = cert_with(
            cn_name("a"),
            cn_name("a"),
            vec![
                extensions(vec![ext(&san_oid, None, &san_value())]),
                extensions(vec![ext(&unknown, None, b"v")]),
            ],
        );
        assert!(cert_name_facts(&c).is_none(), "duplicate [3] accepted");
        assert!(cert_cdn_facts(&c).is_none());
        // Duplicate non-SAN extnID in one wrapper.
        let c = cert_with(
            cn_name("a"),
            cn_name("a"),
            vec![extensions(vec![
                ext(&unknown, None, b"v1"),
                ext(&unknown, None, b"v2"),
            ])],
        );
        assert!(cert_name_facts(&c).is_none(), "duplicate extnID accepted");
        assert!(cert_cdn_facts(&c).is_none());
    }

    #[test]
    fn ds26_validity_bounds() {
        assert!(validity_epochs(&plain_cert()).is_some());
        // Trailing garbage after the outer SEQUENCE.
        let mut c = plain_cert();
        c.push(0);
        assert!(validity_epochs(&c).is_none(), "trailing garbage accepted");
        // Validity SEQUENCE holds only notBefore; notAfter sits
        // outside it as the next TBS field.
        let alg = der_seq(&[oid(&[0x2b, 0x65, 0x70])]);
        let fields = vec![
            der_tlv(0xa0, &der_tlv(0x02, &[2])),
            der_tlv(0x02, &[1]),
            alg.clone(),
            cn_name("a"),
            der_seq(&[der_time(1_767_225_600)]),
            der_time(1_798_761_600),
            ed25519_spki_der(&[7u8; 32]),
        ];
        let c = der_seq(&[der_seq(&fields), alg, der_tlv(0x03, &[0, 1])]);
        assert!(
            validity_epochs(&c).is_none(),
            "time outside Validity accepted"
        );
        assert!(cert_pin_colon(&c).is_none(), "pin minted for pseudo-cert");
    }

    #[test]
    fn ds26_spki_bounds() {
        assert!(cert_spki_der(&plain_cert()).is_some());
        let mut c = plain_cert();
        c.push(0);
        assert!(cert_spki_der(&c).is_none(), "trailing garbage accepted");
        // SPKI missing its BIT STRING child.
        let alg = der_seq(&[oid(&[0x2b, 0x65, 0x70])]);
        let validity = der_seq(&[der_time(1_767_225_600), der_time(1_798_761_600)]);
        let fields = vec![
            der_tlv(0xa0, &der_tlv(0x02, &[2])),
            der_tlv(0x02, &[1]),
            alg.clone(),
            cn_name("a"),
            validity,
            cn_name("a"),
            der_seq(std::slice::from_ref(&alg)),
        ];
        let c = der_seq(&[der_seq(&fields), alg, der_tlv(0x03, &[0, 1])]);
        assert!(cert_spki_der(&c).is_none(), "childless SPKI accepted");
    }
}

#[cfg(test)]
mod arena_c_tests {
    use super::*;
    fn tdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-arenac-cert-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn arena_c_oid_first_arc_multibyte_and_nonminimal() {
        // 2.999.3: first subidentifier 1079 = base128 0x88 0x37.
        assert_eq!(oid_string(&[0x88, 0x37, 0x03]).as_deref(), Some("2.999.3"));
        // 2.48: 128 = 0x81 0x00.
        assert_eq!(oid_string(&[0x81, 0x00]).as_deref(), Some("2.48"));
        assert_eq!(oid_string(&[0x55, 0x04, 0x03]).as_deref(), Some("2.5.4.3"));
        // Non-minimal base128 (leading 0x80) is not DER.
        assert_eq!(oid_string(&[0x55, 0x80, 0x03]), None);
        assert_eq!(oid_string(&[0x80, 0x55]), None);
    }
    #[test]
    fn arena_c_long_cn_subject_capped_san_full() {
        let cn = format!("{}.example.com", "a".repeat(63));
        assert!(cn.len() > 64);
        let dir = tdir("longcn");
        let pin =
            generate_self_signed_cert_atomically(&dir.join("k.pem"), &dir.join("c.pem"), &cn, "")
                .unwrap();
        assert!(!pin.is_empty());
        let bytes = fs::read(dir.join("c.pem")).unwrap();
        let facts = cert_name_facts(&bytes).unwrap();
        assert!(facts.cn.len() <= 64, "cn {} chars", facts.cn.len());
        assert!(
            facts.san_dns.iter().any(|d| d == &cn),
            "full host must stay in SAN: {:?}",
            facts.san_dns
        );
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn arena_c_same_path_and_empty_parent() {
        let dir = tdir("samepath");
        let p = dir.join("pair.pem");
        assert!(
            generate_self_signed_cert_atomically(&p, &p, "localhost", "").is_err(),
            "key==cert must refuse before destroying the pair"
        );
        assert!(!p.exists());
        let _ = fs::remove_dir_all(&dir);
        // Bare relative filenames: parent is "" and must mean ".".
        let dir2 = tdir("bare");
        let cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir2).unwrap();
        let r = generate_self_signed_cert_atomically(
            Path::new("k.pem"),
            Path::new("c.pem"),
            "localhost",
            "",
        );
        std::env::set_current_dir(cwd).unwrap();
        assert!(r.is_ok(), "bare filenames: {r:?}");
        assert!(dir2.join("k.pem").is_file() && dir2.join("c.pem").is_file());
        let _ = fs::remove_dir_all(&dir2);
    }
    #[test]
    fn arena_c_concurrent_install_same_pair_stays_matched() {
        let dir = tdir("race");
        let mut hs = Vec::new();
        for _ in 0..4 {
            let d = dir.clone();
            hs.push(std::thread::spawn(move || {
                generate_self_signed_cert_atomically(
                    &d.join("k.pem"),
                    &d.join("c.pem"),
                    "localhost",
                    "",
                )
            }));
        }
        for h in hs {
            h.join().unwrap().unwrap();
        }
        assert!(
            key_matches_cert(&dir.join("k.pem"), &dir.join("c.pem")),
            "concurrent installs interleaved key/cert from different pairs"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod neon_c_pss_tests {
    use super::*;
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
    fn parse(hex: &str) -> Option<(HashAlg, HashAlg, usize)> {
        let d = unhex(hex);
        let t = tlv_full(&d, 0)?;
        assert_eq!(t.3, d.len());
        pss_params(&d, Some(t))
    }
    #[test]
    fn neon_c_pss_params_dup_salt_and_cap() {
        // SHA-256 / MGF1-SHA-256, salt 32.
        assert_eq!(
            parse("3030a00d300b0609608648016503040201a11a301806092a864886f70d010108300b0609608648016503040201a203020120"),
            Some((HashAlg::Sha256, HashAlg::Sha256, 32))
        );
        // Salt 300 (multi-byte DER integer) is legal.
        assert_eq!(
            parse("3031a00d300b0609608648016503040201a11a301806092a864886f70d010108300b0609608648016503040201a2040202012c")
                .map(|p| p.2),
            Some(300)
        );
        // L7: a repeated [0] field is malformed DER, not last-wins.
        assert_eq!(
            parse("303fa00d300b0609608648016503040201a00d300b0609608648016503040201a11a301806092a864886f70d010108300b0609608648016503040201a203020120"),
            None
        );
        // Absurd salt_len is capped.
        assert_eq!(
            parse("3031a00d300b0609608648016503040201a11a301806092a864886f70d010108300b0609608648016503040201a20402021388"),
            None
        );
    }
}
