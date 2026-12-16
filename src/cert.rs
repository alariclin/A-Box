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
    let mut vals = Vec::new();
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return None,
        };
        vals.push(v);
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
    if da == 0 || da > dim || hh > 23 || mi > 59 || ss > 60 {
        return None;
    }
    Some(days_from_civil(year, mo, da) * 86400 + hh * 3600 + mi * 60 + ss)
}

/// Returns (not_before_epoch, not_after_epoch).
pub fn validity_epochs(der: &[u8]) -> Option<(i64, i64)> {
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version?,
    // serial, signature, issuer, validity SEQUENCE {nb, na}, ... } }
    let (tag, cert_start, _) = tlv(der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs_start, _) = tlv(der, cert_start)?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = tbs_start;
    let (tag, _, end) = tlv(der, pos)?;
    if tag == 0xa0 {
        pos = end; // explicit version
    }
    // serial, signature, issuer: skip three TLVs.
    for _ in 0..3 {
        let (_, _, end) = tlv(der, pos)?;
        pos = end;
    }
    let (tag, val_start, _) = tlv(der, pos)?;
    if tag != 0x30 {
        return None;
    }
    let (t1, s1, e1) = tlv(der, val_start)?;
    let nb = parse_time(t1, std::str::from_utf8(&der[s1..e1]).ok()?)?;
    let (t2, s2, e2) = tlv(der, e1)?;
    let na = parse_time(t2, std::str::from_utf8(&der[s2..e2]).ok()?)?;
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
    /// encodings of the same name still compare equal.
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

fn oid_string(content: &[u8]) -> Option<String> {
    let first = *content.first()?;
    let mut parts = vec![(first / 40).to_string(), (first % 40).to_string()];
    let mut val: u64 = 0;
    let mut open = false;
    for &b in &content[1..] {
        val = val.checked_shl(7)?.checked_add((b & 0x7f) as u64)?;
        open = b & 0x80 != 0;
        if !open {
            parts.push(val.to_string());
            val = 0;
        }
    }
    if open {
        return None;
    }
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
            parts.push(format!("{}={value}", attr_short_name(&oid)));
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
    let cert = tlv_full(&der, 0)?;
    if cert.0 != 0x30 || cert.3 != der.len() {
        return None;
    }
    let cert_children = der_children(&der, cert.2, cert.3)?;
    if cert_children.len() != 3 || cert_children[0].0 != 0x30 {
        return None;
    }
    let tbs = cert_children[0];
    let fields = der_children(&der, tbs.2, tbs.3)?;
    let mut i = 0;
    if fields.first().map(|f| f.0) == Some(0xa0) {
        i += 1; // explicit version
    }
    // serial, signature, issuer, validity, subject, SPKI.
    if fields.len() < i + 6 {
        return None;
    }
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
    for field in &fields[i + 6..] {
        match field.0 {
            0x81 | 0x82 => {} // issuer/subject unique IDs
            0xa3 => {
                // [3] EXPLICIT Extensions ::= SEQUENCE OF Extension.
                let wrapper = der_children(&der, field.2, field.3)?;
                if wrapper.len() != 1 || wrapper[0].0 != 0x30 {
                    return None;
                }
                for ext in der_children(&der, wrapper[0].2, wrapper[0].3)? {
                    if ext.0 != 0x30 {
                        return None;
                    }
                    let parts = der_children(&der, ext.2, ext.3)?;
                    if parts.len() < 2 || parts.len() > 3 || parts[0].0 != 0x06 {
                        return None;
                    }
                    let oid = oid_string(&der[parts[0].2..parts[0].3])?;
                    let value = parts[parts.len() - 1];
                    if value.0 != 0x04 {
                        return None;
                    }
                    let value_bytes = &der[value.2..value.3];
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
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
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
    let cert = tlv_full(&der, 0)?;
    if cert.0 != 0x30 || cert.3 != der.len() {
        return None;
    }
    let cert_children = der_children(&der, cert.2, cert.3)?;
    if cert_children.len() != 3 || cert_children[0].0 != 0x30 {
        return None;
    }
    let tbs = cert_children[0];
    let fields = der_children(&der, tbs.2, tbs.3)?;
    let mut i = 0;
    if fields.first().map(|f| f.0) == Some(0xa0) {
        i += 1; // explicit version
    }
    // serial, signature, issuer, validity, subject, SPKI.
    if fields.len() < i + 6 {
        return None;
    }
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
    for field in &fields[i + 6..] {
        match field.0 {
            0x81 | 0x82 => {} // issuer/subject unique IDs
            0xa3 => {
                let wrapper = der_children(&der, field.2, field.3)?;
                if wrapper.len() != 1 || wrapper[0].0 != 0x30 {
                    return None;
                }
                for ext in der_children(&der, wrapper[0].2, wrapper[0].3)? {
                    if ext.0 != 0x30 {
                        return None;
                    }
                    let parts = der_children(&der, ext.2, ext.3)?;
                    if parts.len() < 2 || parts.len() > 3 || parts[0].0 != 0x06 {
                        return None;
                    }
                    let oid = oid_string(&der[parts[0].2..parts[0].3])?;
                    let value = parts[parts.len() - 1];
                    if value.0 != 0x04 {
                        return None;
                    }
                    let value_bytes = &der[value.2..value.3];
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
        not_before_epoch,
        not_after_epoch,
        eku_oids,
        ssl_server_yes,
        is_ca,
        cert_pubkey_sha256,
    })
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
    // Transient openssl spawn failures under load must not read as
    // a mismatched pair; retry a few times before giving up.
    for attempt in 0..3 {
        if key_matches_cert_once(key, cert, prog) {
            return true;
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    false
}

fn key_matches_cert_once(key: &Path, cert: &Path, prog: &str) -> bool {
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
    let from_key = run_openssl_prog(
        prog,
        &["pkey", "-pubout", "-outform", "der"],
        Some(&key_bytes),
    );
    let cert_pub_pem = run_openssl_prog(prog, &["x509", "-pubkey", "-noout"], Some(&cert_bytes));
    let (from_key, cert_pub_pem) = match (from_key, cert_pub_pem) {
        (Ok(k), Ok(c)) => (k, c),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => {
            return key_matches_cert_pure_bytes(&key_bytes, &cert_bytes);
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
            key_matches_cert_pure_bytes(&key_bytes, &cert_bytes)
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
    let (tag, cert_start, _) = tlv(der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs_start, _) = tlv(der, cert_start)?;
    if tag != 0x30 {
        return None;
    }
    let mut pos = tbs_start;
    let (tag, _, end) = tlv(der, pos)?;
    if tag == 0xa0 {
        pos = end;
    }
    // serial, signature, issuer, validity, subject: skip five TLVs.
    for _ in 0..5 {
        let (_, _, end) = tlv(der, pos)?;
        pos = end;
    }
    let (tag, _, end) = tlv(der, pos)?;
    if tag != 0x30 {
        return None;
    }
    Some(&der[pos..end])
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
            &format!("/CN={cn}"),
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
    let name = der_name_cn(cn);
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
    let dir = key
        .parent()
        .ok_or_else(|| invalid("cert key has no parent dir"))?;
    if cert.parent() != Some(dir) {
        return Err(invalid("cert key/cert must share a directory"));
    }
    // Validate CN/extra before touching the filesystem.
    san_list(cn, extra_host)?;
    check_dir_chain(dir)?;
    if fs::symlink_metadata(dir).is_err() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        // recursive create applies the mode to every level; only
        // the leaf is ours to tighten, parents keep it too (0700
        // ancestors are the safe side for a key directory).
        // Re-validate the chain we just created (a racing symlink
        // swap must not redirect the key write).
        check_dir_chain(dir)?;
    }
    let key_owner = check_target(key)?;
    let cert_owner = check_target(cert)?;

    let tmp = make_tmp_dir(dir)?;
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

    // Back up the old pair inside the temp dir (Bash key.old/cert.old).
    let mut key_bak = None;
    let mut cert_bak = None;
    // Backups are read through O_NOFOLLOW handles: fs::copy would
    // follow a key/cert swapped for a symlink after check_target.
    for (src, owner, name, slot) in [
        (key, key_owner, "key.old", &mut key_bak),
        (cert, cert_owner, "cert.old", &mut cert_bak),
    ] {
        if owner.is_some() {
            let bak = tmp.0.join(name);
            let data = read_regular_nofollow_capped(src, 4 << 20)?;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&bak)?;
            f.write_all(&data)?;
            f.sync_all()?;
            *slot = Some(bak);
        }
    }

    // Key is always 0600; the cert keeps its previous mode (N-25:
    // a 0640 group-readable cert must not be tightened under the
    // service that reads it via the group). Fresh pair: 0600 both.
    let cert_mode = cert_owner.map(|(_, _, m)| m).unwrap_or(0o600);
    let commit = (|| -> io::Result<()> {
        fs::rename(&key_tmp, key)?;
        fs::rename(&cert_tmp, cert)?;
        // chmod through O_NOFOLLOW handles: path chmod would
        // follow a target swapped for a symlink after the rename.
        for (p, mode) in [(key, 0o600), (cert, cert_mode)] {
            let f = open_regular_nofollow(p)?;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            f.sync_all()?;
        }
        fsync_dir(dir)
    })();
    if let Err(e) = commit {
        // Every rollback step runs (N-25): a failed key restore
        // must not skip the cert restore.
        let mut rb: io::Result<()> = Ok(());
        for step in [
            restore_or_remove(key_bak.as_deref(), key),
            restore_or_remove(cert_bak.as_deref(), cert),
            fsync_dir(dir),
        ] {
            if let Err(se) = step {
                rb = match rb {
                    Ok(()) => Err(se),
                    Err(prev) => Err(io::Error::new(prev.kind(), format!("{prev}; also {se}"))),
                };
            }
        }
        return match rb {
            Ok(()) => Err(e),
            Err(rb_e) => {
                // Keep the backups for manual restore (Bash parity):
                // leak the temp dir instead of dropping it.
                let kept = tmp.0.clone();
                std::mem::forget(tmp);
                Err(io::Error::new(
                    e.kind(),
                    format!(
                        "cert install failed ({e}); rollback incomplete ({rb_e}); \
                         old key/cert backups kept in {} (key.old/cert.old)",
                        kept.display()
                    ),
                ))
            }
        };
    }
    // Re-derive the pin from the landed cert: what clients pin must
    // be what is on disk, not what was in the temp dir.
    hy2_cert_pin_colon(cert).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("installed cert unreadable (temp pin was {pin})"),
        )
    })
}

/// Pin of an existing pair worth reusing: both regular non-symlink
/// files, cert currently valid (notBefore <= now < notAfter), and
/// key/cert public halves match. `None` means regenerate.
pub fn existing_pair_pin(key: &Path, cert: &Path, now_epoch: i64) -> Option<String> {
    let km = fs::symlink_metadata(key).ok()?;
    if !km.file_type().is_file() || km.len() == 0 {
        return None;
    }
    let bytes = read_regular_nofollow_capped(cert, 1 << 20).ok()?;
    let der = der_of(&bytes)?;
    let (nb, na) = validity_epochs(&der)?;
    if now_epoch < nb || now_epoch >= na {
        return None;
    }
    if !key_matches_cert(key, cert) {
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
}
