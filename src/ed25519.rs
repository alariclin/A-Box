//! Pure-Rust Ed25519 verification (RFC 8032) for OTA / mirror metadata,
//! plus signing for the hy2 self-signed certificate fallback in cert.rs
//! (minimal containers without `openssl`).
//!
//! No new dependencies: SHA-512 and base64 are implemented here, the field
//! arithmetic is radix-2^51 over `p = 2^255 - 19` with `u128` products.
//! Verification inputs (public key, signature, message) are public, so its
//! scalar multiplication is variable-time; the final point comparison and
//! the `S < L` / canonical-encoding checks are done without data-dependent
//! early exit on the compared bytes. Signing ([`sign`] / [`public_key`])
//! is only for a freshly generated self-signed-cert seed — never for the
//! OTA/mirror trust root, whose private key does not exist on the device —
//! and its secret-scalar multiplication always doubles and adds, selecting
//! the result by mask instead of branching on scalar bits.
//!
//! # Wire format (identical to the Bash implementation)
//!
//! * Public key: base64 (standard alphabet, padded) of the raw 32-byte
//!   Ed25519 public key, in a table entry `"name:<base64>"`
//!   (`ABOX_SIGNING_PUBKEYS` in `src/01-bootstrap.sh`, `docs/SIGNING.md`).
//! * Signature: base64 (standard alphabet, padded) of the raw 64-byte
//!   signature `R || S`, exactly what
//!   `openssl pkeyutl -sign -rawin` produces and what the `.sig` files hold.
//! * Mirror metadata (`SHA256SUMS` on the test-tools mirror) is
//!   signed over the **raw file bytes**; verify it with
//!   [`verify_any`] passing the file contents as `msg`. (The
//!   Bash-era `CORE-VERSIONS` / `wallos-manifest.txt` consumers
//!   do not exist in this tree: core downloads verify the GitHub
//!   release digest / explicit `--sha256`, wallos uses its own
//!   manifest logic -- N-38 comment drift, corrected.)
//!
//! # OTA meta signing convention (chosen here, binding for signers)
//!
//! OTA metadata is a JSON object that carries its own detached signature in
//! a top-level `"signature"` field (base64, as above). The signed bytes are
//!
//! ```text
//! b"abox-ota-meta-v1\n" || canonical_json(meta_without_"signature")
//! ```
//!
//! where `canonical_json` is: object keys sorted bytewise, no whitespace,
//! strings escaped exactly as `serde_json` escapes a string, arrays in
//! order, `true`/`false`/`null` literal, and numbers restricted to integers
//! (a float anywhere makes the meta unverifiable — reject, never guess a
//! float formatting). The domain-separation prefix means a signature made
//! for mirror metadata (raw bytes) can never be replayed as an OTA meta
//! signature and vice versa. [`ota_meta_signing_bytes`] produces exactly
//! these bytes so the CI signer and this verifier cannot drift apart: the
//! signer feeds them to `openssl pkeyutl -sign -rawin` unchanged.
//! Note the package hash is *inside* the meta (e.g. a `"sha256"` field), so
//! signing the canonical meta binds version, hash and every other field at
//! once; signing a bare hash string was rejected because it would not bind
//! the version/channel fields around it.
//!
//! # Strictness (fail-closed)
//!
//! [`verify`] rejects: `S >= L` (non-canonical scalar), a public key or `R`
//! whose `y` coordinate is `>= p` (non-canonical encoding), a point that
//! does not decompress (not on the curve / `x = 0` with sign bit set), and
//! small-order public keys or `R` values (`[8]P == identity`, which covers
//! the identity and every point of order dividing 8). The check itself is
//! the cofactorless equation `[S]B == R + [H(R || A || M)]A` from RFC 8032
//! §5.1.7, with `H` reduced mod `L`.

// Single crate-root instance (leg3 dedup, 2026-12-13); no blanket
// dead-code allowance.

/// Hardcoded trust root, mirrored from `ABOX_SIGNING_PUBKEYS` in the Bash
/// bootstrap. Public keys only; never fetch these from the release being
/// verified. Rotation: append the new entry, switch CI signing, then drop
/// the old entry in a later release (see `docs/SIGNING.md`).
pub const ABOX_SIGNING_PUBKEYS: &[&str] =
    &["release-2026:7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ="];

/// One parsed `"name:base64(raw 32-byte pubkey)"` table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningKey {
    pub name: String,
    pub pubkey: [u8; 32],
}

/// Parse one `"name:<base64>"` entry. `None` on any malformation
/// (missing colon, empty/whitespace name, bad base64, key not 32 bytes).
pub fn parse_pubkey_entry(entry: &str) -> Option<SigningKey> {
    let (name, b64) = entry.split_once(':')?;
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return None;
    }
    let raw = base64_decode(b64.trim())?;
    let pubkey: [u8; 32] = raw.try_into().ok()?;
    Some(SigningKey {
        name: name.to_string(),
        pubkey,
    })
}

/// Parse a whole key table, all-or-nothing: one bad entry fails the table
/// (a silently dropped key could mask a rotation mistake).
pub fn parse_pubkey_table(entries: &[&str]) -> Option<Vec<SigningKey>> {
    entries.iter().map(|e| parse_pubkey_entry(e)).collect()
}

/// Verify `sig_b64` (base64 raw 64-byte signature) over `msg` against any
/// key in `keys`. This is the wiring entry point for OTA/mirror checks.
/// Empty key list, malformed base64, or a signature that verifies under no
/// key all return `false` (fail-closed).
pub fn verify_any(keys: &[SigningKey], msg: &[u8], sig_b64: &str) -> bool {
    let Some(raw) = base64_decode(sig_b64.trim()) else {
        return false;
    };
    let Ok(sig) = <[u8; 64]>::try_from(raw.as_slice()) else {
        return false;
    };
    keys.iter().any(|k| verify(&k.pubkey, msg, &sig))
}

/// [`verify_any`] directly from `"name:base64"` table entries.
pub fn verify_any_entries(entries: &[&str], msg: &[u8], sig_b64: &str) -> bool {
    match parse_pubkey_table(entries) {
        Some(keys) => verify_any(&keys, msg, sig_b64),
        None => false,
    }
}

/// The exact bytes an OTA meta signature covers (see module docs).
/// `None` if `meta` is not a JSON object or contains a non-integer number.
pub fn ota_meta_signing_bytes(meta: &serde_json::Value) -> Option<Vec<u8>> {
    let obj = meta.as_object()?;
    let mut out = b"abox-ota-meta-v1\n".to_vec();
    write_canonical(
        &serde_json::Value::Object(
            obj.iter()
                .filter(|(k, _)| k.as_str() != "signature")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        &mut out,
    )?;
    Some(out)
}

/// Verify an OTA meta object: extracts its top-level `"signature"` field
/// and checks it over [`ota_meta_signing_bytes`] against any of `keys`.
pub fn verify_ota_meta(keys: &[SigningKey], meta: &serde_json::Value) -> bool {
    let Some(sig_b64) = meta.get("signature").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(msg) = ota_meta_signing_bytes(meta) else {
        return false;
    };
    verify_any(keys, &msg, sig_b64)
}

fn write_canonical(v: &serde_json::Value, out: &mut Vec<u8>) -> Option<()> {
    use serde_json::Value;
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            // Integers only: float formatting is not canonical enough to sign.
            if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else {
                let u = n.as_u64()?;
                out.extend_from_slice(u.to_string().as_bytes());
            }
        }
        Value::String(s) => {
            out.extend_from_slice(serde_json::to_string(s).ok()?.as_bytes());
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(serde_json::to_string(k).ok()?.as_bytes());
                out.push(b':');
                write_canonical(&map[*k], out)?;
            }
            out.push(b'}');
        }
    }
    Some(())
}

// ---------------------------------------------------------------- base64

/// Strict standard-alphabet base64 with padding. Rejects whitespace inside
/// the payload (callers trim the ends), missing/excess padding, and
/// non-zero pad bits (non-canonical encodings of the same bytes).
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let pad = if b.ends_with(b"==") {
        2
    } else if b.ends_with(b"=") {
        1
    } else {
        0
    };
    let mut vals = Vec::with_capacity(b.len());
    for (i, &c) in b.iter().enumerate() {
        if c == b'=' {
            if i < b.len() - pad {
                return None;
            }
            vals.push(0);
        } else {
            vals.push(match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            });
        }
    }
    // Canonical pad bits must be zero.
    if pad == 1 && vals[b.len() - 2] & 0x03 != 0 {
        return None;
    }
    if pad == 2 && vals[b.len() - 3] & 0x0f != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for chunk in vals.as_chunks::<4>().0 {
        let n = (u32::from(chunk[0]) << 18)
            | (u32::from(chunk[1]) << 12)
            | (u32::from(chunk[2]) << 6)
            | u32::from(chunk[3]);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    out.truncate(out.len() - pad);
    Some(out)
}

/// Standard-alphabet base64 with padding (for building table entries and
/// test fixtures; verification only needs the decoder).
pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n =
            chunk.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i < chunk.len() + 1 {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ---------------------------------------------------------------- SHA-512

const SHA512_H: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Streaming SHA-512 (FIPS 180-4), self-implemented: `tx.rs` only has
/// SHA-256 and Ed25519 needs SHA-512.
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    pub fn new() -> Self {
        Sha512 {
            state: SHA512_H,
            buf: [0; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u128;
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 128 {
            let (block, rest) = data.split_at(128);
            let mut b = [0u8; 128];
            b.copy_from_slice(block);
            self.compress(&b);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len * 8;
        self.update(&[0x80]);
        while self.buf_len != 112 {
            self.update(&[0]);
        }
        // Length block bypasses total_len accounting.
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 64];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(
                block[i * 8..i * 8 + 8]
                    .try_into()
                    .expect("8-byte slice of [u8; 128], i < 16"),
            );
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            self.state[0],
            self.state[1],
            self.state[2],
            self.state[3],
            self.state[4],
            self.state[5],
            self.state[6],
            self.state[7],
        );
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

/// One-shot SHA-512.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

/// One-shot SHA-384 (FIPS 180-4): SHA-512 core, distinct IV,
/// truncated to 48 bytes. DS17: ECDSA/RSA cert signature checks.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha512 {
        state: [
            0xcbbb9d5dc1059ed8,
            0x629a292a367cd507,
            0x9159015a3070dd17,
            0x152fecd8f70e5939,
            0x67332667ffc00b31,
            0x8eb44a8768581511,
            0xdb0c2e0d64f98fa7,
            0x47b5481dbefa4fa4,
        ],
        buf: [0; 128],
        buf_len: 0,
        total_len: 0,
    };
    h.update(data);
    let full = h.finalize();
    full[..48].try_into().expect("48-byte prefix of [u8; 64]")
}

// ------------------------------------------------- field mod 2^255 - 19

const MASK51: u64 = (1 << 51) - 1;
type Fe = [u64; 5];

const FE_ZERO: Fe = [0, 0, 0, 0, 0];
const FE_ONE: Fe = [1, 0, 0, 0, 0];
/// d = -121665/121666 mod p, radix-2^51 limbs.
const FE_D: Fe = [
    929_955_233_495_203,
    466_365_720_129_213,
    1_662_059_464_998_953,
    2_033_849_074_728_123,
    1_442_794_654_840_575,
];
/// 2d mod p.
const FE_D2: Fe = [
    1_859_910_466_990_425,
    932_731_440_258_426,
    1_072_319_116_312_658,
    1_815_898_335_770_999,
    633_789_495_995_903,
];
/// sqrt(-1) = 2^((p-1)/4) mod p.
const FE_I: Fe = [
    1_718_705_420_411_056,
    234_908_883_556_509,
    2_233_514_472_574_048,
    2_117_202_627_021_982,
    765_476_049_583_133,
];

fn fe_carry(mut h: Fe) -> Fe {
    for _ in 0..2 {
        for i in 0..5 {
            let c = h[i] >> 51;
            h[i] &= MASK51;
            if i == 4 {
                h[0] += c * 19;
            } else {
                h[i + 1] += c;
            }
        }
    }
    h
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut h = [0u64; 5];
    for i in 0..5 {
        h[i] = a[i] + b[i];
    }
    fe_carry(h)
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // a + 2p - b, limbwise non-negative for normalized inputs.
    const TWO_P: Fe = [
        (1 << 52) - 38,
        (1 << 52) - 2,
        (1 << 52) - 2,
        (1 << 52) - 2,
        (1 << 52) - 2,
    ];
    let mut h = [0u64; 5];
    for i in 0..5 {
        h[i] = a[i] + TWO_P[i] - b[i];
    }
    fe_carry(h)
}

fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&FE_ZERO, a)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let (a0, a1, a2, a3, a4) = (
        u128::from(a[0]),
        u128::from(a[1]),
        u128::from(a[2]),
        u128::from(a[3]),
        u128::from(a[4]),
    );
    let (b0, b1, b2, b3, b4) = (
        u128::from(b[0]),
        u128::from(b[1]),
        u128::from(b[2]),
        u128::from(b[3]),
        u128::from(b[4]),
    );
    let mut s = [
        a0 * b0 + 19 * (a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1),
        a0 * b1 + a1 * b0 + 19 * (a2 * b4 + a3 * b3 + a4 * b2),
        a0 * b2 + a1 * b1 + a2 * b0 + 19 * (a3 * b4 + a4 * b3),
        a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + 19 * (a4 * b4),
        a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0,
    ];
    for _ in 0..2 {
        for i in 0..5 {
            let c = s[i] >> 51;
            s[i] &= u128::from(MASK51);
            if i == 4 {
                s[0] += c * 19;
            } else {
                s[i + 1] += c;
            }
        }
    }
    [
        s[0] as u64,
        s[1] as u64,
        s[2] as u64,
        s[3] as u64,
        s[4] as u64,
    ]
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

/// `a^exp`, exponent little-endian. Variable-time (public inputs only).
fn fe_pow(a: &Fe, exp: &[u8; 32]) -> Fe {
    let mut r = FE_ONE;
    for bit in (0..256).rev() {
        r = fe_sq(&r);
        if (exp[bit / 8] >> (bit % 8)) & 1 == 1 {
            r = fe_mul(&r, a);
        }
    }
    r
}

fn fe_inv(a: &Fe) -> Fe {
    // p - 2
    const EXP: [u8; 32] = [
        0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    fe_pow(a, &EXP)
}

/// Canonical 32-byte little-endian encoding (value fully reduced mod p).
fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut h = fe_carry(fe_carry(*a));
    // Conditional subtract p (h < 2p after carrying).
    const P_LIMBS: Fe = [MASK51 - 18, MASK51, MASK51, MASK51, MASK51];
    let mut diff = [0u64; 5];
    let mut borrow: i128 = 0;
    for i in 0..5 {
        let mut d = i128::from(h[i]) - i128::from(P_LIMBS[i]) - borrow;
        if d < 0 {
            d += 1 << 51;
            borrow = 1;
        } else {
            borrow = 0;
        }
        diff[i] = d as u64;
    }
    if borrow == 0 {
        h = diff;
    }
    let mut out = [0u8; 32];
    let mut acc: u128 = 0;
    let mut acc_bits = 0u32;
    let mut pos = 0usize;
    for limb in h {
        acc |= u128::from(limb) << acc_bits;
        acc_bits += 51;
        while acc_bits >= 8 {
            out[pos] = acc as u8;
            pos += 1;
            acc >>= 8;
            acc_bits -= 8;
        }
    }
    if pos < 32 {
        out[pos] = acc as u8;
    }
    out
}

/// Load the low 255 bits of a 32-byte little-endian string as a field
/// element (top/sign bit ignored; caller checks canonicity separately).
fn fe_from_bytes(b: &[u8; 32]) -> Fe {
    let mut h = [0u64; 5];
    for (i, limb) in h.iter_mut().enumerate() {
        let bit = 51 * i;
        let byte = bit / 8;
        let shift = bit % 8;
        let mut v: u128 = 0;
        for j in 0..8 {
            if byte + j < 32 {
                v |= u128::from(b[byte + j]) << (8 * j);
            }
        }
        *limb = ((v >> shift) as u64) & MASK51;
    }
    h
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn fe_is_zero(a: &Fe) -> bool {
    ct_eq_32(&fe_to_bytes(a), &[0u8; 32])
}

fn fe_eq(a: &Fe, b: &Fe) -> bool {
    ct_eq_32(&fe_to_bytes(a), &fe_to_bytes(b))
}

// ------------------------------------------------------------ point ops

/// Extended twisted-Edwards coordinates, a = -1: x = X/Z, y = Y/Z, T = XY/Z.
#[derive(Clone)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

fn point_identity() -> Point {
    Point {
        x: FE_ZERO,
        y: FE_ONE,
        z: FE_ONE,
        t: FE_ZERO,
    }
}

fn point_add(p: &Point, q: &Point) -> Point {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&FE_D2, &fe_mul(&p.t, &q.t));
    let d = fe_add(&fe_mul(&p.z, &q.z), &fe_mul(&p.z, &q.z));
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    Point {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

fn point_double(p: &Point) -> Point {
    let a = fe_sq(&p.x);
    let b = fe_sq(&p.y);
    let c = fe_add(&fe_sq(&p.z), &fe_sq(&p.z));
    let d = fe_neg(&a);
    let e = fe_sub(&fe_sub(&fe_sq(&fe_add(&p.x, &p.y)), &a), &b);
    let g = fe_add(&d, &b);
    let f = fe_sub(&g, &c);
    let h = fe_sub(&d, &b);
    Point {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

/// `[scalar]p`, scalar little-endian. Variable-time (public inputs only).
fn point_mul(p: &Point, scalar: &[u8; 32]) -> Point {
    let mut r = point_identity();
    for bit in (0..256).rev() {
        r = point_double(&r);
        if (scalar[bit / 8] >> (bit % 8)) & 1 == 1 {
            r = point_add(&r, p);
        }
    }
    r
}

/// `[scalar]p` for a secret scalar: always double and add, then pick
/// the sum or the doubled point by mask, so the operation sequence
/// does not depend on scalar bits. (The field ops themselves are
/// branch-free for normalized inputs; `fe_to_bytes`' conditional
/// subtraction in the final encode is the one data-dependent branch,
/// on the public result point.)
fn point_mul_secret(p: &Point, scalar: &[u8; 32]) -> Point {
    fn select(a: &Fe, b: &Fe, mask: u64) -> Fe {
        let mut h = [0u64; 5];
        for i in 0..5 {
            h[i] = a[i] ^ (mask & (a[i] ^ b[i]));
        }
        h
    }
    let mut r = point_identity();
    for bit in (0..256).rev() {
        r = point_double(&r);
        let sum = point_add(&r, p);
        let mask = 0u64.wrapping_sub(u64::from((scalar[bit / 8] >> (bit % 8)) & 1));
        r = Point {
            x: select(&r.x, &sum.x, mask),
            y: select(&r.y, &sum.y, mask),
            z: select(&r.z, &sum.z, mask),
            t: select(&r.t, &sum.t, mask),
        };
    }
    r
}

fn point_encode(p: &Point) -> [u8; 32] {
    let zinv = fe_inv(&p.z);
    let x = fe_mul(&p.x, &zinv);
    let y = fe_mul(&p.y, &zinv);
    let mut out = fe_to_bytes(&y);
    out[31] |= (fe_to_bytes(&x)[0] & 1) << 7;
    out
}

/// Decompress a 32-byte point encoding. Rejects non-canonical `y >= p`,
/// `y` with no curve point, and `x = 0` with the sign bit set (RFC 8032).
fn point_decompress(b: &[u8; 32]) -> Option<Point> {
    let sign = b[31] >> 7;
    // Canonical check: y (sign bit masked) must be < p = 2^255 - 19,
    // whose little-endian bytes are ed ff .. ff 7f.
    let mut y_bytes = *b;
    y_bytes[31] &= 0x7f;
    let mut p_bytes = [0xffu8; 32];
    p_bytes[0] = 0xed;
    p_bytes[31] = 0x7f;
    let mut ge = true;
    for i in (0..32).rev() {
        if y_bytes[i] != p_bytes[i] {
            ge = y_bytes[i] > p_bytes[i];
            break;
        }
    }
    if ge {
        return None;
    }
    let y = fe_from_bytes(&y_bytes);
    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &FE_ONE); // y^2 - 1
    let v = fe_add(&fe_mul(&FE_D, &y2), &FE_ONE); // d y^2 + 1
    let xx = fe_mul(&u, &fe_inv(&v));
    // x = xx^((p+3)/8), corrected by sqrt(-1) if needed.
    const EXP: [u8; 32] = [
        0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x0f,
    ];
    let mut x = fe_pow(&xx, &EXP);
    if !fe_eq(&fe_sq(&x), &xx) {
        x = fe_mul(&x, &FE_I);
    }
    if !fe_eq(&fe_sq(&x), &xx) {
        return None;
    }
    if fe_is_zero(&x) && sign == 1 {
        return None;
    }
    if (fe_to_bytes(&x)[0] & 1) != sign {
        x = fe_neg(&x);
    }
    Some(Point {
        t: fe_mul(&x, &y),
        x,
        y,
        z: FE_ONE,
    })
}

/// True iff `[8]p` is the identity, i.e. `p` has order dividing 8
/// (small-order point, including the identity itself).
fn point_is_small_order(p: &Point) -> bool {
    let p2 = point_double(p);
    let p4 = point_double(&p2);
    let p8 = point_double(&p4);
    let mut identity = [0u8; 32];
    identity[0] = 1;
    ct_eq_32(&point_encode(&p8), &identity)
}

fn base_point() -> Point {
    // Canonical base-point encoding: 0x58 followed by thirty-one 0x66.
    let mut b = [0x66u8; 32];
    b[0] = 0x58;
    point_decompress(&b).expect("base point encoding is valid")
}

// ------------------------------------------------------------- scalars

/// Group order L = 2^252 + 27742317777372353535851937790883648493,
/// little-endian 64-bit limbs.
const L_LIMBS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0,
    0x1000_0000_0000_0000,
];

fn limbs_from_bytes(b: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for i in 0..4 {
        limbs[i] = u64::from_le_bytes(
            b[i * 8..i * 8 + 8]
                .try_into()
                .expect("8-byte slice of [u8; 32], i < 4"),
        );
    }
    limbs
}

fn limbs_to_bytes(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&limbs[i].to_le_bytes());
    }
    out
}

/// `a >= L` for a 256-bit little-endian scalar. Constant-time
/// (ds38): masked compare, no secret-dependent branch or break --
/// sign() reduces secret-derived values through here.
fn scalar_ge_l(a: &[u8; 32]) -> bool {
    limbs_ge_l(&limbs_from_bytes(a))
}

/// Constant-time `limbs >= L`: borrow out of `limbs - L` is 0
/// exactly when limbs >= L. Fixed 4-limb loop, mask arithmetic.
fn limbs_ge_l(limbs: &[u64; 4]) -> bool {
    let mut borrow = 0u64;
    for i in 0..4 {
        let (v, b1) = limbs[i].overflowing_sub(L_LIMBS[i]);
        let (_, b2) = v.overflowing_sub(borrow);
        borrow = u64::from(b1 || b2);
    }
    borrow == 0
}

/// Reduce a 64-byte little-endian integer mod L (the SHA-512 challenge).
fn scalar_reduce64(input: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u64; 4];
    for bit in (0..512).rev() {
        // rem = 2*rem + bit; rem < L before, so rem < 2L + 1 after and a
        // single conditional subtraction of L restores rem < L.
        let mut carry = u64::from((input[bit / 8] >> (bit % 8)) & 1);
        for limb in rem.iter_mut() {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        // ds38: constant-time conditional subtraction -- always
        // compute rem - L, select by mask (ge ? diff : rem).
        let ge_mask = 0u64.wrapping_sub(u64::from(limbs_ge_l(&rem)));
        let mut borrow = 0u64;
        for i in 0..4 {
            let (v, b1) = rem[i].overflowing_sub(L_LIMBS[i]);
            let (v, b2) = v.overflowing_sub(borrow);
            borrow = u64::from(b1 || b2);
            rem[i] = (v & ge_mask) | (rem[i] & !ge_mask);
        }
    }
    limbs_to_bytes(&rem)
}

/// `(a * b + c) mod L` for 32-byte little-endian `a`, `b`, `c`
/// (the signing equation `S = r + k*a mod L`). The full 512-bit
/// product is formed, `c` added into it, and the sum reduced once.
fn scalar_mul_add_mod(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let (a, b) = (limbs_from_bytes(a), limbs_from_bytes(b));
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let t = u128::from(prod[i + j]) + u128::from(a[i]) * u128::from(b[j]) + carry;
            prod[i + j] = t as u64;
            carry = t >> 64;
        }
        // ds38: fixed-trip carry propagation (was while carry>0,
        // secret-dependent trip count in sign()).
        for slot in prod.iter_mut().skip(i + 4) {
            let t = u128::from(*slot) + carry;
            *slot = t as u64;
            carry = t >> 64;
        }
    }
    let mut wide = [0u8; 64];
    for i in 0..8 {
        wide[i * 8..i * 8 + 8].copy_from_slice(&prod[i].to_le_bytes());
    }
    let mut carry = 0u16;
    for i in 0..32 {
        let t = u16::from(wide[i]) + u16::from(c[i]) + carry;
        wide[i] = t as u8;
        carry = t >> 8;
    }
    // ds38: fixed-trip carry propagation (see above).
    for slot in wide.iter_mut().skip(32) {
        let t = u16::from(*slot) + carry;
        *slot = t as u8;
        carry = t >> 8;
    }
    scalar_reduce64(&wide)
}

// --------------------------------------------------------------- verify

/// Verify a raw 64-byte Ed25519 signature `R || S` over `msg` under the
/// raw 32-byte public key. Strict/fail-closed; see module docs.
pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let (r_bytes, s_bytes) = sig.split_at(32);
    let r_enc: [u8; 32] = r_bytes.try_into().expect("split_at(32) of [u8; 64]");
    let s: [u8; 32] = s_bytes.try_into().expect("split_at(32) of [u8; 64]");
    if scalar_ge_l(&s) {
        return false;
    }
    let Some(a_point) = point_decompress(pubkey) else {
        return false;
    };
    if point_is_small_order(&a_point) {
        return false;
    }
    let Some(r_point) = point_decompress(&r_enc) else {
        return false;
    };
    if point_is_small_order(&r_point) {
        return false;
    }
    let mut h = Sha512::new();
    h.update(&r_enc);
    h.update(pubkey);
    h.update(msg);
    let k = scalar_reduce64(&h.finalize());
    let lhs = point_mul(&base_point(), &s);
    let rhs = point_add(&r_point, &point_mul(&a_point, &k));
    ct_eq_32(&point_encode(&lhs), &point_encode(&rhs))
}

/// Clamped secret scalar and nonce prefix from a seed (RFC 8032
/// §5.1.5): `h = SHA-512(seed)`, scalar is `h[..32]` clamped.
fn expand_seed(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let h = sha512(seed);
    let mut a: [u8; 32] = h[..32].try_into().expect("sha512 output is [u8; 64]");
    a[0] &= 248;
    a[31] &= 63;
    a[31] |= 64;
    (a, h[32..].try_into().expect("sha512 output is [u8; 64]"))
}

/// Raw 32-byte Ed25519 public key for a 32-byte private seed.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    let (a, _) = expand_seed(seed);
    point_encode(&point_mul_secret(&base_point(), &a))
}

/// Raw 64-byte Ed25519 signature `R || S` over `msg` under the
/// 32-byte private seed (RFC 8032 §5.1.6, deterministic nonce).
/// For the self-signed-cert fallback only; see module docs.
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let (a, prefix) = expand_seed(seed);
    let pubkey = point_encode(&point_mul_secret(&base_point(), &a));
    let mut h = Sha512::new();
    h.update(&prefix);
    h.update(msg);
    let r = scalar_reduce64(&h.finalize());
    let r_enc = point_encode(&point_mul_secret(&base_point(), &r));
    let mut h = Sha512::new();
    h.update(&r_enc);
    h.update(&pubkey);
    h.update(msg);
    let k = scalar_reduce64(&h.finalize());
    let s = scalar_mul_add_mod(&k, &a, &r);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..].copy_from_slice(&s);
    sig
}

/// X25519 public key from a raw 32-byte private seed (RFC 7748,
/// Montgomery ladder, clamping applied to a copy). Used for Reality
/// key generation so deploy does not depend on system openssl
/// (absent in minimal containers / Alpine).
pub fn x25519_public(seed: &[u8; 32]) -> [u8; 32] {
    let mut k = *seed;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = fe_from_bytes(&{
        let mut b = [0u8; 32];
        b[0] = 9;
        b
    });
    let mut x2 = fe_from_bytes(&{
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    });
    let mut z2 = fe_from_bytes(&[0u8; 32]);
    let mut x3 = x1;
    let mut z3 = fe_from_bytes(&{
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    });
    let a24 = fe_from_bytes(&{
        let mut b = [0u8; 32];
        b[..3].copy_from_slice(&121665u32.to_le_bytes()[..3]);
        b
    });
    // H-03: constant-time conditional swap (mask xor), no
    // secret-dependent branch.
    fn cswap(a: &mut Fe, b: &mut Fe, swap: u8) {
        let mask = (swap as u64).wrapping_neg();
        for i in 0..5 {
            let d = mask & (a[i] ^ b[i]);
            a[i] ^= d;
            b[i] ^= d;
        }
    }
    let mut swap = 0u8;
    for t in (0..255).rev() {
        let bit = (k[t / 8] >> (t % 8)) & 1;
        swap ^= bit;
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        x3 = fe_sq(&fe_add(&da, &cb));
        z3 = fe_mul(&x1, &fe_sq(&fe_sub(&da, &cb)));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    cswap(&mut x2, &mut x3, swap);
    cswap(&mut z2, &mut z3, swap);
    fe_to_bytes(&fe_mul(&x2, &fe_inv(&z2)))
}

#[cfg(test)]
mod sign_tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn sign_rfc8032_test1_and_roundtrip() {
        // RFC 8032 section 7.1 TEST 1 (empty message): seed -> pk/sig
        // must match the published vectors byte for byte, which also
        // pins the clamped-scalar and S = r + k*a arithmetic.
        let seed: [u8; 32] =
            unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let pk: [u8; 32] =
            unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .unwrap();
        let sig: [u8; 64] = unhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .try_into()
        .unwrap();
        assert_eq!(public_key(&seed), pk);
        assert_eq!(sign(&seed, b""), sig);
        assert!(verify(&pk, b"", &sig));
        // Non-empty message roundtrip + tamper rejection.
        let sig2 = sign(&seed, b"abox cert tbs");
        assert!(verify(&pk, b"abox cert tbs", &sig2));
        assert!(!verify(&pk, b"abox cert tbs!", &sig2));
    }
}

#[cfg(test)]
mod sweep_v210_b_ed25519 {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    #[test]
    fn rfc8032_test_vector_1() {
        // B-S18: RFC 8032 TEST 1 (empty message).
        let pk: [u8; 32] = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .unwrap();
        let sig: [u8; 64] = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                                  5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .try_into()
        .unwrap();
        assert!(verify(&pk, b"", &sig));
        assert!(!verify(&pk, b"x", &sig));
        let mut bad = sig;
        bad[63] ^= 1;
        assert!(!verify(&pk, b"", &bad));
    }
}
