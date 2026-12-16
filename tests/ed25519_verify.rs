//! Ed25519 verification tests: RFC 8032 §7.1 vectors, tamper rejection,
//! strictness (S >= L, small-order, non-canonical), base64/table parsing,
//! OTA meta canonical signing bytes, and an OpenSSL cross-check.
//!
//! `src/ed25519.rs` is included directly because `main.rs` is not wired to
//! it yet (Phase 4 leg 3 delivers the module + tests only).

#[allow(dead_code)]
#[path = "../src/ed25519.rs"]
mod ed25519;

use ed25519::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn arr32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

fn arr64(s: &str) -> [u8; 64] {
    hex(s).try_into().unwrap()
}

// RFC 8032 §7.1 TEST 1 (empty message).
const PK1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const SIG1: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                    5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
// RFC 8032 §7.1 TEST 2 (1-byte message 0x72).
const PK2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const SIG2: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                    085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";
// RFC 8032 §7.1 TEST 1024 (1023-byte message).
const PK1024: &str = "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e";
const SIG1024: &str = "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350\
                       aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03";
const MSG1024: &str = "\
08b8b2b733424243760fe426a4b54908 632110a66c2f6591eabd3345e3e4eb98 \
fa6e264bf09efe12ee50f8f54e9f77b1 e355f6c50544e23fb1433ddf73be84d8 \
79de7c0046dc4996d9e773f4bc9efe57 38829adb26c81b37c93a1b270b20329d \
658675fc6ea534e0810a4432826bf58c 941efb65d57a338bbd2e26640f89ffbc \
1a858efcb8550ee3a5e1998bd177e93a 7363c344fe6b199ee5d02e82d522c4fe \
ba15452f80288a821a579116ec6dad2b 3b310da903401aa62100ab5d1a36553e \
06203b33890cc9b832f79ef80560ccb9 a39ce767967ed628c6ad573cb116dbef \
efd75499da96bd68a8a97b928a8bbc10 3b6621fcde2beca1231d206be6cd9ec7 \
aff6f6c94fcd7204ed3455c68c83f4a4 1da4af2b74ef5c53f1d8ac70bdcb7ed1 \
85ce81bd84359d44254d95629e9855a9 4a7c1958d1f8ada5d0532ed8a5aa3fb2 \
d17ba70eb6248e594e1a2297acbbb39d 502f1a8c6eb6f1ce22b3de1a1f40cc24 \
554119a831a9aad6079cad88425de6bd e1a9187ebb6092cf67bf2b13fd65f270 \
88d78b7e883c8759d2c4f5c65adb7553 878ad575f9fad878e80a0c9ba63bcbcc \
2732e69485bbc9c90bfbd62481d9089b eccf80cfe2df16a2cf65bd92dd597b07 \
07e0917af48bbb75fed413d238f5555a 7a569d80c3414a8d0859dc65a46128ba \
b27af87a71314f318c782b23ebfe808b 82b0ce26401d2e22f04d83d1255dc51a \
ddd3b75a2b1ae0784504df543af8969b e3ea7082ff7fc9888c144da2af58429e \
c96031dbcad3dad9af0dcbaaaf268cb8 fcffead94f3c7ca495e056a9b47acdb7 \
51fb73e666c6c655ade8297297d07ad1 ba5e43f1bca32301651339e22904cc8c \
42f58c30c04aafdb038dda0847dd988d cda6f3bfd15c4b4c4525004aa06eeff8 \
ca61783aacec57fb3d1f92b0fe2fd1a8 5f6724517b65e614ad6808d6f6ee34df \
f7310fdc82aebfd904b01e1dc54b2927 094b2db68d6f903b68401adebf5a7e08 \
d78ff4ef5d63653a65040cf9bfd4aca7 984a74d37145986780fc0b16ac451649 \
de6188a7dbdf191f64b5fc5e2ab47b57 f7f7276cd419c17a3ca8e1b939ae49e4 \
88acba6b965610b5480109c8b17b80e1 b7b750dfc7598d5d5011fd2dcc5600a3 \
2ef5b52a1ecc820e308aa342721aac09 43bf6686b64b2579376504ccc493d97e \
6aed3fb0f9cd71a43dd497f01f17c0e2 cb3797aa2a2f256656168e6c496afc5f \
b93246f6b1116398a346f1a641f3b041 e989f7914f90cc2c7fff357876e506b5 \
0d334ba77c225bc307ba537152f3f161 0e4eafe595f6d9d90d11faa933a15ef1 \
369546868a7f3a45a96768d40fd9d034 12c091c6315cf4fde7cb68606937380d \
b2eaaa707b4c4185c32eddcdd306705e 4dc1ffc872eeee475a64dfac86aba41c \
0618983f8741c5ef68d3a101e8a3b8ca c60c905c15fc910840b94c00a0b9d0";

#[test]
fn rfc8032_test1_empty_message() {
    assert!(verify(&arr32(PK1), b"", &arr64(SIG1)));
}

#[test]
fn rfc8032_test2_one_byte() {
    assert!(verify(&arr32(PK2), &[0x72], &arr64(SIG2)));
}

#[test]
fn rfc8032_test1024_1023_bytes() {
    let msg = hex(MSG1024);
    assert_eq!(msg.len(), 1023);
    assert!(verify(&arr32(PK1024), &msg, &arr64(SIG1024)));
}

#[test]
fn tampered_message_rejected() {
    assert!(!verify(&arr32(PK2), &[0x73], &arr64(SIG2)));
    assert!(!verify(&arr32(PK1), b"x", &arr64(SIG1)));
    let mut msg = hex(MSG1024);
    msg[500] ^= 1;
    assert!(!verify(&arr32(PK1024), &msg, &arr64(SIG1024)));
}

#[test]
fn tampered_signature_rejected() {
    for pos in [0usize, 31, 32, 63] {
        let mut sig = arr64(SIG1);
        sig[pos] ^= 1;
        assert!(!verify(&arr32(PK1), b"", &sig), "flip at {pos}");
    }
}

#[test]
fn tampered_pubkey_rejected() {
    let mut pk = arr32(PK1);
    pk[0] ^= 1;
    assert!(!verify(&pk, b"", &arr64(SIG1)));
    // Valid key, wrong signature pairing.
    assert!(!verify(&arr32(PK2), b"", &arr64(SIG1)));
}

#[test]
fn s_plus_l_malleability_rejected() {
    // S + L satisfies the group equation but is non-canonical: must reject.
    const L: [u64; 4] = [
        0x5812_631a_5cf5_d3ed,
        0x14de_f9de_a2f7_9cd6,
        0,
        0x1000_0000_0000_0000,
    ];
    let mut sig = arr64(SIG1);
    let mut carry = 0u64;
    for i in 0..4 {
        let limb = u64::from_le_bytes(sig[32 + i * 8..40 + i * 8].try_into().unwrap());
        let (v, c1) = limb.overflowing_add(L[i]);
        let (v, c2) = v.overflowing_add(carry);
        sig[32 + i * 8..40 + i * 8].copy_from_slice(&v.to_le_bytes());
        carry = u64::from(c1 || c2);
    }
    assert!(!verify(&arr32(PK1), b"", &sig));
    // S == L exactly and S == 2^255 - 1 also reject.
    let mut sig = arr64(SIG1);
    for i in 0..4 {
        sig[32 + i * 8..40 + i * 8].copy_from_slice(&L[i].to_le_bytes());
    }
    assert!(!verify(&arr32(PK1), b"", &sig));
    sig[32..].copy_from_slice(&[0xff; 32]);
    assert!(!verify(&arr32(PK1), b"", &sig));
}

#[test]
fn small_order_and_noncanonical_pubkeys_rejected() {
    let sig = arr64(SIG1);
    // Identity encoding (y = 1, x = 0): small order.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(!verify(&identity, b"", &sig));
    // y = 0 (order-4 point encoding, x sign 0).
    assert!(!verify(&[0u8; 32], b"", &sig));
    // Non-canonical y == p.
    let mut y_eq_p = [0xffu8; 32];
    y_eq_p[0] = 0xed;
    y_eq_p[31] = 0x7f;
    assert!(!verify(&y_eq_p, b"", &sig));
    // Non-canonical y == p + 1 (would alias y = 1 if reduced).
    let mut y_p1 = y_eq_p;
    y_p1[0] = 0xee;
    assert!(!verify(&y_p1, b"", &sig));
    // x = 0 with sign bit set (y = 1, sign = 1) is not a valid encoding.
    let mut bad_sign = identity;
    bad_sign[31] = 0x80;
    assert!(!verify(&bad_sign, b"", &sig));
}

#[test]
fn small_order_r_rejected() {
    // Forge R = identity, S arbitrary small: equation cannot hold for a
    // real key, and the small-order R check must reject regardless.
    let mut sig = [0u8; 64];
    sig[0] = 1; // R = identity
    sig[32] = 7; // S = 7
    assert!(!verify(&arr32(PK1), b"", &sig));
}

#[test]
fn sha512_known_vectors() {
    assert_eq!(
        hex(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47\
             d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        ),
        sha512(b"")
    );
    assert_eq!(
        hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ),
        sha512(b"abc")
    );
    // Streaming across block boundaries equals one-shot.
    let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let mut h = Sha512::new();
    for chunk in data.chunks(37) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), sha512(&data));
}

#[test]
fn base64_roundtrip_and_strictness() {
    for len in 0..=65usize {
        let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        if len == 0 {
            assert_eq!(base64_encode(&data), "");
            continue;
        }
        assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
    }
    // Production-shaped values.
    assert_eq!(
        base64_decode("7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ=")
            .unwrap()
            .len(),
        32
    );
    // Rejections: bad char, missing padding, excess padding, interior
    // whitespace, non-canonical pad bits, empty.
    for bad in [
        "7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ", // no padding
        "7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ==", // excess padding
        "7V4P UUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ=", // interior space
        "7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujR=", // pad bits set
        "!!!!",
        "",
        "====",
        "YWI", // unpadded
    ] {
        assert!(base64_decode(bad).is_none(), "should reject {bad:?}");
    }
}

#[test]
fn pubkey_table_parsing() {
    let keys = parse_pubkey_table(ABOX_SIGNING_PUBKEYS).expect("production table parses");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].name, "release-2026");
    assert_eq!(keys[0].pubkey.len(), 32);
    // All-or-nothing and malformed entries.
    assert!(
        parse_pubkey_table(&["ok:7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ=", "bad"]).is_none()
    );
    for bad in [
        "nocolon",
        ":7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ=",
        "has space:7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ=",
        "name:not!base64",
        "name:YWI=", // decodes to 2 bytes, not a key
    ] {
        assert!(parse_pubkey_entry(bad).is_none(), "should reject {bad:?}");
    }
}

#[test]
fn verify_any_wiring() {
    let entry = format!("rfc1:{}", base64_encode(&arr32(PK1)));
    let other = format!("rfc2:{}", base64_encode(&arr32(PK2)));
    let sig_b64 = base64_encode(&arr64(SIG1));
    // Matches under the second key in the table (rotation window).
    assert!(verify_any_entries(&[&other, &entry], b"", &sig_b64));
    // Wrong message / malformed sig / empty table / bad table: fail closed.
    assert!(!verify_any_entries(&[&entry], b"x", &sig_b64));
    assert!(!verify_any_entries(&[&entry], b"", "not base64!"));
    assert!(!verify_any_entries(&[], b"", &sig_b64));
    assert!(!verify_any_entries(&["garbage"], b"", &sig_b64));
    let keys = parse_pubkey_table(&[&entry]).unwrap();
    assert!(verify_any(&keys, b"", &format!("  {sig_b64}\n")));
}

#[test]
fn ota_meta_canonical_bytes() {
    let meta = serde_json::json!({
        "version": "1.2.3",
        "sha256": "abcd",
        "size": 42,
        "channels": ["stable"],
        "signature": "ignored-for-signing-bytes"
    });
    let bytes = ota_meta_signing_bytes(&meta).unwrap();
    assert_eq!(
        bytes,
        b"abox-ota-meta-v1\n{\"channels\":[\"stable\"],\"sha256\":\"abcd\",\"size\":42,\"version\":\"1.2.3\"}"
    );
    // Key order in the source object does not matter.
    let reordered = serde_json::json!({
        "size": 42, "signature": "x", "channels": ["stable"],
        "version": "1.2.3", "sha256": "abcd"
    });
    assert_eq!(ota_meta_signing_bytes(&reordered).unwrap(), bytes);
    // Floats and non-objects are unverifiable.
    assert!(ota_meta_signing_bytes(&serde_json::json!({"size": 1.5})).is_none());
    assert!(ota_meta_signing_bytes(&serde_json::json!([1, 2])).is_none());
    // Missing signature field fails closed.
    let keys = parse_pubkey_table(ABOX_SIGNING_PUBKEYS).unwrap();
    assert!(!verify_ota_meta(
        &keys,
        &serde_json::json!({"version": "1"})
    ));
}

/// Cross-check against OpenSSL: generate a throwaway keypair in /tmp,
/// sign with `openssl pkeyutl -rawin` (the Bash/CI path), verify in Rust.
/// The private key never leaves /tmp and is deleted on drop.
#[test]
fn openssl_cross_check() {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    struct TmpDir(PathBuf);
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let dir =
        TmpDir(std::env::temp_dir().join(format!("abox-ed25519-test-{}", std::process::id())));
    let _ = fs::remove_dir_all(&dir.0);
    fs::create_dir_all(&dir.0).unwrap();
    let priv_pem = dir.0.join("priv.pem");
    let pub_der = dir.0.join("pub.der");
    let msg_path = dir.0.join("msg.bin");
    let sig_path = dir.0.join("sig.bin");

    let run = |args: &[&std::ffi::OsStr]| {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&[
        "genpkey".as_ref(),
        "-algorithm".as_ref(),
        "ed25519".as_ref(),
        "-out".as_ref(),
        priv_pem.as_os_str(),
    ]);
    run(&[
        "pkey".as_ref(),
        "-in".as_ref(),
        priv_pem.as_os_str(),
        "-pubout".as_ref(),
        "-outform".as_ref(),
        "DER".as_ref(),
        "-out".as_ref(),
        pub_der.as_os_str(),
    ]);
    let der = fs::read(&pub_der).unwrap();
    let pubkey: [u8; 32] = der[der.len() - 32..].try_into().unwrap();

    // Sign an OTA meta's canonical signing bytes, as CI would.
    let mut meta = serde_json::json!({
        "version": "9.9.9",
        "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "size": 123456,
        "channel": "stable"
    });
    let signing_bytes = ota_meta_signing_bytes(&meta).unwrap();
    fs::write(&msg_path, &signing_bytes).unwrap();
    run(&[
        "pkeyutl".as_ref(),
        "-sign".as_ref(),
        "-rawin".as_ref(),
        "-inkey".as_ref(),
        priv_pem.as_os_str(),
        "-in".as_ref(),
        msg_path.as_os_str(),
        "-out".as_ref(),
        sig_path.as_os_str(),
    ]);
    let sig: [u8; 64] = fs::read(&sig_path).unwrap().try_into().unwrap();

    // Raw verify, table verify, and full OTA meta verify all pass.
    assert!(verify(&pubkey, &signing_bytes, &sig));
    let entry = format!("test-2026:{}", base64_encode(&pubkey));
    let keys = parse_pubkey_table(&[&entry]).unwrap();
    assert!(verify_any(&keys, &signing_bytes, &base64_encode(&sig)));
    meta["signature"] = serde_json::Value::String(base64_encode(&sig));
    assert!(verify_ota_meta(&keys, &meta));

    // Tampering any meta field after signing breaks verification.
    let mut tampered = meta.clone();
    tampered["version"] = serde_json::Value::String("9.9.10".into());
    assert!(!verify_ota_meta(&keys, &tampered));
    let mut tampered = meta.clone();
    tampered["size"] = serde_json::json!(123457);
    assert!(!verify_ota_meta(&keys, &tampered));
    // And the raw message path rejects a flipped byte.
    let mut bad = signing_bytes.clone();
    bad[20] ^= 1;
    assert!(!verify(&pubkey, &bad, &sig));
}

#[test]
fn x25519_rfc7748_vector() {
    // RFC 7748 §5.2: Alice private -> public.
    let priv_hex = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = u8::from_str_radix(&priv_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let pubk = x25519_public(&seed);
    let got: String = pubk.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        got,
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
}
