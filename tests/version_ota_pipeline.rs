//! Leg A: version single-source + OTA pipeline meta contract.
//!
//! Cargo.toml is the only version literal (version 0.1.<NNN> +
//! [package.metadata.abox] build/build_epoch, gated by build.rs);
//! scripts/ota-meta.py mints metas in the exact shape apply_ota
//! accepts. The golden canonical bytes below pin the Python signer
//! and the Rust verifier to the same byte string.

#[allow(dead_code)]
#[path = "../src/ed25519.rs"]
mod ed25519;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn cargo_toml() -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap()
}

fn meta_val(toml: &str, section: &str, key: &str) -> String {
    let mut cur = "";
    for line in toml.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            cur = t;
            continue;
        }
        if cur == section {
            if let Some((k, v)) = t.split_once('=') {
                if k.trim() == key {
                    return v.trim().trim_matches('"').to_string();
                }
            }
        }
    }
    panic!("{key} not found in {section}");
}

#[test]
fn version_single_source_consistent() {
    let toml = cargo_toml();
    let version = meta_val(&toml, "[package]", "version");
    let build = meta_val(&toml, "[package.metadata.abox]", "build");
    let epoch = meta_val(&toml, "[package.metadata.abox]", "build_epoch");
    // Same release as the Bash install.sh ABOX_BUILD/ABOX_BUILD_EPOCH
    // at unification time; future bumps move all three together and
    // this test only checks internal agreement, not the number.
    let (date, num) = build.rsplit_once("-v").expect("build ends -vNNN");
    assert!(num.bytes().all(|b| b.is_ascii_digit()) && !num.is_empty());
    assert_eq!(version, format!("0.1.{num}"), "semver patch = build number");
    let date8: String = date.chars().take(10).filter(|c| *c != '-').collect();
    assert_eq!(epoch, format!("{date8}{num}"));
    // No second version literal may creep back into src/.
    let state =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/state.rs")).unwrap();
    assert!(
        state.contains("env!(\"ABOX_BUILD\")"),
        "state.rs reads build.rs env"
    );
    assert!(
        !state.contains("-v19"),
        "state.rs must not hardcode a build: {state:.200}"
    );
}

#[test]
fn binary_version_matches_single_source() {
    let toml = cargo_toml();
    let build = meta_val(&toml, "[package.metadata.abox]", "build");
    let epoch = meta_val(&toml, "[package.metadata.abox]", "build_epoch");
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"));
    let out = Command::new(bin).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("A-Box {build} ({epoch})")
    );
}

fn pipeline_meta() -> serde_json::Value {
    // Exactly the shape scripts/ota-meta.py mint produces.
    serde_json::json!({
        "protocol": "abox-ota-meta-v1",
        "version": "0.1.195",
        "build": "2026-12-14-rust-v195",
        "build_epoch": 20261214195i64,
        "arch": "x86_64",
        "seq": 20261214195i64,
        "expires": 1799999999i64,
        "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "size": 123456i64
    })
}

#[test]
fn pipeline_meta_canonical_golden_and_roundtrip() {
    let meta = pipeline_meta();
    let bytes = ed25519::ota_meta_signing_bytes(&meta).unwrap();
    // Golden: must equal `ota-meta.py canonical` output for this meta.
    assert_eq!(
        bytes,
        b"abox-ota-meta-v1\n{\"arch\":\"x86_64\",\"build\":\"2026-12-14-rust-v195\",\"build_epoch\":20261214195,\"expires\":1799999999,\"protocol\":\"abox-ota-meta-v1\",\"seq\":20261214195,\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"size\":123456,\"version\":\"0.1.195\"}"
            .to_vec()
    );
    // Ephemeral-key roundtrip through the real verifier.
    let seed = [7u8; 32];
    let pubkey = ed25519::public_key(&seed);
    let entry = format!("drill:{}", ed25519::base64_encode(&pubkey));
    let keys = ed25519::parse_pubkey_table(&[&entry]).unwrap();
    let mut signed = meta.clone();
    signed["signature"] =
        serde_json::Value::String(ed25519::base64_encode(&ed25519::sign(&seed, &bytes)));
    assert!(ed25519::verify_ota_meta(&keys, &signed));
    // Arch is inside the signed bytes: swapping it breaks the sig
    // (and apply_ota additionally refuses a foreign arch outright).
    let mut swapped = signed.clone();
    swapped["arch"] = serde_json::Value::String("aarch64".into());
    assert!(!ed25519::verify_ota_meta(&keys, &swapped));
    // A prefix-less signature (old Bash sign-ota-meta.yml convention)
    // must not verify under the Rust convention.
    let noprefix = &bytes[b"abox-ota-meta-v1\n".len()..];
    let mut legacy = meta;
    legacy["signature"] =
        serde_json::Value::String(ed25519::base64_encode(&ed25519::sign(&seed, noprefix)));
    assert!(!ed25519::verify_ota_meta(&keys, &legacy));
}
