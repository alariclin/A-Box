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
    // No second version literal may creep back into src/ (all
    // files, not just state.rs): the exact current build / epoch /
    // semver strings, and any build-shaped `-rust-v<digits>`
    // literal, are banned. A bare `-v<digits>` ban would false-
    // positive on legitimate names (acme-v02, --v4, best-v196 leg
    // comments, pre-v202 oracles); the build shape is the actual
    // second-source risk. One allowlisted test fixture: the OTA
    // meta drill build in ota_download.rs.
    let state =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/state.rs")).unwrap();
    assert!(
        state.contains("env!(\"ABOX_BUILD\")"),
        "state.rs reads build.rs env"
    );
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src_dir];
    let mut bad: Vec<String> = Vec::new();
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|x| x != "rs") {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            for (i, line) in text.lines().enumerate() {
                let mut hit = line.contains(build.as_str())
                    || line.contains(epoch.as_str())
                    || line.contains(&format!("\"{version}\""));
                if !hit {
                    // `-rust-v` followed by a digit, anywhere.
                    let bytes = line.as_bytes();
                    for (j, w) in bytes.windows(7).enumerate() {
                        if w == b"-rust-v" && bytes.get(j + 7).is_some_and(|b| b.is_ascii_digit()) {
                            hit = true;
                        }
                    }
                    if hit && line.contains("2099-01-01-rust-v999") {
                        hit = false; // allowlisted OTA drill fixture
                    }
                }
                if hit {
                    bad.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
                }
            }
        }
    }
    assert!(bad.is_empty(), "second version literal in src/: {bad:?}");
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

#[test]
fn v230_install_sh_home_and_size_gates() {
    let sh = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh")).unwrap();
    // C8: no predictable /tmp fallback when HOME is unset.
    assert!(
        !sh.contains("${HOME:-/tmp}"),
        "install.sh still falls back to /tmp/.local/bin"
    );
    assert!(sh.contains("home_install_dir"), "HOME gate helper missing");
    // C9: 64MiB package ceiling parity with the Rust OTA path.
    assert!(sh.contains("67108864"), "install.sh size ceiling missing");
    // S4 hardening: trap must not embed WORKDIR in a re-evaluated
    // double-quoted string.
    assert!(
        sh.contains("trap 'rm -rf \"$WORKDIR\"' EXIT"),
        "trap still expands WORKDIR into the trap string"
    );
}
