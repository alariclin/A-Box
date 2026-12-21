//! Wallos runtime default is digest-pinned (v6.2.0), not the
//! mutable `latest` tag. A default `wallos install` (the menu
//! path passes only --port) must record the pinned index digest
//! and VERSION=6.2.0 in state/compose; an explicit --image
//! override without --version must not inherit the pinned
//! version claim.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

const PINNED_IMAGE: &str = "bellamy/wallos@sha256:\
    2bafb54e0068af7a7841a4d88769c485ae6d155c4b7fcfcf3f1086dfb6621842";

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-wallos-pin-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn cli(root: &PathBuf, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args(args)
        .arg("--root")
        .arg(root)
        .output()
        .unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn default_install_records_pinned_digest_and_version() {
    let r = root("default");
    let (ok, out) = cli(&r, &["wallos", "install", "--port", "8282"]);
    assert!(ok, "{out}");
    let state = fs::read_to_string(r.join("opt/wallos/.abox-state")).unwrap();
    assert!(
        state.contains(&format!("IMAGE={PINNED_IMAGE}\n")),
        "{state}"
    );
    assert!(state.contains("VERSION=6.2.0\n"), "{state}");
    assert!(!state.contains("latest"), "{state}");
    let compose = fs::read_to_string(r.join("opt/wallos/docker-compose.yml")).unwrap();
    assert!(compose.contains(PINNED_IMAGE), "{compose}");
    assert!(!compose.contains("latest"), "{compose}");
    let (ok, out) = cli(&r, &["wallos", "status"]);
    assert!(
        ok && out.contains(PINNED_IMAGE) && out.contains("6.2.0"),
        "{out}"
    );
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn custom_image_without_version_does_not_claim_pinned_version() {
    let r = root("custom");
    let (ok, out) = cli(
        &r,
        &[
            "wallos",
            "install",
            "--port",
            "8282",
            "--image",
            "bellamy/wallos:1.0.0",
        ],
    );
    assert!(ok, "{out}");
    let state = fs::read_to_string(r.join("opt/wallos/.abox-state")).unwrap();
    assert!(state.contains("IMAGE=bellamy/wallos:1.0.0\n"), "{state}");
    assert!(!state.contains("VERSION="), "{state}");
    let _ = fs::remove_dir_all(&r);
}
