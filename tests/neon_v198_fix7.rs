//! Round-2 fix batch C (Neon v197 N-53..N-68 + H-13..H-22) CLI
//! regressions. Written before the fixes; unit-level reds live
//! beside the code.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v198fix7-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn run(r: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    c.env_remove("ABOX_RS_ALLOW_LIVE");
    c.env_remove("ABOX_RS_ALLOW_PROD_APPLY");
    c.env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE");
    c.output().unwrap()
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

// N-60: status --json on a true load error (state dir is a
// symlink: present, is_dir follows, open refuses) must be
// ok:false with a non-zero exit; not-installed stays ok/rc0.
#[test]
fn n60_status_json_true_error_not_ok() {
    let r = root("status-err");
    fs::remove_dir_all(r.join("etc/ddr")).unwrap();
    fs::create_dir_all(r.join("real-state")).unwrap();
    std::os::unix::fs::symlink(r.join("real-state"), r.join("etc/ddr")).unwrap();
    let o = run(&r, &["status", "--json"]);
    assert!(!o.status.success(), "rc must be non-zero: {}", out(&o));
    assert!(out(&o).contains("\"ok\":false"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);

    let r2 = root("status-absent");
    fs::remove_dir_all(r2.join("etc/ddr")).unwrap();
    let o = run(&r2, &["status", "--json"]);
    assert!(o.status.success(), "not-installed rc0: {}", out(&o));
    assert!(out(&o).contains("\"ok\":true"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r2);
}

// N-65: acme --type is case-insensitive (DNS == dns).
#[test]
fn n65_acme_type_dns_uppercase() {
    let r = root("acme-dns");
    let o = run(
        &r,
        &[
            "acme",
            "plan",
            "--domain",
            "example.com",
            "--type",
            "DNS",
            "--provider",
            "cloudflare",
            "--token",
            "tok123",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("challenge=dns"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// N-62: manifest accepts shadowsocks/SS (core supports it);
// H-19: secret-like keys beyond the old word list are refused.
#[test]
fn n62_h19_manifest_shadowsocks_and_secret_keys() {
    let r = root("manifest-ss");
    let m = r.join("m.json");
    fs::write(
        &m,
        r#"{"version":1,"deploy":{"core":"shadowsocks","mode":"SS"}}"#,
    )
    .unwrap();
    let o = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--plan",
            "--json",
        ],
    );
    assert!(o.status.success(), "shadowsocks manifest: {}", out(&o));
    // Pairing: shadowsocks with a non-SS mode is refused.
    fs::write(
        &m,
        r#"{"version":1,"deploy":{"core":"shadowsocks","mode":"HY2"}}"#,
    )
    .unwrap();
    let o = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--plan",
            "--json",
        ],
    );
    assert!(!o.status.success(), "bad pair must refuse: {}", out(&o));
    // H-19 secret keys.
    for key in ["privatekey", "psk", "auth", "api_key", "bearer", "cookie"] {
        fs::write(
            &m,
            format!(r#"{{"version":1,"deploy":{{"core":"xray","{key}":"x"}}}}"#),
        )
        .unwrap();
        let o = run(
            &r,
            &[
                "deploy",
                "--manifest",
                m.to_str().unwrap(),
                "--plan",
                "--json",
            ],
        );
        assert!(!o.status.success(), "secret key {key}: {}", out(&o));
    }
    // Whole-word guard: author/passage are not secret keys.
    fs::write(
        &m,
        r#"{"version":1,"deploy":{"core":"xray","author":"x","passage":"y"}}"#,
    )
    .unwrap();
    let o = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--plan",
            "--json",
        ],
    );
    assert!(o.status.success(), "author/passage ok: {}", out(&o));
    let _ = fs::remove_dir_all(&r);
}
