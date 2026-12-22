//! Round-2 fix batch B (Neon v197 N-43..N-52) CLI regressions.
//! Written before the fixes; unit-level reds live beside the code.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v198fix6-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn write(r: &Path, rel: &str, data: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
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

// N-47: health gate accepts shadowsocks and the hy2 alias, gate
// `all` includes a deployed shadowsocks, and probe-tls refuses
// shadowsocks explicitly (no TLS inbound) instead of fake-passing
// an empty target list.
#[test]
fn n47_gate_shadowsocks_hy2_all_and_probe_tls_refusal() {
    let r = root("gate-ss");
    write(
        &r,
        "etc/shadowsocks/config.json",
        r#"{"server_port":8443,"method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA=="}"#,
    );
    write(&r, "etc/hysteria/config.yaml", "listen: :443\n");
    for core in ["shadowsocks", "hy2"] {
        let o = run(
            &r,
            &[
                "health",
                "gate",
                "--core",
                core,
                "--config-ok",
                "1",
                "--service",
                "1",
                "--ports",
                "1",
                "--skip-tls",
                "--json",
            ],
        );
        assert!(o.status.success(), "gate {core}: {}", out(&o));
        assert!(out(&o).contains("green"), "gate {core}: {}", out(&o));
    }
    // gate all must include shadowsocks (only SS + hy2 deployed).
    let o = run(
        &r,
        &[
            "health",
            "gate",
            "--core",
            "all",
            "--config-ok",
            "1",
            "--service",
            "1",
            "--ports",
            "1",
            "--skip-tls",
            "--json",
        ],
    );
    assert!(o.status.success(), "gate all: {}", out(&o));
    assert!(
        out(&o).contains("health gate shadowsocks: green"),
        "gate all: {}",
        out(&o)
    );
    // probe-tls on shadowsocks: explicit refusal, not 0-target pass.
    let o = run(
        &r,
        &["health", "probe-tls", "--core", "shadowsocks", "--json"],
    );
    assert!(!o.status.success(), "probe-tls ss: {}", out(&o));
    assert!(
        out(&o).contains("shadowsocks") && out(&o).contains("no TLS"),
        "probe-tls ss: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-52: a corrupt hy2-traffic.json must fail visible through the
// CLI and keep its bytes (never silently reset the cumulative).
#[test]
fn n52_hy2_quota_corrupt_state_fails_visible() {
    let r = root("hy2-corrupt");
    write(
        &r,
        "etc/ddr/users.d/hy2__hy2-in.json",
        r#"{"core":"hy2","tag":"hy2-in","protocol":"hysteria2","users":[{"name":"alice","login":"alice","quota_gb":10}]}"#,
    );
    let corrupt = "{\"alice\":{\"up\":999999999,\"down\":1},";
    write(&r, "etc/ddr/optbatch/hy2-traffic.json", corrupt);
    let fixture = r.join("stats.json");
    fs::write(&fixture, r#"{"alice":{"rx":100,"tx":200}}"#).unwrap();
    let o = run(
        &r,
        &[
            "guard",
            "hy2-quota",
            "--hy2-fixture",
            fixture.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("hy2-traffic.json"), "{}", out(&o));
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/optbatch/hy2-traffic.json")).unwrap(),
        corrupt
    );
    // Offline display path also fails visible, never shows 0.
    let o = run(&r, &["guard", "hy2-quota", "--json"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("hy2-traffic.json"), "{}", out(&o));
    // DS-126: the offline leg must also keep the corrupt bytes --
    // resetting before failing would silently zero the cumulative.
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/optbatch/hy2-traffic.json")).unwrap(),
        corrupt
    );
    let _ = fs::remove_dir_all(&r);
}
