//! Loop2 leg B residuals: DoT/DoH liveness probes, SNI
//! multi-answer screening, menu ACME option, DNS auto-benchmark,
//! Wallos rollback. Probe/benchmark logic is unit-tested in
//! probe.rs/dns.rs with loopback TLS + injected probes; this
//! file covers the CLI/menu wiring end to end in a sandbox root.
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);
const PW32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-legb-{name}-{}-{n}", std::process::id()));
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

fn run_menu(root: &PathBuf, input: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args(["menu", "--lang", "zh", "--root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "rc={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn wallos_rollback_swaps_generations_and_data() {
    let r = root("wallos");
    // Rollback with nothing saved refuses.
    let (ok, out) = cli(&r, &["wallos", "rollback"]);
    assert!(!ok && out.contains("no previous generation"), "{out}");
    // Install v1, seed data.
    let (ok, out) = cli(
        &r,
        &[
            "wallos",
            "install",
            "--port",
            "8282",
            "--image",
            "bellamy/wallos:1.0.0",
            "--version",
            "1.0.0",
        ],
    );
    assert!(ok, "{out}");
    fs::write(r.join("opt/wallos/db/wallos.db"), "v1-data").unwrap();
    fs::write(r.join("opt/wallos/logos/a.png"), "v1-logo").unwrap();
    // Install v2: previous generation + data snapshot saved.
    let (ok, out) = cli(
        &r,
        &[
            "wallos",
            "install",
            "--port",
            "8283",
            "--image",
            "bellamy/wallos:2.0.0",
            "--version",
            "2.0.0",
        ],
    );
    assert!(
        ok && out.contains("previous wallos generation saved"),
        "{out}"
    );
    let prev = fs::read_to_string(r.join("opt/wallos/.abox-state.prev")).unwrap();
    assert!(prev.contains("bellamy/wallos:1.0.0"), "{prev}");
    assert_eq!(
        fs::read_to_string(r.join("opt/wallos/.prev-data/db/wallos.db")).unwrap(),
        "v1-data"
    );
    let (ok, out) = cli(&r, &["wallos", "status"]);
    assert!(ok && out.contains("previous generation"), "{out}");
    // v2 mutates data, then rollback restores v1 state + data.
    fs::write(r.join("opt/wallos/db/wallos.db"), "v2-data").unwrap();
    let (ok, out) = cli(&r, &["wallos", "rollback"]);
    assert!(
        ok && out.contains("rolled back to image=bellamy/wallos:1.0.0"),
        "{out}"
    );
    let state = fs::read_to_string(r.join("opt/wallos/.abox-state")).unwrap();
    assert!(state.contains("PORT=8282"), "{state}");
    assert_eq!(
        fs::read_to_string(r.join("opt/wallos/db/wallos.db")).unwrap(),
        "v1-data"
    );
    assert_eq!(
        fs::read_to_string(r.join("opt/wallos/logos/a.png")).unwrap(),
        "v1-logo"
    );
    // Rollback again reverses to v2 with its mutated data.
    let (ok, out) = cli(&r, &["wallos", "rollback"]);
    assert!(
        ok && out.contains("rolled back to image=bellamy/wallos:2.0.0"),
        "{out}"
    );
    assert_eq!(
        fs::read_to_string(r.join("opt/wallos/db/wallos.db")).unwrap(),
        "v2-data"
    );
    // Idempotent reinstall of the same spec keeps the rollback
    // point instead of overwriting it with itself.
    let (ok, out) = cli(
        &r,
        &[
            "wallos",
            "install",
            "--port",
            "8283",
            "--image",
            "bellamy/wallos:2.0.0",
            "--version",
            "2.0.0",
        ],
    );
    assert!(
        ok && !out.contains("previous wallos generation saved"),
        "{out}"
    );
    let prev = fs::read_to_string(r.join("opt/wallos/.abox-state.prev")).unwrap();
    assert!(prev.contains("bellamy/wallos:1.0.0"), "{prev}");
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn menu_deploy_acme_dns01_and_singbox_optin() {
    // xray ALL + hy2 domain: native leg defaults ACME HTTP-01,
    // menu offers Cloudflare DNS-01; token read secret, persisted
    // in .env, never echoed.
    let r = root("acme-dns");
    let input = format!(
        "5\n203.0.113.7\n443\n8443\n443\nwww.microsoft.com\nhy2.example.com\ny\ncf-token-secret-123\n\n\n{PW32}\ny\n0\n"
    );
    let out = run_menu(&r, &input);
    assert!(out.contains("部署完成："), "{out}");
    assert!(out.contains("acme=dns"), "{out}");
    assert!(!out.contains("cf-token-secret-123"), "token echoed: {out}");
    assert!(!out.contains(PW32), "password echoed: {out}");
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("HY2_ACME_TYPE='dns'"), "{env}");
    assert!(env.contains("HY2_ACME_DNS_PROVIDER='cloudflare'"), "{env}");
    let yaml = fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap();
    assert!(yaml.contains("acme:"), "{yaml}");
    assert!(yaml.contains("cloudflare"), "{yaml}");
    let _ = fs::remove_dir_all(&r);

    // sing-box HY2 + domain + ACME declined: self-signed pin
    // stays, no acme block in the sing-box config.
    let r = root("acme-sb-no");
    // 9=sing-box HY2: server, hy2 port, domain, acme? n, hy2 up/down defaults, password, y
    let input = "9\n203.0.113.8\n443\nhy2.example.com\nn\n\n\nplain-hy2-pass\ny\n0\n";
    let out = run_menu(&r, input);
    assert!(out.contains("部署完成："), "{out}");
    assert!(out.contains("acme=self-signed"), "{out}");
    let cfg = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(!cfg.contains("\"acme\""), "{cfg}");
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn dns_auto_and_probe_cli_wiring() {
    let r = root("dns-auto");
    // Bad mode refuses before any probing.
    let (ok, out) = cli(&r, &["dns", "auto", "bogus"]);
    assert!(!ok && out.contains("dns auto [plain|dot|doh]"), "{out}");
    // Bad DoT hostname shape refuses before any probing.
    let (ok, out) = cli(
        &r,
        &[
            "health",
            "probe-dot",
            "--server",
            "1.1.1.1",
            "--host",
            "BAD HOST",
        ],
    );
    assert!(!ok && out.contains("probe-dot"), "{out}");
    let (ok, out) = cli(&r, &["health", "probe-doh", "--server", "1.1.1.1"]);
    assert!(!ok && out.contains("probe-doh"), "{out}");
    let _ = fs::remove_dir_all(&r);
}
