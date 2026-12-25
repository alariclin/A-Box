//! v198 fix batch 1 (Neon v197 N-01..N-08) regression tests.
//! Written before the fixes; each test failed on the v197 tree.
#![allow(dead_code)]
#[path = "../src/apply.rs"]
mod apply;
#[allow(dead_code)]
#[path = "../src/argo_cdn.rs"]
mod argo_cdn;
#[allow(dead_code)]
#[path = "../src/bootstrap_guard.rs"]
mod bootstrap_guard;
#[path = "../src/cert.rs"]
mod cert;
#[path = "../src/cn_whitelist.rs"]
mod cn_whitelist;
#[path = "../src/cnblock.rs"]
mod cnblock;
#[path = "../src/core.rs"]
mod core;
#[allow(dead_code)]
#[path = "../src/domain.rs"]
mod domain;
#[path = "../src/ed25519.rs"]
mod ed25519;
#[path = "../src/envfile.rs"]
mod envfile;
#[allow(dead_code)]
#[path = "../src/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../src/inflate.rs"]
mod inflate;
#[path = "../src/jsonc.rs"]
mod jsonc;
#[allow(dead_code)]
#[path = "../src/ops.rs"]
mod ops;
#[allow(dead_code)]
#[path = "../src/probe.rs"]
mod probe;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;
#[path = "../src/schema.rs"]
mod schema;
#[path = "../src/service.rs"]
mod service;
#[allow(dead_code)]
#[path = "../src/singbox_geo.rs"]
mod singbox_geo;
#[allow(dead_code)]
#[path = "../src/sni_library.rs"]
mod sni_library;
#[allow(dead_code)]
#[path = "../src/toolbox.rs"]
mod toolbox;
#[path = "../src/tx.rs"]
mod tx;
#[path = "../src/uninstall.rs"]
mod uninstall;
#[path = "../src/users.rs"]
mod users;

use apply::live::{self, FwBackend, FwSpec, RecordExecutor};
use apply::Executor as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v198fix1-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"))
}

fn run(root: &Path, args: &[&str]) -> Output {
    // ds125: never inherit live gates from the caller/CI env --
    // a preset ABOX_RS_ALLOW_LIVE would flip cn-block/guard
    // legs into host-side live execution.
    Command::new(bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .env_remove("ABOX_RS_ALLOW_LIVE")
        .env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE")
        .env_remove("ABOX_RS_ALLOW_PROD_APPLY")
        .output()
        .unwrap()
}

/// Exactly one JSON envelope line on stdout, nothing on stderr
/// (same shape as neon_v198_fix2::envelope).
fn envelope(o: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout must be one envelope line: {stdout:?}"
    );
    assert!(
        o.stderr.is_empty(),
        "stderr must stay empty with --json: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_str(lines[0]).unwrap_or_else(|e| panic!("bad envelope {e}: {}", lines[0]))
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

// ---------------------------------------------------------------- N-01
#[test]
fn n01_notify_config_cannot_be_injected_by_payload() {
    // chat_id with a newline must be rejected at build time.
    let cfg = ops::NotifyConfig {
        telegram_token: "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11".into(),
        telegram_chat_id: "42\noutput = /tmp/pwned".into(),
        ..Default::default()
    };
    let (msgs, skipped) = ops::build_notify_messages(&cfg, "h", "t", "b");
    assert!(
        msgs.is_empty(),
        "injected chat_id built a message: {msgs:?}"
    );
    assert_eq!(skipped, vec!["telegram"]);

    // H-20 (v199 batch3): body/title ride the escaped curl
    // --config stdin, never argv (ps). The payload newline is
    // escaped, so no injected directive line can appear.
    let cfg = ops::NotifyConfig {
        ntfy_url: "https://ntfy.example/topic".into(),
        ..Default::default()
    };
    let (msgs, _) = ops::build_notify_messages(
        &cfg,
        "h",
        "t",
        "hello\noutput = /tmp/pwned\nurl = file:///etc/passwd",
    );
    assert_eq!(msgs.len(), 1);
    let (argv, stdin) = ops::notify_curl_plan(&msgs[0], 15).unwrap();
    assert!(
        stdin.starts_with("url = \"https://ntfy.example/topic\"\n"),
        "{stdin}"
    );
    assert!(
        !stdin.lines().any(|l| l.starts_with("output")),
        "injected directive in config: {stdin}"
    );
    assert_eq!(
        stdin.lines().filter(|l| l.starts_with("url = ")).count(),
        1,
        "{stdin}"
    );
    // ds125: positive leg -- title and body must actually ride
    // the stdin as escaped data directives, not be silently
    // dropped (the negative asserts above pass on an empty body).
    assert!(
        stdin.lines().any(|l| l == "header = \"Title: A-Box t\""),
        "title missing from stdin: {stdin}"
    );
    assert!(
        stdin
            .lines()
            .any(|l| l == "data-raw = \"hello\\noutput = /tmp/pwned\\nurl = file:///etc/passwd\""),
        "escaped body missing from stdin: {stdin}"
    );
    assert!(
        !argv
            .iter()
            .any(|a| a.contains("pwned") || a.contains("ntfy.example")),
        "payload/secret must not ride argv: {argv:?}"
    );
    // And that argv must pass the live validator (N-05 leg).
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    live::validate_argv(&refs).unwrap();

    // curl_config_url_line self-validates now.
    assert!(ops::curl_config_url_line("https://x.example/\noutput = /tmp/p").is_err());
    assert!(ops::curl_config_url_line("http://x.example/").is_err());
    assert_eq!(
        ops::curl_config_url_line("https://x.example/").unwrap(),
        "url = \"https://x.example/\"\n"
    );
}

// ---------------------------------------------------------------- N-02
#[test]
fn n02_firewalld_drop_before_add_port_and_registry_merge() {
    let r = root("n02");
    let spec1 = FwSpec::new(&[443], &["203.0.113.7/32".into()]).unwrap();
    let plan = live::generate(FwBackend::Firewalld, &spec1);
    let text = &plan.files[0].1;
    assert!(
        text.contains("priority=\"-40\""),
        "drop must be -40: {text}"
    );
    assert!(!text.contains("priority=\"100\""), "legacy drop: {text}");

    // Two applies, different ports/sources: both restrictions kept,
    // allowPort rows preserved, old source for a re-applied port gone.
    let mut rec = RecordExecutor::new();
    live::allow_ports_live(
        &r,
        FwBackend::Firewalld,
        &[("443".into(), "tcp".into())],
        &mut rec,
    )
    .unwrap();
    live::apply_firewall_live(&r, FwBackend::Firewalld, &spec1, &mut rec).unwrap();
    let spec2 = FwSpec::new(&[8443], &["198.51.100.9/32".into()]).unwrap();
    // ds125: fresh recorder for the second apply -- reusing `rec`
    // made the merged-replay assert below pass on the FIRST
    // apply's log lines alone.
    let mut rec = RecordExecutor::new();
    live::apply_firewall_live(&r, FwBackend::Firewalld, &spec2, &mut rec).unwrap();
    let reg = fs::read_to_string(r.join(live::REGISTRY_REL)).unwrap();
    assert!(
        reg.contains("specified-ip|firewalld|443|tcp|203.0.113.7/32"),
        "{reg}"
    );
    assert!(
        reg.contains("specified-ip|firewalld|8443|tcp|198.51.100.9/32"),
        "{reg}"
    );
    assert!(reg.contains("allow|firewalld|443|tcp|rule"), "{reg}");
    // The second apply must re-assert the 443 rules too (merged spec).
    let log = rec.log().join("\n");
    assert!(log.contains("203.0.113.7"), "merged apply lost 443: {log}");

    // Re-apply 443 with a new source: old source accept removed.
    let mut rec2 = RecordExecutor::new();
    let spec3 = FwSpec::new(&[443], &["192.0.2.5/32".into()]).unwrap();
    live::apply_firewall_live(&r, FwBackend::Firewalld, &spec3, &mut rec2).unwrap();
    let log2 = rec2.log().join("\n");
    assert!(
        log2.contains("--remove-rich-rule") && log2.contains("203.0.113.7"),
        "old source not revoked: {log2}"
    );
    let reg = fs::read_to_string(r.join(live::REGISTRY_REL)).unwrap();
    assert!(!reg.contains("203.0.113.7"), "{reg}");
    assert!(reg.contains("192.0.2.5"), "{reg}");
    assert!(reg.contains("198.51.100.9"), "8443 kept: {reg}");

    // Remove with a WRONG caller spec still removes from registry,
    // and only the named port: 8443 restriction survives.
    let mut rec3 = RecordExecutor::new();
    let wrong = FwSpec::new(&[443], &["10.9.9.9/32".into()]).unwrap();
    live::remove_firewall_live(&r, FwBackend::Firewalld, &wrong, &mut rec3).unwrap();
    let log3 = rec3.log().join("\n");
    assert!(
        log3.contains("192.0.2.5"),
        "registry source removed: {log3}"
    );
    let reg = fs::read_to_string(r.join(live::REGISTRY_REL)).unwrap();
    assert!(!reg.contains("192.0.2.5"), "{reg}");
    assert!(reg.contains("198.51.100.9"), "8443 survives remove: {reg}");
    assert!(reg.contains("allow|firewalld|443|tcp|rule"), "{reg}");
}

#[test]
fn n02_apply_clearing_port_removes_drop_and_deny() {
    // Re-apply a port with empty sources = restriction off for
    // that port: firewalld -40 drop / ufw deny must be revoked,
    // not orphaned blocking the port.
    for backend in [FwBackend::Firewalld, FwBackend::Ufw] {
        let r = root("n02clear");
        let mut rec = RecordExecutor::new();
        let spec = FwSpec::new(&[443], &["203.0.113.7/32".into()]).unwrap();
        live::apply_firewall_live(&r, backend, &spec, &mut rec).unwrap();
        let mut rec2 = RecordExecutor::new();
        let clear = FwSpec::new(&[443], &[]).unwrap();
        live::apply_firewall_live(&r, backend, &clear, &mut rec2).unwrap();
        let log = rec2.log().join("\n");
        match backend {
            FwBackend::Firewalld => assert!(
                log.contains("--remove-rich-rule") && log.contains("priority=\"-40\""),
                "{log}"
            ),
            _ => assert!(log.contains("delete deny"), "{log}"),
        }
        let reg = fs::read_to_string(r.join(live::REGISTRY_REL)).unwrap();
        assert!(!reg.contains("203.0.113.7"), "{reg}");
    }
}

#[test]
fn n02_iptables_jump_reasserted_first_and_allow_appends() {
    let spec = FwSpec::new(&[443], &["203.0.113.7/32".into()]).unwrap();
    let plan = live::generate(FwBackend::Iptables(live::IptablesVariant::Unknown), &spec);
    let argvs: Vec<String> = plan.steps.iter().map(|s| s.argv.join(" ")).collect();
    // Insert-first at 1 then prune stale jumps by number
    // (position re-asserted, b20), never delete-then-insert
    // (INPUT without a jump between steps) and never the old
    // -C existence check that skipped a misplaced jump.
    assert!(
        !argvs.iter().any(|a| a == "iptables -D INPUT -j ABOX"),
        "{argvs:?}"
    );
    assert!(argvs.iter().any(|a| a == "iptables -S INPUT"), "{argvs:?}");
    assert!(
        argvs.iter().any(|a| a == "iptables -I INPUT 1 -j ABOX"),
        "{argvs:?}"
    );
    for s in &plan.steps {
        if let Some(c) = &s.check_argv {
            assert!(
                !c.join(" ").contains("-C INPUT -j ABOX"),
                "existence-only check remains"
            );
        }
    }
    // allowPort appends ACCEPT (after the ABOX jump), never head-inserts.
    let r = root("n02ipt");
    let mut rec =
        RecordExecutor::new().fail_on("iptables -C", "Bad rule (does a matching rule exist?)");
    live::allow_ports_live(
        &r,
        FwBackend::Iptables(live::IptablesVariant::Unknown),
        &[("443".into(), "tcp".into())],
        &mut rec,
    )
    .unwrap();
    let log = rec.log().join("\n");
    assert!(log.contains("-A INPUT -p tcp --dport 443"), "{log}");
    assert!(!log.contains("-I INPUT -p tcp"), "{log}");
}

// ---------------------------------------------------------------- N-03
#[test]
fn n03_service_precreates_logs_and_refuses_symlink() {
    let r = root("n03");
    let o = run(
        &r,
        &[
            "service",
            "--cores",
            "xray,sing-box,hysteria,shadowsocks",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    for log in [
        "var/log/A-Box-xray.log",
        "var/log/A-Box-sing-box.log",
        "var/log/A-Box-hysteria.log",
        "var/log/A-Box-shadowsocks.log",
    ] {
        let m = fs::metadata(r.join(log)).unwrap_or_else(|e| panic!("{log}: {e}"));
        assert_eq!(m.permissions().mode() & 0o777, 0o660, "{log}");
    }
    // Idempotent second run.
    let o = run(&r, &["service", "--cores", "xray", "--json"]);
    assert!(o.status.success(), "{}", out(&o));

    // Symlinked log is refused, target untouched.
    let r2 = root("n03link");
    fs::create_dir_all(r2.join("var/log")).unwrap();
    let victim = r2.join("victim.txt");
    fs::write(&victim, "keep").unwrap();
    std::os::unix::fs::symlink(&victim, r2.join("var/log/A-Box-xray.log")).unwrap();
    let o = run(&r2, &["service", "--cores", "xray", "--json"]);
    assert!(!o.status.success(), "symlink log accepted: {}", out(&o));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");

    // Identity argv shapes are whitelist-only.
    for user in [
        "abox-xray",
        "abox-singbox",
        "abox-hysteria",
        "abox-shadowsocks",
    ] {
        let argv = service::identity_create_argv("useradd", user, "/usr/sbin/nologin").unwrap();
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        live::validate_argv(&refs).unwrap();
    }
    assert!(service::identity_create_argv("useradd", "root", "/usr/sbin/nologin").is_err());
    assert!(service::identity_create_argv("useradd", "abox-evil", "/bin/sh").is_err());
}

// ---------------------------------------------------------------- N-04
fn hy2_root(tag: &str, with_geo: bool) -> PathBuf {
    let r = root(tag);
    fs::create_dir_all(r.join("etc/hysteria")).unwrap();
    fs::write(
        r.join("etc/hysteria/config.yaml"),
        "listen: :443\ntrafficStats:\n  listen: 127.0.0.1:29173\n",
    )
    .unwrap();
    if with_geo {
        fs::create_dir_all(r.join("usr/local/share/xray")).unwrap();
        fs::write(r.join("usr/local/share/xray/geoip.dat"), b"geoip").unwrap();
        fs::write(r.join("usr/local/share/xray/geosite.dat"), b"geosite").unwrap();
    }
    r
}

#[test]
fn n04_hy2_acl_private_geo_direct_all_and_fail_closed() {
    let r = hy2_root("n04", true);
    let o = run(&r, &["cn-block", "on", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let cfg = fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap();
    for needle in [
        "reject(127.0.0.0/8)",
        "reject(10.0.0.0/8)",
        "reject(169.254.0.0/16)",
        "reject(::1/128)",
        "reject(fe80::/10)",
        "geoip: /usr/local/share/xray/geoip.dat",
        "geosite: /usr/local/share/xray/geosite.dat",
        "direct(all)",
    ] {
        assert!(cfg.contains(needle), "missing {needle}: {cfg}");
    }
    // Private reject precedes any whitelist direct -- ALL five
    // private ranges, not just 127.0.0.0/8 (ds125). The v213
    // stub direct(127.0.0.53) is the one exception, first.
    assert!(cfg.contains("direct(127.0.0.53)"), "{cfg}");
    let first_direct = cfg
        .match_indices("direct(")
        .map(|(i, _)| i)
        .find(|i| !cfg[*i..].starts_with("direct(127.0.0.53)"))
        .unwrap();
    for needle in [
        "reject(127.0.0.0/8)",
        "reject(10.0.0.0/8)",
        "reject(169.254.0.0/16)",
        "reject(::1/128)",
        "reject(fe80::/10)",
    ] {
        assert!(
            cfg.find(needle).unwrap() < first_direct,
            "{needle} after first direct: {cfg}"
        );
    }
    // Idempotent re-sync + clean strip on off.
    let o = run(&r, &["cn-block", "sync", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let cfg2 = fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap();
    assert_eq!(cfg2.matches("reject(127.0.0.0/8)").count(), 1, "{cfg2}");
    let o = run(&r, &["cn-block", "off", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let cfg3 = fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap();
    assert!(
        cfg3.contains("reject(127.0.0.0/8)"),
        "base acl missing: {cfg3}"
    );
    assert!(cfg3.contains("reject(::1/128)"), "base acl missing: {cfg3}");
    assert!(!cfg3.contains("reject(geosite:cn)"), "cn acl left: {cfg3}");
    assert_eq!(cfg3.matches("\nacl:").count(), 1, "{cfg3}");

    // Geo missing + hy2 present + policy on => fail closed.
    let r2 = hy2_root("n04nogeo", false);
    let o = run(&r2, &["cn-block", "on", "--json"]);
    assert!(!o.status.success(), "geo-missing accepted: {}", out(&o));
    let cfg = fs::read_to_string(r2.join("etc/hysteria/config.yaml")).unwrap();
    assert!(!cfg.contains("acl:"), "half-injected: {cfg}");
}

#[test]
fn n04_sync_is_atomic_across_cores() {
    // xray syncable, hy2 has unmanaged acl: sync must fail WITHOUT
    // having already rewritten xray.
    let r = hy2_root("n04atomic", true);
    fs::write(
        r.join("etc/hysteria/config.yaml"),
        "listen: :443\nacl:\n  inline:\n    - direct(all)\n",
    )
    .unwrap();
    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    let xray = "{\"inbounds\":[],\"outbounds\":[]}\n";
    fs::write(r.join("usr/local/etc/xray/config.json"), xray).unwrap();
    // Policy on via direct file (cn-block on would itself sync).
    fs::write(
        r.join("etc/ddr/.cn-block-policy.json"),
        "{\"version\":1,\"cn_block\":true,\"whitelist\":\"essential\"}\n",
    )
    .unwrap();
    let o = run(&r, &["cn-block", "sync", "--json"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert_eq!(
        fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
        xray,
        "xray rewritten before hy2 failure (non-atomic sync)"
    );
}

// ---------------------------------------------------------------- N-05
#[test]
fn n05_validator_accepts_own_call_shapes() {
    for ok in [
        vec!["systemd", "--version"],
        vec!["fallocate", "-l", "2048M", "/swapfile"],
        vec!["fallocate", "-l", "2G", "/swapfile"],
        // H-20 (v199 batch3): notify argv is fixed flags only;
        // payload rides the --config stdin.
        vec![
            "curl",
            "-fsS",
            "--max-time",
            "10",
            "--max-filesize",
            "1048576",
            "--config",
            "-",
        ],
    ] {
        assert!(live::validate_argv(&ok).is_ok(), "{ok:?}");
    }
    // Managed absolute path shape (same pattern as n9): a
    // fictional sandbox prefix (no such ancestor exists, so the
    // ds71 trust walk skips it and only the shape is judged)
    // passes on any host. The canonical /usr/local/bin/sing-box
    // cannot be asserted unconditionally: validate_argv also
    // judges the host filesystem there (CI runners ship
    // /usr/local/bin group/world-writable, Debian /usr/local
    // 2775), and an untrusted ancestor/file must refuse -- that
    // is the production rule, not a shape failure. Assert the
    // canonical verdict matches the host trust state exactly:
    // trusted host => ok, untrusted host => untrusted error.
    let fictional = format!(
        "/abox-n05-fixture-{}/usr/local/bin/sing-box",
        std::process::id()
    );
    assert!(
        fs::symlink_metadata(format!("/abox-n05-fixture-{}", std::process::id()))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "fictional fixture prefix unexpectedly exists"
    );
    assert!(
        live::validate_argv(&[&fictional, "check", "-c", "/etc/sing-box/config.json"]).is_ok(),
        "{fictional}"
    );
    assert!(
        live::validate_argv(&[&fictional, "run", "-c", "/etc/sing-box/config.json"]).is_err(),
        "{fictional} run shape must refuse"
    );
    let canonical_trusted = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = unsafe { libc::geteuid() };
        let ancestor_ok = |p: &str| match fs::symlink_metadata(p) {
            Ok(m) => {
                let mode = m.permissions().mode();
                !m.file_type().is_symlink()
                    && m.is_dir()
                    && (m.uid() == 0 || m.uid() == euid)
                    && (mode & 0o022 == 0 || mode & 0o1000 != 0)
            }
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        let file_ok = match fs::symlink_metadata("/usr/local/bin/sing-box") {
            Ok(m0) => {
                let m = if m0.file_type().is_symlink() {
                    fs::metadata("/usr/local/bin/sing-box").ok()
                } else {
                    Some(m0)
                };
                m.is_some_and(|m| {
                    m.is_file()
                        && (m.uid() == 0 || m.uid() == euid)
                        && m.permissions().mode() & 0o022 == 0
                })
            }
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        ["/", "/usr", "/usr/local", "/usr/local/bin"]
            .iter()
            .all(|p| ancestor_ok(p))
            && file_ok
    };
    match live::validate_argv(&[
        "/usr/local/bin/sing-box",
        "check",
        "-c",
        "/etc/sing-box/config.json",
    ]) {
        Ok(()) => assert!(
            canonical_trusted,
            "canonical sing-box accepted on an untrusted host path"
        ),
        Err(e) => {
            assert!(
                !canonical_trusted,
                "canonical sing-box refused on a trusted host path: {e}"
            );
            assert!(
                e.to_string().contains("untrusted")
                    || e.to_string().contains("unresolvable")
                    || e.to_string().contains("unreadable"),
                "canonical sing-box refusal is not a trust refusal: {e}"
            );
        }
    }
    // Still refused: other systemd/fallocate/sing-box shapes, and
    // control chars outside curl data values.
    for bad in [
        vec!["systemd", "daemon-reload"],
        vec!["fallocate", "-l", "2048M", "/etc/passwd"],
        vec!["fallocate", "-l", "999G", "/swapfile"],
        vec![
            "/usr/local/bin/sing-box",
            "run",
            "-c",
            "/etc/sing-box/config.json",
        ],
        vec!["/tmp/sing-box", "check", "-c", "/etc/sing-box/config.json"],
        vec!["curl", "-fsS", "https://x.example/\noutput=/tmp/p"],
        vec![
            "curl",
            "-fsS",
            "-H",
            "X: a\nInjected: b",
            "https://x.example/",
        ],
        // H-20: the old argv-payload notify shape next to
        // --config is refused.
        vec![
            "curl",
            "-fsS",
            "--config",
            "-",
            "--data-urlencode",
            "text=[A-Box h] title\nbody line",
        ],
        vec!["curl", "-fsS", "--config", "-", "-d", "line1\nline2"],
    ] {
        assert!(live::validate_argv(&bad).is_err(), "{bad:?}");
    }
}

// ---------------------------------------------------------------- N-06
#[test]
fn n06_libc_detect_by_root_and_sha_mandatory() {
    let alpine = root("n06alpine");
    fs::create_dir_all(alpine.join("etc")).unwrap();
    fs::write(alpine.join("etc/os-release"), "ID=alpine\n").unwrap();
    assert_eq!(core::Libc::detect_at(&alpine).unwrap(), core::Libc::Musl);

    let debian = root("n06debian");
    fs::create_dir_all(debian.join("etc")).unwrap();
    fs::write(debian.join("etc/os-release"), "ID=debian\n").unwrap();
    assert_eq!(core::Libc::detect_at(&debian).unwrap(), core::Libc::Gnu);

    // sing-box glibc asset aligns with Bash (-glibc suffix).
    let spec = core::asset_spec_libc(
        core::CoreKind::SingBox,
        "1.12.0",
        core::Arch::X86_64,
        core::Libc::Gnu,
    )
    .unwrap();
    assert_eq!(spec.asset_name, "sing-box-1.12.0-linux-amd64-glibc.tar.gz");

    // install_core without sha refuses and installs nothing.
    let r = root("n06sha");
    let archive = r.join("hysteria-linux-amd64");
    let mut elf = b"\x7fELF".to_vec();
    elf.resize(4100, 0);
    fs::write(&archive, &elf).unwrap();
    let spec = core::asset_spec_libc(
        core::CoreKind::Hysteria,
        "2.6.0",
        core::Arch::X86_64,
        core::Libc::Gnu,
    )
    .unwrap();
    assert!(core::install_core(&r, &spec, &archive, None).is_err());
    assert!(!r.join("usr/local/bin/hysteria").exists());
    // Explicit unverified seam still works (local archive opt-in).
    core::install_core_allow_unverified(&r, &spec, &archive).unwrap();
    assert!(r.join("usr/local/bin/hysteria").exists());
}

#[test]
fn n06_upstream_digest_parse_and_fetch() {
    let hex = "a".repeat(64);
    let json = format!(
        "{{\"assets\":[{{\"name\":\"other\",\"digest\":\"sha256:{}\"}},{{\"name\":\"hysteria-linux-amd64\",\"digest\":\"sha256:{hex}\"}}]}}",
        "b".repeat(64)
    );
    assert_eq!(
        core::parse_release_digest(&json, "hysteria-linux-amd64").as_deref(),
        Some(hex.as_str())
    );
    assert_eq!(core::parse_release_digest(&json, "missing"), None);
    assert_eq!(core::parse_release_digest("not json", "x"), None);
    let spec = core::asset_spec_libc(
        core::CoreKind::Hysteria,
        "2.6.0",
        core::Arch::X86_64,
        core::Libc::Gnu,
    )
    .unwrap();
    let mut rec = RecordExecutor::new().respond("curl", &json);
    assert_eq!(core::fetch_asset_digest(&mut rec, &spec).unwrap(), hex);
    assert!(
        rec.log()[0].contains("api.github.com/repos/apernet/hysteria/releases/tags/app%2Fv2.6.0"),
        "{:?}",
        rec.log()
    );
}

// ---------------------------------------------------------------- N-07
#[test]
fn n07_probe_ignores_traffic_stats_and_quota_cross_month() {
    let r = hy2_root("n07probe", false);
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    fs::write(
        r.join("etc/systemd/system/hysteria.service"),
        "# Managed by A-Box\n[Unit]\n",
    )
    .unwrap();
    let o = run(&r, &["guard", "probe", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let text = out(&o);
    assert!(text.contains("443/udp"), "{text}");
    assert!(!text.contains("29173"), "trafficStats counted: {text}");

    // Quota-blocked user, period rolls, stats empty (hot-removed):
    // must unblock.
    let r2 = root("n07quota");
    fs::create_dir_all(r2.join("etc/ddr/users.d")).unwrap();
    fs::create_dir_all(r2.join("usr/local/etc/xray")).unwrap();
    fs::write(
        r2.join("usr/local/etc/xray/config.json"),
        "{\"inbounds\":[{\"tag\":\"vless-in\",\"protocol\":\"vless\",\"settings\":{\"clients\":[]}}],\"outbounds\":[]}",
    )
    .unwrap();
    fs::write(
        r2.join("etc/ddr/users.d/xray__vless-in.json"),
        "{\"core\":\"xray\",\"tag\":\"vless-in\",\"protocol\":\"vless\",\"users\":[{\"name\":\"bob\",\"email\":\"bob@x\",\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"quota_gb\":1,\"period\":\"2026-11\",\"used_up\":2147483648,\"used_down\":1073741824,\"last_up\":2147483648,\"last_down\":1073741824,\"blocked\":\"quota\",\"disabled\":false,\"expire_at\":0,\"window\":\"\"}]}",
    )
    .unwrap();
    let stats = r2.join("stats.json");
    fs::write(&stats, "{}").unwrap();
    let o = run(
        &r2,
        &[
            "guard",
            "tick",
            "--period",
            "2026-12",
            "--hhmm",
            "12:00",
            "--stats-fixture",
            stats.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let reg = fs::read_to_string(r2.join("etc/ddr/users.d/xray__vless-in.json")).unwrap();
    assert!(
        reg.contains("\"blocked\": \"\""),
        "still quota-locked: {reg}"
    );
    assert!(reg.contains("\"used_up\": 0"), "{reg}");
    // ds125: down usage resets too; last_* are KEPT as the
    // baseline (stats absent at roll => baseline_stale), never
    // zeroed -- zeroing would bill the whole counter next tick.
    assert!(reg.contains("\"used_down\": 0"), "{reg}");
    assert!(reg.contains("\"last_up\": 2147483648"), "{reg}");
    assert!(reg.contains("\"last_down\": 1073741824"), "{reg}");
    assert!(reg.contains("\"baseline_stale\": true"), "{reg}");
}

// ---------------------------------------------------------------- N-08
#[test]
fn n08_json_flag_any_position() {
    let r = root("n08");
    for args in [
        vec!["--json", "status"],
        vec!["status", "--json"],
        vec!["--json", "--version"],
        vec!["cn-block", "--json", "status"],
        vec!["cn-block", "status", "--json"],
        vec!["users", "--json", "list"],
        vec!["guard", "--json", "probe"],
    ] {
        let o = run(&r, &args);
        assert!(o.status.success(), "{args:?}: {}", out(&o));
        // ds125: exit 0 alone does not prove --json took effect
        // in that position -- parse the single envelope.
        let v = envelope(&o);
        assert_eq!(v["ok"], true, "{args:?}: {v}");
        assert_eq!(v["exit_code"], 0, "{args:?}: {v}");
        assert!(
            v["action"].as_str().is_some_and(|a| !a.is_empty()),
            "{args:?}: {v}"
        );
    }
    // --json as a flag VALUE is not stripped: --title --json keeps
    // the value, so ops notify sees title="--json" and reaches
    // the no-channel refusal. If the value were stripped as a
    // global flag, --title would swallow --body instead and the
    // error would differ (ds125: assert the exact refusal).
    let o = run(&r, &["ops", "notify", "--title", "--json", "--body", "x"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("notify: no channel configured"),
        "value --json stripped: {}",
        out(&o)
    );
    // Stripping it as a global flag would also switch output to
    // the JSON envelope; plain "[ops] ..." proves json stayed off
    // because --json was consumed as the --title value.
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert!(
        stdout.trim_start().starts_with("[ops]"),
        "json mode leaked on (value stripped?): {stdout}"
    );
}
