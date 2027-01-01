//! Phase5 next increment: menu layout/dispatch, Trojan-Reality /
//! SOCKS5 config generation, backup v4 + verify, uninstall
//! dry-run, DNS. Trojan is Trojan-Reality (tag trojan-landing,
//! fresh X25519 keypair + short id, no TLS certificate), aligned
//! with Bash deploy_*_trojan_landing.
#[allow(dead_code)]
#[path = "../src/apply.rs"]
mod apply;
#[allow(dead_code)]
#[path = "../src/argo_cdn.rs"]
mod argo_cdn;
#[allow(dead_code)]
#[path = "../src/bootstrap_guard.rs"]
mod bootstrap_guard;
#[allow(dead_code)]
#[path = "../src/cert.rs"]
mod cert;
#[allow(dead_code)]
#[path = "../src/cn_whitelist.rs"]
mod cn_whitelist;
#[allow(dead_code)]
#[path = "../src/cnblock.rs"]
mod cnblock;
#[allow(dead_code)]
#[path = "../src/core.rs"]
mod core;
#[allow(dead_code)]
#[path = "../src/dns.rs"]
mod dns;
#[allow(dead_code)]
#[path = "../src/domain.rs"]
mod domain;
#[allow(dead_code)]
#[path = "../src/ed25519.rs"]
mod ed25519;
#[allow(dead_code)]
#[path = "../src/envfile.rs"]
mod envfile;
#[allow(dead_code)]
#[path = "../src/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../src/inflate.rs"]
mod inflate;
#[allow(dead_code)]
#[path = "../src/jsonc.rs"]
mod jsonc;
#[allow(dead_code)]
#[path = "../src/menu.rs"]
mod menu;
#[allow(dead_code)]
#[path = "../src/ops.rs"]
mod ops;
#[allow(dead_code)]
#[path = "../src/probe.rs"]
mod probe;
#[allow(dead_code)]
#[path = "../src/proto.rs"]
mod proto;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;
#[allow(dead_code)]
#[path = "../src/schema.rs"]
mod schema;
#[allow(dead_code)]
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
#[allow(dead_code)]
#[path = "../src/tx.rs"]
mod tx;
#[allow(dead_code)]
#[path = "../src/uninstall.rs"]
mod uninstall;
#[allow(dead_code)]
#[path = "../src/users.rs"]
mod users;

use core::CoreKind;
use schema::Init;
use serde_json::json;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-phase5next-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn write(root: &Path, rel: &str, data: &[u8], mode: u32) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
}

fn cli(root: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args(args)
        .args(["--root", root.to_str().unwrap()])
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

fn cli_stdin(root: &Path, args: &[&str], stdin: &str) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args(args)
        .args(["--root", root.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

// ------------------------------------------------------------- menu

#[test]
fn menu_layout_numeric_symmetric_19_0_last() {
    // Main: 1..=20 then 0 last, all numeric, unique.
    let main_ns: Vec<u32> = menu::MAIN_ITEMS.iter().map(|i| i.n).collect();
    assert_eq!(main_ns, (1..=20).chain([0]).collect::<Vec<_>>());
    // Toolbox: 1..=20 then 0, 10 symmetric rows of 2 + 0 alone.
    let tb_ns: Vec<u32> = menu::TOOLBOX_ITEMS.iter().map(|i| i.n).collect();
    assert_eq!(tb_ns, (1..=20).chain([0]).collect::<Vec<_>>());
    let rows = menu::toolbox_rows();
    assert_eq!(rows.len(), 11);
    assert!(
        rows[..10].iter().all(|r| r.len() == 2),
        "left/right equal: {rows:?}"
    );
    assert_eq!(rows[8], vec![17, 18], "17/18 follow 16");
    assert_eq!(rows[9], vec![19, 20], "19/20 symmetric");
    assert_eq!(rows[10], vec![0], "0 alone last");
    assert_eq!(
        menu::find(menu::TOOLBOX_ITEMS, 19).unwrap().action,
        "cn-block"
    );
    assert_eq!(
        menu::find(menu::TOOLBOX_ITEMS, 16).unwrap().action,
        "specified-ip"
    );
    assert_eq!(
        menu::find(menu::TOOLBOX_ITEMS, 17).unwrap().action,
        "shortcut"
    );
    assert_eq!(
        menu::find(menu::TOOLBOX_ITEMS, 18).unwrap().action,
        "ssh-key-only"
    );
    let rendered = menu::render_toolbox_body("en", menu::Theme::plain());
    let last = rendered.lines().last().unwrap();
    assert!(last.trim_end().ends_with("0.  Back"), "{last}");
    assert!(
        rendered
            .lines()
            .any(|l| l.contains("19.  Block mainland") && l.contains("20.  A-UI")),
        "{rendered}"
    );
    // Semantic rows: (1,5) first, (17,18)/(19,20), 0 alone last.
    assert!(
        rendered.contains(" 1.  A-Check IP reputation check"),
        "{rendered}"
    );
    assert_eq!(menu::main_rows()[0], vec![1, 6]);
    assert_eq!(menu::main_rows()[10], vec![0]);
    // Choice parsing: numbers only.
    assert_eq!(
        menu::parse_choice(menu::TOOLBOX_ITEMS, " 19 ").unwrap().n,
        19
    );
    assert_eq!(
        menu::parse_choice(menu::TOOLBOX_ITEMS, "0").unwrap().action,
        "back"
    );
    for bad in ["P", "E", "T", "N", "", "-1", "21", "1x", "  "] {
        assert!(
            menu::parse_choice(menu::TOOLBOX_ITEMS, bad).is_none(),
            "{bad:?}"
        );
    }
    assert_eq!(
        menu::deploy_preset("deploy:sing-box:VLESS_SS"),
        Some(("sing-box", "VLESS_SS"))
    );
}

#[test]
fn menu_cli_toolbox_submenu_dispatch() {
    let r = root("menu");
    write(
        &r,
        "etc/ddr/.env",
        b"CORE='xray'\nSS_WHITELIST_IP='203.0.113.7'\n",
        0o600,
    );
    // main 11 -> toolbox 19 (cn-block sub-page) -> 0 back -> 16
    // (specified-IP sub-page) -> 0 -> 8 (host-network sub-page)
    // -> 0 -> 0 main -> 18 more protocols -> 0 -> 0 exit. A
    // letter choice must be rejected, not dispatched. Every
    // feature opens its sub-page; no CLI hint is printed.
    let (ok, out) = cli_stdin(
        &r,
        &["menu", "--lang", "en"],
        "11\nP\n19\n0\n16\n0\n8\n0\n0\n18\n0\n0\n",
    );
    assert!(ok, "{out}");
    assert!(out.contains("19.  Block mainland domains & IPs"), "{out}");
    assert!(out.contains("0.  Back"), "{out}");
    assert!(out.contains("Invalid input: P"), "{out}");
    assert!(out.contains("Status: off; whitelist tier: full"), "{out}");
    assert!(
        out.contains("whitelist domains: 220 (60 essential + 160 suggested)"),
        "{out}"
    );
    assert!(out.contains("Enable mainland blacklist"), "{out}");
    assert!(out.contains("Network and regional settings"), "{out}");
    assert!(out.contains("Trojan-Reality (Xray/sing-box)"), "{out}");
    assert!(out.contains("SOCKS5/Mixed (Xray/sing-box)"), "{out}");
    assert!(!out.contains("abox-rs trojan"), "{out}");
    // --json contract carries both layouts.
    let (ok, out) = cli(&r, &["menu", "--json"]);
    assert!(ok, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["toolbox_rows"][9], json!([19, 20]));
    assert_eq!(v["toolbox_rows"][10], json!([0]));
    assert_eq!(v["toolbox_items"].as_array().unwrap().len(), 21);
    assert_eq!(v["items"].as_array().unwrap().len(), 21);
    // EOF exits 0 (no hang).
    let (ok, _) = cli_stdin(&r, &["menu"], "");
    assert!(ok);
}

// -------------------------------------------------- trojan / socks5

fn trojan_spec(core: CoreKind) -> proto::TrojanSpec {
    proto::TrojanSpec {
        core,
        port: 8443,
        password: "p@ss word".into(),
        sni: "Example.COM".into(),
        reality_private_key: "A".repeat(43),
        reality_public_key: "B".repeat(43),
        short_id: "0123abcd".into(),
        listen: "::".into(),
        server: "203.0.113.7".into(),
    }
}

#[test]
fn trojan_inbound_link_and_validation() {
    // Xray: Trojan-Reality, tag trojan-landing, no TLS settings.
    let x = trojan_spec(CoreKind::Xray).inbound().unwrap();
    assert_eq!(x["tag"], json!("trojan-landing"));
    assert_eq!(x["protocol"], json!("trojan"));
    assert_eq!(x["port"], json!(8443));
    assert_eq!(
        x["settings"]["clients"][0],
        json!({"password": "p@ss word", "email": "trojan-landing/main"})
    );
    assert_eq!(x["streamSettings"]["network"], json!("tcp"));
    assert_eq!(x["streamSettings"]["security"], json!("reality"));
    assert!(x["streamSettings"].get("tlsSettings").is_none(), "{x}");
    assert_eq!(
        x["streamSettings"]["realitySettings"],
        json!({
            "target": "example.com:443",
            "serverNames": ["example.com"],
            "privateKey": "A".repeat(43),
            "shortIds": ["0123abcd"],
            "minClientVer": "1.8.2"
        })
    );
    // sing-box: same Reality shape, no certificate paths.
    let sb = trojan_spec(CoreKind::SingBox).inbound().unwrap();
    assert_eq!(sb["type"], json!("trojan"));
    assert_eq!(sb["tag"], json!("trojan-landing"));
    assert_eq!(sb["listen_port"], json!(8443));
    assert_eq!(sb["users"][0]["password"], json!("p@ss word"));
    assert_eq!(sb["tls"]["server_name"], json!("example.com"));
    assert!(sb["tls"].get("certificate_path").is_none(), "{sb}");
    assert!(sb["tls"].get("key_path").is_none(), "{sb}");
    assert_eq!(
        sb["tls"]["reality"],
        json!({
            "enabled": true,
            "handshake": {"server": "example.com", "server_port": 443},
            "private_key": "A".repeat(43),
            "short_id": ["0123abcd"]
        })
    );
    // Link: Bash Trojan-Reality shape on both cores.
    for core in [CoreKind::Xray, CoreKind::SingBox] {
        assert_eq!(
            trojan_spec(core).link().unwrap().unwrap(),
            format!(
                "trojan://p%40ss%20word@203.0.113.7:8443?security=reality\
                 &sni=example.com&fp=chrome&pbk={}&sid=0123abcd&type=tcp#Trojan-Reality",
                "B".repeat(43)
            )
        );
    }
    // Validation refusals.
    let mut bad = trojan_spec(CoreKind::Xray);
    bad.sni = "not a domain".into();
    assert!(bad.inbound().is_err());
    let bad = trojan_spec(CoreKind::Hysteria);
    assert!(bad.inbound().is_err());
    let mut bad = trojan_spec(CoreKind::Xray);
    bad.reality_private_key = "short".into();
    assert!(bad.inbound().is_err());
    let mut bad = trojan_spec(CoreKind::Xray);
    bad.reality_public_key = String::new();
    assert!(bad.link().is_err());
    for sid in ["", "abc", "zzzzzzzz", "0123456789abcdef00"] {
        let mut bad = trojan_spec(CoreKind::SingBox);
        bad.short_id = sid.into();
        assert!(bad.inbound().is_err(), "sid {sid:?}");
    }
    let mut bad = trojan_spec(CoreKind::Xray);
    bad.password = String::new();
    assert!(bad.inbound().is_err());
}

#[test]
fn socks5_inbound_link_and_validation() {
    let spec = proto::SocksSpec {
        core: CoreKind::Xray,
        port: 1080,
        user: "alice".into(),
        password: "secret".into(),
        proto: "socks".into(),
        listen: "::".into(),
        server: "203.0.113.7".into(),
    };
    let x = spec.inbound().unwrap();
    assert_eq!(x["protocol"], json!("socks"));
    assert_eq!(x["settings"]["auth"], json!("password"));
    assert_eq!(x["settings"]["accounts"][0]["user"], json!("alice"));
    assert_eq!(x["settings"]["udp"], json!(true));
    assert_eq!(
        spec.link().unwrap().unwrap(),
        "socks5://alice:secret@203.0.113.7:1080#A-Box-SOCKS5"
    );
    // noauth + sing-box mixed
    let mut mixed = spec.clone();
    mixed.core = CoreKind::SingBox;
    mixed.proto = "mixed".into();
    mixed.user = String::new();
    mixed.password = String::new();
    mixed.listen = "127.0.0.1".into(); // noauth is loopback-only (N-20)
    let sb = mixed.inbound().unwrap();
    assert_eq!(sb["type"], json!("mixed"));
    assert!(sb.get("users").is_none());
    // mixed on xray, half-auth, api-port collision, bad proto: refuse
    let mut bad = spec.clone();
    bad.proto = "mixed".into();
    assert!(bad.inbound().is_err());
    bad = spec.clone();
    bad.password = String::new();
    assert!(bad.inbound().is_err());
    bad = spec.clone();
    bad.port = 10085;
    assert!(bad.inbound().is_err());
    bad = spec.clone();
    bad.proto = "http".into();
    assert!(bad.inbound().is_err());
}

#[test]
fn trojan_socks_apply_merge_idempotent_remove_cli() {
    let r = root("proto");
    // Pre-existing xray config with a vless inbound must survive.
    write(
        &r,
        "usr/local/etc/xray/config.json",
        br#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#,
        0o600,
    );
    write(&r, "etc/ddr/.env", b"CORE='xray'\nMODE='VISION'\n", 0o600);
    let (ok, out) = cli(
        &r,
        &[
            "trojan",
            "--core",
            "xray",
            "--port",
            "8443",
            "--password",
            "pw1",
            "--sni",
            "example.com",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(ok, "{out}");
    assert!(!out.contains("pw1"), "password must not echo: {out}");
    let (ok, out) = cli(
        &r,
        &[
            "socks5",
            "--core",
            "xray",
            "--port",
            "1080",
            "--user",
            "alice",
            "--pass",
            "secret",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(ok, "{out}");
    assert!(!out.contains("secret"), "{out}");
    // Re-apply trojan with a new port: replaced in place, not duped.
    let (ok, out) = cli(
        &r,
        &[
            "trojan",
            "--core",
            "xray",
            "--port",
            "9443",
            "--password",
            "pw2",
            "--sni",
            "example.com",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(ok, "{out}");
    let cfg: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
    )
    .unwrap();
    let tags: Vec<&str> = cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["tag"].as_str())
        .collect();
    assert_eq!(tags, vec!["vless-in", "trojan-landing", "socks-in"]);
    assert_eq!(cfg["inbounds"][1]["port"], json!(9443));
    // CLI-generated inbound is Trojan-Reality (fresh keypair + sid),
    // never Trojan-TLS with a certificate.
    assert_eq!(
        cfg["inbounds"][1]["streamSettings"]["security"],
        json!("reality")
    );
    assert!(cfg["inbounds"][1]["streamSettings"]
        .get("tlsSettings")
        .is_none());
    let rs = &cfg["inbounds"][1]["streamSettings"]["realitySettings"];
    assert_eq!(rs["target"], json!("example.com:443"));
    assert_eq!(rs["privateKey"].as_str().unwrap().len(), 43, "{rs}");
    assert_eq!(rs["shortIds"][0].as_str().unwrap().len(), 8, "{rs}");
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("TROJAN_PORT='9443'"), "{env}");
    assert!(env.contains("SOCKS_PORT='1080'"), "{env}");
    assert!(env.contains("SOCKS_PROTO='socks'"), "{env}");
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert_eq!(sub.matches("trojan://").count(), 1, "{sub}");
    assert!(
        sub.contains(":9443?security=reality&sni=example.com&fp=chrome&pbk="),
        "{sub}"
    );
    assert!(sub.contains("&type=tcp#Trojan-Reality"), "{sub}");
    assert_eq!(sub.matches("socks5://").count(), 1, "{sub}");
    // sing-box skeleton creation + mixed.
    let (ok, out) = cli(
        &r,
        &[
            "socks5",
            "--core",
            "sing-box",
            "--port",
            "1081",
            "--proto",
            "mixed",
            "--listen",
            "127.0.0.1",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(ok, "{out}");
    let sb: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap())
            .unwrap();
    assert_eq!(sb["inbounds"][0]["type"], json!("mixed"));
    // Remove trojan: inbound, env port and link all cleared.
    let (ok, out) = cli(&r, &["trojan", "remove", "--core", "xray", "--json"]);
    assert!(ok, "{out}");
    let cfg: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
    assert!(fs::read_to_string(r.join("etc/ddr/.env"))
        .unwrap()
        .contains("TROJAN_PORT=''"));
    assert!(
        !fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt"))
            .unwrap()
            .contains("trojan://")
    );
    // Bad argv is refused, config untouched.
    let before = fs::read(r.join("usr/local/etc/xray/config.json")).unwrap();
    let (ok, _) = cli(
        &r,
        &[
            "trojan",
            "--core",
            "xray",
            "--port",
            "abc",
            "--sni",
            "example.com",
        ],
    );
    assert!(!ok);
    let (ok, _) = cli(&r, &["socks5", "--core", "xray", "--port", "10085"]);
    assert!(!ok);
    // Trojan-Reality takes no TLS certificate: --cert refused.
    let (ok, out) = cli(
        &r,
        &[
            "trojan",
            "--core",
            "xray",
            "--port",
            "8443",
            "--password",
            "pw3",
            "--sni",
            "example.com",
            "--cert",
            "/etc/hysteria/server.crt",
        ],
    );
    assert!(!ok && out.contains("Trojan-Reality"), "{out}");
    assert_eq!(
        fs::read(r.join("usr/local/etc/xray/config.json")).unwrap(),
        before
    );
}

// ------------------------------------------------ backup / uninstall

#[test]
fn backup_v4_roundtrip_verify_and_v3_compat() {
    let r = root("backup");
    write(
        &r,
        "etc/ddr/.env",
        b"CORE='xray'\nTROJAN_PORT='8443'\n",
        0o600,
    );
    write(&r, "etc/ddr/.secrets.json", br#"{"uuid":"u"}"#, 0o600);
    write(
        &r,
        "usr/local/etc/xray/config.json",
        br#"{"inbounds":[]}"#,
        0o600,
    );
    write(&r, "etc/ddr/subscribe/uri-list.txt", b"trojan://x\n", 0o600);
    let dest = r.join("bundle");
    let files = apply::backup_create(&r, &dest).unwrap();
    assert!(
        files.contains(&"usr/local/etc/xray/config.json".to_string()),
        "{files:?}"
    );
    assert!(files.contains(&"etc/ddr/.env".to_string()));
    assert!(!files.contains(&"etc/ddr/.secrets.json".to_string()));
    let lines = apply::backup_verify_with_root(&r, &dest).unwrap();
    assert!(lines[0].contains("version=4"), "{lines:?}");
    // Tamper -> verify and restore both refuse, nothing written.
    fs::write(dest.join("etc/ddr/.env"), b"CORE='evil'\n").unwrap();
    assert!(apply::backup_verify_with_root(&r, &dest).is_err());
    let r2 = root("backup2");
    assert!(apply::backup_restore(&r2, &dest).is_err());
    assert!(!r2.join("etc/ddr/.env").exists());
    // Clean bundle restores into a fresh root (CLI list too).
    let dest2 = r.join("bundle2");
    apply::backup_create(&r, &dest2).unwrap();
    let (ok, out) = cli(
        &r2,
        &[
            "backup",
            "list",
            "--dest",
            dest2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ok, "{out}");
    assert!(out.contains("version=4"), "{out}");
    // HMAC era: a fresh root has no trust key; restore is refused
    // until the separated recovery key is present and its import
    // is confirmed (Bash prepare_backup_auth_for_manual_restore).
    let (ok, out) = cli(
        &r2,
        &["restore", "--src", dest2.to_str().unwrap(), "--json"],
    );
    assert!(!ok, "{out}");
    let sep = r2.join("root/A-Box-backup-keys/bundle2.key");
    fs::create_dir_all(sep.parent().unwrap()).unwrap();
    fs::copy(r.join("root/A-Box-backup-keys/bundle2.key"), &sep).unwrap();
    fs::set_permissions(&sep, fs::Permissions::from_mode(0o600)).unwrap();
    let (ok, out) = cli(
        &r2,
        &[
            "restore",
            "--src",
            dest2.to_str().unwrap(),
            "--import-recovery-key",
            "--json",
        ],
    );
    assert!(ok, "{out}");
    assert_eq!(
        fs::read_to_string(r2.join("usr/local/etc/xray/config.json")).unwrap(),
        "{\"inbounds\":[]}"
    );
    // v3 bundle (state-only) restores only with explicit opt-in
    // (ds120: default restore of unauthenticated v3 is refused).
    let v3 = r.join("bundle-v3");
    write(&v3, "etc/ddr/.env", b"CORE='singbox'\n", 0o600);
    let sha = tx::sha256_hex(b"CORE='singbox'\n");
    write(
        &v3,
        "manifest.json",
        format!("{{\"version\":3,\"files\":[{{\"path\":\"etc/ddr/.env\",\"sha256\":\"{sha}\",\"size\":15}}]}}\n").as_bytes(),
        0o600,
    );
    let r3 = root("backup3");
    assert!(apply::backup_restore(&r3, &v3).is_err());
    assert!(!r3.join("etc/ddr/.env").exists());
    apply::backup_restore_with_auth(
        &r3,
        &v3,
        &apply::BackupAuthOpts {
            allow_legacy_v3: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(fs::read_to_string(r3.join("etc/ddr/.env"))
        .unwrap()
        .contains("singbox"));
    // Non-whitelisted path refused even with a correct hash.
    let evil = r.join("bundle-evil");
    write(&evil, "etc/passwd", b"root:x\n", 0o600);
    let sha = tx::sha256_hex(b"root:x\n");
    write(
        &evil,
        "manifest.json",
        format!("{{\"version\":4,\"files\":[{{\"path\":\"etc/passwd\",\"sha256\":\"{sha}\",\"size\":7}}]}}\n").as_bytes(),
        0o600,
    );
    assert!(apply::backup_verify_with_root(&r, &evil).is_err());
}

#[test]
fn uninstall_dry_run_plan_deletes_nothing() {
    let r = root("dryrun");
    let mut elf = b"\x7fELF".to_vec();
    elf.resize(64, 1);
    write(&r, "usr/local/bin/xray", &elf, 0o755);
    write(&r, "usr/local/etc/xray/config.json", b"{}", 0o600);
    service::apply_units(&r, &["xray"], Init::Systemd).unwrap();
    // Drift one file: plan must say KEPT, real run keeps it too.
    write(
        &r,
        "usr/local/etc/xray/config.json",
        b"{\"edited\":true}",
        0o600,
    );
    let opts = uninstall::UninstallOpts {
        force: false,
        force_family: false,
        keep_state: false,
        preserve: Vec::new(),
    };
    let plan = uninstall::uninstall_plan(&r, "xray", Init::Systemd, &opts).unwrap();
    assert!(
        plan.iter()
            .any(|l| l.contains("would remove /usr/local/bin/xray")),
        "{plan:?}"
    );
    assert!(
        plan.iter()
            .any(|l| l.contains("KEPT drifted /usr/local/etc/xray/config.json")),
        "{plan:?}"
    );
    assert!(r.join("usr/local/bin/xray").exists(), "dry-run deleted!");
    // CLI dry-run: rc0, files intact; then real uninstall removes bin.
    let (ok, out) = cli(
        &r,
        &["uninstall", "--family", "xray", "--dry-run", "--json"],
    );
    assert!(ok, "{out}");
    assert!(out.contains("dry-run"), "{out}");
    assert!(r.join("usr/local/bin/xray").exists());
    let (ok, out) = cli(&r, &["uninstall", "--family", "xray", "--json"]);
    assert!(!ok, "drift kept = honest rc4: {out}");
    assert!(!r.join("usr/local/bin/xray").exists());
    assert!(r.join("usr/local/etc/xray/config.json").exists());
    // Unrecorded family plan refuses without --force-family.
    write(&r, "usr/local/bin/hysteria", &elf, 0o755);
    let plan = uninstall::uninstall_plan(&r, "hysteria", Init::Systemd, &opts).unwrap();
    assert!(plan.iter().any(|l| l.contains("REFUSED")), "{plan:?}");
}

// ---------------------------------------------------------------- dns

#[test]
fn dns_provider_manual_dot_snapshot_rollback() {
    let r = root("dns");
    write(&r, "etc/resolv.conf", b"nameserver 192.168.1.1\n", 0o644);
    let spec = dns::DnsSpec::from_provider("cloudflare", true).unwrap();
    let notes = dns::apply_dns(&r, &spec).unwrap();
    assert!(
        notes.iter().any(|n| n.contains("snapshot saved")),
        "{notes:?}"
    );
    let dropin = fs::read_to_string(r.join(dns::DROPIN_REL)).unwrap();
    assert!(
        dropin.contains("DNS=1.1.1.1#cloudflare-dns.com"),
        "{dropin}"
    );
    assert!(dropin.contains("DNSOverTLS=yes"), "{dropin}");
    assert!(dropin.contains("Domains=~."), "{dropin}");
    // N-18: DoT never writes plaintext nameservers to resolv.conf.
    let resolv = fs::read_to_string(r.join("etc/resolv.conf")).unwrap();
    assert_eq!(resolv, "nameserver 192.168.1.1\n");
    let status = dns::dns_status(&r).join("\n");
    assert!(status.contains("provider=cloudflare"), "{status}");
    // Second set must NOT overwrite the original snapshot.
    let spec2 = dns::DnsSpec::manual("9.9.9.9, 149.112.112.112", "2620:fe::fe", false, "").unwrap();
    dns::apply_dns(&r, &spec2).unwrap();
    assert!(fs::read_to_string(r.join(dns::DROPIN_REL))
        .unwrap()
        .contains("DNSOverTLS=no"));
    // Rollback restores the pre-A-Box resolv.conf byte-exact and
    // removes the drop-in (it did not exist before).
    dns::dns_rollback(&r).unwrap();
    assert_eq!(
        fs::read_to_string(r.join("etc/resolv.conf")).unwrap(),
        "nameserver 192.168.1.1\n"
    );
    assert!(!r.join(dns::DROPIN_REL).exists());
    assert!(!r.join(dns::STATE_REL).exists());
    // Validation refusals.
    assert!(dns::DnsSpec::from_provider("nope", false).is_err());
    assert!(dns::DnsSpec::manual("999.1.1.1", "", false, "").is_err());
    assert!(
        dns::DnsSpec::manual("::1", "", false, "").is_err(),
        "v6 in v4 slot"
    );
    assert!(
        dns::DnsSpec::manual("127.0.0.53", "", false, "").is_err(),
        "loopback stub"
    );
    assert!(dns::DnsSpec::manual("", "", false, "").is_err(), "empty");
    assert!(
        dns::DnsSpec::manual("1.1.1.1", "", true, "").is_err(),
        "dot without name"
    );
    // Dedup preserves order.
    let d = dns::DnsSpec::manual("1.1.1.1,1.1.1.1,8.8.8.8", "", false, "").unwrap();
    assert_eq!(d.v4, vec!["1.1.1.1", "8.8.8.8"]);
}

#[test]
fn dns_cli_symlink_resolv_untouched_and_off() {
    let r = root("dnscli");
    fs::create_dir_all(r.join("run/systemd/resolve")).unwrap();
    write(
        &r,
        "run/systemd/resolve/stub-resolv.conf",
        b"nameserver 127.0.0.53\n",
        0o644,
    );
    std::os::unix::fs::symlink(
        "../run/systemd/resolve/stub-resolv.conf",
        r.join("etc/resolv.conf"),
    )
    .unwrap();
    let (ok, out) = cli(&r, &["dns", "providers", "--json"]);
    assert!(ok && out.contains("quad9"), "{out}");
    let (ok, out) = cli(
        &r,
        &["dns", "set", "--provider", "quad9", "--dot", "--json"],
    );
    assert!(ok, "{out}");
    assert!(out.contains("left untouched"), "{out}");
    assert!(fs::symlink_metadata(r.join("etc/resolv.conf"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        fs::read_to_string(r.join("run/systemd/resolve/stub-resolv.conf")).unwrap(),
        "nameserver 127.0.0.53\n",
        "must never write through the symlink"
    );
    let (ok, out) = cli(&r, &["dns", "status", "--json"]);
    assert!(ok && out.contains("provider=quad9"), "{out}");
    let (ok, out) = cli(&r, &["dns", "off", "--json"]);
    assert!(ok, "{out}");
    assert!(!r.join(dns::DROPIN_REL).exists());
    assert!(r.join(dns::SNAPSHOT_REL).exists(), "off keeps snapshot");
    let (ok, out) = cli(&r, &["dns", "rollback", "--json"]);
    assert!(ok, "{out}");
    // Bad provider / bad IP refused via CLI.
    let (ok, _) = cli(&r, &["dns", "set", "--provider", "nope"]);
    assert!(!ok);
    let (ok, _) = cli(&r, &["dns", "set", "--v4", "1.2.3.999"]);
    assert!(!ok);
    // Rollback with no snapshot is an honest error.
    let r2 = root("dnsnone");
    let (ok, out) = cli(&r2, &["dns", "rollback", "--json"]);
    assert!(!ok && out.contains("no DNS snapshot"), "{out}");
}

// ------------------------------------------- hy2 pin wiring (deploy
// + toolbox subscription rebuild share ensure + _with_pin)

#[test]
fn deploy_and_subscription_rebuild_embed_hy2_pin() {
    let r = root("hy2pin");
    write(&r, "etc/ddr/.env", b"CORE='xray'\nMODE='ALL'\n", 0o600);
    let m = r.join("manifest.json");
    fs::write(
        &m,
        r#"{"version":1,"deploy":{"core":"xray","mode":"ALL","server":"203.0.113.7","ports":{"vless":8443,"ss":9443}},"policy":{"cn_block":false}}"#,
    )
    .unwrap();
    let (ok, out) = cli(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
    );
    assert!(ok, "{out}");
    // Self-signed pair provisioned; link pins exactly that cert.
    assert!(r.join(core::HY2_CERT_REL).is_file());
    assert!(r.join(core::HY2_KEY_REL).is_file());
    let pin = core::cert::hy2_cert_pin_colon(&r.join(core::HY2_CERT_REL)).unwrap();
    // Independent pin via openssl fingerprint (ds128): the
    // expected value must not come from the code under test.
    let fp = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(r.join(core::HY2_CERT_REL))
        .args(["-noout", "-fingerprint", "-sha256"])
        .output()
        .unwrap();
    assert!(fp.status.success(), "openssl fingerprint failed");
    let fp = String::from_utf8_lossy(&fp.stdout);
    let independent_pin = fp
        .trim()
        .split('=')
        .nth(1)
        .expect("fingerprint shape")
        .to_ascii_uppercase();
    assert_eq!(
        pin, independent_pin,
        "hy2 pin != openssl SHA256 fingerprint"
    );
    let independent_enc = independent_pin.replace(':', "%3A");
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    let hy2 = sub.lines().find(|l| l.starts_with("hysteria2://")).unwrap();
    assert!(
        hy2.contains(&format!(
            "?sni=localhost&insecure=1&pinSHA256={}&obfs=salamander&obfs-password=",
            independent_enc
        )) && hy2.ends_with("#A-Box-Hy2"),
        "{hy2}"
    );
    // Toolbox rebuild reuses the pair (same pin, same cert bytes).
    let cert_bytes = fs::read(r.join(core::HY2_CERT_REL)).unwrap();
    fs::remove_file(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    let (ok, out) = cli(&r, &["subscription", "--server", "203.0.113.7", "--json"]);
    assert!(ok, "{out}");
    let sub2 = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert!(sub2.contains(&independent_enc), "{sub2}");
    assert_eq!(fs::read(r.join(core::HY2_CERT_REL)).unwrap(), cert_bytes);
    // Trusted hy2_domain on a native core: no pair, insecure=0.
    let r2 = root("hy2trusted");
    write(&r2, "etc/ddr/.env", b"CORE='xray'\nMODE='ALL'\n", 0o600);
    let m2 = r2.join("manifest.json");
    fs::write(
        &m2,
        r#"{"version":1,"deploy":{"core":"xray","mode":"ALL","server":"203.0.113.7","hy2_domain":"hy2.example.com","ports":{"vless":8443,"ss":9443}},"policy":{"cn_block":false}}"#,
    )
    .unwrap();
    let (ok, out) = cli(
        &r2,
        &[
            "deploy",
            "--manifest",
            m2.to_str().unwrap(),
            "--apply",
            "--json",
        ],
    );
    assert!(ok, "{out}");
    assert!(!r2.join(core::HY2_CERT_REL).exists());
    let sub = fs::read_to_string(r2.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    let hy2 = sub.lines().find(|l| l.starts_with("hysteria2://")).unwrap();
    assert!(hy2.contains("?sni=hy2.example.com&insecure=0"), "{hy2}");
    assert!(!hy2.contains("pinSHA256"), "{hy2}");
}

// ---------- leg B: SNI probe wiring + main inbound single delete ----------

fn legb_fixture(name: &str) -> PathBuf {
    let r = root(name);
    write(
        &r,
        "usr/local/etc/xray/config.json",
        br#"{"inbounds":[
 {"tag":"vless-in","listen":"::","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision","email":"vless-in/main"}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"www.microsoft.com:443","serverNames":["www.microsoft.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortIds":["0123abcd"]}}},
 {"tag":"ss-in","listen":"::","port":8443,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA==","network":"tcp,udp"}},
 {"tag":"trojan-landing","listen":"::","port":9443,"protocol":"trojan","settings":{"clients":[{"password":"p","email":"trojan-landing/main"}]}},
 {"tag":"api","listen":"127.0.0.1","port":10085,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}
],"outbounds":[{"tag":"direct","protocol":"freedom"}],
"routing":{"domainStrategy":"AsIs","rules":[
 {"type":"field","inboundTag":["api"],"outboundTag":"api"},
 {"type":"field","inboundTag":["ss-in"],"outboundTag":"block"},
 {"type":"field","inboundTag":["ss-in","vless-in"],"domain":["geosite:cn"],"outboundTag":"block"}
]}}"#,
        0o600,
    );
    write(
        &r,
        "etc/ddr/.env",
        b"CORE=xray\nMODE=VLESS_SS\nVLESS_PORT=443\nSS_PORT=8443\nVLESS_SNI=www.microsoft.com\nUUID=11111111-2222-3333-4444-555555555555\nPUBLIC_KEY=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\nSHORT_ID=0123abcd\nSS_PASS=AAAAAAAAAAAAAAAAAAAAAA==\nLINK_IP=203.0.113.7\n",
        0o600,
    );
    write(
        &r,
        "etc/ddr/subscribe/uri-list.txt",
        b"vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?security=reality#A-Box-VLESS\nss://x@203.0.113.7:8443#A-Box-SS2022\ntrojan://p@203.0.113.7:9443#Trojan-Reality\n",
        0o600,
    );
    r
}

#[test]
fn inbound_remove_single_main_keeps_others() {
    let r = legb_fixture("inb-single");
    let (ok, out) = cli(&r, &["inbound", "list"]);
    assert!(
        ok && out.contains("ss-in") && out.contains("vless-in"),
        "{out}"
    );
    let (ok, out) = cli(
        &r,
        &["inbound", "remove", "--core", "xray", "--tag", "ss-in"],
    );
    assert!(ok, "{out}");
    assert!(out.contains("remaining main inbound(s): vless-in"), "{out}");
    let cfg: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
    )
    .unwrap();
    let tags: Vec<&str> = cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["tag"].as_str().unwrap())
        .collect();
    assert_eq!(tags, ["vless-in", "trojan-landing", "api"]);
    // Routing: ss-only rule dropped, shared rule narrowed to vless.
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2, "{cfg}");
    assert_eq!(rules[1]["inboundTag"], json!(["vless-in"]));
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("SS_PORT=''"), "{env}");
    assert!(env.contains("MODE='VISION'"), "{env}");
    assert!(env.contains("VLESS_PORT=443"), "{env}");
    // Secrets kept for redeploy.
    assert!(env.contains("SS_PASS=AAAAAAAAAAAAAAAAAAAAAA=="), "{env}");
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert!(!sub.contains("A-Box-SS2022"), "{sub}");
    assert!(
        sub.contains("A-Box-VLESS") && sub.contains("Trojan-Reality"),
        "{sub}"
    );
    // Subscription rebuild must not resurrect the deleted SS link.
    let (ok, out) = cli(&r, &["subscription", "--server", "203.0.113.7"]);
    assert!(ok, "{out}");
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert!(!sub.contains("A-Box-SS2022"), "{sub}");
    assert!(sub.contains("A-Box-VLESS"), "{sub}");
}

#[test]
fn inbound_remove_refusals_and_menu() {
    let r = legb_fixture("inb-refuse");
    for (core, tag, needle) in [
        ("xray", "api", "management inbound"),
        ("xray", "trojan-landing", "not a main-stack inbound"),
        ("xray", "hy2-in", "xray has no hy2-in"),
        ("sing-box", "ss-in", "not found"),
    ] {
        let (ok, out) = cli(&r, &["inbound", "remove", "--core", core, "--tag", tag]);
        assert!(!ok && out.contains(needle), "{core}/{tag}: {out}");
    }
    // Config untouched by refusals.
    let (ok, out) = cli(&r, &["inbound", "list"]);
    assert!(ok && out.contains("ss-in"), "{out}");
    // Registry users block the delete until removed.
    write(
        &r,
        "etc/ddr/users.d/xray__ss-in.json",
        br#"{"core":"xray","tag":"ss-in","protocol":"shadowsocks","users":[{"name":"main"},{"name":"alice"}]}"#,
        0o600,
    );
    let (ok, out) = cli(
        &r,
        &["inbound", "remove", "--core", "xray", "--tag", "ss-in"],
    );
    assert!(!ok && out.contains("registry user"), "{out}");
    fs::remove_file(r.join("etc/ddr/users.d/xray__ss-in.json")).unwrap();
    // Menu: cleanup(16) -> single(1) -> ss-in row(2) -> confirm y.
    let (ok, out) = cli_stdin(&r, &["menu"], "16\n1\n2\ny\n\n0\n0\n");
    assert!(ok, "{out}");
    assert!(!out.contains("单删后端未实现"), "{out}");
    let (ok, out) = cli(&r, &["inbound", "list"]);
    assert!(
        ok && !out.contains("ss-in shadowsocks") && out.contains("vless-in"),
        "{out}"
    );
}

#[test]
fn inbound_remove_hy2_and_same_tag_other_core() {
    // Standalone hysteria: yaml deleted, sing-box vless untouched.
    let r = root("inb-hy2");
    write(
        &r,
        "etc/sing-box/config.json",
        br#"{"inbounds":[{"type":"vless","tag":"vless-in","listen":"::","listen_port":443,"users":[{"uuid":"11111111-2222-3333-4444-555555555555"}]}],
"route":{"rules":[{"inbound":["vless-in"],"action":"sniff"}]}}"#,
        0o600,
    );
    write(
        &r,
        "etc/hysteria/config.yaml",
        b"listen: :443\nauth:\n  type: password\n",
        0o600,
    );
    write(
        &r,
        "etc/ddr/.env",
        b"CORE=sing-box\nMODE=ALL\nVLESS_PORT=443\nHY2_BASE_PORT=443\nLINK_IP=203.0.113.7\n",
        0o600,
    );
    write(
        &r,
        "etc/ddr/subscribe/uri-list.txt",
        b"vless://u@203.0.113.7:443#A-Box-VLESS\nhysteria2://p@203.0.113.7:443#A-Box-Hy2\n",
        0o600,
    );
    let notes = proto::remove_main_inbound(&r, CoreKind::Hysteria, "hy2-in").unwrap();
    assert!(
        notes.iter().any(|n| n.contains("hy2-in removed")),
        "{notes:?}"
    );
    assert!(!r.join("etc/hysteria/config.yaml").exists());
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert!(
        sub.contains("A-Box-VLESS") && !sub.contains("A-Box-Hy2"),
        "{sub}"
    );
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("HY2_BASE_PORT=''"), "{env}");
    assert!(env.contains("MODE='VISION'"), "{env}");

    // Same tag in the other core: link + env keys survive.
    let r = legb_fixture("inb-sametag");
    write(
        &r,
        "etc/sing-box/config.json",
        br#"{"inbounds":[{"type":"shadowsocks","tag":"ss-in","listen":"::","listen_port":8443,"method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA=="}]}"#,
        0o600,
    );
    let notes = proto::remove_main_inbound(&r, CoreKind::Xray, "ss-in").unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("still present in another core")),
        "{notes:?}"
    );
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert!(sub.contains("A-Box-SS2022"), "{sub}");
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("SS_PORT=8443"), "{env}");
}

#[test]
fn sni_run_and_probe_sni_honest_failures() {
    let r = root("sni-honest");
    // Candidates that can never pass the all-public screen /
    // shape gate: radar must error, not write an empty record.
    let cand = r.join("cand.txt");
    fs::write(&cand, "localhost\nnot a domain\n").unwrap();
    let (ok, out) = cli(
        &r,
        &[
            "health",
            "sni-run",
            "--mini",
            "--write",
            "--candidates",
            cand.to_str().unwrap(),
            "--no-asn",
        ],
    );
    assert!(!ok, "{out}");
    assert!(!r.join("etc/ddr/A-Box-sni-mini.tsv").exists());
    // Private pinned IP is refused by the public screen.
    let (ok, out) = cli(
        &r,
        &[
            "health",
            "probe-sni",
            "--domain",
            "www.example.com",
            "--ip",
            "127.0.0.1",
            "--no-asn",
        ],
    );
    assert!(!ok && out.contains("no usable stage-1 evidence"), "{out}");
    // Bad numeric ranges are argv errors, not silent defaults.
    let (ok, out) = cli(&r, &["health", "sni-run", "--concurrency", "0"]);
    assert!(!ok && out.contains("--concurrency must be 1..256"), "{out}");
}

/// Real stage-1 + stage-2 probe against a local TLS server
/// (self-signed CA leaf, SAN www.example.com, ALPN h2, TLS1.3).
/// Skips ONLY when openssl is missing; cert/server failures
/// after that fail the test (ds128). The server binds an
/// ephemeral port (port 0): :443 is privileged, so non-root
/// CI/sandbox users cannot bind it (bind failure at spawn),
/// and a fixed port also collides with foreign listeners.
/// The public-IP screen is injected open here only,
/// production always passes valid_public_ip.
#[test]
fn sni_stage1_stage2_local_tls_e2e() {
    // G8/v207: run in a child copy of this test binary so the
    // CURL_CA_BUNDLE set_var below cannot leak into parallel
    // tests' subprocesses in this process.
    if std::env::var_os("ABOX_SNI_E2E_INNER").is_none() {
        let exe = std::env::current_exe().unwrap();
        let out = Command::new(exe)
            .args([
                "sni_stage1_stage2_local_tls_e2e",
                "--exact",
                "--test-threads=1",
            ])
            .env("ABOX_SNI_E2E_INNER", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "inner sni e2e failed:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
        return;
    }
    // Serialize env mutation; restore env on Drop
    // (incl. panic) so parallel tests are not polluted.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct EnvGuard(Option<std::ffi::OsString>);
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.0 {
                Some(v) => std::env::set_var("CURL_CA_BUNDLE", v),
                None => std::env::remove_var("CURL_CA_BUNDLE"),
            }
        }
    }
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    if Command::new("openssl").arg("version").output().is_err() {
        return; // openssl missing: the only cert-stage skip
    }
    let r = root("sni-e2e");
    let run = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(&r)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(out.success(), "openssl {args:?} failed");
    };
    run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=abox-test-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    fs::write(
        r.join("leaf.cnf"),
        "[req]\ndistinguished_name=dn\nreq_extensions=ext\n[dn]\n[ext]\nsubjectAltName=DNS:www.example.com,DNS:example.com\n",
    )
    .unwrap();
    run(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "leaf.key",
        "-out",
        "leaf.csr",
        "-nodes",
        "-subj",
        "/CN=www.example.com",
        "-config",
        "leaf.cnf",
    ]);
    run(&[
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        "-CA",
        "ca.crt",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-out",
        "leaf.crt",
        "-days",
        "1",
        "-extensions",
        "ext",
        "-extfile",
        "leaf.cnf",
    ]);
    // curl CA bundle: test CA + system bundle (parallel tests'
    // real curl calls keep verifying).
    let mut bundle = fs::read(r.join("ca.crt")).unwrap();
    if let Ok(sys) = fs::read("/etc/ssl/certs/ca-certificates.crt") {
        bundle.extend_from_slice(&sys);
    }
    fs::write(r.join("bundle.pem"), &bundle).unwrap();
    // Pin modes independent of umask: hardened_command only
    // forwards CURL_CA_BUNDLE when the bundle and its ancestors
    // are not group/other writable (valid_ca_bundle). A group-
    // writable umask (e.g. 0007) otherwise silently drops the
    // override for non-root users and curl rejects the test CA.
    fs::set_permissions(&r, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(r.join("bundle.pem"), fs::Permissions::from_mode(0o644)).unwrap();
    let _env = EnvGuard(std::env::var_os("CURL_CA_BUNDLE"));
    std::env::set_var("CURL_CA_BUNDLE", r.join("bundle.pem"));

    // Python HTTPS server: binds an ephemeral port (0) first,
    // then atomically publishes ready-<alpn> containing the
    // actual port, so readiness proves OUR child owns the
    // listener (a bare connect could hit a foreign process)
    // and hands the port back. HEAD for curl -I, ALPN from
    // argv for the stage-2 s_client check.
    fs::write(
        r.join("srv.py"),
        concat!(
            "import ssl,http.server,sys,os\n",
            "ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n",
            "ctx.load_cert_chain('leaf.crt','leaf.key')\n",
            "ctx.set_alpn_protocols(sys.argv[1].split(','))\n",
            "ctx.minimum_version=ssl.TLSVersion.TLSv1_3\n",
            "class H(http.server.BaseHTTPRequestHandler):\n",
            " def do_HEAD(self):\n",
            "  self.send_response(200);self.send_header('Content-Length','0');self.end_headers()\n",
            " def log_message(self,*a): pass\n",
            "s=http.server.ThreadingHTTPServer(('127.0.0.1',0),H)\n",
            "s.socket=ctx.wrap_socket(s.socket,server_side=True)\n",
            "ready='ready-'+sys.argv[1].replace(',','_').replace('/','_')\n",
            "open(ready+'.tmp','w').write(str(s.server_address[1]))\n",
            "os.replace(ready+'.tmp',ready)\n",
            "s.serve_forever()\n"
        ),
    )
    .unwrap();
    // Spawn with bounded retries: a child that exits before
    // ready or never publishes its port is retried on a fresh
    // ephemeral port (stderr kept in a log for the panic
    // message instead of being swallowed); only exhausting
    // every attempt fails the test.
    let spawn = |alpn: &str| -> (ChildGuard, u16) {
        let tag = alpn.replace([',', '/'], "_");
        let ready = r.join(format!("ready-{tag}"));
        let log = r.join(format!("srv-{tag}.log"));
        let mut last = String::new();
        for attempt in 1..=3 {
            let _ = fs::remove_file(&ready);
            let stderr = fs::File::create(&log).expect("create TLS server log");
            let mut server = Command::new("python3")
                .args(["srv.py", alpn])
                .current_dir(&r)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(stderr)
                .spawn()
                .expect("spawn python3 TLS server");
            // Up to 10s per attempt for the port file; a
            // partially visible file just retries the read.
            for _ in 0..100 {
                if let Ok(text) = fs::read_to_string(&ready) {
                    if let Ok(port) = text.trim().parse::<u16>() {
                        if port != 0 && server.try_wait().unwrap().is_none() {
                            return (ChildGuard(server), port);
                        }
                    }
                }
                if let Some(status) = server.try_wait().unwrap() {
                    last = format!("attempt {attempt}: exited {status} before ready");
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if last.is_empty() || !last.starts_with(&format!("attempt {attempt}")) {
                last = format!("attempt {attempt}: never became ready in 10s");
                let _ = server.kill();
                let _ = server.wait();
            }
        }
        let stderr = fs::read_to_string(&log).unwrap_or_default();
        panic!("TLS server failed to start ({last}); stderr: {stderr}");
    };
    let (server, port) = spawn("http/1.1");
    let (ip, m) = probe::sni_stage1_probe_at(
        "www.example.com",
        port,
        5,
        true,
        false,
        Some("127.0.0.1".parse().unwrap()),
        &|_| true,
    )
    .expect("stage1 against local TLS server");
    assert_eq!(ip.to_string(), "127.0.0.1");
    assert_eq!(m.http_code, 200, "{m:?}");
    assert!(m.app_s > 0.0);
    drop(server);
    // Fresh ephemeral port for stage 2: no fixed-port rebind,
    // so no wait-for-free / TIME_WAIT race between stages.
    let (_server, port) = spawn("h2,http/1.1");
    let check =
        probe::sni_openssl_check_at("www.example.com", "127.0.0.1".parse().unwrap(), port, 5);
    assert_eq!(check.tls13, Some(true), "{check:?}");
    assert_eq!(check.alpn, "h2", "{check:?}");
    assert_eq!(check.san, Some(true), "{check:?}");
    // Wrong SNI name must not pass SAN.
    let bad =
        probe::sni_openssl_check_at("other.example.net", "127.0.0.1".parse().unwrap(), port, 5);
    assert_eq!(bad.san, Some(false), "{bad:?}");
}
