//! Leg3: subscription coverage (all protocols + multi-user links
//! survive deploy/rebuild/addon ops) and ACME closed loop
//! (DNS-01/HTTP-01 config, renewal decision, status parsing).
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
#[path = "../src/dns.rs"]
mod dns;
#[allow(dead_code)]
#[path = "../src/domain.rs"]
mod domain;
#[path = "../src/ed25519.rs"]
mod ed25519;
#[path = "../src/envfile.rs"]
mod envfile;
#[path = "../src/health.rs"]
mod health;
#[path = "../src/i18n.rs"]
mod i18n;
#[path = "../src/i18n_data.rs"]
mod i18n_data;
#[allow(dead_code)]
#[path = "../src/i18n_v202.rs"]
mod i18n_v202;
#[allow(dead_code)]
#[path = "../src/inflate.rs"]
mod inflate;
#[path = "../src/jsonc.rs"]
mod jsonc;
#[path = "../src/menu.rs"]
mod menu;
#[allow(dead_code)]
#[path = "../src/ops.rs"]
mod ops;
#[allow(dead_code)]
#[path = "../src/probe.rs"]
mod probe;
#[path = "../src/proto.rs"]
mod proto;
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
#[path = "../src/toolbox.rs"]
mod toolbox;
#[path = "../src/tx.rs"]
mod tx;
#[path = "../src/uninstall.rs"]
mod uninstall;
#[path = "../src/users.rs"]
mod users;
#[path = "../src/wallos_acme.rs"]
mod wallos_acme;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-leg3-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(&r).unwrap();
    r
}

fn spec() -> core::DeploySpec {
    core::DeploySpec {
        server: "203.0.113.7".into(),
        ..Default::default()
    }
}

fn secrets() -> core::Secrets {
    let mut s = core::Secrets::default();
    s.fill_missing().unwrap();
    s.reality_private_key = "A".repeat(43);
    s.reality_public_key = "B".repeat(43);
    s
}

fn sub_text(r: &Path) -> String {
    fs::read_to_string(r.join(core::subscription::TXT_REL)).unwrap_or_default()
}

fn assert_b64_matches(r: &Path) {
    let txt = sub_text(r);
    let b64 = fs::read_to_string(r.join(core::subscription::B64_REL)).unwrap();
    assert_eq!(
        core::base64_decode(b64.trim()).unwrap(),
        txt.as_bytes(),
        "subscription.base64 must decode to uri-list.txt"
    );
}

#[test]
fn merge_replaces_only_owned_identity() {
    let existing = "trojan://x@h:1#Trojan-Reality\ntrojan://y@h:1#A-Box-alice\ntuic://z@h:2#TUIC\n";
    let out = core::subscription::merge(
        existing,
        &[("trojan", "Trojan-Reality")],
        &["trojan://new@h:9#Trojan-Reality".to_string()],
    );
    assert!(out.contains("#A-Box-alice"), "{out}");
    assert!(out.contains("#TUIC"), "{out}");
    assert!(out.contains("trojan://new@h:9"), "{out}");
    assert!(!out.contains("trojan://x@h"), "{out}");
}

#[test]
fn redeploy_preserves_addon_and_user_links_and_inbounds() {
    let r = root("redeploy");
    let mut sec = secrets();
    core::apply_configs(&r, &spec(), &mut sec).unwrap();
    // Add-on trojan + registry user alice.
    let tspec = proto::TrojanSpec {
        core: core::CoreKind::Xray,
        port: 8444,
        password: "trojanpw".into(),
        sni: "www.microsoft.com".into(),
        reality_private_key: "A".repeat(43),
        reality_public_key: "B".repeat(43),
        short_id: "0123abcd".into(),
        listen: "::".into(),
        server: "203.0.113.7".into(),
    };
    proto::apply_trojan(&r, &tspec).unwrap();
    users::add_user(&r, "xray", "vless-in", "vless", "alice", None, None).unwrap();
    users::sync_users(&r, "xray", "vless-in").unwrap();
    toolbox::rebuild_subscription(&r, "203.0.113.7").unwrap();
    let before = sub_text(&r);
    for frag in [
        "#A-Box-VLESS",
        "#A-Box-SS2022",
        "#A-Box-Hy2",
        "#Trojan-Reality",
        "#A-Box-alice",
    ] {
        assert!(before.contains(frag), "missing {frag} in {before}");
    }
    assert_b64_matches(&r);
    // Redeploy main stack: nothing above may be lost.
    core::apply_configs(&r, &spec(), &mut sec).unwrap();
    let after = sub_text(&r);
    for frag in [
        "#A-Box-VLESS",
        "#A-Box-SS2022",
        "#A-Box-Hy2",
        "#Trojan-Reality",
        "#A-Box-alice",
    ] {
        assert!(after.contains(frag), "redeploy lost {frag}: {after}");
    }
    assert_b64_matches(&r);
    // Trojan inbound + alice client survive in the live config,
    // next to the main client.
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
    assert!(tags.contains(&"trojan-landing"), "{tags:?}");
    let vless = cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "vless-in")
        .unwrap();
    let clients = vless["settings"]["clients"].as_array().unwrap();
    assert_eq!(clients.len(), 2, "main + alice: {clients:?}");
    // Disable alice -> rebuild strips her link, keeps the rest.
    users::set_user_disabled(&r, "xray", "vless-in", "alice", true).unwrap();
    users::sync_users(&r, "xray", "vless-in").unwrap();
    toolbox::rebuild_subscription(&r, "203.0.113.7").unwrap();
    let after = sub_text(&r);
    assert!(!after.contains("#A-Box-alice"), "{after}");
    assert!(after.contains("#Trojan-Reality"), "{after}");
    assert_b64_matches(&r);
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn user_links_all_protocols() {
    let r = root("userlinks");
    // v207: TUIC user links fail closed without a cert pin, so
    // the fixture carries a live tuic inbound + real cert.
    fs::create_dir_all(r.join("etc/sing-box")).unwrap();
    cert::generate_self_signed_cert_atomically(
        &r.join("etc/sing-box/tuic.key"),
        &r.join("etc/sing-box/tuic.crt"),
        "www.microsoft.com",
        "",
    )
    .unwrap();
    fs::write(
        r.join("etc/sing-box/config.json"),
        r#"{"inbounds":[{"type":"tuic","tag":"tuic-in","listen_port":8443,"congestion_control":"bbr","tls":{"certificate_path":"/etc/sing-box/tuic.crt"}}]}"#,
    )
    .unwrap();
    for (core_name, tag, protocol) in [
        ("xray", "trojan-landing", "trojan"),
        ("sing-box", "tuic-in", "tuic"),
        ("sing-box", "anytls-in", "anytls"),
        ("sing-box", "socks-in", "socks"),
        ("sing-box", "snell-in", "snell"),
    ] {
        users::add_user(&r, core_name, tag, protocol, "main", Some("pw123456"), None).unwrap();
        let links = users::user_links(
            &r,
            core_name,
            tag,
            "203.0.113.7",
            8443,
            "www.microsoft.com",
            &"B".repeat(43),
            "0123abcd",
        )
        .unwrap();
        assert_eq!(links.len(), 1, "{protocol}: {links:?}");
        assert!(links[0].contains("#A-Box-main"), "{protocol}: {}", links[0]);
    }
    // Unknown protocol is an error, not an empty set.
    users::add_user(
        &r,
        "xray",
        "mystery-in",
        "mystery",
        "main",
        Some("pw"),
        None,
    )
    .unwrap();
    assert!(
        users::user_links(&r, "xray", "mystery-in", "203.0.113.7", 443, "s", "p", "i").is_err()
    );
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn acme_dns_and_http_yaml_and_link() {
    let sec = secrets();
    for (ty, provider, token, needle) in [
        ("dns", "cloudflare", "tok123", "type: dns"),
        ("http", "", "", "altPort: 80"),
        ("", "", "", "altPort: 80"), // native default = http
    ] {
        let mut sp = spec();
        sp.core = core::CoreKind::Hysteria;
        sp.mode = "HY2".into();
        sp.hy2_domain = "hy2.example.com".into();
        sp.acme_type = ty.into();
        sp.acme_provider = provider.into();
        sp.acme_token = token.into();
        assert!(sp.acme_active());
        let yaml = core::hysteria_yaml(&sp, &sec).unwrap();
        assert!(yaml.contains("acme:"), "{yaml}");
        assert!(yaml.contains(needle), "{yaml}");
        assert!(!yaml.contains("tls:"), "tls+acme both present: {yaml}");
        let links = core::subscription_links(&sp, &sec).unwrap();
        assert_eq!(links.len(), 1);
        assert!(
            links[0].contains("@hy2.example.com:443") && links[0].contains("insecure=0"),
            "{}",
            links[0]
        );
        assert!(!links[0].contains("pinSHA256"), "{}", links[0]);
    }
    // DNS-01 without token / wrong provider refused.
    let mut sp = spec();
    sp.hy2_domain = "hy2.example.com".into();
    sp.acme_type = "dns".into();
    sp.acme_provider = "cloudflare".into();
    assert!(sp.validate().is_err());
    sp.acme_token = "tok".into();
    sp.acme_provider = "route53".into();
    assert!(sp.validate().is_err());
    // Sing-box: domain alone stays self-signed (Bash), explicit
    // acme_type switches to tls.acme.
    let mut sp = spec();
    sp.core = core::CoreKind::SingBox;
    sp.hy2_domain = "hy2.example.com".into();
    assert!(!sp.acme_active());
    sp.acme_type = "http".into();
    assert!(sp.acme_active());
    let cfg = core::singbox_config(&sp, &sec).unwrap();
    let hy2 = cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["type"] == "hysteria2")
        .unwrap();
    assert_eq!(hy2["tls"]["acme"]["domain"][0], "hy2.example.com");
    assert!(hy2["tls"].get("certificate_path").is_none());
}

#[test]
fn acme_status_parse_and_renew_decision() {
    let cfg = "listen: :443\nauth:\n  type: password\n  password: 'x'\nacme:\n  dir: /etc/hysteria/acme\n  domains:\n    - \"hy2.example.com\"\n  email: \"admin@hy2.example.com\"\n  type: http\n  http:\n    altPort: 80\n";
    let f = wallos_acme::parse_hy2_acme_config(cfg);
    assert_eq!(f.domain, "hy2.example.com");
    assert_eq!(f.challenge, "http");
    assert!(f.alt_port_80);
    assert!(!f.has_tls_block);
    use wallos_acme::{renew_action, CertStatus, RenewAction};
    assert_eq!(
        renew_action(false, CertStatus::Unknown),
        RenewAction::NotConfigured
    );
    assert_eq!(renew_action(true, CertStatus::Valid), RenewAction::None);
    assert_eq!(
        renew_action(true, CertStatus::RenewalDue),
        RenewAction::RestartAndVerify
    );
    assert_eq!(
        renew_action(true, CertStatus::Expired),
        RenewAction::RestartAndVerify
    );
    let units = wallos_acme::acme_renew_timer_units("/usr/local/bin/abox-rs");
    assert_eq!(units.len(), 2);
    assert!(units[1].1.contains("OnCalendar=daily"));
}
