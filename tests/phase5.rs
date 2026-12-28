//! Phase5A/5B: schema interlock, service hosting, uninstall families,
//! cn-block engine, multi-user, i18n, deploy-stack end-to-end.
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
#[path = "../src/domain.rs"]
mod domain;
#[allow(dead_code)]
#[path = "../src/i18n.rs"]
mod i18n;
#[allow(dead_code)]
#[path = "../src/i18n_data.rs"]
mod i18n_data;
#[allow(dead_code)]
#[path = "../src/i18n_v202.rs"]
mod i18n_v202;
#[allow(dead_code)]
#[path = "../src/inflate.rs"]
mod inflate;
#[allow(dead_code)]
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
#[allow(dead_code)]
#[path = "../src/schema.rs"]
mod schema;
#[allow(dead_code)]
#[path = "../src/service.rs"]
mod service;
#[allow(dead_code)]
#[path = "../src/sni_library.rs"]
mod sni_library;
#[allow(dead_code)]
#[path = "../src/tx.rs"]
mod tx;
#[allow(dead_code)]
#[path = "../src/uninstall.rs"]
mod uninstall;
#[allow(dead_code)]
#[path = "../src/users.rs"]
mod users;

use apply::RecordExecutor;
use schema::Init;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

/// Temp root cleaned on Drop (incl. panic), ds127: the bare
/// PathBuf version leaked a directory per test run.
struct TmpRoot(PathBuf);
impl std::ops::Deref for TmpRoot {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl Drop for TmpRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn root(name: &str) -> TmpRoot {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-phase5-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    TmpRoot(r)
}

fn write(root: &Path, rel: &str, data: &[u8], mode: u32) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
}

fn elf(tag: u8) -> Vec<u8> {
    // Minimal complete 64-bit LE host ELF header + filler
    // (DS107: rollback validates the full header + arch).
    let mut b = vec![tag; 128];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&3u16.to_le_bytes());
    let machine: u16 = match std::env::consts::ARCH {
        "x86_64" => 62,
        "aarch64" => 183,
        "arm" => 40,
        "x86" => 3,
        "riscv64" => 243,
        "s390x" => 22,
        "powerpc64" => 21,
        "loongarch64" => 258,
        _ => 62,
    };
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&64u64.to_le_bytes()); // e_entry
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD (v207)
    b[68..72].copy_from_slice(&5u32.to_le_bytes());
    b[72..80].copy_from_slice(&0u64.to_le_bytes());
    b[80..96].copy_from_slice(&[0u8; 16]); // p_vaddr/p_paddr
    b[96..104].copy_from_slice(&128u64.to_le_bytes());
    b[104..112].copy_from_slice(&128u64.to_le_bytes());
    b
}

#[test]
fn managed_parse_strict_bash_rows() {
    let sha = "a".repeat(64);
    let ok = format!("F\txray\t/usr/local/bin/xray\t{sha}\nD\txray\t/usr/local/etc/xray\t-\n");
    assert_eq!(schema::parse_managed(&ok).unwrap().len(), 2);
    // Legacy Phase4 row, wrong family path, bad hash, dup: all rejected.
    assert!(schema::parse_managed("xray\t/usr/local/bin/xray\t26.11.9\n").is_err());
    assert!(schema::parse_managed(&format!("F\txray\t/etc/passwd\t{sha}\n")).is_err());
    assert!(schema::parse_managed("F\txray\t/usr/local/bin/xray\txyz\n").is_err());
    assert!(schema::parse_managed(&format!("{ok}{ok}")).is_err());
    assert!(schema::parse_managed("D\txray\t/usr/local/etc/xray\tdeadbeef\n").is_err());
    let (rows, legacy) =
        schema::parse_managed_lenient(&format!("{ok}sing-box\t/usr/local/bin/sing-box\t1.14.8\n"))
            .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(legacy.len(), 1);
}

#[test]
fn record_verify_drift_and_uninstall_family() {
    let r = root("own");
    write(&r, "usr/local/bin/xray", &elf(1), 0o755);
    write(&r, "usr/local/etc/xray/config.json", b"{}", 0o600);
    write(&r, "usr/local/share/xray/geoip.dat", b"geo", 0o644);
    service::apply_units(&r, &["xray"], Init::Systemd).unwrap();
    assert!(r.join("etc/systemd/system/xray.service").exists());
    assert!(!r.join("etc/init.d/xray").exists());
    let drift = schema::verify_family(&r, "xray", Init::Systemd).unwrap();
    assert!(drift.is_clean(), "{drift:?}");
    // Drift: edit config, add extra file, delete geo.
    write(
        &r,
        "usr/local/etc/xray/config.json",
        b"{\"edited\":true}",
        0o600,
    );
    write(&r, "usr/local/etc/xray/extra.txt", b"x", 0o644);
    fs::remove_file(r.join("usr/local/share/xray/geoip.dat")).unwrap();
    let drift = schema::verify_family(&r, "xray", Init::Systemd).unwrap();
    assert_eq!(drift.changed, vec!["/usr/local/etc/xray/config.json"]);
    assert_eq!(drift.extra, vec!["/usr/local/etc/xray/extra.txt"]);
    assert_eq!(drift.missing, vec!["/usr/local/share/xray/geoip.dat"]);
    // Uninstall without force keeps drifted config + extra, removes rest.
    let mut exec = RecordExecutor::new();
    let opts = uninstall::UninstallOpts {
        force: false,
        force_family: false,
        keep_state: false,
        preserve: Vec::new(),
    };
    let rep = uninstall::uninstall_family(&r, "xray", Init::Systemd, &opts, &mut exec).unwrap();
    assert!(rep
        .kept_drifted
        .contains(&"/usr/local/etc/xray/config.json".to_string()));
    assert!(!r.join("usr/local/bin/xray").exists());
    assert!(r.join("usr/local/etc/xray/config.json").exists());
    assert!(r.join("usr/local/etc/xray/extra.txt").exists());
    // Force removes drifted recorded file; extra (unrecorded) stays.
    let opts = uninstall::UninstallOpts {
        force: true,
        force_family: false,
        keep_state: false,
        preserve: Vec::new(),
    };
    uninstall::uninstall_family(&r, "xray", Init::Systemd, &opts, &mut exec).unwrap();
    assert!(!r.join("usr/local/etc/xray/config.json").exists());
    assert!(r.join("usr/local/etc/xray/extra.txt").exists());
}

#[test]
fn uninstall_refuses_unrecorded_and_full_keep_state() {
    let r = root("unrec");
    write(&r, "usr/local/bin/hysteria", &elf(2), 0o755);
    let mut exec = RecordExecutor::new();
    let opts = uninstall::UninstallOpts {
        force: false,
        force_family: false,
        keep_state: true,
        preserve: Vec::new(),
    };
    assert!(uninstall::uninstall_family(&r, "hysteria", Init::Systemd, &opts, &mut exec).is_err());
    assert!(r.join("usr/local/bin/hysteria").exists());
    let opts = uninstall::UninstallOpts {
        force: false,
        force_family: true,
        keep_state: true,
        preserve: Vec::new(),
    };
    uninstall::uninstall_family(&r, "hysteria", Init::Systemd, &opts, &mut exec).unwrap();
    assert!(!r.join("usr/local/bin/hysteria").exists());
    // Full with keep_state preserves etc/ddr.
    write(&r, "etc/ddr/.env", b"CORE='xray'\n", 0o600);
    let rep = uninstall::uninstall_full(&r, Init::Systemd, &opts, &mut exec).unwrap();
    assert!(r.join("etc/ddr/.env").exists());
    assert!(rep.notes.iter().any(|n| n.contains("keep-state")));
    let opts = uninstall::UninstallOpts {
        force: true,
        force_family: true,
        keep_state: false,
        preserve: Vec::new(),
    };
    uninstall::uninstall_full(&r, Init::Systemd, &opts, &mut exec).unwrap();
    assert!(!r.join("etc/ddr").exists());
}

#[test]
fn openrc_units_and_core_rollback() {
    let r = root("openrc");
    write(&r, "usr/local/bin/sing-box", &elf(3), 0o755);
    service::apply_units(&r, &["sing-box"], Init::OpenRc).unwrap();
    let script = fs::read_to_string(r.join("etc/init.d/sing-box")).unwrap();
    assert!(script.contains("command_user=\"abox-singbox:abox-singbox\""));
    assert!(script.contains("capabilities=\"^cap_net_bind_service\""));
    assert!(r.join("etc/conf.d/sing-box").exists());
    assert!(!r.join("etc/systemd/system/sing-box.service").exists());
    // Rollback: retain old gen, install new, roll back, roll forward again.
    let old_sha = tx::sha256_hex(&elf(3));
    write(
        &r,
        &format!("etc/ddr/core-history/sing-box/{}/binary", &old_sha[..16]),
        &elf(3),
        0o755,
    );
    write(&r, "usr/local/bin/sing-box", &elf(9), 0o755);
    schema::record_family(&r, "sing-box", Init::OpenRc).unwrap();
    let notes = service::rollback_core(&r, "sing-box", Some(&old_sha[..16]), Init::OpenRc).unwrap();
    assert_eq!(fs::read(r.join("usr/local/bin/sing-box")).unwrap(), elf(3));
    assert!(notes.iter().any(|n| n.contains("rolled back")));
    // Current (elf9) was retained, so rollback is reversible.
    let gens = service::history_generations(&r, "sing-box");
    assert_eq!(gens.len(), 2);
    assert!(schema::verify_family(&r, "sing-box", Init::OpenRc)
        .unwrap()
        .is_clean());
    // Roll forward again to the retained elf9 generation and
    // verify both retained contents (ds127).
    let new_sha = tx::sha256_hex(&elf(9));
    for (sha16, want) in [(&old_sha[..16], elf(3)), (&new_sha[..16], elf(9))] {
        assert_eq!(
            fs::read(r.join(format!("etc/ddr/core-history/sing-box/{sha16}/binary"))).unwrap(),
            want
        );
    }
    service::rollback_core(&r, "sing-box", Some(&new_sha[..16]), Init::OpenRc).unwrap();
    assert_eq!(fs::read(r.join("usr/local/bin/sing-box")).unwrap(), elf(9));
    assert!(schema::verify_family(&r, "sing-box", Init::OpenRc)
        .unwrap()
        .is_clean());
}

#[test]
fn policy_merge_bash_shape() {
    let r = root("policy");
    let policy = schema::merge_policy(
        &r,
        &json!({"cn_block": true, "custom": 7, "rules": []}),
        12345,
    )
    .unwrap();
    assert_eq!(policy["version"], json!(1));
    assert_eq!(policy["source"], json!("Loyalsoldier/v2ray-rules-dat"));
    assert_eq!(policy["updated_at"], json!(12345));
    assert_eq!(policy["custom"], json!(7));
    assert!(policy.get("rules").is_none());
    assert_eq!(policy["whitelist"].as_array().unwrap().len(), 220);
    assert!(schema::policy_enabled(&policy));
    // Second merge preserves custom + cn_block.
    let policy = schema::merge_policy(&r, &json!({"whitelist_tier": "essential"}), 12346).unwrap();
    assert_eq!(policy["custom"], json!(7));
    assert!(schema::policy_enabled(&policy));
    assert_eq!(cnblock::effective_whitelist(&policy).len(), 60);
    let off = schema::merged_policy(policy.clone(), &json!({"whitelist_tier": "off"}), 1);
    assert!(cnblock::effective_whitelist(&off).is_empty());
    let packs = schema::merged_policy(
        policy,
        &json!({"whitelist_tier": "full", "optional_packs": ["lenovo"]}),
        1,
    );
    assert_eq!(cnblock::effective_whitelist(&packs).len(), 220 + 7);
}

#[test]
fn cnblock_inject_strip_idempotent() {
    let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"essential"});
    let mut cfg = json!({
        "inbounds": [], "outbounds": [{"tag":"direct","protocol":"freedom"}],
        "routing": {"domainStrategy":"AsIs","rules":[
            {"type":"field","protocol":["bittorrent"],"outboundTag":"block"},
            {"type":"field","domain":["geosite:google"],"outboundTag":"direct"}
        ]}
    });
    let original = cfg.clone();
    let original_rules = cfg["routing"]["rules"].clone();
    cnblock::inject_xray(&mut cfg, true, &policy).unwrap();
    let once = cfg.clone();
    cnblock::inject_xray(&mut cfg, true, &policy).unwrap();
    assert_eq!(cfg, once, "inject idempotent");
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    // stub-dns, private, bittorrent, whitelist, geosite:cn,
    // geoip:cn, google
    assert_eq!(rules.len(), 7);
    assert_eq!(rules[0], cnblock::xray_local_dns_rule());
    // 60 exact full: + 29 shared suffix domain: exemptions.
    assert_eq!(rules[3]["domain"].as_array().unwrap().len(), 60 + 29);
    assert!(rules[3]["domain"][0].as_str().unwrap().starts_with("full:"));
    assert_eq!(
        rules[3]["domain"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d.as_str().unwrap().starts_with("domain:"))
            .count(),
        29
    );
    assert_eq!(cfg["routing"]["domainStrategy"], json!("IPOnDemand"));
    cnblock::inject_xray(&mut cfg, false, &policy).unwrap();
    // v211 private depth: cn-off strip leaves the base private
    // reject head + IPOnDemand; foreign rules restored after it.
    let stripped = cfg["routing"]["rules"].as_array().unwrap();
    assert_eq!(stripped.len(), 4, "stub+private head + original");
    assert_eq!(stripped[2..], *original_rules.as_array().unwrap());
    assert_eq!(cfg["routing"]["domainStrategy"], json!("IPOnDemand"));
    let _ = &original;

    let mut sb = json!({"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"rules":[{"action":"sniff","network":["tcp"]}]}});
    cnblock::inject_singbox(&mut sb, true, &policy, "/etc/ddr/cn-block").unwrap();
    let once = sb.clone();
    cnblock::inject_singbox(&mut sb, true, &policy, "/etc/ddr/cn-block").unwrap();
    assert_eq!(sb, once);
    assert_eq!(sb["route"]["rule_set"][0]["tag"], json!("abox-cn"));
    cnblock::inject_singbox(&mut sb, false, &policy, "/etc/ddr/cn-block").unwrap();
    // stub+private head + tcp/quic sniff + resolve survive cn-off.
    assert_eq!(sb["route"]["rules"].as_array().unwrap().len(), 5);
    assert!(sb["route"].get("rule_set").is_none());

    let yaml = "listen: :443\nauth:\n  type: password\n  password: 'x'\n";
    let injected = cnblock::inject_hy2_yaml(yaml, true, &policy).unwrap();
    assert!(injected.contains("reject(geosite:cn)"));
    assert_eq!(
        cnblock::inject_hy2_yaml(&injected, true, &policy).unwrap(),
        injected
    );
    // H-04: strip leaves the base loopback ACL (never bare),
    // with the cn reject gone.
    let stripped = cnblock::inject_hy2_yaml(&injected, false, &policy).unwrap();
    assert!(stripped.starts_with(yaml), "{stripped}");
    assert!(stripped.contains("reject(127.0.0.0/8)"), "{stripped}");
    assert!(!stripped.contains("geosite:cn"), "{stripped}");
    // Unmanaged acl refused.
    assert!(cnblock::inject_hy2_yaml("acl:\n  inline: []\n", true, &policy).is_err());
}

// Minimal protobuf builders for .dat fixtures.
fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
    out
}
fn field_bytes(no: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = varint((no << 3) | 2);
    out.extend(varint(payload.len() as u64));
    out.extend(payload);
    out
}
fn field_varint(no: u64, v: u64) -> Vec<u8> {
    let mut out = varint(no << 3);
    out.extend(varint(v));
    out
}

#[test]
fn dat_parse_and_derive_artifacts() {
    let r = root("derive");
    // geosite CN: suffix example.cn, full full.example.cn, keyword kw
    let mut entry = field_bytes(1, b"CN");
    for (ty, val) in [(2u64, "example.cn"), (3, "full.example.cn"), (0, "kw")] {
        let mut d = field_varint(1, ty);
        d.extend(field_bytes(2, val.as_bytes()));
        entry.extend(field_bytes(2, &d));
    }
    let geosite = field_bytes(1, &entry);
    // geoip CN 203.0.113.0/24, HK 198.51.100.0/24
    let mut geoip = Vec::new();
    for (code, ip) in [("CN", [203u8, 0, 113, 0]), ("HK", [198, 51, 100, 0])] {
        let mut e = field_bytes(1, code.as_bytes());
        let mut cidr = field_bytes(1, &ip);
        cidr.extend(field_varint(2, 24));
        e.extend(field_bytes(2, &cidr));
        geoip.extend(field_bytes(1, &e));
    }
    write(&r, "usr/local/share/xray/geosite.dat", &geosite, 0o644);
    write(&r, "usr/local/share/xray/geoip.dat", &geoip, 0o644);
    let notes = cnblock::derive_artifacts(&r, "usr/local/share/xray").unwrap();
    assert!(notes.iter().any(|n| n.contains("suffix=1")), "{notes:?}");
    let sb: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(r.join("etc/ddr/cn-block/abox-cn.json")).unwrap())
            .unwrap();
    assert_eq!(sb["rules"][0]["domain_suffix"], json!(["example.cn"]));
    assert_eq!(sb["rules"][0]["ip_cidr"], json!(["203.0.113.0/24"]));
    let acl = fs::read_to_string(r.join("etc/ddr/cn-block/ss-cn.acl")).unwrap();
    assert!(acl.contains("[outbound_block_list]"));
    assert!(acl.contains("203.0.113.0/24"));
    assert!(acl.contains("||example.cn"));
    assert!(acl.contains("|full.example.cn"));
    let acl_hk = fs::read_to_string(r.join("etc/ddr/cn-block/ss-cn-hktwmo.acl")).unwrap();
    assert!(acl_hk.contains("198.51.100.0/24"));
    assert!(acl_hk.contains("||hk"));
}

#[test]
fn users_crud_sync_links() {
    let r = root("users");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        br#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[]}}]}"#,
        0o600,
    );
    let alice =
        users::add_user(&r, "xray", "vless-in", "vless", "alice", None, Some(100.0)).unwrap();
    assert_eq!(alice["email"], json!("vless-in/alice"));
    users::add_user(&r, "xray", "vless-in", "vless", "bob", None, None).unwrap();
    assert!(users::add_user(&r, "xray", "vless-in", "vless", "alice", None, None).is_err());
    assert!(users::add_user(&r, "xray", "vless-in", "vless", "bad name!", None, None).is_err());
    users::sync_users(&r, "xray", "vless-in").unwrap();
    let cfg: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        cfg["inbounds"][0]["settings"]["clients"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // Disable bob: excluded from live + links, kept in registry.
    users::set_user_disabled(&r, "xray", "vless-in", "bob", true).unwrap();
    users::sync_users(&r, "xray", "vless-in").unwrap();
    let cfg: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
    )
    .unwrap();
    let clients = cfg["inbounds"][0]["settings"]["clients"]
        .as_array()
        .unwrap();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0]["email"], json!("vless-in/alice"));
    let links = users::user_links(
        &r,
        "xray",
        "vless-in",
        "203.0.113.7",
        443,
        "www.microsoft.com",
        "PBK",
        "abcd",
    )
    .unwrap();
    assert_eq!(links.len(), 1);
    assert!(links[0].starts_with("vless://"));
    assert!(links[0].contains("#A-Box-alice"));
    assert!(users::remove_user(&r, "xray", "vless-in", "alice").unwrap());
    assert_eq!(users::list_registries(&r).unwrap().len(), 1);
    // Filename encoding round-trip identity guard.
    assert_eq!(users::encode_component("a/b%c"), "a%2Fb%25c");
}

#[test]
fn i18n_full_table() {
    for lang in i18n::LANGS {
        assert_eq!(i18n::key_count(lang), 2193, "{lang}");
    }
    assert_eq!(
        i18n::tr("en", "setup_swap_2g_title"),
        "One-click swap setup"
    );
    assert_eq!(i18n::tr("zh", "setup_swap_2g_title"), "一键配置 Swap");
    assert_eq!(i18n::tr("xx", "setup_swap_2g_title"), "一键配置 Swap");
    assert_eq!(i18n::tr("en", "no_such_key_xyz"), "no_such_key_xyz");
    assert!(i18n::trf("en", "pi_bad_domain", &["bad..domain"]).contains("bad..domain"));
    let r = root("lang");
    assert_eq!(i18n::load_lang(&r), "zh");
    i18n::save_lang(&r, "ja").unwrap();
    assert_eq!(i18n::load_lang(&r), "ja");
    assert!(i18n::save_lang(&r, "xx").is_err());
}

#[test]
fn deploy_stack_cli_end_to_end() {
    let r = root("stack");
    // --cn-block with Hy2 needs the geo pair (N-04 fail-closed);
    // the menu flow runs geo-update before deploy-stack.
    fs::create_dir_all(r.join("usr/local/share/xray")).unwrap();
    fs::write(r.join("usr/local/share/xray/geoip.dat"), b"geoip").unwrap();
    fs::write(r.join("usr/local/share/xray/geosite.dat"), b"geosite").unwrap();
    let bin = env!("CARGO_BIN_EXE_abox-rs");
    let out = Command::new(bin)
        .args([
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.7",
            "--cn-block",
            "--root",
            r.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(r.join("usr/local/etc/xray/config.json").exists());
    assert!(r.join("etc/hysteria/config.yaml").exists());
    assert!(r.join("etc/systemd/system/xray.service").exists());
    assert!(r.join("etc/ddr/subscribe/uri-list.txt").exists());
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("CORE='xray'"), "{env}");
    let policy: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(r.join("etc/ddr/.cn-block-policy.json")).unwrap())
            .unwrap();
    assert_eq!(policy["cn_block"], json!(true));
    assert_eq!(policy["whitelist"].as_array().unwrap().len(), 220);
    let cfg: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
    )
    .unwrap();
    let rules = cfg["routing"]["rules"].to_string();
    assert!(rules.contains("geosite:cn"), "{rules}");
    // Ownership manifest strict-parses and verify is clean via CLI.
    let tsv = fs::read_to_string(r.join("etc/ddr/.managed-core-files.tsv")).unwrap();
    schema::parse_managed(&tsv).unwrap();
    let out = Command::new(bin)
        .args([
            "ownership",
            "verify",
            "--family",
            "xray",
            "--root",
            r.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // users + cn-block + uninstall via CLI.
    let out = Command::new(bin)
        .args([
            "users",
            "add",
            "--core",
            "xray",
            "--tag",
            "vless-in",
            "--name",
            "carol",
            "--root",
            r.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = Command::new(bin)
        .args(["cn-block", "off", "--root", r.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let cfg: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
    )
    .unwrap();
    assert!(!cfg["routing"]["rules"].to_string().contains("geosite:cn"));
    let out = Command::new(bin)
        .args([
            "uninstall",
            "--family",
            "hysteria",
            "--root",
            r.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    // cn-block sync refreshes recorded ownership, so uninstall is
    // a clean rc0 removal (not drift-kept rc4).
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!r.join("etc/hysteria/config.yaml").exists());
    let out = Command::new(bin)
        .args([
            "tr",
            "--key",
            "setup_swap_2g_title",
            "--lang",
            "en",
            "--root",
            r.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("One-click swap setup"));
}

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
#[path = "../src/singbox_geo.rs"]
mod singbox_geo;
#[allow(dead_code)]
#[path = "../src/toolbox.rs"]
mod toolbox;

#[test]
fn toolbox_geo_subscription_shortcut_ssh() {
    let r = root("toolbox");
    // geo pair install + empty refusal
    let mut entry = field_bytes(1, b"CN");
    let mut d = field_varint(1, 2);
    d.extend(field_bytes(2, b"example.cn"));
    entry.extend(field_bytes(2, &d));
    let geosite = field_bytes(1, &entry);
    let mut e = field_bytes(1, b"CN");
    let mut cidr = field_bytes(1, &[203u8, 0, 113, 0]);
    cidr.extend(field_varint(2, 24));
    e.extend(field_bytes(2, &cidr));
    let geoip = field_bytes(1, &e);
    toolbox::install_geo_pair(&r, &geosite, &geoip).unwrap();
    assert!(r.join("usr/local/share/xray/geoip.dat").exists());
    assert!(toolbox::install_geo_pair(&r, b"junk", b"junk").is_err());
    // shortcut + ssh guard
    toolbox::install_shortcut(&r, "/usr/local/bin/abox-rs").unwrap();
    assert!(fs::read_to_string(r.join("usr/local/bin/A-Box"))
        .unwrap()
        .contains("exec /usr/local/bin/abox-rs"));
    assert!(toolbox::ssh_key_only(&r, false).is_err());
    // Garbage key line: the lockout guard now reuses
    // bootstrap_guard::ssh_valid_key_users, so a non-empty but
    // invalid authorized_keys no longer waves key-only through.
    write(
        &r,
        "root/.ssh/authorized_keys",
        b"ssh-ed25519 AAAA test\n",
        0o600,
    );
    assert!(toolbox::ssh_key_only(&r, false).is_err());
    // Structurally valid ed25519 key (32-byte blob field).
    write(
        &r,
        "root/.ssh/authorized_keys",
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f test\n",
        0o600,
    );
    // StrictModes: .ssh and home must not be group/other-writable
    // (workspace TMPDIR umask can create 0770 dirs).
    fs::set_permissions(r.join("root"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(r.join("root/.ssh"), fs::Permissions::from_mode(0o700)).unwrap();
    toolbox::ssh_key_only(&r, false).unwrap();
    assert!(r
        .join("etc/ssh/sshd_config.d/60-abox-key-only.conf")
        .exists());
    toolbox::ssh_key_only_remove(&r).unwrap();
    // subscription rebuild needs env+secrets
    write(
        &r,
        "etc/ddr/.env",
        b"CORE='xray'\nMODE='SS'\nSS_PORT='8443'\nUUID='11111111-2222-4333-8444-555555555555'\nSS_PASS='AAAAAAAAAAAAAAAAAAAAAA=='\n",
        0o600,
    );
    let notes = toolbox::rebuild_subscription(&r, "203.0.113.7").unwrap();
    assert!(notes[0].contains("1 link"), "{notes:?}");
    assert!(fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt"))
        .unwrap()
        .starts_with("ss://"));
}
