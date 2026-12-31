//! Phase4 leg2 tests: core asset table, download/install gates,
//! four-core config generation, subscription links. core.rs is not
//! wired into main.rs yet, so include the modules directly (same
//! crate::tx / crate::apply paths the binary will use).

#[allow(dead_code)]
#[path = "../src/apply.rs"]
mod apply;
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
#[path = "../src/ed25519.rs"]
mod ed25519;
#[allow(dead_code)]
#[path = "../src/envfile.rs"]
mod envfile;
#[allow(dead_code)]
#[path = "../src/inflate.rs"]
mod inflate;
#[allow(dead_code)]
#[path = "../src/jsonc.rs"]
mod jsonc;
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
#[path = "../src/tx.rs"]
mod tx;

use core::{Arch, CoreKind, DeploySpec, Secrets};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn tempdir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-core-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn elf(payload: &str) -> Vec<u8> {
    let mut b = b"\x7fELF".to_vec();
    b.extend_from_slice(payload.as_bytes());
    b.resize(256, 0);
    b
}

/// Build a zip/tar.gz/tar.xz fixture with python3 stdlib.
/// entries: (member name, bytes).
fn make_archive(dir: &Path, kind: &str, entries: &[(&str, &[u8])]) -> PathBuf {
    let payload_dir = dir.join("payloads");
    fs::create_dir_all(&payload_dir).unwrap();
    let mut args: Vec<String> = Vec::new();
    for (i, (name, bytes)) in entries.iter().enumerate() {
        let p = payload_dir.join(i.to_string());
        fs::write(&p, bytes).unwrap();
        args.push(format!("{name}={}", p.display()));
    }
    let out = dir.join(format!("fixture.{kind}"));
    let script = r#"
import sys, zipfile, tarfile
kind, out = sys.argv[1], sys.argv[2]
items = []
for a in sys.argv[3:]:
    name, path = a.split("=", 1)
    items.append((name, open(path, "rb").read()))
if kind == "zip":
    with zipfile.ZipFile(out, "w") as z:
        for name, data in items:
            z.writestr(name, data)
else:
    mode = {"tar.gz": "w:gz", "tar.xz": "w:xz"}[kind]
    import io
    with tarfile.open(out, mode) as t:
        for name, data in items:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            t.addfile(info, io.BytesIO(data))
"#;
    let st = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(kind)
        .arg(&out)
        .args(&args)
        .status()
        .unwrap();
    assert!(st.success(), "fixture build failed");
    out
}

fn spec_all() -> DeploySpec {
    DeploySpec {
        core: CoreKind::Xray,
        mode: "ALL".into(),
        vless_port: 443,
        xhttp_port: 2053,
        ss_port: 8443,
        hy2_port: 8444,
        sni: "www.microsoft.com".into(),
        hy2_domain: "hy2.example.com".into(),
        cn_block: true,
        server: "203.0.113.7".into(),
        listen: "::".into(),
        ..Default::default()
    }
}

fn secrets() -> Secrets {
    Secrets {
        uuid: "11111111-2222-4333-8444-555555555555".into(),
        // base64 of 32 zero bytes -> aes-256 SS2022 PSK
        password: core::base64_encode(&[0u8; 32]),
        hy2_password: "hy2password123456789".into(),
        hy2_obfs: "obfspassword1234".into(),
        reality_private_key: "a".repeat(43),
        reality_public_key: "b".repeat(43),
        reality_short_id: "0123abcd".into(),
    }
}

#[test]
fn asset_urls_all_cores_and_arches() {
    let x = core::asset_spec(CoreKind::Xray, "v26.11.9", Arch::X86_64).unwrap();
    assert_eq!(x.asset_name, "Xray-linux-64.zip");
    assert_eq!(
        x.url,
        "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
    );
    assert_eq!(x.member.as_deref(), Some("xray"));
    let x = core::asset_spec(CoreKind::Xray, "26.11.9", Arch::Aarch64).unwrap();
    assert_eq!(x.asset_name, "Xray-linux-arm64-v8a.zip");

    let s = core::asset_spec(CoreKind::SingBox, "1.12.0", Arch::X86_64).unwrap();
    assert_eq!(s.asset_name, "sing-box-1.12.0-linux-amd64-glibc.tar.gz");
    assert_eq!(
        s.member.as_deref(),
        Some("sing-box-1.12.0-linux-amd64-glibc/sing-box")
    );
    assert!(s
        .url
        .contains("SagerNet/sing-box/releases/download/v1.12.0/"));
    let s = core::asset_spec(CoreKind::SingBox, "v1.12.0", Arch::Aarch64).unwrap();
    assert_eq!(s.asset_name, "sing-box-1.12.0-linux-arm64-glibc.tar.gz");

    let h = core::asset_spec(CoreKind::Hysteria, "app/v2.9.2", Arch::X86_64).unwrap();
    assert_eq!(h.tag, "app/v2.9.2");
    assert_eq!(h.asset_name, "hysteria-linux-amd64");
    assert_eq!(
        h.url,
        "https://github.com/apernet/hysteria/releases/download/app%2Fv2.9.2/hysteria-linux-amd64"
    );
    assert_eq!(h.member, None);
    let h = core::asset_spec(CoreKind::Hysteria, "2.9.2", Arch::Aarch64).unwrap();
    assert_eq!(h.asset_name, "hysteria-linux-arm64");

    let ss = core::asset_spec(CoreKind::Shadowsocks, "1.23.0", Arch::X86_64).unwrap();
    assert_eq!(
        ss.asset_name,
        "shadowsocks-v1.23.0.x86_64-unknown-linux-gnu.tar.xz"
    );
    assert_eq!(ss.member.as_deref(), Some("ssserver"));
    assert!(ss
        .url
        .contains("shadowsocks/shadowsocks-rust/releases/download/v1.23.0/"));
    let ss = core::asset_spec(CoreKind::Shadowsocks, "v1.23.0", Arch::Aarch64).unwrap();
    assert_eq!(
        ss.asset_name,
        "shadowsocks-v1.23.0.aarch64-unknown-linux-gnu.tar.xz"
    );
}

#[test]
fn version_injection_rejected() {
    for bad in [
        "../1.2.3",
        "1.2.3;rm -rf /",
        "1.2.3$(id)",
        "v1.2",
        "1.2.3.4",
        "1.2.3-alpha",
        "1.2.3/xray",
        "app/v1.2.3", // app/ prefix is hysteria-only
        "",
        "v",
        "1..3",
        "123456.1.1",
        "1.2.3 ",
        " 1.2.3\n",
        "https://evil.example/1.2.3",
    ] {
        assert!(
            core::asset_spec(CoreKind::Xray, bad, Arch::X86_64).is_err(),
            "version {bad:?} must be rejected"
        );
    }
    assert!(core::asset_spec(CoreKind::Hysteria, "app/v2.9.2", Arch::X86_64).is_ok());
    assert!(Arch::parse("riscv64").is_err());
    assert!(CoreKind::parse("clash").is_err());
}

struct CopyExecutor {
    src: PathBuf,
    log: Vec<Vec<String>>,
}
impl apply::Executor for CopyExecutor {
    fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> std::io::Result<String> {
        self.log.push(argv.iter().map(|s| s.to_string()).collect());
        let pos = argv.iter().position(|a| *a == "-o").unwrap();
        fs::copy(&self.src, argv[pos + 1])?;
        Ok(String::new())
    }
    fn log(&self) -> Vec<String> {
        self.log.iter().map(|a| a.join(" ")).collect()
    }
}

#[test]
fn download_uses_https_only_curl_argv() {
    let dir = tempdir("dl");
    let fixture = dir.join("src.zip");
    fs::write(&fixture, b"PK\x03\x04dummy").unwrap();
    let spec = core::asset_spec(CoreKind::Xray, "26.11.9", Arch::X86_64).unwrap();
    let mut exec = CopyExecutor {
        src: fixture,
        log: Vec::new(),
    };
    let dest = dir.join("dl/xray.zip");
    core::download(&mut exec, &spec, &dest).unwrap();
    let argv = &exec.log[0];
    assert_eq!(argv[0], "curl");
    assert!(argv.iter().any(|a| a == "-fL"));
    let proto: Vec<&String> = argv
        .windows(2)
        .filter(|w| w[0] == "--proto" || w[0] == "--proto-redir")
        .map(|w| &w[1])
        .collect();
    assert_eq!(proto.len(), 2);
    assert!(proto.iter().all(|p| *p == "=https"));
    // Transfer is size-capped during download, not only checked
    // after the file lands. Cap is the 512 MiB archive cap,
    // lowered when the destination filesystem cannot hold that
    // plus the 64 MiB reserve (deepseek-31 #3; this fixture
    // lives on a small /tmp tmpfs in some environments).
    let cap: Vec<&String> = argv
        .windows(2)
        .filter(|w| w[0] == "--max-filesize")
        .map(|w| &w[1])
        .collect();
    assert_eq!(cap.len(), 1);
    let cap: u64 = cap[0].parse().unwrap();
    assert!(cap > 0 && cap <= (512u64 << 20), "cap {cap}");
    assert_eq!(argv.last().unwrap(), &spec.url);
    // A recording executor that produces nothing must not pass.
    let mut rec = apply::RecordExecutor(Vec::new());
    assert!(core::download(&mut rec, &spec, &dir.join("nope.zip")).is_err());
}

#[test]
fn install_zip_whitelist_history_and_mode() {
    let root = tempdir("instzip");
    fs::create_dir_all(root.join("usr/local/bin")).unwrap();
    fs::write(root.join("usr/local/bin/xray"), elf("old-xray")).unwrap();
    let spec = core::asset_spec(CoreKind::Xray, "26.11.9", Arch::X86_64).unwrap();
    let new_bin = elf("new-xray");
    let archive = make_archive(
        &root,
        "zip",
        &[
            ("xray", &new_bin),
            ("geoip.dat", b"geo"),
            ("../evil", b"evil"),
            ("geosite.dat", b"geo"),
        ],
    );
    let sha = tx::sha256_hex(&fs::read(&archive).unwrap());
    let report = core::install_core(&root, &spec, &archive, Some(&sha)).unwrap();
    assert!(!report.unchanged);
    assert_eq!(report.bin_rel, "usr/local/bin/xray");
    assert_eq!(fs::read(root.join("usr/local/bin/xray")).unwrap(), new_bin);
    let mode = fs::metadata(root.join("usr/local/bin/xray"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755);
    // Previous generation retained, evil entry nowhere under root.
    let hist = report.history_rel.expect("history retained");
    assert!(hist.starts_with("etc/ddr/core-history/xray/"));
    assert_eq!(fs::read(root.join(&hist)).unwrap(), elf("old-xray"));
    assert!(!root.join("evil").exists());
    assert!(!root.parent().unwrap().join("evil").exists());
    // Re-install identical binary: unchanged, no new history.
    let again = core::install_core(&root, &spec, &archive, Some(&sha)).unwrap();
    assert!(again.unchanged && again.history_rel.is_none());
}

#[test]
fn install_tar_gz_singbox_and_tar_xz_shadowsocks_and_raw_hysteria() {
    let root = tempdir("insttar");
    let sb_bin = elf("sing-box-bin");
    let spec = core::asset_spec(CoreKind::SingBox, "1.12.0", Arch::X86_64).unwrap();
    let archive = make_archive(
        &root,
        "tar.gz",
        &[
            ("sing-box-1.12.0-linux-amd64-glibc/sing-box", &sb_bin),
            ("sing-box-1.12.0-linux-amd64-glibc/LICENSE", b"mit"),
        ],
    );
    let r = core::install_core_allow_unverified(&root, &spec, &archive).unwrap();
    assert_eq!(r.bin_rel, "usr/local/bin/sing-box");
    assert_eq!(fs::read(root.join(&r.bin_rel)).unwrap(), sb_bin);

    let ss_bin = elf("ssserver-bin");
    let spec = core::asset_spec(CoreKind::Shadowsocks, "1.23.0", Arch::Aarch64).unwrap();
    let archive = make_archive(
        &root,
        "tar.xz",
        &[("ssserver", &ss_bin), ("sslocal", &elf("sslocal"))],
    );
    let r = core::install_core_allow_unverified(&root, &spec, &archive).unwrap();
    assert_eq!(r.bin_rel, "usr/local/bin/ssserver");
    assert_eq!(fs::read(root.join(&r.bin_rel)).unwrap(), ss_bin);

    let hy_bin = elf("hysteria-bin");
    let raw = root.join("hysteria-linux-amd64");
    fs::write(&raw, &hy_bin).unwrap();
    let spec = core::asset_spec(CoreKind::Hysteria, "2.9.2", Arch::X86_64).unwrap();
    let r = core::install_core_allow_unverified(&root, &spec, &raw).unwrap();
    assert_eq!(r.bin_rel, "usr/local/bin/hysteria");
    assert_eq!(fs::read(root.join(&r.bin_rel)).unwrap(), hy_bin);
}

#[test]
fn sha_mismatch_and_bad_member_rejected_old_untouched() {
    let root = tempdir("instbad");
    fs::create_dir_all(root.join("usr/local/bin")).unwrap();
    fs::write(root.join("usr/local/bin/xray"), elf("old")).unwrap();
    let spec = core::asset_spec(CoreKind::Xray, "26.11.9", Arch::X86_64).unwrap();
    let archive = make_archive(&root, "zip", &[("xray", &elf("new"))]);
    let wrong = "0".repeat(64);
    assert!(core::install_core(&root, &spec, &archive, Some(&wrong)).is_err());
    assert_eq!(
        fs::read(root.join("usr/local/bin/xray")).unwrap(),
        elf("old")
    );
    // Malformed expected digest also rejected.
    assert!(core::install_core(&root, &spec, &archive, Some("xyz")).is_err());
    // Member missing.
    let archive2 = make_archive(&root, "zip", &[("notxray", &elf("new"))]);
    assert!(core::install_core(&root, &spec, &archive2, None).is_err());
    // Non-ELF member (e.g. HTML error page saved as binary).
    let archive3 = make_archive(&root, "zip", &[("xray", b"<html>404</html>")]);
    assert!(core::install_core(&root, &spec, &archive3, None).is_err());
    assert_eq!(
        fs::read(root.join("usr/local/bin/xray")).unwrap(),
        elf("old")
    );
}

#[test]
fn xray_config_fields_and_cn_block_whitelist_first() {
    let cfg = core::xray_config(&spec_all(), &secrets()).unwrap();
    let text = serde_json::to_string(&cfg).unwrap();
    let parsed: Value = serde_json::from_str(&text).unwrap();
    let inbounds = parsed["inbounds"].as_array().unwrap();
    // vless + ss + loopback management api inbound (N11).
    assert_eq!(inbounds.len(), 3);
    let vless = &inbounds[0];
    assert_eq!(vless["protocol"], "vless");
    assert_eq!(vless["port"], 443);
    assert_eq!(vless["settings"]["clients"][0]["flow"], "xtls-rprx-vision");
    assert_eq!(vless["settings"]["decryption"], "none");
    let reality = &vless["streamSettings"]["realitySettings"];
    assert_eq!(reality["target"], "www.microsoft.com:443");
    assert_eq!(reality["minClientVer"], "1.8.2");
    assert_eq!(reality["serverNames"][0], "www.microsoft.com");
    assert_eq!(reality["shortIds"][0], "0123abcd");
    let ss = &inbounds[1];
    assert_eq!(ss["protocol"], "shadowsocks");
    assert_eq!(ss["port"], 8443);
    assert_eq!(ss["settings"]["method"], "2022-blake3-aes-256-gcm");
    assert_eq!(ss["settings"]["network"], "tcp,udp");
    // Api inbound is hardcoded loopback, never spec.listen (::).
    let api = &inbounds[2];
    assert_eq!(api["tag"], "api");
    assert_eq!(api["protocol"], "dokodemo-door");
    assert_eq!(api["listen"], "127.0.0.1");
    assert_eq!(api["port"], 10085);
    let rules = parsed["routing"]["rules"].as_array().unwrap();
    assert_eq!(parsed["routing"]["domainStrategy"], "IPOnDemand");
    // Phase5: cn-block segment is injected by cnblock (Bash shape);
    // generator emits the api head rule first, then the loopback
    // block rule it inserts after.
    assert_eq!(rules.len(), 4); // api/stub-dns/private/BT (ads opt-in v229)
    assert_eq!(rules[0]["inboundTag"][0], "api");
    assert_eq!(rules[0]["outboundTag"], "api");
    assert_eq!(rules[1], cnblock::xray_local_dns_rule());
    // v211 private depth: full private set in base head.
    assert_eq!(
        rules[2]["ip"],
        serde_json::json!(cnblock::XRAY_PRIVATE_CIDRS)
    );
    assert_eq!(parsed["log"]["loglevel"], "none");
    assert_eq!(
        parsed["outbounds"][0]["settings"]["domainStrategy"],
        "UseIPv4v6"
    );
    assert_eq!(rules[2]["outboundTag"], "block");

    // cn_block off: no cn rules.
    let mut spec = spec_all();
    spec.cn_block = false;
    let cfg = core::xray_config(&spec, &secrets()).unwrap();
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    assert!(rules.iter().all(|r| !r.to_string().contains(":cn")));
    // SS-only mode: ss inbound plus the loopback api inbound.
    let mut spec = spec_all();
    spec.mode = "SS".into();
    let cfg = core::xray_config(&spec, &secrets()).unwrap();
    assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
    assert_eq!(cfg["inbounds"][0]["protocol"], "shadowsocks");
    assert_eq!(cfg["inbounds"][1]["tag"], "api");
    assert_eq!(cfg["inbounds"][1]["listen"], "127.0.0.1");
}

#[test]
fn singbox_config_fields_and_cn_rulesets() {
    let mut spec = spec_all();
    spec.core = CoreKind::SingBox;
    let cfg = core::singbox_config(&spec, &secrets()).unwrap();
    let parsed: Value = serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
    let types: Vec<&str> = parsed["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["vless", "shadowsocks", "hysteria2"]);
    let reality = &parsed["inbounds"][0]["tls"]["reality"];
    assert_eq!(reality["enabled"], true);
    assert_eq!(reality["handshake"]["server"], "www.microsoft.com");
    assert_eq!(parsed["inbounds"][1]["method"], "2022-blake3-aes-256-gcm");
    assert_eq!(parsed["inbounds"][2]["listen_port"], 8444);
    let rules = parsed["route"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 6); // sniff/quic-sniff/resolve/stub-dns/private/BT
    assert_eq!(rules[0]["action"], "sniff");
    assert_eq!(rules[1]["sniffer"][0], "quic");
    assert_eq!(rules[3], cnblock::sb_local_dns_rule());
    assert!(parsed["route"].get("rule_set").is_none());
}

#[test]
fn hysteria_yaml_and_shadowsocks_config() {
    let yaml = core::hysteria_yaml(&spec_all(), &secrets()).unwrap();
    assert!(yaml.contains("listen: :8444"));
    // hy2_domain on a native core = ACME (Bash): acme block, no
    // tls: self-signed pair paths.
    assert!(yaml.contains("acme:"), "{yaml}");
    assert!(yaml.contains("altPort: 80"), "{yaml}");
    assert!(!yaml.contains("cert: /etc/hysteria/server.crt"), "{yaml}");
    assert!(yaml.contains("type: password"));
    assert!(
        yaml.contains(&core::hy2_base_acl_yaml()),
        "base acl missing:\n{yaml}"
    );
    assert_eq!(yaml.matches("\nacl:").count(), 1, "{yaml}");
    assert!(yaml.contains("masquerade:"), "{yaml}");
    assert!(yaml.contains("https://www.samsung.com/"), "{yaml}");
    assert!(yaml.contains("obfs:"), "{yaml}");
    assert!(yaml.contains("bandwidth:"), "{yaml}");

    let cfg = core::shadowsocks_config(&spec_all(), &secrets()).unwrap();
    let parsed: Value = serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(parsed["server_port"], 8443);
    assert_eq!(parsed["method"], "2022-blake3-aes-256-gcm");
    assert_eq!(parsed["mode"], "tcp_and_udp");
    assert_eq!(parsed["password"], secrets().password);
}

#[test]
fn subscription_link_formats() {
    let links = core::subscription_links(&spec_all(), &secrets()).unwrap();
    assert_eq!(links.len(), 3);
    let vless = &links[0];
    assert!(vless.starts_with("vless://11111111-2222-4333-8444-555555555555@203.0.113.7:443?"));
    for needle in [
        "encryption=none",
        "flow=xtls-rprx-vision",
        "security=reality",
        "sni=www.microsoft.com",
        "fp=chrome",
        &format!("pbk={}", "b".repeat(43)),
        "sid=0123abcd",
        "type=tcp",
        "#A-Box-VLESS",
    ] {
        assert!(
            vless.contains(needle),
            "vless link missing {needle}: {vless}"
        );
    }
    let ss = &links[1];
    assert!(ss.starts_with("ss://"));
    assert!(ss.contains("@203.0.113.7:8443#A-Box-SS2022"));
    // v232 SIP002 plain SS2022 userinfo: method:pct(psk).
    let userinfo = ss.strip_prefix("ss://").unwrap().split('@').next().unwrap();
    assert_eq!(
        userinfo,
        format!(
            "2022-blake3-aes-256-gcm:{}",
            core::pct_encode(&secrets().password)
        )
    );
    let hy2 = &links[2];
    assert!(hy2.starts_with("hysteria2://"));
    assert!(hy2.contains("@hy2.example.com:8444?"), "{hy2}");
    assert!(hy2.contains("sni=hy2.example.com"));
    assert!(hy2.contains("insecure=0"));
    // No hy2 domain -> insecure=1.
    let mut spec = spec_all();
    spec.hy2_domain = String::new();
    let links = core::subscription_links(&spec, &secrets()).unwrap();
    assert!(links[2].contains("insecure=1"));
    // IPv6 server bracketed.
    let mut spec = spec_all();
    spec.server = "2001:db8::1".into();
    let links = core::subscription_links(&spec, &secrets()).unwrap();
    assert!(links[0].contains("@[2001:db8::1]:443?"));
    // Missing server rejected.
    let mut spec = spec_all();
    spec.server = String::new();
    assert!(core::subscription_links(&spec, &secrets()).is_err());
}

#[test]
fn secrets_fill_missing_generates_uuid_password_short_id() {
    let mut s = Secrets::default();
    let filled = s.fill_missing().unwrap();
    assert_eq!(
        filled,
        [
            "uuid",
            "password",
            "hy2_password",
            "hy2_obfs",
            "reality_short_id"
        ]
    );
    // UUID v4 shape.
    let parts: Vec<&str> = s.uuid.split('-').collect();
    assert_eq!(parts.len(), 5);
    assert!(parts[2].starts_with('4'), "uuid v4: {}", s.uuid);
    assert!(matches!(
        parts[3].chars().next(),
        Some('8' | '9' | 'a' | 'b')
    ));
    // SS password: base64 of 32 bytes.
    assert_eq!(core::base64_decode(&s.password).unwrap().len(), 32);
    assert_eq!(s.reality_short_id.len(), 16);
    assert!(s.reality_short_id.bytes().all(|b| b.is_ascii_hexdigit()));
    // Second fill is a no-op (stable).
    let before = s.clone();
    assert!(s.fill_missing().unwrap().is_empty());
    assert_eq!(s.uuid, before.uuid);
    // Reality keys are NOT invented: vless config must refuse.
    assert!(core::xray_config(&spec_all(), &s).is_err());
    // But SS-only config works with generated password.
    let mut spec = spec_all();
    spec.mode = "SS".into();
    assert!(core::xray_config(&spec, &s).is_ok());
}

#[test]
fn manifest_spec_parsing_and_invalid_inputs() {
    let m = json!({"version": 1, "deploy": {
        "core": "singbox", "mode": "VLESS_SS",
        "ports": {"vless": 8443, "ss": 2053, "hy2": 443},
        "sni": "WWW.Apple.com", "hy2_domain": "hy2.example.com",
        "cn_block": true, "server": "node.example.com"
    }});
    let spec = DeploySpec::from_manifest(&m).unwrap();
    assert_eq!(spec.core, CoreKind::SingBox);
    assert_eq!(spec.vless_port, 8443);
    assert_eq!(spec.ss_port, 2053);
    assert_eq!(spec.sni, "www.apple.com");
    assert!(spec.cn_block);

    // Injection-ish / invalid fields rejected.
    for deploy in [
        json!({"sni": "a.com:443/x"}),
        json!({"sni": "not a domain"}),
        json!({"hy2_domain": "../etc/passwd"}),
        json!({"server": "host name;id"}),
        json!({"core": "singbox", "mode": "XHTTP"}),
        json!({"ports": {"vless": 70000}}),
        json!({"core": "clash"}),
    ] {
        let m = json!({"version": 1, "deploy": deploy});
        assert!(DeploySpec::from_manifest(&m).is_err(), "deploy {deploy}");
    }
    // Bad secrets rejected at generation.
    let mut bad = secrets();
    bad.uuid = "not-a-uuid".into();
    assert!(core::xray_config(&spec_all(), &bad).is_err());
    let mut bad = secrets();
    bad.password = "plain-text-password".into();
    assert!(core::shadowsocks_config(&spec_all(), &bad).is_err());
    let mut bad = secrets();
    bad.reality_public_key = "short".into();
    assert!(core::subscription_links(&spec_all(), &bad).is_err());
}

#[test]
fn apply_configs_tx_writes_set_and_persists_generated_secrets() {
    let root = tempdir("applycfg");
    let spec = spec_all();
    let mut sec = secrets();
    sec.uuid = String::new();
    sec.password = String::new();
    sec.reality_short_id = String::new();
    let changed = core::apply_configs(&root, &spec, &mut sec).unwrap();
    for rel in [
        "usr/local/etc/xray/config.json",
        "etc/hysteria/config.yaml",
        "etc/ddr/subscribe/uri-list.txt",
        "etc/ddr/.env",
    ] {
        assert!(
            changed.iter().any(|c| c == rel),
            "missing {rel}: {changed:?}"
        );
        let mode = fs::metadata(root.join(rel)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{rel} mode");
    }
    let cfg: Value = serde_json::from_str(
        &fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(cfg["inbounds"][0]["settings"]["clients"][0]["id"], sec.uuid);
    let sub = fs::read_to_string(root.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert_eq!(sub.lines().count(), 3);
    assert!(sub.contains(&sec.uuid));
    // Persisted secrets load back identical -> re-run is stable.
    let loaded = core::load_secrets(&root);
    assert_eq!(loaded.uuid, sec.uuid);
    assert_eq!(loaded.password, sec.password);
    let mut sec2 = loaded;
    sec2.reality_private_key = sec.reality_private_key.clone();
    sec2.reality_public_key = sec.reality_public_key.clone();
    core::apply_configs(&root, &spec, &mut sec2).unwrap();
    let sub2 = fs::read_to_string(root.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert_eq!(sub, sub2, "idempotent subscription");
}
