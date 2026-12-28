//! Neon round-3 regression tests: each test pins one audited defect.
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

use apply::live::{remove_firewall_live, validate_argv, FwBackend, FwSpec, RecordExecutor};
use core::{Arch, CoreKind, DeploySpec, Secrets};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-neon3-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn run(root: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(root).args(args);
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn manifest(root: &Path, body: &str) -> PathBuf {
    let p = root.join("manifest.json");
    fs::write(&p, body).unwrap();
    p
}

// 1) Fresh .cn-block-policy.json must carry version:1 or status
//    reads cn_block back as disabled.
#[test]
fn policy_version_forced_and_status_closed_loop() {
    let r = root("polver");
    let m = manifest(&r, r#"{"version":1,"policy":{"cn_block":true}}"#);
    let out = run(
        &r,
        &[
            "policy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stdout(&out));
    let pol = fs::read_to_string(r.join("etc/ddr/.cn-block-policy.json")).unwrap();
    assert!(pol.contains("\"version\": 1"), "{pol}");
    // Closed loop: status (state mapped from --root) sees it enabled.
    let out = run(&r, &["status", "--json"], &[]);
    assert!(
        stdout(&out).contains("\"cn_block\":true"),
        "{}",
        stdout(&out)
    );

    // Pre-existing wrong version is repaired, unknown fields kept.
    fs::write(
        r.join("etc/ddr/.cn-block-policy.json"),
        "{\"version\":99,\"future\":1}\n",
    )
    .unwrap();
    let out = run(
        &r,
        &[
            "policy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stdout(&out));
    let pol = fs::read_to_string(r.join("etc/ddr/.cn-block-policy.json")).unwrap();
    assert!(
        pol.contains("\"version\": 1")
            && pol.contains("\"future\": 1")
            && pol.contains("\"cn_block\": true"),
        "{pol}"
    );
    let out = run(&r, &["status", "--json"], &[]);
    assert!(
        stdout(&out).contains("\"cn_block\":true"),
        "{}",
        stdout(&out)
    );

    // deploy.cn_block-only path also forces version:1 on a fresh file.
    let r2 = root("polver2");
    let m2 = manifest(
        &r2,
        r#"{"version":1,"deploy":{"core":"xray","mode":"SS","cn_block":true}}"#,
    );
    let out = run(
        &r2,
        &[
            "deploy",
            "--manifest",
            m2.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stdout(&out));
    let pol = fs::read_to_string(r2.join("etc/ddr/.cn-block-policy.json")).unwrap();
    assert!(pol.contains("\"version\": 1"), "{pol}");
    let out = run(&r2, &["status", "--json"], &[]);
    assert!(
        stdout(&out).contains("\"cn_block\":true"),
        "{}",
        stdout(&out)
    );
}

// 2) Real production layout under --root + binary version probing;
//    fake sample layout must not win over real files.
#[test]
fn state_real_layout_and_binary_version_probe() {
    let r = root("layout");
    fs::write(r.join("etc/ddr/.env"), "CORE='xray'\nMODE='ALL'\n").unwrap();
    // Fake sample layout that must be ignored when real files exist.
    fs::write(r.join("etc/ddr/versions.json"), "{\"xray\":\"1.1.1\"}").unwrap();
    fs::create_dir_all(r.join("etc/ddr/cores/xray")).unwrap();
    fs::write(
        r.join("etc/ddr/cores/xray/config.json"),
        "{\"inbounds\":[{\"tag\":\"fake-in\",\"protocol\":\"vless\",\"port\":1}]}",
    )
    .unwrap();
    // Real layout.
    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    fs::write(
        r.join("usr/local/etc/xray/config.json"),
        "{\"inbounds\":[{\"tag\":\"real-in\",\"protocol\":\"vless\",\"port\":443,\"listen\":\"::\"}]}",
    )
    .unwrap();
    fs::create_dir_all(r.join("etc/sing-box")).unwrap();
    fs::write(
        r.join("etc/sing-box/config.json"),
        "{\"inbounds\":[{\"tag\":\"sb-in\",\"type\":\"vless\",\"listen_port\":443}]}",
    )
    .unwrap();
    fs::create_dir_all(r.join("etc/hysteria")).unwrap();
    fs::write(r.join("etc/hysteria/config.yaml"), "listen: :8444\n").unwrap();
    let sample_crt = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.crt");
    fs::copy(&sample_crt, r.join("etc/hysteria/cert.pem")).unwrap();
    fs::write(r.join("etc/hysteria/key.pem"), "not a cert").unwrap();
    // Planted script "binaries" must NOT be executed by the
    // version probe (N-23): version falls back, never "binary".
    fs::create_dir_all(r.join("usr/local/bin")).unwrap();
    for (bin, line) in [
        ("xray", "Xray 26.11.9 (Xray, Penetrates Everything.)"),
        ("ssserver", "shadowsocks 1.25.0"),
    ] {
        let p = r.join("usr/local/bin").join(bin);
        fs::write(&p, format!("#!/bin/sh\necho '{line}'\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let out = run(&r, &["inspect", "--json"], &[]);
    assert!(out.status.success(), "{}", stdout(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let cores = v["cores"].as_array().unwrap();
    let xray = cores.iter().find(|c| c["core"] == "xray").unwrap();
    assert_eq!(xray["config"], "/usr/local/etc/xray/config.json");
    assert_eq!(xray["present"], true);
    assert_eq!(xray["inbounds"][0]["tag"], "real-in");
    assert_ne!(xray["version"], "26.11.9");
    // Script binary refused by probe, so the non-production
    // sample versions.json is the designed last fallback --
    // pinned exactly so it can never silently outrank a real
    // binary/registry version (ds124).
    assert_eq!(xray["version"], "1.1.1");
    assert_eq!(xray["version_source"], "sample");
    assert_ne!(xray["version_source"], "binary");
    let sb = cores.iter().find(|c| c["core"] == "sing-box").unwrap();
    assert_eq!(sb["config"], "/etc/sing-box/config.json");
    assert_eq!(sb["present"], true);
    let hy = cores.iter().find(|c| c["core"] == "hysteria").unwrap();
    assert_eq!(hy["config"], "/etc/hysteria/config.yaml");
    assert_eq!(hy["inbounds"][0]["port"], 8444);
    let ss = cores.iter().find(|c| c["core"] == "shadowsocks").unwrap();
    assert_eq!(ss["config"], "/etc/shadowsocks/config.json");
    assert_ne!(ss["version"], "1.25.0");
    let certs = v["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 1, "{certs:?}");
    assert_eq!(certs[0]["file"], "/etc/hysteria/cert.pem");
}

// Test trust root: sign metas with a test seed so the
// post-signature gates (seq/expires/blocklist/high-water)
// are actually reached (ds124: unsigned metas only ever
// proved the signature gate).
fn test_keys() -> Vec<ed25519::SigningKey> {
    vec![ed25519::SigningKey {
        name: "test".into(),
        pubkey: ed25519::public_key(&[7u8; 32]),
    }]
}
fn signed_meta(seq: i64, expires: i64, sha: &str) -> serde_json::Value {
    let mut meta = serde_json::json!({
        "protocol": "abox-ota-meta-v1", "version": "999.0.0",
        "build_epoch": 5, "seq": seq, "expires": expires,
        "arch": std::env::consts::ARCH, "sha256": sha, "size": 7,
    });
    let bytes = ed25519::ota_meta_signing_bytes(&meta).unwrap();
    let sig = ed25519::sign(&[7u8; 32], &bytes);
    meta["signature"] = serde_json::Value::String(ed25519::base64_encode(&sig));
    meta
}

// 3a) OTA strict: signature mandatory, and signed metas with
//     seq:0 / expires:0 are refused by those specific gates.
#[test]
fn ota_strict_rejects_zero_seq_and_expires() {
    let r = root("otastrict");
    let pkg = r.join("pkg.sh");
    fs::write(&pkg, "#!/bin/bash\nnew\n").unwrap();
    let sha = tx::sha256_hex(&fs::read(&pkg).unwrap());
    // Unsigned still hits the signature gate via CLI.
    let meta = r.join("meta.json");
    fs::write(
        &meta,
        format!(r#"{{"version":"999.0.0","seq":5,"expires":9999999999,"sha256":"{sha}"}}"#),
    )
    .unwrap();
    let out = run(
        &r,
        &[
            "ota",
            "--pkg",
            pkg.to_str().unwrap(),
            "--meta",
            meta.to_str().unwrap(),
            "--require-sig",
            "--json",
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(stdout(&out).contains("no signature"), "{}", stdout(&out));
    // Signed zero-value metas reach and fail the named gates.
    for (seq, expires, want) in [
        (5i64, 0i64, "expires>0"),
        (0, 9999999999, "seq>0"),
        (0, 0, "seq>0"),
    ] {
        let m = signed_meta(seq, expires, &sha);
        let e = apply::verify_ota_meta_with_keys(&r, &m, 1000, &test_keys()).unwrap_err();
        assert!(
            e.to_string().contains(want),
            "seq={seq} expires={expires}: {e}"
        );
    }
    // Control: signed valid meta passes verification.
    let m = signed_meta(5, 9999999999, &sha);
    assert!(apply::verify_ota_meta_with_keys(&r, &m, 1000, &test_keys()).is_ok());
}

// 3b) ABOX_RS_ALLOW_LIVE=1 alone must not open live; --live required.
#[test]
fn live_env_alone_does_not_open_live() {
    let r = root("liveenv");
    for args in [
        vec!["core", "--name", "xray", "--version", "26.11.9", "--json"],
        vec![
            "core",
            "--name",
            "xray",
            "--version",
            "26.11.9",
            "--live",
            "--json",
        ],
    ] {
        // First: env only. Second: --live only (env removed below is
        // not possible via helper, so use a bogus value instead).
        let envs: &[(&str, &str)] = if args.contains(&"--live") {
            &[("ABOX_RS_ALLOW_LIVE", "0")]
        } else {
            &[("ABOX_RS_ALLOW_LIVE", "1")]
        };
        let out = run(&r, &args, envs);
        assert!(!out.status.success(), "{args:?} {}", stdout(&out));
        assert!(
            stdout(&out).contains("requires --live"),
            "{args:?} {}",
            stdout(&out)
        );
    }
    assert!(!r.join("etc/ddr/.core-download").exists());
}

// 3c) Illegal firewall ports: rc2, never silently dropped.
#[test]
fn firewall_illegal_ports_rc2() {
    let r = root("fwports");
    for ports in ["443,abc", "0", "65536", "443,,8443", "-1", ""] {
        let out = run(&r, &["firewall", "--ports", ports, "--json"], &[]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "ports={ports:?} {}",
            stdout(&out)
        );
    }
    let out = run(&r, &["firewall", "--ports", "443,8443", "--json"], &[]);
    assert!(out.status.success(), "{}", stdout(&out));
}

// 3d) Continuous rollback walks retained ELF generations; the
//     bad version is sha-blocklisted and the seq high-water is
//     kept, so it cannot be reinstalled. OTA itself now
//     requires a signature, so generations are seeded directly
//     (no test can sign with the compiled-in release key) and
//     the target is usr/local/bin/abox-rs, never A-Box.sh.
#[test]
fn rollback_continuous_and_bad_version_blocked() {
    let r = root("rollback");
    let elf = |tag: &str| format!("\x7fELF{tag}\n").into_bytes();
    let write_bin = |rel: &str, data: &[u8]| {
        let p = r.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    };
    write_bin("usr/local/bin/abox-rs", &elf("v2-bad"));
    write_bin("etc/ddr/A-Box.sh", b"legacy\n");
    write_bin("etc/ddr/.ota-seq", b"6\n");
    write_bin("etc/ddr/.ota-version", b"2.0.0\n");
    write_bin("etc/ddr/core-history/abox/5/binary", &elf("v1"));
    write_bin("etc/ddr/core-history/abox/5/version", b"1.0.0\n");
    write_bin("etc/ddr/core-history/abox/0/binary", &elf("v0"));
    write_bin("etc/ddr/core-history/abox/0/version", b"0.1.0\n");
    let ota = |seq: u64, body: &[u8]| -> Output {
        let pkg = r.join(format!("pkg{seq}.bin"));
        fs::write(&pkg, body).unwrap();
        let sha = tx::sha256_hex(body);
        let meta = r.join(format!("meta{seq}.json"));
        fs::write(
            &meta,
            format!(r#"{{"version":"v{seq}","seq":{seq},"expires":9999999999,"sha256":"{sha}"}}"#),
        )
        .unwrap();
        run(
            &r,
            &[
                "ota",
                "--pkg",
                pkg.to_str().unwrap(),
                "--meta",
                meta.to_str().unwrap(),
                "--json",
            ],
            &[],
        )
    };
    let out = run(&r, &["rollback-legacy", "--json"], &[]);
    assert!(out.status.success(), "{}", stdout(&out));
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("v1")
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.ota-version"))
            .unwrap()
            .trim(),
        "1.0.0"
    );
    // Second rollback goes further back, not to v1 again.
    let out = run(&r, &["rollback-legacy", "--json"], &[]);
    assert!(out.status.success(), "{}", stdout(&out));
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("v0")
    );
    // Signed metas reach the high-water / blocklist gates:
    // same seq (6 <= cur 6) with a fresh sha is refused for
    // seq, and a higher seq carrying the blocked v2-bad sha
    // is refused for the blocklist (ds124).
    let pkg6 = r.join("pkg6s.bin");
    fs::write(&pkg6, elf("v3")).unwrap();
    let m6 = signed_meta(6, 9999999999, &tx::sha256_hex(&elf("v3")));
    let e = apply::apply_ota_with_keys(&r, &pkg6, &m6, 1000, &test_keys()).unwrap_err();
    assert!(e.to_string().contains("rollback refused"), "{e}");
    let pkg7 = r.join("pkg7s.bin");
    fs::write(&pkg7, elf("v2-bad")).unwrap();
    let m7 = signed_meta(7, 9999999999, &tx::sha256_hex(&elf("v2-bad")));
    let e = apply::apply_ota_with_keys(&r, &pkg7, &m7, 1000, &test_keys()).unwrap_err();
    assert!(e.to_string().contains("blocked sha256"), "{e}");
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("v0")
    );
    // No earlier generation left.
    let out = run(&r, &["rollback-legacy", "--json"], &[]);
    assert!(!out.status.success());
    // Seq high-water kept.
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.ota-seq"))
            .unwrap()
            .trim(),
        "6"
    );
    // Rolled-back-from binaries are sha-blocklisted.
    let blocked = fs::read_to_string(r.join("etc/ddr/.ota-blocked")).unwrap();
    assert!(
        blocked.contains(&tx::sha256_hex(&elf("v2-bad"))),
        "{blocked}"
    );
    assert!(blocked.contains(&tx::sha256_hex(&elf("v1"))), "{blocked}");
    // Same seq and repackaged-bad higher seq both refused
    // (unsigned metas hit the mandatory-signature gate; the
    // blocklist above is the second line of defense).
    assert!(!ota(6, &elf("v2-bad")).status.success());
    let out = ota(7, &elf("v2-bad"));
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stdout(&out).contains("no signature"), "{}", stdout(&out));
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("v0")
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/A-Box.sh")).unwrap(),
        "legacy\n"
    );
    // Script-content generation guard: Bash-era script text in
    // a generation must never land in usr/local/bin/abox-rs.
    let r2 = root("rollback-script");
    let write2 = |rel: &str, data: &[u8]| {
        let p = r2.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    };
    write2("usr/local/bin/abox-rs", &elf("cur"));
    write2("etc/ddr/.ota-seq", b"6\n");
    write2(
        "etc/ddr/core-history/abox/5/binary",
        b"#!/bin/bash\nlegacy\n",
    );
    let out = run(&r2, &["rollback-legacy", "--json"], &[]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(stdout(&out).contains("not an ELF"), "{}", stdout(&out));
    assert_eq!(
        fs::read(r2.join("usr/local/bin/abox-rs")).unwrap(),
        elf("cur")
    );
}

// 3e) Manifest nulls are skipped, never written as 'null' into .env.
#[test]
fn apply_config_null_skipped() {
    let r = root("nullenv");
    fs::write(r.join("etc/ddr/.env"), "CORE='sing-box'\n").unwrap();
    let m = manifest(
        &r,
        r#"{"version":1,"deploy":{"core":null,"mode":"ALL","sni":null,"hy2_domain":null,"ports":{"vless":443}}}"#,
    );
    let out = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stdout(&out));
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(!env.contains("null"), "{env}");
    assert!(
        env.contains("CORE='sing-box'"),
        "existing CORE preserved: {env}"
    );
    assert!(env.contains("VLESS_PORT='443'"), "{env}");
}

// 4a) validate_argv: only bare names or /bin,/sbin,/usr/bin,/usr/sbin.
#[test]
fn validate_argv_path_allowlist() {
    for bad in [
        vec!["/tmp/curl", "-fsSL", "https://example.invalid"],
        vec!["/usr/local/bin/curl"],
        vec!["/home/user/systemctl", "start", "x"],
        vec!["/opt/sbin/iptables", "-L"],
        vec!["//usr/bin/curl"],
    ] {
        assert!(validate_argv(&bad).is_err(), "{bad:?}");
    }
    for ok in [
        vec!["curl", "-fsSL", "https://example.invalid"],
        vec!["/bin/curl"],
        vec!["/sbin/iptables", "-L"],
        vec!["/usr/bin/curl"],
        vec!["/usr/sbin/iptables", "-L"],
    ] {
        assert!(validate_argv(&ok).is_ok(), "{ok:?}");
    }
}

// 4b) remove_firewall_live tolerates only not-exist; other failures
//     surface and keep generated files for retry (no silent orphan).
#[test]
fn remove_firewall_only_tolerates_not_exist() {
    let r = root("fwremove");
    let spec = FwSpec::new(&[443], &["203.0.113.7/32".to_string()]).unwrap();
    let mut rec = RecordExecutor::new();
    apply::live::apply_firewall_live(&r, FwBackend::Nftables, &spec, &mut rec).unwrap();

    // Backend down / permission: error, files stay.
    let mut rec = RecordExecutor::new().fail_on("nft delete", "Operation not permitted");
    let err = remove_firewall_live(&r, FwBackend::Nftables, &spec, &mut rec).unwrap_err();
    assert!(err.to_string().contains("not permitted"), "{err}");
    assert!(r.join("etc/ddr/fw/abox.nft").exists());
    assert!(r.join("etc/ddr/.firewall-native.rules").exists());

    // Already absent: tolerated, files removed.
    let mut rec = RecordExecutor::new().fail_on("nft delete", "Error: No such file or directory");
    remove_firewall_live(&r, FwBackend::Nftables, &spec, &mut rec).unwrap();
    assert!(!r.join("etc/ddr/fw/abox.nft").exists());
    assert!(!r.join("etc/ddr/.firewall-native.rules").exists());
}

// 4c) xray/ss listen defaults to :: (dual-stack), preference honored.
#[test]
fn listen_defaults_dual_stack_with_preference() {
    let mut spec = DeploySpec {
        server: "203.0.113.7".into(),
        ..Default::default()
    };
    let mut secrets = Secrets {
        uuid: "11111111-2222-4333-8444-555555555555".into(),
        password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        hy2_password: "hy2password123456789".into(),
        hy2_obfs: "obfspassword1234".into(),
        reality_private_key: "a".repeat(43),
        reality_public_key: "b".repeat(43),
        reality_short_id: "0123abcd".into(),
    };
    secrets.fill_missing().unwrap();
    let cfg = core::xray_config(&spec, &secrets).unwrap();
    for ib in cfg["inbounds"].as_array().unwrap() {
        if ib["tag"] == "api" {
            // Management api is hardcoded loopback (unauthenticated
            // gRPC), never the dual-stack spec.listen.
            assert_eq!(ib["listen"], "127.0.0.1", "{ib}");
            assert_eq!(ib["port"], 10085, "{ib}");
        } else {
            assert_eq!(ib["listen"], "::", "{ib}");
        }
    }
    let ss = core::shadowsocks_config(&spec, &secrets).unwrap();
    assert_eq!(ss["server"], "::");
    let sb = core::singbox_config(&spec, &secrets).unwrap();
    for ib in sb["inbounds"].as_array().unwrap() {
        assert_eq!(ib["listen"], "::", "{ib}");
    }
    // Explicit preference pins v4 on proxy inbounds; the api
    // inbound stays loopback regardless.
    spec.listen = "0.0.0.0".into();
    let cfg = core::xray_config(&spec, &secrets).unwrap();
    assert_eq!(cfg["inbounds"][0]["listen"], "0.0.0.0");
    let api = cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "api")
        .unwrap();
    assert_eq!(api["listen"], "127.0.0.1");
    assert_eq!(
        core::shadowsocks_config(&spec, &secrets).unwrap()["server"],
        "0.0.0.0"
    );
    assert!(core::hysteria_yaml(&spec, &secrets)
        .unwrap()
        .contains("listen: 0.0.0.0:443"));
    // Garbage listen rejected; manifest plumbing works.
    spec.listen = "not-an-ip".into();
    assert!(core::xray_config(&spec, &secrets).is_err());
    let m = serde_json::json!({"deploy": {"core": "xray", "listen": "0.0.0.0"}});
    assert_eq!(DeploySpec::from_manifest(&m).unwrap().listen, "0.0.0.0");
    let m = serde_json::json!({"deploy": {"core": "xray"}});
    assert_eq!(DeploySpec::from_manifest(&m).unwrap().listen, "::");
}

// 4d) tar/zip members with ./ prefix extract correctly.
#[test]
fn extract_dot_slash_prefix_members() {
    let r = root("dotslash");
    let elf = |tag: &str| {
        let mut b = b"\x7fELF".to_vec();
        b.extend_from_slice(tag.as_bytes());
        b.resize(256, 0);
        b
    };
    let make = |kind: &str, member: &str, data: &[u8]| -> PathBuf {
        let payload = r.join(format!("payload-{kind}"));
        fs::write(&payload, data).unwrap();
        let out = r.join(format!("fixture.{kind}"));
        let script = r#"
import sys, zipfile, tarfile, io
kind, out, member, path = sys.argv[1:5]
data = open(path, "rb").read()
if kind == "zip":
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(member, data)
else:
    mode = {"tar.gz": "w:gz", "tar.xz": "w:xz"}[kind]
    with tarfile.open(out, mode) as t:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        info.mode = 0o755
        t.addfile(info, io.BytesIO(data))
"#;
        let st = Command::new("python3")
            .args([
                "-c",
                script,
                kind,
                out.to_str().unwrap(),
                member,
                payload.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(st.success());
        out
    };
    // tar.xz with ./ssserver (the audited failure)
    let archive = make("tar.xz", "./ssserver", &elf("ss"));
    let spec = core::asset_spec(CoreKind::Shadowsocks, "1.25.0", Arch::X86_64).unwrap();
    let rep = core::install_core_allow_unverified(&r, &spec, &archive).unwrap();
    assert_eq!(fs::read(r.join(&rep.bin_rel)).unwrap(), elf("ss"));
    // tar.gz with ./sing-box-<ver>-linux-amd64-glibc/sing-box
    let archive = make(
        "tar.gz",
        "./sing-box-1.14.8-linux-amd64-glibc/sing-box",
        &elf("sb"),
    );
    let spec = core::asset_spec(CoreKind::SingBox, "1.14.8", Arch::X86_64).unwrap();
    let rep = core::install_core_allow_unverified(&r, &spec, &archive).unwrap();
    assert_eq!(fs::read(r.join(&rep.bin_rel)).unwrap(), elf("sb"));
    // zip with ./xray
    let archive = make("zip", "./xray", &elf("xr"));
    let spec = core::asset_spec(CoreKind::Xray, "26.11.9", Arch::X86_64).unwrap();
    let rep = core::install_core_allow_unverified(&r, &spec, &archive).unwrap();
    assert_eq!(fs::read(r.join(&rep.bin_rel)).unwrap(), elf("xr"));
}

// 5) install_core records Bash ownership rows (Phase5A interlock:
// F<TAB>srv<TAB>path<TAB>sha256), preserving other families and
// migrating legacy Phase4 3-column rows away.
#[test]
fn install_core_writes_managed_registry() {
    let r = root("registry");
    // Pre-existing Bash row for another core must be preserved, and a
    // legacy Phase4 row must be dropped (it was never Bash-valid).
    let sb_bin = r.join("usr/local/bin/sing-box");
    fs::create_dir_all(sb_bin.parent().unwrap()).unwrap();
    fs::write(&sb_bin, b"\x7fELFsingbox").unwrap();
    let sb_sha = tx::sha256_hex(b"\x7fELFsingbox");
    let manifest = r.join("etc/ddr/.managed-core-files.tsv");
    fs::write(
        &manifest,
        format!(
            "F\tsing-box\t/usr/local/bin/sing-box\t{sb_sha}\nxray\t/usr/local/bin/xray\t26.11.9\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
    let elf = {
        let mut b = b"\x7fELF".to_vec();
        b.resize(256, 0);
        b
    };
    let archive = r.join("hysteria-linux-amd64");
    fs::write(&archive, &elf).unwrap();
    let spec = core::asset_spec(CoreKind::Hysteria, "2.9.2", Arch::X86_64).unwrap();
    let rep = core::install_core_allow_unverified(&r, &spec, &archive).unwrap();
    assert_eq!(rep.registry_rel, "etc/ddr/.managed-core-files.tsv");
    let tsv = fs::read_to_string(r.join(&rep.registry_rel)).unwrap();
    assert!(
        tsv.contains(&format!("F\tsing-box\t/usr/local/bin/sing-box\t{sb_sha}")),
        "{tsv}"
    );
    assert!(
        tsv.contains(&format!(
            "F\thysteria\t/usr/local/bin/hysteria\t{}",
            tx::sha256_hex(&elf)
        )),
        "{tsv}"
    );
    assert!(!tsv.contains("26.11.9"), "legacy row migrated away: {tsv}");
    // Strict Bash parse must accept the whole file.
    schema::parse_managed(&tsv).unwrap();

    // Version bump replaces the hash, still one row for the binary.
    let spec = core::asset_spec(CoreKind::Hysteria, "2.9.3", Arch::X86_64).unwrap();
    let mut elf2 = elf.clone();
    elf2[10] = 1;
    fs::write(&archive, &elf2).unwrap();
    core::install_core_allow_unverified(&r, &spec, &archive).unwrap();
    let tsv = fs::read_to_string(r.join(&rep.registry_rel)).unwrap();
    assert_eq!(
        tsv.lines()
            .filter(|l| l.contains("\thysteria\t/usr/local/bin/hysteria\t"))
            .count(),
        1,
        "{tsv}"
    );
    assert!(tsv.contains(&tx::sha256_hex(&elf2)), "{tsv}");

    // Identical binary but manifest deleted: ownership re-recorded
    // even though the binary itself is unchanged.
    fs::remove_file(r.join(&rep.registry_rel)).unwrap();
    let rep = core::install_core_allow_unverified(&r, &spec, &archive).unwrap();
    assert!(rep.unchanged);
    let tsv = fs::read_to_string(r.join(&rep.registry_rel)).unwrap();
    assert!(
        tsv.contains("F\thysteria\t/usr/local/bin/hysteria\t"),
        "{tsv}"
    );
}
