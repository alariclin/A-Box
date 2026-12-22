//! Leg C: toolbox 1 (A-Check) / 2 (benchmark) / 3 (IP quality) /
//! 8 (IP / timezone / download-source). health.rs = pure judgement,
//! toolbox.rs = controlled download/verify/execute. No network: a
//! fake Executor serves fixture bytes for exact URLs.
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

use apply::Executor;
use health::IpPref;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-legc-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

/// Serves fixture bytes: URL -> file content written to curl -o dest,
/// or URL -> stdout when no -o. Unknown URL = curl failure.
struct FakeExec {
    files: HashMap<String, Vec<u8>>,
    stdout: HashMap<String, String>,
    log: Vec<String>,
}
impl FakeExec {
    fn new() -> Self {
        Self {
            files: HashMap::new(),
            stdout: HashMap::new(),
            log: Vec::new(),
        }
    }
}
impl Executor for FakeExec {
    fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<String> {
        self.log.push(argv.join(" "));
        let url = argv
            .iter()
            .rev()
            .find(|a| a.starts_with("https://"))
            .copied()
            .unwrap_or("");
        if let Some(pos) = argv.iter().position(|a| *a == "-o") {
            let dest = argv[pos + 1];
            let data = self
                .files
                .get(url)
                .ok_or_else(|| io::Error::other(format!("curl 404 {url}")))?;
            fs::write(dest, data)?;
            // curl -w still prints to stdout when -o is used.
            return Ok(self.stdout.get(url).cloned().unwrap_or_default());
        }
        self.stdout
            .get(url)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("curl fail {url}")))
    }
    fn log(&self) -> Vec<String> {
        self.log.clone()
    }
}

const SEED: [u8; 32] = [7u8; 32];
fn test_keys() -> Vec<String> {
    vec![format!(
        "test:{}",
        ed25519::base64_encode(&ed25519::public_key(&SEED))
    )]
}
fn sign_b64(msg: &[u8]) -> String {
    ed25519::base64_encode(&ed25519::sign(&SEED, msg))
}

fn acheck_fixture() -> Vec<u8> {
    // A-Check Rust binary shape: ELF magic + sizeable body.
    let mut v = b"\x7fELF".to_vec();
    v.resize(200_500, 0);
    v
}

fn acheck_asset() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "acheck-rs-aarch64",
        _ => "acheck-rs-x86_64",
    }
}

fn sums_for(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut s = String::new();
    for (name, data) in entries {
        s.push_str(&format!("{}  {}\n", tx::sha256_hex(data), name));
    }
    s.into_bytes()
}

/// Full exact test-tools entry set (ds110 gate) around the two
/// assets a given test actually downloads.
fn full_sums(manifest: &[u8], acheck: &[u8], script: &[u8]) -> Vec<u8> {
    let lic = b"license\n".to_vec();
    sums_for(&[
        ("bench.sh", script),
        ("Check.Place.sh", script),
        ("acheck-rs-x86_64", acheck),
        ("acheck-rs-aarch64", acheck),
        ("YABS-LICENSE", &lic),
        ("IPQuality-LICENSE", &lic),
        ("test-tools-manifest.txt", manifest),
    ])
}

fn mirror_url(asset: &str) -> String {
    format!("{}/{asset}", toolbox::TEST_TOOLS_MIRROR_BASE)
}

// ---------------------------------------------------------- health pure

#[test]
fn legc_valid_public_ip_parity() {
    for ok in [
        "8.8.8.8",
        "1.1.1.1",
        "9.9.9.9",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
    ] {
        assert!(health::valid_public_ip(ok), "{ok}");
    }
    for bad in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd00::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:8.8.8.8",
        "not-an-ip",
        "8.8.8",
        "8.8.8.8/32",
        "",
    ] {
        assert!(!health::valid_public_ip(bad), "{bad}");
    }
    // Body parse: whitespace stripped, family enforced, 4096 cap.
    assert_eq!(
        health::parse_public_ip_body(b" 8.8.4.4\n", Some(false))
            .unwrap()
            .to_string(),
        "8.8.4.4"
    );
    assert!(health::parse_public_ip_body(b"2606:4700::1\n", Some(false)).is_none());
    assert!(health::parse_public_ip_body(b"8.8.4.4\n", Some(true)).is_none());
    assert!(health::parse_public_ip_body(&vec![b' '; 4097], None).is_none());
    assert!(health::parse_public_ip_body(b"10.0.0.1", None).is_none());
}

#[test]
fn legc_structural_gates() {
    let sha = "a".repeat(64);
    let sums = format!("{sha}  acheck-rs-x86_64\n{} *bench.sh\n", "b".repeat(64));
    assert_eq!(
        health::sha256sums_entry(&sums, "acheck-rs-x86_64").unwrap(),
        sha
    );
    assert_eq!(
        health::sha256sums_entry(&sums, "bench.sh").unwrap(),
        "b".repeat(64)
    );
    assert!(health::sha256sums_entry(&sums, "missing.sh").is_none());
    assert!(health::sha256sums_entry("xyz  acheck-rs-x86_64\n", "acheck-rs-x86_64").is_none());

    assert!(health::acheck_elf_ok(&acheck_fixture()).is_ok());
    assert!(health::acheck_elf_ok(b"#!/usr/bin/env python3\n").is_err());
    assert!(health::acheck_elf_ok(&vec![0u8; 200_500]).is_err());

    let bench = format!("#!/bin/bash\n{}\n", "echo hi\n".repeat(200));
    assert!(health::test_script_structural_ok(bench.as_bytes()).is_ok());
    assert!(health::test_script_structural_ok(b"#!/bin/bash\necho hi\n").is_err()); // <1000
    let html = format!("#!/bin/bash\n<html>\n{}\n", "echo hi\n".repeat(200));
    assert!(health::test_script_structural_ok(html.as_bytes()).is_err());
    let sh = format!("#!/bin/sh\n{}\n", "echo hi\n".repeat(200));
    assert!(health::test_script_structural_ok(sh.as_bytes()).is_err());
}

#[test]
fn legc_ip_info_parse_and_verdict() {
    // ipwho.is shape
    let j = r#"{"ip":"8.8.8.8","success":true,"country":"United States","country_code":"US","region":"California","city":"Mountain View","connection":{"asn":15169,"org":"Google LLC","isp":"Google LLC"},"timezone":{"id":"America/Los_Angeles"},"security":{"proxy":false,"vpn":false,"tor":false,"hosting":true}}"#;
    let info = health::parse_ip_info_json(j).unwrap();
    assert_eq!(info.ip, "8.8.8.8");
    assert_eq!(info.country_code, "US");
    assert_eq!(info.timezone, "America/Los_Angeles");
    assert_eq!(info.hosting, Some(true));
    assert_eq!(info.proxy, Some(false));
    let lines = health::ip_quality_lines(&info).join("\n");
    assert!(lines.contains("hosting/datacenter: yes"), "{lines}");
    // ip-api shape with flags
    let j2 = r#"{"status":"success","query":"1.2.3.4","country":"Japan","countryCode":"JP","regionName":"Tokyo","city":"Tokyo","isp":"Example ISP","org":"Example","as":"AS123 Example","timezone":"Asia/Tokyo","proxy":true,"hosting":false,"mobile":false}"#;
    let info2 = health::parse_ip_info_json(j2).unwrap();
    assert_eq!(info2.proxy, Some(true));
    assert!(health::ip_quality_lines(&info2)
        .join("\n")
        .contains("proxy/VPN/Tor: yes"));
    // Unknown flags are reported unknown, never invented.
    let j3 =
        r#"{"ip":"1.2.3.4","country_name":"France","country_code":"FR","org":"AS3215 Orange"}"#;
    let info3 = health::parse_ip_info_json(j3).unwrap();
    assert_eq!(info3.hosting, None);
    assert!(health::ip_quality_lines(&info3)
        .join("\n")
        .contains("unknown"));
    assert!(health::parse_ip_info_json("{}").is_none());
    assert!(health::parse_ip_info_json("not json").is_none());
    assert!(health::org_looks_datacenter("Amazon.com Inc."));
    assert!(!health::org_looks_datacenter("Orange S.A."));
}

#[test]
fn legc_timezone_pure() {
    assert!(health::valid_timezone_name_shape("Asia/Shanghai"));
    assert!(health::valid_timezone_name_shape(
        "America/Argentina/Buenos_Aires"
    ));
    assert!(health::valid_timezone_name_shape("UTC"));
    assert!(health::valid_timezone_name_shape("Etc/GMT+8"));
    for bad in [
        "../etc/passwd",
        "/etc/passwd",
        "Asia//Shanghai",
        "Asia/Shanghai ",
        "",
        "Asia/Shang hai",
        ".hidden",
    ] {
        assert!(!health::valid_timezone_name_shape(bad), "{bad:?}");
    }
    assert_eq!(health::timezone_for_country("cn"), Some("Asia/Shanghai"));
    assert_eq!(health::timezone_for_country("UK"), Some("Europe/London"));
    assert_eq!(health::timezone_for_country("XX"), None);
    let zones = vec![
        "Asia/Shanghai".into(),
        "Asia/Tokyo".into(),
        "Europe/Paris".into(),
    ];
    assert_eq!(
        health::filter_timezones(&zones, "asia"),
        vec!["Asia/Shanghai", "Asia/Tokyo"]
    );
    assert_eq!(health::filter_timezones(&zones, "").len(), 3);
}

// ---------------------------------------------------------- toolbox 1

#[test]
fn legc_acheck_stage_verify_and_refusals() {
    let r = root("acheck");
    let py = acheck_fixture();
    let manifest = b"retrieved_at_utc=2026-12-18T00:00:00Z\nacheck.version=v4.17.1\n".to_vec();
    let sums = full_sums(&manifest, &py, b"#!/bin/bash\necho x\n");
    let keys = test_keys();
    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();

    let mut exec = FakeExec::new();
    exec.files.insert(mirror_url("SHA256SUMS"), sums.clone());
    exec.files
        .insert(mirror_url("SHA256SUMS.sig"), sign_b64(&sums).into_bytes());
    exec.files.insert(mirror_url(acheck_asset()), py.clone());
    exec.files
        .insert(mirror_url("test-tools-manifest.txt"), manifest.clone());
    let tool = toolbox::stage_acheck_with_keys(&r, &mut exec, &key_refs).unwrap();
    assert_eq!(tool.sha256, tx::sha256_hex(&py));
    assert!(tool.argv[0].ends_with("acheck-rs"), "{:?}", tool.argv);
    assert_eq!(tool.argv.len(), 1);
    assert!(tool.notes[0].contains("v4.17.1"), "{:?}", tool.notes);
    assert!(tool.source.contains("test-tools-mirror"), "{}", tool.source);
    // Installed cache copy 0700, staged file is what runs.
    let cache = r.join("etc/ddr/tools/acheck-rs");
    assert_eq!(fs::read(&cache).unwrap(), py);
    assert_eq!(
        fs::metadata(&cache).unwrap().permissions().mode() & 0o777,
        0o700
    );
    tool.cleanup();
    assert!(!tool.path.exists());

    // Bad signature: refuse, nothing installed fresh.
    let r2 = root("acheck-badsig");
    let mut exec2 = FakeExec::new();
    exec2.files.insert(mirror_url("SHA256SUMS"), sums.clone());
    exec2.files.insert(
        mirror_url("SHA256SUMS.sig"),
        sign_b64(b"other").into_bytes(),
    );
    exec2.files.insert(mirror_url(acheck_asset()), py.clone());
    exec2
        .files
        .insert(mirror_url("test-tools-manifest.txt"), manifest.clone());
    // Manifest present, so the bad signature is the only defect:
    // Err must name signature verification, not a missing download.
    let err = toolbox::stage_acheck_with_keys(&r2, &mut exec2, &key_refs).unwrap_err();
    assert!(
        err.to_string().contains("signature verification failed"),
        "{err}"
    );
    assert!(!r2.join("etc/ddr/tools/acheck-rs").exists());

    // Hash mismatch vs signed sums: refuse.
    let r3 = root("acheck-badhash");
    let mut exec3 = FakeExec::new();
    exec3.files.insert(mirror_url("SHA256SUMS"), sums.clone());
    exec3
        .files
        .insert(mirror_url("SHA256SUMS.sig"), sign_b64(&sums).into_bytes());
    let mut tampered = py.clone();
    tampered.push(b'\n');
    exec3.files.insert(mirror_url(acheck_asset()), tampered);
    exec3
        .files
        .insert(mirror_url("test-tools-manifest.txt"), manifest.clone());
    assert!(toolbox::stage_acheck_with_keys(&r3, &mut exec3, &key_refs).is_err());
}

// ---------------------------------------------------------- toolbox 2/3

#[test]
fn legc_mirrored_script_upstream_then_fallback() {
    let keys = test_keys();
    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let script = format!("#!/bin/bash\n{}\n", "echo bench\n".repeat(200)).into_bytes();

    // Upstream bytes matching the pin run live (fixture pin
    // injected; production pin is the hardcoded digest table).
    let r = root("bench-up");
    let mut exec = FakeExec::new();
    exec.files
        .insert(toolbox::BENCH_UPSTREAM_URL.into(), script.clone());
    let tool = toolbox::stage_test_script_with_pin(
        &r,
        &mut exec,
        toolbox::TestScriptKind::Benchmark,
        &key_refs,
        &tx::sha256_hex(&script),
    )
    .unwrap();
    assert!(
        tool.source.contains("pinned SHA-256 match"),
        "{}",
        tool.source
    );
    assert_eq!(tool.sha256, tx::sha256_hex(&script));
    assert_eq!(tool.requires, vec!["wget"]);
    assert_eq!(tool.argv[0], "bash");
    tool.cleanup();

    // Upstream dead -> signed mirror fallback (Check.Place, -I arg).
    let r2 = root("ipq-mirror");
    let manifest = b"retrieved_at_utc=2026-12-18T00:00:00Z\nacheck.version=v4.17.1\n".to_vec();
    let sums = full_sums(&manifest, &acheck_fixture(), &script);
    let mut exec2 = FakeExec::new();
    exec2.files.insert(mirror_url("SHA256SUMS"), sums.clone());
    exec2
        .files
        .insert(mirror_url("SHA256SUMS.sig"), sign_b64(&sums).into_bytes());
    exec2
        .files
        .insert(mirror_url("test-tools-manifest.txt"), manifest);
    exec2
        .files
        .insert(mirror_url("Check.Place.sh"), script.clone());
    let tool2 = toolbox::stage_test_script_with_keys(
        &r2,
        &mut exec2,
        toolbox::TestScriptKind::IpQuality,
        &key_refs,
    )
    .unwrap();
    assert!(
        tool2.source.contains("test-tools-mirror"),
        "{}",
        tool2.source
    );
    assert_eq!(tool2.requires, vec!["whiptail"]);
    assert_eq!(tool2.argv.last().unwrap(), "-I");
    tool2.cleanup();

    // Both dead -> Err, no fake success.
    let r3 = root("bench-dead");
    let mut exec3 = FakeExec::new();
    assert!(toolbox::stage_test_script_with_keys(
        &r3,
        &mut exec3,
        toolbox::TestScriptKind::Benchmark,
        &key_refs,
    )
    .is_err());
}

#[test]
fn legc_upstream_pin_mismatch_falls_back_to_mirror() {
    // 111批: upstream was structural-only. A structurally valid,
    // bash -n-clean upstream script whose SHA-256 differs from the
    // pinned digest must NOT run live; the signed mirror copy runs
    // instead. Fixture bytes cannot match the production pin.
    let keys = test_keys();
    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    // Production pins = live upstream bytes fetched 2026-12-21,
    // byte-identical to the signed mirror copies of the same date.
    assert_eq!(
        toolbox::BENCH_UPSTREAM_SHA256_PIN,
        "fbc7d7ec27f59939ba798f456ed3d31931c6d3d4604a63e6d563b19a4974ae04"
    );
    assert_eq!(
        toolbox::CHECK_PLACE_UPSTREAM_SHA256_PIN,
        "77bc40c1dc1b00af7d809972bf7d3110f5a1d39ef816959cca7283d29c932ed4"
    );
    assert_eq!(
        toolbox::TestScriptKind::Benchmark.pinned_sha256(),
        toolbox::BENCH_UPSTREAM_SHA256_PIN
    );
    assert_eq!(
        toolbox::TestScriptKind::IpQuality.pinned_sha256(),
        toolbox::CHECK_PLACE_UPSTREAM_SHA256_PIN
    );
    let upstream = format!("#!/bin/bash\n{}\n", "echo upstream-new\n".repeat(200)).into_bytes();
    let mirror = format!("#!/bin/bash\n{}\n", "echo mirror-pinned\n".repeat(200)).into_bytes();
    assert_ne!(tx::sha256_hex(&upstream), tx::sha256_hex(&mirror));

    for (kind, url, asset) in [
        (
            toolbox::TestScriptKind::Benchmark,
            toolbox::BENCH_UPSTREAM_URL,
            "bench.sh",
        ),
        (
            toolbox::TestScriptKind::IpQuality,
            toolbox::CHECK_PLACE_UPSTREAM_URL,
            "Check.Place.sh",
        ),
    ] {
        let r = root("pin-mismatch");
        let manifest = b"retrieved_at_utc=2026-12-18T00:00:00Z\nacheck.version=v4.17.1\n".to_vec();
        let sums = full_sums(&manifest, &acheck_fixture(), &mirror);
        let mut exec = FakeExec::new();
        exec.files.insert(url.into(), upstream.clone());
        exec.files.insert(mirror_url("SHA256SUMS"), sums.clone());
        exec.files
            .insert(mirror_url("SHA256SUMS.sig"), sign_b64(&sums).into_bytes());
        exec.files
            .insert(mirror_url("test-tools-manifest.txt"), manifest);
        exec.files.insert(mirror_url(asset), mirror.clone());
        let tool = toolbox::stage_test_script_with_keys(&r, &mut exec, kind, &key_refs).unwrap();
        assert!(
            tool.source.contains("test-tools-mirror"),
            "{kind:?} mismatch must fall back to mirror, got {}",
            tool.source
        );
        assert_eq!(tool.sha256, tx::sha256_hex(&mirror), "{kind:?}");
        assert!(
            tool.notes.iter().any(|n| n.contains("pinned SHA-256")),
            "{kind:?} notes must name the pin mismatch: {:?}",
            tool.notes
        );
        tool.cleanup();
    }

    // Mismatch + mirror dead -> Err, upstream never staged live.
    let r = root("pin-mismatch-dead");
    let mut exec = FakeExec::new();
    exec.files
        .insert(toolbox::BENCH_UPSTREAM_URL.into(), upstream);
    assert!(toolbox::stage_test_script_with_keys(
        &r,
        &mut exec,
        toolbox::TestScriptKind::Benchmark,
        &key_refs,
    )
    .is_err());
}

#[test]
fn legc_execute_staged_reverifies_and_runs() {
    let keys = test_keys();
    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let r = root("exec");
    let marker = r.join("ran.txt");
    let script = format!(
        "#!/bin/bash\necho ran > {}\n{}\n",
        marker.display(),
        "# pad\n".repeat(300)
    )
    .into_bytes();
    let mut exec = FakeExec::new();
    exec.files
        .insert(toolbox::BENCH_UPSTREAM_URL.into(), script.clone());
    let tool = toolbox::stage_test_script_with_pin(
        &r,
        &mut exec,
        toolbox::TestScriptKind::Benchmark,
        &key_refs,
        &tx::sha256_hex(&script),
    )
    .unwrap();
    // Tamper after staging: execute must refuse (sha re-verify).
    fs::write(&tool.path, b"#!/bin/bash\necho evil\n").unwrap();
    assert!(toolbox::execute_staged(&tool, Duration::from_secs(10)).is_err());
    assert!(!marker.exists());
    tool.cleanup();

    // Clean run.
    let mut exec2 = FakeExec::new();
    let script2 = format!(
        "#!/bin/bash\necho ran > {}\n{}\n",
        marker.display(),
        "# pad\n".repeat(300)
    )
    .into_bytes();
    exec2
        .files
        .insert(toolbox::BENCH_UPSTREAM_URL.into(), script2.clone());
    let tool2 = toolbox::stage_test_script_with_pin(
        &r,
        &mut exec2,
        toolbox::TestScriptKind::Benchmark,
        &key_refs,
        &tx::sha256_hex(&script2),
    )
    .unwrap();
    let rc = toolbox::execute_staged(&tool2, Duration::from_secs(10)).unwrap();
    assert_eq!(rc, 0);
    assert!(marker.exists());
    tool2.cleanup();
}

#[test]
fn legc_run_controlled_allowlist() {
    // Arbitrary programs and inline-code shell/python forms
    // refused; only script-file argv shapes are allowed.
    assert!(toolbox::run_controlled(
        &["sh".into(), "-c".into(), "echo hi".into()],
        Duration::from_secs(5),
        false,
    )
    .is_err());
    for argv in [
        vec!["bash", "-c", "echo hi"],
        vec!["python3", "-c", "print(1)"],
        vec!["python3", "-m", "http.server"],
        vec!["bash", "--login"],
        vec!["timedatectl", "status"],
        vec!["timedatectl", "set-timezone"],
    ] {
        let argv: Vec<String> = argv.into_iter().map(String::from).collect();
        assert!(
            toolbox::run_controlled(&argv, Duration::from_secs(5), false).is_err(),
            "{argv:?} must be refused"
        );
    }
    assert!(
        toolbox::run_controlled(&["/tmp/evil".into()], Duration::from_secs(5), false,).is_err()
    );
    let (rc, out) = toolbox::run_controlled(
        &["bash".into(), "-n".into(), "/dev/null".into()],
        Duration::from_secs(5),
        false,
    )
    .unwrap();
    assert_eq!(rc, 0);
    let _ = out;
}

#[test]
fn legc_builtin_benchmark_and_ip_info() {
    let r = root("bench-builtin");
    let mut exec = FakeExec::new();
    // curl -w output for the net leg.
    exec.files
        .insert(toolbox::BENCH_NET_URL.into(), vec![0u8; 1024]);
    exec.stdout
        .insert(toolbox::BENCH_NET_URL.into(), "10000000 0.500 0.020".into());
    let rep = toolbox::run_builtin_benchmark(&r, &mut exec, Some(toolbox::BENCH_NET_URL)).unwrap();
    assert!(rep.cpu_mops > 0.0, "{rep:?}");
    assert!(
        rep.disk_write_mbps > 0.0 && rep.disk_read_mbps > 0.0,
        "{rep:?}"
    );
    assert_eq!(rep.net_down_mbps, Some(160.0));
    assert_eq!(rep.net_latency_ms, Some(20.0));
    assert!(rep.render_lines().join("\n").contains("CPU"));
    // No net URL -> net fields honestly None.
    let mut exec2 = FakeExec::new();
    let rep2 = toolbox::run_builtin_benchmark(&r, &mut exec2, None).unwrap();
    assert_eq!(rep2.net_down_mbps, None);

    let mut exec3 = FakeExec::new();
    exec3.stdout.insert(
        toolbox::IP_INFO_URL.into(),
        r#"{"ip":"8.8.8.8","success":true,"country":"United States","country_code":"US","connection":{"org":"Google LLC"},"timezone":{"id":"America/Los_Angeles"},"security":{"hosting":true,"proxy":false}}"#.into(),
    );
    let info = toolbox::fetch_ip_info(&mut exec3, None).unwrap();
    assert_eq!(info.country_code, "US");
    assert!(toolbox::fetch_ip_info(&mut exec3, Some("not-an-ip")).is_err());
}

// ---------------------------------------------------------- toolbox 8

#[test]
fn legc_public_ip_pref_cache_fast() {
    let r = root("ip8");
    assert_eq!(toolbox::read_ip_pref(&r), IpPref::Dual);
    toolbox::save_ip_pref(&r, IpPref::Ipv6).unwrap();
    assert_eq!(toolbox::read_ip_pref(&r), IpPref::Ipv6);
    // Group/other-writable pref file is distrusted -> dual (Bash gate).
    let pref = r.join("etc/ddr/.ip-pref");
    fs::set_permissions(&pref, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(toolbox::read_ip_pref(&r), IpPref::Dual);
    toolbox::save_ip_pref(&r, IpPref::Ipv4).unwrap();

    let mut exec = FakeExec::new();
    exec.stdout
        .insert("https://api.ipify.org".into(), "8.8.8.8\n".into());
    let ip = toolbox::probe_public_ip(&mut exec, IpPref::Ipv4).unwrap();
    assert_eq!(ip.to_string(), "8.8.8.8");
    // Private answer rejected, next endpoint tried, all bad -> Err.
    let mut exec2 = FakeExec::new();
    exec2
        .stdout
        .insert("https://api.ipify.org".into(), "10.0.0.1\n".into());
    exec2
        .stdout
        .insert("https://ifconfig.me/ip".into(), "1.1.1.1\n".into());
    assert_eq!(
        toolbox::probe_public_ip(&mut exec2, IpPref::Ipv4)
            .unwrap()
            .to_string(),
        "1.1.1.1"
    );
    let mut exec3 = FakeExec::new();
    assert!(toolbox::probe_public_ip(&mut exec3, IpPref::Dual).is_err());

    toolbox::cache_public_ip(&r, ip).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert_eq!(
        toolbox::read_cached_public_ip(&r, IpPref::Ipv4, now)
            .unwrap()
            .to_string(),
        "8.8.8.8"
    );
    // Family mismatch and stale cache refused.
    assert!(toolbox::read_cached_public_ip(&r, IpPref::Ipv6, now).is_none());
    assert!(toolbox::read_cached_public_ip(&r, IpPref::Ipv4, now + 10_000).is_none());

    assert!(!toolbox::read_fast_mode(&r));
    toolbox::save_fast_mode(&r, true).unwrap();
    assert!(toolbox::read_fast_mode(&r));
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.fast-mode"))
            .unwrap()
            .trim(),
        "1"
    );
    let lines = toolbox::download_source_lines().join("\n");
    assert!(lines.contains("test-tools-mirror"), "{lines}");
}

#[test]
fn legc_timezone_apply_restore() {
    let r = root("tz");
    // Fixture zoneinfo with TZif magic.
    for z in ["Asia/Shanghai", "Europe/Paris", "UTC"] {
        let p = r.join("usr/share/zoneinfo").join(z);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut data = b"TZif2".to_vec();
        data.resize(64, 0);
        fs::write(&p, data).unwrap();
    }
    fs::write(r.join("etc/timezone"), "UTC\n").unwrap();
    std::os::unix::fs::symlink("/usr/share/zoneinfo/UTC", r.join("etc/localtime")).unwrap();

    assert_eq!(toolbox::current_timezone(&r), "UTC");
    let zones = toolbox::list_timezones(&r);
    assert!(zones.contains(&"Asia/Shanghai".to_string()), "{zones:?}");
    assert!(toolbox::timezone_plan(&r, "Asia/Shanghai").is_ok());
    assert!(toolbox::timezone_plan(&r, "Asia/Nowhere").is_err());
    assert!(toolbox::timezone_plan(&r, "../etc/passwd").is_err());

    let notes = toolbox::apply_timezone(&r, "Asia/Shanghai", false).unwrap();
    assert!(!notes.is_empty());
    assert_eq!(toolbox::current_timezone(&r), "Asia/Shanghai");
    assert_eq!(
        fs::read_link(r.join("etc/localtime"))
            .unwrap()
            .to_string_lossy(),
        "/usr/share/zoneinfo/Asia/Shanghai"
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/timezone")).unwrap().trim(),
        "Asia/Shanghai"
    );

    toolbox::restore_timezone(&r).unwrap();
    assert_eq!(toolbox::current_timezone(&r), "UTC");
    assert_eq!(
        fs::read_to_string(r.join("etc/timezone")).unwrap().trim(),
        "UTC"
    );
}

#[test]
fn ds110_acheck_mirror_replay_refused() {
    let keys = test_keys();
    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let py = acheck_fixture();
    let bench = b"#!/bin/bash\necho bench\n".to_vec();
    let ipq = b"#!/bin/bash\necho ipq\n".to_vec();
    let lic = b"license\n".to_vec();
    let full = |manifest: &[u8], extra: bool| -> Vec<u8> {
        let mut entries: Vec<(&str, &[u8])> = vec![
            ("bench.sh", &bench),
            ("Check.Place.sh", &ipq),
            ("acheck-rs-x86_64", &py),
            ("acheck-rs-aarch64", &py),
            ("YABS-LICENSE", &lic),
            ("IPQuality-LICENSE", &lic),
            ("test-tools-manifest.txt", manifest),
        ];
        if extra {
            entries.push(("evil.sh", &bench));
        }
        sums_for(&entries)
    };
    let stage_with = |name: &str, manifest: &[u8], sums: Vec<u8>| {
        let r = root(name);
        let mut exec = FakeExec::new();
        exec.files.insert(mirror_url("SHA256SUMS"), sums.clone());
        exec.files
            .insert(mirror_url("SHA256SUMS.sig"), sign_b64(&sums).into_bytes());
        exec.files.insert(mirror_url(acheck_asset()), py.clone());
        exec.files
            .insert(mirror_url("test-tools-manifest.txt"), manifest.to_vec());
        toolbox::stage_acheck_with_keys(&r, &mut exec, &key_refs)
    };
    // Current-shape mirror passes.
    let good = b"retrieved_at_utc=2026-12-18T00:00:00Z\nacheck.version=v4.17.1\n";
    assert!(stage_with("ds110-good", good, full(good, false)).is_ok());
    // Replay: old A-Check version, valid signature.
    let old = b"retrieved_at_utc=2026-12-18T00:00:00Z\nacheck.version=v4.16.0\n";
    assert!(
        stage_with("ds110-oldver", old, full(old, false)).is_err(),
        "downgrade replay accepted"
    );
    // Replay: retrieved before the signing floor.
    let ancient = b"retrieved_at_utc=2020-01-01T00:00:00Z\nacheck.version=v4.17.1\n";
    assert!(stage_with("ds110-ancient", ancient, full(ancient, false)).is_err());
    // Extra entry in signed sums: not the exact test-tools set.
    assert!(
        stage_with("ds110-extra", good, full(good, true)).is_err(),
        "extra SHA256SUMS entry accepted"
    );
    // Missing retrieved_at / version: not trusted to name itself.
    let bare = b"acheck.version=v4.17.1\n";
    assert!(stage_with("ds110-bare", bare, full(bare, false)).is_err());
}

#[test]
fn ds111_timezone_symlink_etc_timezone_roundtrip() {
    // etc/timezone as symlink (incl. dangling): apply must succeed
    // without writing through the link, restore must recreate the
    // exact link instead of writing saved/empty content.
    for (tag, target, real) in [
        ("tzlink", "timezone.real", Some("UTC\n")),
        ("tzdangle", "timezone.missing", None),
    ] {
        let r = root(tag);
        for z in ["Asia/Shanghai", "UTC"] {
            let p = r.join("usr/share/zoneinfo").join(z);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let mut data = b"TZif2".to_vec();
            data.resize(64, 0);
            fs::write(&p, data).unwrap();
        }
        if let Some(c) = real {
            fs::write(r.join("etc").join(target), c).unwrap();
        }
        std::os::unix::fs::symlink(target, r.join("etc/timezone")).unwrap();
        std::os::unix::fs::symlink("/usr/share/zoneinfo/UTC", r.join("etc/localtime")).unwrap();
        toolbox::apply_timezone(&r, "Asia/Shanghai", false)
            .unwrap_or_else(|e| panic!("{tag} apply: {e}"));
        assert!(!r.join("etc/timezone").is_symlink(), "{tag}");
        assert_eq!(
            fs::read_to_string(r.join("etc/timezone")).unwrap().trim(),
            "Asia/Shanghai",
            "{tag}"
        );
        if let Some(c) = real {
            assert_eq!(
                fs::read_to_string(r.join("etc").join(target)).unwrap(),
                c,
                "{tag} link target must not be written through"
            );
        }
        toolbox::restore_timezone(&r).unwrap_or_else(|e| panic!("{tag} restore: {e}"));
        assert_eq!(
            fs::read_link(r.join("etc/timezone"))
                .unwrap()
                .to_string_lossy(),
            target,
            "{tag} restore must recreate symlink"
        );
        let _ = fs::remove_dir_all(&r);
    }
    // Policy text must not claim upstream latest is digest-pinned.
    let lines = toolbox::download_source_lines().join("\n");
    assert!(
        !lines.contains("every candidate must pass SHA-256"),
        "{lines}"
    );
    assert!(lines.contains("upstream"), "{lines}");
}
