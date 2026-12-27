//! Neon batch-2 regression tests: each test pins one audited defect.
//! Written before the fixes; every test here failed on the pre-fix tree
//! (compile failure for the musl asset API, assertion failures else).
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

use apply::live::{self, FwBackend, FwSpec, RecordExecutor, SvcOutcome};
use apply::Executor as _;
use serde_json::json;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-neon2-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}
/// Run one #[ignore]d inner test of this same binary in a child
/// process with a controlled PATH (ds123: mutating the process-wide
/// PATH via set_var races every parallel test in this binary;
/// a child process gets its own environment).
fn run_inner(name: &str, r: &Path, zip: &Path, path_env: &str) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--ignored", "--nocapture"])
        .env("PATH", path_env)
        .env("DS123_ROOT", r)
        .env("DS123_ZIP", zip)
        .output()
        .unwrap()
}
fn inner_root_zip() -> (PathBuf, PathBuf) {
    (
        PathBuf::from(std::env::var("DS123_ROOT").expect("DS123_ROOT")),
        PathBuf::from(std::env::var("DS123_ZIP").expect("DS123_ZIP")),
    )
}
fn write(root: &Path, rel: &str, data: &[u8], mode: u32) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
}
fn policy_on(r: &Path) {
    write(
        r,
        "etc/ddr/.cn-block-policy.json",
        br#"{"version":1,"cn_block":true,"whitelist_tier":"essential"}"#,
        0o600,
    );
}
// Minimal .dat pair (same protobuf shape as phase5 test).
fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
    out
}
fn field_bytes(no: u64, data: &[u8]) -> Vec<u8> {
    let mut out = varint((no << 3) | 2);
    out.extend(varint(data.len() as u64));
    out.extend(data);
    out
}
fn dat_pair(r: &Path) {
    let mut dom = varint(1 << 3);
    dom.extend(varint(2));
    dom.extend(field_bytes(2, b"example.cn"));
    let mut entry = field_bytes(1, b"CN");
    entry.extend(field_bytes(2, &dom));
    let geosite = field_bytes(1, &entry);
    let mut cidr = field_bytes(1, &[203, 0, 113, 0]);
    cidr.extend(varint(2 << 3));
    cidr.extend(varint(24));
    let mut ientry = field_bytes(1, b"CN");
    ientry.extend(field_bytes(2, &cidr));
    let geoip = field_bytes(1, &ientry);
    write(r, "usr/local/share/xray/geosite.dat", &geosite, 0o644);
    write(r, "usr/local/share/xray/geoip.dat", &geoip, 0o644);
}

// 1) cnblock must parse JSONC core configs (Bash writes comments).
#[test]
fn cnblock_sync_parses_jsonc_configs() {
    let r = root("jsonc");
    policy_on(&r);
    dat_pair(&r);
    write(
        &r,
        "usr/local/etc/xray/config.json",
        b"{\n // xray\n \"inbounds\": [], \"outbounds\": [{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\n /* blk */ \"routing\": {\"rules\": []}\n}\n",
        0o600,
    );
    write(
        &r,
        "etc/sing-box/config.json",
        b"{ // sb\n \"inbounds\": [], \"outbounds\": [{\"type\":\"direct\",\"tag\":\"direct\"}], \"route\": {\"rules\": []} }\n",
        0o600,
    );
    cnblock::sync_configs(&r).unwrap();
    let x = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(x.contains("geosite:cn"), "{x}");
    let s = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(s.contains("abox-cn"), "{s}");
}

// 2) 0600 overwrite must not strip a non-root service owner/group.
#[test]
fn atomic_write_preserves_owner_and_group_read() {
    let r = root("owner");
    let p = r.join("etc/hysteria/config.yaml");
    write(&r, "etc/hysteria/config.yaml", b"old\n", 0o640);
    // chown to a non-root uid/gid (test runner is root in the sandbox;
    // skip the uid half if we cannot chown).
    let cpath = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::chown(cpath.as_ptr(), 1000, 1000) };
    tx::atomic_write(&p, b"new\n", 0o600).unwrap();
    let m = fs::metadata(&p).unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "new\n");
    if rc == 0 {
        assert_eq!(
            (m.uid(), m.gid()),
            (1000, 1000),
            "owner stripped on overwrite"
        );
    }
    assert_ne!(m.mode() & 0o040, 0, "group-read stripped: {:o}", m.mode());
    assert_eq!(m.mode() & 0o007, 0, "other access granted: {:o}", m.mode());
}

// 3a) BusyBox unzip has no -Z1 (and no -j): extraction must fall
// back to -l/-p. The member uses bzip2 (method 12) so the
// pure-Rust extractor refuses as "unsupported" and the unzip
// fallback is really exercised. The fake is reached through the
// cfg(test) seam by absolute path: production resolves bare
// "unzip" in trusted dirs only, so the old PATH-injected fake
// could never run (and mutating process-wide PATH raced parallel
// tests) -- ds123.
#[test]
fn install_zip_with_busybox_unzip() {
    let r = root("busybox");
    let fakebin = r.join("fakebin");
    fs::create_dir_all(&fakebin).unwrap();
    let log = r.join("unzip.log");
    // BusyBox-like unzip: -l and -p only; -Z1/-j are usage errors.
    // Every invocation is logged (path baked in: hardened_command
    // clears the child environment) so the test proves the
    // fallback sequence (-Z1 refused, then -l, then -p) ran.
    let script = format!(
        "#!/usr/bin/env python3\n\
        import sys, zipfile\n\
        args = sys.argv[1:]\n\
        open({log:?}, 'a').write(' '.join(args) + '\\n')\n\
        if any(a.startswith('-Z') or a == '-j' for a in args):\n\
        \x20   sys.stderr.write('unzip: invalid option\\n'); sys.exit(1)\n\
        zf = [a for a in args if a.endswith('.zip')][0]\n\
        z = zipfile.ZipFile(zf)\n\
        if '-l' in args:\n\
        \x20   print('Archive:  ' + zf)\n\
        \x20   print('  Length      Date    Time    Name')\n\
        \x20   print('---------  ---------- -----   ----')\n\
        \x20   [print(f'{{i.file_size:9d}}  2026-01-01 00:00   {{i.filename}}') for i in z.infolist()]\n\
        \x20   print('---------                     -------')\n\
        \x20   print(f'{{sum(i.file_size for i in z.infolist()):9d}}                     {{len(z.infolist())}} files')\n\
        elif '-p' in args:\n\
        \x20   member = [a for a in args if not a.startswith('-') and not a.endswith('.zip')][0]\n\
        \x20   sys.stdout.buffer.write(z.read(member))\n\
        else:\n\
        \x20   sys.exit(1)\n",
        log = log.to_str().unwrap()
    );
    write(&r, "fakebin/unzip", script.as_bytes(), 0o755);
    let zip_path = r.join("xray.zip");
    let py = format!(
        "import zipfile\nz=zipfile.ZipFile({zip_path:?},'w',zipfile.ZIP_BZIP2)\nz.writestr('xray', b'\\x7fELF'+b'x'*124)\nz.writestr('geoip.dat', b'geo')\nz.close()\n",
        zip_path = zip_path.to_str().unwrap()
    );
    assert!(Command::new("python3")
        .arg("-c")
        .arg(py)
        .status()
        .unwrap()
        .success());
    let spec = core::asset_spec(core::CoreKind::Xray, "26.11.9", core::Arch::X86_64).unwrap();
    let fake = fakebin.join("unzip");
    let rep = core::install_core_allow_unverified_with_unzip(
        &r,
        &spec,
        &zip_path,
        fake.to_str().unwrap(),
    )
    .unwrap();
    assert_eq!(rep.bin_rel, "usr/local/bin/xray");
    assert!(r.join("usr/local/bin/xray").exists());
    let calls = fs::read_to_string(&log).unwrap_or_default();
    let lines: Vec<&str> = calls.lines().collect();
    assert!(
        lines.len() >= 3
            && lines[0].contains("-Z1")
            && lines[1].contains("-l")
            && lines[2].contains("-p"),
        "fallback sequence not exercised: {calls}"
    );
}

// 3b) musl hosts must get the musl shadowsocks asset, not gnu.
#[test]
fn musl_asset_selection() {
    let musl = core::asset_spec_libc(
        core::CoreKind::Shadowsocks,
        "1.25.0",
        core::Arch::X86_64,
        core::Libc::Musl,
    )
    .unwrap();
    assert!(
        musl.asset_name.contains("unknown-linux-musl"),
        "{}",
        musl.asset_name
    );
    assert!(musl.url.contains("unknown-linux-musl"), "{}", musl.url);
    let gnu = core::asset_spec_libc(
        core::CoreKind::Shadowsocks,
        "1.25.0",
        core::Arch::Aarch64,
        core::Libc::Gnu,
    )
    .unwrap();
    assert!(
        gnu.asset_name.contains("aarch64-unknown-linux-gnu"),
        "{}",
        gnu.asset_name
    );
}

// 4) routing-state must be written in the unified shape:
//    version stays 1 (apply leg B unified v1: presets +
//    rule_seq + v2-style match arrays, outbounds preserved).
#[test]
fn routing_state_unified_shape_and_migration() {
    let r = root("routing");
    // Pre-existing v1-ish file with a custom rule in manifest shape.
    write(
        &r,
        "etc/ddr/.routing-state",
        br#"{"version":1,"rules":[{"id":"old","match":"keep.example.com","action":"direct","owner":"custom"}]}"#,
        0o600,
    );
    let m = json!({"version":1,"policy":{"cn_block":true,
        "rules":[{"match":"example.com,full:exact.example.org,keyword:kw,geosite:google,203.0.113.0/24","action":"proxy"}]}});
    apply::apply_config(&r, "policy", &m).unwrap();
    let st: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(r.join("etc/ddr/.routing-state")).unwrap())
            .unwrap();
    assert_eq!(st["version"], json!(1), "{st}");
    assert!(
        st["presets"].is_object()
            && st["presets"].get("warp").is_some()
            && st["presets"].get("split").is_some(),
        "{st}"
    );
    assert!(st["rule_seq"].as_u64().unwrap_or(0) >= 1, "{st}");
    let rules = st["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2, "{st}");
    for rule in rules {
        assert!(
            rule["match"].is_array(),
            "match must be unified array: {rule}"
        );
        assert!(rule["domains"].is_array(), "{rule}");
        assert!(rule["order"].is_number(), "{rule}");
        assert!(rule["id"].is_string(), "{rule}");
    }
    let man = rules.iter().find(|x| x["owner"] == "manifest").unwrap();
    let types: Vec<&str> = man["match"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"domain_suffix"), "{man}");
    assert!(
        man["domains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == "example.com"),
        "{man}"
    );
    // Re-apply is idempotent in count (manifest rules replaced).
    apply::apply_config(&r, "policy", &m).unwrap();
    let st2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(r.join("etc/ddr/.routing-state")).unwrap())
            .unwrap();
    assert_eq!(st2["rules"].as_array().unwrap().len(), 2, "{st2}");
}

// 5) hy2 cert paths align with Bash server.crt/server.key.
#[test]
fn hy2_cert_paths_bash() {
    let mut spec = core::DeploySpec {
        mode: "ALL".into(),
        hy2_domain: "hy2.example.com".into(),
        server: "203.0.113.7".into(),
        ..Default::default()
    };
    let mut secrets = core::Secrets::default();
    secrets.fill_missing().unwrap();
    secrets.reality_private_key = "A".repeat(43);
    secrets.reality_public_key = "B".repeat(43);
    // Domain set: ACME block, no self-signed tls paths.
    let yaml = core::hysteria_yaml(&spec, &secrets).unwrap();
    assert!(yaml.contains("acme:"), "{yaml}");
    assert!(!yaml.contains("server.crt"), "{yaml}");
    // No domain: Bash self-signed server.crt/server.key.
    spec.hy2_domain = String::new();
    let yaml = core::hysteria_yaml(&spec, &secrets).unwrap();
    assert!(yaml.contains("cert: /etc/hysteria/server.crt"), "{yaml}");
    assert!(yaml.contains("key: /etc/hysteria/server.key"), "{yaml}");
    assert!(!yaml.contains("acme:"), "{yaml}");
    assert!(!yaml.contains("cert.pem"), "{yaml}");
    spec.hy2_domain = "hy2.example.com".into();
    spec.core = core::CoreKind::SingBox;
    let sb = core::singbox_config(&spec, &secrets).unwrap().to_string();
    assert!(sb.contains("/etc/hysteria/server.crt"), "{sb}");
    assert!(sb.contains("/etc/hysteria/server.key"), "{sb}");
}

// 6) SS blacklist ACL must sync: derive + wire --acl into the unit,
//    and unwire on off.
#[test]
fn ss_acl_sync_wires_unit() {
    let r = root("ssacl");
    policy_on(&r);
    dat_pair(&r);
    write(
        &r,
        "etc/shadowsocks/config.json",
        b"{\"server_port\":8443}\n",
        0o600,
    );
    service::apply_units(&r, &["shadowsocks"], schema::Init::Systemd).unwrap();
    let unit = fs::read_to_string(r.join("etc/systemd/system/shadowsocks.service")).unwrap();
    assert!(
        unit.contains("--acl /etc/ddr/cn-block/ss-cn.acl"),
        "unit: {unit}"
    );
    cnblock::sync_configs(&r).unwrap();
    assert!(r.join("etc/ddr/cn-block/ss-cn.acl").exists());
    let unit = fs::read_to_string(r.join("etc/systemd/system/shadowsocks.service")).unwrap();
    assert!(
        unit.contains("--acl /etc/ddr/cn-block/ss-cn.acl"),
        "unit: {unit}"
    );
    // Off: private-only base ACL stays wired (v229 B3).
    write(
        &r,
        "etc/ddr/.cn-block-policy.json",
        br#"{"version":1,"cn_block":false}"#,
        0o600,
    );
    cnblock::sync_configs(&r).unwrap();
    let unit = fs::read_to_string(r.join("etc/systemd/system/shadowsocks.service")).unwrap();
    assert!(
        unit.contains("--acl /etc/ddr/cn-block/ss-base.acl"),
        "base acl not wired: {unit}"
    );
    assert!(r.join("etc/ddr/cn-block/ss-base.acl").exists());
}

// 7) hy2 acl markers: Bash-shaped acl blocks (file form / inline
//    without our markers / truncated marker) must not duplicate acl:.
#[test]
fn hy2_acl_marker_variants() {
    let policy = json!({"version":1,"cn_block":true,"whitelist_tier":"essential"});
    for text in [
        "listen: :443\nacl:\n  file: /etc/hysteria/abox-cn.acl\n",
        "listen: :443\nacl:\n  inline:\n    - reject(geosite:cn)\n    - reject(geoip:cn)\n",
        "listen: :443\n# A-Box cn-block begin (managed)\nacl:\n  inline:\n    - reject(geosite:cn)\n",
    ] {
        let out = cnblock::inject_hy2_yaml(text, true, &policy)
            .unwrap_or_else(|e| panic!("{text:?}: {e}"));
        assert_eq!(out.matches("\nacl:").count() + out.starts_with("acl:") as usize, 1, "{out}");
        assert!(out.contains("reject(geosite:cn)"), "{out}");
        // Idempotent + strip restores only the base loopback ACL.
        assert_eq!(cnblock::inject_hy2_yaml(&out, true, &policy).unwrap(), out);
        let off = cnblock::inject_hy2_yaml(&out, false, &policy).unwrap();
        assert!(off.contains("reject(127.0.0.0/8)"), "{off}");
        assert!(off.contains("reject(::1/128)"), "{off}");
        assert!(!off.contains("reject(geosite:cn)"), "{off}");
        assert_eq!(off.matches("\nacl:").count(), 1, "{off}");
    }
    // Truly unmanaged acl is still refused.
    assert!(
        cnblock::inject_hy2_yaml("acl:\n  inline:\n    - direct(all)\n", true, &policy).is_err()
    );
}

// 8) envfile parsing aligns with Bash/python shlex.
#[test]
fn envfile_bash_parity() {
    let text = "\u{feff}CORE='xray'\nMODE='ALL'\n   \n\t\n  VLESS_SNI='example.com.'\nHY2_DOMAIN=hy2.example.com\n";
    let env = envfile::parse_env(text);
    assert!(env.problems.is_empty(), "{:?}", env.problems);
    assert_eq!(env.get("CORE"), "xray");
    assert_eq!(env.get("VLESS_SNI"), "example.com.");
    // NBSP is not python-shlex whitespace: one token.
    let env = envfile::parse_env("CORE='xray'\nMODE='ALL'\nHY2_MASQ_URL=a\u{a0}b\n");
    assert!(env.problems.is_empty(), "{:?}", env.problems);
    assert_eq!(env.get("HY2_MASQ_URL"), "a\u{a0}b");
}

// 9) OTA: signature mandatory, seq/version gates, target is
//    usr/local/bin/abox-rs (never etc/ddr/A-Box.sh). The staged
//    unsigned rollout is over: even a newer unsigned package
//    is refused.
#[test]
fn ota_unsigned_no_overwrite_or_downgrade() {
    let r = root("ota");
    let elf = |tag: &str| format!("\x7fELF{tag}\n").into_bytes();
    write(&r, "usr/local/bin/abox-rs", &elf("v2"), 0o755);
    write(&r, "etc/ddr/A-Box.sh", b"legacy\n", 0o755);
    let pkg = r.join("pkg.bin");
    fs::write(&pkg, elf("v1-old")).unwrap();
    let sha = tx::sha256_hex(&elf("v1-old"));
    // seq recorded: no-seq unsigned package refused, untouched.
    write(&r, "etc/ddr/.ota-seq", b"5\n", 0o600);
    write(&r, "etc/ddr/.ota-version", b"2.0.0\n", 0o600);
    let meta = json!({"version":"1.0.0","sha256":sha});
    assert!(apply::apply_ota(&r, &pkg, &meta, 1000).is_err());
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("v2")
    );
    // No seq ever, but version downgrade refused.
    fs::remove_file(r.join("etc/ddr/.ota-seq")).unwrap();
    assert!(apply::apply_ota(&r, &pkg, &meta, 1000).is_err());
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("v2")
    );
    // No seq + newer version + valid seq/expires, still unsigned:
    // refused (mandatory signature), legacy script untouched.
    let meta = json!({"version":"3.0.0","seq":9,"expires":9999999999i64,"sha256":sha});
    let e = apply::apply_ota(&r, &pkg, &meta, 1000).unwrap_err();
    assert!(e.to_string().contains("no signature"), "{e}");
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("v2")
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/A-Box.sh")).unwrap(),
        "legacy\n"
    );
}

// --- batch-2 additions ---

// 10) Trust root must not be env-overridable in production.
// Discriminating case (ds123): the meta is validly signed by an
// attacker key whose public half is offered via the env var; if
// the env were honored the signature would verify, so a
// "signature verification failed" refusal proves it is ignored.
// (The old garbage-key/invalid-signature case could not tell the
// two apart.)
#[test]
fn signing_pubkeys_env_ignored() {
    let r = root("trust");
    write(&r, "etc/ddr/A-Box.sh", b"v1\n", 0o755);
    let pkg = r.join("pkg.sh");
    fs::write(&pkg, b"v2\n").unwrap();
    // Test-only attacker keypair (fixed seed, never a real key).
    let seed = [7u8; 32];
    let attacker_entry = format!(
        "attacker:{}",
        ed25519::base64_encode(&ed25519::public_key(&seed))
    );
    let mut meta = json!({"version":"2.0.0","seq":9,"expires":9999999999i64,
        "arch":std::env::consts::ARCH,
        "sha256":tx::sha256_hex(b"v2\n")});
    let signing_bytes = ed25519::ota_meta_signing_bytes(&meta).unwrap();
    let sig = ed25519::base64_encode(&ed25519::sign(&seed, &signing_bytes));
    // Sanity: the signature really is valid under the attacker key.
    assert!(ed25519::verify_any_entries(
        &[&attacker_entry],
        &signing_bytes,
        &sig
    ));
    meta["signature"] = json!(sig);
    let metaf = r.join("meta.json");
    fs::write(&metaf, meta.to_string()).unwrap();
    for env_val in [attacker_entry.as_str(), "garbage-not-a-key"] {
        let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
            .args([
                "ota",
                "--root",
                r.to_str().unwrap(),
                "--pkg",
                pkg.to_str().unwrap(),
                "--meta",
                metaf.to_str().unwrap(),
                "--require-sig",
                "--json",
            ])
            .env("ABOX_RS_SIGNING_PUBKEYS", env_val)
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "env override honored: {s}");
        assert!(
            !s.contains("pubkey table invalid"),
            "env override honored: {s}"
        );
        assert!(s.contains("signature verification failed"), "{s}");
    }
}

// 11) FAMILIES gains cn-block.
#[test]
fn families_include_cn_block() {
    assert!(schema::FAMILIES.contains(&"cn-block"));
    let paths = schema::family_paths("cn-block", schema::Init::Systemd).unwrap();
    assert!(paths.contains(&"/etc/ddr/cn-block"), "{paths:?}");
    let sha = "a".repeat(64);
    let row = format!("F\tcn-block\t/etc/ddr/cn-block/ss-cn.acl\t{sha}\n");
    assert_eq!(schema::parse_managed(&row).unwrap().len(), 1);
    // derive records ownership for the family.
    let r = root("cnfam");
    dat_pair(&r);
    cnblock::derive_artifacts(&r, "usr/local/share/xray").unwrap();
    let (rows, _) = schema::load_managed(&r).unwrap();
    assert!(rows.iter().any(|x| x.srv == "cn-block"), "{rows:?}");
    let drift = schema::verify_family(&r, "cn-block", schema::Init::Systemd).unwrap();
    assert!(drift.is_clean(), "{drift:?}");
}

// 12) hy2 users sync must not duplicate the auth: block.
#[test]
fn hy2_users_no_duplicate_auth() {
    let r = root("hy2auth");
    write(&r, "etc/hysteria/config.yaml",
        b"listen: :443\ntls:\n  cert: /etc/hysteria/server.crt\n  key: /etc/hysteria/server.key\nauth:\n  type: password\n  password: 'mainpass'\nmasquerade:\n  type: proxy\n", 0o600);
    users::add_user(
        &r,
        "hy2",
        "hy2-in",
        "hysteria2",
        "alice",
        Some("alicepass"),
        None,
    )
    .unwrap();
    users::sync_users(&r, "hy2", "hy2-in").unwrap();
    let y = fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap();
    assert_eq!(y.matches("\nauth:").count(), 1, "{y}");
    assert!(y.contains("type: userpass"), "{y}");
    assert!(!y.contains("mainpass"), "{y}");
    assert!(y.contains("masquerade:"), "{y}");
    // Re-sync idempotent.
    users::sync_users(&r, "hy2", "hy2-in").unwrap();
    assert_eq!(
        fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap(),
        y
    );
}

// 13) firewalld add steps must not swallow real errors.
#[test]
fn firewalld_tolerated_only_already_enabled() {
    let spec = FwSpec::new(&[443], &["203.0.113.7/32".into()]).unwrap();
    let plan = live::generate(FwBackend::Firewalld, &spec);
    for step in &plan.steps {
        assert!(
            !step.tolerate_failure
                || step.tolerate_not_exist_only
                || step.tolerate_already_enabled_only,
            "blanket-tolerated step: {:?}",
            step.argv
        );
    }
    assert!(live::is_already_enabled_error(&std::io::Error::other(
        "Warning: ALREADY_ENABLED: rule already enabled"
    )));
    assert!(!live::is_already_enabled_error(&std::io::Error::other(
        "Error: INVALID_RULE: bad"
    )));
    // A failing firewall-cmd (not already-enabled) surfaces as Err.
    let r = root("fwd");
    let mut rec =
        RecordExecutor::new().fail_on("firewall-cmd", "Error: INVALID_RULE: bad rich rule");
    assert!(live::apply_firewall_live(&r, FwBackend::Firewalld, &spec, &mut rec).is_err());
}

// 14) unit_binary must see through /bin/sh -c 'exec <bin> ...'.
#[test]
fn unit_binary_through_sh_c() {
    let r = root("unitbin");
    write(&r, "bin/sh", b"sh", 0o755);
    write(&r, "etc/systemd/system/xray.service",
        b"[Service]\nExecStart=/bin/sh -c 'exec /usr/local/bin/xray run -config /usr/local/etc/xray/config.json >>/var/log/A-Box-xray.log 2>&1'\n", 0o644);
    let mut rec = RecordExecutor::new();
    let rep = live::systemctl(&r, &mut rec, "start", Some("xray")).unwrap();
    assert!(
        matches!(rep.outcome, SvcOutcome::Skipped(ref s) if s.contains("binary not installed")),
        "{rep:?}"
    );
    assert!(rec.log().is_empty());
}

// 15) do_apply deploy is atomic: a late failure leaves state untouched.
#[test]
fn do_apply_deploy_atomic() {
    let r = root("atomic");
    write(&r, "etc/ddr/.env", b"CORE='xray'\nMODE='ALL'\n", 0o600);
    // Block the hy2 config write: config.yaml is a directory.
    fs::create_dir_all(r.join("etc/hysteria/config.yaml")).unwrap();
    let m = r.join("manifest.json");
    fs::write(&m, r#"{"version":1,"deploy":{"core":"xray","mode":"ALL","server":"203.0.113.7","ports":{"vless":8443}},"policy":{"cn_block":true}}"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args([
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--root",
            r.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.env")).unwrap(),
        "CORE='xray'\nMODE='ALL'\n",
        ".env mutated despite failed deploy"
    );
    assert!(
        !r.join("etc/ddr/.cn-block-policy.json").exists(),
        "policy written despite failed deploy"
    );
    assert!(
        !r.join("usr/local/etc/xray/config.json").exists(),
        "xray config written despite failed deploy"
    );
}

// 16) nft native detection must not misjudge docker/compat/own tables.
#[test]
fn nft_native_no_misjudge() {
    // Docker bridge + iptables-nft compat: not native host firewall.
    let docker = "table bridge nat {\n chain PREROUTING {\n  type nat hook prerouting priority -100; policy accept;\n }\n}\n\
        table ip filter {\n chain INPUT {\n  type filter hook input priority 0; policy accept;\n }\n chain DOCKER {\n }\n}\n";
    assert!(!live::nft_ruleset_is_native(docker));
    // Our own table alone is not proof of a native backend.
    let own = "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n }\n}\n";
    assert!(!live::nft_ruleset_is_native(own));
    // firewalld's table alone likewise.
    let fwd = "table inet firewalld {\n chain filter_INPUT {\n  type filter hook input priority 0; policy accept;\n }\n}\n";
    assert!(!live::nft_ruleset_is_native(fwd));
    // Genuine native inet filter with input base chain: native.
    let native = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n";
    assert!(live::nft_ruleset_is_native(native));
}

// --- P0/P1 optimizations ---

// 17) atomic_write_owned: a NEW service config lands owned by the
//     service account at write time (no root-owned 0600 window),
//     unlike plain atomic_write which can only preserve an owner
//     that already exists.
#[test]
fn atomic_write_owned_new_file() {
    let r = root("owned");
    let p = r.join("etc/sing-box/config.json");
    let owner = if unsafe { libc::geteuid() } == 0 {
        (1000, 1000)
    } else {
        (unsafe { libc::geteuid() }, unsafe { libc::getegid() })
    };
    tx::atomic_write_owned(&p, b"{}\n", 0o600, Some(owner)).unwrap();
    let m = fs::metadata(&p).unwrap();
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!((m.uid(), m.gid()), (1000, 1000));
    }
    assert_eq!(m.mode() & 0o777, 0o600);
    // Tx::write_owned composes with rollback.
    let mut t = tx::Tx::begin(&r).unwrap();
    t.write_owned(
        "etc/sing-box/config.json",
        b"{\"x\":1}\n",
        0o600,
        Some(owner),
    )
    .unwrap();
    t.rollback().unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "{}\n");
    let m = fs::metadata(&p).unwrap();
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!((m.uid(), m.gid()), (1000, 1000), "rollback lost owner");
    }
}

// 18) Pure-Rust zip extraction: stored + deflated members, CRC
//     verified, duplicates/corruption refused, and install works
//     with no unzip binary on PATH at all (child process, ds123).
#[test]
fn zip_pure_rust_extract() {
    let r = root("zippure");
    let zip_path = r.join("xray.zip");
    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let mut elf = b"\x7fELF".to_vec();
    elf.extend(&payload);
    fs::write(r.join("payload.bin"), &elf).unwrap();
    let py = format!(
        "import zipfile\n\
         data=open({payload:?},'rb').read()\n\
         z=zipfile.ZipFile({zip_path:?},'w',zipfile.ZIP_DEFLATED)\n\
         z.writestr('./xray', data)\n\
         z.writestr('geoip.dat', b'geo'*100)\n\
         z.close()\n",
        payload = r.join("payload.bin").to_str().unwrap(),
        zip_path = zip_path.to_str().unwrap()
    );
    assert!(Command::new("python3")
        .arg("-c")
        .arg(py)
        .status()
        .unwrap()
        .success());
    let bytes = fs::read(&zip_path).unwrap();
    let got = core::zip_extract_member(&bytes, "xray").unwrap();
    assert_eq!(got, elf);
    assert!(core::zip_extract_member(&bytes, "missing").is_err());
    // Precise deflate corruption: flip a byte inside the xray
    // member's compressed stream (local header is 30 bytes +
    // name + extra), not an arbitrary midpoint of the file.
    let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
    let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
    let data_off = 30 + name_len + extra_len;
    let mut bad = bytes.clone();
    bad[data_off + 2] ^= 0xff;
    let e = core::zip_extract_member(&bad, "xray").unwrap_err();
    let msg = e.to_string();
    assert!(
        msg.contains("inflate") || msg.contains("CRC32") || msg.contains("size mismatch"),
        "corrupt deflate stream must fail member verification, got: {msg}"
    );
    // Precise CRC corruption: stored member, flip one payload
    // byte; size still matches, so CRC32 must be what refuses.
    let stored_path = r.join("stored.zip");
    let marker = "stored-member-payload-0123456789";
    let py = format!(
        "import zipfile\nz=zipfile.ZipFile({stored_path:?},'w',zipfile.ZIP_STORED)\nz.writestr('xray', {marker:?}*4)\nz.close()\n",
        stored_path = stored_path.to_str().unwrap(),
        marker = marker
    );
    assert!(Command::new("python3")
        .arg("-c")
        .arg(py)
        .status()
        .unwrap()
        .success());
    let stored = fs::read(&stored_path).unwrap();
    assert_eq!(
        core::zip_extract_member(&stored, "xray").unwrap(),
        marker.repeat(4).into_bytes()
    );
    let pos = stored
        .windows(marker.len())
        .position(|w| w == marker.as_bytes())
        .unwrap();
    let mut bad = stored.clone();
    bad[pos + 3] ^= 0xff;
    let e = core::zip_extract_member(&bad, "xray").unwrap_err();
    assert!(
        e.to_string().contains("CRC32 mismatch"),
        "stored payload flip must fail CRC, got: {e}"
    );
    // Duplicate members refused, exact and ./-normalized alike.
    for (tag, a, b) in [
        ("dup_exact", "xray", "xray"),
        ("dup_norm", "./xray", "xray"),
    ] {
        let dup_path = r.join(format!("{tag}.zip"));
        let py = format!(
            "import zipfile, warnings\nwarnings.filterwarnings('ignore')\nz=zipfile.ZipFile({dup_path:?},'w')\nz.writestr({a:?}, b'one')\nz.writestr({b:?}, b'two')\nz.close()\n",
            dup_path = dup_path.to_str().unwrap()
        );
        assert!(Command::new("python3")
            .arg("-c")
            .arg(py)
            .status()
            .unwrap()
            .success());
        let dup = fs::read(&dup_path).unwrap();
        let e = core::zip_extract_member(&dup, "xray").unwrap_err();
        assert!(
            e.to_string().contains("found 2 times"),
            "{tag}: duplicate member must be refused, got: {e}"
        );
    }
    // Install with an empty PATH (no unzip anywhere), in a child
    // process so the process-wide PATH is never mutated.
    let empty = r.join("emptybin");
    fs::create_dir_all(&empty).unwrap();
    let out = run_inner(
        "ds123_empty_path_install_inner",
        &r,
        &zip_path,
        empty.to_str().unwrap(),
    );
    assert!(
        out.status.success(),
        "inner failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(r.join("usr/local/bin/xray")).unwrap(), elf);
}

#[test]
#[ignore = "child-process half of zip_pure_rust_extract"]
fn ds123_empty_path_install_inner() {
    let (r, zip_path) = inner_root_zip();
    // Prove PATH really has no unzip in this child.
    assert!(Command::new("unzip").arg("-v").output().is_err());
    let spec = core::asset_spec(core::CoreKind::Xray, "26.11.9", core::Arch::X86_64).unwrap();
    core::install_core_allow_unverified(&r, &spec, &zip_path).unwrap();
    assert_eq!(
        fs::read(r.join("usr/local/bin/xray")).unwrap(),
        fs::read(r.join("payload.bin")).unwrap()
    );
}

// 19) musl asset selection covers sing-box too.
#[test]
fn musl_singbox_asset() {
    let musl = core::asset_spec_libc(
        core::CoreKind::SingBox,
        "1.14.8",
        core::Arch::X86_64,
        core::Libc::Musl,
    )
    .unwrap();
    assert!(
        musl.asset_name.contains("linux-amd64-musl"),
        "{}",
        musl.asset_name
    );
    let gnu = core::asset_spec_libc(
        core::CoreKind::SingBox,
        "1.14.8",
        core::Arch::X86_64,
        core::Libc::Gnu,
    )
    .unwrap();
    assert!(!gnu.asset_name.contains("musl"), "{}", gnu.asset_name);
}

// 20) firewalld: ALREADY_ENABLED tolerated, other errors surface
//     (empirical pair; invalid half also covered above).
#[test]
fn firewalld_already_enabled_tolerated() {
    let r = root("fwdok");
    let spec = FwSpec::new(&[443], &["203.0.113.7/32".into()]).unwrap();
    // ALREADY_ENABLED on the ADD steps is tolerated (legacy-drop
    // remove steps in the same apply succeed normally).
    let mut rec = RecordExecutor::new()
        .fail_on(
            "firewall-cmd --add-rich-rule",
            "Warning: ALREADY_ENABLED: rich rule already enabled",
        )
        .fail_on(
            "firewall-cmd --permanent --add-rich-rule",
            "Warning: ALREADY_ENABLED: rich rule already enabled",
        );
    live::apply_firewall_live(&r, FwBackend::Firewalld, &spec, &mut rec).unwrap();
}

// --- final batch ---

// 21) OpenRC service routing: svc/service live actions on an
//     OpenRC root must go through rc-service/rc-update, never
//     systemctl. (Record executor: exec log is in the JSON detail.)
#[test]
fn openrc_service_routing() {
    let r = root("openrcsvc");
    write(
        &r,
        "etc/init.d/xray",
        b"#!/sbin/openrc-run\ncommand=\"/usr/local/bin/xray\"\n",
        0o755,
    );
    write(&r, "usr/local/bin/xray", b"\x7fELFbin", 0o755);
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args([
            "svc",
            "--action",
            "start",
            "--unit",
            "xray",
            "--root",
            r.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{s}");
    assert!(s.contains("rc-service xray start"), "{s}");
    assert!(!s.contains("systemctl"), "{s}");
    // is-active maps to OpenRC status.
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args([
            "svc",
            "--action",
            "is-active",
            "--unit",
            "xray",
            "--root",
            r.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(s.contains("rc-service xray status"), "{s}");
}

// 22) Ownership refresh: cn-block sync / users sync edit configs,
//     so recorded hashes must be refreshed or verify drifts.
#[test]
fn ownership_refresh_after_sync() {
    let r = root("ownrefresh");
    policy_on(&r);
    dat_pair(&r);
    write(&r, "usr/local/bin/xray", b"\x7fELFbin", 0o755);
    write(&r, "usr/local/etc/xray/config.json",
        br#"{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[]}}"#, 0o600);
    service::apply_units(&r, &["xray"], schema::Init::Systemd).unwrap();
    cnblock::sync_configs(&r).unwrap();
    let drift = schema::verify_family(&r, "xray", schema::Init::Systemd).unwrap();
    assert!(drift.is_clean(), "xray drift after cn sync: {drift:?}");
    // users sync on hy2 refreshes hysteria ownership.
    write(&r, "usr/local/bin/hysteria", b"\x7fELFbin", 0o755);
    write(
        &r,
        "etc/hysteria/config.yaml",
        b"listen: :443\nauth:\n  type: password\n  password: 'x'\n",
        0o600,
    );
    service::apply_units(&r, &["hysteria"], schema::Init::Systemd).unwrap();
    users::add_user(&r, "hy2", "hy2-in", "hysteria2", "alice", Some("pw"), None).unwrap();
    users::sync_users(&r, "hy2", "hy2-in").unwrap();
    let drift = schema::verify_family(&r, "hysteria", schema::Init::Systemd).unwrap();
    assert!(
        drift.is_clean(),
        "hysteria drift after users sync: {drift:?}"
    );
}

// 23) uninstall_full: drifted files keep etc/ddr (ownership proof),
//     shortcut/logs removed regardless of keep_state.
#[test]
fn uninstall_full_keeps_state_on_drift() {
    let r = root("unfull");
    write(&r, "usr/local/bin/xray", b"\x7fELFbin", 0o755);
    write(&r, "usr/local/etc/xray/config.json", b"{}", 0o600);
    write(&r, "etc/ddr/.env", b"CORE='xray'\n", 0o600);
    write(&r, "usr/local/bin/A-Box", b"#!/bin/sh\n", 0o755);
    write(&r, "var/log/A-Box-xray.log", b"log", 0o644);
    service::apply_units(&r, &["xray"], schema::Init::Systemd).unwrap();
    // Drift the config after recording.
    write(
        &r,
        "usr/local/etc/xray/config.json",
        b"{\"user\":true}",
        0o600,
    );
    let mut exec = RecordExecutor::new();
    let opts = uninstall::UninstallOpts {
        force: false,
        force_family: false,
        keep_state: false,
        preserve: Vec::new(),
    };
    let rep = uninstall::uninstall_full(&r, schema::Init::Systemd, &opts, &mut exec).unwrap();
    assert!(!rep.kept_drifted.is_empty(), "{rep:?}");
    assert!(
        r.join("etc/ddr/.managed-core-files.tsv").exists(),
        "manifest deleted despite drifted kept files"
    );
    assert!(r.join("usr/local/etc/xray/config.json").exists());
    assert!(!r.join("usr/local/bin/A-Box").exists(), "shortcut kept");
    assert!(!r.join("var/log/A-Box-xray.log").exists(), "log kept");
    // Clean full uninstall (force) removes state.
    let opts = uninstall::UninstallOpts {
        force: true,
        force_family: false,
        keep_state: false,
        preserve: Vec::new(),
    };
    uninstall::uninstall_full(&r, schema::Init::Systemd, &opts, &mut exec).unwrap();
    assert!(!r.join("etc/ddr").exists());
}

// 24) UFW: every rule prepended in reverse execution order
//     (final order SSH/allows/denies). `insert 1` is not
//     equivalent: S1 dry-run (N21) proved it fails on an empty
//     rule set and for v6 rules; `prepend` works in both.
#[test]
fn ufw_insert_positions() {
    let spec = FwSpec::new(&[443], &["203.0.113.7/32".into()]).unwrap();
    let plan = live::generate(FwBackend::Ufw, &spec);
    assert!(!plan.steps.is_empty());
    for step in &plan.steps {
        assert_eq!(step.argv[0], "ufw", "{:?}", step.argv);
        // ds72: SSH delete+re-prepend steps carry --force delete;
        // every rule-adding step is a prepend. b20: SSH-copy
        // retirement is a `ufw status numbered` probe step (the
        // numbered deletes run from it), never a rule add.
        if step.argv == ["ufw", "status", "numbered"] {
            continue;
        }
        if step.argv.get(2).map(String::as_str) == Some("delete") {
            assert_eq!(step.argv[1], "--force", "{:?}", step.argv);
        } else {
            assert_eq!(step.argv[1], "prepend", "{:?}", step.argv);
        }
        assert!(!step.argv.iter().any(|a| a == "insert"), "{:?}", step.argv);
    }
    let joined: Vec<String> = plan.steps.iter().map(|s| s.argv.join(" ")).collect();
    let first_deny = joined.iter().position(|s| s.contains(" deny ")).unwrap();
    let last_allow = joined.iter().rposition(|s| s.contains(" allow ")).unwrap();
    assert!(first_deny < last_allow, "{joined:?}");
    // b20: the last rule-adding step re-prepends the SSH allow
    // (abox-ssh-final); a status-numbered retirement probe ends
    // the plan.
    let last_add = joined
        .iter()
        .rev()
        .find(|s| s.contains(" prepend "))
        .unwrap();
    assert!(
        last_add.contains("22/tcp") && last_add.contains("abox-ssh-final"),
        "{joined:?}"
    );
    assert_eq!(joined.last().unwrap(), "ufw status numbered", "{joined:?}");
}

// 25) hy2 user links percent-encode login/secret/sni/name.
#[test]
fn hy2_link_encoding() {
    let r = root("hy2link");
    // ds115: pin-less insecure links are refused; fixture cert
    // (self-signed, test-only) so the pin leg can run.
    write(
        &r,
        "etc/hysteria/server.crt",
        b"-----BEGIN CERTIFICATE-----\nMIIBSDCB+6ADAgECAhQIYBPH0qgJkcMEYbitLAVHKszv8jAFBgMrZXAwGjEYMBYG\nA1UEAwwPaHkyLmV4YW1wbGUuY29tMB4XDTI2MTIyMjEyMjAzOFoXDTM2MTIxOTEy\nMjAzOFowGjEYMBYGA1UEAwwPaHkyLmV4YW1wbGUuY29tMCowBQYDK2VwAyEA6lex\ncI0YIgNj9SYGO6La32jMP1dSnC8BrEe607KxOI+jUzBRMB0GA1UdDgQWBBRis5OP\nVgbMbEi9K1s73YPVNNk4CTAfBgNVHSMEGDAWgBRis5OPVgbMbEi9K1s73YPVNNk4\nCTAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAO7xFfTnGjFI6Vrcf7O5UtRvMFWt\n9SZvDzSoo4ZkXx6/1tvmI/Nmd7sJ3vOcqSBb6YQi0iFzq8IzX+zRhMNwMQ0=\n-----END CERTIFICATE-----\n",
        0o644,
    );
    users::add_user(
        &r,
        "hy2",
        "hy2-in",
        "hysteria2",
        "alice",
        Some("p@ss:w/rd?x"),
        None,
    )
    .unwrap();
    let links = users::user_links(
        &r,
        "hy2",
        "hy2-in",
        "203.0.113.7",
        443,
        "hy2.example.com",
        "",
        "",
    )
    .unwrap();
    assert_eq!(links.len(), 1);
    let l = &links[0];
    assert!(!l.contains("p@ss"), "{l}");
    assert!(l.contains("p%40ss%3Aw%2Frd%3Fx"), "{l}");
    assert!(l.contains("#A-Box-alice"), "{l}");
    // Exactly one '@' (host separator) in the authority.
    let authority = l
        .split("://")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .split('?')
        .next()
        .unwrap();
    assert_eq!(authority.matches('@').count(), 1, "{l}");
}

// 26) ip6tables gating: no v6 sources + no IPv6 on the host =>
//     no ip6tables steps; v6 source present => v6 steps run.
#[test]
fn ip6tables_gating() {
    let r = root("ip6gate");
    let spec = FwSpec::new(&[443], &["203.0.113.7/32".into()]).unwrap();
    let mut rec = RecordExecutor::new();
    live::apply_firewall_live(
        &r,
        FwBackend::Iptables(live::IptablesVariant::Unknown),
        &spec,
        &mut rec,
    )
    .unwrap();
    assert!(
        rec.log().iter().all(|l| !l.contains("ip6tables")),
        "ip6tables ran with no v6: {:?}",
        rec.log()
    );
    assert!(
        rec.log().iter().any(|l| l.contains("iptables-restore")),
        "{:?}",
        rec.log()
    );
    let spec6 = FwSpec::new(&[443], &["2001:db8::1/128".into()]).unwrap();
    let mut rec = RecordExecutor::new();
    live::apply_firewall_live(
        &r,
        FwBackend::Iptables(live::IptablesVariant::Unknown),
        &spec6,
        &mut rec,
    )
    .unwrap();
    assert!(
        rec.log().iter().any(|l| l.contains("ip6tables")),
        "{:?}",
        rec.log()
    );
}
