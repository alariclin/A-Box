//! v199 batch3 (N-46/H-20/geo signed mirror) regressions. Red first.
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

use apply::live::{self, RecordExecutor};
use apply::Executor as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);
fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v199b3-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

// ---------- N-46: interface selection ----------
fn vn_doc(ifaces: &[(&str, u64, u64)]) -> String {
    let parts: Vec<String> = ifaces
        .iter()
        .map(|(name, rx, tx)| {
            format!(
                r#"{{"name":"{name}","traffic":{{"month":[{{"date":{{"year":2026,"month":12}},"rx":{rx},"tx":{tx}}}]}}}}"#
            )
        })
        .collect();
    format!(r#"{{"interfaces":[{}]}}"#, parts.join(","))
}

#[test]
fn n46_vnstat_multi_iface_none_refuses_single_ok_named_selects() {
    let multi = vn_doc(&[("lo", 10, 20), ("eth0", 1000, 2000)]);
    // No interface named + several present: refuse visibly, never
    // silently report interfaces[0] (lo) as the quota interface.
    let e = health::parse_vnstat_month(&multi, None, 2026, 12).unwrap_err();
    assert!(
        e.to_string().contains("interface"),
        "error must name the selection problem: {e}"
    );
    // Named selection picks the right one.
    let t = health::parse_vnstat_month(&multi, Some("eth0"), 2026, 12).unwrap();
    assert_eq!((t.rx_bytes, t.tx_bytes), (1000, 2000));
    // Named but absent: visible error.
    assert!(health::parse_vnstat_month(&multi, Some("wlan9"), 2026, 12).is_err());
    // Single interface + None: unchanged behaviour.
    let single = vn_doc(&[("eth0", 7, 8)]);
    let t = health::parse_vnstat_month(&single, None, 2026, 12).unwrap();
    assert_eq!((t.rx_bytes, t.tx_bytes), (7, 8));
}

#[test]
fn n46_default_route_parse_and_vnstat_argv_shape() {
    // /proc/net/route: default (Destination 00000000), lowest metric wins.
    let route =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                 eth1\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
                 eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                 eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
    assert_eq!(
        health::parse_default_route_iface(route).as_deref(),
        Some("eth0")
    );
    assert_eq!(
        health::parse_default_route_iface("Iface\tDestination\n"),
        None
    );
    assert_eq!(health::parse_default_route_iface(""), None);
    // Sandbox injection: <root>/proc/net/route.
    let r = root("route");
    fs::create_dir_all(r.join("proc/net")).unwrap();
    fs::write(r.join("proc/net/route"), route).unwrap();
    assert_eq!(health::default_route_iface(&r).as_deref(), Some("eth0"));
    let _ = fs::remove_dir_all(&r);
    // vnstat argv whitelist: -i <iface> --json accepted, junk refused.
    assert!(live::validate_argv(&["vnstat", "-i", "eth0", "--json"]).is_ok());
    assert!(live::validate_argv(&["vnstat", "--json"]).is_ok());
    for bad in [
        vec!["vnstat", "-i", "--json"],
        vec!["vnstat", "-i", "eth0;rm", "--json"],
        vec!["vnstat", "-i", "-eth0", "--json"],
        vec!["vnstat", "--json", "extra"],
        vec!["vnstat", "-i", "eth0"],
    ] {
        assert!(live::validate_argv(&bad).is_err(), "{bad:?}");
    }
}

// ---------- H-20: notify payload off argv ----------
fn plan_argv_clean(argv: &[String], secrets: &[&str]) {
    for a in argv {
        for s in secrets {
            assert!(!a.contains(s), "argv leaks {s:?}: {argv:?}");
        }
    }
    assert!(
        !argv.iter().any(|a| matches!(
            a.as_str(),
            "--data-urlencode"
                | "--data-raw"
                | "--data-binary"
                | "--data"
                | "-d"
                | "-H"
                | "--header"
                | "-X"
                | "--request"
        ) || a.starts_with("--data")
            || a.starts_with("--header=")),
        "payload options must not ride argv: {argv:?}"
    );
}

#[test]
fn h20_notify_payload_in_config_stdin_not_argv() {
    let evil = "line1\nurl = \"https://evil.example\"\noutput = \"/tmp/pwn\"\r\n\"q\" \\ slash";
    let tg = ops::NotifyMessage::Telegram {
        token: "123456:ABC-DEF_123".into(),
        chat_id: "-100123456".into(),
        text: format!("[A-Box myhost] TitleX\n{evil}"),
    };
    let (argv, config) = ops::notify_curl_plan(&tg, 10).unwrap();
    plan_argv_clean(
        &argv,
        &["-100123456", "TitleX", "myhost", "evil.example", "ABC-DEF"],
    );
    assert!(live::validate_argv(&argv.iter().map(String::as_str).collect::<Vec<_>>()).is_ok());
    // Config carries everything, escaped: no raw newline inside a
    // quoted value can start a new directive.
    assert!(config.contains("chat_id=-100123456"), "{config}");
    assert!(!config.lines().any(|l| l.starts_with("output")), "{config}");
    assert!(
        !config
            .lines()
            .any(|l| l.contains("evil.example") && l.starts_with("url")),
        "{config}"
    );
    assert_eq!(
        config.lines().filter(|l| l.starts_with("url = ")).count(),
        1,
        "{config}"
    );

    let wh = ops::NotifyMessage::Webhook {
        url: "https://hooks.example.com/services/T000/B000/secret-token".into(),
        json_payload: format!(
            "{{\"source\":\"a-box\",\"host\":\"myhost\",\"title\":\"TitleX\",\"body\":\"{}\"}}",
            evil.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        ),
    };
    let (argv, config) = ops::notify_curl_plan(&wh, 10).unwrap();
    plan_argv_clean(
        &argv,
        &["secret-token", "TitleX", "myhost", "hooks.example.com"],
    );
    assert!(
        config.contains("Content-Type: application/json"),
        "{config}"
    );
    assert!(config.contains("TitleX"), "{config}");
    assert_eq!(
        config.lines().filter(|l| l.starts_with("url = ")).count(),
        1,
        "{config}"
    );
    assert!(!config.lines().any(|l| l.starts_with("output")), "{config}");

    let nt = ops::NotifyMessage::Ntfy {
        url: "https://ntfy.example.com/secret-topic".into(),
        title_header: "A-Box TitleX".into(),
        body: format!("@/etc/passwd\n{evil}"),
    };
    let (argv, config) = ops::notify_curl_plan(&nt, 10).unwrap();
    plan_argv_clean(&argv, &["secret-topic", "TitleX", "/etc/passwd"]);
    // data-raw in config: leading @ stays literal, never a file upload.
    assert!(config.contains("data-raw"), "{config}");
    assert!(config.contains("@/etc/passwd"), "{config}");
    assert!(!config.contains("data-binary"), "{config}");
    assert_eq!(
        config.lines().filter(|l| l.starts_with("url = ")).count(),
        1,
        "{config}"
    );
}

#[test]
fn h20_old_notify_argv_shape_refused_by_validator() {
    for bad in [
        vec![
            "curl",
            "-fsS",
            "--max-time",
            "10",
            "--config",
            "-",
            "-X",
            "POST",
            "--data-urlencode",
            "chat_id=-100123",
            "--data-urlencode",
            "text=hi\nthere",
        ],
        vec![
            "curl",
            "-fsS",
            "--config",
            "-",
            "-H",
            "Title: x",
            "--data-raw",
            "body",
        ],
        vec!["curl", "-fsS", "--config=-", "--data-raw={\"a\":1}"],
    ] {
        assert!(
            live::validate_argv(&bad).is_err(),
            "old shape must refuse: {bad:?}"
        );
    }
    // New shape passes; CURL_REFUSED set unchanged.
    assert!(live::validate_argv(&[
        "curl",
        "-fsS",
        "--max-time",
        "10",
        "--max-filesize",
        "1048576",
        "--config",
        "-",
    ])
    .is_ok());
    for bad in [
        vec!["curl", "--config", "/etc/curlrc", "https://x.example/"],
        vec!["curl", "--form", "a=@/etc/passwd", "https://x.example/"],
        vec!["curl", "-T", "/etc/passwd", "https://x.example/"],
        vec!["curl", "--output-dir", "/tmp", "https://x.example/"],
    ] {
        assert!(live::validate_argv(&bad).is_err(), "{bad:?}");
    }
    // RecordExecutor path: plan argv validates + stdin captured.
    let msg = ops::NotifyMessage::Webhook {
        url: "https://hooks.example.com/secret".into(),
        json_payload: "{\"title\":\"T\"}".into(),
    };
    let (argv, config) = ops::notify_curl_plan(&msg, 10).unwrap();
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut exec = RecordExecutor::new();
    exec.run_stdin(&refs, config.as_bytes()).unwrap();
    // argv entry only (the stdin capture entry legitimately
    // holds the config payload).
    assert!(!exec.0[0].contains("secret"), "{:?}", exec.0);
}

// ---------- geo signed mirror ----------
fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out
}
fn field_bytes(no: u64, data: &[u8]) -> Vec<u8> {
    let mut out = varint((no << 3) | 2);
    out.extend(varint(data.len() as u64));
    out.extend(data);
    out
}
fn geosite_fixture() -> Vec<u8> {
    let mut dom = varint(1 << 3);
    dom.extend(varint(2));
    dom.extend(field_bytes(2, b"example.cn"));
    let mut entry = field_bytes(1, b"CN");
    entry.extend(field_bytes(2, &dom));
    field_bytes(1, &entry)
}
fn geoip_fixture() -> Vec<u8> {
    let mut cidr = field_bytes(1, &[203, 0, 113, 0]);
    cidr.extend(varint(2 << 3));
    cidr.extend(varint(24));
    let mut ientry = field_bytes(1, b"CN");
    ientry.extend(field_bytes(2, &cidr));
    field_bytes(1, &ientry)
}

/// Fake download executor: serves `files` by URL basename into the
/// curl -o target; records argv; can fail selected basenames.
struct FakeDl {
    files: std::collections::HashMap<String, Vec<u8>>,
    fail: Vec<String>,
    log: Vec<String>,
}
impl apply::Executor for FakeDl {
    fn log(&self) -> Vec<String> {
        self.log.clone()
    }
    fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> std::io::Result<String> {
        live::validate_argv(argv)?;
        self.log.push(argv.join(" "));
        let url = argv.last().copied().unwrap_or("");
        let base = url.rsplit('/').next().unwrap_or("").to_string();
        if self.fail.iter().any(|f| url.contains(f.as_str())) {
            return Err(std::io::Error::other(format!(
                "fake download failed: {url}"
            )));
        }
        let dest = argv
            .windows(2)
            .find(|w| w[0] == "-o")
            .map(|w| w[1].to_string())
            .ok_or_else(|| std::io::Error::other("no -o"))?;
        let bytes = self
            .files
            .get(&base)
            .ok_or_else(|| std::io::Error::other(format!("fake 404 {url}")))?;
        fs::write(&dest, bytes)?;
        Ok(String::new())
    }
}

fn signed_mirror_files(
    seed: &[u8; 32],
    retrieved: &str,
    tamper_dat: bool,
) -> (std::collections::HashMap<String, Vec<u8>>, String) {
    let geoip = geoip_fixture();
    let geosite = geosite_fixture();
    let manifest = format!(
        "upstream_repo=Loyalsoldier/v2ray-rules-dat\nupstream_tag=202612152204\nupstream_published_at_utc=2026-12-15T22:05:18Z\nretrieved_at_utc={retrieved}\ngeoip.dat.sha256={}\ngeosite.dat.sha256={}\n",
        tx::sha256_hex(&geoip),
        tx::sha256_hex(&geosite)
    );
    let sums = format!(
        "{}  geoip.dat\n{}  geosite.dat\n{}  geo-manifest.txt\n",
        tx::sha256_hex(&geoip),
        tx::sha256_hex(&geosite),
        tx::sha256_hex(manifest.as_bytes())
    );
    let sig = ed25519::base64_encode(&ed25519::sign(seed, sums.as_bytes()));
    let mut served_geoip = geoip.clone();
    if tamper_dat {
        served_geoip[0] ^= 1;
    }
    let mut files = std::collections::HashMap::new();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    // CI `base64` wraps at 76 columns; the client must accept it.
    let wrapped = format!("{}\n{}\n", &sig[..76], &sig[76..]);
    files.insert("SHA256SUMS.sig".into(), wrapped.into_bytes());
    files.insert("geo-manifest.txt".into(), manifest.into_bytes());
    files.insert("geoip.dat".into(), served_geoip);
    files.insert("geosite.dat".into(), geosite);
    let pubkey = ed25519::base64_encode(&ed25519::public_key(seed));
    (files, format!("test-geo:{pubkey}"))
}

const NOW: i64 = 1_766_000_000; // 2025-12-17-ish; retrieved below is fresh vs this? see test

#[test]
fn geo_mirror_signed_install_and_tamper_fallback() {
    // retrieved 2026-12-16T00:33:08Z; now = +1h.
    let now = toolbox::geo_manifest_epoch("2026-12-16T01:33:08Z").unwrap();
    let seed = [9u8; 32];
    let (files, key) = signed_mirror_files(&seed, "2026-12-16T00:33:08Z", false);
    let r = root("geomirror");
    let mut exec = FakeDl {
        files,
        fail: vec![],
        log: vec![],
    };
    let notes = toolbox::geo_update_with_keys(&r, &mut exec, &[&key], now).unwrap();
    let joined = notes.join("\n");
    assert!(
        joined.contains("Ed25519"),
        "signed path must say so: {joined}"
    );
    assert!(
        exec.log.iter().any(|l| l.contains("geo-mirror")),
        "{:?}",
        exec.log
    );
    assert!(r.join("usr/local/share/xray/geoip.dat").is_file());
    let _ = fs::remove_dir_all(&r);

    // Tampered dat byte: mirror bytes refused; falls back to
    // upstream same-origin sha256 with a loud unverified note.
    let (mut files, key) = signed_mirror_files(&seed, "2026-12-16T00:33:08Z", true);
    // Upstream leg serves the same basenames + .sha256sum assets;
    // FakeDl keys by basename, upstream geoip.dat would collide
    // with the tampered mirror one -- serve good bytes upstream by
    // failing mirror dat download instead is a different case, so
    // here upstream .sha256sum matches the TAMPERED bytes only if
    // we recompute: instead assert mirror refusal via notes when
    // upstream also fails.
    files.insert(
        "geoip.dat.sha256sum".into(),
        format!("{}  geoip.dat\n", tx::sha256_hex(&geoip_fixture())).into_bytes(),
    );
    files.insert(
        "geosite.dat.sha256sum".into(),
        format!("{}  geosite.dat\n", tx::sha256_hex(&geosite_fixture())).into_bytes(),
    );
    let r = root("geotamper");
    let mut exec = FakeDl {
        files,
        fail: vec![],
        log: vec![],
    };
    // Upstream geoip.dat basename == tampered bytes, its sha256sum
    // (good hash) mismatches -> whole update fails, nothing installs.
    let res = toolbox::geo_update_with_keys(&r, &mut exec, &[&key], now);
    assert!(
        res.is_err(),
        "tampered mirror + mismatched upstream must fail"
    );
    assert!(!r.join("usr/local/share/xray/geoip.dat").exists());
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn geo_mirror_unreachable_or_stale_falls_back_loud() {
    let now = toolbox::geo_manifest_epoch("2026-12-16T01:33:08Z").unwrap();
    let seed = [9u8; 32];
    // Mirror unreachable (SHA256SUMS download fails): upstream
    // same-origin leg installs, note says NOT signature-verified.
    let (mut files, key) = signed_mirror_files(&seed, "2026-12-16T00:33:08Z", false);
    files.insert(
        "geoip.dat.sha256sum".into(),
        format!("{}  geoip.dat\n", tx::sha256_hex(&geoip_fixture())).into_bytes(),
    );
    files.insert(
        "geosite.dat.sha256sum".into(),
        format!("{}  geosite.dat\n", tx::sha256_hex(&geosite_fixture())).into_bytes(),
    );
    let r = root("geofallback");
    let mut exec = FakeDl {
        files: files.clone(),
        fail: vec!["geo-mirror".into()],
        log: vec![],
    };
    let notes = toolbox::geo_update_with_keys(&r, &mut exec, &[&key], now).unwrap();
    let joined = notes.join("\n");
    assert!(
        joined.contains("not signature-verified") || joined.contains("NOT signature"),
        "fallback must be loud: {joined}"
    );
    assert!(r.join("usr/local/share/xray/geoip.dat").is_file());
    let _ = fs::remove_dir_all(&r);

    // Stale manifest (>30d): mirror refused, fallback loud.
    let (mut files, key) = signed_mirror_files(&seed, "2026-10-01T00:00:00Z", false);
    files.insert(
        "geoip.dat.sha256sum".into(),
        format!("{}  geoip.dat\n", tx::sha256_hex(&geoip_fixture())).into_bytes(),
    );
    files.insert(
        "geosite.dat.sha256sum".into(),
        format!("{}  geosite.dat\n", tx::sha256_hex(&geosite_fixture())).into_bytes(),
    );
    let r = root("geostale");
    let mut exec = FakeDl {
        files,
        fail: vec![],
        log: vec![],
    };
    let notes = toolbox::geo_update_with_keys(&r, &mut exec, &[&key], now).unwrap();
    let joined = notes.join("\n");
    assert!(
        joined.contains("stale") || joined.contains("fresh"),
        "{joined}"
    );
    assert!(
        joined.contains("not signature-verified") || joined.contains("NOT signature"),
        "{joined}"
    );
    let _ = fs::remove_dir_all(&r);
    let _ = NOW;
    let _: &Path = Path::new("/");
}
