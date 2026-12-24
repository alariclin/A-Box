//! ds99: DeepSeek shard-99 probe.rs first截逐项实测夹具。
#[allow(dead_code)]
#[path = "../src/cert.rs"]
mod cert;
#[allow(dead_code)]
#[path = "../src/ed25519.rs"]
mod ed25519;
#[allow(dead_code)]
#[path = "../src/probe.rs"]
mod probe;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;

use serde_json::json;
use std::io::Write;
use std::net::{IpAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn xray_cfg(port: serde_json::Value) -> serde_json::Value {
    json!({"inbounds":[{"tag":"vless","listen":"0.0.0.0","port":port,
        "streamSettings":{"security":"reality","network":"tcp"}}]})
}

#[test]
fn ds99_range_ports_expand_and_wide_range_diagnosed() {
    let t = probe::expected_tls_targets("xray", &xray_cfg(json!("443,8443-8445"))).unwrap();
    let ports: Vec<u16> = t.iter().map(|x| x.port).collect();
    assert_eq!(ports, vec![443, 8443, 8444, 8445]);
    // A huge range must be diagnosed, never silently sampled or
    // expanded into thousands of sequential smoke probes.
    assert!(probe::expected_tls_targets("xray", &xray_cfg(json!("1-1000"))).is_err());
}

#[test]
fn ds99_numeric_port_zero_rejected() {
    assert!(probe::expected_tls_targets("xray", &xray_cfg(json!(0))).is_err());
    assert!(probe::expected_tls_targets("xray", &xray_cfg(json!("0"))).is_err());
}

#[test]
fn ds99_ssh_banner_deadline_not_doubled_by_trickle() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_millis(700));
        let _ = s.write_all(b"S");
        std::thread::sleep(Duration::from_secs(3));
    });
    let start = Instant::now();
    let r = probe::ssh_banner_probe(addr, Duration::from_secs(1));
    assert!(r.is_err(), "{r:?}");
    assert!(
        start.elapsed() < Duration::from_millis(1400),
        "banner probe overran deadline: {:?}",
        start.elapsed()
    );
}

#[test]
fn ds99_ssh_banner_requires_terminator() {
    // EOF without CRLF/LF: truncated identification, not a banner.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6");
    });
    assert!(probe::ssh_banner_probe(addr, Duration::from_secs(2)).is_err());
    // 255 bytes with no terminator (RFC 4253 max incl. CRLF).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut banner = b"SSH-".to_vec();
        banner.resize(255, b'x');
        let _ = s.write_all(&banner);
    });
    assert!(probe::ssh_banner_probe(addr, Duration::from_secs(2)).is_err());
}

#[test]
fn ds99_sshd_config_equals_forms() {
    let text = "Port=2222\nPort = 2200\nPort= 2022\nport =2023\n\
                Port 22\n#Port 9999\nPort==8888\nPortx=7777\nPort \"6666\"\n";
    assert_eq!(
        probe::ssh_ports_from_config(text),
        vec![2222, 2200, 2022, 2023, 22, 6666]
    );
}

#[test]
fn ds99_san_uri_comma_not_dns() {
    // Self-signed fixture: SAN = URI:https://x.invalid/a,DNS:evil.example.com
    // plus DNS:real.example.com. openssl display text renders the
    // URI comma exactly like a separate DNS entry; DER parsing
    // must match only the real dNSName.
    let pem = "-----BEGIN CERTIFICATE-----
MIIDLDCCAhSgAwIBAgIUF+YKAyTGakl6OCSAI0ytgjrjlkwwDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQcmVhbC5leGFtcGxlLmNvbTAeFw0yNjEyMjAwNTI3NTZa
Fw0zNjEyMTcwNTI3NTZaMBsxGTAXBgNVBAMMEHJlYWwuZXhhbXBsZS5jb20wggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCv44u8QJAq7IMQC5PKncNC6vGk
sxMV7wyRyaeUw/ve4vQd48A3lh4E+8HWcAuCg8kE2ptAuvinAKT3+Mek15VEfPGH
UJiJ5jEeAaKvF8CQdybX3wzdsDa7YyUghVXl3kLMeEUYNL0NsBL5OxOubEou3Bt0
Wioh3M+H2u+YrtfNUpM8Yr1mz50yZHIXs22NRd7yfFX+JQBrPpMOCpEa3BCAEFoU
ilUF1ZAmBiRGRBMLkPkLgXc14AxBa5p1FRz5mwbH/b9aomCpBmqiOONvvz0K3QuB
cGkYjAi5HTfUmX3UpqeJ8Yfji1w4BKE4ySgcYZh7UsyJ5ZAfUhBJ+Bqz+UwLAgMB
AAGjaDBmMEUGA1UdEQQ+MDyGKGh0dHBzOi8veC5pbnZhbGlkL2EsRE5TOmV2aWwu
ZXhhbXBsZS5jb22CEHJlYWwuZXhhbXBsZS5jb20wHQYDVR0OBBYEFMkrx0gCsxMI
fR9i1oZoCo0MjkfUMA0GCSqGSIb3DQEBCwUAA4IBAQCnYRASyXtOc4TuWgZvrIQ1
daJOMqW7/qxjD5jLHj7TaklAtXM/j9r6/BJd8VIDHfaqMaxNpkGHoQS8tdp1Angz
ELeFpV00mm0FLZykrtXGLo0HRgZMmDKmAf7H+xh8ujYfgpNF0i8lCPb4y8B8N/8e
sndKGyCShw5085yEzwumK5Lk12IQcnijX1ZTJGa64B3Jel65nkEAXxpFyC+9esqF
Q2b11HKIDyAkth97QaMTBBmQT05gcdASAAowPImbIHjwNeVvIKaTx5n4JTuoqEgQ
KiOC3Eh+FpCvXNq8JLicU9Bl/u8Br889TzyKWfG3WxkOKlc/iGMa/N3SMehydCCB
-----END CERTIFICATE-----";
    assert!(!probe::sni_san_matches_pem("evil.example.com", pem));
    assert!(probe::sni_san_matches_pem("real.example.com", pem));
    assert!(!probe::sni_san_matches_pem("real.example.com", "not a pem"));
}

#[test]
fn ds99_pinned_ip_still_validates_domain_shape() {
    // G8/v207: ephemeral port -- never silently skip on 443 bind.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stream.is_ok() {
                h.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let r = probe::sni_stage1_probe_at(
        "bad_domain.example.com",
        port,
        2,
        false,
        false,
        Some(ip),
        &|_| true,
    );
    assert!(r.is_none());
    let check = probe::sni_openssl_check_at("bad_domain.example.com", ip, port, 2);
    assert_eq!(check.san, Some(false));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "bad domain reached network");
}
