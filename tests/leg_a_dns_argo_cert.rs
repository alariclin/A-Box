//! Leg A integration: DoH dnscrypt wiring (dns.rs), Argo log
//! capture polling (argo_cdn.rs), and XHTTP-CDN SAN extraction
//! (cert.rs) feeding argo_cdn::validate_cdn_cert_facts.

#[allow(dead_code)]
#[path = "../src/argo_cdn.rs"]
mod argo_cdn;
#[allow(dead_code)]
#[path = "../src/cert.rs"]
mod cert;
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
#[path = "../src/safe_open.rs"]
mod safe_open;
#[allow(dead_code)]
#[path = "../src/tx.rs"]
mod tx;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tempdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("abox-legA-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

#[test]
fn doh_apply_off_rollback_round_trip() {
    let root = tempdir("doh");
    let toml = root.join(dns::DNSCRYPT_REL);
    fs::create_dir_all(toml.parent().unwrap()).unwrap();
    fs::write(&toml, "# foreign\nmax_clients = 100\n").unwrap();
    let spec = dns::DnsSpec::from_provider_doh("cloudflare").unwrap();
    dns::apply_dns(&root, &spec).unwrap();
    let merged = fs::read_to_string(&toml).unwrap();
    assert!(merged.contains("server_names = ['cloudflare']"), "{merged}");
    assert!(merged.contains("max_clients = 100"), "{merged}");
    assert!(root.join(dns::DNSCRYPT_SOCKET_DROPIN_REL).exists());
    dns::dns_off(&root).unwrap();
    assert!(!root.join(dns::DROPIN_REL).exists());
    assert!(!root.join(dns::DNSCRYPT_SOCKET_DROPIN_REL).exists());
    dns::dns_rollback(&root).unwrap();
    assert_eq!(
        fs::read_to_string(&toml).unwrap(),
        "# foreign\nmax_clients = 100\n"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn argo_poll_capture_from_log_file() {
    let root = tempdir("argo");
    let log = root.join("argo-vmess.log");
    fs::write(
        &log,
        "2026-12-11T10:06:00Z INF https://new-one-42.trycloudflare.com\n",
    )
    .unwrap();
    let anchor = argo_cdn::log_line_epoch("2026-12-11T10:04:00Z").unwrap();
    let got = argo_cdn::poll_capture_trycloudflare_domain_from_log_file(
        &log,
        anchor,
        argo_cdn::ARGO_CAPTURE_TRIES,
        std::time::Duration::ZERO,
    )
    .unwrap();
    assert_eq!(got.as_deref(), Some("new-one-42.trycloudflare.com"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn extracted_san_facts_feed_validate_cdn_cert_facts() {
    // Real CA-issued leaf via openssl: extraction must produce
    // facts validate_cdn_cert_facts accepts, and a mimicking OU
    // must flip it to rejection through outside_san_dns.
    let root = tempdir("xhttp");
    let run = |args: &[&str]| {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let ca_key = root.join("ca.key");
    let ca_crt = root.join("ca.crt");
    run(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-days",
        "30",
        "-subj",
        "/CN=Origin CA",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_crt.to_str().unwrap(),
    ]);
    let ext = root.join("leaf.ext");
    fs::write(
        &ext,
        "subjectAltName=DNS:cdn.example.invalid\n\
         basicConstraints=critical,CA:FALSE\n\
         extendedKeyUsage=serverAuth\n",
    )
    .unwrap();
    let mk_leaf = |name: &str, subj: &str| -> Vec<u8> {
        let key = root.join(format!("{name}.key"));
        let csr = root.join(format!("{name}.csr"));
        let crt = root.join(format!("{name}.crt"));
        run(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            subj,
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "30",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            crt.to_str().unwrap(),
        ]);
        fs::read(&crt).unwrap()
    };
    let facts_of = |pem: &[u8]| {
        let f = cert::cert_name_facts(pem).unwrap();
        let der = cert::pem_to_der(std::str::from_utf8(pem).unwrap()).unwrap();
        let (nb, na) = cert::validity_epochs(&der).unwrap();
        argo_cdn::CdnCertFacts {
            domain: "cdn.example.invalid".into(),
            san_dns: f.san_dns,
            cn: f.cn,
            san_present: f.san_present,
            outside_san_dns: f.outside_san_dns,
            not_before_epoch: nb,
            not_after_epoch: na,
            now_epoch: nb + 60,
            ssl_server_yes: true,
            is_ca: false,
            issuer: f.issuer,
            subject: f.subject,
            signature_self_signed: cert::cert_cdn_facts(pem).unwrap().signature_self_signed,
            cert_pubkey_sha256: "a".repeat(64),
            key_pubkey_sha256: "a".repeat(64),
        }
    };
    let good = mk_leaf("good", "/CN=cdn.example.invalid");
    let f = facts_of(&good);
    assert_eq!(f.san_dns, ["cdn.example.invalid"]);
    assert!(argo_cdn::validate_cdn_cert_facts(&f).is_ok(), "{f:?}");
    let mimic = mk_leaf(
        "mimic",
        "/CN=cdn.example.invalid/OU=DNS:evil.example.invalid",
    );
    let f = facts_of(&mimic);
    assert_eq!(f.outside_san_dns, ["evil.example.invalid"]);
    assert!(argo_cdn::validate_cdn_cert_facts(&f).is_err());
    let _ = fs::remove_dir_all(&root);
}
