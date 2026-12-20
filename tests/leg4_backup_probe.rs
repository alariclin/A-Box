//! Leg4: backup HMAC / recovery key / legacy compat + probes.
//! Reproduced defect: tampering a bundle file AND rehashing
//! manifest.json passed verify+restore (sha256-only, no key).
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
#[path = "../src/domain.rs"]
mod domain;
#[allow(dead_code)]
#[path = "../src/ed25519.rs"]
mod ed25519;
#[allow(dead_code)]
#[path = "../src/jsonc.rs"]
mod jsonc;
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
#[path = "../src/tx.rs"]
mod tx;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("abox-leg4-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn write(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
}

fn seed(r: &Path) -> PathBuf {
    write(r, "etc/ddr/.env", b"CORE='xray'\n");
    let dest = r.join("bundle");
    apply::backup_create(r, &dest).unwrap();
    dest
}

/// Attacker tamper: change file + rehash manifest (the old hole).
fn rehash_tamper(dest: &Path) {
    let evil = b"CORE='evil'\n";
    fs::write(dest.join("etc/ddr/.env"), evil).unwrap();
    let mut m: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dest.join("manifest.json")).unwrap()).unwrap();
    for f in m["files"].as_array_mut().unwrap() {
        if f["path"] == "etc/ddr/.env" {
            f["sha256"] = serde_json::json!(tx::sha256_hex(evil));
            f["size"] = serde_json::json!(evil.len());
        }
    }
    let manifest = format!("{}\n", serde_json::to_string_pretty(&m).unwrap());
    fs::write(dest.join("manifest.json"), &manifest).unwrap();
    // Attacker also recomputes the checksum sidecar; only the
    // keyed HMAC can catch this now.
    fs::write(
        dest.join("manifest.json.sha256"),
        format!("{}  manifest.json\n", tx::sha256_hex(manifest.as_bytes())),
    )
    .unwrap();
    fs::set_permissions(
        dest.join("manifest.json.sha256"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
}

#[test]
fn hmac_known_vector_and_key_lifecycle() {
    // RFC 4231 test case 1
    assert_eq!(
        apply::hmac_sha256_hex(&[0x0b; 20], b"Hi There"),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let r = root("key");
    let dest = seed(&r);
    let key_path = r.join(apply::BACKUP_KEY_REL);
    assert!(key_path.is_file());
    assert_eq!(
        fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Sidecars present, separated recovery key present, no key in bundle.
    assert!(dest.join("manifest.json.hmac").is_file());
    assert!(dest.join("manifest.json.sha256").is_file());
    let separated = r.join(apply::RECOVERY_KEYS_REL).join("bundle.key");
    assert!(separated.is_file());
    assert!(!dest.join("bundle.key").exists());
    // Key stable across creates; export refuses existing dest.
    let k1 = fs::read_to_string(&key_path).unwrap();
    apply::backup_create(&r, &r.join("bundle-b")).unwrap();
    assert_eq!(fs::read_to_string(&key_path).unwrap(), k1);
    let exported = r.join("exported.key");
    let fp = apply::backup_export_recovery_key(&r, &exported).unwrap();
    assert_eq!(fp.len(), 64);
    assert_eq!(fs::read_to_string(&exported).unwrap(), k1);
    assert!(apply::backup_export_recovery_key(&r, &exported).is_err());
    // Verify with root authenticates.
    let lines = apply::backup_verify_with_root(&r, &dest).unwrap();
    assert!(lines[0].contains("auth=hmac"), "{lines:?}");
}

#[test]
fn rehash_tamper_and_stripped_sidecar_refused() {
    let r = root("tamper");
    let dest = seed(&r);
    rehash_tamper(&dest);
    assert!(apply::backup_verify_with_root(&r, &dest).is_err());
    let r2 = root("tamper2");
    // Even with the genuine key installed, rehash tamper fails HMAC.
    write(
        &r2,
        apply::BACKUP_KEY_REL,
        fs::read(r.join(apply::BACKUP_KEY_REL)).unwrap().as_slice(),
    );
    assert!(apply::backup_restore(&r2, &dest).is_err());
    assert!(!r2.join("etc/ddr/.env").exists());

    // Stripping the HMAC sidecar must not downgrade to sha-only.
    let r3 = root("strip");
    let dest3 = seed(&r3);
    fs::remove_file(dest3.join("manifest.json.hmac")).unwrap();
    assert!(apply::backup_verify_with_root(&r3, &dest3).is_err());
    assert!(apply::backup_restore(&r3, &dest3).is_err());

    // Wrong trust key: refuse, never auto-import over it.
    let r4 = root("wrongkey");
    let dest4 = seed(&r4);
    let fresh = root("wrongkey-fresh");
    seed(&fresh); // different key
                  // place genuine recovery key separated in fresh root
    let sep = fresh.join(apply::RECOVERY_KEYS_REL).join("bundle.key");
    fs::create_dir_all(sep.parent().unwrap()).unwrap();
    fs::copy(r4.join(apply::RECOVERY_KEYS_REL).join("bundle.key"), &sep).unwrap();
    fs::set_permissions(&sep, fs::Permissions::from_mode(0o600)).unwrap();
    let opts = apply::BackupAuthOpts {
        confirm_import: true,
        ..Default::default()
    };
    assert!(apply::backup_restore_with_auth(&fresh, &dest4, &opts).is_err());
}

#[test]
fn recovery_import_gates() {
    let r = root("rec");
    let dest = seed(&r);
    let genuine = fs::read(r.join(apply::RECOVERY_KEYS_REL).join("bundle.key")).unwrap();

    // Fresh root, no key anywhere -> refuse.
    let fresh = root("rec-fresh");
    assert!(apply::backup_restore(&fresh, &dest).is_err());

    // Separated recovery key present but unconfirmed -> refuse
    // with fingerprint, and do NOT install the key.
    write(&fresh, "root/A-Box-backup-keys/bundle.key", &genuine);
    let err = apply::backup_restore(&fresh, &dest).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("fingerprint"), "{err}");
    assert!(!fresh.join(apply::BACKUP_KEY_REL).exists());
    assert!(!fresh.join("etc/ddr/.env").exists());

    // Allowlisted fingerprint imports + restores.
    let key_hex = String::from_utf8(genuine.clone()).unwrap();
    let fp = apply::backup_key_fingerprint(key_hex.trim());
    let opts = apply::BackupAuthOpts {
        allowlist: Some(fp),
        ..Default::default()
    };
    apply::backup_restore_with_auth(&fresh, &dest, &opts).unwrap();
    assert!(fresh.join(apply::BACKUP_KEY_REL).is_file());
    assert!(fs::read_to_string(fresh.join("etc/ddr/.env"))
        .unwrap()
        .contains("xray"));

    // Adjacent .key fallback only when separated absent; a
    // present-but-broken separated key fails closed (no fallback).
    let fresh2 = root("rec-adj");
    let adjacent = PathBuf::from(format!("{}.key", dest.display()));
    fs::write(&adjacent, &genuine).unwrap();
    fs::set_permissions(&adjacent, fs::Permissions::from_mode(0o600)).unwrap();
    let opts = apply::BackupAuthOpts {
        confirm_import: true,
        ..Default::default()
    };
    apply::backup_restore_with_auth(&fresh2, &dest, &opts).unwrap();
    let fresh3 = root("rec-broken-sep");
    write(&fresh3, "root/A-Box-backup-keys/bundle.key", b"not-a-key\n");
    assert!(apply::backup_restore_with_auth(&fresh3, &dest, &opts).is_err());
    assert!(!fresh3.join(apply::BACKUP_KEY_REL).exists());
    let _ = fs::remove_file(&adjacent);

    // World-readable key file is unsafe.
    let fresh4 = root("rec-mode");
    write(&fresh4, "root/A-Box-backup-keys/bundle.key", &genuine);
    fs::set_permissions(
        fresh4.join("root/A-Box-backup-keys/bundle.key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(apply::backup_restore_with_auth(&fresh4, &dest, &opts).is_err());
}

#[test]
fn legacy_v3_requires_opt_in_and_v4_manual_refused() {
    let r = root("legacy");
    let v3 = r.join("bundle-v3");
    write(&v3, "etc/ddr/.env", b"CORE='singbox'\n");
    let sha = tx::sha256_hex(b"CORE='singbox'\n");
    write(
        &v3,
        "manifest.json",
        format!("{{\"version\":3,\"files\":[{{\"path\":\"etc/ddr/.env\",\"sha256\":\"{sha}\",\"size\":15}}]}}\n")
            .as_bytes(),
    );
    let lines = apply::backup_verify_with_root(&r, &v3).unwrap();
    assert!(lines[0].contains("legacy-sha256-only"), "{lines:?}");
    // ds120: unauthenticated v3 must not restore by default --
    // relabelling a tampered v4 bundle as v3 (dropping the HMAC
    // sidecar, rehashing) would bypass backup authentication.
    // Explicit operator opt-in only.
    let r2 = root("legacy2");
    let err = apply::backup_restore(&r2, &v3).unwrap_err();
    assert!(err.to_string().contains("--allow-legacy-v3"), "{err}");
    assert!(!r2.join("etc/ddr/.env").exists());
    let opts = apply::BackupAuthOpts {
        allow_legacy_v3: true,
        ..Default::default()
    };
    apply::backup_restore_with_auth(&r2, &v3, &opts).unwrap();
    assert!(fs::read_to_string(r2.join("etc/ddr/.env"))
        .unwrap()
        .contains("singbox"));

    // Hand-made v4 without HMAC: refused (no silent downgrade).
    let v4 = r.join("bundle-v4-manual");
    write(&v4, "etc/ddr/.env", b"CORE='xray'\n");
    let sha = tx::sha256_hex(b"CORE='xray'\n");
    write(
        &v4,
        "manifest.json",
        format!("{{\"version\":4,\"files\":[{{\"path\":\"etc/ddr/.env\",\"sha256\":\"{sha}\",\"size\":12}}]}}\n")
            .as_bytes(),
    );
    assert!(apply::backup_restore(&root("legacy3"), &v4).is_err());
}
