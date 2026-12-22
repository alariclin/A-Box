//! DeepSeek shard-89 manifest regressions: non-string
//! deploy.core/mode must not silently take defaults, the
//! resolved core/mode pair is always checked, and secret-like
//! keys are caught across separator variants.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-ds89-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn run(r: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    c.env_remove("ABOX_RS_ALLOW_LIVE");
    c.env_remove("ABOX_RS_ALLOW_PROD_APPLY");
    c.env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE");
    c.output().unwrap()
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn plan(r: &Path, manifest: &str) -> Output {
    let m = r.join("m.json");
    fs::write(&m, manifest).unwrap();
    run(
        r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--plan",
            "--json",
        ],
    )
}

#[test]
fn ds89_core_mode_must_be_strings() {
    let r = root("types");
    for manifest in [
        r#"{"version":1,"deploy":{"core":123}}"#,
        r#"{"version":1,"deploy":{"core":true}}"#,
    ] {
        let o = plan(&r, manifest);
        assert!(!o.status.success(), "{manifest}: {}", out(&o));
        assert!(
            out(&o).contains("deploy.core must be a string"),
            "{manifest}: {}",
            out(&o)
        );
    }
    for manifest in [
        r#"{"version":1,"deploy":{"mode":123}}"#,
        r#"{"version":1,"deploy":{"mode":["HY2"]}}"#,
    ] {
        let o = plan(&r, manifest);
        assert!(!o.status.success(), "{manifest}: {}", out(&o));
        assert!(
            out(&o).contains("deploy.mode must be a string"),
            "{manifest}: {}",
            out(&o)
        );
    }
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn ds89_resolved_pair_always_checked() {
    let r = root("pair");
    // Single-field / null-field manifests resolve against the
    // xray/ALL defaults and must not deploy illegal topologies.
    for manifest in [
        r#"{"version":1,"deploy":{"mode":"HY2"}}"#,
        r#"{"version":1,"deploy":{"core":"hysteria"}}"#,
        r#"{"version":1,"deploy":{"core":null,"mode":"HY2"}}"#,
        r#"{"version":1,"deploy":{"core":"hysteria","mode":null}}"#,
        r#"{"version":1,"deploy":{"core":"shadowsocks","mode":"HY2"}}"#,
    ] {
        let o = plan(&r, manifest);
        assert!(!o.status.success(), "{manifest}: {}", out(&o));
        assert!(
            out(&o).contains("not a legal topology"),
            "{manifest}: {}",
            out(&o)
        );
    }
    // SOCKS keeps its single legacy-shape error, no pair error.
    let o = plan(&r, r#"{"version":1,"deploy":{"mode":"SOCKS"}}"#);
    assert!(!o.status.success(), "SOCKS: {}", out(&o));
    assert!(out(&o).contains("legacy"), "SOCKS: {}", out(&o));
    assert!(
        !out(&o).contains("not a legal topology"),
        "SOCKS: {}",
        out(&o)
    );
    // Controls: defaults and legal single fields still pass,
    // including a manifest with no deploy section at all.
    for manifest in [
        r#"{"version":1,"deploy":{}}"#,
        r#"{"version":1,"deploy":{"core":"hysteria","mode":"HY2"}}"#,
        r#"{"version":1,"deploy":{"core":"xray"}}"#,
        r#"{"version":1,"deploy":{"mode":"VISION"}}"#,
        r#"{"version":1,"policy":{}}"#,
    ] {
        let o = plan(&r, manifest);
        assert!(o.status.success(), "{manifest}: {}", out(&o));
    }
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn ds89_secret_key_separator_variants() {
    let r = root("secrets");
    for manifest in [
        r#"{"version":1,"deploy":{"core":"xray","private-key":"x"}}"#,
        r#"{"version":1,"deploy":{"core":"xray","nested":{"api-key":"x"}}}"#,
        r#"{"version":1,"deploy":{"core":"xray","private.key":"x"}}"#,
        r#"{"version":1,"deploy":{"core":"xray","api.key":"x"}}"#,
        r#"{"version":1,"deploy":{"core":"xray","api key":"x"}}"#,
        r#"{"version":1,"deploy":{"core":"xray","private key":"x"}}"#,
    ] {
        let o = plan(&r, manifest);
        assert!(!o.status.success(), "{manifest}: {}", out(&o));
        assert!(
            out(&o).contains("secret-like key"),
            "{manifest}: {}",
            out(&o)
        );
    }
    // Whole-word guard and the secrets_file exemption survive
    // normalization. secrets_file must point at a real 0600 JSON
    // object (main.rs validates it beyond the secret-key scan).
    let sf = r.join("secrets.json");
    fs::write(&sf, "{}").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sf, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let sf_manifest = format!(
        r#"{{"version":1,"secrets_file":"{}","deploy":{{"core":"xray"}}}}"#,
        sf.display()
    );
    for manifest in [
        r#"{"version":1,"deploy":{"core":"xray","author":"x","passage":"y"}}"#.to_string(),
        sf_manifest,
    ] {
        let o = plan(&r, &manifest);
        assert!(o.status.success(), "{manifest}: {}", out(&o));
    }
    let _ = fs::remove_dir_all(&r);
}
