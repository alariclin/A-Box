//! v199 batch1 (N-61/N-62/N-66/N-67) CLI regressions.
//! Written before the fixes (red first); unit-level semantics live
//! beside the code in ops.rs / health.rs.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v199b1-{tag}-{}-{n}", std::process::id()));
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

// N-61: default QR polarity is dark-terminal (light modules and
// the quiet zone are filled blocks, dark modules are background);
// --qr-light keeps the old light-terminal polarity. The two
// renderings are exact cell-wise inverses.
#[test]
fn n61_qr_polarity_default_dark_qr_light_old() {
    let r = root("qr");
    let dark = run(&r, &["ops", "qr", "--text", "https://example.com"]);
    assert!(dark.status.success(), "qr default: {}", out(&dark));
    let light = run(
        &r,
        &["ops", "qr", "--text", "https://example.com", "--qr-light"],
    );
    assert!(light.status.success(), "qr --qr-light: {}", out(&light));
    let dark = out(&dark);
    let light = out(&light);
    let dl: Vec<&str> = dark.lines().collect();
    let ll: Vec<&str> = light.lines().collect();
    assert_eq!(dl.len(), ll.len(), "same geometry");
    assert!(!dl.is_empty());
    // Quiet zone: first row is all light modules.
    assert!(
        dl[0].chars().all(|c| c == '\u{2588}'),
        "dark-terminal quiet zone must be filled: {:?}",
        dl[0]
    );
    assert!(
        ll[0].chars().all(|c| c == ' '),
        "light-terminal quiet zone must be blank: {:?}",
        ll[0]
    );
    // Exact inverse, cell by cell.
    for (d, l) in dl.iter().zip(&ll) {
        assert_eq!(d.chars().count(), l.chars().count());
        for (dc, lc) in d.chars().zip(l.chars()) {
            let want = match lc {
                ' ' => '\u{2588}',
                '\u{2588}' => ' ',
                '\u{2580}' => '\u{2584}',
                '\u{2584}' => '\u{2580}',
                other => panic!("unexpected QR cell {other:?}"),
            };
            assert_eq!(dc, want, "polarities must invert exactly");
        }
    }
    // Help names the flag.
    let h = run(&r, &["--help"]);
    assert!(out(&h).contains("--qr-light"), "help: {}", out(&h));
    let _ = fs::remove_dir_all(&r);
}

// N-62: manifest SOCKS is refused with wording that says it is a
// legacy envfile-only shape, manifest deploy does not support it,
// and the socks5 add-on is unaffected. shadowsocks stays usable.
#[test]
fn n62_manifest_socks_legacy_wording_shadowsocks_ok() {
    let r = root("manifest-socks");
    let m = r.join("m.json");
    for core in ["xray", "singbox"] {
        fs::write(
            &m,
            format!(r#"{{"version":1,"deploy":{{"core":"{core}","mode":"SOCKS"}}}}"#),
        )
        .unwrap();
        let o = run(
            &r,
            &[
                "deploy",
                "--manifest",
                m.to_str().unwrap(),
                "--plan",
                "--json",
            ],
        );
        assert!(!o.status.success(), "{core}/SOCKS must refuse: {}", out(&o));
        let s = out(&o);
        assert!(s.contains("legacy"), "wording must say legacy: {s}");
        assert!(
            s.contains("manifest"),
            "wording must name manifest deploy: {s}"
        );
        assert!(
            s.contains("socks5"),
            "wording must say socks5 add-on unaffected: {s}"
        );
    }
    // shadowsocks manifest (fixed in v198) must not regress.
    fs::write(
        &m,
        r#"{"version":1,"deploy":{"core":"shadowsocks","mode":"SS"}}"#,
    )
    .unwrap();
    let o = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--plan",
            "--json",
        ],
    );
    assert!(o.status.success(), "shadowsocks manifest: {}", out(&o));
    let _ = fs::remove_dir_all(&r);
}
