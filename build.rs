//! Version single-source gate (leg A).
//!
//! Cargo.toml is the only place a release number is written:
//!   [package] version = "0.1.<NNN>"          (semver / OTA version)
//!   [package.metadata.abox] build = "YYYY-MM-DD-<slug>-v<NNN>"
//!   [package.metadata.abox] build_epoch = YYYYMMDD<NNN>
//! mirroring the Bash install.sh ABOX_BUILD / ABOX_BUILD_EPOCH.
//!
//! This script re-exports build/build_epoch as ABOX_BUILD /
//! ABOX_BUILD_EPOCH for `env!` in src/state.rs and FAILS THE BUILD
//! if the three disagree, so the surfaces can never drift apart
//! again (they had: Cargo 0.1.0 vs BUILD v193 vs Bash v194).
//! No dependencies: the two metadata lines are parsed directly.

use std::env;
use std::fs;
use std::path::PathBuf;

fn fail(msg: String) -> ! {
    panic!("version single-source gate: {msg} (fix Cargo.toml: version + [package.metadata.abox])");
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let cargo_toml = manifest_dir.join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", cargo_toml.display());
    let text =
        fs::read_to_string(&cargo_toml).unwrap_or_else(|e| fail(format!("read Cargo.toml: {e}")));

    // Extract build / build_epoch from [package.metadata.abox] only,
    // so a stray same-named key elsewhere cannot shadow them.
    let mut in_abox = false;
    let (mut build, mut epoch) = (None::<String>, None::<String>);
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_abox = t == "[package.metadata.abox]";
            continue;
        }
        if !in_abox || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            // N-68: strip a trailing TOML comment (outside quotes)
            // so `build = "..." # release` parses.
            let v = v.trim();
            let v = if let Some(rest) = v.strip_prefix('"') {
                match rest.find('"') {
                    Some(end) => &rest[..end],
                    None => rest,
                }
            } else {
                v.split('#').next().unwrap_or(v).trim()
            };
            match k.trim() {
                "build" => build = Some(v.to_string()),
                "build_epoch" => epoch = Some(v.to_string()),
                _ => {}
            }
        }
    }
    let build = build.unwrap_or_else(|| fail("missing build in [package.metadata.abox]".into()));
    let epoch =
        epoch.unwrap_or_else(|| fail("missing build_epoch in [package.metadata.abox]".into()));
    let version = env::var("CARGO_PKG_VERSION").unwrap();

    // build = YYYY-MM-DD-<slug>-vNNN
    let (date, num) = build
        .rsplit_once("-v")
        .unwrap_or_else(|| fail(format!("build {build:?} does not end in -v<NNN>")));
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        fail(format!("build {build:?} suffix -v{num} is not numeric"));
    }
    let date8: String = date.chars().take(10).filter(|c| *c != '-').collect();
    if date.len() < 11 || date8.len() != 8 || !date8.bytes().all(|b| b.is_ascii_digit()) {
        fail(format!("build {build:?} does not start with YYYY-MM-DD-"));
    }
    // epoch = YYYYMMDDNNN, same date, same NNN (no zero padding).
    if epoch != format!("{date8}{num}") {
        fail(format!(
            "build_epoch {epoch} != {date8}{num} derived from build {build:?}"
        ));
    }
    // version = 0.1.NNN (patch is the build number; OTA downgrade
    // gate compares it as a numeric tuple, so it must be monotonic
    // in the build number).
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3 || parts[2] != num {
        fail(format!(
            "version {version} patch != build number {num} (want 0.1.{num})"
        ));
    }

    // Fault-injection hooks (tx.rs): compiled in for non-release
    // profiles (cargo test / debug) and for explicit
    // --features fault-injection harness builds; a plain
    // release (production) binary has no env kill/ENOSPC gate.
    println!("cargo::rustc-check-cfg=cfg(fault_injection)");
    // H-06: key on the debug flag, not the profile name -- a
    // custom release-like profile must not inherit fault hooks
    // merely for not being named "release".
    if env::var("DEBUG").as_deref() == Ok("true") {
        println!("cargo:rustc-cfg=fault_injection");
    }
    println!("cargo:rustc-env=ABOX_BUILD={build}");
    println!("cargo:rustc-env=ABOX_BUILD_EPOCH={epoch}");
}
