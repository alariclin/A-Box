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
            // Strip a trailing TOML comment after the table header
            // so `[package.metadata.abox] # release` still matches;
            // anything else after the closing bracket is not this
            // table.
            in_abox = match t.find(']') {
                Some(end) => {
                    let rest = t[end + 1..].trim();
                    &t[..=end] == "[package.metadata.abox]"
                        && (rest.is_empty() || rest.starts_with('#'))
                }
                None => false,
            };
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
    // Strict shape: YYYY-MM-DD-<slug> -- separators at fixed
    // positions, a real calendar date, and a non-empty slug that
    // does not start with '-'.
    let b = date.as_bytes();
    let digits = |r: std::ops::Range<usize>| {
        r.clone()
            .all(|i| b[i].is_ascii_digit())
            .then(|| date[r].parse::<u32>().unwrap())
    };
    let (year, month, day) = if date.len() > 11
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'-'
        && !date[11..].starts_with('-')
    {
        (digits(0..4), digits(5..7), digits(8..10))
    } else {
        (None, None, None)
    };
    let (year, month, day) = match (year, month, day) {
        (Some(y), Some(m), Some(d)) if (1..=12).contains(&m) => {
            let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
            let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
                [(m - 1) as usize];
            if d == 0 || d > dim {
                fail(format!("build {build:?} date {y:04}-{m:02}-{d:02} is not a real date"));
            }
            (y, m, d)
        }
        _ => fail(format!(
            "build {build:?} does not match YYYY-MM-DD-<slug> (slug non-empty, not starting with '-')"
        )),
    };
    let date8 = format!("{year:04}{month:02}{day:02}");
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
    if parts.len() != 3 || parts[0] != "0" || parts[1] != "1" || parts[2] != num {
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
