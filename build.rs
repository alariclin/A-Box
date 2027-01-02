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

    // A-UI frontend assets: LZSS-compressed at build time so the
    // embedded panel text costs ~40% of its plain size in the
    // binary (aarch64 size gate). Sources stay plain/editable in
    // src/aui_assets/; decoder is aui_web::inflate.
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    for name in ["index.html", "app.css", "app.js"] {
        let src = manifest_dir.join("src/aui_assets").join(name);
        println!("cargo:rerun-if-changed={}", src.display());
        let data = fs::read(&src).unwrap_or_else(|e| fail(format!("read {name}: {e}")));
        // Strip per-line indentation (outside any string literal
        // in these assets) before compressing.
        let text = String::from_utf8_lossy(&data);
        if name == "app.js" {
            let min = minify_js(&text);
            fs::write(out_dir.join(format!("{name}.lz")), lzss(min.as_bytes()))
                .unwrap_or_else(|e| fail(format!("write {name}.lz: {e}")));
            continue;
        }
        let mut min: String = text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        // CSS/HTML only: punctuation-adjacent spaces carry no
        // meaning there (JS strings could contain them).
        if name != "app.js" {
            for (from, to) in [
                (" {", "{"),
                ("{ ", "{"),
                (" }", "}"),
                ("; ", ";"),
                (": ", ":"),
                (", ", ","),
                ("> <", "><"),
                (";}", "}"),
                (" :", ":"),
                ("( ", "("),
                (" )", ")"),
            ] {
                min = min.replace(from, to);
            }
        }
        fs::write(out_dir.join(format!("{name}.lz")), lzss(min.as_bytes()))
            .unwrap_or_else(|e| fail(format!("write {name}.lz: {e}")));
    }
    // Panel icon (256px WebP, already compressed): copy raw,
    // LZSS would only grow it.
    let icon = manifest_dir.join("src/aui_assets/icon.webp");
    println!("cargo:rerun-if-changed={}", icon.display());
    fs::copy(&icon, out_dir.join("icon.webp"))
        .unwrap_or_else(|e| fail(format!("copy icon.webp: {e}")));
}

/// LZSS: flag byte per 8 items (1=literal), match = 12-bit
/// offset + 4-bit (len-3), window 4096. Optimal-parse DP
/// encoder (build-time only; decoder aui_web::inflate).
fn lzss(data: &[u8]) -> Vec<u8> {
    use std::collections::HashMap;
    let n = data.len();
    let mut index: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
    let mut matches: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n];
    for i in 0..n {
        if i + 3 <= n {
            let key = [data[i], data[i + 1], data[i + 2]];
            if let Some(cands) = index.get(&key) {
                let mut best: HashMap<usize, usize> = HashMap::new();
                for &j in cands.iter().rev().take(48) {
                    if i - j > 4096 {
                        continue;
                    }
                    let mut len = 0;
                    while len < 18 && i + len < n && data[j + len % (i - j)] == data[i + len] {
                        len += 1;
                    }
                    if len >= 3 {
                        best.entry(len).or_insert(i - j);
                    }
                }
                matches[i] = best.into_iter().collect();
            }
            index.entry(key).or_default().push(i);
        }
    }
    let mut cost = vec![usize::MAX / 2; n + 1];
    cost[n] = 0;
    let mut choice = vec![(1usize, 0usize); n];
    for i in (0..n).rev() {
        let mut c = 9 + cost[i + 1];
        let mut ch = (1usize, 0usize);
        for &(len, off) in &matches[i] {
            for ll in 3..=len {
                let cc = 17 + cost[i + ll];
                if cc < c {
                    c = cc;
                    ch = (ll, off);
                }
            }
        }
        cost[i] = c;
        choice[i] = ch;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let flag_pos = out.len();
        out.push(0);
        let mut flag = 0u8;
        for bit in 0..8 {
            if i >= n {
                break;
            }
            let (len, off) = choice[i];
            if off == 0 {
                flag |= 1 << bit;
                out.push(data[i]);
                i += 1;
            } else {
                let o = off - 1;
                out.push((o >> 4) as u8);
                out.push((((o & 0xf) << 4) | (len - 3)) as u8);
                i += len;
            }
        }
        out[flag_pos] = flag;
    }
    out
}

/// Conservative JS whitespace minifier (build-time only):
/// string/regex/comment aware, keeps a space only where token
/// merging could occur. Panel JS is checked with node --check
/// and real-render screenshots before release.
fn minify_js(s: &str) -> String {
    let b: Vec<char> = s.chars().collect();
    let mut out: Vec<char> = Vec::new();
    let mut i = 0;
    let last_sig = |out: &[char]| out.iter().rev().find(|c| !c.is_whitespace()).copied();
    while i < b.len() {
        let c = b[i];
        if c == '"' || c == '\'' || c == '`' {
            let start = i;
            i += 1;
            while i < b.len() {
                if b[i] == '\\' {
                    i += 2;
                    continue;
                }
                i += 1;
                if b[i - 1] == c {
                    break;
                }
            }
            out.extend_from_slice(&b[start..i.min(b.len())]);
            continue;
        }
        if c == '/' && i + 1 < b.len() && b[i + 1] == '/' {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < b.len() && b[i + 1] == '*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        if c == '/'
            && last_sig(&out)
                .map(|p| "(,=:[!&|?{};+-*%<>^~".contains(p))
                .unwrap_or(false)
        {
            let start = i;
            i += 1;
            let mut in_class = false;
            while i < b.len() {
                match b[i] {
                    '\\' => i += 1,
                    '[' => in_class = true,
                    ']' => in_class = false,
                    '/' if !in_class => {
                        i += 1;
                        break;
                    }
                    '\n' => break,
                    _ => {}
                }
                i += 1;
            }
            while i < b.len() && b[i].is_alphabetic() {
                i += 1;
            }
            out.extend_from_slice(&b[start..i]);
            continue;
        }
        if c.is_whitespace() {
            while i < b.len() && b[i].is_whitespace() {
                i += 1;
            }
            let nxt = b.get(i).copied();
            if let (Some(prv), Some(nxt)) = (last_sig(&out), nxt) {
                let keep = ((prv.is_alphanumeric() || prv == '_' || prv == '$')
                    && (nxt.is_alphanumeric() || "_$\"'".contains(nxt)))
                    || ((prv == '+' || prv == '-') && nxt == prv)
                    || (prv == '/' && nxt == '/');
                if keep {
                    out.push(' ');
                }
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out.into_iter().collect()
}
