//! Signed OTA downloader: `ota check` / `ota update`.
//!
//! Release layout (scripts/ota-release.sh, docs/OTA-RELEASE.md):
//! the fixed `abox-ota` GitHub Release carries one signed meta
//! per arch (`ota-meta-<arch>.json`) plus the versioned,
//! immutable package asset `abox-rs-<version>-<arch>`. The asset
//! name is derived from the *verified* meta's version+arch, so
//! no URL field is needed inside the signed bytes.
//!
//! Trust order is fail-closed and the installed binary is never
//! touched on failure:
//!   1. fetch meta (https-only curl, 64 KiB cap) into a private
//!      0700 stage dir under <root>/etc/ddr;
//!   2. apply::verify_ota_meta -- Ed25519 signature, seq>0,
//!      expiry, arch == this binary, sha256 shape, rollback
//!      blocklist, downgrade gate (recorded + compiled version);
//!   3. only if strictly newer: fetch the package (https-only,
//!      cap = signed size, hard ceiling 64 MiB) into the stage;
//!   4. apply::apply_ota re-verifies everything plus the package
//!      sha256 and seq high-water, then swaps atomically (Tx),
//!      retaining the previous generation for rollback-legacy.
//!
//! Network access goes through the Executor curl seam like every
//! other download; main enforces the --live dual gate before
//! constructing a real executor.

use crate::apply::{self, Executor};
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Fixed release base; asset names are appended verbatim.
pub const OTA_BASE_URL: &str = "https://github.com/alariclin/A-Box/releases/download/abox-ota";
/// Meta JSON is ~400 bytes; 64 KiB is generous headroom.
pub const OTA_META_MAX_BYTES: u64 = 64 << 10;
/// Package ceiling: the musl binary is ~4 MiB; 64 MiB bounds a
/// hostile/broken release asset without cramping growth.
pub const OTA_PKG_MAX_BYTES: u64 = 64 << 20;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Arch label shared by meta file, asset name and the signed
/// meta `arch` field (ota-release.sh: `${target%%-*}`).
pub fn ota_arch() -> io::Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64"),
        "aarch64" => Ok("aarch64"),
        other => Err(invalid(format!(
            "ota: unsupported architecture {other:?} (release assets exist for x86_64/aarch64 only)"
        ))),
    }
}

pub fn ota_meta_url(base: &str, arch: &str) -> String {
    format!("{}/ota-meta-{arch}.json", base.trim_end_matches('/'))
}

/// Derive the package asset name from the verified meta. The
/// version must be a plain numeric tuple: it becomes a URL path
/// segment, so anything else (slashes, `..`, prerelease tags)
/// is refused even though the meta is signed -- defense in
/// depth against a mis-minted release.
pub fn ota_asset_name(version: &str, arch: &str) -> io::Result<String> {
    let ok = !version.is_empty()
        && version
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if !ok {
        return Err(invalid(format!(
            "ota version {version:?} is not a numeric tuple; refusing to derive an asset name"
        )));
    }
    if !matches!(arch, "x86_64" | "aarch64") {
        return Err(invalid(format!("ota arch {arch:?} has no release asset")));
    }
    Ok(format!("abox-rs-{version}-{arch}"))
}

/// N-65: remove orphaned stage dirs from a SIGKILL/power loss.
/// Only our own `.ota-stage-*` real directories under etc/ddr;
/// symlinks and other entries are never touched. Best-effort:
/// a cleanup failure never blocks the OTA operation itself.
fn cleanup_stale_stages(root: &Path) {
    // audit19 D3: refuse to delete through a symlinked etc/ddr
    // ancestor -- validate the state dir first, delete nothing
    // when it is untrusted.
    if crate::safe_open::ensure_state_dir(root).is_err() {
        return;
    }
    let base = root.join("etc/ddr");
    let Ok(rd) = fs::read_dir(&base) else { return };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(".ota-stage-") {
            continue;
        }
        // ds98: stage names embed the owner pid
        // (.ota-stage-<pid>-<rand>); never delete a stage whose
        // owner is still alive (concurrent ota check/update).
        // Unparseable names fall back to a 24h mtime age gate.
        let owner_alive = name
            .strip_prefix(".ota-stage-")
            .and_then(|r| r.split('-').next())
            .and_then(|pid| pid.parse::<i32>().ok())
            .filter(|pid| *pid > 0)
            .map(|pid| {
                pid == std::process::id() as i32
                    || unsafe { libc::kill(pid, 0) } == 0
                    || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
            });
        let path = entry.path();
        // B-C39: pid reuse must not pin a stage forever; no OTA
        // run lasts 7 days.
        let ancient = fs::symlink_metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > std::time::Duration::from_secs(7 * 24 * 3600));
        if ancient {
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
                    let _ = fs::remove_dir_all(&path);
                }
                _ => {}
            }
            continue;
        }
        match owner_alive {
            Some(true) => continue,
            None => {
                let fresh = fs::symlink_metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age < std::time::Duration::from_secs(24 * 3600));
                if fresh {
                    continue;
                }
            }
            Some(false) => {}
        }
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
                let _ = fs::remove_dir_all(&path);
            }
            _ => {}
        }
    }
}

fn stage_dir(root: &Path) -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    // Same private-stage pattern as toolbox/bootstrap_guard:
    // exclusive create, urandom suffix, 0700, under the managed
    // etc/ddr (never /tmp, never a predictable path a planted
    // symlink could redirect).
    // H-15: state dir 0711, ancestor symlinks refused (a
    // symlinked etc/ddr must not redirect the OTA stage).
    let base = crate::safe_open::ensure_state_dir(root)?;
    for _ in 0..64 {
        let mut rand = [0u8; 8];
        {
            use std::io::Read as _;
            fs::File::open("/dev/urandom")?.read_exact(&mut rand)?;
        }
        let dir = base.join(format!(
            ".ota-stage-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(rand)
        ));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot create ota stage dir",
    ))
}

/// https-only capped download via executor curl into a fresh
/// O_EXCL tmp beside dest, renamed over dest on success (the
/// safe_open download pattern: curl never writes the predictable
/// dest path itself). Any failure removes the tmp and leaves a
/// pre-existing dest untouched.
fn curl_download(
    exec: &mut dyn Executor,
    url: &str,
    dest: &Path,
    max_bytes: u64,
    max_time_secs: u32,
) -> io::Result<()> {
    // ds98: curl --max-filesize 0 disables the cap entirely;
    // a zero cap is never a legitimate download.
    if max_bytes == 0 {
        return Err(invalid("ota download cap is zero; refusing"));
    }
    if !url.starts_with("https://") {
        return Err(invalid(format!(
            "ota download URL must use https://; refusing {url}"
        )));
    }
    if let Some(parent) = dest.parent() {
        crate::safe_open::check_free_space(parent, max_bytes.min(64 << 20))?;
    }
    let tmp = crate::safe_open::create_download_tmp(dest)?;
    let tmp_s = tmp.to_string_lossy().into_owned();
    let max_filesize = max_bytes.to_string();
    let max_time = max_time_secs.to_string();
    let r = exec.run(&[
        "curl",
        "-fLsS",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        &max_time,
        "--retry",
        "2",
        "--retry-delay",
        "2",
        "--max-filesize",
        &max_filesize,
        "-o",
        &tmp_s,
        url,
    ]);
    match r {
        Ok(()) => {
            // ds98: --max-filesize enforcement on chunked/unknown
            // -length responses varies by curl version; verify the
            // landed size before the rename regardless.
            let got = fs::symlink_metadata(&tmp).map(|m| m.len()).unwrap_or(0);
            if got > max_bytes {
                let _ = fs::remove_file(&tmp);
                return Err(invalid(format!(
                    "ota download exceeded cap: {got} bytes > {max_bytes}; refusing"
                )));
            }
            crate::safe_open::finish_download_tmp(&tmp, dest)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Fetch + parse + fully verify the release meta for this arch.
/// Returns the raw meta (for apply_ota) and the verified facts.
fn fetch_verified_meta(
    root: &Path,
    exec: &mut dyn Executor,
    base: &str,
    stage: &Path,
    now_epoch: i64,
) -> io::Result<(Value, apply::OtaMetaInfo)> {
    let arch = ota_arch()?;
    let url = ota_meta_url(base, arch);
    let dest = stage.join(format!("ota-meta-{arch}.json"));
    curl_download(exec, &url, &dest, OTA_META_MAX_BYTES, 60)
        .map_err(|e| invalid(format!("ota meta download failed ({url}): {e}")))?;
    let text = crate::safe_open::read_capped_string(&dest, OTA_META_MAX_BYTES)
        .map_err(|e| invalid(format!("ota meta unreadable: {e}")))?;
    let meta: Value = serde_json::from_str(&text)
        .map_err(|e| invalid(format!("ota meta is not valid JSON: {e}")))?;
    if meta.get("protocol").and_then(|v| v.as_str()) != Some("abox-ota-meta-v1") {
        return Err(invalid(
            "ota meta protocol is not abox-ota-meta-v1; refusing",
        ));
    }
    let info = apply::verify_ota_meta(root, &meta, now_epoch)?;
    Ok((meta, info))
}

/// Is the verified meta strictly newer than what is installed?
/// Compares against the recorded version when present, else
/// this binary's compiled version; seq must also clear the
/// recorded high-water for an update to be installable.
fn update_available(info: &apply::OtaMetaInfo) -> io::Result<bool> {
    let current = if info.cur_version.is_empty() {
        env!("CARGO_PKG_VERSION")
    } else {
        info.cur_version.as_str()
    };
    match apply::ota_version_cmp(&info.version, current) {
        Some(std::cmp::Ordering::Greater) => Ok(true),
        // B-C39: same-version re-release with higher seq (packaging
        // fix) is an update too.
        Some(std::cmp::Ordering::Equal) => Ok(info.seq > info.cur_seq),
        Some(_) => Ok(false),
        None => Err(invalid(format!(
            "ota version {:?} vs current {current:?} is not comparable; refusing",
            info.version
        ))),
    }
}

fn check_with_base(
    root: &Path,
    exec: &mut dyn Executor,
    base: &str,
    now_epoch: i64,
) -> io::Result<Vec<String>> {
    cleanup_stale_stages(root);
    let stage = stage_dir(root)?;
    let r = (|| -> io::Result<Vec<String>> {
        let (_meta, info) = fetch_verified_meta(root, exec, base, &stage, now_epoch)?;
        let current = if info.cur_version.is_empty() {
            env!("CARGO_PKG_VERSION").to_string()
        } else {
            info.cur_version.clone()
        };
        if update_available(&info)? && info.seq <= info.cur_seq {
            // N-65: newer version but seq at/below the high-water
            // mark is a rollback/stale meta, not "up to date".
            Ok(vec![format!(
                "warning: signed release {} has seq {} <= current seq {} (rollback/stale meta refused); installed {current} unchanged",
                info.version, info.seq, info.cur_seq
            )])
        } else if update_available(&info)? && info.seq > info.cur_seq {
            Ok(vec![format!(
                "update available: {current} -> {} (build {}, seq {}, arch {}, {} bytes, meta expires {})",
                info.version,
                if info.build.is_empty() {
                    "-"
                } else {
                    info.build.as_str()
                },
                info.seq,
                info.arch,
                info.size
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "?".into()),
                info.expires
            )])
        } else {
            Ok(vec![format!(
                "already up to date: {current} (latest signed release {}, seq {})",
                info.version, info.seq
            )])
        }
    })();
    let _ = fs::remove_dir_all(&stage);
    r
}

fn update_with_base(
    root: &Path,
    exec: &mut dyn Executor,
    base: &str,
    now_epoch: i64,
) -> io::Result<Vec<String>> {
    cleanup_stale_stages(root);
    let stage = stage_dir(root)?;
    let r = (|| -> io::Result<Vec<String>> {
        let (meta, info) = fetch_verified_meta(root, exec, base, &stage, now_epoch)?;
        if !update_available(&info)? {
            let current = if info.cur_version.is_empty() {
                env!("CARGO_PKG_VERSION").to_string()
            } else {
                info.cur_version.clone()
            };
            return Ok(vec![format!(
                "already up to date: {current} (latest signed release {}, seq {}); nothing downloaded",
                info.version, info.seq
            )]);
        }
        if info.seq <= info.cur_seq {
            return Err(invalid(format!(
                "ota seq {} <= current {} (rollback refused); installed binary untouched",
                info.seq, info.cur_seq
            )));
        }
        let asset = ota_asset_name(&info.version, &info.arch)?;
        // Download cap: the signed size when present (exact),
        // never above the hard ceiling either way.
        let cap = match info.size {
            Some(n) if n > OTA_PKG_MAX_BYTES => {
                return Err(invalid(format!(
                    "ota package size {n} exceeds the {} MiB ceiling; refusing download",
                    OTA_PKG_MAX_BYTES >> 20
                )));
            }
            Some(n) => n,
            None => OTA_PKG_MAX_BYTES,
        };
        let url = format!("{}/{asset}", base.trim_end_matches('/'));
        let pkg = stage.join(&asset);
        curl_download(exec, &url, &pkg, cap, 180)
            .map_err(|e| invalid(format!("ota package download failed ({url}): {e}")))?;
        if let Some(want) = info.size {
            let got = fs::symlink_metadata(&pkg).map(|m| m.len()).unwrap_or(0);
            if got != want {
                return Err(invalid(format!(
                    "ota package size mismatch: got {got} bytes, signed meta says {want}; installed binary untouched"
                )));
            }
        }
        // apply_ota re-runs the full verification (signature,
        // seq, expiry, arch, sha256 of the actual bytes,
        // blocklist, downgrade) and swaps atomically; any
        // failure leaves the installed binary untouched.
        let mut notes = apply::apply_ota(root, &pkg, &meta, now_epoch)?;
        notes.push(format!(
            "ota updated to {} (build {}, seq {}) from {asset}",
            info.version,
            if info.build.is_empty() {
                "-"
            } else {
                info.build.as_str()
            },
            info.seq
        ));
        Ok(notes)
    })();
    let _ = fs::remove_dir_all(&stage);
    r
}

/// `ota check`: fetch + verify the signed meta, report whether
/// a newer release exists. Downloads no package, writes nothing
/// outside the transient stage dir.
pub fn ota_check(root: &Path, exec: &mut dyn Executor, now_epoch: i64) -> io::Result<Vec<String>> {
    check_with_base(root, exec, OTA_BASE_URL, now_epoch)
}

/// `ota update`: fetch + verify meta, download the derived
/// package asset when newer, apply with full verification.
pub fn ota_update(root: &Path, exec: &mut dyn Executor, now_epoch: i64) -> io::Result<Vec<String>> {
    update_with_base(root, exec, OTA_BASE_URL, now_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn root(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("abox-ota-dl-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc/ddr")).unwrap();
        d
    }

    /// Fake executor: serves canned bytes for URLs containing a
    /// registered needle by writing them to the curl -o target;
    /// records every argv for shape assertions.
    struct FakeExec {
        routes: Vec<(String, Vec<u8>)>,
        log: Vec<String>,
    }
    impl Executor for FakeExec {
        fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<String> {
            crate::apply::live::validate_argv(argv)?;
            self.log.push(argv.join(" "));
            let url = argv.iter().find(|a| a.starts_with("https://")).copied();
            let dest = argv
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].to_string());
            if let (Some(url), Some(dest)) = (url, dest) {
                for (needle, bytes) in &self.routes {
                    if url.contains(needle.as_str()) {
                        // Honor --max-filesize like curl would.
                        let cap: u64 = argv
                            .windows(2)
                            .find(|w| w[0] == "--max-filesize")
                            .and_then(|w| w[1].parse().ok())
                            .unwrap_or(u64::MAX);
                        if bytes.len() as u64 > cap {
                            return Err(io::Error::other("curl: max-filesize exceeded"));
                        }
                        fs::write(&dest, bytes)?;
                        return Ok(String::new());
                    }
                }
                return Err(io::Error::other(format!("curl: 404 {url}")));
            }
            Ok(String::new())
        }
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
    }

    #[test]
    fn asset_name_derivation_and_refusals() {
        assert_eq!(
            ota_asset_name("0.1.195", "x86_64").unwrap(),
            "abox-rs-0.1.195-x86_64"
        );
        assert_eq!(
            ota_asset_name("0.1.195", "aarch64").unwrap(),
            "abox-rs-0.1.195-aarch64"
        );
        for bad in [
            "",
            "0.1",
            "v1.2.3",
            "1.2.3-beta",
            "../1.2.3",
            "1..2",
            "1.2.",
        ] {
            // "0.1" is a valid numeric tuple shape; the rest refuse.
            if bad == "0.1" {
                continue;
            }
            assert!(ota_asset_name(bad, "x86_64").is_err(), "{bad:?}");
        }
        assert!(ota_asset_name("0.1.195", "riscv64").is_err());
        assert_eq!(
            ota_meta_url(OTA_BASE_URL, "x86_64"),
            "https://github.com/alariclin/A-Box/releases/download/abox-ota/ota-meta-x86_64.json"
        );
    }

    #[test]
    fn check_refuses_unsigned_meta_and_downloads_nothing_else() {
        let r = root("unsigned");
        let arch = ota_arch().unwrap();
        let meta = serde_json::json!({
            "protocol": "abox-ota-meta-v1",
            "version": "9.9.9",
            "build": "2099-01-01-rust-v999",
            "build_epoch": 20990101999i64,
            "arch": arch,
            "seq": 20990101999i64,
            "expires": 9999999999i64,
            "sha256": "0".repeat(64),
            "size": 1234
        });
        let mut exec = FakeExec {
            routes: vec![(
                format!("ota-meta-{arch}.json"),
                meta.to_string().into_bytes(),
            )],
            log: Vec::new(),
        };
        let e = ota_check(&r, &mut exec, 1000).unwrap_err();
        assert!(e.to_string().contains("no signature"), "{e}");
        // Only the meta was fetched, https-pinned and capped.
        assert_eq!(exec.log.len(), 1, "{:?}", exec.log);
        assert!(exec.log[0].contains("--proto =https"), "{}", exec.log[0]);
        assert!(
            exec.log[0].contains(&format!("--max-filesize {OTA_META_MAX_BYTES}")),
            "{}",
            exec.log[0]
        );
        // Stage dir cleaned up.
        let leftovers: Vec<_> = fs::read_dir(r.join("etc/ddr"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".ota-stage"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn update_download_failure_leaves_installed_binary_untouched() {
        // Meta fetch itself fails (404): no package attempt, the
        // installed binary and seq state are untouched.
        let r = root("dlfail");
        fs::create_dir_all(r.join("usr/local/bin")).unwrap();
        fs::write(r.join("usr/local/bin/abox-rs"), b"\x7fELFcurrent").unwrap();
        let mut exec = FakeExec {
            routes: Vec::new(),
            log: Vec::new(),
        };
        let e = ota_update(&r, &mut exec, 1000).unwrap_err();
        assert!(e.to_string().contains("meta download failed"), "{e}");
        assert_eq!(
            fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
            b"\x7fELFcurrent"
        );
        assert!(!r.join("etc/ddr/.ota-seq").exists());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn non_https_base_refused() {
        let r = root("http");
        let mut exec = FakeExec {
            routes: Vec::new(),
            log: Vec::new(),
        };
        let e =
            check_with_base(&r, &mut exec, "http://example.invalid/abox-ota", 1000).unwrap_err();
        assert!(e.to_string().contains("https://"), "{e}");
        assert!(exec.log.is_empty(), "no curl may run: {:?}", exec.log);
        let _ = fs::remove_dir_all(&r);
    }
}

// audit19 regression fixtures (were RED on v202, must stay green)
#[cfg(test)]
mod audit19_ota {
    use super::*;
    #[test]
    fn audit19_cleanup_stale_symlinked_state_dir_no_delete() {
        let base = std::env::temp_dir().join(format!("abox-audit19-ota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim/.ota-stage-x");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep"), b"keep").unwrap();
        std::fs::create_dir_all(base.join("root/etc")).unwrap();
        std::os::unix::fs::symlink(base.join("victim"), base.join("root/etc/ddr")).unwrap();
        cleanup_stale_stages(&base.join("root"));
        let kept = victim.join("keep").exists();
        let _ = std::fs::remove_dir_all(&base);
        assert!(kept, "cleanup deleted through symlinked etc/ddr");
    }
    #[test]
    fn ds98_cleanup_keeps_live_pid_stage_removes_dead() {
        let base = std::env::temp_dir().join(format!("abox-ds98-ota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ddr = base.join("etc/ddr");
        std::fs::create_dir_all(&ddr).unwrap();
        let live = ddr.join(format!(".ota-stage-{}-aaaa", std::process::id()));
        let dead = ddr.join(".ota-stage-999999999-bbbb");
        std::fs::create_dir_all(&live).unwrap();
        std::fs::create_dir_all(&dead).unwrap();
        cleanup_stale_stages(&base);
        let (l, d) = (live.exists(), dead.exists());
        let _ = std::fs::remove_dir_all(&base);
        assert!(l, "live-pid stage must survive cleanup");
        assert!(!d, "dead-pid stage must be cleaned");
    }
    #[test]
    fn ds98_curl_download_zero_cap_refused() {
        struct NoExec;
        impl Executor for NoExec {
            fn run_stdin(&mut self, _a: &[&str], _s: &[u8]) -> io::Result<String> {
                panic!("curl must not run for zero cap")
            }
            fn log(&self) -> Vec<String> {
                Vec::new()
            }
        }
        let dest = std::env::temp_dir().join("abox-ds98-zero-cap");
        assert!(curl_download(&mut NoExec, "https://example.com/x", &dest, 0, 10).is_err());
    }
}
