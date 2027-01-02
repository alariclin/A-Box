//! Phase5B toolbox + geo/subscription helpers.
//! - geo-update: Loyalsoldier geoip/geosite .dat download (executor
//!   curl, https-only), parse-verify before install, atomic swap,
//!   cn-block derive, ownership re-record.
//! - subscription rebuild: main links (from .env + spec in
//!   .env) + per-user links -> etc/ddr/subscribe/uri-list.txt (+ .b64).
//! - shortcut: /usr/local/bin/A-Box wrapper; ssh-key-only drop-in.

use crate::apply::Executor;
use crate::cnblock;
use crate::core;
use crate::ed25519;
use crate::health::{self, IpPref};
use crate::schema::{self, Init};
use crate::tx;
use crate::users;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

pub const GEOIP_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat";
pub const GEOSITE_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat";

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// Restore a pre-write snapshot (Some = old bytes, None = was
/// absent). Returns one string per file that could NOT be
/// restored (b11-1/b11-2: rollback failure must be reported, not
/// swallowed -- the double-fault case is exactly ENOSPC/EIO,
/// where the rollback write fails for the same reason).
fn rollback_files(targets: &[PathBuf], snapshot: &[Option<Vec<u8>>], mode: u32) -> Vec<String> {
    let mut failures = Vec::new();
    for (t, old) in targets.iter().zip(snapshot.iter()) {
        let r = match old {
            Some(bytes) => tx::atomic_write(t, bytes, mode),
            None => match fs::remove_file(t) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            },
        };
        if let Err(e) = r {
            failures.push(format!("{}: {e}", t.display()));
        }
    }
    failures
}

/// Merge an original failure with any rollback failures into one
/// error the caller cannot misread as "nothing changed".
fn err_with_rollback(e: io::Error, what: &str, failures: Vec<String>) -> io::Error {
    if failures.is_empty() {
        e
    } else {
        io::Error::new(
            e.kind(),
            format!(
                "{e}; ROLLBACK ALSO FAILED for {what} ({} file(s) not restored: {});                  state may be mixed -- re-run to repair",
                failures.len(),
                failures.join(", ")
            ),
        )
    }
}

/// Install already-downloaded .dat bytes after parse verification.
/// Empty CN sets refuse (a truncated download must never replace a
/// working pair). Returns notes.
pub fn install_geo_pair(root: &Path, geosite: &[u8], geoip: &[u8]) -> io::Result<Vec<String>> {
    let cn_site = cnblock::parse_geosite(geosite, "CN")?;
    let cn_ip = cnblock::parse_geoip(geoip, "CN")?;
    if cn_site.suffix.is_empty() || cn_ip.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "geo pair parse empty (suffix={} cidr={}); refusing install",
                cn_site.suffix.len(),
                cn_ip.len()
            ),
        ));
    }
    let dir = "usr/local/share/xray";
    // sing-box geosite/geoip rule-sets derived from this pair
    // (etc/ddr/cn-block/geosite-*.json / geoip-*.json) refresh
    // with it, or WARP/split routing keeps matching last
    // month's categories. Derived from the new bytes in
    // memory before any write; a category that vanished from
    // the new pair keeps its existing file (note), it does not
    // fail the geo install or break the running config.
    let mut geo_derived: Vec<(String, Vec<u8>)> = Vec::new();
    let mut geo_notes: Vec<String> = Vec::new();
    for tag in crate::singbox_geo::geo_tags_to_refresh(root) {
        match crate::singbox_geo::derive_rule_set_bytes(&tag, geosite, geoip) {
            Ok(bytes) => geo_derived.push((crate::singbox_geo::rule_set_rel(&tag), bytes)),
            Err(e) => geo_notes.push(format!(
                "WARNING STALE rule-set {tag}: re-derive from new geo pair failed ({e}); \
                 keeping existing {} -- routing still matches the OLD category; \
                 remove the rule-set reference or restore the category",
                crate::singbox_geo::rule_set_rel(&tag)
            )),
        }
    }
    // Pair atomicity (ds110): snapshot the installed pair + derived
    // artifacts first; any failure after the first write restores
    // the snapshot, so a failed install never leaves a mixed
    // new/old pair or stale derived files behind. A snapshot read
    // error other than NotFound (symlink/dir/oversize target)
    // aborts before anything is written.
    let mut target_rels: Vec<String> = vec![
        format!("{dir}/geosite.dat"),
        format!("{dir}/geoip.dat"),
        "etc/ddr/cn-block/abox-cn.json".into(),
        "etc/ddr/cn-block/abox-hktwmo.json".into(),
        "etc/ddr/cn-block/ss-cn.acl".into(),
        "etc/ddr/cn-block/ss-cn-hktwmo.acl".into(),
        "etc/ddr/cn-block/full.txt".into(),
    ];
    target_rels.extend(geo_derived.iter().map(|(rel, _)| rel.clone()));
    let targets: Vec<PathBuf> = target_rels.iter().map(|rel| root.join(rel)).collect();
    let mut snapshot: Vec<Option<Vec<u8>>> = Vec::new();
    for t in &targets {
        match crate::safe_open::read_capped(t, crate::safe_open::CAP_LARGE_BYTES) {
            Ok(bytes) => snapshot.push(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => snapshot.push(None),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("geo install snapshot {} unreadable: {e}", t.display()),
                ))
            }
        }
    }
    let install = (|| -> io::Result<Vec<String>> {
        tx::atomic_write(&targets[0], geosite, 0o644)?;
        tx::atomic_write(&targets[1], geoip, 0o644)?;
        let mut notes = vec![format!(
            "geo pair installed suffix={} full={} cidr={}",
            cn_site.suffix.len(),
            cn_site.full.len(),
            cn_ip.len()
        )];
        notes.extend(cnblock::derive_artifacts(root, dir)?);
        for (rel, bytes) in &geo_derived {
            tx::atomic_write(&root.join(rel), bytes, 0o644)?;
            notes.push(format!("{rel} re-derived from new geo pair"));
        }
        notes.extend(geo_notes.iter().cloned());
        Ok(notes)
    })();
    let mut notes = match install {
        Ok(notes) => notes,
        Err(e) => {
            // Restore the snapshot; if that also fails the error
            // says so and names the unrestored files (b11-1).
            let failures = rollback_files(&targets, &snapshot, 0o644);
            return Err(err_with_rollback(e, "geo pair", failures));
        }
    };
    let init = Init::detect(root);
    // B-C22: ownership record failure is not success.
    match schema::record_family(root, "xray", init) {
        Ok(n) => notes.extend(n),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "geo pair installed but ownership record failed: {e}; notes: {}",
                    notes.join(" | ")
                ),
            ))
        }
    }
    Ok(notes)
}

/// Parse one upstream `.sha256sum` body (`<64-hex>  <name>`)
/// for `name`; anything else is refused (N-38).
fn parse_sha256sum(body: &str, name: &str) -> io::Result<String> {
    let mut fields = body.split_whitespace();
    let hash = fields.next().unwrap_or("");
    // Exactly `<64-hex>  <name>` or `<64-hex> *<name>`: a bare
    // hash or `**name` is not the documented shape (ds110).
    let file = fields.next().unwrap_or("");
    let file = file.strip_prefix('*').unwrap_or(file);
    if hash.len() == 64
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && file == name
        && fields.next().is_none()
    {
        Ok(hash.to_ascii_lowercase())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("geo {name}.sha256sum malformed; refusing install"),
        ))
    }
}

/// Signed geo mirror (N-38 root fix): CI
/// (`.github/workflows/update-geo-mirror.yml`, daily + dispatch,
/// `signing` environment) pulls the Loyalsoldier release, checks
/// each asset against the upstream API digest, and Ed25519-signs
/// the raw `SHA256SUMS` bytes (geoip.dat + geosite.dat +
/// geo-manifest.txt) with the same release-2026 key as
/// [`ed25519::ABOX_SIGNING_PUBKEYS`] -- no domain-separation
/// prefix in the workflow signature, so verification is over the
/// raw file bytes exactly like the test-tools mirror
/// ([`fetch_verified_sums`]); purpose binding comes from
/// requiring the exact three-entry name set below, which no
/// other signed mirror manifest satisfies.
pub const GEO_MIRROR_BASE: &str = "https://github.com/alariclin/A-Box/releases/download/geo-mirror";

/// Anti-replay floor for the signed manifest retrieval instant
/// (Bash `GEO_SIGNING_MIN_TIMESTAMP_UTC=20261015225900`): a
/// mirror generation retrieved before the signing setup existed
/// is never trusted, however fresh it claims to be.
const GEO_MIRROR_MIN_RETRIEVED: &str = "2026-10-15T22:59:00Z";
/// Freshness window for the signed retrieval instant (Bash
/// parity): at most 30 days old, at most 1 day in the future
/// (clock skew). A dead mirror CI must not silently serve
/// ancient routing data as current.
const GEO_MIRROR_MAX_AGE_SECS: i64 = 30 * 86_400;
const GEO_MIRROR_MAX_FUTURE_SECS: i64 = 86_400;

/// Epoch seconds for a `YYYY-MM-DDTHH:MM:SSZ` UTC stamp (the
/// geo-manifest format). `None` on any shape/range violation.
pub fn geo_manifest_epoch(stamp: &str) -> Option<i64> {
    let b = stamp.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |a: usize, n: usize| -> Option<i64> {
        stamp[a..a + n]
            .parse()
            .ok()
            .filter(|_| stamp[a..a + n].bytes().all(|c| c.is_ascii_digit()))
    };
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&mo) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    // Real calendar day (ds110): 2026-02-31 must not normalize
    // into March and shift the freshness window. sec=60 stays
    // legal (leap second).
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    if !(1..=month_days).contains(&d) {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm), proleptic
    // Gregorian; no calendar dependency for one timestamp.
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy.rem_euclid(400);
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec)
}

/// Parse the signed geo `SHA256SUMS`: exactly the three mirror
/// entries, each `<64-hex>  <name>`, no duplicates, no extras --
/// the exact-set check is what binds this signature to the geo
/// purpose. Returns (geoip, geosite, manifest) hashes.
fn parse_geo_sums(body: &str) -> Result<(String, String, String), String> {
    let mut geoip = None;
    let mut geosite = None;
    let mut manifest = None;
    for line in body.lines() {
        let mut fields = line.split_whitespace();
        let (Some(hash), Some(name), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(format!("geo SHA256SUMS line malformed: {line:?}"));
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("geo SHA256SUMS hash malformed for {name}"));
        }
        let slot = match name.strip_prefix('*').unwrap_or(name) {
            "geoip.dat" => &mut geoip,
            "geosite.dat" => &mut geosite,
            "geo-manifest.txt" => &mut manifest,
            other => return Err(format!("geo SHA256SUMS has unexpected entry {other}")),
        };
        if slot.is_some() {
            return Err(format!("geo SHA256SUMS duplicates {name}"));
        }
        *slot = Some(hash.to_ascii_lowercase());
    }
    match (geoip, geosite, manifest) {
        (Some(a), Some(b), Some(c)) => Ok((a, b, c)),
        _ => Err("geo SHA256SUMS missing geoip/geosite/manifest entry".into()),
    }
}

/// One signed-mirror attempt: download SHA256SUMS + .sig, verify
/// the Ed25519 signature over the raw sums bytes BEFORE trusting
/// any hash inside, then the manifest (hash, upstream repo,
/// freshness/floor), then both .dat files (hash, fail-closed).
/// Any failure is a reason string for the loud fallback note;
/// mismatched mirror bytes are never installed.
fn geo_mirror_pair(
    exec: &mut dyn Executor,
    stage: &Path,
    keys: &[&str],
    now_epoch: i64,
) -> Result<(Vec<u8>, Vec<u8>, String), String> {
    let dl = |exec: &mut dyn Executor, asset: &str, max: u64| -> Result<Vec<u8>, String> {
        let dest = stage.join(asset);
        curl_download(exec, &format!("{GEO_MIRROR_BASE}/{asset}"), &dest, 120, max)
            .map_err(|e| format!("geo-mirror {asset} download failed: {e}"))?;
        crate::safe_open::read_capped(&dest, crate::safe_open::CAP_LARGE_BYTES)
            .map_err(|e| format!("geo-mirror {asset} unreadable: {e}"))
    };
    let sums = dl(exec, "SHA256SUMS", 1 << 20)?;
    let sig = dl(exec, "SHA256SUMS.sig", 1 << 20)?;
    // CI writes the signature with plain `base64`, which wraps
    // at 76 columns; strip all whitespace, not just the ends
    // (the strict decoder rejects interior newlines -- found by
    // verifying the real geo-mirror assets, 2026-12-16).
    let sig_text: String = String::from_utf8_lossy(&sig)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if !ed25519::verify_any_entries(keys, &sums, &sig_text) {
        return Err(
            "geo-mirror SHA256SUMS Ed25519 signature verification failed; refusing mirror".into(),
        );
    }
    let sums_text =
        String::from_utf8(sums).map_err(|_| "geo-mirror SHA256SUMS is not UTF-8".to_string())?;
    let (want_geoip, want_geosite, want_manifest) = parse_geo_sums(&sums_text)?;
    let manifest = dl(exec, "geo-manifest.txt", 1 << 20)?;
    if tx::sha256_hex(&manifest) != want_manifest {
        return Err("geo-mirror geo-manifest.txt sha256 mismatch vs signed SHA256SUMS".into());
    }
    let manifest_text = String::from_utf8_lossy(&manifest);
    let field = |key: &str| -> Option<&str> {
        manifest_text
            .lines()
            .find_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
    };
    if field("upstream_repo") != Some("Loyalsoldier/v2ray-rules-dat") {
        return Err("geo-mirror manifest upstream_repo is not Loyalsoldier/v2ray-rules-dat".into());
    }
    let retrieved = field("retrieved_at_utc")
        .and_then(geo_manifest_epoch)
        .ok_or("geo-mirror manifest retrieved_at_utc missing/malformed")?;
    let floor = geo_manifest_epoch(GEO_MIRROR_MIN_RETRIEVED).unwrap_or(i64::MAX);
    let age = now_epoch - retrieved;
    if retrieved < floor || !(-GEO_MIRROR_MAX_FUTURE_SECS..=GEO_MIRROR_MAX_AGE_SECS).contains(&age)
    {
        return Err(format!(
            "geo-mirror manifest stale/out-of-window (retrieved_at_utc age {age}s,              fresh window -1d..30d past the signing floor); refusing mirror"
        ));
    }
    let tag = field("upstream_tag").unwrap_or("unknown").to_string();
    let geosite = dl(exec, "geosite.dat", 67_108_864)?;
    // Overlap the geosite hash with the geoip download: the
    // software SHA-256 costs ~300ms on the current geosite.dat
    // (~43MB/s measured), pure serial wall time between the two
    // transfers. The Executor is &mut (not Sync) and curl
    // --parallel is refused by the argv whitelist, so the
    // downloads themselves stay serial single-URL calls; only
    // the CPU leg moves to a scoped thread. Failure priority is
    // unchanged: geosite mismatch is reported before any geoip
    // download error, exactly as the serial order did. The one
    // visible difference is that geoip is now attempted even
    // when geosite mismatches -- stage-only bytes, deleted with
    // the stage dir, never installed (install still requires
    // both hashes to match the signed sums).
    let (geosite_hash, geoip_res) = std::thread::scope(|scope| {
        let hash = scope.spawn(|| tx::sha256_hex(&geosite));
        let geoip_res = dl(exec, "geoip.dat", 67_108_864);
        (hash.join(), geoip_res)
    });
    match geosite_hash {
        Ok(got) if got == want_geosite => {}
        Ok(_) => {
            return Err("geo-mirror geosite.dat sha256 mismatch vs signed SHA256SUMS".into());
        }
        Err(_) => {
            return Err(
                "geo-mirror geosite.dat sha256 verification failed (hash thread panicked); \
                 refusing mirror"
                    .into(),
            );
        }
    }
    let geoip = geoip_res?;
    if tx::sha256_hex(&geoip) != want_geoip {
        return Err("geo-mirror geoip.dat sha256 mismatch vs signed SHA256SUMS".into());
    }
    Ok((geosite, geoip, tag))
}

/// Upstream leg (fallback): each .dat verified against the
/// same-release `.sha256sum` asset, fail-closed before install.
/// Same-origin integrity only -- catches truncation/corruption/
/// wrong-file, NOT upstream compromise; callers must say so.
fn geo_upstream_pair(exec: &mut dyn Executor, stage: &Path) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let dl_dat = |exec: &mut dyn Executor, name: &str, url: &str| -> io::Result<Vec<u8>> {
        let dest = stage.join(format!("upstream-{name}"));
        curl_download(exec, url, &dest, 120, 67_108_864)?;
        crate::safe_open::read_capped(&dest, crate::safe_open::CAP_LARGE_BYTES)
    };
    let dl_want = |exec: &mut dyn Executor, name: &str, url: &str| -> io::Result<String> {
        let sum_dest = stage.join(format!("{name}.sha256sum"));
        curl_download(exec, &format!("{url}.sha256sum"), &sum_dest, 60, 4096)?;
        let sum_body = crate::safe_open::read_capped_string(&sum_dest, 4096)?;
        parse_sha256sum(&sum_body, name)
    };
    let mismatch = |name: &str, got: &str, want: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "geo {name} sha256 mismatch (got {got}, upstream .sha256sum {want}); refusing install, retry next tick"
            ),
        )
    };
    let geosite = dl_dat(exec, "geosite.dat", GEOSITE_URL)?;
    let want_geosite = dl_want(exec, "geosite.dat", GEOSITE_URL)?;
    // Same hash/download overlap as the mirror leg: geosite
    // hashing (~300ms software SHA-256) runs on a scoped thread
    // while geoip downloads on this one. Error priority is the
    // serial order's: geosite mismatch first, then the geoip
    // download error, then geoip's sum/mismatch. Geoip is
    // attempted even on geosite mismatch; its bytes are
    // stage-only and never installed unless both verify.
    let (geosite_hash, geoip_res) = std::thread::scope(|scope| {
        let hash = scope.spawn(|| tx::sha256_hex(&geosite));
        let geoip_res = dl_dat(exec, "geoip.dat", GEOIP_URL);
        (hash.join(), geoip_res)
    });
    match geosite_hash {
        Ok(got) if got == want_geosite => {}
        Ok(got) => return Err(mismatch("geosite.dat", &got, &want_geosite)),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "geo geosite.dat sha256 verification failed (hash thread panicked); \
                 refusing install, retry next tick",
            ));
        }
    }
    let geoip = geoip_res?;
    let want_geoip = dl_want(exec, "geoip.dat", GEOIP_URL)?;
    let got_geoip = tx::sha256_hex(&geoip);
    if got_geoip != want_geoip {
        return Err(mismatch("geoip.dat", &got_geoip, &want_geoip));
    }
    Ok((geosite, geoip))
}

/// Download via executor curl (argv, https proto pinned). Caller
/// enforces the live gate; RecordExecutor just records in tests.
///
/// Integrity (N-38 root fix): the signed geo-mirror is tried
/// FIRST -- Ed25519-verified SHA256SUMS, manifest freshness,
/// per-file hash, all fail-closed before install. Only when the
/// mirror is unreachable, stale, or fails verification does the
/// upstream same-origin `.sha256sum` leg run, and the notes then
/// say loudly that the result is NOT signature-verified (a
/// downgrade the operator can see, never dressed up as signed).
/// Byte-change restart discipline lives in the caller
/// (`geo_tick`): unchanged bytes, no restart.
pub fn geo_update(root: &Path, exec: &mut dyn Executor) -> io::Result<Vec<String>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    geo_update_with_keys(root, exec, ed25519::ABOX_SIGNING_PUBKEYS, now)
}

/// [`geo_update`] with explicit trust-root entries + clock
/// (tests inject their own key/instant; production must use the
/// hardcoded table and the real clock).
pub fn geo_update_with_keys(
    root: &Path,
    exec: &mut dyn Executor,
    keys: &[&str],
    now_epoch: i64,
) -> io::Result<Vec<String>> {
    // Private exclusive stage (0700, urandom name): a fixed
    // .geo-stage path lets a pre-planted symlink redirect the
    // curl -o writes and the read-back.
    let stage = stage_dir(root, "geo")?;
    let result = (|| -> io::Result<Vec<String>> {
        match geo_mirror_pair(exec, &stage, keys, now_epoch) {
            Ok((geosite, geoip, tag)) => {
                let mut notes = install_geo_pair(root, &geosite, &geoip)?;
                notes.push(format!(
                    "geo pair Ed25519 signature-verified via signed geo-mirror                      (upstream {tag}, SHA256SUMS + manifest freshness + file hashes checked)"
                ));
                Ok(notes)
            }
            Err(reason) => {
                let (geosite, geoip) = geo_upstream_pair(exec, &stage).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("{reason}; upstream fallback also failed: {e}"),
                    )
                })?;
                let mut notes = install_geo_pair(root, &geosite, &geoip)?;
                notes.push(format!(
                    "geo WARNING: {reason}; fell back to upstream .sha256sum                      (same-origin integrity only, NOT signature-verified)"
                ));
                Ok(notes)
            }
        }
    })();
    let _ = fs::remove_dir_all(&stage);
    result
}

/// Rebuild subscribe/uri-list.txt (+ subscription.base64) from
/// main spec (.env CORE/MODE/ports/SNI/HY2_ACME_*) + secrets +
/// enabled registry users, MERGED into the existing file: add-on
/// protocol links (trojan/tuic/anytls/shadowtls/snell/enc/argo/
/// xhttp-cdn/socks) are preserved, stale main links and revoked
/// registry-user links are stripped. Server falls back to .env
/// LINK_IP when not passed.
pub fn rebuild_subscription(root: &Path, server: &str) -> io::Result<Vec<String>> {
    // Only a missing .env means "empty env" (ds110): permission,
    // I/O, symlink-refusal or non-UTF8 errors must not silently
    // rebuild the subscription from defaults over the live file.
    let env_text = match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.env"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("etc/ddr/.env unreadable; refusing subscription rebuild: {e}"),
            ))
        }
    };
    let env = crate::envfile::parse_env(&env_text);
    // B-C22: invalid .env must not rebuild from defaults.
    if !env.problems.is_empty() {
        return Err(invalid(format!(
            "etc/ddr/.env invalid ({}); refusing subscription rebuild",
            env.problems.join("; ")
        )));
    }
    let server_owned;
    let server = if server.is_empty() {
        server_owned = env.get("LINK_IP").to_string();
        if server_owned.is_empty() || server_owned == "N/A" {
            return Err(invalid(
                "--server required for subscription rebuild (no LINK_IP in .env)",
            ));
        }
        &server_owned
    } else {
        server
    };
    let get_port = |k: &str, d: u16| env.get(k).parse::<u16>().unwrap_or(d);
    let mut spec = core::DeploySpec {
        core: core::CoreKind::parse(if env.get("CORE").is_empty() {
            "xray"
        } else {
            env.get("CORE")
        })?,
        mode: if env.get("MODE").is_empty() {
            "ALL".into()
        } else {
            env.get("MODE").to_string()
        },
        vless_port: get_port("VLESS_PORT", 443),
        xhttp_port: get_port("XHTTP_PORT", 2053),
        ss_port: get_port("SS_PORT", 8443),
        hy2_port: get_port("HY2_BASE_PORT", 443),
        api_port: core::xray_api_port(root),
        // VISION_SNI is the legacy Bash key (SNI switch writes
        // both); a root carrying only it must not fall back to
        // the default SNI in rebuilt links (best-v196 leg1).
        sni: if env.get("MODE") == "XHTTP" && !env.get("XHTTP_SNI").is_empty() {
            env.get("XHTTP_SNI").to_ascii_lowercase()
        } else if !env.get("VLESS_SNI").is_empty() {
            env.get("VLESS_SNI").to_ascii_lowercase()
        } else if !env.get("VISION_SNI").is_empty() {
            env.get("VISION_SNI").to_ascii_lowercase()
        } else {
            "www.microsoft.com".into()
        },
        hy2_domain: env.get("HY2_DOMAIN").to_ascii_lowercase(),
        acme_type: env.get("HY2_ACME_TYPE").to_ascii_lowercase(),
        acme_provider: env.get("HY2_ACME_DNS_PROVIDER").to_ascii_lowercase(),
        acme_token: env.get("HY2_ACME_DNS_CF_API_TOKEN").to_string(),
        cn_block: false,
        hy2_up_mbps: env.get("HY2_UP").parse().unwrap_or(100),
        hy2_down_mbps: env.get("HY2_DOWN").parse().unwrap_or(1000),
        hy2_masq_url: if env.get("HY2_MASQ_URL").is_empty() {
            "https://www.samsung.com/".into()
        } else {
            env.get("HY2_MASQ_URL").to_string()
        },
        server: server.to_string(),
        listen: "::".into(),
        hy2_hop_ports: crate::ops::hy2_hop_ports(
            env.get("HY2_CLASH_PORTS"),
            &crate::safe_open::read_capped_string(
                root.join("etc/hysteria/config.yaml"),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap_or_default(),
        )
        .unwrap_or_default(),
    };
    if spec.mode.is_empty() {
        spec.mode = "ALL".into();
    }
    // HTTP-01 carries no provider/token in .env by construction;
    // a stale pair must not fail the whole rebuild.
    if spec.acme_type != "dns" {
        spec.acme_provider.clear();
        spec.acme_token.clear();
    }
    // Existing state may carry HY2_ACME_TYPE=http with no domain
    // (self-signed hy2): rebuild must not fail every user write;
    // treat as self-signed, deploy-time validation stays strict.
    if spec.hy2_domain.is_empty() {
        spec.acme_type.clear();
    }
    let secrets = core::load_secrets(root);
    core::subscription_links(&spec, &secrets)?;
    // B-C22: validate registries before cert side effect.
    let _ = users::list_registries(root)?;
    let hy2_pin = core::ensure_hy2_self_signed_cert(root, &spec)?;
    let mut links = core::subscription_links_with_pin(&spec, &secrets, hy2_pin.as_deref())?;
    let mut notes = Vec::new();
    // A main inbound deleted singly (inbound remove) must not be
    // resurrected by a rebuild: MODE is too coarse to name every
    // remainder, so when any core config exists, main links are
    // kept only for tags actually present in a live config.
    // Env-only roots (no config at all) keep the old behavior.
    {
        let mut present: Vec<(String, String)> = Vec::new();
        let mut any_config = false;
        for (core_name, rel) in [
            ("xray", "usr/local/etc/xray/config.json"),
            ("sing-box", "etc/sing-box/config.json"),
        ] {
            // An existing-but-unreadable/unparseable config is not
            // "no inbounds" (ds110): treating it as authoritative
            // with an empty present-set stripped every main link.
            // Abort before writing; only NotFound means absent.
            let text = match crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                Ok(t) => t,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("{rel} unreadable; refusing subscription rebuild: {e}"),
                    ))
                }
            };
            any_config = true;
            let cfg = crate::jsonc::parse_jsonc(&text).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{rel} unparseable ({e}); refusing subscription rebuild"),
                )
            })?;
            if !cfg.is_object() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{rel} is not a JSON object; refusing subscription rebuild"),
                ));
            }
            match cfg.get("inbounds") {
                None => {}
                Some(v) => {
                    let a = v.as_array().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{rel} inbounds is not an array; refusing rebuild"),
                        )
                    })?;
                    for ib in a {
                        if let Some(t) = ib.get("tag").and_then(|v| v.as_str()) {
                            present.push((
                                core_name.to_string(),
                                if t == "vision" {
                                    "vless-in".into()
                                } else {
                                    t.to_string()
                                },
                            )); // legacy Bash tag alias
                        }
                    }
                }
            }
        }
        match crate::safe_open::read_capped_string(
            root.join("etc/hysteria/config.yaml"),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(y) => {
                any_config = true;
                // Top-level listen only: the nested trafficStats
                // listen must not resurrect a deleted hy2 inbound.
                // R11-1: any legal document shape counts.
                if crate::domain::yaml_has_top_key(&y, "listen") {
                    present.push(("hysteria".into(), "hy2-in".into()));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "etc/hysteria/config.yaml unreadable; refusing subscription rebuild: {e}"
                    ),
                ))
            }
        }
        if any_config {
            let want_tag = |id: &(String, String)| -> Option<&'static str> {
                match (id.0.as_str(), id.1.as_str()) {
                    ("vless", "A-Box-VLESS") => Some("vless-in"),
                    ("vless", "XHTTP") => Some("xhttp"),
                    ("ss", "A-Box-SS2022") => Some("ss-in"),
                    ("hysteria2", "A-Box-Hy2") => Some("hy2-in"),
                    _ => None,
                }
            };
            let before = links.len();
            // B-C22: present is per-core; a tag in the other
            // core does not keep this core's main link. Hy2 is
            // its own core. Unknown spec core falls back to any.
            let spec_core = match spec.core {
                core::CoreKind::Xray => "xray",
                core::CoreKind::SingBox => "sing-box",
                core::CoreKind::Hysteria => "hysteria",
                core::CoreKind::Shadowsocks => "shadowsocks",
            };
            links.retain(|l| match want_tag(&core::subscription::identity(l)) {
                Some("hy2-in") => present
                    .iter()
                    .any(|(c, t)| c == "hysteria" && t == "hy2-in"),
                Some(tag) => present.iter().any(|(c, t)| c == spec_core && t == tag),
                None => true,
            });
            if links.len() != before {
                notes.push(
                    "main link(s) for absent inbound(s) not regenerated (config is truth)".into(),
                );
            }
        }
    }
    // Hy2 multi-user: server auth is userpass, so the main link
    // must carry main:<password>, not the bare password.
    let registries = users::list_registries(root)?;
    let hy2_users = registries.iter().any(|reg| {
        let proto = reg
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(proto.as_str(), "hysteria" | "hysteria2" | "hy2")
            && reg
                .get("users")
                .and_then(|v| v.as_array())
                .is_some_and(|a| {
                    a.iter().any(|u| {
                        u.get("disabled").and_then(|v| v.as_bool()) != Some(true)
                            && u.get("name").and_then(|v| v.as_str()) != Some("main")
                    })
                })
    });
    if hy2_users {
        for l in links.iter_mut() {
            if l.starts_with("hysteria2://") {
                if let Some((_, rest)) = l.split_once('@') {
                    *l = format!(
                        "hysteria2://main:{}@{rest}",
                        core::pct_encode(&secrets.hy2_password)
                    );
                }
            }
        }
    }
    // Per-user links for every registry; failures are reported,
    // never silently dropped (a missing user link is a broken
    // subscription, and the operator must see which registry).
    for reg in &registries {
        let c = reg.get("core").and_then(|v| v.as_str()).unwrap_or("");
        let t = reg.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let protocol = reg.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
        // B-C22: exact protocol enum, no substring hits.
        let port = match protocol.to_ascii_lowercase().as_str() {
            "hysteria" | "hysteria2" | "hy2" => spec.hy2_port,
            "shadowsocks" | "ss" | "ss2022" => spec.ss_port,
            "trojan" => get_port("TROJAN_PORT", spec.vless_port),
            "socks" | "socks5" | "mixed" => get_port("SOCKS_PORT", 1080),
            _ => spec.vless_port,
        };
        match users::user_links(
            root,
            c,
            t,
            server,
            port,
            &spec.sni,
            &secrets.reality_public_key,
            &secrets.reality_short_id,
        ) {
            Ok(mut user_links) => links.append(&mut user_links),
            // Abort before writing (ds110): continuing would strip
            // this registry's existing links as "not regenerated"
            // and downgrade a working subscription on a transient
            // error.
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "user links {c}/{t} ({protocol}) failed: {e}; subscription left unchanged"
                    ),
                ))
            }
        }
    }
    // Merge into existing: preserve add-on links, strip stale main
    // identities and registry-user identities no longer enabled.
    let existing = core::subscription::read_existing(root);
    let regenerated: Vec<(String, String)> = links
        .iter()
        .map(|l| core::subscription::identity(l))
        .collect();
    let mut strip: Vec<(String, String)> = core::subscription::MAIN
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    for line in existing.lines() {
        let id = core::subscription::identity(line);
        if core::subscription::is_user_identity(&id) && !regenerated.contains(&id) {
            strip.push(id);
        }
    }
    let text = core::subscription::merge_owned(&existing, &strip, &links);
    let total = core::subscription::count(&text);
    // b11-2: uri-list.txt + subscription.base64 are one logical
    // write. Snapshot both first; a failure on the second write
    // rolls the first back (and reports rollback failure) instead
    // of leaving the pair inconsistent while returning Err.
    let sub_files = core::subscription::files(&text);
    let sub_targets: Vec<PathBuf> = sub_files.iter().map(|(rel, _)| root.join(rel)).collect();
    let mut sub_snapshot: Vec<Option<Vec<u8>>> = Vec::new();
    for t in &sub_targets {
        match crate::safe_open::read_capped(t, crate::safe_open::CAP_LARGE_BYTES) {
            Ok(bytes) => sub_snapshot.push(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => sub_snapshot.push(None),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "subscription snapshot {} unreadable: {e}; subscription left unchanged",
                        t.display()
                    ),
                ))
            }
        }
    }
    let write_both = (|| -> io::Result<()> {
        for ((_, data), t) in sub_files.iter().zip(sub_targets.iter()) {
            tx::atomic_write(t, data, 0o600)?;
        }
        Ok(())
    })();
    if let Err(e) = write_both {
        let failures = rollback_files(&sub_targets, &sub_snapshot, 0o600);
        return Err(err_with_rollback(e, "subscription", failures));
    }
    notes.push(format!(
        "subscription rebuilt: {total} link(s) -> etc/ddr/subscribe/uri-list.txt (+ subscription.base64); client export bundle: run `ops export` -> etc/ddr/export/ (main/ + users/<name>/)"
    ));
    Ok(notes)
}

/// /usr/local/bin/A-Box shortcut wrapper pointing at the Rust binary
/// path the operator passes (default /usr/local/bin/abox-rs).
pub fn install_shortcut(root: &Path, target: &str) -> io::Result<Vec<String>> {
    // The target lands in a shell script: whitelist the path
    // charset outright (`;id`, `$(id)`, backticks, `&&`, `>` all
    // refused). No shell metacharacter survives the whitelist, so
    // the historical unquoted exec form stays safe.
    if !target.starts_with('/')
        || target.len() > 4096
        || !target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
        || target.split('/').any(|c| c == "..")
    {
        return Err(invalid(format!("bad shortcut target {target:?}")));
    }
    let script = format!("#!/bin/sh\n# Managed by A-Box\nexec {target} \"$@\"\n");
    tx::atomic_write(&root.join("usr/local/bin/A-Box"), script.as_bytes(), 0o755)?;
    Ok(vec![format!("shortcut /usr/local/bin/A-Box -> {target}")])
}

/// Locale name shape for etc/locale.conf (`LANG=<loc>`): `C`,
/// `POSIX`, `C.UTF-8`, or `ll[_CC][.codeset][@modifier]`. Anything
/// with whitespace/newline/`=`/`;`/`$()` is refused before it can
/// inject extra keys into a file other tools parse (or source).
pub fn valid_locale_name(loc: &str) -> bool {
    if loc.is_empty() || loc.len() > 64 {
        return false;
    }
    let (base, modifier) = match loc.split_once('@') {
        Some((b, m)) => (b, Some(m)),
        None => (loc, None),
    };
    if let Some(m) = modifier {
        if m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    let (lang_territory, codeset) = match base.split_once('.') {
        Some((b, c)) => (b, Some(c)),
        None => (base, None),
    };
    if let Some(c) = codeset {
        if c.is_empty() || !c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    if matches!(lang_territory, "C" | "POSIX") {
        return true;
    }
    let mut parts = lang_territory.split('_');
    let lang = parts.next().unwrap_or("");
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    match parts.next() {
        None => parts.next().is_none(),
        Some(territory) => {
            parts.next().is_none()
                && territory.len() == 2
                && territory.bytes().all(|b| b.is_ascii_uppercase())
        }
    }
}

/// Write etc/locale.conf with a validated locale (see above).
/// The menu locale page calls this; never write the file raw.
pub fn write_locale_conf(root: &Path, loc: &str) -> io::Result<Vec<String>> {
    if !valid_locale_name(loc) {
        return Err(invalid(format!("bad locale name {loc:?}")));
    }
    tx::atomic_write(
        &root.join("etc/locale.conf"),
        format!("LANG={loc}\n").as_bytes(),
        0o644,
    )?;
    Ok(vec![format!("locale written: LANG={loc}")])
}

/// YAML plain-scalar mapping key shape (hy2 userpass usernames and
/// friends): a key emitted unquoted as `name: 'secret'` must not
/// contain `: `, ` #`, flow indicators, quotes, or controls --
/// otherwise one crafted name injects whole extra YAML mappings.
/// Callers generating YAML keys must gate on this
/// (users.rs sync_hy2_yaml does).
pub fn valid_yaml_plain_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key.trim() == key
        && !key.starts_with([
            '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%',
            '@', '`',
        ])
        && !key.contains(": ")
        && !key.contains(" #")
        && !key.ends_with(':')
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
}

/// SSH key-only drop-in (etc/ssh/sshd_config.d/60-abox-key-only.conf).
/// Lockout guard reuses bootstrap_guard::ssh_valid_key_users --
/// the same judgement as the trial path: any login user from
/// etc/passwd (root/ubuntu fallback only when passwd is absent)
/// holding a key sshd
/// would actually accept (valid key blob, StrictModes-safe
/// .ssh/file modes, ownership on the production root). A stray
/// non-empty authorized_keys with garbage lines, or a valid key
/// belonging to `admin`/`debian` only, is judged correctly
/// instead of the old root/ubuntu non-empty-line check.
/// --force in caller bypasses by passing force=true.
pub fn ssh_key_only(root: &Path, force: bool) -> io::Result<Vec<String>> {
    let key_users = crate::bootstrap_guard::ssh_valid_key_users(root);
    if key_users.is_empty() && !force {
        return Err(invalid(
            "no valid authorized public key for any login user; refusing key-only (lockout guard, --force to override)",
        ));
    }
    let rel = "etc/ssh/sshd_config.d/60-abox-key-only.conf";
    // S5: ChallengeResponseAuthentication is the spelling every
    // OpenSSH accepts (KbdInteractiveAuthentication needs >=8.7;
    // the old name is its deprecated alias since then). This
    // path has no sshd probe, so it writes the compatible name;
    // the trial path probes and writes the native spelling.
    // B-C04: never overwrite a foreign same-name drop-in.
    if let Ok(existing) = crate::safe_open::read_capped_string_nofollow(
        root.join(rel),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        if existing.lines().next() != Some("# Managed by A-Box") {
            return Err(invalid(format!(
                "{rel} exists without the A-Box marker (foreign drop-in); refusing to overwrite"
            )));
        }
    }
    let content = "# Managed by A-Box\nPasswordAuthentication no\nChallengeResponseAuthentication no\nPubkeyAuthentication yes\n";
    tx::atomic_write(&root.join(rel), content.as_bytes(), 0o644)?;
    Ok(vec![format!(
        "{rel} written (valid key users: {}); reload sshd to apply (systemctl reload ssh/sshd)",
        if key_users.is_empty() {
            "none, forced".to_string()
        } else {
            key_users.join(",")
        }
    )])
}

pub fn ssh_key_only_remove(root: &Path) -> io::Result<Vec<String>> {
    let rel = "etc/ssh/sshd_config.d/60-abox-key-only.conf";
    // B-C04: only our marker drop-in is removed.
    match crate::safe_open::read_capped_string_nofollow(
        root.join(rel),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) if t.lines().next() != Some("# Managed by A-Box") => {
            return Err(invalid(format!(
                "{rel} has no A-Box marker (foreign drop-in); refusing to remove"
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(vec!["key-only drop-in absent".into()]);
        }
        Err(e) => return Err(e),
    }
    match fs::remove_file(root.join(rel)) {
        Ok(()) => Ok(vec![format!("{rel} removed; reload sshd to apply")]),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec!["key-only drop-in absent".into()]),
        Err(e) => Err(e),
    }
}

// ============================================================ Leg C: toolbox 1/2/3/8
// Bash parity: 1 run_acheck_tool (12-wallos.sh), 2/3
// run_mirrored_test_script (11-dns-backup.sh), 8 host_network_menu
// (10-users-dns.sh: ip-pref / timezone / fast-mode+download-source;
// DNS itself already lives in dns.rs).
//
// Trust model, unchanged from Bash: A-Check only ever runs from the
// pinned test-tools-mirror release after the Ed25519-signed
// SHA256SUMS verifies (fail-closed, no stale-cache execution).
// bench.sh / Check.Place run upstream-first only when the
// downloaded bytes match the pinned SHA-256 below (plus structural
// validation + `bash -n`); any pin mismatch, fetch failure or
// validation failure falls back to the same signed mirror, and if
// the mirror also fails nothing runs (111批, user decision
// 2026-12-21: pin the digest, mismatch falls back to the mirror).
// Staging and execution are separate functions so the menu leg owns
// the [y/n] confirmation (Bash confirms 2/3, not 1); execute_staged
// re-verifies the staged file's SHA256 before running, closing the
// stage-to-execute window. Downloads go through Executor curl argv
// (https-pinned); script execution cannot (Executor whitelist has
// no python3/bash), so run_controlled below is the exact, narrow
// runner: allowlisted program, argv only, cleared environment.

pub const TEST_TOOLS_MIRROR_BASE: &str =
    "https://github.com/alariclin/A-Box/releases/download/test-tools-mirror";
pub const BENCH_UPSTREAM_URL: &str = "https://bench.sh";
pub const CHECK_PLACE_UPSTREAM_URL: &str = "https://Check.Place";
/// Pinned SHA-256 of the upstream bench.sh / Check.Place.sh bytes.
/// Fetched live from the upstream URLs above on 2026-12-21 and
/// cross-checked byte-identical against the signed test-tools-mirror
/// copies (manifest retrieved_at_utc=2026-12-20T21:20:50Z; mirror
/// SHA256SUMS carries the same two digests). Refresh procedure:
/// manually review the new upstream script, refresh the mirror with
/// the same digest as KNOWN_GOOD_SHA256 (update-mirrors.yml), then
/// update these constants in the same change. Until then an upstream
/// change simply falls back to the signed mirror copy.
pub const BENCH_UPSTREAM_SHA256_PIN: &str =
    "fbc7d7ec27f59939ba798f456ed3d31931c6d3d4604a63e6d563b19a4974ae04";
pub const CHECK_PLACE_UPSTREAM_SHA256_PIN: &str =
    "77bc40c1dc1b00af7d809972bf7d3110f5a1d39ef816959cca7283d29c932ed4";
/// Built-in IP-info provider (toolbox 3 without Check.Place).
pub const IP_INFO_URL: &str = "https://ipwho.is/";
/// Built-in download-speed leg target (10 MB, Cloudflare speed test).
pub const BENCH_NET_URL: &str = "https://speed.cloudflare.com/__down?bytes=10000000";

/// A downloaded, verified tool ready for the menu to confirm+run.
#[derive(Debug, Clone)]
pub struct StagedTool {
    pub label: String,
    /// Human source line: upstream LIVE vs signed mirror + release.
    pub source: String,
    pub sha256: String,
    /// Staged file inside `stage_dir` (the file that will run).
    pub path: PathBuf,
    pub stage_dir: PathBuf,
    /// Exact argv execute_staged will run (no shell).
    pub argv: Vec<String>,
    /// External commands that must exist before execution.
    pub requires: Vec<&'static str>,
    pub notes: Vec<String>,
}

impl StagedTool {
    /// Remove the stage directory (Bash rm -rf "$work" on every exit).
    pub fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.stage_dir);
    }
    /// Required commands missing from PATH (Bash W4-tb2/tb3b upfront
    /// refusal: bench.sh needs wget, Check.Place.sh needs whiptail).
    pub fn missing_requires(&self) -> Vec<&'static str> {
        self.requires
            .iter()
            .copied()
            .filter(|c| !program_in_path(c))
            .collect()
    }
}

pub fn program_in_path(name: &str) -> bool {
    if name.contains('/') {
        return is_executable_file(Path::new(name));
    }
    // Trusted dirs only, matching run_controlled's pinned PATH:
    // a tool only in caller PATH would not be found at exec time.
    crate::safe_open::program_in_trusted_path(name)
}

fn is_executable_file(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// The one controlled runner for toolbox execution. Allowlist:
/// python3 / bash / timedatectl (bare name or /bin,/usr/bin,
/// /usr/local/bin), with argv shapes constrained to script-file
/// forms (bash [-n] SCRIPT..., python3 SCRIPT...,
/// timedatectl set-timezone TZ): inline -c/-m code is refused
/// even though the program name is allowlisted. Cleared env
/// (PATH/HOME/LANG/TERM
/// only, mirroring Bash `env -i`), hard timeout with kill.
/// `inherit=true` gives the child the terminal (interactive
/// scripts: A-Check, Check.Place whiptail menu) and returns empty
/// stdout; otherwise stdout is captured, stdin closed.
pub fn run_controlled(
    argv: &[String],
    timeout: Duration,
    inherit: bool,
) -> io::Result<(i32, String)> {
    run_controlled_inner(argv, timeout, inherit, false)
}

/// `direct=true` is the staged-binary entry (ds110): the caller
/// (execute_staged) has already pinned argv[0] to the verified
/// staged acheck-rs inside its stage dir and re-hashed it; the
/// generic interpreter allowlist must not refuse it, and it must
/// not become a general "run any path" hole either.
fn run_controlled_inner(
    argv: &[String],
    timeout: Duration,
    inherit: bool,
    direct: bool,
) -> io::Result<(i32, String)> {
    let Some(prog) = argv.first() else {
        return Err(invalid("empty argv"));
    };
    let base = if direct {
        if !prog.starts_with('/') || argv.len() != 1 {
            return Err(invalid(format!("direct staged argv refused: {argv:?}")));
        }
        prog.rsplit('/').next().unwrap_or(prog.as_str())
    } else {
        let base = if prog.starts_with('/') {
            let (dir, base) = prog.rsplit_once('/').unwrap_or(("", prog.as_str()));
            if !matches!(dir, "/bin" | "/usr/bin" | "/usr/local/bin") {
                return Err(invalid(format!("program path refused: {prog}")));
            }
            base
        } else if prog.contains('/') {
            return Err(invalid(format!("relative program path refused: {prog}")));
        } else {
            prog.as_str()
        };
        if !matches!(base, "python3" | "bash" | "timedatectl") {
            return Err(invalid(format!(
                "program not in toolbox allowlist (python3|bash|timedatectl): {prog}"
            )));
        }
        base
    };
    if argv
        .iter()
        .any(|a| a.bytes().any(|b| b == 0 || (b < 0x20 && b != b'\t')))
    {
        return Err(invalid("control character in argv"));
    }
    // Argument-shape gate: program-name allowlist alone would let
    // bash -c / python3 -c run arbitrary inline code.
    let args = &argv[1..];
    // Direct staged binary: argv shape was pinned by the caller
    // (single absolute path, re-hashed); no interpreter shape.
    let shape_ok = direct
        || match base {
            "bash" => match args.first().map(String::as_str) {
                Some("-n") => args.len() == 2 && !args[1].starts_with('-'),
                Some(first) => !first.starts_with('-'),
                None => false,
            },
            "python3" => args.first().is_some_and(|f| !f.starts_with('-')),
            "timedatectl" => {
                args.len() == 2 && args[0] == "set-timezone" && !args[1].starts_with('-')
            }
            _ => false,
        };
    if !shape_ok {
        return Err(invalid(format!(
            "argv shape refused for {base}: only script-file / set-timezone forms allowed"
        )));
    }
    let mut cmd = crate::safe_open::hardened_command(prog);
    cmd.args(&argv[1..])
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/root")
        .env("LANG", "C.UTF-8")
        .env(
            "TERM",
            std::env::var("TERM").unwrap_or_else(|_| "xterm".into()),
        );
    if inherit {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
    }
    // Own process group in BOTH modes (b12-1): group kill is the
    // only reliable way to reach backgrounded grandchildren on
    // normal exit -- a /proc snapshot alone races a fast-exiting
    // script. Inherit mode hands the terminal foreground to the
    // child's group below (job control), so interactive scripts
    // still read the tty and get Ctrl-C directly.
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        // The parent ignores SIGTTOU around tcsetpgrp; the child
        // must not inherit ignored job-control dispositions.
        unsafe {
            cmd.pre_exec(|| {
                for sig in [libc::SIGINT, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
                    libc::signal(sig, libc::SIG_DFL);
                }
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    // Hand terminal foreground to the child group (inherit only,
    // and only when stdin is a tty); restored on every exit path.
    let mut fg_handed_over = false;
    if inherit {
        // Race: child may not have setpgid'ed itself yet when we
        // tcsetpgrp; set it from the parent too (either wins, the
        // loser gets a benign error). Without this the child can
        // start as a background group and SIGTTIN-stop on tty read.
        unsafe {
            libc::setpgid(child_pid as libc::pid_t, child_pid as libc::pid_t);
        }
    }
    // M19: remember the ORIGINAL foreground group; restoring to
    // our own pgrp is wrong when the menu was not foreground.
    let mut orig_fg: libc::pid_t = 0;
    if inherit && unsafe { libc::isatty(0) } == 1 {
        unsafe {
            orig_fg = libc::tcgetpgrp(0);
            let prev = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
            fg_handed_over = libc::tcsetpgrp(0, child_pid as libc::pid_t) == 0;
            libc::signal(libc::SIGTTOU, prev);
        }
        if !fg_handed_over {
            // Child would read the tty as a background group and
            // SIGTTIN-stop; fail explicitly instead of wedging.
            kill_tree(child_pid, true);
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other(format!(
                "{prog}: cannot hand terminal foreground to child group"
            )));
        }
    }
    let restore_fg = |handed: &mut bool| {
        if *handed {
            unsafe {
                let prev = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
                let target = if orig_fg > 0 {
                    orig_fg
                } else {
                    libc::getpgrp()
                };
                libc::tcsetpgrp(0, target);
                libc::signal(libc::SIGTTOU, prev);
            }
            *handed = false;
        }
    };
    // Drain stdout concurrently: waiting for exit before reading
    // deadlocked against any child printing more than the pipe
    // buffer (it blocked on write, we blocked on wait, and the
    // timeout then killed a healthy run). Retention capped at
    // 1MiB; excess is read and discarded.
    let (otx, orx) = std::sync::mpsc::channel::<String>();
    if !inherit {
        if let Some(mut so) = child.stdout.take() {
            std::thread::spawn(move || {
                use std::io::Read;
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 64 * 1024];
                loop {
                    match so.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() < (1 << 20) {
                                let keep = ((1 << 20) - buf.len()).min(n);
                                buf.extend_from_slice(&chunk[..keep]);
                            }
                        }
                    }
                }
                let _ = otx.send(String::from_utf8_lossy(&buf).into_owned());
            });
        }
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    // Belt for setsid escapees from the child's group: snapshot
    // descendants (pid+starttime) while the child is alive --
    // after it exits they reparent to init and a ppid sweep
    // finds nothing. Accumulated across the run; starttime
    // guards against pid reuse at kill time.
    let mut seen_descendants: std::collections::HashMap<u32, u64> =
        std::collections::HashMap::new();
    let mut poll_tick: u32 = 0;
    loop {
        {
            poll_tick += 1;
            if poll_tick % 25 == 1 && seen_descendants.len() < 10_000 {
                for (pid, start) in snapshot_descendants(child_pid) {
                    seen_descendants.insert(pid, start);
                }
            }
        }
        // Peek exit WITHOUT reaping (WNOWAIT): while the child is
        // a zombie its pid/pgid cannot be recycled, so the
        // descendant cleanup below cannot hit an unrelated
        // process group. Reap only after cleanup.
        match child_state_peek(child_pid) {
            ChildState::Stopped => {
                // Ctrl-Z on the foreground child: we are not a
                // job-control shell and cannot fg/bg it; kill the
                // tree and hand the terminal back instead of
                // wedging the menu until the hard timeout.
                kill_tree(child_pid, true);
                let targets: Vec<(u32, u64)> =
                    seen_descendants.iter().map(|(p, st)| (*p, *st)).collect();
                kill_checked(&targets, libc::SIGKILL);
                let _ = child.kill();
                let _ = child.wait();
                restore_fg(&mut fg_handed_over);
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    format!("{prog} stopped (job control); killed"),
                ));
            }
            ChildState::Exited => {
                // b12-1: unconditional cleanup on normal exit too --
                // group kill plus snapshot-checked setsid escapees. A
                // backgrounded grandchild used to survive with our
                // privileges after the script returned.
                kill_tree(child_pid, true);
                let targets: Vec<(u32, u64)> =
                    seen_descendants.iter().map(|(p, st)| (*p, *st)).collect();
                kill_checked(&targets, libc::SIGKILL);
                // M19: wait failure must still restore fg.
                let status = match child.wait() {
                    Ok(st) => st,
                    Err(e) => {
                        restore_fg(&mut fg_handed_over);
                        return Err(e);
                    }
                };
                restore_fg(&mut fg_handed_over);
                let out = if inherit {
                    String::new()
                } else {
                    // Bounded: reader ends on pipe EOF once the group
                    // is dead; never hang on a setsid escapee.
                    orx.recv_timeout(Duration::from_millis(500))
                        .unwrap_or_default()
                };
                return Ok((status.code().unwrap_or(-1), out));
            }
            ChildState::Running => {}
        }
        if Instant::now() >= deadline {
            // Hard timeout means the whole tree (ds110):
            // Child::kill alone left bash/python grandchildren
            // running with our privileges after we returned.
            kill_tree(child_pid, true);
            let targets: Vec<(u32, u64)> =
                seen_descendants.iter().map(|(p, st)| (*p, *st)).collect();
            kill_checked(&targets, libc::SIGKILL);
            let _ = child.kill();
            let _ = child.wait();
            restore_fg(&mut fg_handed_over);
            if !inherit {
                let _ = orx.recv_timeout(Duration::from_millis(500));
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{prog} timed out after {timeout:?}; killed"),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// /proc snapshot: pid -> (ppid, starttime). Starttime
/// (field 22) distinguishes a pid from its later reuse.
fn proc_table() -> std::collections::HashMap<u32, (u32, u64)> {
    let mut table = std::collections::HashMap::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Some(info) = proc_info(pid) {
                table.insert(pid, info);
            }
        }
    }
    table
}

fn proc_info(pid: u32) -> Option<(u32, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm may contain spaces/parens; fields after ") " start at
    // field 3 (state), so ppid is index 1 and starttime (field
    // 22) is index 19.
    let rest = stat.rsplit(") ").next()?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let ppid = fields.get(1)?.parse::<u32>().ok()?;
    let start = fields.get(19)?.parse::<u64>().ok()?;
    Some((ppid, start))
}

fn descendants_of(
    root: u32,
    table: &std::collections::HashMap<u32, (u32, u64)>,
) -> Vec<(u32, u64)> {
    let mut out: Vec<(u32, u64)> = Vec::new();
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut frontier = vec![root];
    seen.insert(root);
    while let Some(parent) = frontier.pop() {
        for (pid, (ppid, start)) in table {
            if *ppid == parent && seen.insert(*pid) {
                out.push((*pid, *start));
                frontier.push(*pid);
            }
        }
    }
    out
}

fn snapshot_descendants(root: u32) -> Vec<(u32, u64)> {
    descendants_of(root, &proc_table())
}

/// Signal only pids whose starttime still matches the snapshot
/// (a recycled pid is a different process and is left alone).
fn kill_checked(targets: &[(u32, u64)], sig: i32) {
    for (pid, start) in targets {
        if proc_info(*pid).map(|(_, st)| st) == Some(*start) {
            unsafe {
                libc::kill(*pid as i32, sig);
            }
        }
    }
}

enum ChildState {
    Running,
    Exited,
    Stopped,
}

/// Peek child state WITHOUT reaping (waitid WNOWAIT): while the
/// child is a zombie its pid/pgid cannot be recycled, so the
/// descendant cleanup cannot hit an unrelated process group.
/// Errors read as Running -- the deadline path is the backstop.
fn child_state_peek(pid: u32) -> ChildState {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            &mut info,
            libc::WEXITED | libc::WUNTRACED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    if rc != 0 || unsafe { info.si_pid() } == 0 {
        return ChildState::Running;
    }
    match info.si_code {
        libc::CLD_STOPPED | libc::CLD_TRAPPED => ChildState::Stopped,
        _ => ChildState::Exited,
    }
}

/// SIGKILL a child and everything it spawned. With `group`, the
/// child leads its own process group and kill(-pid) reaches the
/// whole group (including reparented grandchildren); the /proc
/// descendant sweep additionally covers inherit mode, where the
/// child shares our foreground group and kill(-pid) would kill
/// us. b12-2: the sweep first SIGSTOPs the whole tree and
/// rescans until the descendant set is stable -- a stopped
/// parent cannot fork new children past the snapshot, closing
/// the single-snapshot race. Best-effort: races with exiting
/// processes are ignored.
fn kill_tree(pid: u32, group: bool) {
    let mut descendants: Vec<(u32, u64)> = Vec::new();
    for _ in 0..8 {
        let table = proc_table();
        let found = descendants_of(pid, &table);
        // Stop root + descendants, then rescan: anything forked
        // between snapshot and stop shows up in the next round.
        if table.contains_key(&pid) {
            unsafe {
                libc::kill(pid as i32, libc::SIGSTOP);
            }
        }
        kill_checked(&found, libc::SIGSTOP);
        let stable =
            found.len() == descendants.len() && found.iter().all(|d| descendants.contains(d));
        descendants = found;
        if stable {
            break;
        }
    }
    if group {
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    // Leaves-up so parents cannot respawn mid-sweep; they are
    // stopped and killed in the same pass regardless.
    let mut rev = descendants.clone();
    rev.reverse();
    kill_checked(&rev, libc::SIGKILL);
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }
}

fn stage_dir(root: &Path, tag: &str) -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    // Under etc/ddr (managed, root-owned on live hosts) rather than
    // /tmp: interpreters read the file, so noexec mounts do not
    // matter, and no world-writable base is involved. Exclusive
    // create with an urandom suffix at mode 0700: the old
    // pid+sequence name was predictable and create_dir_all
    // followed a pre-planted symlink, letting downloads and the
    // executed script land in an attacker-chosen directory.
    let base = crate::safe_open::ensure_state_dir(root)?;
    for _ in 0..64 {
        let mut rand = [0u8; 8];
        {
            use std::io::Read as _;
            fs::File::open("/dev/urandom")?.read_exact(&mut rand)?;
        }
        let dir = base.join(format!(
            ".tool-stage-{tag}-{}-{:016x}",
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
        "cannot create toolbox stage dir",
    ))
}

fn curl_download(
    exec: &mut dyn Executor,
    url: &str,
    dest: &Path,
    max_time: u32,
    max_bytes: u64,
) -> io::Result<()> {
    if let Ok(m) = fs::symlink_metadata(dest) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err(invalid(format!(
                "download dest {} is a symlink/non-regular file; refusing",
                dest.display()
            )));
        }
    }
    let tmp = crate::safe_open::create_download_tmp(dest)?;
    let tmp_s = tmp.to_string_lossy().into_owned();
    let mt = max_time.to_string();
    let max_filesize = max_bytes.to_string();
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
        &mt,
        "--max-filesize",
        &max_filesize,
        "-o",
        &tmp_s,
        url,
    ]);
    match r {
        Ok(()) => crate::safe_open::finish_download_tmp(&tmp, dest),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn curl_stdout(exec: &mut dyn Executor, argv: &[&str]) -> io::Result<String> {
    exec.run_stdin(argv, b"")
}

/// Download SHA256SUMS + .sig from the pinned mirror and verify the
/// Ed25519 signature fail-closed (Bash P3-02: direct verify, never
/// the degradable gate). Returns the sums text.
fn fetch_verified_sums(exec: &mut dyn Executor, stage: &Path, keys: &[&str]) -> io::Result<String> {
    let sums_path = stage.join("SHA256SUMS");
    let sig_path = stage.join("SHA256SUMS.sig");
    curl_download(
        exec,
        &format!("{TEST_TOOLS_MIRROR_BASE}/SHA256SUMS"),
        &sums_path,
        45,
        1 << 20,
    )?;
    curl_download(
        exec,
        &format!("{TEST_TOOLS_MIRROR_BASE}/SHA256SUMS.sig"),
        &sig_path,
        45,
        1 << 20,
    )?;
    let sums = crate::safe_open::read_capped(&sums_path, crate::safe_open::CAP_LARGE_BYTES)?;
    let sig = crate::safe_open::read_capped_string(&sig_path, crate::safe_open::CAP_CONFIG_BYTES)?;
    // Same 76-column base64 wrap as the geo mirror (CI `base64`
    // default); strip interior whitespace before the strict
    // decoder sees it.
    let sig: String = sig.chars().filter(|c| !c.is_whitespace()).collect();
    if !ed25519::verify_any_entries(keys, &sums, &sig) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SHA256SUMS Ed25519 signature verification failed; refusing download",
        ));
    }
    let text = String::from_utf8(sums).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "test-tools SHA256SUMS is not UTF-8; refusing download",
        )
    })?;
    // Purpose binding (ds110): the signature has no domain
    // prefix, so the exact entry set is what ties it to the
    // test-tools mirror -- extras/duplicates/missing entries
    // mean these signed bytes are some other mirror generation
    // or purpose and must not be trusted here.
    let mut seen: Vec<&str> = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(hash), Some(name), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("test-tools SHA256SUMS line malformed: {line:?}"),
            ));
        };
        let name = name.strip_prefix('*').unwrap_or(name);
        if hash.len() != 64
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            || !TEST_TOOLS_ENTRIES.contains(&name)
            || seen.contains(&name)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("test-tools SHA256SUMS has unexpected/duplicate entry {name}"),
            ));
        }
        seen.push(name);
    }
    if seen.len() != TEST_TOOLS_ENTRIES.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "test-tools SHA256SUMS entry set incomplete; refusing download",
        ));
    }
    Ok(text)
}

/// Exact signed entry set of the test-tools mirror (workflow
/// `sha256sum bench.sh Check.Place.sh acheck-rs-x86_64
/// acheck-rs-aarch64 YABS-LICENSE IPQuality-LICENSE
/// test-tools-manifest.txt`).
const TEST_TOOLS_ENTRIES: [&str; 7] = [
    "bench.sh",
    "Check.Place.sh",
    "acheck-rs-x86_64",
    "acheck-rs-aarch64",
    "YABS-LICENSE",
    "IPQuality-LICENSE",
    "test-tools-manifest.txt",
];
/// Anti-replay floors for the signed test-tools manifest
/// (ds110): the mirror tag is mutable, so a validly signed but
/// old generation must not downgrade the executed A-Check.
/// Retrieved-at floor matches the geo-mirror signing floor;
/// version floor is the workflow's reviewed A-Check pin.
/// Raising either floor requires republishing the mirror first.
const TEST_TOOLS_MIN_RETRIEVED: &str = "2026-10-15T22:59:00Z";
const TEST_TOOLS_MIN_ACHECK: (u64, u64, u64) = (4, 17, 1);
/// B-C23: max age for a signed test-tools generation (90d;
/// mirror republishes on A-Check bumps) + 1d future skew.
const TEST_TOOLS_MAX_AGE_SECS: i64 = 90 * 86_400;

/// Verify a hash-checked test-tools manifest names a generation
/// at/above the anti-replay floors; returns the A-Check version.
fn verify_test_tools_manifest(manifest: &[u8]) -> io::Result<String> {
    let text = String::from_utf8_lossy(manifest);
    let field = |key: &str| -> Option<&str> {
        let mut hits = text
            .lines()
            .filter_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix('=')));
        match (hits.next(), hits.next()) {
            (Some(v), None) => Some(v.trim()),
            _ => None, // missing or duplicated: refuse to guess
        }
    };
    let retrieved = field("retrieved_at_utc")
        .and_then(geo_manifest_epoch)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "test-tools manifest retrieved_at_utc missing/malformed/duplicated",
            )
        })?;
    let floor = geo_manifest_epoch(TEST_TOOLS_MIN_RETRIEVED).unwrap_or(i64::MAX);
    if retrieved < floor {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "test-tools manifest predates the signing floor; refusing replay",
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if now > 0 && (retrieved > now + 86_400 || now - retrieved > TEST_TOOLS_MAX_AGE_SECS) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "test-tools manifest stale/out-of-window (>90d old or >1d future); refusing replay of old signed generation",
        ));
    }
    let version = field("acheck.version").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "test-tools manifest acheck.version missing/duplicated",
        )
    })?;
    let parsed = (|| -> Option<(u64, u64, u64)> {
        let mut it = version.strip_prefix('v')?.split('.');
        let v = (
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
        );
        if it.next().is_some() {
            return None;
        }
        Some(v)
    })();
    match parsed {
        Some(v) if v >= TEST_TOOLS_MIN_ACHECK => Ok(version.to_string()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "test-tools manifest acheck.version {version:?} below floor v{}.{}.{}; refusing downgrade replay",
                TEST_TOOLS_MIN_ACHECK.0, TEST_TOOLS_MIN_ACHECK.1, TEST_TOOLS_MIN_ACHECK.2
            ),
        )),
    }
}

fn sha256_of_file(path: &Path) -> io::Result<String> {
    // Streamed (Q7) from an O_NOFOLLOW handle: staged scripts are
    // re-hashed right before execution, so the bytes hashed must
    // be the bytes of that inode, not a swapped symlink target.
    let f = core::cert::open_regular_nofollow(path)?;
    core::cert::sha256_hex_reader(f)
}

/// Toolbox 1: stage A-Check (Rust binary) from the pinned signed
/// mirror. Production entry (hardcoded trust root).
pub fn stage_acheck(root: &Path, exec: &mut dyn Executor) -> io::Result<StagedTool> {
    stage_acheck_with_keys(root, exec, ed25519::ABOX_SIGNING_PUBKEYS)
}

/// [`stage_acheck`] with explicit trust-root entries (tests inject
/// their own key; production must use the hardcoded table).
/// A-Check is Rust-only since v4.17.0: the mirror carries
/// `acheck-rs-x86_64` / `acheck-rs-aarch64` extracted from the
/// upstream release zips; no Python is required or used.
pub fn stage_acheck_with_keys(
    root: &Path,
    exec: &mut dyn Executor,
    keys: &[&str],
) -> io::Result<StagedTool> {
    let asset = match std::env::consts::ARCH {
        "x86_64" => "acheck-rs-x86_64",
        "aarch64" => "acheck-rs-aarch64",
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("A-Check has no Linux binary for arch {other}"),
            ));
        }
    };
    let stage = stage_dir(root, "acheck")?;
    let result = (|| -> io::Result<StagedTool> {
        let sums = fetch_verified_sums(exec, &stage, keys)?;
        let expected = health::sha256sums_entry(&sums, asset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no {asset} entry in signed SHA256SUMS"),
            )
        })?;
        // Version from the signed manifest (its own sha is in the
        // same signed sums); a mirror without it is not trusted
        // to name what it ships.
        let manifest_expected = health::sha256sums_entry(&sums, "test-tools-manifest.txt")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "no test-tools-manifest.txt entry in signed SHA256SUMS",
                )
            })?;
        let manifest_path = stage.join("test-tools-manifest.txt");
        curl_download(
            exec,
            &format!("{TEST_TOOLS_MIRROR_BASE}/test-tools-manifest.txt"),
            &manifest_path,
            45,
            1 << 20,
        )?;
        let manifest = crate::safe_open::read_capped(&manifest_path, 1 << 20)?;
        if tx::sha256_hex(&manifest) != manifest_expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "test-tools-manifest.txt sha256 mismatch vs signed SHA256SUMS",
            ));
        }
        let version = verify_test_tools_manifest(&manifest)?;
        let path = stage.join("acheck-rs");
        curl_download(
            exec,
            &format!("{TEST_TOOLS_MIRROR_BASE}/{asset}"),
            &path,
            180,
            32 << 20,
        )?;
        let data = crate::safe_open::read_capped(&path, 32 << 20)?;
        let sha = tx::sha256_hex(&data);
        if sha != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{asset} sha256 mismatch: got {sha}, signed {expected}"),
            ));
        }
        health::acheck_elf_ok(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        // Staged copy must be executable; cache copy 0700 (it is a
        // binary, owner-only). Dest must be absent or a plain
        // regular file; install failure refuses the run rather
        // than falling back to a stale cache.
        tx::atomic_write(&path, &data, 0o700)?;
        let cache = root.join("etc/ddr/tools/acheck-rs");
        if let Ok(md) = fs::symlink_metadata(&cache) {
            if md.file_type().is_symlink() || !md.is_file() {
                return Err(invalid(
                    "etc/ddr/tools/acheck-rs exists and is not a plain file; refusing",
                ));
            }
        }
        tx::atomic_write(&cache, &data, 0o700)?;
        Ok(StagedTool {
            label: "A-Check IP reputation check".into(),
            source: "A-Box Release test-tools-mirror (Ed25519-signed SHA256SUMS)".into(),
            sha256: sha,
            argv: vec![path.to_string_lossy().into_owned()],
            path,
            stage_dir: stage.clone(),
            requires: vec![],
            notes: vec![format!(
                "A-Check version {version}; cache etc/ddr/tools/acheck-rs (0700)"
            )],
        })
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    result
}

/// Toolbox 2/3 script kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestScriptKind {
    Benchmark,
    IpQuality,
}

impl TestScriptKind {
    pub fn label(&self) -> &'static str {
        match self {
            TestScriptKind::Benchmark => "System benchmark and download speed",
            TestScriptKind::IpQuality => "IP quality, streaming unlock and route test",
        }
    }
    pub fn upstream_url(&self) -> &'static str {
        match self {
            TestScriptKind::Benchmark => BENCH_UPSTREAM_URL,
            TestScriptKind::IpQuality => CHECK_PLACE_UPSTREAM_URL,
        }
    }
    pub fn asset(&self) -> &'static str {
        match self {
            TestScriptKind::Benchmark => "bench.sh",
            TestScriptKind::IpQuality => "Check.Place.sh",
        }
    }
    /// Pinned upstream SHA-256; upstream bytes that differ are
    /// never run live (signed-mirror fallback instead).
    pub fn pinned_sha256(&self) -> &'static str {
        match self {
            TestScriptKind::Benchmark => BENCH_UPSTREAM_SHA256_PIN,
            TestScriptKind::IpQuality => CHECK_PLACE_UPSTREAM_SHA256_PIN,
        }
    }
    pub fn requires(&self) -> Vec<&'static str> {
        match self {
            // bench.sh downloads speedtest-cli with wget;
            // Check.Place.sh needs whiptail for its menu.
            TestScriptKind::Benchmark => vec!["wget"],
            TestScriptKind::IpQuality => vec!["whiptail"],
        }
    }
    fn extra_args(&self) -> Vec<String> {
        match self {
            TestScriptKind::Benchmark => vec![],
            TestScriptKind::IpQuality => vec!["-I".into()],
        }
    }
}

fn bash_syntax_ok(path: &Path) -> io::Result<bool> {
    let (rc, _) = run_controlled(
        &[
            "bash".into(),
            "-n".into(),
            path.to_string_lossy().into_owned(),
        ],
        Duration::from_secs(15),
        false,
    )?;
    Ok(rc == 0)
}

/// Toolbox 2/3: stage bench.sh / Check.Place.sh, upstream first
/// only on pinned-SHA-256 match (structural + bash -n too), signed
/// pinned mirror as fallback on any mismatch/failure.
pub fn stage_test_script(
    root: &Path,
    exec: &mut dyn Executor,
    kind: TestScriptKind,
) -> io::Result<StagedTool> {
    stage_test_script_with_keys(root, exec, kind, ed25519::ABOX_SIGNING_PUBKEYS)
}

pub fn stage_test_script_with_keys(
    root: &Path,
    exec: &mut dyn Executor,
    kind: TestScriptKind,
    keys: &[&str],
) -> io::Result<StagedTool> {
    stage_test_script_with_pin(root, exec, kind, keys, kind.pinned_sha256())
}

/// [`stage_test_script_with_keys`] with an explicit upstream pin
/// (tests inject the fixture digest; production must use the
/// hardcoded [`TestScriptKind::pinned_sha256`] table).
pub fn stage_test_script_with_pin(
    root: &Path,
    exec: &mut dyn Executor,
    kind: TestScriptKind,
    keys: &[&str],
    pinned_sha256: &str,
) -> io::Result<StagedTool> {
    let stage = stage_dir(root, kind.asset())?;
    let result = (|| -> io::Result<StagedTool> {
        let mut notes = Vec::new();
        // Upstream first, but only the pinned bytes may run live:
        // structural shape alone never authorises execution
        // (toolbox-pin supersedes the ds111 unpinned-upstream
        // design; the mirror leg keeps the ds110 anti-replay
        // manifest gate below).
        let upstream = stage.join("upstream.sh");
        let upstream_check: Result<(), String> =
            curl_download(exec, kind.upstream_url(), &upstream, 180, 16 << 20)
                .map_err(|e| format!("upstream fetch failed: {e}"))
                .and_then(|()| {
                    let data = crate::safe_open::read_capped(
                        &upstream,
                        crate::safe_open::CAP_LARGE_BYTES,
                    )
                    .map_err(|e| format!("upstream read failed: {e}"))?;
                    health::test_script_structural_ok(&data)?;
                    let got = tx::sha256_hex(&data);
                    if got != pinned_sha256 {
                        return Err(format!(
                            "upstream {} sha256 {got} does not match pinned SHA-256 {pinned_sha256}; upstream copy not run",
                            kind.asset()
                        ));
                    }
                    Ok(())
                })
                .and_then(|()| match bash_syntax_ok(&upstream) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err("upstream failed bash -n".to_string()),
                    Err(e) => Err(format!("upstream bash -n could not run: {e}")),
                });
        let (path, source) = match upstream_check {
            Ok(()) => (
                upstream,
                format!(
                    "{} (pinned SHA-256 match, structural+bash -n checked)",
                    kind.upstream_url()
                ),
            ),
            Err(reason) => {
                let _ = fs::remove_file(&upstream);
                notes.push(format!("{reason}; using pinned signed mirror"));
                let sums = fetch_verified_sums(exec, &stage, keys)?;
                // Manifest is the anti-replay gate (ds110), not
                // an optional note: digest must match the signed
                // sums and the generation must clear the floors,
                // exactly as on the A-Check leg.
                let manifest = stage.join("manifest.txt");
                curl_download(
                    exec,
                    &format!("{TEST_TOOLS_MIRROR_BASE}/test-tools-manifest.txt"),
                    &manifest,
                    45,
                    1 << 20,
                )?;
                let manifest_bytes = crate::safe_open::read_capped(&manifest, 1 << 20)?;
                let want = health::sha256sums_entry(&sums, "test-tools-manifest.txt");
                if want.as_deref() != Some(tx::sha256_hex(&manifest_bytes).as_str()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "test-tools-manifest.txt sha256 mismatch vs signed SHA256SUMS",
                    ));
                }
                verify_test_tools_manifest(&manifest_bytes)?;
                notes.extend(
                    String::from_utf8_lossy(&manifest_bytes)
                        .lines()
                        .take(12)
                        .map(str::to_string),
                );
                let expected = health::sha256sums_entry(&sums, kind.asset()).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("no {} entry in signed SHA256SUMS", kind.asset()),
                    )
                })?;
                let mirror = stage.join("mirror.sh");
                curl_download(
                    exec,
                    &format!("{TEST_TOOLS_MIRROR_BASE}/{}", kind.asset()),
                    &mirror,
                    180,
                    16 << 20,
                )?;
                let data =
                    crate::safe_open::read_capped(&mirror, crate::safe_open::CAP_LARGE_BYTES)?;
                let sha = tx::sha256_hex(&data);
                if sha != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{} sha256 mismatch: got {sha}, signed {expected}",
                            kind.asset()
                        ),
                    ));
                }
                if sha != pinned_sha256 {
                    // Signed mirror is the fallback trust root: a
                    // mirror refreshed ahead of this binary's pin
                    // is still accepted, but say so plainly.
                    notes.push(format!(
                        "mirror {} sha256 {sha} differs from pinned SHA-256 {pinned_sha256}; signed mirror copy used",
                        kind.asset()
                    ));
                }
                health::test_script_structural_ok(&data)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if !bash_syntax_ok(&mirror)? {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{} failed bash -n; not run", kind.asset()),
                    ));
                }
                (
                    mirror,
                    "A-Box Release test-tools-mirror (Ed25519-signed SHA256SUMS)".into(),
                )
            }
        };
        let sha256 = sha256_of_file(&path)?;
        let mut argv = vec!["bash".to_string(), path.to_string_lossy().into_owned()];
        argv.extend(kind.extra_args());
        Ok(StagedTool {
            label: kind.label().into(),
            source,
            sha256,
            path,
            stage_dir: stage.clone(),
            argv,
            requires: kind.requires(),
            notes,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    result
}

/// Run a staged tool after the menu's confirmation. Re-verifies
/// the staged file SHA256 (stage-to-execute window) and refuses
/// upfront when a required command is missing. Interactive:
/// inherits the terminal. Caller cleans up afterwards.
pub fn execute_staged(tool: &StagedTool, timeout: Duration) -> io::Result<i32> {
    let missing = tool.missing_requires();
    if !missing.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{} needs {} ; install it and retry (nothing was run)",
                tool.label,
                missing.join(", ")
            ),
        ));
    }
    let sha = sha256_of_file(&tool.path)?;
    if sha != tool.sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "staged file changed since verification (sha {sha} != {}); refusing to run",
                tool.sha256
            ),
        ));
    }
    // Two argv shapes only (ds110): the staged A-Check binary
    // itself (argv == [stage/acheck-rs], no extra args), or an
    // allowlisted interpreter whose script argument is exactly
    // the re-hashed staged file. Anything else would run bytes
    // the sha check above never covered.
    let path_s = tool.path.to_string_lossy().into_owned();
    let direct = tool.argv.len() == 1 && tool.argv[0] == path_s;
    if direct {
        use std::os::unix::fs::PermissionsExt;
        let md = fs::symlink_metadata(&tool.path)?;
        if tool.path.file_name().and_then(|n| n.to_str()) != Some("acheck-rs")
            || tool.path.parent() != Some(tool.stage_dir.as_path())
            || md.file_type().is_symlink()
            || !md.is_file()
            || md.permissions().mode() & 0o111 == 0
        {
            return Err(invalid(format!(
                "staged direct binary refused: {}",
                tool.path.display()
            )));
        }
    } else if tool.argv.get(1).map(String::as_str) != Some(path_s.as_str()) {
        return Err(invalid(format!(
            "staged argv does not name the verified file: {:?}",
            tool.argv
        )));
    }
    let (rc, _) = run_controlled_inner(&tool.argv, timeout, true, direct)?;
    Ok(rc)
}

/// Deletes the bench temp file on every exit path (write /
/// sync / reopen / read failures included), not just success.
struct RemoveOnDrop(PathBuf);
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Toolbox 2 built-in leg: CPU (single-thread integer loop),
/// disk write/read (32 MiB under etc/ddr, fsync on write), and an
/// optional network download leg via Executor curl. `net_url=None`
/// leaves the net fields None; a failed net leg is an Err, never a
/// silently-zero report. This is a quick local gauge, not bench.sh
/// (no multi-location speedtest, no Geekbench-style suite).
pub fn run_builtin_benchmark(
    root: &Path,
    exec: &mut dyn Executor,
    net_url: Option<&str>,
) -> io::Result<health::BenchReport> {
    // CPU: xorshift64* mix for ~300 ms.
    let cpu_mops = {
        let start = Instant::now();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut iters: u64 = 0;
        while start.elapsed() < Duration::from_millis(300) {
            for _ in 0..100_000 {
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                x = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
            }
            iters += 100_000;
        }
        std::hint::black_box(x);
        iters as f64 / 1_000_000.0 / start.elapsed().as_secs_f64()
    };
    // Disk: 32 MiB write+fsync, then read back and verify.
    let (disk_write_mbps, disk_read_mbps) = {
        use std::io::{Read, Write};
        let dir = crate::safe_open::ensure_state_dir(root)?;
        // O_EXCL + urandom name at 0600: File::create on a
        // predictable pid path truncates a pre-planted symlink
        // target with 32 MiB of bench data.
        let (file, mut f) = {
            use std::io::Read as _;
            use std::os::unix::fs::OpenOptionsExt;
            let mut created = None;
            for _ in 0..64 {
                let mut rand = [0u8; 8];
                fs::File::open("/dev/urandom")?.read_exact(&mut rand)?;
                let path = dir.join(format!(
                    ".bench-disk-{}-{:016x}",
                    std::process::id(),
                    u64::from_le_bytes(rand)
                ));
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(f) => {
                        created = Some((path, f));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            created.ok_or_else(|| {
                io::Error::new(io::ErrorKind::AlreadyExists, "cannot create bench file")
            })?
        };
        let _bench_guard = RemoveOnDrop(file.clone());
        let chunk = vec![0xa5u8; 1 << 20];
        let t0 = Instant::now();
        {
            for _ in 0..32 {
                f.write_all(&chunk)?;
            }
            f.sync_all()?;
        }
        drop(f);
        let write_s = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        let mut total: u64 = 0;
        {
            let mut f = core::cert::open_regular_nofollow(&file)?;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                // b12-3: verify content, not just length -- a
                // same-length corruption must not report success.
                if buf[..n].iter().any(|&b| b != 0xa5) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "disk bench read-back content mismatch (expected 0xa5 pattern)",
                    ));
                }
                total += n as u64;
            }
        }
        let read_s = t1.elapsed().as_secs_f64();
        if total != 32 * (1 << 20) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "disk bench read back {total} bytes, expected {}",
                    32 * (1 << 20)
                ),
            ));
        }
        (
            32.0 * 1_048_576.0 / 1_000_000.0 / write_s,
            32.0 * 1_048_576.0 / 1_000_000.0 / read_s,
        )
    };
    let (net_down_mbps, net_latency_ms) = match net_url {
        None => (None, None),
        Some(url) => {
            if !url.starts_with("https://") {
                return Err(invalid(format!("benchmark net URL must be https: {url}")));
            }
            let stage = stage_dir(root, "bench-net")?;
            let dest = stage.join("payload.bin");
            let dest_s = dest.to_string_lossy().into_owned();
            let out = curl_stdout(
                exec,
                &[
                    "curl",
                    "-fLsS",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    "60",
                    "--max-filesize",
                    "67108864",
                    "-w",
                    "%{size_download} %{time_total} %{time_connect}",
                    "-o",
                    &dest_s,
                    url,
                ],
            );
            let _ = fs::remove_dir_all(&stage);
            let out = out?;
            let mut it = out.split_whitespace();
            let bytes: u64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let secs: f64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
            let connect: f64 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
            let mbps = health::throughput_mbps(bytes, secs).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("benchmark download returned no usable timing: {out:?}"),
                )
            })?;
            (Some(mbps), (connect > 0.0).then_some(connect * 1000.0))
        }
    };
    Ok(health::BenchReport {
        cpu_mops,
        disk_write_mbps,
        disk_read_mbps,
        net_down_mbps,
        net_latency_ms,
    })
}

/// Toolbox 3 built-in leg: IP-info lookup (geo/ISP/hosting/proxy
/// flags as the provider reports them). Streaming unlock and
/// return-route are not measured here; use the Check.Place script.
pub fn fetch_ip_info(exec: &mut dyn Executor, ip: Option<&str>) -> io::Result<health::IpInfo> {
    let url = match ip {
        None => IP_INFO_URL.to_string(),
        Some(ip) => {
            let parsed: IpAddr = ip
                .parse()
                .map_err(|_| invalid(format!("not an IP address: {ip}")))?;
            format!("{IP_INFO_URL}{parsed}")
        }
    };
    let body = curl_stdout(
        exec,
        &[
            "curl",
            "-fLsS",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "5",
            "--max-time",
            "15",
            "--max-filesize",
            "1048576",
            &url,
        ],
    )?;
    health::parse_ip_info_json(&body).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "IP-info provider returned no usable record",
        )
    })
}

// ---------------------------------------------------------- toolbox 8: IP pref / public IP

const IP_PREF_REL: &str = "etc/ddr/.ip-pref";
const FAST_MODE_REL: &str = "etc/ddr/.fast-mode";
const PUBLIC_IP_CACHE_REL: &str = "etc/ddr/.public_ip.cache";
pub const PUBLIC_IP_CACHE_TTL_SECS: i64 = 600;

/// Read a small state file with Bash trust gates: plain file, not
/// a symlink, not group/other-writable. (Owner 0:0 is a live-host
/// property; root-relative sandbox roots cannot assert it.)
fn read_state_file(root: &Path, rel: &str) -> Option<String> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt;
    // O_NOFOLLOW handle + fstat: mode check and read hit the same
    // inode (no check-then-read symlink swap).
    let mut f = core::cert::open_regular_nofollow(&root.join(rel)).ok()?;
    let md = f.metadata().ok()?;
    if md.permissions().mode() & 0o022 != 0 || md.len() > 4096 {
        return None;
    }
    let mut text = String::new();
    io::Read::by_ref(&mut f)
        .take(4097)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= 4096).then_some(text)
}

pub fn read_ip_pref(root: &Path) -> IpPref {
    read_state_file(root, IP_PREF_REL)
        .and_then(|t| IpPref::parse(t.trim()))
        .unwrap_or(IpPref::Dual)
}

pub fn save_ip_pref(root: &Path, pref: IpPref) -> io::Result<Vec<String>> {
    tx::atomic_write(
        &root.join(IP_PREF_REL),
        format!("{}\n", pref.as_str()).as_bytes(),
        0o600,
    )?;
    Ok(vec![format!(
        "IP preference saved: {} (listener {} for future deployments; running nodes need redeploy/restart)",
        pref.as_str(),
        pref.listener()
    )])
}

pub fn read_fast_mode(root: &Path) -> bool {
    read_state_file(root, FAST_MODE_REL)
        .map(|t| t.trim() == "1")
        .unwrap_or(false)
}

pub fn save_fast_mode(root: &Path, fast: bool) -> io::Result<Vec<String>> {
    tx::atomic_write(
        &root.join(FAST_MODE_REL),
        if fast { b"1\n" } else { b"0\n" },
        0o600,
    )?;
    Ok(vec![format!(
        "{} mode saved{}",
        if fast { "fast" } else { "strict" },
        if fast {
            " (skips only non-critical confirmations)"
        } else {
            ""
        }
    )])
}

/// Download-source policy lines (Bash ux_mode_menu item 3 /
/// show_core_pin_docs, condensed to the stable facts).
pub fn download_source_lines() -> Vec<String> {
    vec![
        "core order: official stable (latest) -> fixed recovery mirror".into(),
        "test tools (bench.sh/Check.Place): upstream only on pinned SHA-256 match, else signed test-tools-mirror; A-Check: signed mirror only".into(),
        "mirror metadata (SHA256SUMS) is Ed25519-signed; verification is fail-closed".into(),
        "mirror candidates must pass signed SHA-256, structure and syntax checks before they run".into(),
    ]
}

const PUBLIC_IP_V4_ENDPOINTS: &[&str] = &[
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
];
const PUBLIC_IP_V6_ENDPOINTS: &[&str] = &[
    "https://api64.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
];

/// Fresh public-IP probe (Bash get_public_ip_fresh): per-family
/// echo endpoints, family-enforced, public-only, 4096-byte cap.
pub fn probe_public_ip(exec: &mut dyn Executor, pref: IpPref) -> io::Result<IpAddr> {
    let legs: &[(&[&str], bool)] = match pref {
        IpPref::Ipv4 => &[(PUBLIC_IP_V4_ENDPOINTS, false)],
        IpPref::Ipv6 => &[(PUBLIC_IP_V6_ENDPOINTS, true)],
        IpPref::Dual => &[
            (PUBLIC_IP_V4_ENDPOINTS, false),
            (PUBLIC_IP_V6_ENDPOINTS, true),
        ],
    };
    let mut last_err = String::new();
    for (endpoints, v6) in legs {
        for url in *endpoints {
            let fam = if *v6 { "-6" } else { "-4" };
            match curl_stdout(
                exec,
                &[
                    "curl",
                    "-fsS",
                    fam,
                    "--noproxy",
                    "*",
                    "--connect-timeout",
                    "3",
                    "--max-time",
                    "6",
                    "--max-filesize",
                    "4096",
                    url,
                ],
            ) {
                Ok(body) => {
                    if let Some(ip) = health::parse_public_ip_body(body.as_bytes(), Some(*v6)) {
                        return Ok(ip);
                    }
                    last_err = format!("{url}: answer not a valid public IP");
                }
                Err(e) => last_err = format!("{url}: {e}"),
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("public IP probe failed on all endpoints ({last_err})"),
    ))
}

pub fn cache_public_ip(root: &Path, ip: IpAddr) -> io::Result<()> {
    if !health::valid_public_ip(&ip.to_string()) {
        return Err(invalid(format!("refusing to cache non-public IP {ip}")));
    }
    tx::atomic_write(
        &root.join(PUBLIC_IP_CACHE_REL),
        format!("{ip}\n").as_bytes(),
        0o600,
    )
}

/// Cached public IP with Bash gates: plain file, mode exactly
/// 0600, family matches preference, age within TTL, content
/// stable across two reads. Stale entries are refused, never
/// silently served for link generation.
pub fn read_cached_public_ip(root: &Path, pref: IpPref, now_epoch: i64) -> Option<IpAddr> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt;
    // O_NOFOLLOW handle: mode/mtime/content all from one inode.
    let mut file = core::cert::open_regular_nofollow(&root.join(PUBLIC_IP_CACHE_REL)).ok()?;
    let md = file.metadata().ok()?;
    if md.permissions().mode() & 0o777 != 0o600 {
        return None;
    }
    let mut first = String::new();
    io::Read::by_ref(&mut file)
        .take(4097)
        .read_to_string(&mut first)
        .ok()?;
    if first.len() > 4096 {
        return None;
    }
    let ip = health::parse_public_ip_body(first.as_bytes(), None)?;
    match pref {
        IpPref::Ipv4 if ip.is_ipv6() => return None,
        IpPref::Ipv6 if ip.is_ipv4() => return None,
        _ => {}
    }
    let mtime = md
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    let age = now_epoch - mtime;
    if !(0..=PUBLIC_IP_CACHE_TTL_SECS).contains(&age) {
        return None;
    }
    Some(ip)
}

// ---------------------------------------------------------- toolbox 8: timezone

/// Resolve a zone to its root-relative zoneinfo path
/// ("usr/share/zoneinfo/<tz>" or the posix subtree). M19: the
/// caller links etc/localtime at the path that actually hit,
/// and a symlink escaping the zoneinfo tree is refused.
fn zoneinfo_file(root: &Path, tz: &str) -> Option<String> {
    if !health::valid_timezone_name_shape(tz) {
        return None;
    }
    let tree = root.join("usr/share/zoneinfo");
    let tree_canon = fs::canonicalize(&tree).ok()?;
    for base in ["usr/share/zoneinfo", "usr/share/zoneinfo/posix"] {
        let p = root.join(base).join(tz);
        let Ok(canon) = fs::canonicalize(&p) else {
            continue;
        };
        if !canon.starts_with(&tree_canon) {
            continue;
        }
        if is_tzif_file(&p) {
            return Some(format!("{base}/{tz}"));
        }
    }
    None
}

fn is_tzif_file(p: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = fs::File::open(p) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && &magic == b"TZif"
}

/// Current zone name root-relative: /etc/localtime symlink target,
/// else /etc/timezone, else "UTC" (Bash current_timezone_name
/// minus the timedatectl leg, which is live-host only).
pub fn current_timezone(root: &Path) -> String {
    if let Ok(target) = fs::read_link(root.join("etc/localtime")) {
        let t = target.to_string_lossy().replace('\\', "/");
        // M19: first zoneinfo/ segment anchors the zone name
        // (posix/ subtree stripped); rsplit misread paths with
        // a second zoneinfo segment.
        if let Some((_, zone)) = t.split_once("zoneinfo/") {
            let zone = zone.strip_prefix("posix/").unwrap_or(zone);
            if health::valid_timezone_name_shape(zone) {
                return zone.to_string();
            }
        }
    }
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("etc/timezone"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        let zone = text.trim();
        if health::valid_timezone_name_shape(zone) {
            return zone.to_string();
        }
    }
    "UTC".into()
}

/// Installed zones under root/usr/share/zoneinfo (Bash
/// timezone_list_entries find fallback). Empty tree -> ["UTC"].
pub fn list_timezones(root: &Path) -> Vec<String> {
    let base = root.join("usr/share/zoneinfo");
    let mut out = Vec::new();
    fn walk(root: &Path, base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            let Ok(rel) = p.strip_prefix(base) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if rel_s.starts_with("posix/")
                || rel_s.starts_with("right/")
                || rel_s.starts_with("SystemV/")
            {
                continue;
            }
            let ft = e.file_type();
            if ft.map(|t| t.is_dir()).unwrap_or(false) {
                walk(root, base, &p, out);
            } else if health::valid_timezone_name_shape(&rel_s)
                && !matches!(
                    rel_s.as_str(),
                    "zone" | "iso3166" | "tzdata" | "leap" | "localtime" | "posixrules" | "Factory"
                )
                // M19: only real TZif files are listed, so the
                // list equals the applicable set.
                && zoneinfo_file(root, &rel_s).is_some()
            {
                out.push(rel_s);
            }
        }
    }
    walk(root, &base, &base, &mut out);
    // Zones present only in the posix subtree are applicable
    // (zoneinfo_file resolves them), so list them too.
    let posix = base.join("posix");
    walk(root, &posix, &posix, &mut out);
    out.sort();
    out.dedup();
    if out.is_empty() {
        out.push("UTC".into());
    }
    out
}

/// Validate a target zone and describe exactly what applying it
/// will do (menu shows this before confirming).
pub fn timezone_plan(root: &Path, tz: &str) -> io::Result<Vec<String>> {
    let Some(rel) = zoneinfo_file(root, tz) else {
        return Err(invalid(format!("invalid or not-installed timezone: {tz}")));
    };
    Ok(vec![
        format!("timezone: {} -> {tz}", current_timezone(root)),
        "snapshot: etc/ddr/.tz-rollback (restore_timezone rolls back)".into(),
        format!("live systemd host: timedatectl set-timezone {tz} (preferred when usable)"),
        format!("fallback: etc/localtime -> /{rel} + etc/timezone"),
    ])
}

const TZ_ROLLBACK_REL: &str = "etc/ddr/.tz-rollback";

fn write_tz_snapshot(root: &Path, dir: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    fs::write(
        dir.join("timezone"),
        format!("{}\n", current_timezone(root)),
    )?;
    // Symlink targets are saved as links (exact bytes), never
    // read through: a dangling/unreadable target must not turn
    // into empty saved content. Non-regular non-link entries
    // fail the snapshot instead of being recorded as absent
    // (restore would otherwise delete them).
    for (rel, link_name, copy_name, absent_name) in [
        (
            "etc/localtime",
            "localtime-link",
            "localtime-copy",
            "localtime.absent",
        ),
        (
            "etc/timezone",
            "etc-timezone-link",
            "etc-timezone",
            "etc-timezone.absent",
        ),
    ] {
        let src = root.join(rel);
        match fs::symlink_metadata(&src) {
            Ok(md) if md.file_type().is_symlink() => {
                let target = fs::read_link(&src)?;
                fs::write(dir.join(link_name), target.as_os_str().as_bytes())?;
                if rel == "etc/timezone" {
                    // Legacy marker for older restore readers.
                    fs::write(dir.join("etc-timezone.was-symlink"), b"")?;
                }
            }
            Ok(md) if md.is_file() => {
                fs::copy(&src, dir.join(copy_name))?;
            }
            Ok(_) => {
                return Err(invalid(format!(
                    "{rel} is not a regular file or symlink; refusing timezone snapshot"
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::write(dir.join(absent_name), b"")?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn snapshot_timezone(root: &Path) -> io::Result<()> {
    // Build the new snapshot in a fresh 0700 sibling directory
    // and swap it in only once complete: a failed build must
    // leave the previous rollback point intact.
    let tmp = stage_dir(root, "tz-rollback")?;
    if let Err(e) = write_tz_snapshot(root, &tmp) {
        let _ = fs::remove_dir_all(&tmp);
        return Err(e);
    }
    let dir = root.join(TZ_ROLLBACK_REL);
    match fs::symlink_metadata(&dir) {
        Ok(md) if md.file_type().is_symlink() || !md.is_dir() => {
            // Pre-planted symlink/file at the fixed rollback
            // path: unlink it, never follow it.
            if let Err(e) = fs::remove_file(&dir) {
                let _ = fs::remove_dir_all(&tmp);
                return Err(e);
            }
            if let Err(e) = fs::rename(&tmp, &dir) {
                let _ = fs::remove_dir_all(&tmp);
                return Err(e);
            }
            Ok(())
        }
        Ok(_) => {
            // Park the old snapshot, swap, then drop the old
            // one; restore it if the swap rename fails.
            let park = match stage_dir(root, "tz-rollback-old") {
                Ok(p) => p,
                Err(e) => {
                    let _ = fs::remove_dir_all(&tmp);
                    return Err(e);
                }
            };
            let _ = fs::remove_dir(&park);
            if let Err(e) = fs::rename(&dir, &park) {
                let _ = fs::remove_dir_all(&tmp);
                return Err(e);
            }
            if let Err(e) = fs::rename(&tmp, &dir) {
                // b13-4: if restoring the parked old snapshot also
                // fails, name the park path in the error and keep
                // it -- it holds the only intact rollback point,
                // under a random name nobody could guess.
                if let Err(re) = fs::rename(&park, &dir) {
                    let _ = fs::remove_dir_all(&tmp);
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "timezone snapshot swap failed: {e}; restoring previous                              snapshot from {} also failed: {re}; previous snapshot                              preserved at {}",
                            park.display(),
                            park.display()
                        ),
                    ));
                }
                let _ = fs::remove_dir_all(&tmp);
                return Err(e);
            }
            let _ = fs::remove_dir_all(&park);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Err(e) = fs::rename(&tmp, &dir) {
                let _ = fs::remove_dir_all(&tmp);
                return Err(e);
            }
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            Err(e)
        }
    }
}

fn apply_timezone_files(root: &Path, tz: &str) -> io::Result<()> {
    // M19: link at the subtree that actually holds the zone.
    let rel = zoneinfo_file(root, tz)
        .ok_or_else(|| invalid(format!("invalid or not-installed timezone: {tz}")))?;
    let localtime = root.join("etc/localtime");
    if let Ok(md) = fs::symlink_metadata(&localtime) {
        if md.is_dir() && !md.file_type().is_symlink() {
            return Err(invalid("etc/localtime is a directory; refusing"));
        }
        fs::remove_file(&localtime)?;
    }
    std::os::unix::fs::symlink(format!("/{rel}"), &localtime)?;
    // etc/timezone may be a symlink (snapshot saved the link):
    // replace the link itself, never write through it;
    // atomic_write refuses symlink targets by design.
    let etc_tz = root.join("etc/timezone");
    match fs::symlink_metadata(&etc_tz) {
        Ok(md) if md.file_type().is_symlink() => fs::remove_file(&etc_tz)?,
        Ok(md) if !md.is_file() => {
            return Err(invalid("etc/timezone is not a regular file; refusing"));
        }
        _ => {}
    }
    // A failed etc/timezone write must fail the apply (R15-F12-03).
    tx::atomic_write(
        &root.join("etc/timezone"),
        format!("{tz}\n").as_bytes(),
        0o644,
    )
}

/// Apply a timezone with snapshot + rollback-on-failure.
/// `use_timedatectl=true` is for the live host (root="/"): tries
/// `timedatectl set-timezone` first, falls back to the zoneinfo
/// file method with a note (Bash apply_timezone_name). Sandbox
/// roots must pass false.
pub fn apply_timezone(root: &Path, tz: &str, use_timedatectl: bool) -> io::Result<Vec<String>> {
    let mut notes = timezone_plan(root, tz)?;
    snapshot_timezone(root)?;
    let mut applied_via = "zoneinfo files";
    if use_timedatectl && program_in_path("timedatectl") {
        match run_controlled(
            &["timedatectl".into(), "set-timezone".into(), tz.into()],
            Duration::from_secs(15),
            false,
        ) {
            Ok((0, _)) => applied_via = "timedatectl",
            Ok((rc, _)) => {
                notes.push(format!(
                    "timedatectl set-timezone exited {rc}; falling back to zoneinfo files"
                ));
            }
            Err(e) => {
                notes.push(format!(
                    "timedatectl unusable ({e}); falling back to zoneinfo files"
                ));
            }
        }
    }
    if applied_via == "zoneinfo files" {
        if let Err(e) = apply_timezone_files(root, tz) {
            // b13-3: a failed rollback leaves the timezone half
            // applied; say so and point at the retained snapshot
            // instead of reporting only the apply error.
            match restore_timezone(root) {
                Ok(_) => return Err(e),
                Err(re) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "timezone apply failed: {e}; ROLLBACK ALSO FAILED: {re};                              timezone may be half-applied, snapshot retained at {}",
                            root.join(TZ_ROLLBACK_REL).display()
                        ),
                    ))
                }
            }
        }
    }
    notes.push(format!("timezone set to {tz} via {applied_via}"));
    Ok(notes)
}

/// One snapshot entry: Ok(true) = regular file present,
/// Ok(false) = absent, Err = symlink/other (b13-1: entries are
/// never followed -- a planted link inside the snapshot dir
/// must not redirect the restore read outside it).
fn tz_snapshot_entry(dir: &Path, name: &str) -> io::Result<bool> {
    match fs::symlink_metadata(dir.join(name)) {
        Ok(md) if md.file_type().is_file() => Ok(true),
        Ok(_) => Err(invalid(format!(
            "timezone snapshot entry {name} is not a regular file; refusing restore"
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Random sibling temp path next to `dest` (same directory, so
/// the final rename is atomic and replaces a symlink dest
/// itself rather than following it -- b13-2).
fn tz_temp_sibling(dest: &Path) -> io::Result<PathBuf> {
    use std::io::Read as _;
    let parent = dest
        .parent()
        .ok_or_else(|| invalid("tz dest has no parent"))?;
    for _ in 0..64 {
        let mut rand = [0u8; 8];
        fs::File::open("/dev/urandom")?.read_exact(&mut rand)?;
        let tmp = parent.join(format!(
            ".tz-restore-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(rand)
        ));
        if fs::symlink_metadata(&tmp).is_err() {
            return Ok(tmp);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate tz restore temp name",
    ))
}

/// Restore the pre-apply snapshot (Bash restore_timezone_snapshot,
/// file method; on a live systemd host the menu may re-apply the
/// recorded name via timedatectl afterwards).
pub fn restore_timezone(root: &Path) -> io::Result<Vec<String>> {
    let dir = root.join(TZ_ROLLBACK_REL);
    // b13-1: align with snapshot_timezone's hostile stance -- the
    // rollback dir itself must be a real directory, never a link
    // (sandbox root: a planted etc/.tz-rollback link would read
    // and write outside the sandbox).
    match fs::symlink_metadata(&dir) {
        Ok(md) if md.file_type().is_dir() => {}
        Ok(_) => {
            return Err(invalid(
                "timezone rollback path is not a directory; refusing restore",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no timezone rollback snapshot available",
            ))
        }
        Err(e) => return Err(e),
    }
    // Sandbox root: dest-side intermediate components must not be
    // links either (production root `/` is root-owned/trusted,
    // mirroring the DS91 exemption in menu_info).
    if root != Path::new("/") {
        for rel in ["etc", "etc/ddr"] {
            match fs::symlink_metadata(root.join(rel)) {
                Ok(md) if md.file_type().is_dir() => {}
                Ok(_) => {
                    return Err(invalid(format!(
                        "{rel} is not a directory; refusing timezone restore"
                    )))
                }
                Err(e) => return Err(e),
            }
        }
    }
    if !tz_snapshot_entry(&dir, "timezone")? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no timezone rollback snapshot available",
        ));
    }
    let name = crate::safe_open::read_capped_string_nofollow(
        dir.join("timezone"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .unwrap_or_default()
    .trim()
    .to_string();
    // Restore each entry in its saved shape: link -> recreate
    // the exact symlink, copy -> regular file, absent -> remove.
    for (rel, link_name, copy_name, absent_name) in [
        (
            "etc/localtime",
            "localtime-link",
            "localtime-copy",
            "localtime.absent",
        ),
        (
            "etc/timezone",
            "etc-timezone-link",
            "etc-timezone",
            "etc-timezone.absent",
        ),
    ] {
        let dest = root.join(rel);
        if tz_snapshot_entry(&dir, link_name)? {
            let target = crate::safe_open::read_capped_nofollow(
                dir.join(link_name),
                crate::safe_open::CAP_CONFIG_BYTES,
            )?;
            if target.is_empty() || target.contains(&0) || target.len() > 4095 {
                return Err(invalid(format!(
                    "saved {link_name} target is empty/invalid"
                )));
            }
            match fs::symlink_metadata(&dest) {
                Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                    return Err(invalid(format!("{rel} is a directory; refusing")));
                }
                Ok(_) | Err(_) => {}
            }
            // b13-2: build the link at a temp name and rename over
            // dest -- never delete dest first, so a symlink()
            // failure cannot leave the entry missing.
            use std::os::unix::ffi::OsStringExt;
            let tmp = tz_temp_sibling(&dest)?;
            std::os::unix::fs::symlink(std::ffi::OsString::from_vec(target), &tmp)?;
            if let Err(e) = fs::rename(&tmp, &dest) {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        } else if tz_snapshot_entry(&dir, copy_name)? {
            let data = crate::safe_open::read_capped_nofollow(
                dir.join(copy_name),
                crate::safe_open::CAP_LARGE_BYTES,
            )?;
            match fs::symlink_metadata(&dest) {
                Ok(md) if md.file_type().is_symlink() => {
                    // b13-2: atomic_write refuses symlink targets;
                    // write a temp sibling and rename over the
                    // link instead of deleting it first (a failed
                    // write then leaves the old link intact).
                    let tmp = tz_temp_sibling(&dest)?;
                    if let Err(e) = tx::atomic_write(&tmp, &data, 0o644) {
                        let _ = fs::remove_file(&tmp);
                        return Err(e);
                    }
                    if let Err(e) = fs::rename(&tmp, &dest) {
                        let _ = fs::remove_file(&tmp);
                        return Err(e);
                    }
                }
                Ok(md) if !md.is_file() => {
                    return Err(invalid(format!("{rel} is not a regular file; refusing")));
                }
                _ => tx::atomic_write(&dest, &data, 0o644)?,
            }
        } else if tz_snapshot_entry(&dir, absent_name)? {
            match fs::symlink_metadata(&dest) {
                Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                    return Err(invalid(format!("{rel} is a directory; refusing")));
                }
                Ok(_) => fs::remove_file(&dest)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(vec![format!(
        "previous timezone restored ({name}) via zoneinfo files"
    )])
}

#[cfg(test)]
mod leg_d_tests {
    #[test]
    fn leg2_run_controlled_large_output_no_deadlock() {
        // >pipe-buffer stdout: old wait-then-read shape deadlocked
        // until the timeout killed a healthy child.
        let script = std::env::temp_dir().join(format!(
            "abox-leg2-bigout-{}-{}.py",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&script, "import sys; sys.stdout.write('x'*300000)\n").unwrap();
        let argv = vec!["python3".to_string(), script.to_string_lossy().into_owned()];
        let (rc, out) = super::run_controlled(&argv, std::time::Duration::from_secs(20), false)
            .expect("run_controlled");
        let _ = std::fs::remove_file(&script);
        assert_eq!(rc, 0);
        assert_eq!(out.len(), 300000);
    }
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_root(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-toolbox-legd-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&r).unwrap();
        r
    }

    #[test]
    fn ds111_bench_guard_removes_on_early_return() {
        let root = temp_root("bench-guard");
        let file = root.join(".bench-disk-test");
        fs::write(&file, vec![0xa5u8; 1024]).unwrap();
        let early = || -> io::Result<()> {
            let _guard = RemoveOnDrop(file.clone());
            Err(io::Error::other("simulated write failure"))
        };
        assert!(early().is_err());
        assert!(!file.exists(), "bench temp file leaked on error path");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds111_failed_tz_snapshot_keeps_previous_rollback() {
        let root = temp_root("tz-keep-old");
        fs::create_dir_all(root.join("etc/ddr/.tz-rollback")).unwrap();
        fs::write(root.join("etc/ddr/.tz-rollback/timezone"), "UTC\n").unwrap();
        fs::write(root.join("etc/ddr/.tz-rollback/marker"), b"old").unwrap();
        // etc/localtime as a directory fails the new snapshot
        // build; the old rollback point must survive intact.
        fs::create_dir_all(root.join("etc/localtime")).unwrap();
        assert!(snapshot_timezone(&root).is_err());
        assert_eq!(
            fs::read(root.join("etc/ddr/.tz-rollback/marker")).unwrap(),
            b"old"
        );
        // No half-built tmp snapshot left behind.
        let leftovers: Vec<_> = fs::read_dir(root.join("etc/ddr"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("tz-rollback") && n != ".tz-rollback")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leg_d_install_shortcut_shell_injection_refused() {
        let root = temp_root("shortcut");
        for bad in [
            "/bin/true;id",
            "/bin/true&&id",
            "/bin/true|id",
            "/bin/$(id)",
            "/bin/`id`",
            "/bin/true>owned",
            "/bin/true\nid",
            "/bin/true id",
            "/bin/'true'",
            "/bin/\"true\"",
            "relative/abox-rs",
            "/usr/local/bin/abox-rs;rm -rf /",
        ] {
            assert!(
                install_shortcut(&root, bad).is_err(),
                "injection target accepted: {bad:?}"
            );
        }
        install_shortcut(&root, "/usr/local/bin/abox-rs").unwrap();
        let script = crate::safe_open::read_capped_string(
            root.join("usr/local/bin/A-Box"),
            crate::safe_open::CAP_LARGE_BYTES,
        )
        .unwrap();
        assert!(
            script.contains("exec /usr/local/bin/abox-rs \"$@\""),
            "{script}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leg_d_stage_dir_preplanted_symlink_not_followed() {
        let root = temp_root("stage");
        let victim = root.join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o755)).unwrap();
        // Pre-plant symlinks at every predictable stage name.
        let base = root.join("etc/ddr");
        fs::create_dir_all(&base).unwrap();
        for n in 0..256 {
            let p = base.join(format!(".tool-stage-legd-{}-{n}", std::process::id()));
            let _ = std::os::unix::fs::symlink(&victim, &p);
        }
        let dir = stage_dir(&root, "legd").unwrap();
        assert_ne!(dir, victim);
        assert!(
            !fs::symlink_metadata(&dir).unwrap().file_type().is_symlink(),
            "stage dir is a symlink: {}",
            dir.display()
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o755,
            "victim dir was chmodded through pre-planted symlink"
        );
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod leg_d_tests2 {
    use super::*;

    #[test]
    fn n38_parse_sha256sum_strict() {
        let h = "a".repeat(64);
        assert_eq!(
            parse_sha256sum(&format!("{h}  geoip.dat\n"), "geoip.dat").unwrap(),
            h
        );
        assert_eq!(
            parse_sha256sum(&format!("{h} *geosite.dat\n"), "geosite.dat").unwrap(),
            h
        );
        // Wrong file, short hash, extra tokens, garbage: refused.
        assert!(parse_sha256sum(&format!("{h}  other.dat\n"), "geoip.dat").is_err());
        assert!(parse_sha256sum("abcd  geoip.dat\n", "geoip.dat").is_err());
        assert!(parse_sha256sum(&format!("{h}  geoip.dat extra\n"), "geoip.dat").is_err());
        assert!(parse_sha256sum("", "geoip.dat").is_err());
    }

    #[test]
    fn leg_d_locale_and_yaml_key_validation() {
        for ok in [
            "C",
            "POSIX",
            "C.UTF-8",
            "en_US.UTF-8",
            "zh_CN.UTF-8",
            "de_DE@euro",
            "en",
        ] {
            assert!(valid_locale_name(ok), "{ok}");
        }
        for bad in [
            "",
            "en_US.UTF-8\nLANG=C",
            "en_US;id",
            "$(id)",
            "en US",
            "EN_US.UTF-8",
            "en_USA.UTF-8",
            "en_US.UTF-8@",
            "en_US.UTF-8\nMALICIOUS=1",
            "../../etc/passwd",
        ] {
            assert!(!valid_locale_name(bad), "{bad:?}");
        }
        let root = std::env::temp_dir().join(format!(
            "abox-toolbox-legd-locale-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&root).unwrap();
        assert!(write_locale_conf(&root, "en_US.UTF-8\nX=1").is_err());
        write_locale_conf(&root, "en_US.UTF-8").unwrap();
        assert_eq!(
            crate::safe_open::read_capped_string(
                root.join("etc/locale.conf"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "LANG=en_US.UTF-8\n"
        );
        let _ = fs::remove_dir_all(&root);

        for ok in ["main", "user-1", "a.b_c", "user@example"] {
            assert!(valid_yaml_plain_key(ok), "{ok}");
        }
        for bad in [
            "",
            "a: b",
            "a #comment",
            "x\ninjected: y",
            "- item",
            "? key",
            "a:",
            "a'b",
            "a\"b",
            "[a]",
            "{a}",
            "a b",
            "a,b",
        ] {
            assert!(!valid_yaml_plain_key(bad), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod ds110_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn root(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-ds110-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        r
    }
    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    fn ss_env(root: &Path) {
        write(
            root,
            "etc/ddr/.env",
            b"CORE='xray'\nMODE='SS'\nSS_PORT='8443'\nUUID='11111111-2222-4333-8444-555555555555'\nSS_PASS='AAAAAAAAAAAAAAAAAAAAAA=='\n",
        );
    }
    const EXISTING: &str =
        "ss://old@203.0.113.7:8443#A-Box-SS2022\nss://alice@203.0.113.7:8443#A-Box-alice\n";

    // #1 staged A-Check binary argv must actually execute.
    #[test]
    fn ds110_execute_staged_direct_binary_runs() {
        let r = root("exec-bin");
        let stage = r.join("etc/ddr/.tool-stage-acheck-test");
        fs::create_dir_all(&stage).unwrap();
        let marker = r.join("ran.txt");
        let path = stage.join("acheck-rs");
        fs::write(
            &path,
            format!("#!/bin/sh\necho ran > {}\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let tool = StagedTool {
            label: "A-Check".into(),
            source: "test".into(),
            sha256: sha256_of_file(&path).unwrap(),
            argv: vec![path.to_string_lossy().into_owned()],
            path: path.clone(),
            stage_dir: stage,
            requires: vec![],
            notes: vec![],
        };
        let rc = execute_staged(&tool, Duration::from_secs(10)).unwrap();
        assert_eq!(rc, 0);
        assert!(marker.exists(), "staged binary never ran");
        // A direct argv that is not the staged acheck-rs is refused.
        let mut evil = tool.clone();
        evil.argv = vec!["/bin/true".into()];
        assert!(execute_staged(&evil, Duration::from_secs(5)).is_err());
        let _ = fs::remove_dir_all(&r);
    }

    // #2 timeout must kill grandchildren, not just the child.
    #[test]
    fn ds110_run_controlled_timeout_kills_grandchild() {
        let r = root("timeout-gc");
        let marker = r.join("heartbeat.txt");
        // Script file, not bash -c: the ds111 argv-shape gate
        // refuses inline code even for allowlisted bash.
        let script_path = r.join("gc.sh");
        fs::write(
            &script_path,
            format!(
                "(while :; do echo x >> {}; sleep 0.1; done) & wait\n",
                marker.display()
            ),
        )
        .unwrap();
        let argv = vec!["bash".into(), script_path.to_string_lossy().into_owned()];
        let err = run_controlled(&argv, Duration::from_millis(400), false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let size1 = fs::metadata(&marker).map(|m| m.len()).unwrap_or(0);
        std::thread::sleep(Duration::from_millis(600));
        let size2 = fs::metadata(&marker).map(|m| m.len()).unwrap_or(0);
        assert_eq!(size1, size2, "grandchild survived timeout kill");
        let _ = fs::remove_dir_all(&r);
    }

    fn field_bytes(num: u64, data: &[u8]) -> Vec<u8> {
        let mut v = vec![((num << 3) | 2) as u8, data.len() as u8];
        v.extend_from_slice(data);
        v
    }
    fn geo_pair(domain: &str) -> (Vec<u8>, Vec<u8>) {
        let mut d = vec![0x08, 2];
        d.extend(field_bytes(2, domain.as_bytes()));
        let mut entry = field_bytes(1, b"CN");
        entry.extend(field_bytes(2, &d));
        let geosite = field_bytes(1, &entry);
        let mut cidr = field_bytes(1, &[203u8, 0, 113, 0]);
        cidr.extend([0x10, 24]);
        let mut e = field_bytes(1, b"CN");
        e.extend(field_bytes(2, &cidr));
        (geosite, field_bytes(1, &e))
    }

    // #4 failed derive must not leave the new pair installed.
    #[test]
    fn ds110_install_geo_pair_rolls_back_on_derive_failure() {
        let r = root("geo-rollback");
        let (site_a, ip_a) = geo_pair("example.cn");
        install_geo_pair(&r, &site_a, &ip_a).unwrap();
        // Block derive: derived target is a directory.
        let blocked = r.join("etc/ddr/cn-block/abox-cn.json");
        fs::remove_file(&blocked).unwrap();
        fs::create_dir_all(&blocked).unwrap();
        let (site_b, ip_b) = geo_pair("other.cn");
        assert!(install_geo_pair(&r, &site_b, &ip_b).is_err());
        assert_eq!(
            fs::read(r.join("usr/local/share/xray/geosite.dat")).unwrap(),
            site_a,
            "geosite replaced despite failed install"
        );
        assert_eq!(
            fs::read(r.join("usr/local/share/xray/geoip.dat")).unwrap(),
            ip_a
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn rebuild_stale_acme_http_without_domain_is_self_signed() {
        // S1 real state: HY2_ACME_TYPE=http, HY2_DOMAIN empty.
        // Rebuild (panel/CLI user-write refresh) must not fail.
        let r = root("acme-stale");
        write(
            &r,
            "etc/ddr/.env",
            b"CORE='xray'\nMODE='SS'\nSS_PORT='8443'\nSS_PASS='AAAAAAAAAAAAAAAAAAAAAA=='\nHY2_ACME_TYPE='http'\nHY2_DOMAIN=''\nUUID='11111111-2222-4333-8444-555555555555'\n",
        );
        let notes = rebuild_subscription(&r, "203.0.113.7").unwrap();
        assert!(!notes.is_empty());
        let _ = fs::remove_dir_all(&r);
    }

    // #5 corrupt core config must abort, not strip main links.
    #[test]
    fn ds110_rebuild_corrupt_config_aborts() {
        let r = root("corrupt-cfg");
        ss_env(&r);
        write(&r, "etc/ddr/subscribe/uri-list.txt", EXISTING.as_bytes());
        write(&r, "usr/local/etc/xray/config.json", b"{not json");
        assert!(rebuild_subscription(&r, "203.0.113.7").is_err());
        assert_eq!(
            fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap(),
            EXISTING
        );
        let _ = fs::remove_dir_all(&r);
    }

    // #6 user_links failure must abort, not strip existing user link.
    #[test]
    fn ds110_rebuild_user_links_failure_aborts() {
        let r = root("user-fail");
        ss_env(&r);
        write(&r, "etc/ddr/subscribe/uri-list.txt", EXISTING.as_bytes());
        // Registry content names xray/vless-in but the file is not
        // at the canonical registry path: user_links cannot load it.
        write(
            &r,
            "etc/ddr/users.d/other.json",
            br#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"alice"}]}"#,
        );
        assert!(rebuild_subscription(&r, "203.0.113.7").is_err());
        assert_eq!(
            fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap(),
            EXISTING
        );
        let _ = fs::remove_dir_all(&r);
    }

    // #7 unreadable .env (non-UTF8) must abort naming .env.
    #[test]
    fn ds110_rebuild_unreadable_env_aborts() {
        let r = root("bad-env");
        write(&r, "etc/ddr/.env", &[0xff, 0xfe, 0x00, 0x01]);
        write(&r, "etc/ddr/subscribe/uri-list.txt", EXISTING.as_bytes());
        let err = rebuild_subscription(&r, "203.0.113.7").unwrap_err();
        assert!(err.to_string().contains(".env"), "{err}");
        assert_eq!(
            fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap(),
            EXISTING
        );
        let _ = fs::remove_dir_all(&r);
    }

    // b12-1: normal exit must also clean up backgrounded
    // grandchildren (capture: group kill; inherit: snapshot).
    #[test]
    fn b12_run_controlled_normal_exit_kills_grandchild() {
        for inherit in [false, true] {
            let r = root(if inherit {
                "exit-gc-inherit"
            } else {
                "exit-gc"
            });
            let pidfile = r.join("gc.pid");
            let script_path = r.join("gc.sh");
            fs::write(
                &script_path,
                format!("sleep 30 & echo $! > {}; exit 0\n", pidfile.display()),
            )
            .unwrap();
            let argv = vec!["bash".into(), script_path.to_string_lossy().into_owned()];
            let (rc, _) = run_controlled(&argv, Duration::from_secs(10), inherit).unwrap();
            assert_eq!(rc, 0);
            let gc: u32 = fs::read_to_string(&pidfile)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            // Killed grandchild may linger as zombie under init
            // briefly; poll for disappearance or zombie state.
            let mut dead = false;
            for _ in 0..50 {
                match fs::read_to_string(format!("/proc/{gc}/stat")) {
                    Err(_) => {
                        dead = true;
                        break;
                    }
                    Ok(stat) => {
                        let state = stat
                            .rsplit(") ")
                            .next()
                            .and_then(|rest| rest.split_whitespace().next())
                            .unwrap_or("");
                        if state == "Z" || state == "X" {
                            dead = true;
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            assert!(
                dead,
                "grandchild {gc} survived normal exit (inherit={inherit})"
            );
            let _ = fs::remove_dir_all(&r);
        }
    }

    // b11-1/b11-2: rollback failures are named, not swallowed.
    #[test]
    fn b11_rollback_files_reports_failures() {
        let r = root("rollback-report");
        let bad = r.join("a-directory");
        fs::create_dir_all(&bad).unwrap();
        let failures = rollback_files(&[bad], &[Some(b"old".to_vec())], 0o644);
        assert_eq!(failures.len(), 1);
        let err = err_with_rollback(io::Error::other("original"), "test", failures);
        assert!(err.to_string().contains("ROLLBACK ALSO FAILED"), "{err}");
        // Absent-target rollback is a no-op success.
        assert!(rollback_files(&[r.join("gone.txt")], &[None], 0o644).is_empty());
        let _ = fs::remove_dir_all(&r);
    }

    // b13-1: symlinked snapshot dir/entry refused; b13-2: link
    // restore renames over an existing dest.
    #[test]
    fn b13_restore_timezone_refuses_symlink_snapshot() {
        let r = root("tz-symlink");
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        fs::create_dir_all(r.join("elsewhere")).unwrap();
        fs::write(r.join("elsewhere/timezone"), "UTC\n").unwrap();
        std::os::unix::fs::symlink(r.join("elsewhere"), r.join("etc/ddr/.tz-rollback")).unwrap();
        assert!(restore_timezone(&r).is_err());
        fs::remove_file(r.join("etc/ddr/.tz-rollback")).unwrap();
        // Real snapshot with a symlinked entry: also refused.
        fs::create_dir_all(r.join("etc/ddr/.tz-rollback")).unwrap();
        fs::write(r.join("etc/ddr/.tz-rollback/timezone"), "UTC\n").unwrap();
        std::os::unix::fs::symlink(
            "/usr/share/zoneinfo/UTC",
            r.join("etc/ddr/.tz-rollback/localtime-link"),
        )
        .unwrap();
        assert!(restore_timezone(&r).is_err());
        // Valid link snapshot replaces existing dest via rename.
        fs::remove_file(r.join("etc/ddr/.tz-rollback/localtime-link")).unwrap();
        fs::write(
            r.join("etc/ddr/.tz-rollback/localtime-link"),
            "/usr/share/zoneinfo/UTC",
        )
        .unwrap();
        fs::write(r.join("etc/localtime"), b"old").unwrap();
        restore_timezone(&r).unwrap();
        assert_eq!(
            fs::read_link(r.join("etc/localtime")).unwrap(),
            PathBuf::from("/usr/share/zoneinfo/UTC")
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn b12_download_source_lines_consistent() {
        let lines = download_source_lines().join("\n");
        assert!(lines.contains("pinned SHA-256"));
        assert!(!lines.contains("NOT digest-pinned"), "{lines}");
    }

    // #8 bare hash / multiple '*' refused.
    #[test]
    fn ds110_parse_sha256sum_requires_name() {
        let h = "a".repeat(64);
        assert!(parse_sha256sum(&format!("{h}\n"), "geoip.dat").is_err());
        assert!(parse_sha256sum(&format!("{h} **geoip.dat\n"), "geoip.dat").is_err());
        assert!(parse_sha256sum(&format!("{h} *geoip.dat\n"), "geoip.dat").is_ok());
        assert!(parse_sha256sum(&format!("{h}  geoip.dat\n"), "geoip.dat").is_ok());
    }

    // #9 impossible calendar dates refused.
    #[test]
    fn ds110_geo_manifest_epoch_calendar() {
        assert!(geo_manifest_epoch("2026-02-31T00:00:00Z").is_none());
        assert!(geo_manifest_epoch("2026-04-31T00:00:00Z").is_none());
        assert!(geo_manifest_epoch("2026-02-29T00:00:00Z").is_none()); // 2026 not leap
        assert!(geo_manifest_epoch("2028-02-29T00:00:00Z").is_some()); // 2028 leap
        assert!(geo_manifest_epoch("2026-12-31T23:59:59Z").is_some());
    }
}

#[cfg(test)]
mod m19_timezone_tests {
    use super::*;
    #[test]
    fn m19_posix_only_zone_links_actual_subtree() {
        let root = std::env::temp_dir().join(format!("abox-m19-tz-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in [
            "usr/share/zoneinfo/posix/Asia",
            "usr/share/zoneinfo/Asia",
            "etc",
            "etc/ddr",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(
            root.join("usr/share/zoneinfo/posix/Asia/OnlyPosix"),
            b"TZif2x",
        )
        .unwrap();
        fs::write(root.join("usr/share/zoneinfo/Asia/NotTzif"), b"hello!").unwrap();
        fs::write(root.join("usr/share/zoneinfo/Asia/Real"), b"TZif2x").unwrap();
        assert_eq!(
            zoneinfo_file(&root, "Asia/OnlyPosix").as_deref(),
            Some("usr/share/zoneinfo/posix/Asia/OnlyPosix")
        );
        let listed = list_timezones(&root);
        assert!(listed.contains(&"Asia/OnlyPosix".to_string()), "{listed:?}");
        assert!(listed.contains(&"Asia/Real".to_string()), "{listed:?}");
        assert!(!listed.contains(&"Asia/NotTzif".to_string()), "{listed:?}");
        apply_timezone_files(&root, "Asia/OnlyPosix").unwrap();
        assert_eq!(
            fs::read_link(root.join("etc/localtime")).unwrap(),
            PathBuf::from("/usr/share/zoneinfo/posix/Asia/OnlyPosix")
        );
        assert_eq!(current_timezone(&root), "Asia/OnlyPosix");
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod sweep_v210_b_toolbox {
    #[test]
    fn stale_test_tools_manifest_refused() {
        let m = b"retrieved_at_utc=2026-10-16T00:00:00Z\nacheck.version=v4.17.9\n";
        // Only assert refusal when now is >90d past fixture;
        // in-window it must pass the age gate.
        let r = super::verify_test_tools_manifest(m);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let fixture = super::geo_manifest_epoch("2026-10-16T00:00:00Z").unwrap();
        if now - fixture > super::TEST_TOOLS_MAX_AGE_SECS {
            assert!(r.is_err());
        } else {
            assert!(r.is_ok(), "{r:?}");
        }
    }
}

#[cfg(test)]
mod geo_hash_overlap_tests {
    use super::*;
    use std::collections::HashMap;

    /// Serves `files` by URL basename into the curl -o target;
    /// fails URLs containing a `fail` substring. Single-URL argv
    /// only, like the production calls under test.
    struct FakeDl {
        files: HashMap<String, Vec<u8>>,
        fail: Vec<String>,
        log: Vec<String>,
    }
    impl Executor for FakeDl {
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
        fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<String> {
            self.log.push(argv.join(" "));
            let url = argv.last().copied().unwrap_or("");
            if self.fail.iter().any(|f| url.contains(f.as_str())) {
                return Err(io::Error::other(format!("fake download failed: {url}")));
            }
            let base = url.rsplit('/').next().unwrap_or("");
            let dest = argv
                .windows(2)
                .find(|w| w[0] == "-o")
                .map(|w| w[1].to_string())
                .ok_or_else(|| io::Error::other("no -o"))?;
            let bytes = self
                .files
                .get(base)
                .ok_or_else(|| io::Error::other(format!("fake 404 {url}")))?;
            fs::write(&dest, bytes)?;
            Ok(String::new())
        }
    }

    fn stage(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("abox-geo-overlap-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn upstream_geosite_mismatch_outranks_geoip_download_failure() {
        // Geosite bytes do not match their .sha256sum AND the
        // geoip download fails: the serial order reported the
        // geosite mismatch (geoip was never attempted); the
        // overlapped order attempts geoip but must still report
        // the mismatch first.
        let mut files = HashMap::new();
        files.insert("geosite.dat".into(), b"site".to_vec());
        files.insert(
            "geosite.dat.sha256sum".into(),
            format!("{}  geosite.dat\n", tx::sha256_hex(b"other")).into_bytes(),
        );
        let stage = stage("upstream-priority");
        let mut exec = FakeDl {
            files,
            fail: vec!["geoip.dat".into()],
            log: vec![],
        };
        let err = geo_upstream_pair(&mut exec, &stage).unwrap_err();
        assert!(
            err.to_string().contains("geosite.dat sha256 mismatch"),
            "{err}"
        );
        assert!(
            exec.log.iter().any(|l| l.contains("geoip.dat")),
            "geoip download must overlap the geosite hash: {:?}",
            exec.log
        );
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn upstream_pair_ok() {
        let mut files = HashMap::new();
        files.insert("geosite.dat".into(), b"site".to_vec());
        files.insert("geoip.dat".into(), b"ip".to_vec());
        files.insert(
            "geosite.dat.sha256sum".into(),
            format!("{}  geosite.dat\n", tx::sha256_hex(b"site")).into_bytes(),
        );
        files.insert(
            "geoip.dat.sha256sum".into(),
            format!("{}  geoip.dat\n", tx::sha256_hex(b"ip")).into_bytes(),
        );
        let stage = stage("upstream-ok");
        let mut exec = FakeDl {
            files,
            fail: vec![],
            log: vec![],
        };
        let (site, ip) = geo_upstream_pair(&mut exec, &stage).unwrap();
        assert_eq!(site, b"site");
        assert_eq!(ip, b"ip");
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn mirror_geosite_mismatch_outranks_geoip_download_failure() {
        let seed = [7u8; 32];
        let manifest = "upstream_repo=Loyalsoldier/v2ray-rules-dat\n\
                        upstream_tag=202612152204\n\
                        retrieved_at_utc=2026-12-16T00:33:08Z\n";
        // Signed sums pin a geosite hash the served bytes do not
        // match; geoip download also fails. Mismatch must win.
        let sums = format!(
            "{}  geoip.dat\n{}  geosite.dat\n{}  geo-manifest.txt\n",
            tx::sha256_hex(b"ip"),
            tx::sha256_hex(b"other"),
            tx::sha256_hex(manifest.as_bytes())
        );
        let sig = ed25519::base64_encode(&ed25519::sign(&seed, sums.as_bytes()));
        let mut files = HashMap::new();
        files.insert("SHA256SUMS".into(), sums.into_bytes());
        files.insert("SHA256SUMS.sig".into(), sig.into_bytes());
        files.insert("geo-manifest.txt".into(), manifest.as_bytes().to_vec());
        files.insert("geosite.dat".into(), b"site".to_vec());
        let key = format!(
            "test-geo:{}",
            ed25519::base64_encode(&ed25519::public_key(&seed))
        );
        let now = geo_manifest_epoch("2026-12-16T01:33:08Z").unwrap();
        let stage = stage("mirror-priority");
        let mut exec = FakeDl {
            files,
            fail: vec!["geoip.dat".into()],
            log: vec![],
        };
        let err = geo_mirror_pair(&mut exec, &stage, &[&key], now).unwrap_err();
        assert!(err.contains("geosite.dat sha256 mismatch"), "{err}");
        assert!(
            exec.log.iter().any(|l| l.contains("geoip.dat")),
            "geoip download must overlap the geosite hash: {:?}",
            exec.log
        );
        let _ = fs::remove_dir_all(&stage);
    }
}
