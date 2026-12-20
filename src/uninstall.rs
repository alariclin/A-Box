//! Phase5A uninstall families.
//!
//! Safety contract (Bash ownership model): a file is deleted only if
//! it is recorded in .managed-core-files.tsv for that family AND its
//! current sha256 still matches the record (drift = user edit, kept
//! and reported) unless --force. Directories are removed only when
//! empty after file deletion. With no ownership record, uninstall
//! refuses unless --force-family explicitly adopts the family paths.
//! Service stop/disable goes through the Executor (record by default,
//! live only under the main live gate); file deletion is sandbox-
//! rooted under --root like every other domain.

use crate::apply::{live, Executor};
use crate::schema::{self, Init, ManagedRow};
use crate::tx;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Default)]
pub struct UninstallReport {
    pub removed: Vec<String>,
    pub kept_drifted: Vec<String>,
    pub kept_nonempty_dirs: Vec<String>,
    pub notes: Vec<String>,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// N31: is any existing ancestor component of `rel` (relative to
/// root, leading `/` tolerated) a symlink or non-directory?
/// Deleting/reading through a symlinked ancestor escapes the
/// sandbox root (e.g. `etc/cron.d` -> elsewhere makes the trial
/// timer cleanup delete a foreign file), so every deletion path
/// below checks the chain, not just the final component. A
/// missing ancestor means nothing below it exists: safe.
fn ancestor_unsafe(root: &Path, rel: &str) -> bool {
    ancestor_unsafe_path(root, Path::new(rel.trim_start_matches('/')))
}

/// Path form (runtime-cleanup names may be non-UTF8).
fn ancestor_unsafe_path(root: &Path, rel: &Path) -> bool {
    let parts: Vec<std::ffi::OsString> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_os_string()),
            _ => None,
        })
        .collect();
    let mut cur = root.to_path_buf();
    for comp in &parts[..parts.len().saturating_sub(1)] {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
            _ => return true,
        }
    }
    false
}

/// Final component is a regular file and not a symlink.
fn is_regular_nofollow(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Read a regular file via an O_NOFOLLOW handle (no
/// check-then-read race swapping in a symlink).
fn read_regular_nofollow(path: &Path) -> io::Result<Vec<u8>> {
    crate::safe_open::read_capped_nofollow(path, crate::safe_open::CAP_LARGE_BYTES)
}

pub struct UninstallOpts {
    pub force: bool,        // delete drifted recorded files too
    pub force_family: bool, // adopt family paths when no record exists
    pub keep_state: bool,   // full uninstall: keep etc/ddr
    /// Logical paths never deleted by this run (core-switch prune
    /// keeps the hy2 cert pair the new sing-box hy2-in references;
    /// Sydney 2026-12-14 bug 1). Their ownership rows are retained.
    pub preserve: Vec<String>,
}

/// Stop+disable a service via executor (best-effort, noted).
fn stop_service(
    root: &Path,
    srv: &str,
    init: Init,
    exec: &mut dyn Executor,
    report: &mut UninstallReport,
) {
    match init {
        Init::Systemd => {
            for action in ["stop", "disable"] {
                match live::systemctl(root, exec, action, Some(srv)) {
                    Ok(rep) => report
                        .notes
                        .push(format!("{srv}:{action}={:?}", rep.outcome)),
                    Err(e) => report.notes.push(format!("{srv}:{action} failed: {e}")),
                }
            }
        }
        Init::OpenRc => {
            for action in ["stop", "disable"] {
                match live::openrc(root, exec, action, srv) {
                    Ok(rep) => report
                        .notes
                        .push(format!("{srv}:{action}={:?}", rep.outcome)),
                    Err(e) => report.notes.push(format!("{srv}:{action} failed: {e}")),
                }
            }
        }
    }
}

/// Uninstall one core family (xray|sing-box|hysteria|shadowsocks|
/// xray-latest).
pub fn uninstall_family(
    root: &Path,
    srv: &str,
    init: Init,
    opts: &UninstallOpts,
    exec: &mut dyn Executor,
) -> io::Result<UninstallReport> {
    if !schema::FAMILIES.contains(&srv) {
        return Err(invalid(format!("unknown family {srv}")));
    }
    let mut report = UninstallReport::default();
    // N-17: ownership first. The old order stop+disabled the
    // service before checking the ownership record, so a foreign
    // same-name install was stopped (and disabled at boot) and
    // only then refused. No service action until the family is
    // proven ours (recorded rows, or --force-family adoption).
    let (rows, legacy) = schema::load_managed(root)?;
    if !legacy.is_empty() {
        report.notes.push(format!(
            "{} legacy Phase4 registry row(s) ignored (not ownership proof)",
            legacy.len()
        ));
    }
    let mut mine: Vec<ManagedRow> = rows.iter().filter(|r| r.srv == srv).cloned().collect();
    if mine.is_empty() {
        if !opts.force_family {
            // Nothing recorded: if family files exist we must not
            // guess they are ours.
            let present: Vec<&str> = schema::family_paths(srv, init)?
                .into_iter()
                .filter(|p| fs::symlink_metadata(root.join(p.trim_start_matches('/'))).is_ok())
                .collect();
            if present.is_empty() {
                report
                    .notes
                    .push(format!("{srv}: nothing installed/recorded"));
                return Ok(report);
            }
            return Err(invalid(format!(
                "{srv}: no ownership record but family paths present ({}); \
                 run ownership record first or pass --force-family",
                present.join(",")
            )));
        }
        // Adopt: synthesize rows from live tree (hash = current, so
        // nothing counts as drifted under explicit operator order).
        report
            .notes
            .push(format!("{srv}: --force-family adopted live tree"));
        let mut adopted = Vec::new();
        for logical in schema::family_paths(srv, init)? {
            collect_rows(root, srv, logical, &mut adopted)?;
        }
        mine = adopted;
    }

    // Ownership proven (or explicitly adopted): now stop+disable
    // before deleting files.
    if srv != "cn-block" {
        stop_service(root, srv, init, exec, &mut report);
    }

    // Files first (deepest first), then dirs deepest-first if empty.
    let mut files: Vec<&ManagedRow> = mine.iter().filter(|r| r.kind == 'F').collect();
    files.sort_by_key(|r| std::cmp::Reverse(r.path.len()));
    for row in files {
        if opts.preserve.contains(&row.path) {
            report.notes.push(format!("kept preserved {}", row.path));
            continue;
        }
        let abs = root.join(row.path.trim_start_matches('/'));
        if ancestor_unsafe(root, &row.path) {
            report
                .kept_drifted
                .push(format!("{} (symlinked ancestor)", row.path));
            continue;
        }
        match fs::symlink_metadata(&abs) {
            Err(_) => report.notes.push(format!("already gone: {}", row.path)),
            Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                report
                    .kept_drifted
                    .push(format!("{} (type changed)", row.path));
            }
            Ok(_) => {
                let data = read_regular_nofollow(&abs)?;
                if tx::sha256_hex(&data) != row.hash && !opts.force {
                    report.kept_drifted.push(row.path.clone());
                    continue;
                }
                // Unlink through the O_NOFOLLOW parent walk
                // (leg2 residual 8): an ancestor swapped for a
                // symlink after the hash check cannot redirect
                // the delete outside the root, and a final
                // component swapped for a symlink unlinks the
                // link itself, never its target.
                tx::unlink_rel(root, row.path.trim_start_matches('/'))?;
                report.removed.push(row.path.clone());
            }
        }
    }
    let mut dirs: Vec<&ManagedRow> = mine.iter().filter(|r| r.kind == 'D').collect();
    dirs.sort_by_key(|r| std::cmp::Reverse(r.path.len()));
    for row in dirs {
        // A dir holding a preserved file (or itself preserved)
        // stays; removing it would fail non-empty anyway, but the
        // report must say preserved, not kept-non-empty.
        if opts.preserve.contains(&row.path)
            || opts
                .preserve
                .iter()
                .any(|p| p.starts_with(&format!("{}/", row.path)))
        {
            report
                .notes
                .push(format!("kept preserved dir {}", row.path));
            continue;
        }
        let abs = root.join(row.path.trim_start_matches('/'));
        // Only a real directory under a real chain is removed; a
        // symlinked dir (or ancestor) is kept and reported, never
        // followed into a foreign tree.
        let real_dir = !ancestor_unsafe(root, &row.path)
            && fs::symlink_metadata(&abs)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false);
        if !real_dir {
            if fs::symlink_metadata(&abs).is_ok() {
                report.kept_nonempty_dirs.push(row.path.clone());
            }
            continue;
        }
        match fs::remove_dir(&abs) {
            Ok(()) => report.removed.push(row.path.clone()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => report.kept_nonempty_dirs.push(row.path.clone()),
        }
    }
    // Forget rows only for what is actually gone; drifted and
    // preserved files keep their record so a later run can still
    // prove ownership of exactly what remains.
    let mut keep_paths: Vec<String> = mine
        .iter()
        .map(|r| r.path.clone())
        .filter(|p| {
            opts.preserve.contains(p)
                || opts
                    .preserve
                    .iter()
                    .any(|pre| pre.starts_with(&format!("{p}/")))
                || report.kept_drifted.iter().any(|d| {
                    // N-32: boundary match -- "/etc/ddr2" must not
                    // count as drift under "/etc/ddr" (kept entries
                    // may carry a " (reason)" suffix).
                    d == p.as_str()
                        || d.starts_with(&format!("{p} "))
                        || d.starts_with(&format!("{p}/"))
                })
                || report.kept_nonempty_dirs.contains(p)
        })
        .collect();
    keep_paths.sort();
    keep_paths.dedup();
    if keep_paths.is_empty() {
        let n = schema::forget_family(root, srv)?;
        report
            .notes
            .push(format!("forgot {n} ownership row(s) for {srv}"));
    } else {
        let n = schema::retain_family_rows(root, srv, &keep_paths)?;
        report.notes.push(format!(
            "kept {} drifted/preserved path(s); forgot {n} ownership row(s) for {srv}, retained {}",
            report.kept_drifted.len(),
            keep_paths.len()
        ));
    }
    if init == Init::Systemd && srv != "cn-block" {
        match live::systemctl(root, exec, "daemon-reload", None) {
            Ok(rep) => report
                .notes
                .push(format!("daemon-reload={:?}", rep.outcome)),
            Err(e) => report.notes.push(format!("daemon-reload failed: {e}")),
        }
    }
    Ok(report)
}

/// Mode/core switch cleanup (Bash prune_owned_core_families_except):
/// every recorded core family not in `allowed` is stopped and
/// removed (ownership-hash gated; drifted files are kept and make
/// the prune fail so the deploy cannot claim a clean switch),
/// its user registries and standalone links pruned, and pruning
/// sing-box also removes the Argo tunnel units + state it owns.
/// Unrecorded families are never guessed at (foreign installs).
pub fn prune_families_except(
    root: &Path,
    allowed: &[&str],
    preserve: &[&str],
    init: Init,
    exec: &mut dyn Executor,
) -> io::Result<Vec<String>> {
    let (rows, _legacy) = schema::load_managed(root)?;
    let mut notes = Vec::new();
    for srv in ["xray", "sing-box", "hysteria", "shadowsocks"] {
        if allowed.contains(&srv) || !rows.iter().any(|r| r.srv == srv) {
            continue;
        }
        // Prune removes the SERVING stack (config/unit/registries)
        // of the old family, never its core binary: a binary
        // installed standalone (`core --name sing-box`) is a tool
        // the operator may still run as a client, and deleting
        // it under a running process was a live-v199 surprise.
        // The binary row is retained, so an explicit
        // `uninstall --family <srv>` still removes it.
        let binary = match srv {
            "xray" => "/usr/local/bin/xray",
            "sing-box" => "/usr/local/bin/sing-box",
            "hysteria" => "/usr/local/bin/hysteria",
            _ => "/usr/local/bin/ssserver",
        };
        let mut keep: Vec<String> = preserve.iter().map(|s| s.to_string()).collect();
        if !keep.iter().any(|p| p == binary) {
            keep.push(binary.to_string());
        }
        // A family whose every recorded row is preserved (fresh
        // sing-box hy2: only the cert pair rows under hysteria;
        // or a standalone-installed binary with no stack) has
        // nothing to prune; stopping its service would hit a
        // foreign/native install this deploy never owned.
        if rows
            .iter()
            .filter(|r| r.srv == srv)
            .all(|r| keep.contains(&r.path))
        {
            notes.push(format!(
                "prune {srv}: all recorded paths preserved for the new stack, skipped"
            ));
            continue;
        }
        let report = uninstall_family(
            root,
            srv,
            init,
            &UninstallOpts {
                force: false,
                force_family: false,
                keep_state: true,
                preserve: keep,
            },
            exec,
        )?;
        notes.push(format!(
            "prune {srv}: removed {} file(s)/dir(s)",
            report.removed.len()
        ));
        notes.extend(report.notes.iter().map(|n| format!("prune {srv}: {n}")));
        if !report.kept_drifted.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "prune {srv}: drifted file(s) kept ({}); old core not fully cleaned, refusing to claim a clean mode switch",
                    report.kept_drifted.join(",")
                ),
            ));
        }
        // Preserved hy2 cert = the new stack still serves hy2
        // (sing-box hy2-in): its user registries and standalone
        // link belong to the live stack, not the pruned native one.
        let hy2_preserved = srv == "hysteria" && !preserve.is_empty();
        if hy2_preserved {
            notes.push("prune hysteria: hy2 registries/links kept for the new stack".into());
        }
        // User registries of the pruned stack (hy2+hysteria prefixes).
        let prefixes: &[&str] = if srv == "hysteria" {
            &["hy2", "hysteria"]
        } else {
            &[srv]
        };
        let udir = root.join("etc/ddr/users.d");
        if !hy2_preserved
            && !ancestor_unsafe(root, "etc/ddr/users.d")
            && udir.is_dir()
            && !udir.is_symlink()
        {
            for e in fs::read_dir(&udir)?.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if prefixes.iter().any(|p| name.starts_with(&format!("{p}__")))
                    && is_regular_nofollow(&e.path())
                {
                    fs::remove_file(e.path())?;
                    notes.push(format!("prune {srv}: removed registry {name}"));
                }
            }
        }
        // Standalone links that belong to the pruned family.
        let ldir = root.join("etc/ddr/standalone-links.d");
        if !hy2_preserved
            && !ancestor_unsafe(root, "etc/ddr/standalone-links.d")
            && ldir.is_dir()
            && !ldir.is_symlink()
        {
            for e in fs::read_dir(&ldir)?.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let stem = name.strip_suffix(".link").unwrap_or("");
                let owned = match srv {
                    "hysteria" => matches!(stem, "hy2" | "hysteria"),
                    "sing-box" => {
                        matches!(stem, "argo" | "tuic" | "anytls" | "shadowtls" | "snell")
                            || stem.starts_with("trojan-sb")
                            || stem.starts_with("socks5-sb")
                    }
                    "xray" => stem.starts_with("trojan-xray") || stem.starts_with("socks5-xray"),
                    _ => false,
                };
                if owned && is_regular_nofollow(&e.path()) {
                    fs::remove_file(e.path())?;
                    notes.push(format!("prune {srv}: removed link {name}"));
                }
            }
        }
        if srv == "sing-box" {
            // Argo tunnels serve the sing-box WS inbounds; leaving
            // them runs cloudflared against dead origins.
            for unit in ["argo-vless", "argo-vmess", "argo"] {
                let rel = match init {
                    Init::Systemd => format!("etc/systemd/system/{unit}.service"),
                    Init::OpenRc => format!("etc/init.d/{unit}"),
                };
                let p = root.join(&rel);
                if !ancestor_unsafe(root, &rel) && is_regular_nofollow(&p) {
                    let _ = match init {
                        Init::Systemd => live::systemctl(root, exec, "stop", Some(unit)),
                        Init::OpenRc => live::openrc(root, exec, "stop", unit),
                    };
                    fs::remove_file(&p)?;
                    notes.push(format!("prune sing-box: removed argo unit {unit}"));
                }
            }
            for rel in ["etc/ddr/.argo-state", "etc/ddr/.argo-token"] {
                let p = root.join(rel);
                if !ancestor_unsafe(root, rel) && is_regular_nofollow(&p) {
                    fs::remove_file(&p)?;
                    notes.push(format!("prune sing-box: removed {rel}"));
                }
            }
        }
    }
    Ok(notes)
}

/// Adopt a live family tree as ownership rows (--force-family).
/// Bounded and fail-closed (leg2 residual 8, same shape as
/// schema::walk_family): depth <= 32, rows <= 100k, non-UTF8
/// names and unreadable entries are Err -- a partial adoption
/// would delete a subset and claim the family clean. Symlinks
/// and special files are never adopted (kept, not followed).
fn collect_rows(
    root: &Path,
    srv: &str,
    logical: &str,
    out: &mut Vec<ManagedRow>,
) -> io::Result<()> {
    collect_rows_depth(root, srv, logical, out, 0)
}

fn collect_rows_depth(
    root: &Path,
    srv: &str,
    logical: &str,
    out: &mut Vec<ManagedRow>,
    depth: usize,
) -> io::Result<()> {
    if depth > 32 {
        return Err(invalid(format!(
            "adopt tree too deep at {logical} (>32); refusing partial adoption"
        )));
    }
    if out.len() > 100_000 {
        return Err(invalid(
            "adopt tree has too many entries (>100000); refusing partial adoption",
        ));
    }
    if ancestor_unsafe(root, logical) {
        return Ok(()); // never adopt a tree through a symlinked ancestor
    }
    let abs = root.join(logical.trim_start_matches('/'));
    let meta = match fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        out.push(ManagedRow {
            kind: 'D',
            srv: srv.to_string(),
            path: logical.to_string(),
            hash: "-".into(),
        });
        let mut names: Vec<String> = Vec::new();
        for e in fs::read_dir(&abs)? {
            let e = e?;
            names.push(e.file_name().into_string().map_err(|_| {
                invalid(format!(
                    "non-UTF8 name under {logical}; refusing partial adoption"
                ))
            })?);
        }
        names.sort();
        for n in names {
            collect_rows_depth(root, srv, &format!("{logical}/{n}"), out, depth + 1)?;
        }
    } else if meta.is_file() {
        let data = read_regular_nofollow(&abs)?;
        out.push(ManagedRow {
            kind: 'F',
            srv: srv.to_string(),
            path: logical.to_string(),
            hash: tx::sha256_hex(&data),
        });
    }
    Ok(())
}

/// Full uninstall: every core family + A-Box state (etc/ddr) unless
/// keep_state. Drifted files anywhere keep the run honest: they are
/// reported and etc/ddr is retained if it still holds them... state
/// dir itself is A-Box-owned; keep_state=false removes it wholesale
/// (it contains secrets; that is the point of full uninstall), but a
/// backup note is emitted first. Callers should backup first.
/// Default-backup entries under etc/ddr/backups (menu/wallos
/// backups land there), sorted. None = no real backups dir.
fn default_backup_entries(root: &Path) -> Option<Vec<String>> {
    let dir = root.join("etc/ddr/backups");
    if ancestor_unsafe(root, "etc/ddr/backups") {
        return None;
    }
    let meta = fs::symlink_metadata(&dir).ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return None;
    }
    let mut names: Vec<String> = fs::read_dir(&dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    Some(names)
}

/// N-40: etc/ddr/backups holds the default menu/wallos backups;
/// deleting etc/ddr wholesale silently destroyed them and left
/// orphan recovery keys. Migrate every entry to
/// root/A-Box-backups (the page_uninstall backup home, outside
/// etc/ddr) before the state tree goes. Returns true when
/// nothing backup-shaped remains under etc/ddr (absent, empty,
/// or fully migrated); false keeps etc/ddr/backups in place and
/// the caller removes only the rest of etc/ddr.
fn migrate_default_backups(root: &Path, total: &mut UninstallReport) -> bool {
    let backups = root.join("etc/ddr/backups");
    if fs::symlink_metadata(&backups).is_err() {
        return true;
    }
    let Some(entries) = default_backup_entries(root) else {
        total.notes.push(
            "kept etc/ddr/backups: symlinked/non-directory or unsafe ancestor (not followed); backups NOT deleted"
                .into(),
        );
        return false;
    };
    if entries.is_empty() {
        return true;
    }
    let dest = root.join("root/A-Box-backups");
    if ancestor_unsafe(root, "root/A-Box-backups")
        || fs::symlink_metadata(&dest)
            .map(|m| !m.is_dir() || m.file_type().is_symlink())
            .unwrap_or(false)
    {
        total.notes.push(
            "kept etc/ddr/backups: root/A-Box-backups is not a real directory; backups NOT deleted"
                .into(),
        );
        return false;
    }
    // H-15: backup home 0700 exact (existing tightened too),
    // ancestor symlinks refused.
    if let Err(e) =
        crate::safe_open::ensure_managed_ancestors(root, "root/A-Box-backups/.migrate-probe")
    {
        total.notes.push(format!(
            "kept etc/ddr/backups: cannot create root/A-Box-backups ({e}); backups NOT deleted"
        ));
        return false;
    }
    let mut migrated: Vec<String> = Vec::new();
    let mut all = true;
    for name in &entries {
        // Collision: never clobber an existing backup.
        let mut target = dest.join(name);
        let mut n = 1;
        while fs::symlink_metadata(&target).is_ok() {
            target = dest.join(format!("{name}.migrated-{n}"));
            n += 1;
        }
        match fs::rename(backups.join(name), &target) {
            Ok(()) => migrated.push(
                target
                    .file_name()
                    .map(|f| f.to_string_lossy().into_owned())
                    .unwrap_or_else(|| name.clone()),
            ),
            Err(e) => {
                all = false;
                total.notes.push(format!(
                    "kept etc/ddr/backups/{name}: migration to root/A-Box-backups failed ({e}); backup NOT deleted"
                ));
            }
        }
    }
    if !migrated.is_empty() {
        total.notes.push(format!(
            "migrated {} backup(s) from /etc/ddr/backups to /root/A-Box-backups: {}",
            migrated.len(),
            migrated.join(", ")
        ));
    }
    all
}

pub fn uninstall_full(
    root: &Path,
    init: Init,
    opts: &UninstallOpts,
    exec: &mut dyn Executor,
) -> io::Result<UninstallReport> {
    let mut total = UninstallReport::default();
    let mut family_errors = Vec::new();
    for srv in [
        "xray",
        "sing-box",
        "hysteria",
        "shadowsocks",
        "xray-latest",
        "cn-block",
    ] {
        match uninstall_family(root, srv, init, opts, exec) {
            Ok(rep) => {
                total.removed.extend(rep.removed);
                total.kept_drifted.extend(rep.kept_drifted);
                total.kept_nonempty_dirs.extend(rep.kept_nonempty_dirs);
                total.notes.extend(rep.notes);
            }
            Err(e) => {
                family_errors.push(format!("{srv}: {e}"));
                total.notes.push(format!("{srv}: {e}"));
            }
        }
    }
    // N-30: auxiliary units + cloudflared + cron files. Units are
    // removed only when they carry our marker (argo templates) or
    // the exact legacy signature (acme-renew pre-marker units);
    // cloudflared only when our ownership marker exists or an
    // argo unit was ours. Stop/disable first via exec.
    {
        let mut argo_ours = false;
        let aux: &[(&str, &str, &[&str])] = &[
            (
                "argo",
                "etc/systemd/system/argo.service",
                &["# Managed by A-Box"],
            ),
            (
                "argo-vmess",
                "etc/systemd/system/argo-vmess.service",
                &["# Managed by A-Box"],
            ),
            (
                "argo-vless",
                "etc/systemd/system/argo-vless.service",
                &["# Managed by A-Box"],
            ),
            ("argo", "etc/init.d/argo", &["# Managed by A-Box"]),
            (
                "argo-vmess",
                "etc/init.d/argo-vmess",
                &["# Managed by A-Box"],
            ),
            (
                "argo-vless",
                "etc/init.d/argo-vless",
                &["# Managed by A-Box"],
            ),
            (
                "abox-acme-renew.timer",
                "etc/systemd/system/abox-acme-renew.timer",
                &["# Managed by A-Box", "Daily A-Box ACME renewal check"],
            ),
            (
                "abox-acme-renew",
                "etc/systemd/system/abox-acme-renew.service",
                &["# Managed by A-Box", "A-Box ACME certificate renewal check"],
            ),
        ];
        for (unit, rel, sigs) in aux {
            let abs = root.join(rel);
            if ancestor_unsafe(root, rel) || !is_regular_nofollow(&abs) {
                if fs::symlink_metadata(&abs).is_ok() {
                    total
                        .notes
                        .push(format!("kept /{rel}: symlinked/non-regular (not followed)"));
                }
                continue;
            }
            let ours = crate::safe_open::read_capped_string_nofollow(
                &abs,
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .map(|t| sigs.iter().any(|s| t.contains(s)))
            .unwrap_or(false);
            if !ours {
                total
                    .notes
                    .push(format!("kept /{rel}: no A-Box marker (foreign unit)"));
                continue;
            }
            if unit.starts_with("argo") {
                argo_ours = true;
            }
            stop_service(root, unit, init, exec, &mut total);
            match tx::unlink_rel(root, rel) {
                Ok(()) => total.removed.push(format!("/{rel}")),
                Err(e) => total.notes.push(format!("remove /{rel} failed: {e}")),
            }
        }
        // N-65: OpenRC ACME periodic script. Marker-gated like
        // the aux units: a foreign same-name file is kept. No
        // service to stop -- it is a cron script.
        {
            let rel = "etc/periodic/daily/abox-acme-renew";
            let abs = root.join(rel);
            if ancestor_unsafe(root, rel) || !is_regular_nofollow(&abs) {
                if fs::symlink_metadata(&abs).is_ok() {
                    total
                        .notes
                        .push(format!("kept /{rel}: symlinked/non-regular (not followed)"));
                }
            } else {
                let ours = crate::safe_open::read_capped_string_nofollow(
                    &abs,
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map(|t| t.contains("# Managed by A-Box"))
                .unwrap_or(false);
                if !ours {
                    total
                        .notes
                        .push(format!("kept /{rel}: no A-Box marker (foreign file)"));
                } else {
                    match tx::unlink_rel(root, rel) {
                        Ok(()) => total.removed.push(format!("/{rel}")),
                        Err(e) => total.notes.push(format!("remove /{rel} failed: {e}")),
                    }
                }
            }
        }
        if init == Init::Systemd {
            match live::systemctl(root, exec, "daemon-reload", None) {
                Ok(rep) => total.notes.push(format!("daemon-reload={:?}", rep.outcome)),
                Err(e) => total.notes.push(format!("daemon-reload failed: {e}")),
            }
        }
        let cf_rel = "usr/local/bin/cloudflared";
        let cf_abs = root.join(cf_rel);
        if fs::symlink_metadata(&cf_abs).is_ok() {
            let owned = root.join("etc/ddr/.abox-cloudflared-owned").is_file();
            if (owned || argo_ours)
                && !ancestor_unsafe(root, cf_rel)
                && is_regular_nofollow(&cf_abs)
            {
                match tx::unlink_rel(root, cf_rel) {
                    Ok(()) => total.removed.push(format!("/{cf_rel}")),
                    Err(e) => total.notes.push(format!("remove /{cf_rel} failed: {e}")),
                }
            } else {
                total
                    .notes
                    .push("kept /usr/local/bin/cloudflared: no A-Box ownership marker".into());
            }
        }
        // Guard cron file + Alpine trial lines in crontabs/root.
        let cron_rel = "etc/cron.d/abox";
        let cron_abs = root.join(cron_rel);
        if is_regular_nofollow(&cron_abs) && !ancestor_unsafe(root, cron_rel) {
            let ours = crate::safe_open::read_capped_string_nofollow(
                &cron_abs,
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .map(|t| t.contains("# A-Box ") || t.contains("# Managed by A-Box"))
            .unwrap_or(false);
            if ours && tx::unlink_rel(root, cron_rel).is_ok() {
                total.removed.push(format!("/{cron_rel}"));
            }
        }
        let crontabs_rel = "etc/crontabs/root";
        let crontabs_abs = root.join(crontabs_rel);
        if is_regular_nofollow(&crontabs_abs) && !ancestor_unsafe(root, crontabs_rel) {
            if let Ok(text) = crate::safe_open::read_capped_string_nofollow(
                &crontabs_abs,
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                if text.contains("# Managed by A-Box (trial rollback timer)") {
                    let kept: Vec<&str> = text
                        .lines()
                        .filter(|l| {
                            !l.contains("# Managed by A-Box (trial rollback timer)")
                                && !(l.contains("guard trial-check") && l.contains("abox-rs"))
                        })
                        .collect();
                    let body = if kept.is_empty() {
                        String::new()
                    } else {
                        format!("{}\n", kept.join("\n"))
                    };
                    if tx::atomic_write(&crontabs_abs, body.as_bytes(), 0o600).is_ok() {
                        total
                            .notes
                            .push("stripped A-Box trial lines from /etc/crontabs/root".into());
                    }
                }
            }
        }
    }
    // Shortcut + logs are A-Box-owned regardless of keep_state.
    for rel in [
        "usr/local/bin/A-Box",
        "var/log/A-Box-xray.log",
        "var/log/A-Box-sing-box.log",
        "var/log/A-Box-hysteria.log",
        "var/log/A-Box-shadowsocks.log",
    ] {
        let abs = root.join(rel);
        if ancestor_unsafe(root, rel) || !is_regular_nofollow(&abs) {
            if fs::symlink_metadata(&abs).is_ok() {
                total
                    .notes
                    .push(format!("kept /{rel}: symlinked/non-regular (not followed)"));
            }
        } else if fs::remove_file(&abs).is_ok() {
            total.removed.push(format!("/{rel}"));
        }
    }
    // Runtime artifacts are cleaned regardless of keep_state:
    // generated etc/ddr/fw/* rules files and the SSH trial timer
    // etc/cron.d/abox-ssh-trial (outside etc/ddr; left behind it
    // would keep firing guard trial-check after uninstall).
    for rel in schema::runtime_cleanup_paths(root) {
        // runtime_cleanup_paths lists symlink entries and does not
        // vet ancestors above etc/ddr/fw (or etc/cron.d): deleting
        // through either would remove foreign files. Only regular
        // files under a real chain are removed.
        let abs = root.join(&rel);
        let rel_disp = rel.display();
        if ancestor_unsafe_path(root, &rel) || !is_regular_nofollow(&abs) {
            total.notes.push(format!(
                "kept {rel_disp}: symlinked/non-regular (not followed)"
            ));
            continue;
        }
        match fs::remove_file(&abs) {
            Ok(()) => total.removed.push(format!("/{rel_disp}")),
            Err(e) => total.notes.push(format!("cleanup {rel_disp} failed: {e}")),
        }
    }
    let fw_dir = root.join(schema::FW_DIR_REL);
    if !ancestor_unsafe(root, schema::FW_DIR_REL)
        && fs::symlink_metadata(&fw_dir)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false)
        && fs::remove_dir(&fw_dir).is_ok()
    {
        total.removed.push(format!("/{}", schema::FW_DIR_REL));
    }
    if opts.keep_state {
        total.notes.push("kept etc/ddr (--keep-state)".into());
    } else if !total.kept_drifted.is_empty() || !family_errors.is_empty() {
        // Drifted files were kept on purpose; deleting etc/ddr now
        // would destroy the ownership manifest that proves they are
        // ours (and the state needed for a later --force run).
        total.notes.push(
            "kept etc/ddr: drifted files or family errors remain (re-run with --force)".into(),
        );
    } else {
        let state = root.join("etc/ddr");
        // remove_dir_all through a symlinked ancestor (etc -> x)
        // would delete a foreign tree; a symlinked etc/ddr itself
        // is kept and reported rather than silently unlinked.
        let real_state = !ancestor_unsafe(root, "etc/ddr")
            && fs::symlink_metadata(&state)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false);
        if real_state && migrate_default_backups(root, &mut total) {
            fs::remove_dir_all(&state)?;
            total.removed.push("/etc/ddr".into());
        } else if real_state {
            // Backups could not migrate: remove everything else
            // under etc/ddr, keep etc/ddr/backups (N-40).
            if let Ok(entries) = fs::read_dir(&state) {
                for e in entries.filter_map(|e| e.ok()) {
                    if e.file_name().to_string_lossy() == "backups" {
                        continue;
                    }
                    let p = e.path();
                    let is_dir = fs::symlink_metadata(&p)
                        .map(|m| m.is_dir() && !m.file_type().is_symlink())
                        .unwrap_or(false);
                    let _ = if is_dir {
                        fs::remove_dir_all(&p)
                    } else {
                        fs::remove_file(&p)
                    };
                }
            }
            total.removed.push("/etc/ddr (except backups)".into());
            total.notes.push(
                "kept etc/ddr/backups (see migration notes above); delete manually to purge backups"
                    .into(),
            );
        } else if fs::symlink_metadata(&state).is_ok() {
            total
                .notes
                .push("kept etc/ddr: symlinked/non-directory (not followed)".into());
        }
    }
    // Intentional residuals, named instead of silent (Sydney
    // 2026-12-14): separated backup recovery keys are the only
    // copy that can verify/restore existing backup bundles, and
    // run/A-Box.lock is the flock this very process holds
    // (unlinking it mid-run would let a second process lock a
    // fresh inode concurrently).
    let keys_dir = root.join(crate::apply::RECOVERY_KEYS_REL);
    if !ancestor_unsafe(root, crate::apply::RECOVERY_KEYS_REL) && keys_dir.is_dir() {
        let n = fs::read_dir(&keys_dir)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".key"))
                    .count()
            })
            .unwrap_or(0);
        if n > 0 {
            total.notes.push(format!(
                "kept {n} backup recovery key(s) in /{} (only copy for existing backups; delete manually to purge)",
                crate::apply::RECOVERY_KEYS_REL
            ));
        }
    }
    // N-40: default backups live in /root/A-Box-backups, outside
    // etc/ddr -- full uninstall never deletes them; say where
    // they remain so the operator can restore or purge manually.
    {
        let home = root.join(crate::apply::BACKUP_HOME_REL);
        if !ancestor_unsafe(root, crate::apply::BACKUP_HOME_REL)
            && fs::symlink_metadata(&home)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
        {
            let n = fs::read_dir(&home)
                .map(|rd| rd.flatten().count())
                .unwrap_or(0);
            if n > 0 {
                total.notes.push(format!(
                    "kept {n} backup(s) in /{} (backups are never deleted by uninstall; delete manually to purge)",
                    crate::apply::BACKUP_HOME_REL
                ));
            }
        }
    }
    if root.join("run/A-Box.lock").exists() {
        total.notes.push(
            "kept run/A-Box.lock (runtime lock held by this process; harmless empty file)".into(),
        );
    }
    Ok(total)
}

pub fn report_lines(report: &UninstallReport) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!("removed {} path(s)", report.removed.len()));
    for p in &report.removed {
        out.push(format!("  removed {p}"));
    }
    for p in &report.kept_drifted {
        out.push(format!("  KEPT drifted {p}"));
    }
    for p in &report.kept_nonempty_dirs {
        out.push(format!("  kept non-empty dir {p}"));
    }
    out.extend(report.notes.iter().cloned());
    out
}

/// Dry-run plan for one family (or full/all): what WOULD be
/// removed vs kept-drifted, deleting nothing and stopping no
/// service. Mirrors uninstall_family's ownership rules so the
/// plan cannot promise a deletion the real run would refuse.
pub fn uninstall_plan(
    root: &Path,
    family: &str,
    init: Init,
    opts: &UninstallOpts,
) -> io::Result<Vec<String>> {
    let families: Vec<&str> = match family {
        "full" | "all" => vec![
            "xray",
            "sing-box",
            "hysteria",
            "shadowsocks",
            "xray-latest",
            "cn-block",
        ],
        srv if schema::FAMILIES.contains(&srv) => vec![srv],
        other => return Err(invalid(format!("unknown family {other}"))),
    };
    let (rows, legacy) = schema::load_managed(root)?;
    let mut lines = vec![format!(
        "dry-run uninstall family={family} (nothing deleted)"
    )];
    if !legacy.is_empty() {
        lines.push(format!("{} legacy registry row(s) ignored", legacy.len()));
    }
    for srv in families {
        let mine: Vec<&ManagedRow> = rows.iter().filter(|r| r.srv == srv).collect();
        if mine.is_empty() {
            let present: Vec<&str> = schema::family_paths(srv, init)?
                .into_iter()
                .filter(|p| fs::symlink_metadata(root.join(p.trim_start_matches('/'))).is_ok())
                .collect();
            if present.is_empty() {
                lines.push(format!("{srv}: nothing installed/recorded"));
            } else if opts.force_family {
                lines.push(format!(
                    "{srv}: --force-family would adopt and remove {}",
                    present.join(",")
                ));
            } else {
                lines.push(format!(
                    "{srv}: REFUSED no ownership record, present {} (needs --force-family)",
                    present.join(",")
                ));
            }
            continue;
        }
        let drift = schema::verify_family(root, srv, init)?;
        for row in &mine {
            if row.kind != 'F' {
                continue;
            }
            if drift.changed.contains(&row.path) && !opts.force {
                lines.push(format!("{srv}: KEPT drifted {}", row.path));
            } else if drift.missing.contains(&row.path) {
                lines.push(format!("{srv}: already missing {}", row.path));
            } else {
                lines.push(format!("{srv}: would remove {}", row.path));
            }
        }
        for extra in &drift.extra {
            lines.push(format!("{srv}: KEPT unrecorded {extra}"));
        }
    }
    if family == "full" || family == "all" {
        for rel in schema::runtime_cleanup_paths(root) {
            lines.push(format!("full: would remove {}", rel.display()));
        }
    }
    if family == "full" {
        lines.push(if opts.keep_state {
            "full: would keep etc/ddr (--keep-state)".into()
        } else {
            "full: would remove etc/ddr (unless drift kept)".into()
        });
        // N-40: default backups live in root/A-Box-backups and
        // are kept; legacy etc/ddr/backups entries are migrated,
        // never silently deleted with etc/ddr.
        {
            let home = root.join(crate::apply::BACKUP_HOME_REL);
            if let Ok(rd) = fs::read_dir(&home) {
                let n = rd.flatten().count();
                if n > 0 {
                    lines.push(format!(
                        "full: would keep {n} backup(s) in /{} (never deleted by uninstall)",
                        crate::apply::BACKUP_HOME_REL
                    ));
                }
            }
            let periodic = root.join("etc/periodic/daily/abox-acme-renew");
            if periodic.is_file() {
                lines.push(
                    "full: would remove etc/periodic/daily/abox-acme-renew if it carries the A-Box marker (foreign file kept)"
                        .into(),
                );
            }
        }
        if !opts.keep_state {
            match default_backup_entries(root) {
                Some(entries) if !entries.is_empty() => lines.push(format!(
                    "full: would migrate {} backup(s) from etc/ddr/backups to root/A-Box-backups: {}",
                    entries.len(),
                    entries.join(", ")
                )),
                _ if root.join("etc/ddr/backups").exists() => lines.push(
                    "full: etc/ddr/backups present but not a real directory; would keep it (backups NOT deleted)"
                        .into(),
                ),
                _ => {}
            }
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod legf_tests {
    use super::*;
    use crate::apply::RecordExecutor;

    #[test]
    fn uninstall_full_cleans_fw_dir_and_trial_timer() {
        let dir = std::env::temp_dir().join(format!("abox-legf-uninstall-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/ddr/fw")).unwrap();
        fs::create_dir_all(dir.join("etc/cron.d")).unwrap();
        for rel in [
            "etc/ddr/fw/abox.nft",
            "etc/ddr/fw/ufw.rules",
            "etc/ddr/fw/firewalld.richrules",
            "etc/cron.d/abox-ssh-trial",
            "etc/ddr/.env",
        ] {
            fs::write(dir.join(rel), "x\n").unwrap();
        }
        let opts = UninstallOpts {
            force: false,
            force_family: false,
            keep_state: true,
            preserve: Vec::new(),
        };
        // Plan names the runtime artifacts too.
        let plan = uninstall_plan(&dir, "full", Init::Systemd, &opts).unwrap();
        let joined = plan.join("\n");
        assert!(joined.contains("etc/ddr/fw/abox.nft"), "{joined}");
        assert!(joined.contains("etc/cron.d/abox-ssh-trial"), "{joined}");
        // keep_state keeps etc/ddr config but generated fw files and
        // the trial timer (outside etc/ddr) are still cleaned.
        let mut exec = RecordExecutor::new();
        let rep = uninstall_full(&dir, Init::Systemd, &opts, &mut exec).unwrap();
        for rel in [
            "etc/ddr/fw/abox.nft",
            "etc/ddr/fw/ufw.rules",
            "etc/ddr/fw/firewalld.richrules",
            "etc/cron.d/abox-ssh-trial",
        ] {
            assert!(!dir.join(rel).exists(), "{rel} left behind: {rep:?}");
            assert!(
                rep.removed.iter().any(|p| p.ends_with(rel)),
                "{rel} not in removed: {:?}",
                rep.removed
            );
        }
        assert!(dir.join("etc/ddr/.env").exists(), "keep_state config kept");
        let _ = fs::remove_dir_all(&dir);
    }

    fn n31_root(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("abox-n31-uninstall-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn n31_symlinked_ancestors_never_delete_outside_root() {
        use std::os::unix::fs::PermissionsExt;
        // (a) etc/cron.d -> outside: trial-timer cleanup must not
        // delete the foreign abox-ssh-trial it points at.
        let dir = n31_root("cron");
        let outside = dir.join("outside-cron");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("abox-ssh-trial"), "victim\n").unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("etc/cron.d")).unwrap();
        // (b) shortcut symlink -> victim file: kept, not followed.
        fs::create_dir_all(dir.join("usr/local/bin")).unwrap();
        let victim = dir.join("victim-bin");
        fs::write(&victim, "victim\n").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("usr/local/bin/A-Box")).unwrap();
        let opts = UninstallOpts {
            force: false,
            force_family: false,
            keep_state: true,
            preserve: Vec::new(),
        };
        let mut exec = RecordExecutor::new();
        let rep = uninstall_full(&dir, Init::Systemd, &opts, &mut exec).unwrap();
        assert_eq!(
            crate::safe_open::read_capped_string(
                outside.join("abox-ssh-trial"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "victim\n",
            "deleted through symlinked etc/cron.d: {rep:?}"
        );
        assert_eq!(
            crate::safe_open::read_capped_string(&victim, crate::safe_open::CAP_CONFIG_BYTES)
                .unwrap(),
            "victim\n"
        );
        assert!(
            fs::symlink_metadata(dir.join("usr/local/bin/A-Box")).is_ok(),
            "shortcut symlink itself kept: {rep:?}"
        );
        let _ = fs::remove_dir_all(&dir);

        // (c) etc/ddr itself a symlink: full uninstall keeps the
        // foreign tree it points at.
        let dir = n31_root("state");
        let outside = dir.join("outside-ddr");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join(".env"), "secret\n").unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("etc/ddr")).unwrap();
        let opts = UninstallOpts {
            force: false,
            force_family: false,
            keep_state: false,
            preserve: Vec::new(),
        };
        let mut exec = RecordExecutor::new();
        let rep = uninstall_full(&dir, Init::Systemd, &opts, &mut exec).unwrap();
        assert_eq!(
            crate::safe_open::read_capped_string(
                outside.join(".env"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "secret\n",
            "remove_dir_all followed symlinked etc/ddr: {rep:?}"
        );
        assert!(!rep.removed.iter().any(|p| p == "/etc/ddr"), "{rep:?}");
        let _ = fs::remove_dir_all(&dir);

        // (d) Recorded file under a symlinked ancestor: kept as
        // drifted even when its hash matches the manifest.
        let dir = n31_root("recorded");
        fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        let outside = dir.join("outside-xray");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("config.json"), "{}\n").unwrap();
        fs::create_dir_all(dir.join("usr/local/etc")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("usr/local/etc/xray")).unwrap();
        let hash = tx::sha256_hex(b"{}\n");
        let manifest = dir.join("etc/ddr/.managed-core-files.tsv");
        fs::write(
            &manifest,
            format!("F\txray\t/usr/local/etc/xray/config.json\t{hash}\n"),
        )
        .unwrap();
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
        let opts = UninstallOpts {
            force: false,
            force_family: false,
            keep_state: true,
            preserve: Vec::new(),
        };
        let mut exec = RecordExecutor::new();
        let rep = uninstall_family(&dir, "xray", Init::Systemd, &opts, &mut exec).unwrap();
        assert!(
            rep.kept_drifted
                .iter()
                .any(|p| p.contains("symlinked ancestor")),
            "{rep:?}"
        );
        assert_eq!(
            crate::safe_open::read_capped_string(
                outside.join("config.json"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "{}\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod sydney_cert_tests {
    use super::*;
    use crate::apply::RecordExecutor;

    const CERT_PATHS: &[&str] = &[
        "/etc/hysteria",
        "/etc/hysteria/server.crt",
        "/etc/hysteria/server.key",
    ];

    fn root(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("abox-sydney-cert-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/hysteria")).unwrap();
        fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        fs::write(dir.join("etc/hysteria/server.crt"), "CRT\n").unwrap();
        fs::write(dir.join("etc/hysteria/server.key"), "KEY\n").unwrap();
        dir
    }

    #[test]
    fn fresh_singbox_cert_rows_let_uninstall_all_proceed() {
        // Sydney bug 3: cert-only hysteria rows recorded at deploy
        // time; uninstall family hysteria must not refuse.
        let dir = root("fresh");
        schema::record_specific_paths(&dir, "hysteria", CERT_PATHS).unwrap();
        let opts = UninstallOpts {
            force: false,
            force_family: false,
            keep_state: true,
            preserve: Vec::new(),
        };
        let mut exec = RecordExecutor::new();
        let rep = uninstall_family(&dir, "hysteria", Init::Systemd, &opts, &mut exec).unwrap();
        assert!(!dir.join("etc/hysteria/server.crt").exists(), "{rep:?}");
        assert!(!dir.join("etc/hysteria").exists(), "{rep:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_keeps_core_binary_removes_stack() {
        // Live v199: deploy xray deleted a standalone-installed
        // sing-box binary (still running as traffic client).
        // Prune drops config/unit, keeps binary + its row.
        let dir = root("keepbin");
        fs::create_dir_all(dir.join("usr/local/bin")).unwrap();
        fs::create_dir_all(dir.join("etc/sing-box")).unwrap();
        fs::create_dir_all(dir.join("etc/systemd/system")).unwrap();
        fs::write(dir.join("usr/local/bin/sing-box"), "BIN\n").unwrap();
        fs::write(dir.join("etc/sing-box/config.json"), "{}\n").unwrap();
        fs::write(
            dir.join("etc/systemd/system/sing-box.service"),
            "[Unit]\nDescription=sb\n",
        )
        .unwrap();
        schema::record_family(&dir, "sing-box", Init::Systemd).unwrap();
        let mut exec = RecordExecutor::new();
        let notes = prune_families_except(&dir, &["xray"], &[], Init::Systemd, &mut exec).unwrap();
        assert!(dir.join("usr/local/bin/sing-box").exists(), "{notes:?}");
        assert!(!dir.join("etc/sing-box/config.json").exists(), "{notes:?}");
        assert!(
            !dir.join("etc/systemd/system/sing-box.service").exists(),
            "{notes:?}"
        );
        let (rows, _) = schema::load_managed(&dir).unwrap();
        assert!(
            rows.iter()
                .any(|r| r.srv == "sing-box" && r.path == "/usr/local/bin/sing-box"),
            "{rows:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_preserves_cert_but_removes_native_config() {
        // Sydney bug 1: xray ALL (native hy2) -> sing-box ALL
        // prune must keep the cert pair + rows, drop config.yaml.
        let dir = root("switch");
        fs::write(dir.join("etc/hysteria/config.yaml"), "listen: :443\n").unwrap();
        schema::record_family(&dir, "hysteria", Init::Systemd).unwrap();
        let mut exec = RecordExecutor::new();
        let notes =
            prune_families_except(&dir, &["sing-box"], CERT_PATHS, Init::Systemd, &mut exec)
                .unwrap();
        assert!(dir.join("etc/hysteria/server.crt").exists(), "{notes:?}");
        assert!(dir.join("etc/hysteria/server.key").exists(), "{notes:?}");
        assert!(!dir.join("etc/hysteria/config.yaml").exists(), "{notes:?}");
        // Retained rows still prove ownership for a later uninstall.
        let (rows, _) = schema::load_managed(&dir).unwrap();
        assert!(
            rows.iter()
                .any(|r| r.srv == "hysteria" && r.path == "/etc/hysteria/server.crt"),
            "{rows:?}"
        );
        assert!(
            !rows.iter().any(|r| r.path == "/etc/hysteria/config.yaml"),
            "{rows:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod neon_v198_fix2_tests {
    use super::*;
    use crate::apply::RecordExecutor;

    // N-17: ownership is judged BEFORE any service action; a
    // refused foreign family must see zero executor commands
    // (old order stop+disabled the foreign service first).
    #[test]
    fn n17_foreign_family_refusal_runs_no_service_action() {
        let dir = std::env::temp_dir().join(format!(
            "abox-v198fix2-n17-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/systemd/system")).unwrap();
        fs::create_dir_all(dir.join("usr/local/bin")).unwrap();
        fs::write(
            dir.join("etc/systemd/system/xray.service"),
            "[Service]\nExecStart=/usr/local/bin/xray run\n",
        )
        .unwrap();
        fs::write(dir.join("usr/local/bin/xray"), "foreign").unwrap();
        let opts = UninstallOpts {
            force: false,
            force_family: false,
            keep_state: true,
            preserve: Vec::new(),
        };
        let mut exec = RecordExecutor::new();
        let err = uninstall_family(&dir, "xray", Init::Systemd, &opts, &mut exec).unwrap_err();
        assert!(err.to_string().contains("no ownership record"), "{err}");
        assert!(
            crate::apply::Executor::log(&exec).is_empty(),
            "refusal must not stop/disable anything: {:?}",
            crate::apply::Executor::log(&exec)
        );
        assert!(dir.join("usr/local/bin/xray").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
