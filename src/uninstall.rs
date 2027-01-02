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
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;

#[derive(Debug, Default)]
pub struct UninstallReport {
    pub removed: Vec<String>,
    pub kept_drifted: Vec<String>,
    pub kept_nonempty_dirs: Vec<String>,
    pub notes: Vec<String>,
}

/// Managed marker must be on the first line (or second, after a
/// shebang): a foreign file merely mentioning the marker in a
/// comment is not ours (B-C03).
fn managed_marker(text: &str) -> bool {
    let is_marker = |l: &str| {
        let l = l.trim_end();
        l == "# Managed by A-Box"
            || l.starts_with("# Managed by A-Box ")
            || l.starts_with("# Managed by A-Box (")
            || l.starts_with("# Managed by A-Box:")
    };
    let mut lines = text.lines();
    match lines.next() {
        Some(first) if is_marker(first) => true,
        Some(first) if first.starts_with("#!") => lines.next().is_some_and(is_marker),
        _ => false,
    }
}

fn file_has_marker(root: &Path, rel: &str) -> bool {
    !ancestor_unsafe(root, rel)
        && is_regular_nofollow(&root.join(rel))
        && crate::safe_open::read_capped_string_nofollow(
            root.join(rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .map(|t| managed_marker(&t))
        .unwrap_or(false)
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
    // v207: never silently drop `..`/`.` components -- checking
    // `missing/../etc/cron.d` as `missing/etc/cron.d` approved an
    // escaping path. Only a leading `/` (logical-path form) is
    // tolerated; anything non-Normal is unsafe.
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for (i, c) in rel.components().enumerate() {
        match c {
            std::path::Component::Normal(os) => parts.push(os.to_os_string()),
            std::path::Component::RootDir if i == 0 => {}
            _ => return true,
        }
    }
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

/// DS-113: fd-relative helpers. Path-based remove/rename after an
/// ancestor check leaves a TOCTOU window (ancestor swapped for a
/// symlink redirects the operation outside root); every deletion
/// below that has a known rel path goes through an O_NOFOLLOW
/// parent-directory walk instead, mirroring tx::unlink_rel.
fn cstring(name: &OsStr) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(name.as_bytes()).map_err(|_| invalid("NUL byte in path component"))
}

fn open_dir_at(parent_fd: i32, name: &OsStr) -> io::Result<fs::File> {
    let c = cstring(name)?;
    let fd = unsafe {
        libc::openat(
            parent_fd,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fd) })
}

/// Open `rel` (a directory) under root walking each component with
/// O_NOFOLLOW. Root itself is operator-chosen and opened plainly.
fn open_rel_dir(root: &Path, rel: &str) -> io::Result<fs::File> {
    let c = cstring(root.as_os_str())?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut dir: fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fd) };
    for comp in rel
        .trim_start_matches('/')
        .split('/')
        .filter(|c| !c.is_empty())
    {
        // v207 critical: O_NOFOLLOW does not block `..`; opening
        // it walks above the sandbox root and remove_tree_rel
        // then recursively deletes outside it.
        if comp == "." || comp == ".." {
            return Err(invalid(format!(
                "refusing dot component in uninstall path {rel:?}"
            )));
        }
        dir = open_dir_at(dir.as_raw_fd(), OsStr::new(comp))?;
    }
    Ok(dir)
}

fn split_rel(rel: &str) -> io::Result<(&str, &str)> {
    let rel = rel.trim_start_matches('/');
    // Leaf `..`/`.`/empty would aim unlink/rmtree at the parent
    // (or above root); dot components anywhere are refused.
    if rel.is_empty()
        || rel
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(invalid(format!(
            "refusing dot/empty component in uninstall path {rel:?}"
        )));
    }
    Ok(match rel.rfind('/') {
        Some(i) => (&rel[..i], &rel[i + 1..]),
        None => ("", rel),
    })
}

fn unlink_at(parent_fd: i32, name: &OsStr, flags: i32) -> io::Result<()> {
    let c = cstring(name)?;
    if unsafe { libc::unlinkat(parent_fd, c.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// rmdir `rel` under root via parent fd (empty dirs only).
fn rmdir_rel(root: &Path, rel: &str) -> io::Result<()> {
    let (parent, leaf) = split_rel(rel)?;
    let dir = open_rel_dir(root, parent)?;
    unlink_at(dir.as_raw_fd(), OsStr::new(leaf), libc::AT_REMOVEDIR)
}

fn remove_tree_at(parent_fd: i32, name: &OsStr, depth: usize) -> io::Result<()> {
    if depth > 128 {
        return Err(invalid("tree too deep (>128); refusing recursive delete"));
    }
    let c = cstring(name)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(parent_fd, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return unlink_at(parent_fd, name, 0);
    }
    let dir = open_dir_at(parent_fd, name)?;
    // Enumerate through the held fd, never re-resolving the path.
    let proc_path = format!("/proc/self/fd/{}", dir.as_raw_fd());
    let mut names: Vec<OsString> = Vec::new();
    for e in fs::read_dir(&proc_path)? {
        names.push(e?.file_name());
    }
    for n in &names {
        remove_tree_at(dir.as_raw_fd(), n, depth + 1)?;
    }
    unlink_at(parent_fd, name, libc::AT_REMOVEDIR)
}

/// Recursive delete of `rel` under root, fd-relative at every
/// level (symlinks unlinked, never followed).
fn remove_tree_rel(root: &Path, rel: &str) -> io::Result<()> {
    let (parent, leaf) = split_rel(rel)?;
    let dir = open_rel_dir(root, parent)?;
    remove_tree_at(dir.as_raw_fd(), OsStr::new(leaf), 0)
}

enum HashUnlink {
    Removed,
    /// Content no longer matches; file restored to its name (or
    /// left quarantined if the name was retaken -- see note).
    Drifted(Option<String>),
    Gone,
}

/// DS-113 #6: hash-check-then-unlink by path deletes whatever
/// regular file sits there at unlink time. Quarantine the leaf
/// with renameat2(RENAME_NOREPLACE) inside its own parent, hash
/// the quarantined inode, unlink only on match; on mismatch put
/// it back. The name the operator sees is never deleted
/// unverified.
fn unlink_rel_if_hash(root: &Path, rel: &str, hash: &str) -> io::Result<HashUnlink> {
    let (parent, leaf) = split_rel(rel)?;
    let dir = match open_rel_dir(root, parent) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashUnlink::Gone),
        Err(e) => return Err(e),
    };
    let leaf_c = cstring(OsStr::new(leaf))?;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut quarantine = String::new();
    let mut renamed = false;
    for _ in 0..64 {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        quarantine = format!(".abox-uninstall-{}-{n}", std::process::id());
        let q_c = cstring(OsStr::new(&quarantine))?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.as_raw_fd(),
                leaf_c.as_ptr(),
                dir.as_raw_fd(),
                q_c.as_ptr(),
                1u32, // RENAME_NOREPLACE
            )
        };
        if rc == 0 {
            renamed = true;
            break;
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::ENOENT) => return Ok(HashUnlink::Gone),
            Some(libc::EEXIST) => continue,
            _ => return Err(e),
        }
    }
    if !renamed {
        return Err(invalid("could not quarantine file for hash-checked delete"));
    }
    let restore = |dir: &fs::File| -> Option<String> {
        let q_c = cstring(OsStr::new(&quarantine)).ok()?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir.as_raw_fd(),
                q_c.as_ptr(),
                dir.as_raw_fd(),
                leaf_c.as_ptr(),
                1u32,
            )
        };
        if rc == 0 {
            None
        } else {
            Some(quarantine.clone())
        }
    };
    let q_c = cstring(OsStr::new(&quarantine))?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            q_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        let _ = restore(&dir);
        return Err(e);
    }
    let mut file: fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fd) };
    let is_file = file.metadata().map(|m| m.is_file()).unwrap_or(false);
    let mut data = Vec::new();
    let read = if is_file {
        file.by_ref()
            .take(crate::safe_open::CAP_LARGE_BYTES + 1)
            .read_to_end(&mut data)
    } else {
        Ok(0)
    };
    drop(file);
    match read {
        Ok(_) if is_file && (data.len() as u64) <= crate::safe_open::CAP_LARGE_BYTES => {}
        Ok(_) => return Ok(HashUnlink::Drifted(restore(&dir))),
        Err(e) => {
            let _ = restore(&dir);
            return Err(e);
        }
    }
    if tx::sha256_hex(&data) != hash {
        return Ok(HashUnlink::Drifted(restore(&dir)));
    }
    if let Err(e) = unlink_at(dir.as_raw_fd(), OsStr::new(&quarantine), 0) {
        // v207: put the recorded file back under its manifest
        // name; leaving it quarantined breaks rollback/ownership.
        return Err(match restore(&dir) {
            None => e,
            Some(q) => io::Error::new(
                e.kind(),
                format!("{e}; restore also failed, file left quarantined as {q}"),
            ),
        });
    }
    Ok(HashUnlink::Removed)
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
    // A-UI owns two units (panel + core); stop both.
    let units: Vec<&str> = if srv == "a-ui" {
        vec!["a-ui-tunnel", "a-ui", "a-ui-core"]
    } else {
        vec![srv]
    };
    for unit in units {
        match init {
            Init::Systemd => {
                for action in ["stop", "disable"] {
                    match live::systemctl(root, exec, action, Some(unit)) {
                        Ok(rep) => report
                            .notes
                            .push(format!("{unit}:{action}={:?}", rep.outcome)),
                        Err(e) => report.notes.push(format!("{unit}:{action} failed: {e}")),
                    }
                }
            }
            Init::OpenRc => {
                for action in ["stop", "disable"] {
                    match live::openrc(root, exec, action, unit) {
                        Ok(rep) => report
                            .notes
                            .push(format!("{unit}:{action}={:?}", rep.outcome)),
                        Err(e) => report.notes.push(format!("{unit}:{action} failed: {e}")),
                    }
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
        if mine.is_empty() {
            // DS-113 #5: --force-family with no family paths on
            // disk adopted nothing; stopping the same-name
            // service would hit a foreign/native install.
            report
                .notes
                .push(format!("{srv}: nothing installed/recorded"));
            return Ok(report);
        }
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
                if opts.force {
                    tx::unlink_rel(root, row.path.trim_start_matches('/'))?;
                    report.removed.push(row.path.clone());
                } else {
                    // DS-113 #6: quarantine + re-hash the exact
                    // inode being deleted; a leaf swapped after
                    // the check above is restored, not deleted.
                    match unlink_rel_if_hash(root, row.path.trim_start_matches('/'), &row.hash)? {
                        HashUnlink::Removed => report.removed.push(row.path.clone()),
                        HashUnlink::Gone => {
                            report.notes.push(format!("already gone: {}", row.path))
                        }
                        HashUnlink::Drifted(q) => {
                            if let Some(q) = q {
                                report.notes.push(format!(
                                    "{} changed during uninstall; kept quarantined as {q} in its directory",
                                    row.path
                                ));
                            }
                            report.kept_drifted.push(row.path.clone());
                        }
                    }
                }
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
        match rmdir_rel(root, &row.path) {
            Ok(()) => report.removed.push(row.path.clone()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // L5: only ENOTEMPTY/EEXIST is "kept non-empty";
            // permission/IO errors keep the dir too but must
            // say why, not masquerade as non-empty.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY) | Some(libc::EEXIST)) => {
                report.kept_nonempty_dirs.push(row.path.clone())
            }
            Err(e) => {
                report.kept_nonempty_dirs.push(row.path.clone());
                report.notes.push(format!(
                    "kept dir {}: rmdir failed ({e}, kind {:?}) -- not a non-empty dir",
                    row.path,
                    e.kind()
                ));
            }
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
        if rows.iter().filter(|r| r.srv == srv).all(|r| {
            keep.contains(&r.path) || keep.iter().any(|k| k.starts_with(&format!("{}/", r.path)))
        }) {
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
        let hy2_preserved = srv == "hysteria"
            && preserve.iter().any(|p| {
                matches!(
                    *p,
                    "/etc/hysteria" | "/etc/hysteria/server.crt" | "/etc/hysteria/server.key"
                )
            });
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
            for e in fs::read_dir(&udir)? {
                let e = e?;
                // v207: match/unlink on the original OsStr bytes;
                // a lossy String corrupts non-UTF8 names into a
                // different file's name (or a missing one).
                let name = e.file_name();
                let bytes = name.as_bytes();
                let registry_shaped =
                    bytes.ends_with(b".json") || bytes.ends_with(b".json.sync-pending");
                // B-C03: filename prefix alone is not ownership;
                // content core must match the pruned family.
                let content_ours = is_regular_nofollow(&e.path())
                    && crate::safe_open::read_capped_string_nofollow(
                        e.path(),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    )
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .is_some_and(|v| {
                        // Legacy empty registry object.
                        if v.as_object().is_some_and(|o| o.is_empty()) {
                            return true;
                        }
                        let core = v.get("core").and_then(|c| c.as_str()).unwrap_or("");
                        prefixes.contains(&core)
                            && v.get("tag")
                                .and_then(|c| c.as_str())
                                .is_some_and(|t| !t.is_empty())
                            && v.get("users").map(|u| u.is_array()).unwrap_or(false)
                    });
                if registry_shaped
                    && prefixes
                        .iter()
                        .any(|p| bytes.starts_with(format!("{p}__").as_bytes()))
                    && content_ours
                {
                    let dir = open_rel_dir(root, "etc/ddr/users.d")?;
                    unlink_at(dir.as_raw_fd(), &name, 0)?;
                    notes.push(format!(
                        "prune {srv}: removed registry {}",
                        name.to_string_lossy()
                    ));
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
            for e in fs::read_dir(&ldir)? {
                let e = e?;
                let name_os = e.file_name();
                let name = name_os.to_string_lossy().into_owned();
                // Non-UTF8 names can never match the ASCII owned
                // stems below, and unlink uses the original OsStr.
                let stem = if name_os.to_str().is_some() {
                    name.strip_suffix(".link").unwrap_or("")
                } else {
                    ""
                };
                // Exact stems (+ optional -<digits> instance
                // suffix): trojan-sb-mine is foreign (B-C03).
                let stem_base = match stem.rsplit_once('-') {
                    Some((base, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
                        base
                    }
                    _ => stem,
                };
                let owned = match srv {
                    "hysteria" => matches!(stem_base, "hy2" | "hysteria"),
                    "sing-box" => matches!(
                        stem_base,
                        "argo"
                            | "tuic"
                            | "anytls"
                            | "shadowtls"
                            | "snell"
                            | "trojan-sb"
                            | "socks5-sb"
                    ),
                    "xray" => matches!(stem_base, "trojan-xray" | "socks5-xray"),
                    _ => false,
                };
                if owned && is_regular_nofollow(&e.path()) {
                    let dir = open_rel_dir(root, "etc/ddr/standalone-links.d")?;
                    unlink_at(dir.as_raw_fd(), &name_os, 0)?;
                    notes.push(format!("prune {srv}: removed link {name}"));
                }
            }
        }
        if srv == "sing-box" {
            // Argo tunnels serve the sing-box WS inbounds; leaving
            // them runs cloudflared against dead origins. Units
            // are marker-gated exactly like uninstall_full: a
            // foreign same-name unit is neither stopped nor
            // deleted (DS-113 #2). Stop+disable and a final
            // daemon-reload keep systemd state consistent (#8).
            let mut argo_removed = false;
            for unit in ["argo-vless", "argo-vmess", "argo"] {
                let rel = match init {
                    Init::Systemd => format!("etc/systemd/system/{unit}.service"),
                    Init::OpenRc => format!("etc/init.d/{unit}"),
                };
                let p = root.join(&rel);
                if ancestor_unsafe(root, &rel) || !is_regular_nofollow(&p) {
                    continue;
                }
                let ours = crate::safe_open::read_capped_string_nofollow(
                    &p,
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map(|t| managed_marker(&t))
                .unwrap_or(false);
                if !ours {
                    notes.push(format!(
                        "prune sing-box: kept /{rel}: no A-Box marker (foreign unit)"
                    ));
                    continue;
                }
                let mut rep = UninstallReport::default();
                stop_service(root, unit, init, exec, &mut rep);
                notes.extend(rep.notes.iter().map(|n| format!("prune sing-box: {n}")));
                tx::unlink_rel(root, &rel)?;
                argo_removed = true;
                notes.push(format!("prune sing-box: removed argo unit {unit}"));
            }
            if argo_removed && init == Init::Systemd {
                match live::systemctl(root, exec, "daemon-reload", None) {
                    Ok(rep) => {
                        notes.push(format!("prune sing-box: daemon-reload={:?}", rep.outcome))
                    }
                    Err(e) => notes.push(format!("prune sing-box: daemon-reload failed: {e}")),
                }
            }
            // .argo-state/.argo-token live inside A-Box-owned
            // etc/ddr; the fixed names are ours by construction.
            for rel in ["etc/ddr/.argo-state", "etc/ddr/.argo-token"] {
                let p = root.join(rel);
                if !ancestor_unsafe(root, rel) && is_regular_nofollow(&p) {
                    tx::unlink_rel(root, rel)?;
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
/// Ok(None) = no real backups dir; Err = enumeration failed and
/// the caller must fail closed (DS-113 #4: silently dropping
/// read_dir errors made a non-empty backups dir look empty and
/// etc/ddr was deleted wholesale). Names stay OsString so
/// non-UTF8 backups migrate instead of vanishing.
fn default_backup_entries(root: &Path) -> io::Result<Option<Vec<OsString>>> {
    let dir = root.join("etc/ddr/backups");
    if ancestor_unsafe(root, "etc/ddr/backups") {
        return Ok(None);
    }
    let meta = match fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Ok(None);
    }
    let mut names: Vec<OsString> = Vec::new();
    for e in fs::read_dir(&dir)? {
        names.push(e?.file_name());
    }
    names.sort();
    Ok(Some(names))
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
    let entries = match default_backup_entries(root) {
        Ok(Some(entries)) => entries,
        Ok(None) => {
            total.notes.push(
                "kept etc/ddr/backups: symlinked/non-directory or unsafe ancestor (not followed); backups NOT deleted"
                    .into(),
            );
            return false;
        }
        Err(e) => {
            total.notes.push(format!(
                "kept etc/ddr/backups: cannot enumerate backups ({e}); backups NOT deleted"
            ));
            return false;
        }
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
    // renameat between held parent fds (DS-113 #3): no path
    // re-resolution, non-UTF8 names preserved.
    let src_dir = match open_rel_dir(root, "etc/ddr/backups") {
        Ok(d) => d,
        Err(e) => {
            total.notes.push(format!(
                "kept etc/ddr/backups: cannot open backups dir ({e}); backups NOT deleted"
            ));
            return false;
        }
    };
    let dst_dir = match open_rel_dir(root, "root/A-Box-backups") {
        Ok(d) => d,
        Err(e) => {
            total.notes.push(format!(
                "kept etc/ddr/backups: cannot open root/A-Box-backups ({e}); backups NOT deleted"
            ));
            return false;
        }
    };
    for name in &entries {
        // Collision: never clobber an existing backup.
        let mut target_name: OsString = name.clone();
        let mut n = 1;
        while fs::symlink_metadata(dest.join(&target_name)).is_ok() {
            target_name = name.clone();
            target_name.push(format!(".migrated-{n}"));
            n += 1;
        }
        // v207: RENAME_NOREPLACE via renameat2 -- the existence
        // check above is only a hint; a target created between
        // check and rename must not be silently overwritten.
        // EEXIST retries with the next .migrated-N suffix.
        let renamed = loop {
            let attempt = (|| -> io::Result<()> {
                let from = cstring(name)?;
                let to = cstring(&target_name)?;
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        src_dir.as_raw_fd(),
                        from.as_ptr(),
                        dst_dir.as_raw_fd(),
                        to.as_ptr(),
                        1u32, // RENAME_NOREPLACE
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })();
            match attempt {
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) && n <= 1000 => {
                    target_name = name.clone();
                    target_name.push(format!(".migrated-{n}"));
                    n += 1;
                }
                other => break other,
            }
        };
        match renamed {
            Ok(()) => migrated.push(target_name.to_string_lossy().into_owned()),
            Err(e) => {
                all = false;
                total.notes.push(format!(
                    "kept etc/ddr/backups/{}: migration to root/A-Box-backups failed ({e}); backup NOT deleted",
                    name.to_string_lossy()
                ));
            }
        }
    }
    if all {
        // Re-check: only an actually-empty backups dir lets the
        // caller delete etc/ddr wholesale.
        match default_backup_entries(root) {
            Ok(Some(rest)) if rest.is_empty() => {}
            Ok(_) => {
                all = false;
                total.notes.push(
                    "kept etc/ddr/backups: entries remain after migration; backups NOT deleted"
                        .into(),
                );
            }
            Err(e) => {
                all = false;
                total.notes.push(format!(
                    "kept etc/ddr/backups: cannot re-check backups after migration ({e}); backups NOT deleted"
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

/// M15: an SSH trial is active while its state file exists.
/// Uninstall must not destroy the rollback timer/snapshot while
/// keeping the key-only drop-in -- that locks the operator out.
fn ssh_trial_active(root: &Path) -> bool {
    !ancestor_unsafe(root, "etc/ddr/optbatch/trial.json")
        && fs::symlink_metadata(root.join("etc/ddr/optbatch/trial.json")).is_ok()
}

const SSH_KEY_ONLY_REL: &str = "etc/ssh/sshd_config.d/00-a-box-key-only.conf";
const SSH_KEY_ONLY_TOOLBOX_REL: &str = "etc/ssh/sshd_config.d/60-abox-key-only.conf";
const TRIAL_TIMER_MARKER: &str = "# Managed by A-Box (trial rollback timer)";

fn trial_timer_ours(root: &Path) -> bool {
    let rel = schema::TRIAL_TIMER_REL;
    !ancestor_unsafe(root, rel)
        && is_regular_nofollow(&root.join(rel))
        && crate::safe_open::read_capped_string_nofollow(
            root.join(rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .map(|t| {
            t.lines()
                .take(2)
                .any(|l| l.trim_end() == TRIAL_TIMER_MARKER)
        })
        .unwrap_or(false)
}

/// M15: wgcf is ours only when the ownership record
/// ("<version> <sha256>") matches the version file and the
/// binary's actual sha256.
fn wgcf_owned(root: &Path) -> bool {
    let read = |rel: &str| -> Option<String> {
        if ancestor_unsafe(root, rel) || !is_regular_nofollow(&root.join(rel)) {
            return None;
        }
        crate::safe_open::read_capped_string_nofollow(
            root.join(rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .ok()
    };
    let Some(record) = read("etc/ddr/.abox-wgcf-owned") else {
        return false;
    };
    let mut it = record.split_whitespace();
    let (Some(ver), Some(sha), None) = (it.next(), it.next(), it.next()) else {
        return false;
    };
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if read("etc/ddr/.abox-wgcf-version").map(|v| v.trim().to_string()) != Some(ver.to_string()) {
        return false;
    }
    let bin = root.join("usr/local/bin/wgcf");
    if ancestor_unsafe(root, "usr/local/bin/wgcf") || !is_regular_nofollow(&bin) {
        return false;
    }
    crate::safe_open::read_capped(&bin, crate::safe_open::CAP_LARGE_BYTES)
        .map(|b| tx::sha256_hex(&b) == sha.to_ascii_lowercase())
        .unwrap_or(false)
}

pub fn uninstall_full(
    root: &Path,
    init: Init,
    opts: &UninstallOpts,
    exec: &mut dyn Executor,
) -> io::Result<UninstallReport> {
    // M15: refuse before touching anything while an SSH trial
    // is pending; confirm it or let it roll back first.
    if ssh_trial_active(root) {
        return Err(invalid(
            "uninstall refused: an SSH key-only trial is active (etc/ddr/optbatch/trial.json); \
             confirm it (guard trial-confirm) or roll it back (guard trial-rollback-now) first, \
             otherwise uninstall would destroy the rollback net and keep the key-only drop-in",
        ));
    }
    let mut total = UninstallReport::default();
    let mut family_errors = Vec::new();
    // Confirmed key-only drop-in (no active trial) is an operator
    // SSH setting: kept, and named instead of silent.
    if fs::symlink_metadata(root.join(SSH_KEY_ONLY_REL)).is_ok() {
        total.notes.push(format!(
            "kept /{SSH_KEY_ONLY_REL}: confirmed SSH key-only setting (no active trial); remove manually to restore password auth"
        ));
    }
    // B-C04: toolbox key-only drop-in (60-) likewise kept+named.
    if fs::symlink_metadata(root.join(SSH_KEY_ONLY_TOOLBOX_REL)).is_ok() {
        total.notes.push(format!(
            "kept /{SSH_KEY_ONLY_TOOLBOX_REL}: SSH key-only setting (toolbox); remove manually (toolbox ssh-key-only-remove) to restore password auth"
        ));
    }
    for srv in [
        "xray",
        "sing-box",
        "hysteria",
        "shadowsocks",
        "xray-latest",
        "cn-block",
        "a-ui",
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
            .map(|t| {
                managed_marker(&t)
                    || sigs.iter().any(|sig| {
                        *sig != "# Managed by A-Box"
                            && t.lines().any(|l| l.trim() == format!("Description={sig}"))
                    })
            })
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
                .map(|t| managed_marker(&t))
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
            // DS-113 #9: is_file() follows symlinks; a planted
            // link must not forge cloudflared ownership.
            let owned = !ancestor_unsafe(root, "etc/ddr/.abox-cloudflared-owned")
                && is_regular_nofollow(&root.join("etc/ddr/.abox-cloudflared-owned"));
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
        // M15: wgcf binary, ownership-verified like cloudflared.
        let wgcf_rel = "usr/local/bin/wgcf";
        if fs::symlink_metadata(root.join(wgcf_rel)).is_ok() {
            if wgcf_owned(root) {
                match tx::unlink_rel(root, wgcf_rel) {
                    Ok(()) => {
                        total.removed.push(format!("/{wgcf_rel}"));
                        for rec in ["etc/ddr/.abox-wgcf-owned", "etc/ddr/.abox-wgcf-version"] {
                            if is_regular_nofollow(&root.join(rec))
                                && tx::unlink_rel(root, rec).is_ok()
                            {
                                total.removed.push(format!("/{rec}"));
                            }
                        }
                    }
                    Err(e) => total.notes.push(format!("remove /{wgcf_rel} failed: {e}")),
                }
            } else {
                total.notes.push(
                    "kept /usr/local/bin/wgcf: no matching A-Box ownership record (version/sha256)"
                        .into(),
                );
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
            .map(|t| managed_marker(&t) || t.lines().take(2).any(|l| l.starts_with("# A-Box ")))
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
                    // M15: preserve the original mode; report a
                    // failed rewrite instead of silent success.
                    let mode = fs::metadata(&crontabs_abs)
                        .map(|m| {
                            use std::os::unix::fs::PermissionsExt;
                            m.permissions().mode() & 0o7777
                        })
                        .unwrap_or(0o600);
                    match tx::atomic_write(&crontabs_abs, body.as_bytes(), mode) {
                        Ok(()) => total
                            .notes
                            .push("stripped A-Box trial lines from /etc/crontabs/root".into()),
                        Err(e) => total.notes.push(format!(
                            "failed to strip A-Box trial lines from /etc/crontabs/root: {e}"
                        )),
                    }
                }
            }
        }
    }
    // Shortcut + logs: ours when marker/managed state proves
    // it; a foreign same-name file on a box with no A-Box state
    // is kept and named (B-C03).
    let managed_state = root.join("etc/ddr").is_dir();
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
        } else if rel == "usr/local/bin/A-Box" && !managed_state && !file_has_marker(root, rel) {
            total.notes.push(format!(
                "kept /{rel}: no A-Box marker or managed state (foreign file)"
            ));
        } else if rel != "usr/local/bin/A-Box" && !managed_state {
            total
                .notes
                .push(format!("kept /{rel}: no A-Box managed state (foreign log)"));
        } else if tx::unlink_rel(root, rel).is_ok() {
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
        // M15: a foreign same-name trial timer is not ours.
        if rel == Path::new(schema::TRIAL_TIMER_REL) && !trial_timer_ours(root) {
            total.notes.push(format!(
                "kept {rel_disp}: no A-Box trial marker (foreign file)"
            ));
            continue;
        }
        // fd-relative unlink (ds113): path-based remove after
        // the ancestor check leaves a TOCTOU window.
        match rel.to_str() {
            Some(rel_str) => match tx::unlink_rel(root, rel_str) {
                Ok(()) => total.removed.push(format!("/{rel_disp}")),
                Err(e) => total.notes.push(format!("cleanup {rel_disp} failed: {e}")),
            },
            None => total
                .notes
                .push(format!("kept {rel_disp}: non-UTF8 path (not followed)")),
        }
    }
    let fw_dir = root.join(schema::FW_DIR_REL);
    if !ancestor_unsafe(root, schema::FW_DIR_REL)
        && fs::symlink_metadata(&fw_dir)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false)
        && rmdir_rel(root, schema::FW_DIR_REL).is_ok()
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
            remove_tree_rel(root, "etc/ddr")?;
            total.removed.push("/etc/ddr".into());
        } else if real_state {
            // Backups could not migrate: remove everything else
            // under etc/ddr, keep etc/ddr/backups (N-40).
            // DS-113 #10: errors are collected and reported;
            // "/etc/ddr (except backups)" is claimed only when
            // every other entry actually went away.
            let mut failures: Vec<String> = Vec::new();
            match fs::read_dir(&state) {
                Ok(entries) => {
                    for e in entries {
                        let e = match e {
                            Ok(e) => e,
                            Err(err) => {
                                failures.push(format!("read etc/ddr entry: {err}"));
                                continue;
                            }
                        };
                        let name = e.file_name();
                        if name == "backups" {
                            continue;
                        }
                        let rel = format!("etc/ddr/{}", name.to_string_lossy());
                        // Non-UTF8 names go through the fd path
                        // directly; rel is only for reporting.
                        let res = if name.to_str().is_some() {
                            remove_tree_rel(root, &rel)
                        } else {
                            open_rel_dir(root, "etc/ddr")
                                .and_then(|d| remove_tree_at(d.as_raw_fd(), &name, 0))
                        };
                        if let Err(err) = res {
                            failures.push(format!("remove {rel}: {err}"));
                        }
                    }
                }
                Err(err) => failures.push(format!("read etc/ddr: {err}")),
            }
            if failures.is_empty() {
                total.removed.push("/etc/ddr (except backups)".into());
            } else {
                total.notes.push(format!(
                    "etc/ddr partially kept (except backups): {}",
                    failures.join("; ")
                ));
            }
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
    if !ancestor_unsafe(root, crate::apply::RECOVERY_KEYS_REL)
        && fs::symlink_metadata(&keys_dir)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false)
    {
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
    // v207: best-effort cleanup still ran, but a family failure
    // must not read as a complete uninstall. The report rides in
    // the error so callers keep the detail.
    if !family_errors.is_empty() {
        return Err(io::Error::other(format!(
            "uninstall incomplete: {}; removed {} path(s), kept drifted [{}], notes: {}",
            family_errors.join("; "),
            total.removed.len(),
            total.kept_drifted.join(","),
            total.notes.join(" | ")
        )));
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
            "a-ui",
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
            // DS-113 #11: mirror the real run's decisions --
            // preserve, symlinked ancestors, type changes and
            // directory rows included.
            if opts.preserve.contains(&row.path)
                || (row.kind == 'D'
                    && opts
                        .preserve
                        .iter()
                        .any(|pre| pre.starts_with(&format!("{}/", row.path))))
            {
                lines.push(format!("{srv}: kept preserved {}", row.path));
            } else if drift.missing.contains(&row.path) {
                lines.push(format!("{srv}: already missing {}", row.path));
            } else if ancestor_unsafe(root, &row.path) {
                lines.push(format!("{srv}: KEPT symlinked ancestor {}", row.path));
            } else if drift.type_mismatch.contains(&row.path) {
                lines.push(format!("{srv}: KEPT type changed {}", row.path));
            } else if row.kind == 'D' {
                lines.push(format!(
                    "{srv}: would remove {} (if empty after file deletion)",
                    row.path
                ));
            } else if drift.changed.contains(&row.path) && !opts.force {
                lines.push(format!("{srv}: KEPT drifted {}", row.path));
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
            let abs = root.join(&rel);
            let unsafe_rel = rel
                .to_str()
                .map(|s| ancestor_unsafe(root, s))
                .unwrap_or(true);
            if unsafe_rel || !is_regular_nofollow(&abs) {
                lines.push(format!(
                    "full: KEPT {} (symlinked/non-regular)",
                    rel.display()
                ));
            } else if rel == Path::new(schema::TRIAL_TIMER_REL) && !trial_timer_ours(root) {
                lines.push(format!(
                    "full: KEPT {} (no A-Box trial marker, foreign file)",
                    rel.display()
                ));
            } else {
                lines.push(format!("full: would remove {}", rel.display()));
            }
        }
    }
    if family == "full" || family == "all" {
        // M15: plan names the aux binaries/cron/trial fate the
        // real run decides, not just families + runtime files.
        if ssh_trial_active(root) {
            lines.push(
                "full: REFUSED active SSH trial (etc/ddr/optbatch/trial.json); confirm or roll back first"
                    .into(),
            );
        }
        if fs::symlink_metadata(root.join(SSH_KEY_ONLY_REL)).is_ok() {
            lines.push(format!(
                "full: would keep /{SSH_KEY_ONLY_REL} (confirmed SSH key-only setting)"
            ));
        }
        if fs::symlink_metadata(root.join(SSH_KEY_ONLY_TOOLBOX_REL)).is_ok() {
            lines.push(format!(
                "full: would keep /{SSH_KEY_ONLY_TOOLBOX_REL} (toolbox SSH key-only setting)"
            ));
        }
        // B-S07: plan names shortcut/logs/cron/aux fate too.
        for rel in [
            "usr/local/bin/A-Box",
            "var/log/A-Box-xray.log",
            "var/log/A-Box-sing-box.log",
            "var/log/A-Box-hysteria.log",
            "var/log/A-Box-shadowsocks.log",
            "etc/cron.d/abox",
            "etc/systemd/system/argo.service",
            "etc/systemd/system/argo-vmess.service",
            "etc/systemd/system/argo-vless.service",
            "etc/systemd/system/abox-acme-renew.timer",
            "etc/systemd/system/abox-acme-renew.service",
            "etc/periodic/daily/abox-acme-renew",
        ] {
            if fs::symlink_metadata(root.join(rel)).is_ok() {
                let ours = file_has_marker(root, rel) || root.join("etc/ddr").is_dir();
                lines.push(if ours {
                    format!("full: would remove /{rel} (A-Box owned)")
                } else {
                    format!("full: KEPT /{rel} (no A-Box marker/state, foreign)")
                });
            }
        }
        for (rel, owned) in [
            ("usr/local/bin/wgcf", wgcf_owned(root)),
            (
                "usr/local/bin/cloudflared",
                is_regular_nofollow(&root.join("etc/ddr/.abox-cloudflared-owned")),
            ),
        ] {
            if fs::symlink_metadata(root.join(rel)).is_ok() {
                lines.push(if owned {
                    format!("full: would remove {rel} (A-Box owned)")
                } else {
                    format!("full: KEPT {rel} (no matching A-Box ownership record)")
                });
            }
        }
        for rel in [
            "etc/systemd/system/argo.service",
            "etc/systemd/system/argo-vmess.service",
            "etc/systemd/system/argo-vless.service",
            "etc/init.d/argo",
            "etc/init.d/argo-vmess",
            "etc/init.d/argo-vless",
            "etc/systemd/system/abox-acme-renew.timer",
            "etc/systemd/system/abox-acme-renew.service",
            "etc/cron.d/abox",
        ] {
            if is_regular_nofollow(&root.join(rel)) && !ancestor_unsafe(root, rel) {
                let ours = crate::safe_open::read_capped_string_nofollow(
                    root.join(rel),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map(|t| {
                    t.contains("# Managed by A-Box")
                        || t.contains("# A-Box ")
                        || t.contains("Daily A-Box ACME renewal check")
                        || t.contains("A-Box ACME certificate renewal check")
                })
                .unwrap_or(false);
                lines.push(if ours {
                    format!("full: would remove {rel} (A-Box marker)")
                } else {
                    format!("full: KEPT {rel} (no A-Box marker, foreign file)")
                });
            }
        }
        {
            let rel = "etc/crontabs/root";
            if is_regular_nofollow(&root.join(rel))
                && crate::safe_open::read_capped_string_nofollow(
                    root.join(rel),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .map(|t| t.contains(TRIAL_TIMER_MARKER))
                .unwrap_or(false)
            {
                lines.push(
                    "full: would strip A-Box trial lines from etc/crontabs/root (mode preserved)"
                        .into(),
                );
            }
        }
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
            if !ancestor_unsafe(root, crate::apply::BACKUP_HOME_REL)
                && fs::symlink_metadata(&home)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false)
            {
                if let Ok(rd) = fs::read_dir(&home) {
                    let n = rd.flatten().count();
                    if n > 0 {
                        lines.push(format!(
                            "full: would keep {n} backup(s) in /{} (never deleted by uninstall)",
                            crate::apply::BACKUP_HOME_REL
                        ));
                    }
                }
            }
            let periodic = root.join("etc/periodic/daily/abox-acme-renew");
            if !ancestor_unsafe(root, "etc/periodic/daily/abox-acme-renew")
                && is_regular_nofollow(&periodic)
            {
                lines.push(
                    "full: would remove etc/periodic/daily/abox-acme-renew if it carries the A-Box marker (foreign file kept)"
                        .into(),
                );
            }
        }
        if !opts.keep_state {
            match default_backup_entries(root) {
                Ok(Some(entries)) if !entries.is_empty() => lines.push(format!(
                    "full: would migrate {} backup(s) from etc/ddr/backups to root/A-Box-backups: {}",
                    entries.len(),
                    entries
                        .iter()
                        .map(|e| e.to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
                Err(e) => lines.push(format!(
                    "full: etc/ddr/backups cannot be enumerated ({e}); would keep it (backups NOT deleted)"
                )),
                _ if fs::symlink_metadata(root.join("etc/ddr/backups")).is_ok() => lines.push(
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
    #[test]
    fn v207_dotdot_never_escapes_root() {
        let dir = std::env::temp_dir().join(format!("abox-v207-uninst-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("root/sub")).unwrap();
        fs::write(dir.join("victim.txt"), "keep\n").unwrap();
        let root = dir.join("root");
        // ancestor predicate: `..` anywhere is unsafe, even behind
        // a missing component (the NotFound early-return trap).
        assert!(ancestor_unsafe(&root, "missing/../etc/cron.d/x"));
        assert!(ancestor_unsafe(&root, "../victim.txt"));
        assert!(!ancestor_unsafe(&root, "sub/file"));
        // fd walk + tree delete refuse dot components outright.
        assert!(open_rel_dir(&root, "..").is_err());
        assert!(open_rel_dir(&root, "sub/../..").is_err());
        assert!(remove_tree_rel(&root, "..").is_err());
        assert!(remove_tree_rel(&root, "../victim.txt").is_err());
        assert!(rmdir_rel(&root, "..").is_err());
        assert!(dir.join("victim.txt").exists());
        // plan "all" mirrors "full" state/backup lines.
        let opts = UninstallOpts {
            force: false,
            force_family: false,
            keep_state: false,
            preserve: Vec::new(),
        };
        let plan = uninstall_plan(&root, "all", Init::Systemd, &opts).unwrap();
        assert!(
            plan.iter().any(|l| l.contains("would remove etc/ddr")),
            "{plan:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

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
            // M15: trial timer carries its marker, like production.
            let body = if rel == "etc/cron.d/abox-ssh-trial" {
                "# Managed by A-Box (trial rollback timer)\n* * * * * root /usr/local/bin/abox-rs guard trial-check --root / --live\n"
            } else {
                "x\n"
            };
            fs::write(dir.join(rel), body).unwrap();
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

    #[test]
    fn m15_wgcf_trial_and_foreign_timer() {
        let opts = UninstallOpts {
            force: false,
            force_family: false,
            keep_state: true,
            preserve: Vec::new(),
        };
        // Active trial: refuse, nothing deleted.
        let dir = n31_root("m15trial");
        fs::create_dir_all(dir.join("etc/ddr/optbatch")).unwrap();
        fs::create_dir_all(dir.join("etc/ssh/sshd_config.d")).unwrap();
        fs::write(dir.join("etc/ddr/optbatch/trial.json"), "{}\n").unwrap();
        fs::write(
            dir.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf"),
            "PasswordAuthentication no\n",
        )
        .unwrap();
        let mut exec = RecordExecutor::new();
        assert!(uninstall_full(&dir, Init::Systemd, &opts, &mut exec).is_err());
        assert!(dir.join("etc/ddr/optbatch/trial.json").exists());
        let plan = uninstall_plan(&dir, "full", Init::Systemd, &opts).unwrap();
        assert!(
            plan.iter().any(|l| l.contains("REFUSED active SSH trial")),
            "{plan:?}"
        );
        let _ = fs::remove_dir_all(&dir);

        // Owned wgcf removed; foreign timer kept; crontabs mode kept.
        let dir = n31_root("m15wgcf");
        for d in ["usr/local/bin", "etc/ddr", "etc/cron.d", "etc/crontabs"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        fs::write(dir.join("usr/local/bin/wgcf"), b"BIN").unwrap();
        let sha = tx::sha256_hex(b"BIN");
        fs::write(
            dir.join("etc/ddr/.abox-wgcf-owned"),
            format!("2.2.22 {sha}\n"),
        )
        .unwrap();
        fs::write(dir.join("etc/ddr/.abox-wgcf-version"), "2.2.22\n").unwrap();
        fs::write(dir.join("etc/cron.d/abox-ssh-trial"), "foreign\n").unwrap();
        fs::write(
            dir.join("etc/crontabs/root"),
            "# Managed by A-Box (trial rollback timer)\n* * * * * abox-rs guard trial-check\n0 3 * * * foreign\n",
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                dir.join("etc/crontabs/root"),
                fs::Permissions::from_mode(0o640),
            )
            .unwrap();
        }
        let mut exec = RecordExecutor::new();
        let rep = uninstall_full(&dir, Init::Systemd, &opts, &mut exec).unwrap();
        assert!(!dir.join("usr/local/bin/wgcf").exists(), "{rep:?}");
        assert!(
            dir.join("etc/cron.d/abox-ssh-trial").exists(),
            "foreign timer kept"
        );
        let crontabs = fs::read_to_string(dir.join("etc/crontabs/root")).unwrap();
        assert!(
            crontabs.contains("foreign") && !crontabs.contains("trial-check"),
            "{crontabs}"
        );
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(dir.join("etc/crontabs/root"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o640
            );
        }
        // Drifted wgcf (sha mismatch) is kept.
        fs::write(dir.join("usr/local/bin/wgcf"), b"OTHER").unwrap();
        fs::write(
            dir.join("etc/ddr/.abox-wgcf-owned"),
            format!("2.2.22 {sha}\n"),
        )
        .unwrap();
        fs::write(dir.join("etc/ddr/.abox-wgcf-version"), "2.2.22\n").unwrap();
        let mut exec = RecordExecutor::new();
        uninstall_full(&dir, Init::Systemd, &opts, &mut exec).unwrap();
        assert!(dir.join("usr/local/bin/wgcf").exists(), "drifted wgcf kept");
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
        // v207: family failures surface as Err (report in message),
        // never as a complete-uninstall Ok.
        let rep = uninstall_full(&dir, Init::Systemd, &opts, &mut exec).unwrap_err();
        assert!(rep.to_string().contains("uninstall incomplete"), "{rep}");
        assert_eq!(
            crate::safe_open::read_capped_string(
                outside.join(".env"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "secret\n",
            "remove_dir_all followed symlinked etc/ddr: {rep:?}"
        );
        assert!(!rep.to_string().contains("removed 1 path"), "{rep}");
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

#[cfg(test)]
mod ds113_tests {
    use super::*;
    use crate::apply::RecordExecutor;
    use std::os::unix::fs::PermissionsExt;

    fn root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "abox-ds113-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        dir
    }
    fn manifest(dir: &Path, rows: &str) {
        let m = dir.join("etc/ddr/.managed-core-files.tsv");
        fs::write(&m, rows).unwrap();
        fs::set_permissions(&m, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn opts() -> UninstallOpts {
        UninstallOpts {
            force: false,
            force_family: false,
            keep_state: true,
            preserve: Vec::new(),
        }
    }

    #[test]
    fn ds113_prune_argo_marker_registry_suffix_and_disable() {
        let dir = root("prune");
        fs::create_dir_all(dir.join("etc/sing-box")).unwrap();
        fs::create_dir_all(dir.join("etc/systemd/system")).unwrap();
        fs::create_dir_all(dir.join("etc/ddr/users.d")).unwrap();
        fs::write(dir.join("etc/sing-box/config.json"), "{}\n").unwrap();
        fs::write(
            dir.join("etc/systemd/system/argo.service"),
            "[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/systemd/system/argo-vless.service"),
            "# Managed by A-Box\n[Service]\n",
        )
        .unwrap();
        fs::write(dir.join("etc/ddr/users.d/sing-box__a.json"), "{}\n").unwrap();
        fs::write(dir.join("etc/ddr/users.d/sing-box__notes.txt"), "mine\n").unwrap();
        manifest(
            &dir,
            &format!(
                "F\tsing-box\t/etc/sing-box/config.json\t{}\n",
                tx::sha256_hex(b"{}\n")
            ),
        );
        let mut exec = RecordExecutor::new();
        let notes = prune_families_except(&dir, &["xray"], &[], Init::Systemd, &mut exec).unwrap();
        assert!(
            dir.join("etc/systemd/system/argo.service").exists(),
            "foreign argo unit deleted: {notes:?}"
        );
        assert!(
            !dir.join("etc/systemd/system/argo-vless.service").exists(),
            "marked unit kept: {notes:?}"
        );
        assert!(!dir.join("etc/ddr/users.d/sing-box__a.json").exists());
        assert!(
            dir.join("etc/ddr/users.d/sing-box__notes.txt").exists(),
            "non-registry file deleted"
        );
        let log = crate::apply::Executor::log(&exec).join("\n");
        assert!(
            log.contains("disable") && log.contains("argo-vless"),
            "no disable: {log}"
        );
        assert!(
            log.contains("daemon-reload"),
            "no reload after unit removal: {log}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds113_force_family_empty_and_all_preserved_dir_no_service_action() {
        let dir = root("empty");
        let mut o = opts();
        o.force_family = true;
        let mut exec = RecordExecutor::new();
        let rep = uninstall_family(&dir, "xray", Init::Systemd, &o, &mut exec).unwrap();
        assert!(
            crate::apply::Executor::log(&exec).is_empty(),
            "empty adoption stopped service: {rep:?}"
        );
        // All-preserved: dir row holding preserved cert must skip prune.
        fs::create_dir_all(dir.join("etc/hysteria")).unwrap();
        fs::write(dir.join("etc/hysteria/server.crt"), "CRT\n").unwrap();
        manifest(
            &dir,
            &format!(
                "D\thysteria\t/etc/hysteria\t-\nF\thysteria\t/etc/hysteria/server.crt\t{}\n",
                tx::sha256_hex(b"CRT\n")
            ),
        );
        let mut exec = RecordExecutor::new();
        let notes = prune_families_except(
            &dir,
            &["sing-box"],
            &["/etc/hysteria/server.crt"],
            Init::Systemd,
            &mut exec,
        )
        .unwrap();
        assert!(
            crate::apply::Executor::log(&exec).is_empty(),
            "all-preserved prune stopped service: {notes:?}"
        );
        assert!(dir.join("etc/hysteria/server.crt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds113_symlink_marker_and_keys_dir_not_followed() {
        let dir = root("links");
        fs::create_dir_all(dir.join("usr/local/bin")).unwrap();
        fs::write(dir.join("usr/local/bin/cloudflared"), "BIN\n").unwrap();
        fs::write(dir.join("victim"), "x\n").unwrap();
        std::os::unix::fs::symlink(
            dir.join("victim"),
            dir.join("etc/ddr/.abox-cloudflared-owned"),
        )
        .unwrap();
        fs::create_dir_all(dir.join("outside-keys")).unwrap();
        fs::write(dir.join("outside-keys/a.key"), "k\n").unwrap();
        fs::create_dir_all(dir.join("root")).unwrap();
        std::os::unix::fs::symlink(dir.join("outside-keys"), dir.join("root/A-Box-backup-keys"))
            .unwrap();
        let mut exec = RecordExecutor::new();
        let rep = uninstall_full(&dir, Init::Systemd, &opts(), &mut exec).unwrap();
        assert!(
            dir.join("usr/local/bin/cloudflared").exists(),
            "symlink marker authorized delete: {rep:?}"
        );
        assert!(
            !rep.notes.iter().any(|n| n.contains("recovery key")),
            "symlinked keys dir enumerated: {rep:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds113_plan_mirrors_preserve_runtime_and_dirs() {
        let dir = root("plan");
        fs::create_dir_all(dir.join("usr/local/etc/xray")).unwrap();
        fs::create_dir_all(dir.join("etc/cron.d")).unwrap();
        fs::write(dir.join("usr/local/etc/xray/config.json"), "{}\n").unwrap();
        fs::write(dir.join("victim"), "x\n").unwrap();
        std::os::unix::fs::symlink(dir.join("victim"), dir.join("etc/cron.d/abox-ssh-trial"))
            .unwrap();
        manifest(
            &dir,
            &format!(
                "D\txray\t/usr/local/etc/xray\t-\nF\txray\t/usr/local/etc/xray/config.json\t{}\n",
                tx::sha256_hex(b"{}\n")
            ),
        );
        let mut o = opts();
        o.preserve = vec!["/usr/local/etc/xray/config.json".into()];
        let plan = uninstall_plan(&dir, "full", Init::Systemd, &o)
            .unwrap()
            .join("\n");
        assert!(
            plan.contains("kept preserved /usr/local/etc/xray/config.json"),
            "{plan}"
        );
        assert!(
            !plan.contains("would remove /usr/local/etc/xray/config.json"),
            "{plan}"
        );
        assert!(
            !plan.contains("full: would remove etc/cron.d/abox-ssh-trial"),
            "{plan}"
        );
        assert!(plan.contains("/usr/local/etc/xray"), "{plan}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds113_hy2_preserve_unrelated_still_prunes_registry() {
        let dir = root("hy2");
        fs::create_dir_all(dir.join("etc/hysteria")).unwrap();
        fs::create_dir_all(dir.join("etc/ddr/users.d")).unwrap();
        fs::write(dir.join("etc/hysteria/config.yaml"), "listen: :443\n").unwrap();
        fs::write(dir.join("etc/ddr/users.d/hy2__a.json"), "{}\n").unwrap();
        manifest(
            &dir,
            &format!(
                "F\thysteria\t/etc/hysteria/config.yaml\t{}\n",
                tx::sha256_hex(b"listen: :443\n")
            ),
        );
        let mut exec = RecordExecutor::new();
        prune_families_except(
            &dir,
            &["sing-box"],
            &["/etc/other"],
            Init::Systemd,
            &mut exec,
        )
        .unwrap();
        assert!(
            !dir.join("etc/ddr/users.d/hy2__a.json").exists(),
            "unrelated preserve kept hy2 registry"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds113_nonutf8_backup_migrated_and_except_backups_deep_tree() {
        use std::os::unix::ffi::OsStrExt;
        let dir = root("backup");
        fs::create_dir_all(dir.join("etc/ddr/backups")).unwrap();
        let name = std::ffi::OsStr::from_bytes(b"bad\xff.tar");
        fs::write(dir.join("etc/ddr/backups").join(name), "B\n").unwrap();
        fs::write(dir.join("etc/ddr/.env"), "x\n").unwrap();
        let mut o = opts();
        o.keep_state = false;
        let mut exec = RecordExecutor::new();
        let rep = uninstall_full(&dir, Init::Systemd, &o, &mut exec).unwrap();
        assert!(
            dir.join("root/A-Box-backups").join(name).exists(),
            "non-UTF8 backup lost: {rep:?}"
        );
        assert!(!dir.join("etc/ddr").exists(), "{rep:?}");
        let _ = fs::remove_dir_all(&dir);

        // backups is a regular file -> except-backups branch; deep
        // tree beyond PATH_MAX must still be removed (fd-based).
        let dir = root("deep");
        fs::write(dir.join("etc/ddr/backups"), "not a dir\n").unwrap();
        let mut deep = dir.join("etc/ddr/deep");
        for _ in 0..60 {
            deep = deep.join("d".repeat(60));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("f"), "x\n").unwrap();
        let mut o = opts();
        o.keep_state = false;
        let mut exec = RecordExecutor::new();
        let rep = uninstall_full(&dir, Init::Systemd, &o, &mut exec).unwrap();
        assert!(dir.join("etc/ddr/backups").exists(), "{rep:?}");
        assert!(
            !dir.join("etc/ddr/deep").exists(),
            "deep tree left: {rep:?}"
        );
        assert!(
            rep.removed.iter().any(|p| p == "/etc/ddr (except backups)"),
            "{rep:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod sweep_v210_b_uninstall {
    use super::*;
    #[test]
    fn marker_must_be_first_lines() {
        assert!(managed_marker("# Managed by A-Box\n[Unit]\n"));
        assert!(managed_marker("#!/bin/sh\n# Managed by A-Box\nexec x\n"));
        assert!(!managed_marker("[Unit]\n# Managed by A-Box\n"));
        assert!(!managed_marker("# see # Managed by A-Box docs\n"));
    }
}
