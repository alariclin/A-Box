//! Read-only safe file opening under a state root.
//!
//! Preferred: `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_XDEV` (kernel >= 5.6). Fallback on ENOSYS/EPERM (old kernels
//! 4.18/4.19 in the support matrix, or seccomp): walk component by
//! component with `openat(O_NOFOLLOW|O_RDONLY)` and verify `st_dev` never
//! changes (cross-mount rejection) via `fstat`.
//!
//! Every open is O_RDONLY. This module has no write path at all.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::{Component, Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMethod {
    Openat2,
    Fallback,
}

impl OpenMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            OpenMethod::Openat2 => "openat2",
            OpenMethod::Fallback => "openat-nofollow-fallback",
        }
    }
}

const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn cstring(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
}

/// Strip trailing `/` and `/.` segments so a final symlink is
/// really the final component: `open("link/", O_NOFOLLOW)` and
/// `open("link/.", O_NOFOLLOW)` follow the link on Linux (the
/// slash/dot makes it an intermediate component), silently
/// defeating every nofollow guarantee below (DeepSeek shard-105).
/// `real/` still opens `real`; `/` stays `/`. A final `..` is
/// refused outright: `link/..` resolves through the link.
fn normalize_final(path: &Path) -> io::Result<std::path::PathBuf> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    let mut end = bytes.len();
    loop {
        while end > 1 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        if end >= 2 && &bytes[end - 2..end] == b"/." {
            end -= 2;
            continue;
        }
        break;
    }
    // L1 edge: "/." (or "/./") strips down to end == 0; that is
    // the root directory, not an empty path (the empty path
    // failed with a misleading ENOENT). Fail-closed either way,
    // but "/" is the honest normalization.
    if end == 0 {
        return Ok(std::path::PathBuf::from("/"));
    }
    let trimmed = &bytes[..end];
    if trimmed == b".." || trimmed.ends_with(b"/..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing final .. component",
        ));
    }
    Ok(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
        trimmed,
    )))
}

/// Open the root directory itself read-only, refusing a symlink root.
pub fn open_root(root: &Path) -> io::Result<File> {
    let root = normalize_final(root)?;
    let c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in root"))?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn fstat(fd: i32) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Validate a relative path: no absolute, no `..`, no empty components.
pub fn check_rel(rel: &str) -> io::Result<Vec<String>> {
    if rel.is_empty() || rel.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a relative state path: {rel}"),
        ));
    }
    let mut parts = Vec::new();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(s) => parts.push(
                s.to_str()
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("non-UTF8 component in state path: {rel}"),
                        )
                    })?
                    .to_string(),
            ),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsafe component in state path: {rel}"),
                ))
            }
        }
    }
    if parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty state path",
        ));
    }
    Ok(parts)
}

fn openat2(root_fd: i32, rel: &str) -> io::Result<File> {
    let c = cstring(rel)?;
    let how = OpenHow {
        // O_NONBLOCK: a planted FIFO/device must not hang the open;
        // regular-file check happens on the handle afterwards.
        flags: (libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd,
            c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

/// Mount ID of an open fd via /proc/self/fdinfo (present since
/// kernel 3.17, inside the 4.18+ support matrix). `st_dev` alone
/// cannot see a same-filesystem bind mount; mount ID can, which
/// is what openat2's RESOLVE_NO_XDEV refuses (DeepSeek shard-105).
fn mount_id(fd: i32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Component-wise fallback. `parts` must be check_rel output;
/// validated again here so a direct caller cannot escape the
/// root with an absolute/`..`/multi-component part (openat
/// ignores the dirfd for absolute paths).
pub fn open_fallback(root: &File, parts: &[String]) -> io::Result<File> {
    use std::os::unix::io::AsRawFd;
    if parts.is_empty()
        || parts
            .iter()
            .any(|p| p.is_empty() || p == "." || p == ".." || p.contains('/'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe component in fallback path",
        ));
    }
    let root_dev = fstat(root.as_raw_fd())?.st_dev;
    // Fail closed when the mount boundary cannot be proven:
    // silently degrading to st_dev reopens the bind-mount escape.
    let root_mnt = mount_id(root.as_raw_fd()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "cannot determine root mount id; refusing fallback open",
        )
    })?;
    // F_DUPFD_CLOEXEC, not dup: plain dup leaks the root fd into
    // exec'd children (same defect as N-31 in list_under).
    let mut cur_fd = unsafe { libc::fcntl(root.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if cur_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let c = match cstring(part) {
            Ok(c) => c,
            Err(e) => {
                unsafe { libc::close(cur_fd) };
                return Err(e);
            }
        };
        let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        if !last {
            flags |= libc::O_DIRECTORY;
        }
        let fd = unsafe { libc::openat(cur_fd, c.as_ptr(), flags) };
        unsafe { libc::close(cur_fd) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        match fstat(fd) {
            Ok(st) if st.st_dev == root_dev && mount_id(fd) == Some(root_mnt) => {}
            Ok(_) => {
                unsafe { libc::close(fd) };
                return Err(io::Error::from_raw_os_error(libc::EXDEV));
            }
            Err(e) => {
                unsafe { libc::close(fd) };
                return Err(e);
            }
        }
        cur_fd = fd;
    }
    Ok(unsafe { File::from_raw_fd(cur_fd) })
}

/// Open `rel` under `root` read-only. Returns the file and the method used.
/// `force_fallback` exists so tests (and old-kernel simulation) can prove
/// the degraded path rejects the same attacks.
pub fn open_under(root: &File, rel: &str, force_fallback: bool) -> io::Result<(File, OpenMethod)> {
    use std::os::unix::io::AsRawFd;
    let parts = check_rel(rel)?;
    if !force_fallback {
        match openat2(root.as_raw_fd(), rel) {
            Ok(f) => return Ok((f, OpenMethod::Openat2)),
            Err(e) => {
                let raw = e.raw_os_error().unwrap_or(0);
                // ENOSYS: kernel < 5.6. EPERM/EINVAL: seccomp or a kernel
                // that rejects the resolve flags. Anything else (ELOOP,
                // EXDEV, ENOENT, EACCES...) is a real verdict: keep it.
                if raw != libc::ENOSYS && raw != libc::EPERM && raw != libc::EINVAL {
                    return Err(e);
                }
            }
        }
    }
    Ok((open_fallback(root, &parts)?, OpenMethod::Fallback))
}

/// Read a whole file under root with a size cap. Read-only.
pub fn read_under(
    root: &File,
    rel: &str,
    max_bytes: u64,
    force_fallback: bool,
) -> io::Result<(Vec<u8>, OpenMethod, libc::stat)> {
    use std::os::unix::io::AsRawFd;
    let (mut f, method) = open_under(root, rel, force_fallback)?;
    let st = fstat(f.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a regular file: {rel}"),
        ));
    }
    if st.st_size < 0 || st.st_size as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file too large: {rel} ({} > {max_bytes})", st.st_size),
        ));
    }
    let mut buf = Vec::with_capacity(st.st_size as usize);
    // Cap the read itself, not just the fstat size: a file growing
    // between fstat and read (or reporting size 0 like procfs)
    // must not break through max_bytes. take(max+1) bounds memory
    // and the extra byte proves overflow.
    (&mut f)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file too large: {rel} (grew past {max_bytes} while reading)"),
        ));
    }
    Ok((buf, method, st))
}

/// List one directory under root (names only, sorted). Read-only.
/// Directory entries that are symlinks are reported, never followed here;
/// opening them later goes through open_under and is rejected there.
pub fn list_under(root: &File, rel: &str, force_fallback: bool) -> io::Result<Vec<String>> {
    use std::os::unix::io::AsRawFd;
    let (dir, _) = if rel == "." {
        // N-31: CLOEXEC dup (plain dup leaks into exec'd children).
        let fd = unsafe { libc::fcntl(root.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        (unsafe { File::from_raw_fd(fd) }, OpenMethod::Fallback)
    } else {
        open_under(root, rel, force_fallback)?
    };
    let st = fstat(dir.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a directory: {rel}"),
        ));
    }
    let fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // dup shares the file offset: rewind so a second listing of
    // the same handle starts from the beginning.
    unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    let dirp = unsafe { libc::fdopendir(fd) };
    if dirp.is_null() {
        unsafe { libc::close(fd) };
        return Err(io::Error::last_os_error());
    }
    let mut names = Vec::new();
    loop {
        // Distinguish EOF from a readdir error: a partial listing
        // returned as success would hide entries from callers.
        unsafe { *libc::__errno_location() = 0 };
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(0) {
                unsafe { libc::closedir(dirp) };
                return Err(e);
            }
            break;
        }
        let raw = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
        // Lossy conversion would invent a name that opens a
        // different (or no) file; refuse non-UTF8 entries loudly.
        let name = match std::str::from_utf8(raw) {
            Ok(n) => n.to_string(),
            Err(_) => {
                unsafe { libc::closedir(dirp) };
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-UTF8 directory entry",
                ));
            }
        };
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    unsafe { libc::closedir(dirp) };
    names.sort();
    Ok(names)
}

// ---------------------------------------------------------- capped reads
/// Config/state files: generous vs every legitimate config (xray/
/// sing-box JSON, .env, routing state, subscriptions are all far
/// below this) while bounding a planted/foreign multi-GB file.
pub const CAP_CONFIG_BYTES: u64 = 16 << 20;
/// Binaries, archives, geo .dat, backup payloads, downloads.
pub const CAP_LARGE_BYTES: u64 = 256 << 20;

fn read_handle_capped(mut f: File, path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a regular file: {}", path.display()),
        ));
    }
    if md.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file too large: {} ({} > {max})", path.display(), md.len()),
        ));
    }
    let mut buf = Vec::with_capacity(md.len().min(max) as usize);
    // take(max+1): growth between metadata and read cannot break cap.
    (&mut f).take(max.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file too large: {} (grew past {max} while reading)",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// `fs::read` with a hard cap. Follows a final symlink (system files
/// like /etc/resolv.conf legitimately are symlinks); use
/// `read_capped_nofollow` for state/config under a managed root.
pub fn read_capped(path: impl AsRef<Path>, max: u64) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = path.as_ref();
    // O_NONBLOCK so a FIFO/device cannot hang the open before the
    // regular-file check on the handle rejects it.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    read_handle_capped(f, path, max)
}

/// Capped read refusing a final symlink (O_NOFOLLOW handle: check
/// and read hit the same inode, no swap race).
pub fn read_capped_nofollow(path: impl AsRef<Path>, max: u64) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    // v207: trailing `/` or `/.` makes Linux follow the final
    // symlink despite O_NOFOLLOW; normalize first (as chown does).
    let path = normalize_final(path.as_ref())?;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)?;
    read_handle_capped(f, &path, max)
}

/// `fs::read_to_string` with a hard cap (same UTF-8 error kind).
pub fn read_capped_string(path: impl AsRef<Path>, max: u64) -> io::Result<String> {
    String::from_utf8(read_capped(path, max)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// `read_capped_string` refusing a final symlink (same-handle
/// check+read, no swap race).
pub fn read_capped_string_nofollow(path: impl AsRef<Path>, max: u64) -> io::Result<String> {
    String::from_utf8(read_capped_nofollow(path, max)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

// ---------------------------------------------------------- chown nofollow
/// chown (+ optional exact mode) via an O_NOFOLLOW handle: a final
/// symlink is refused (ELOOP) instead of chowning its target, and
/// fchown/fchmod act on the opened inode, so a path swap between
/// check and chown cannot redirect ownership/mode to a victim file.
/// Works for files and directories.
pub fn chown_nofollow(path: &Path, uid: u32, gid: u32, mode: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    // `link/` would follow the symlink despite O_NOFOLLOW.
    let path = normalize_final(path)?;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)?;
    let md = f.metadata()?;
    if !md.is_file() && !md.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "chown target is not a regular file or directory",
        ));
    }
    if unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if let Some(mode) = mode {
        if unsafe { libc::fchmod(f.as_raw_fd(), (mode & 0o777) as libc::mode_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// ------------------------------------------------- safe directory ensure
/// H-15: the one way state/backup/key directories are created.
/// `create_dir_all` followed ancestor symlinks and left the mode
/// to the umask (0755 under the usual 022, 0700 under 077 -- the
/// latter locks abox-* service users out of traverse-needed
/// dirs). This walk opens each component below `base` with
/// O_NOFOLLOW (a planted symlink ancestor or leaf refuses),
/// creates missing components, and fchmods the leaf to the exact
/// `mode` regardless of umask. Ancestors above the leaf are
/// created 0755 exact when missing and left untouched when they
/// exist (their own classification is the caller's chain: ensure
/// `etc/ddr` before `etc/ddr/users.d`). `base` itself may sit
/// under a symlinked /tmp in a sandbox; components below it may
/// not be links. With `chmod_existing=false` a pre-existing leaf
/// keeps its mode (operator-specified destination dirs); a leaf
/// we create always lands exact. In production (base == "/",
/// euid 0) with `chown_root`, the leaf is pinned 0:0 so a
/// pre-planted non-root-owned dir cannot keep access to its
/// contents; sandbox roots never chown.
pub struct EnsureDir {
    pub mode: u32,
    pub chmod_existing: bool,
    pub chown_root: bool,
}

impl EnsureDir {
    /// Root-only state/backup/key dir: exact 0700, existing
    /// tightened too, root-owned in production.
    pub fn private() -> Self {
        EnsureDir {
            mode: 0o700,
            chmod_existing: true,
            chown_root: true,
        }
    }
    /// Exact mode, existing tightened, ownership left alone
    /// (ACME storage chowned to its abox-* reader by the caller;
    /// traverse dirs like etc/ddr and cn-block).
    pub fn exact(mode: u32) -> Self {
        EnsureDir {
            mode,
            chmod_existing: true,
            chown_root: false,
        }
    }
}

/// etc/ddr itself: root state with 0600 secret files, but the
/// abox-* cores must traverse it to etc/ddr/cn-block rule files
/// (sing-box/shadowsocks/hysteria read them as non-root), so it
/// is traverse-only 0711, never 0700 and never listable.
pub const STATE_DIR_MODE: u32 = 0o711;

/// H-15 directory classification: the exact mode a managed
/// directory must carry, or None when the dir is not ours to
/// chmod (core config dirs etc/sing-box, etc/hysteria,
/// etc/shadowsocks, usr/local/etc/xray keep abox-* traverse --
/// etc/hysteria is normalized root:group 0750 in production --
/// and system dirs like etc/systemd/system, var/log, opt/wallos
/// keep their platform modes; creation there is 0755 exact via
/// tx::open_parent_dir so a 077 umask cannot lock services out).
pub fn managed_dir_mode(rel: &str) -> Option<u32> {
    let rel = rel.trim_matches('/');
    match rel {
        "etc/ddr" => Some(STATE_DIR_MODE),
        // Public geo rule files read by abox-* cores: listable +
        // traversable, exact so umask cannot lock the cores out.
        "etc/ddr/cn-block" => Some(0o755),
        "root" | "root/A-Box-backups" | "root/A-Box-backup-keys" => Some(0o700),
        // ACME storage holds issued private keys; owner is the
        // reading abox-* account (caller chowns), mode is 0700.
        "etc/hysteria/acme" | "etc/sing-box/acme" => Some(0o700),
        _ => {
            // Private etc/ddr subdirs: registries, subscription
            // links, WARP/xhttp-cdn keys, standalone links,
            // optbatch secrets, core history binaries, firewall
            // rules, tx journals, legacy backups, stage/download
            // dirs. Root processes only; no abox-* reader.
            const PRIVATE: &[&str] = &[
                "etc/ddr/users.d",
                "etc/ddr/export",
                "etc/ddr/subscribe",
                "etc/ddr/warp",
                "etc/ddr/xhttp-cdn",
                "etc/ddr/standalone-links.d",
                "etc/ddr/optbatch",
                "etc/ddr/core-history",
                "etc/ddr/fw",
                "etc/ddr/tools",
                "etc/ddr/.tx",
                "etc/ddr/backups",
                "etc/ddr/.core-download",
            ];
            if PRIVATE
                .iter()
                .any(|p| rel == *p || rel.starts_with(&format!("{p}/")))
            {
                Some(0o700)
            } else {
                None
            }
        }
    }
}

pub fn ensure_dir_mode(base: &Path, rel: &str, opts: &EnsureDir) -> io::Result<std::path::PathBuf> {
    use std::os::unix::io::AsRawFd;
    let parts = check_rel(rel)?;
    // Open base following a symlink AT base (sandbox root may be
    // one); every component below it is O_NOFOLLOW.
    let base_c = CString::new(base.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in base"))?;
    let fd = unsafe {
        libc::open(
            base_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut dir = unsafe { File::from_raw_fd(fd) };
    let last = parts.len() - 1;
    for (i, part) in parts.iter().enumerate() {
        let c = cstring(part)?;
        let open_at = |dir: &File| -> io::Result<File> {
            let fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(unsafe { File::from_raw_fd(fd) })
            }
        };
        let (next, created) = match open_at(&dir) {
            Ok(f) => (f, false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let want = if i == last { opts.mode } else { 0o755 };
                let rc = unsafe {
                    libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), (want & 0o777) as libc::mode_t)
                };
                if rc != 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                    // Raced creation: re-open nofollow; a symlink
                    // planted in the race refuses here.
                    (open_at(&dir)?, false)
                } else {
                    (open_at(&dir)?, true)
                }
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "refusing symlinked/non-directory component {part} under {}: {e}",
                        base.display()
                    ),
                ))
            }
        };
        if created {
            // Persist the new directory entry itself, not just
            // its mode: without a parent fsync a power loss can
            // drop the dir while later fsynced files survive.
            dir.sync_all()?;
        }
        if i == last {
            if (created || opts.chmod_existing)
                && unsafe { libc::fchmod(next.as_raw_fd(), (opts.mode & 0o777) as libc::mode_t) }
                    != 0
            {
                return Err(io::Error::last_os_error());
            }
            if opts.chown_root
                && base == Path::new("/")
                && unsafe { libc::geteuid() } == 0
                && unsafe { libc::fchown(next.as_raw_fd(), 0, 0) } != 0
            {
                return Err(io::Error::last_os_error());
            }
        } else if created && unsafe { libc::fchmod(next.as_raw_fd(), 0o755 as libc::mode_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        dir = next;
    }
    Ok(base.join(rel))
}

/// Convenience: root-only 0700 dir under `base`.
pub fn ensure_private_dir(base: &Path, rel: &str) -> io::Result<std::path::PathBuf> {
    ensure_dir_mode(base, rel, &EnsureDir::private())
}

/// Convenience: etc/ddr state dir (0711 traverse-only, root-owned
/// in production) under `root`.
pub fn ensure_state_dir(root: &Path) -> io::Result<std::path::PathBuf> {
    ensure_dir_mode(
        root,
        "etc/ddr",
        &EnsureDir {
            mode: STATE_DIR_MODE,
            chmod_existing: true,
            chown_root: true,
        },
    )
}

/// Ensure every managed ancestor dir of a root-relative file
/// path carries its classified mode (H-15), shallow first so
/// etc/ddr lands 0711 before etc/ddr/users.d lands 0700.
/// Unmanaged ancestors (core config dirs, system dirs) are left
/// to creation-time 0755 in tx::open_parent_dir.
pub fn ensure_managed_ancestors(root: &Path, rel: &str) -> io::Result<()> {
    // Normalize through check_rel: a raw split('/') keeps empty
    // segments from `//`, so managed_dir_mode("etc/ddr//users.d")
    // missed and the private dir mode was never enforced.
    let parts = check_rel(rel.trim_matches('/'))?;
    for i in 1..parts.len() {
        let dir_rel = parts[..i].join("/");
        if let Some(mode) = managed_dir_mode(&dir_rel) {
            // ACME dirs keep their abox-* owner; everything else
            // managed is root-owned in production.
            let chown_root = !dir_rel.ends_with("/acme");
            ensure_dir_mode(
                root,
                &dir_rel,
                &EnsureDir {
                    mode,
                    chmod_existing: true,
                    chown_root,
                },
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------- PATH hardening
/// Only root-owned system dirs may resolve a bare program name.
/// Caller PATH (cron/systemd/user shell, possibly containing
/// writable or relative entries) is never consulted: a planted
/// `curl`/`systemctl` earlier in PATH must not run as root.
pub const TRUSTED_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const TRUSTED_DIRS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// Resolve a bare name in trusted dirs only. Names with `/` are not
/// resolved here (callers validate absolute paths themselves).
fn trusted_executable(path: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // Root-owned and not group/world-writable: a binary a non-root
    // user can replace in a "trusted" dir is not trusted.
    let file_ok = std::fs::metadata(path)
        .map(|m| {
            m.is_file()
                && m.uid() == 0
                && m.permissions().mode() & 0o111 != 0
                && m.permissions().mode() & 0o022 == 0
        })
        .unwrap_or(false);
    if !file_ok {
        return false;
    }
    // sweep-v210 A6: a final symlink's TARGET ancestors were
    // never checked -- /usr/bin/curl -> /tmp/evil/curl with a
    // root-owned binary in an attacker-owned dir passed, and
    // the dir owner could swap it before spawn. Canonicalize
    // and hold every target ancestor to the same rule below
    // by checking the canonical path's chain as well.
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        let Ok(canon) = std::fs::canonicalize(path) else {
            return false;
        };
        let mut dir = canon.parent();
        while let Some(d) = dir {
            let ok = std::fs::symlink_metadata(d)
                .map(|m| {
                    m.file_type().is_dir()
                        && !m.file_type().is_symlink()
                        && m.uid() == 0
                        && !untrusted_writable(m.permissions().mode(), m.gid())
                })
                .unwrap_or(false);
            if !ok {
                return false;
            }
            dir = d.parent();
        }
    }
    // v207: every ancestor must be root-owned and not writable by
    // group(other than root)/other, else the binary can be swapped
    // between resolution and spawn. A symlink ancestor (usrmerge
    // /bin -> usr/bin) is allowed only when the link itself and
    // its target dir are both root-owned/non-writable.
    let mut dir = path.parent();
    while let Some(d) = dir {
        let ok = match std::fs::symlink_metadata(d) {
            Ok(m) if m.file_type().is_symlink() => {
                m.uid() == 0
                    && std::fs::metadata(d)
                        .map(|t| {
                            t.is_dir()
                                && t.uid() == 0
                                && !untrusted_writable(t.permissions().mode(), t.gid())
                        })
                        .unwrap_or(false)
            }
            Ok(m) => {
                m.is_dir() && m.uid() == 0 && !untrusted_writable(m.permissions().mode(), m.gid())
            }
            Err(_) => false,
        };
        if !ok {
            return false;
        }
        dir = d.parent();
    }
    true
}

pub fn resolve_trusted_program(name: &str) -> Option<std::path::PathBuf> {
    if name.is_empty() || name.contains('/') {
        return None;
    }
    for d in TRUSTED_DIRS {
        let cand = Path::new(d).join(name);
        if trusted_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn program_in_trusted_path(name: &str) -> bool {
    if name.contains('/') {
        // Absolute paths only count inside a trusted dir; the old
        // shape accepted any executable anywhere (e.g. /tmp/x).
        let p = Path::new(name);
        return p
            .parent()
            .is_some_and(|d| TRUSTED_DIRS.iter().any(|t| Path::new(t) == d))
            && trusted_executable(p);
    }
    resolve_trusted_program(name).is_some()
}

/// Create the O_EXCL random download tmp next to `dest`
/// (leg2 residual 4): curl -o must never write to the
/// predictable dest path itself, where a planted symlink --
/// or a swap between the pre-check and curl's open -- would
/// truncate the link target as root. curl writes to this
/// unpredictable 0600 tmp; `finish_download_tmp` renames it
/// over dest (rename replaces a symlink itself, never its
/// target).
pub fn create_download_tmp(dest: &Path) -> io::Result<std::path::PathBuf> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        // Parent dirs are ensured by callers (private stage /
        // .core-download / system bin dirs); the tmp itself is
        // O_EXCL 0600 and the rename never follows a dest symlink.
        // sweep-v210 A6: create_dir_all happily accepts a
        // planted symlink as the final parent component and
        // the download then lands in the link target.
        if std::fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "download parent {} is a symlink; refusing",
                    parent.display()
                ),
            ));
        }
        std::fs::create_dir_all(parent)?;
        if std::fs::symlink_metadata(parent)
            .is_ok_and(|m| m.file_type().is_symlink() || !m.is_dir())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "download parent {} is not a real directory; refusing",
                    parent.display()
                ),
            ));
        }
    }
    let leaf = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".into());
    for _ in 0..64 {
        let mut rand = [0u8; 8];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut rand)?;
        let tmp = parent.join(format!(
            ".{leaf}.dl-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(rand)
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
        {
            Ok(_) => return Ok(tmp),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot create download tmp",
    ))
}

/// H-08: refuse a download when the destination filesystem
/// clearly cannot hold it (statvfs f_bavail), instead of
/// filling the disk mid-transfer. Unknown = allow (the
/// transfer caps still apply).
pub fn check_free_space(dir: &Path, need: u64) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return Ok(());
    };
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 || st.f_frsize == 0 {
            return Ok(());
        }
        let avail = (st.f_bavail as u64).saturating_mul(st.f_frsize as u64);
        if avail < need {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "insufficient free space on {}: {avail} bytes available, need {need}",
                    dir.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Install a finished download tmp over `dest`: the tmp must
/// still be a regular non-symlink file (a swap during the
/// transfer is refused and the tmp removed), then rename.
pub fn finish_download_tmp(tmp: &Path, dest: &Path) -> io::Result<()> {
    // H-04: open O_NOFOLLOW and fsync the tmp itself before the
    // rename, so a swapped-in symlink is refused by the open and
    // a crash cannot leave a renamed-but-empty dest.
    // DeepSeek shard-105: O_NONBLOCK so a FIFO swapped in during
    // the transfer cannot hang the open; sync errors propagate
    // (a swallowed EIO voided the durability guarantee); the
    // checked fd stays open across the rename and dest must
    // still be that inode afterwards, so a swap between check
    // and rename is detected and removed instead of installed.
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(tmp)
        .and_then(|f| {
            if f.metadata()?.is_file() {
                Ok(f)
            } else {
                Err(io::Error::new(io::ErrorKind::InvalidData, "not regular"))
            }
        });
    let f = match f {
        Ok(f) => f,
        Err(_) => {
            let _ = std::fs::remove_file(tmp);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "download tmp is not a regular file; refusing to install",
            ));
        }
    };
    let checked = f.metadata()?;
    if let Err(e) = f.sync_all() {
        drop(f);
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    std::fs::rename(tmp, dest)?;
    // Verify dest is the inode we checked and fsynced.
    let installed = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dest)
        .and_then(|d| d.metadata());
    match installed {
        Ok(md) if md.is_file() && md.dev() == checked.dev() && md.ino() == checked.ino() => {}
        _ => {
            // sweep-v210 A6: dest is not the inode we checked,
            // so it is not ours to delete -- removing it could
            // destroy a foreign file swapped in after rename.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "download tmp was swapped before install; refusing dest (left in place)",
            ));
        }
    }
    drop(f);
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::File::open(parent)?.sync_all()?;
        }
    }
    Ok(())
}

/// Bounded child capture: spawn via `hardened_command`, feed
/// `stdin_data` on a writer thread, drain stdout/stderr
/// concurrently with hard caps, kill on timeout. The unbounded
/// `.output()` / `wait_with_output()` shape buffered a hostile
/// child's whole output before any size check and had no
/// deadline (deep-audit leg2 residuals 1-2). Returns
/// (exit_code, stdout, stderr); exit_code is -1 when the child
/// died by signal. Output past a cap is an Err, never a silently
/// truncated success.
pub fn run_bounded(
    prog: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: std::time::Duration,
    stdout_cap: usize,
    stderr_cap: usize,
) -> io::Result<(i32, Vec<u8>, Vec<u8>)> {
    run_bounded_env(prog, args, stdin_data, timeout, stdout_cap, stderr_cap, &[])
}

/// run_bounded with extra environment pairs (hardened_command
/// clears the environment; callers add back exactly what the
/// child needs, e.g. XRAY_LOCATION_ASSET for xray -test).
#[allow(clippy::too_many_arguments)]
pub fn run_bounded_env(
    prog: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: std::time::Duration,
    stdout_cap: usize,
    stderr_cap: usize,
    envs: &[(&str, &str)],
) -> io::Result<(i32, Vec<u8>, Vec<u8>)> {
    use std::io::Write as _;
    use std::process::Stdio;
    let mut cmd = hardened_command(prog);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    // H-04: own process group so timeout killpg reaches
    // grandchildren too.
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    // v207: pipe threads poll nonblocking fds and observe
    // `cancel`, so a setsid grandchild holding a pipe past the
    // timeout cannot leak threads/fds forever; every exit path
    // cancels and joins them (bounded by the 1ms poll).
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    fn set_nonblock(fd: i32) {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    let (wtx, wrx) = std::sync::mpsc::channel::<io::Result<()>>();
    if let Some(data) = stdin_data {
        let mut pipe = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("child stdin was not piped"))?;
        {
            use std::os::unix::io::AsRawFd;
            set_nonblock(pipe.as_raw_fd());
        }
        let owned = data.to_vec();
        let cancel_w = std::sync::Arc::clone(&cancel);
        handles.push(std::thread::spawn(move || {
            use std::sync::atomic::Ordering;
            let mut off = 0usize;
            let r = loop {
                if cancel_w.load(Ordering::Relaxed) {
                    break Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                }
                if off >= owned.len() {
                    break pipe.flush();
                }
                match pipe.write(&owned[off..]) {
                    Ok(0) => {
                        break Err(io::Error::new(io::ErrorKind::WriteZero, "stdin write zero"))
                    }
                    Ok(n) => off += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => break Err(e),
                }
            };
            let _ = wtx.send(r);
        }));
    } else {
        let _ = wtx.send(Ok(()));
    }
    fn drain(
        pipe: impl Read + Send + 'static,
        fd: i32,
        cap: usize,
        cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handles: &mut Vec<std::thread::JoinHandle<()>>,
    ) -> std::sync::mpsc::Receiver<io::Result<(Vec<u8>, bool)>> {
        set_nonblock(fd);
        let (tx, rx) = std::sync::mpsc::channel();
        handles.push(std::thread::spawn(move || {
            let mut pipe = pipe;
            let mut buf: Vec<u8> = Vec::new();
            let mut exceeded = false;
            let mut chunk = [0u8; 64 * 1024];
            let r = loop {
                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    break Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                }
                match pipe.read(&mut chunk) {
                    Ok(0) => break Ok((buf, exceeded)),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                    Ok(n) => {
                        if buf.len() <= cap {
                            let keep = (cap + 1 - buf.len()).min(n);
                            buf.extend_from_slice(&chunk[..keep]);
                            if keep < n || buf.len() > cap {
                                exceeded = true;
                            }
                        } else {
                            exceeded = true;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => break Err(e),
                }
            };
            let _ = tx.send(r);
        }));
        rx
    }
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("child stdout was not piped"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("child stderr was not piped"))?;
    let (ofd, efd) = {
        use std::os::unix::io::AsRawFd;
        (stdout_pipe.as_raw_fd(), stderr_pipe.as_raw_fd())
    };
    let orx = drain(
        stdout_pipe,
        ofd,
        stdout_cap,
        std::sync::Arc::clone(&cancel),
        &mut handles,
    );
    let erx = drain(
        stderr_pipe,
        efd,
        stderr_cap,
        std::sync::Arc::clone(&cancel),
        &mut handles,
    );
    // Cancel + join helper for every early-return path below.
    let mut handles = Some(handles);
    let mut reap_threads = |cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>| {
        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(hs) = handles.take() {
            for h in hs {
                let _ = h.join();
            }
        }
    };
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(std::time::Instant::now);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if std::time::Instant::now() >= deadline => {
                // H-04: kill the whole process group (grandchildren
                // holding pipes/ports must not survive the timeout).
                unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                reap_threads(&cancel);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{prog} timed out after {timeout:?}"),
                ));
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(1)),
            Err(e) => {
                unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                reap_threads(&cancel);
                return Err(e);
            }
        }
    };
    // Bounded drain grace: a grandchild holding a pipe must not
    // hang us after the child itself exited. Every grace failure
    // kills the residual process group first (DeepSeek shard-105:
    // returning without killpg left the grandchild and the drain
    // threads alive past the timeout boundary, repeatable into
    // resource exhaustion).
    let grace_end = std::time::Instant::now() + std::time::Duration::from_millis(500);
    let wait = |end: std::time::Instant| end.saturating_duration_since(std::time::Instant::now());
    let kill_group = || unsafe {
        libc::killpg(child.id() as libc::pid_t, libc::SIGKILL);
    };
    // On any grace failure: kill group, cancel+join pipe threads.
    macro_rules! grace_fail {
        ($e:expr) => {{
            kill_group();
            reap_threads(&cancel);
            return Err($e);
        }};
    }
    match wrx.recv_timeout(wait(grace_end)) {
        Ok(Ok(())) => {}
        // Broken pipe: child exited without reading all stdin;
        // its exit code below is the verdict.
        Ok(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {}
        Ok(Err(e)) => grace_fail!(e),
        Err(_) => grace_fail!(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{prog} stdin pipe held open after exit"),
        )),
    }
    let (out, out_over) = match orx.recv_timeout(wait(grace_end)) {
        Ok(r) => match r {
            Ok(v) => v,
            Err(e) => grace_fail!(e),
        },
        Err(_) => grace_fail!(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{prog} stdout pipe held open after exit"),
        )),
    };
    let (err, err_over) = match erx.recv_timeout(wait(grace_end)) {
        Ok(r) => match r {
            Ok(v) => v,
            Err(e) => grace_fail!(e),
        },
        Err(_) => grace_fail!(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{prog} stderr pipe held open after exit"),
        )),
    };
    reap_threads(&cancel);
    if out_over || err_over {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{prog} {} exceeds capture cap; refusing truncated output",
                if out_over { "stdout" } else { "stderr" }
            ),
        ));
    }
    Ok((status.code().unwrap_or(-1), out, err))
}

/// Group-write by group 0 is root-write, not an untrusted
/// writer; any other group/other write is.
fn untrusted_writable(mode: u32, gid: u32) -> bool {
    mode & 0o002 != 0 || (mode & 0o020 != 0 && gid != 0)
}

/// Inherited HOME is kept only when it is a real directory owned
/// by this euid and not group/other writable: a root child with
/// HOME=/tmp/attacker or a sudo-preserved user home would read
/// attacker .curlrc/.gitconfig as root (DeepSeek shard-105).
/// Dropping HOME is the safe failure; callers that need one set
/// it explicitly after hardened_command.
fn valid_home(home: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if !home.starts_with('/') || home.chars().any(|c| c.is_control()) {
        return false;
    }
    let euid = unsafe { libc::geteuid() };
    // v207: validate EVERY component, not just the final dir:
    // HOME=/tmp/link/ssl with attacker-owned /tmp/link -> /etc
    // passed before and could be retargeted after validation.
    // Dropping HOME is the safe failure.
    let path = Path::new(home);
    let mut cur = std::path::PathBuf::from("/");
    let mut comps: Vec<&std::ffi::OsStr> = Vec::new();
    for c in path.components() {
        match c {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(os) => comps.push(os),
            _ => return false,
        }
    }
    if comps.is_empty() {
        return false;
    }
    for (i, os) in comps.iter().enumerate() {
        cur.push(os);
        let last = i + 1 == comps.len();
        let ok = std::fs::symlink_metadata(&cur)
            .map(|m| {
                m.file_type().is_dir()
                    && !m.file_type().is_symlink()
                    && (if last {
                        m.uid() == euid
                    } else {
                        m.uid() == 0 || m.uid() == euid
                    })
                    // Final dir: no sticky exemption (others could
                    // pre-create .curlrc in a sticky world-writable
                    // HOME). Ancestors: sticky is enough (only the
                    // owner can unlink the next component).
                    && (!untrusted_writable(m.mode(), m.gid())
                        || (!last && m.mode() & 0o1000 != 0))
            })
            .unwrap_or(false);
        if !ok {
            return false;
        }
    }
    true
}

pub(crate) fn valid_ca_bundle(v: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if !v.starts_with('/') || v.chars().any(|c| c.is_control()) {
        return false;
    }
    let euid = unsafe { libc::geteuid() };
    let trusted_owner = |uid: u32| uid == 0 || uid == euid;
    let path = Path::new(v);
    let file_ok = std::fs::symlink_metadata(path)
        .map(|m| {
            m.file_type().is_file()
                && trusted_owner(m.uid())
                && !untrusted_writable(m.mode(), m.gid())
        })
        .unwrap_or(false);
    if !file_ok {
        return false;
    }
    // Every ancestor must be root/euid-owned and either not
    // group/other writable or sticky (in a sticky dir like /tmp
    // only the file owner can unlink/replace the bundle, so a
    // test/operator bundle there cannot be swapped by others;
    // a non-sticky writable ancestor would allow exactly that).
    let mut dir = path.parent();
    while let Some(d) = dir {
        // v207: symlink_metadata + reject symlink components --
        // metadata() followed an attacker-owned /tmp/link -> /etc/ssl
        // and read it as root-owned; retargeting after validation
        // would swap the trusted bundle.
        let ok = std::fs::symlink_metadata(d)
            .map(|m| {
                m.file_type().is_dir()
                    && !m.file_type().is_symlink()
                    && trusted_owner(m.uid())
                    && (!untrusted_writable(m.mode(), m.gid()) || m.mode() & 0o1000 != 0)
            })
            .unwrap_or(false);
        if !ok {
            return false;
        }
        dir = d.parent();
    }
    true
}

/// Command with PATH-hijack surface closed: bare names resolve to
/// the trusted absolute path (or stay bare with only TRUSTED_PATH
/// in the child env, so spawn fails rather than finding a planted
/// binary), and the child environment is cleared except PATH
/// and validated HOME/LANG/TZ.
pub fn hardened_command(prog: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let prog = prog.as_ref();
    let resolved = prog.to_str().and_then(resolve_trusted_program);
    let mut cmd = match &resolved {
        Some(p) => std::process::Command::new(p),
        None => std::process::Command::new(prog),
    };
    // N-23: clear the whole environment, not a denylist. The
    // denylist leaked every other inherited variable (tokens,
    // ABOX_* approvals, proxy settings) into children, and any
    // future loader/tool-redirect variable bypassed it. Only
    // PATH plus validated HOME/LANG/TZ are added back; callers
    // add exactly what their child needs.
    cmd.env_clear();
    cmd.env("PATH", TRUSTED_PATH);
    cmd.env("LANG", "C.UTF-8");
    if let Ok(home) = std::env::var("HOME") {
        if valid_home(&home) {
            cmd.env("HOME", home);
        }
    }
    // CA bundle overrides are honoured only as an absolute,
    // regular file owned by root or this euid, not group/other
    // writable, under ancestors with the same ownership/write
    // properties (DeepSeek shard-105: the old check accepted an
    // attacker-owned 0644 bundle, and a writable parent lets
    // the path be swapped before the child opens it). Anything
    // else is dropped and the child uses its default CA store.
    for k in ["CURL_CA_BUNDLE", "SSL_CERT_FILE"] {
        if let Ok(v) = std::env::var(k) {
            if valid_ca_bundle(&v) {
                cmd.env(k, v);
            }
        }
    }
    if let Ok(tz) = std::env::var("TZ") {
        if !tz.is_empty()
            && tz.len() <= 64
            && tz
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b':'))
        {
            cmd.env("TZ", tz);
        }
    }
    cmd
}

#[cfg(test)]
mod legf_tests {
    use super::*;

    #[test]
    fn read_under_caps_growth_after_fstat() {
        // /proc/version reports st_size 0 but yields more bytes on
        // read: the same shape as a regular file growing between
        // fstat and read_to_end. The cap must hold on bytes read,
        // not only on the fstat size.
        let root = open_root(Path::new("/proc")).unwrap();
        let err = read_under(&root, "version", 4, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        // Exactly-at-cap content still reads fine.
        let (buf, _, _) = read_under(&root, "version", 1 << 20, false).unwrap();
        assert!(buf.len() > 4);
        let exact = buf.len() as u64;
        let (buf2, _, _) = read_under(&root, "version", exact, false).unwrap();
        assert_eq!(buf2.len() as u64, exact);
    }
    #[test]
    fn capped_reads_enforce_limit_and_nofollow() {
        let dir = std::env::temp_dir().join(format!("abox-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("big");
        std::fs::write(&f, vec![b'x'; 4096]).unwrap();
        assert!(read_capped(&f, 1024).is_err());
        assert_eq!(read_capped(&f, 4096).unwrap().len(), 4096);
        assert!(read_capped_string(&f, 1024).is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(read_capped(&link, 4096).is_ok(), "follow variant");
        assert!(
            read_capped_nofollow(&link, 4096).is_err(),
            "nofollow refuses"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chown_nofollow_refuses_symlink_target() {
        let dir = std::env::temp_dir().join(format!("abox-chown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, b"v").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        assert!(chown_nofollow(&link, uid, gid, Some(0o777)).is_err());
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o777
        );
        chown_nofollow(&victim, uid, gid, Some(0o600)).unwrap();
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600
        );
        chown_nofollow(&dir, uid, gid, Some(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leg2_fifo_reads_do_not_hang() {
        let dir = std::env::temp_dir().join(format!("abox-leg2-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe");
        let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // Each of these blocked forever on a FIFO before O_NONBLOCK.
        assert!(read_capped(&fifo, 1024).is_err());
        assert!(read_capped_nofollow(&fifo, 1024).is_err());
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        assert!(chown_nofollow(&fifo, uid, gid, Some(0o777)).is_err());
        let root = open_root(&dir).unwrap();
        assert!(read_under(&root, "pipe", 1024, false).is_err());
        assert!(read_under(&root, "pipe", 1024, true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn run_bounded_caps_timeout_and_exit_code() {
        use std::time::Duration;
        // Exit code + stdout/stderr separation.
        let (code, out, err) = run_bounded(
            "sh",
            &["-c", "echo hi; echo oops >&2; exit 23"],
            None,
            Duration::from_secs(10),
            1024,
            1024,
        )
        .unwrap();
        assert_eq!(code, 23);
        assert_eq!(out, b"hi\n");
        assert_eq!(err, b"oops\n");
        // Output past cap is an error, not truncated success.
        assert!(run_bounded(
            "sh",
            &["-c", "head -c 100000 /dev/zero"],
            None,
            Duration::from_secs(10),
            1024,
            1024,
        )
        .is_err());
        // Timeout kills promptly even though a grandchild holds
        // the pipes (sleep inherits stdout/stderr).
        let started = std::time::Instant::now();
        let e = run_bounded(
            "sh",
            &["-c", "sleep 10 & wait"],
            None,
            Duration::from_millis(300),
            1024,
            1024,
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(started.elapsed() < Duration::from_secs(5));
        // Large stdin + large stdout concurrently: no pipe
        // deadlock (the old openssl shape).
        let data = vec![b'x'; 300_000];
        let (code, out, _) = run_bounded(
            "cat",
            &[],
            Some(&data),
            Duration::from_secs(10),
            400_000,
            1024,
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(out.len(), data.len());
    }
    #[test]
    fn leg2_program_in_trusted_path_rejects_outside() {
        assert!(!program_in_trusted_path("/tmp/sh"));
        assert!(!program_in_trusted_path("./sh"));
    }
    #[test]
    fn trusted_path_ignores_caller_path() {
        // A bare name that only exists in a caller-writable dir must
        // not resolve; system tools resolve to trusted absolute paths.
        assert!(resolve_trusted_program("abox-definitely-not-a-real-tool").is_none());
        assert!(resolve_trusted_program("../bin/sh").is_none());
        if let Some(sh) = resolve_trusted_program("sh") {
            assert!(TRUSTED_DIRS.iter().any(|d| sh.starts_with(d)), "{sh:?}");
        }
        let out = hardened_command("sh")
            .args(["-c", "echo $PATH"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), TRUSTED_PATH);
    }

    // H-15: ensure_dir_mode exact modes, symlink refusal, and the
    // managed-dir classification (etc/ddr traverse-only, private
    // subdirs 0700, cn-block 0755, core dirs unmanaged).
    #[test]
    fn h15_ensure_dir_mode_and_classification() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("abox-h15-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        ensure_state_dir(&base).unwrap();
        assert_eq!(mode(&base.join("etc/ddr")), 0o711);
        ensure_private_dir(&base, "etc/ddr/users.d").unwrap();
        assert_eq!(mode(&base.join("etc/ddr/users.d")), 0o700);
        assert_eq!(mode(&base.join("etc/ddr")), 0o711, "ancestor untouched");
        // Existing loose dir tightened; chmod_existing=false keeps it.
        std::fs::set_permissions(
            base.join("etc/ddr/users.d"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        ensure_private_dir(&base, "etc/ddr/users.d").unwrap();
        assert_eq!(mode(&base.join("etc/ddr/users.d")), 0o700);
        std::fs::create_dir_all(base.join("opdest")).unwrap();
        std::fs::set_permissions(base.join("opdest"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        ensure_dir_mode(
            &base,
            "opdest",
            &EnsureDir {
                mode: 0o700,
                chmod_existing: false,
                chown_root: false,
            },
        )
        .unwrap();
        assert_eq!(mode(&base.join("opdest")), 0o755);
        // Symlink ancestor and leaf refuse, target untouched.
        let outside = std::env::temp_dir().join(format!("abox-h15-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("etc/ddr/link")).unwrap();
        assert!(ensure_private_dir(&base, "etc/ddr/link/sub").is_err());
        assert!(ensure_private_dir(&base, "etc/ddr/link").is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        // Classification table.
        assert_eq!(managed_dir_mode("etc/ddr"), Some(0o711));
        assert_eq!(managed_dir_mode("etc/ddr/cn-block"), Some(0o755));
        assert_eq!(managed_dir_mode("etc/ddr/subscribe"), Some(0o700));
        assert_eq!(managed_dir_mode("root/A-Box-backups"), Some(0o700));
        assert_eq!(managed_dir_mode("etc/hysteria/acme"), Some(0o700));
        for unmanaged in [
            "etc/sing-box",
            "etc/hysteria",
            "etc/shadowsocks",
            "usr/local/etc/xray",
            "etc/systemd/system",
            "var/log",
            "opt/wallos",
        ] {
            assert_eq!(managed_dir_mode(unmanaged), None, "{unmanaged}");
        }
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&outside);
    }
}

// DeepSeek shard-105 regression fixtures (RED on v205 main 84061e1).
#[cfg(test)]
mod deepseek105_safe_open {
    use super::*;
    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("abox-ds105-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn ds_open_root_and_chown_trailing_slash_symlink_refused() {
        use std::os::unix::fs::PermissionsExt;
        let base = tmp("slash");
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(open_root(&link).is_err());
        assert!(
            open_root(&std::path::PathBuf::from(format!("{}/", link.display()))).is_err(),
            "link/ followed"
        );
        assert!(open_root(&link.join(".")).is_err(), "link/. followed");
        assert!(
            open_root(&std::path::PathBuf::from(format!("{}/", real.display()))).is_ok(),
            "real/ must open"
        );
        assert!(open_root(Path::new("/")).is_ok());
        // L1 edge: "/." and "/./" normalize to "/", not "".
        assert!(open_root(Path::new("/.")).is_ok(), "/. must open root");
        assert!(open_root(Path::new("/./")).is_ok(), "/./ must open root");
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let r = chown_nofollow(
            &std::path::PathBuf::from(format!("{}/", link.display())),
            uid,
            gid,
            Some(0o777),
        );
        assert!(r.is_err(), "chown link/ followed symlink");
        assert_eq!(
            std::fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn ds_finish_download_tmp_fifo_does_not_hang() {
        let base = tmp("fifo");
        let fifo = base.join("tmpfifo");
        let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let dest = base.join("dest");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(finish_download_tmp(&fifo, &dest).is_err());
        });
        let r = rx.recv_timeout(std::time::Duration::from_secs(3));
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(r, Ok(true), "finish on FIFO hung or succeeded");
    }
    #[test]
    fn ds_finish_download_tmp_installs_same_inode() {
        use std::os::unix::fs::MetadataExt;
        let base = tmp("finish");
        let dest = base.join("dest");
        let tmpf = create_download_tmp(&dest).unwrap();
        std::fs::write(&tmpf, b"payload").unwrap();
        let ino = std::fs::metadata(&tmpf).unwrap().ino();
        finish_download_tmp(&tmpf, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"payload");
        assert_eq!(std::fs::metadata(&dest).unwrap().ino(), ino);
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn ds_run_bounded_grace_kills_grandchild() {
        let base = tmp("grace");
        let pidfile = base.join("pid");
        let script = format!("sleep 30 & echo $! > {}; exit 0", pidfile.display());
        let r = run_bounded(
            "sh",
            &["-c", &script],
            None,
            std::time::Duration::from_secs(10),
            1024,
            1024,
        );
        assert!(r.is_err(), "pipe held by grandchild must error: {r:?}");
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut alive = true;
        for _ in 0..40 {
            if unsafe { libc::kill(pid, 0) } != 0 {
                alive = false;
                break;
            }
            // A zombie reparented to a non-reaping init is dead.
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                if stat.rsplit(") ").next().is_some_and(|s| s.starts_with('Z')) {
                    alive = false;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if alive {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        let _ = std::fs::remove_dir_all(&base);
        assert!(!alive, "grandchild {pid} survived grace timeout");
    }
    #[test]
    fn ds_open_fallback_rejects_escape_parts() {
        let base = tmp("fallback");
        std::fs::write(base.join("f"), b"x").unwrap();
        let root = open_root(&base).unwrap();
        for parts in [
            vec!["/etc/passwd".to_string()],
            vec!["..".to_string()],
            vec![".".to_string()],
            vec!["a/b".to_string()],
            vec![String::new()],
            vec![],
        ] {
            assert!(
                open_fallback(&root, &parts).is_err(),
                "parts {parts:?} accepted"
            );
        }
        assert!(open_fallback(&root, &["f".to_string()]).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn ds_fallback_bind_mount_refused() {
        let base = tmp("bindmount");
        let target = tmp("bindmount-target");
        std::fs::write(target.join("f"), b"secret").unwrap();
        std::fs::create_dir_all(base.join("sub")).unwrap();
        let src = CString::new(target.as_os_str().as_bytes()).unwrap();
        let dst = CString::new(base.join("sub").as_os_str().as_bytes()).unwrap();
        let rc = unsafe {
            libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            // No mount privilege in this environment: cannot
            // exercise the fixture here.
            let _ = std::fs::remove_dir_all(&base);
            let _ = std::fs::remove_dir_all(&target);
            return;
        }
        let root = open_root(&base).unwrap();
        let r = read_under(&root, "sub/f", 1024, true);
        unsafe { libc::umount2(dst.as_ptr(), libc::MNT_DETACH) };
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&target);
        assert!(r.is_err(), "fallback crossed bind mount: {r:?}");
    }
    #[test]
    fn ds_ensure_managed_ancestors_double_slash() {
        use std::os::unix::fs::PermissionsExt;
        let base = tmp("dblslash");
        ensure_managed_ancestors(&base, "etc/ddr//users.d/file").unwrap();
        let mode = |rel: &str| {
            std::fs::metadata(base.join(rel))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("etc/ddr"), 0o711);
        assert_eq!(mode("etc/ddr/users.d"), 0o700);
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn ds_hardened_env_home_and_ca_validated() {
        if std::env::var_os("ABOX_DS105_INNER").is_none() {
            let base = tmp("env");
            // Bundle under a world-writable non-sticky ancestor:
            // anyone could swap it after validation.
            let ca_dir = base.join("ca-dir");
            std::fs::create_dir_all(&ca_dir).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ca_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
            let ca = ca_dir.join("ca.pem");
            std::fs::write(&ca, b"-----BEGIN CERTIFICATE-----\n").unwrap();
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .args(["ds_hardened_env_home_and_ca_validated", "--test-threads=1"])
                .env("ABOX_DS105_INNER", "1")
                .env("HOME", "/tmp")
                .env("CURL_CA_BUNDLE", &ca)
                .env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
                .output()
                .unwrap();
            let _ = std::fs::remove_dir_all(&base);
            assert!(
                out.status.success(),
                "inner ds105 env failed:\n{}",
                String::from_utf8_lossy(&out.stdout)
            );
            return;
        }
        let out = hardened_command("sh")
            .args([
                "-c",
                "echo \"HOME=${HOME-unset} CA=${CURL_CA_BUNDLE-unset} SSL=${SSL_CERT_FILE-unset}\"",
            ])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        // HOME=/tmp (other-writable, not euid-owned in general)
        // and a CA bundle under a world-writable non-sticky ancestor must be
        // dropped; a root-owned system file with root-owned
        // non-writable ancestors is kept.
        assert!(s.contains("HOME=unset"), "{s}");
        assert!(s.contains("CA=unset"), "{s}");
        assert!(s.contains("SSL=/etc/ssl/certs/ca-certificates.crt"), "{s}");
    }
}
