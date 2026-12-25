//! Phase3B transaction engine: dual-version lock, journal, atomic writes,
//! crash recovery, fault-injection hooks (test-only, env-gated).
//!
//! Invariants:
//! - Every mutation goes through Tx::write/delete; originals are backed up
//!   into the journal dir before the first rename touching them.
//! - A tx is committed only when COMMIT marker is fsynced. On startup,
//!   recover() rolls back any journal without COMMIT (kill -9 safe).
//! - Atomic write: temp in same dir (O_EXCL, mode set at create), fsync,
//!   rename, fsync dir. ENOSPC before rename leaves original untouched.
//! - Lock: flock on <root>/run/A-Box.lock == Bash LOCK_FILE when root=/,
//!   so Bash and Rust mutually exclude each other (dual-version lock).
//! - SIGHUP is ignored for the duration of a tx (SSH disconnect must not
//!   half-apply); previous handler restored on drop.

use std::cell::Cell;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::FromRawFd;
use std::path::{Component, Path, PathBuf};

thread_local! {
    /// Fault-injection suppression for recovery writes. A
    /// thread-local counter, never env mutation: set_var/remove_var
    /// racing another thread's getenv is UB (Neon Q4).
    static FAULT_SUPPRESS: Cell<u32> = const { Cell::new(0) };
}

#[cfg(any(test, feature = "fault-injection", fault_injection))]
fn fault_suppressed() -> bool {
    FAULT_SUPPRESS.with(|c| c.get() > 0)
}

struct SuppressFaults;
impl SuppressFaults {
    fn new() -> Self {
        FAULT_SUPPRESS.with(|c| c.set(c.get() + 1));
        SuppressFaults
    }
}
impl Drop for SuppressFaults {
    fn drop(&mut self) {
        FAULT_SUPPRESS.with(|c| c.set(c.get().saturating_sub(1)));
    }
}

pub fn fault(point: &str) -> io::Result<()> {
    // Compiled out of release builds (leg2 residual 10): without
    // the fault-injection feature (or a test build) the env gate
    // does not exist, so inherited env cannot kill/forge faults.
    #[cfg(not(any(test, feature = "fault-injection", fault_injection)))]
    {
        let _ = point;
        return Ok(());
    }
    #[cfg(any(test, feature = "fault-injection", fault_injection))]
    {
        if fault_suppressed() {
            return Ok(());
        }
        fault_inner(point)
    }
}

#[cfg(any(test, feature = "fault-injection", fault_injection))]
fn fault_inner(point: &str) -> io::Result<()> {
    if std::env::var("ABOX_RS_ALLOW_FAULT").ok().as_deref() != Some("1") {
        return Ok(());
    }
    let spec = std::env::var("ABOX_RS_FAULT").unwrap_or_default();
    let Some((kind, at)) = spec.split_once('@') else {
        return Ok(());
    };
    if at != point {
        return Ok(());
    }
    match kind {
        "kill9" => unsafe {
            libc::raise(libc::SIGKILL);
            Ok(())
        },
        "sighup" => unsafe {
            libc::raise(libc::SIGHUP);
            Ok(())
        },
        "enospc" => Err(io::Error::from_raw_os_error(libc::ENOSPC)),
        _ => Ok(()),
    }
}

pub struct Lock {
    _file: File,
}

/// SIGHUP-ignore refcount (leg2 residual 12): the handler is
/// process-global, so nested/overlapping Lock acquisitions must
/// not restore the previous handler while another Lock is still
/// held, and out-of-order drops must restore exactly once, when
/// the last Lock goes away. The first acquirer saves the
/// previous handler; the last drop restores it.
static HUP_STATE: std::sync::Mutex<(u32, usize)> = std::sync::Mutex::new((0, 0));

fn hup_ignore_acquire() {
    let mut st = HUP_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if st.0 == 0 {
        st.1 = unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) } as usize;
    }
    st.0 += 1;
}

fn hup_ignore_release() {
    let mut st = HUP_STATE.lock().unwrap_or_else(|e| e.into_inner());
    st.0 = st.0.saturating_sub(1);
    if st.0 == 0 {
        unsafe {
            libc::signal(libc::SIGHUP, st.1 as libc::sighandler_t);
        }
    }
}

use std::os::unix::io::AsRawFd;

fn cstr(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path component"))
}

fn open_dir_at(dir_fd: i32, name: &[u8]) -> io::Result<File> {
    let c = cstr(name)?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Open (creating missing components 0755) the parent directory of
/// `path` component by component with O_NOFOLLOW, returning the
/// directory fd + leaf name. Any symlink component — immediate
/// parent or ancestor — is refused, so a planted link cannot
/// redirect a write outside the intended tree (Neon Q4). `..`
/// components are refused for the same reason.
fn open_parent_dir(path: &Path) -> io::Result<(File, CString)> {
    open_parent_dir_create(path, true)
}

/// With `create=false` a missing parent component is NotFound
/// and nothing is created: delete/rollback must not manufacture
/// directories while removing files (DeepSeek shard-112).
fn open_parent_dir_create(path: &Path, create: bool) -> io::Result<(File, CString)> {
    let leaf = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let start: &[u8] = if parent.is_absolute() { b"/" } else { b"." };
    let c = cstr(start)?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut dir = unsafe { File::from_raw_fd(fd) };
    for comp in parent.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing .. in write path {}", path.display()),
                ));
            }
            Component::Normal(name) => {
                let bytes = name.as_bytes();
                match open_dir_at(dir.as_raw_fd(), bytes) {
                    Ok(next) => dir = next,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if !create {
                            return Err(e);
                        }
                        let c = cstr(bytes)?;
                        let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o755) };
                        let created = rc == 0;
                        if rc != 0 {
                            let e = io::Error::last_os_error();
                            if e.kind() != io::ErrorKind::AlreadyExists {
                                return Err(e);
                            }
                        }
                        if created {
                            // Persist the new directory entry in
                            // its parent (`dir` here): without
                            // this, power loss can drop the dir
                            // (and a journal/backup under it)
                            // while a later target rename
                            // survives its own dir fsync
                            // (DeepSeek shard-112).
                            dir.sync_all()?;
                        }
                        dir = open_dir_at(dir.as_raw_fd(), bytes).map_err(|e| {
                            io::Error::new(
                                e.kind(),
                                format!(
                                    "parent component {} of {} is not a real directory: {e}",
                                    name.to_string_lossy(),
                                    path.display()
                                ),
                            )
                        })?;
                        if created {
                            // H-15: exact 0755 for a dir we just
                            // created, umask-proof: mkdirat's mode
                            // is masked, and a 077 umask would make
                            // core config dirs 0700 root-owned,
                            // locking the abox-* service user out
                            // of its own config. Managed private
                            // dirs are tightened separately by
                            // safe_open::ensure_managed_ancestors.
                            if unsafe { libc::fchmod(dir.as_raw_fd(), 0o755) } != 0 {
                                return Err(io::Error::last_os_error());
                            }
                        }
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!(
                                "parent component {} of {} is a symlink or not a directory: {e}",
                                name.to_string_lossy(),
                                path.display()
                            ),
                        ));
                    }
                }
            }
            Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported path prefix",
                ));
            }
        }
    }
    Ok((dir, cstr(leaf.as_bytes())?))
}

/// mkdirat (0700) + open a private subdir of an already-open dir,
/// tightening an existing one to 0700. Symlinks refused.
fn private_subdir(dir: &File, name: &str) -> io::Result<File> {
    let c = cstr(name.as_bytes())?;
    let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o700) };
    if rc != 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    let sub = open_dir_at(dir.as_raw_fd(), name.as_bytes())?;
    if unsafe { libc::fchmod(sub.as_raw_fd(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Persist the subdir entry in its parent (journal/backup
    // dirs must survive the same power loss the target rename
    // is fsynced against).
    dir.sync_all()?;
    Ok(sub)
}

fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn acquire_lock(root: &Path) -> io::Result<Lock> {
    let path = root.join("run/A-Box.lock");
    let (dir, leaf) = open_parent_dir(&path)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    // Brief WouldBlock retry: a forked child inherits the lock fd
    // until exec (O_CLOEXEC), so a just-released lock can read as
    // held for a few ms after the owner drops it (CI flake:
    // n24 specip sequential commits, WouldBlock on re-acquire).
    // A genuinely concurrent holder still fails after ~2s.
    let mut rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    for _ in 0..100 {
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    }
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    hup_ignore_acquire();
    Ok(Lock { _file: file })
}

impl Drop for Lock {
    fn drop(&mut self) {
        hup_ignore_release();
    }
}

pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    atomic_write_owned(path, data, mode, None)
}

/// Atomic write with explicit ownership: `owner=Some((uid,gid))`
/// lands the file owned by that account at rename time (exact
/// mode, no root-owned 0600 window for a non-root service);
/// `None` preserves an existing target's owner/group-read.
///
/// Hardening (Neon Q4): parent chain walked with O_NOFOLLOW
/// (symlink ancestors refused), tmp name is random and created
/// O_EXCL (never pre-removed, never predictable), ownership and
/// exact mode are fchown/fchmod'ed on the tmp fd BEFORE rename
/// (no post-rename chmod window, no umask-shaped mode), rename
/// and dir fsync go through the parent fd.
///
/// Failure semantics (leg2 residual 11): an Err BEFORE the rename
/// means the target is untouched. An Err from the post-rename dir
/// fsync (or the after-rename fault hook) means the new content
/// IS already installed but durability is unconfirmed -- callers
/// must not read it as "not applied". Tx callers are covered by
/// journal rollback; standalone callers that need all-or-nothing
/// must reconcile by re-reading the target.
pub fn atomic_write_owned(
    path: &Path,
    data: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> io::Result<()> {
    let (dir, leaf) = open_parent_dir(path)?;
    // Refuse to follow a symlink at the target (TOCTOU / escape).
    // Preserve an existing target's owner/group (and its group-read
    // bit) across the rename: core configs are 0600 but owned by the
    // non-root abox-* service user, and a root-owned 0600 replacement
    // would lock the service out of its own config (Neon batch 2).
    // Never land setuid/setgid/sticky bits from a caller-supplied
    // mode: managed files are plain 0o777-max.
    let mut mode = mode & 0o777;
    let mut preserve_owner: Option<(u32, u32)> = None;
    let mut checked_inode: Option<(libc::dev_t, libc::ino_t)> = None;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target is symlink",
            ));
        }
        if kind != libc::S_IFREG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target is not a regular file",
            ));
        }
        checked_inode = Some((st.st_dev, st.st_ino));
        if owner.is_none() {
            preserve_owner = Some((st.st_uid, st.st_gid));
            if st.st_gid != 0 {
                mode |= st.st_mode & 0o040;
            }
        }
    } else {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    // Random O_EXCL tmp in the same directory; a planted file at a
    // guessed name is never removed or followed.
    let mut tmp: Option<(File, CString)> = None;
    for _ in 0..16 {
        let name = format!(".abox-tmp-{}-{}", std::process::id(), random_hex(8)?);
        let c = cstr(name.as_bytes())?;
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd >= 0 {
            tmp = Some((unsafe { File::from_raw_fd(fd) }, c));
            break;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    let (mut f, tmp_name) = tmp.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create unique tmp file",
        )
    })?;
    let cleanup = |dir: &File, name: &CString| unsafe {
        libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0);
    };
    let write_outcome = (|| -> io::Result<()> {
        fault("write")?;
        f.write_all(data)?;
        if let Some((uid, gid)) = owner.or(preserve_owner) {
            let cur = f.metadata()?;
            if (cur.uid(), cur.gid()) != (uid, gid) {
                // Fail closed: silently landing a root-owned 0600 file
                // where a service-owned one stood breaks the service.
                if unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        // Exact mode on the fd before rename (fchown first: it can
        // clear setuid/setgid bits).
        if unsafe { libc::fchmod(f.as_raw_fd(), mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        f.sync_all()
    })();
    if let Err(e) = write_outcome {
        drop(f);
        cleanup(&dir, &tmp_name);
        return Err(e);
    }
    drop(f);
    if let Err(e) = fault("before-rename") {
        cleanup(&dir, &tmp_name);
        return Err(e);
    }
    // sweep-v210 A4: re-verify the target is still the inode
    // whose owner/mode we preserved. A swap during the tmp
    // write would otherwise be silently destroyed by the
    // rename (and inherit the old file's owner). This narrows
    // but does not close the check->rename window (no atomic
    // compare-and-rename on POSIX); the parent dir is
    // root/service-owned in every managed tree.
    {
        let mut st2: libc::stat = unsafe { std::mem::zeroed() };
        let rc2 = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                leaf.as_ptr(),
                &mut st2,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        let now_inode = if rc2 == 0 {
            Some((st2.st_dev, st2.st_ino))
        } else {
            None
        };
        if now_inode != checked_inode {
            cleanup(&dir, &tmp_name);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "target changed during atomic write; refusing to replace a swapped file",
            ));
        }
    }
    let rc = unsafe {
        libc::renameat(
            dir.as_raw_fd(),
            tmp_name.as_ptr(),
            dir.as_raw_fd(),
            leaf.as_ptr(),
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        cleanup(&dir, &tmp_name);
        return Err(e);
    }
    fault("after-rename")?;
    dir.sync_all()
}

#[derive(Clone)]
struct Op {
    rel: String,
    existed: bool,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// Merge a primary error with a rollback result (DS2-04): a failed
/// rollback must never be swallowed -- the journal is kept for recover
/// and the operator has to see both failures.
pub fn err_with_rollback(e: io::Error, rb: io::Result<()>) -> io::Error {
    match rb {
        Ok(()) => e,
        Err(rb_e) => io::Error::new(
            e.kind(),
            format!("{e}; rollback ALSO failed (journal kept for recover): {rb_e}"),
        ),
    }
}

pub struct Tx {
    root: PathBuf,
    journal: PathBuf,
    ops: Vec<Op>,
    done: bool,
}

/// Journal directory names: new `tx-<nanos>-<pid>-<rand>`, legacy
/// `<nanos>-<pid>`. recover() touches ONLY these — a foreign dir
/// under .tx (the old etc/ddr/.tx/fw firewall files, anything an
/// operator parked there) is never rolled back or deleted (N2).
fn is_journal_name(name: &str) -> bool {
    let rest = name.strip_prefix("tx-").unwrap_or(name);
    let mut parts = rest.split('-');
    let digits =
        |s: Option<&str>| s.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
    if !digits(parts.next()) || !digits(parts.next()) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(rand) => {
            parts.next().is_none()
                && !rand.is_empty()
                && rand.bytes().all(|b| b.is_ascii_hexdigit())
        }
    }
}

impl Tx {
    pub fn begin(root: &Path) -> io::Result<Tx> {
        recover(root)?;
        // etc/ddr/.tx and every journal/backup dir are 0700: backups
        // hold copies of secret-bearing configs (Neon Q4). The walk
        // to etc/ddr refuses symlink ancestors like atomic_write.
        // H-15: etc/ddr itself is 0711 traverse-only (abox-* cores
        // traverse to cn-block; nobody lists the secret files).
        crate::safe_open::ensure_state_dir(root)?;
        let (ddr, _) = open_parent_dir(&root.join("etc/ddr/.tx-probe"))?;
        let base = private_subdir(&ddr, ".tx")?;
        let mut journal = None;
        for _ in 0..16 {
            let id = format!(
                "tx-{}-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                std::process::id(),
                random_hex(4)?
            );
            let c = cstr(id.as_bytes())?;
            let rc = unsafe { libc::mkdirat(base.as_raw_fd(), c.as_ptr(), 0o700) };
            if rc == 0 {
                // Persist the journal entry in .tx before any
                // target mutation can be fsynced durable.
                base.sync_all()?;
                let jdir = open_dir_at(base.as_raw_fd(), id.as_bytes())?;
                private_subdir(&jdir, "backup")?;
                journal = Some(root.join("etc/ddr/.tx").join(id));
                break;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        let journal = journal.ok_or_else(|| {
            io::Error::new(io::ErrorKind::AlreadyExists, "could not create tx journal")
        })?;
        Ok(Tx {
            root: root.to_path_buf(),
            journal,
            ops: Vec::new(),
            done: false,
        })
    }

    fn backup_once(&mut self, rel: &str) -> io::Result<()> {
        if self.ops.iter().any(|o| o.rel == rel) {
            return Ok(());
        }
        let abs = self.root.join(rel);
        let (existed, mode, uid, gid) = match fs::symlink_metadata(&abs) {
            Ok(m) if m.file_type().is_file() => {
                // Copy through fds: source O_NOFOLLOW|O_NONBLOCK,
                // backup tree 0700 dirs + 0600 file regardless of
                // source mode. Mode/owner come from fstat of the
                // opened inode, not the pre-open path metadata, so
                // a swap between metadata and open cannot record
                // one file's identity over another's bytes.
                let (src_dir, src_leaf) = open_parent_dir(&abs)?;
                let fd = unsafe {
                    libc::openat(
                        src_dir.as_raw_fd(),
                        src_leaf.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut src = unsafe { File::from_raw_fd(fd) };
                let sm = src.metadata()?;
                if !sm.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "target is not a regular file",
                    ));
                }
                if sm.len() > crate::safe_open::CAP_LARGE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "target too large to journal",
                    ));
                }
                let dst = self.journal.join("backup").join(rel);
                let (dst_dir, dst_leaf) = open_parent_dir(&dst)?;
                let _ = unsafe { libc::fchmod(dst_dir.as_raw_fd(), 0o700) };
                let fd = unsafe {
                    libc::openat(
                        dst_dir.as_raw_fd(),
                        dst_leaf.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut out = unsafe { File::from_raw_fd(fd) };
                // Bounded copy: growth between fstat and copy must
                // not fill the disk through the journal.
                // audit19 D6: any failure after the O_EXCL create
                // unlinks the partial backup -- leaving it poisoned
                // every retry with AlreadyExists.
                let copy_res = io::copy(
                    &mut (&mut src).take(crate::safe_open::CAP_LARGE_BYTES + 1),
                    &mut out,
                )
                .and_then(|copied| {
                    if copied > crate::safe_open::CAP_LARGE_BYTES {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "target grew past journal cap while backing up",
                        ))
                    } else {
                        out.sync_all()
                    }
                });
                // Persist the backup's directory entry too:
                // out.sync_all() alone does not guarantee the
                // name survives power loss, and the target
                // rename that follows is dir-fsynced durable
                // (DeepSeek shard-112).
                let copy_res = copy_res.and_then(|()| dst_dir.sync_all());
                if let Err(e) = copy_res {
                    drop(out);
                    unsafe {
                        libc::unlinkat(dst_dir.as_raw_fd(), dst_leaf.as_ptr(), 0);
                    }
                    return Err(e);
                }
                (true, sm.mode() & 0o777, sm.uid(), sm.gid())
            }
            Ok(m) if m.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target is symlink",
                ));
            }
            Ok(_) => {
                // Directory/FIFO/socket/device: a write would be
                // refused by atomic_write anyway, and a delete
                // would destroy an object rollback cannot restore.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target is not a regular file",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (false, 0o600, 0, 0),
            Err(e) => return Err(e),
        };
        self.ops.push(Op {
            rel: rel.to_string(),
            existed,
            mode,
            uid,
            gid,
        });
        // If persisting the journal fails, unregister the op: a
        // retry must re-journal, never write unjournaled believing
        // backup_once already recorded it. BUT atomic_write can
        // fail AFTER its rename (post-rename dir fsync), in which
        // case ops.tsv on disk already contains this op: popping
        // it and deleting the backup would leave recover() a
        // journaled op with no backup (DeepSeek shard-112).
        // Reconcile against the on-disk journal: if it already
        // records this rel, keep op + backup and just report the
        // error (the target write has not happened yet; retry
        // sees the op registered, rollback restores the backup).
        // An unreadable regular-file journal also keeps them.
        if let Err(e) = self.persist_ops() {
            let on_disk = crate::safe_open::read_capped_string_nofollow(
                self.journal.join("ops.tsv"),
                crate::safe_open::CAP_CONFIG_BYTES,
            );
            let recorded = match &on_disk {
                Ok(text) => text.lines().any(|l| l.split('\t').next() == Some(rel)),
                Err(re) if re.kind() == io::ErrorKind::NotFound => false,
                // Unreadable but a regular file: the rename may
                // have landed, keep op + backup. A non-regular
                // ops.tsv (e.g. a directory) means the rename
                // itself failed, so nothing was recorded and a
                // retry must re-journal from scratch.
                Err(_) => fs::symlink_metadata(self.journal.join("ops.tsv"))
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false),
            };
            if recorded {
                return Err(e);
            }
            self.ops.pop();
            // audit19 D6: remove the just-created backup too, or
            // the retry's O_EXCL create collides with it forever.
            if existed {
                let dst = self.journal.join("backup").join(rel);
                if let Ok((dst_dir, dst_leaf)) = open_parent_dir(&dst) {
                    unsafe {
                        libc::unlinkat(dst_dir.as_raw_fd(), dst_leaf.as_ptr(), 0);
                    }
                }
            }
            return Err(e);
        }
        Ok(())
    }

    fn persist_ops(&self) -> io::Result<()> {
        let mut s = String::new();
        for o in &self.ops {
            s.push_str(&format!(
                "{}\t{}\t{:o}\t{}\t{}\n",
                o.rel, o.existed as u8, o.mode, o.uid, o.gid
            ));
        }
        atomic_write(&self.journal.join("ops.tsv"), s.as_bytes(), 0o600)
    }

    pub fn write(&mut self, rel: &str, data: &[u8], mode: u32) -> io::Result<()> {
        self.write_owned(rel, data, mode, None)
    }

    pub fn write_owned(
        &mut self,
        rel: &str,
        data: &[u8],
        mode: u32,
        owner: Option<(u32, u32)>,
    ) -> io::Result<()> {
        validate_rel(rel)?;
        // H-15: managed ancestor dirs carry their classified
        // mode (etc/ddr 0711, private subdirs 0700, cn-block
        // 0755) before any bytes land; core config dirs stay
        // abox-*-traversable (unmanaged here).
        crate::safe_open::ensure_managed_ancestors(&self.root, rel)?;
        self.backup_once(rel)?;
        // sweep-v210 A3: delete-then-write in one tx lost the
        // original owner (atomic_write preserves only a file
        // still present at rename time; after tx.delete the
        // recreate landed root-owned 0600 and locked the
        // service user out). The journaled op still knows the
        // owner -- restore it, with the same group-read bit
        // atomic_write would have preserved.
        let (mode, owner) = match owner {
            Some(o) => (mode, Some(o)),
            None => match self.ops.iter().find(|o| o.rel == rel) {
                Some(op)
                    if op.existed
                        && fs::symlink_metadata(self.root.join(rel))
                            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                {
                    let mode = if op.gid != 0 {
                        mode | (op.mode & 0o040)
                    } else {
                        mode
                    };
                    (mode, Some((op.uid, op.gid)))
                }
                _ => (mode, None),
            },
        };
        atomic_write_owned(&self.root.join(rel), data, mode, owner)
    }

    pub fn delete(&mut self, rel: &str) -> io::Result<()> {
        validate_rel(rel)?;
        self.backup_once(rel)?;
        fault("before-rename")?;
        unlink_rel(&self.root, rel)
    }

    pub fn commit(mut self) -> io::Result<()> {
        fault("before-commit")?;
        if let Err(e) = atomic_write(&self.journal.join("COMMIT"), b"ok\n", 0o600) {
            // v207: atomic_write can fail AFTER the rename (dir
            // fsync / after-rename fault). If a regular COMMIT is
            // on disk the tx IS committed: never drop into
            // rollback over it (recovery would then discard the
            // journal over partially rolled-back state).
            let committed = fs::symlink_metadata(self.journal.join("COMMIT"))
                .map(|m| m.file_type().is_file() && !m.file_type().is_symlink())
                .unwrap_or(false);
            if committed {
                self.done = true;
                // H-13: COMMIT landed, so the xray desired
                // publish is owed even on this error path.
                if self
                    .ops
                    .iter()
                    .any(|o| o.rel == "usr/local/etc/xray/config.json")
                {
                    publish_xray_desired(&self.root);
                }
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "tx committed (COMMIT landed) but durability unconfirmed: {e}; journal kept for recover()"
                    ),
                ));
            }
            return Err(e); // pre-rename: Drop rolls back
        }
        self.done = true;
        // H-13 (centralised): any committed tx touching the live
        // xray config republishes it as autorecover desired, so
        // callers that forget the explicit publish (winbounds,
        // SNI switch, routing sync) cannot leave a stale desired
        // behind. A deleted config clears desired (publish
        // handles NotFound). atomic_write inside, no recursion.
        if self
            .ops
            .iter()
            .any(|o| o.rel == "usr/local/etc/xray/config.json")
        {
            publish_xray_desired(&self.root);
        }
        // Journal holds secret-bearing backups: a cleanup failure
        // is reported (state IS committed; recover() will retry
        // the removal), never silently left behind as success.
        // H-02: tombstone-rename first (see remove_committed_journal).
        remove_committed_journal(&self.journal).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("tx committed but journal cleanup failed: {e}"),
            )
        })
    }

    pub fn rollback(mut self) -> io::Result<()> {
        let r = rollback_journal(&self.root, &self.journal);
        self.done = true;
        r
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        if !self.done {
            // Best-effort in-process rollback (panic/unwind path).
            let _ = rollback_journal(&self.root, &self.journal);
        }
    }
}

fn validate_rel(rel: &str) -> io::Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel
            .split('/')
            .any(|c| c == ".." || c == "." || c.is_empty())
        || rel.chars().any(|c| c.is_control())
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad rel path"));
    }
    Ok(())
}

/// Unlink `root/rel` through the O_NOFOLLOW parent walk (a
/// symlinked ancestor cannot redirect the delete) and fsync the
/// parent dir so the deletion is durable. Missing = Ok.
pub(crate) fn unlink_rel(root: &Path, rel: &str) -> io::Result<()> {
    // No-create parent walk: deleting a/b where a is missing is
    // already-done, not a reason to create a (DeepSeek shard-112;
    // rollback of existed=0 must not manufacture directories).
    let (dir, leaf) = match open_parent_dir_create(&root.join(rel), false) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), 0) };
    if rc != 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e);
        }
        // Already gone: still fsync the parent. A previous
        // attempt may have unlinked and then failed its dir
        // fsync; returning Ok here without syncing would let
        // commit drop the journal over a non-durable deletion.
    }
    dir.sync_all()
}

/// Remove a journal dir and fsync its parent (.tx): without the
/// parent fsync a power loss can resurrect the removed journal,
/// and recovery would replay stale backups over newer files
/// (v207). Parent opened O_NOFOLLOW.
fn remove_journal_durable(journal: &Path) -> io::Result<()> {
    // sweep-v210 A4: never remove_dir_all through a swapped-in
    // symlink; a non-directory journal path is an error the
    // operator must see, not a recursive delete elsewhere.
    match fs::symlink_metadata(journal) {
        Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "tx journal {} is not a real directory; refusing remove",
                    journal.display()
                ),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    fs::remove_dir_all(journal)?;
    if let Some(parent) = journal.parent() {
        let c = cstr(parent.as_os_str().as_bytes())?;
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let dir = unsafe { File::from_raw_fd(fd) };
        dir.sync_all()?;
    }
    Ok(())
}

/// H-02: remove a committed journal crash-safely. Plain
/// remove_dir_all deletes entries in unspecified order: a crash
/// after COMMIT is unlinked but before ops.tsv/backup could
/// make recover() roll back a committed tx. Instead atomically
/// rename the journal to `<name>.committed` (same directory)
/// and fsync the parent, then delete the tombstone; recover()
/// only deletes tombstones, never rolls them back. If the
/// rename itself fails the COMMIT-bearing journal is left for
/// recover(), which discards it by the COMMIT marker.
fn remove_committed_journal(journal: &Path) -> io::Result<()> {
    let name = journal
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "journal name not UTF-8"))?;
    let tombstone = journal.with_file_name(format!("{name}.committed"));
    fs::rename(journal, &tombstone)?;
    if let Some(parent) = journal.parent() {
        let c = cstr(parent.as_os_str().as_bytes())?;
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let dir = unsafe { File::from_raw_fd(fd) };
        dir.sync_all()?;
    }
    remove_journal_durable(&tombstone)
}

fn rollback_journal(root: &Path, journal: &Path) -> io::Result<()> {
    // Fail closed: an unreadable/malformed ops.tsv, a missing
    // backup, or a failed restore is an Err and the journal is
    // KEPT for operator recovery. The previous shape folded every
    // failure into "no ops", deleted the journal, and reported
    // success over a half-applied tree.
    let ops_text = match crate::safe_open::read_capped_string_nofollow(
        journal.join("ops.tsv"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t,
        // Crash before the first persist: no write had happened
        // yet (persist precedes every mutation), so there is
        // genuinely nothing to roll back.
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut failures: Vec<String> = Vec::new();
    for line in ops_text.lines().rev() {
        let mut it = line.split('\t');
        let (Some(rel), Some(existed), Some(mode)) = (it.next(), it.next(), it.next()) else {
            failures.push(format!("malformed ops line: {line:?}"));
            continue;
        };
        let owner = match (it.next(), it.next()) {
            (Some(u), Some(g)) => match (u.parse::<u32>(), g.parse::<u32>()) {
                (Ok(u), Ok(g)) => Some((u, g)),
                _ => {
                    failures.push(format!("bad owner columns for {rel}"));
                    continue;
                }
            },
            (None, None) => None,
            _ => {
                failures.push(format!("partial owner columns for {rel}"));
                continue;
            }
        };
        if it.next().is_some() || validate_rel(rel).is_err() {
            failures.push(format!("bad rel in ops: {rel:?}"));
            continue;
        }
        let abs = root.join(rel);
        match existed {
            "1" => {
                let src = journal.join("backup").join(rel);
                let mode = match u32::from_str_radix(mode, 8) {
                    Ok(m) if m <= 0o7777 => m & 0o777,
                    _ => {
                        failures.push(format!("bad mode {mode:?} for {rel}"));
                        continue;
                    }
                };
                match crate::safe_open::read_capped_nofollow(
                    &src,
                    crate::safe_open::CAP_LARGE_BYTES,
                ) {
                    Ok(data) => {
                        let _suppress = SuppressFaults::new();
                        if let Err(e) = atomic_write_owned(&abs, &data, mode, owner) {
                            failures.push(format!("restore {rel}: {e}"));
                        }
                    }
                    Err(e) => failures.push(format!("backup for {rel} unreadable: {e}")),
                }
            }
            "0" => {
                if let Err(e) = unlink_rel(root, rel) {
                    failures.push(format!("remove created {rel}: {e}"));
                }
            }
            other => failures.push(format!("bad existed flag {other:?} for {rel}")),
        }
    }
    if !failures.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "rollback incomplete, journal kept at {}: {}",
                journal.display(),
                failures.join("; ")
            ),
        ));
    }
    remove_journal_durable(journal)
}

/// Roll back every journal lacking COMMIT. Returns count recovered.
/// Only transaction journals (is_journal_name) are touched; any
/// other entry under etc/ddr/.tx is left exactly as found (N2).
pub fn recover(root: &Path) -> io::Result<usize> {
    // H-05: every ancestor of the journal dir must be a real
    // directory; a symlinked etc/ddr would redirect rollback
    // deletes/writes outside the root.
    for rel in ["etc", "etc/ddr", "etc/ddr/.tx"] {
        match fs::symlink_metadata(root.join(rel)) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tx journal ancestor {rel} is not a real directory; refusing recover"),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        }
    }
    let base = root.join("etc/ddr/.tx");
    let rd = match fs::read_dir(&base) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        // An unreadable journal dir is not "nothing to recover":
        // proceeding would start a new tx over a half-applied tree.
        Err(e) => return Err(e),
    };
    // Deterministic order: oldest journal first. sweep-v210
    // A8: lexicographic name sort is NOT chronological --
    // legacy `<nanos>-<pid>` sorts before every `tx-...`
    // journal regardless of age, and nanos of different digit
    // lengths misorder. Parse the embedded nanos/pid and sort
    // numerically (unparseable/foreign names last, by name).
    fn journal_sort_key(name: &str) -> (u8, u128, u64, String) {
        let base = name.strip_suffix(".committed").unwrap_or(name);
        let rest = base.strip_prefix("tx-").unwrap_or(base);
        let mut parts = rest.split('-');
        let nanos = parts.next().and_then(|s| s.parse::<u128>().ok());
        let pid = parts.next().and_then(|s| s.parse::<u64>().ok());
        match (nanos, pid) {
            (Some(n), Some(p)) => (0, n, p, name.to_string()),
            _ => (1, 0, 0, name.to_string()),
        }
    }
    let mut entries: Vec<_> = rd.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| journal_sort_key(&e.file_name().to_string_lossy()));
    let mut n = 0;
    for e in entries {
        let name = match e.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue, // foreign non-UTF8 entry: not ours
        };
        // H-02: committed tombstone (crash during post-commit
        // cleanup): delete only, never roll back.
        if let Some(base) = name.strip_suffix(".committed") {
            if is_journal_name(base) {
                let j = e.path();
                match fs::symlink_metadata(&j) {
                    Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {
                        remove_journal_durable(&j)?;
                    }
                    _ => continue,
                }
            }
            continue;
        }
        if !is_journal_name(&name) {
            continue;
        }
        let j = e.path();
        match fs::symlink_metadata(&j) {
            Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {}
            _ => continue,
        }
        // COMMIT must be a regular file: a planted symlink (e.g.
        // to /dev/null) must not read as "committed" and discard
        // the rollback journal.
        match fs::symlink_metadata(j.join("COMMIT")) {
            Ok(m) if m.file_type().is_file() && !m.file_type().is_symlink() => {
                remove_journal_durable(&j)?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "tx journal {} has a non-regular COMMIT marker; refusing to discard it",
                        j.display()
                    ),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                rollback_journal(root, &j)?;
                n += 1;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

pub fn sha256_hex(data: &[u8]) -> String {
    // Compact SHA-256 (FIPS 180-4), no external crate.
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

/// Service user that must be able to read a core config (units run
/// as abox-*; a fresh root-owned 0600 config locks them out).
pub fn service_user_for_rel(rel: &str) -> Option<&'static str> {
    match rel {
        "usr/local/etc/xray/config.json" => Some("abox-xray"),
        "etc/sing-box/config.json" => Some("abox-singbox"),
        "etc/hysteria/config.yaml" => Some("abox-hysteria"),
        "etc/shadowsocks/config.json" => Some("abox-shadowsocks"),
        _ => None,
    }
}

/// (uid,gid) for a service account from /etc/passwd + /etc/group.
pub fn service_account(user: &str) -> Option<(u32, u32)> {
    let passwd =
        crate::safe_open::read_capped_string("/etc/passwd", crate::safe_open::CAP_CONFIG_BYTES)
            .ok()?;
    let (uid, primary_gid) = parse_passwd_entry(&passwd, user)?;
    // /etc/group is name:passwd:gid:members -- gid is field 3,
    // not a (uid,gid) pair; parsing it as passwd shape always
    // failed and silently fell back to the primary gid.
    let gid =
        crate::safe_open::read_capped_string("/etc/group", crate::safe_open::CAP_CONFIG_BYTES)
            .ok()
            .and_then(|g| parse_group_gid(&g, user))
            .unwrap_or(primary_gid);
    Some((uid, gid))
}

fn parse_passwd_entry(text: &str, user: &str) -> Option<(u32, u32)> {
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 4 && f[0] == user {
            return Some((f[2].parse().ok()?, f[3].parse().ok()?));
        }
    }
    None
}

fn parse_group_gid(text: &str, group: &str) -> Option<u32> {
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 3 && f[0] == group {
            return f[2].parse().ok();
        }
    }
    None
}

/// Explicit owner for a core config write: production root only,
/// account must exist. None = preserve-existing semantics.
pub fn owned_for_rel(root: &Path, rel: &str) -> Option<(u32, u32)> {
    if root != Path::new("/") {
        return None;
    }
    service_account(service_user_for_rel(rel)?)
}

/// Production-only (root == "/") chown of a core config to its
/// service user/group when that account exists. Sandbox roots and
/// missing accounts are a no-op (returns false); overwrite owner
/// preservation in atomic_write covers the existing-file case.
pub fn chown_service_config(root: &Path, rel: &str) -> io::Result<bool> {
    let Some((uid, gid)) = owned_for_rel(root, rel) else {
        return Ok(false);
    };
    // O_NOFOLLOW fchown: never chown through a planted symlink.
    crate::safe_open::chown_nofollow(&root.join(rel), uid, gid, None)?;
    Ok(true)
}

/// Publish live xray config as desired config for autorecover
/// (Bash publish_desired). Lives in tx so every config-rewrite
/// module can call it, including standalone test crates.
/// Failure leaves a publish-pending todo; returns success.
pub fn publish_xray_desired(root: &Path) -> bool {
    let cfg = root.join("usr/local/etc/xray/config.json");
    let desired = root.join("etc/ddr/.xray-desired-config.json");
    let pending = root.join("etc/ddr/.xray-desired-publish-pending");
    let result = (|| -> io::Result<()> {
        match fs::symlink_metadata(&cfg) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Through the O_NOFOLLOW parent walk, never
                // remove_file on the joined path: a symlinked
                // etc/ddr must not redirect these deletes
                // outside the root. Errors propagate (a stale
                // desired config surviving a "successful"
                // publish is exactly the inconsistency the
                // pending marker exists to report).
                unlink_rel(root, "etc/ddr/.xray-desired-config.json")?;
                unlink_rel(root, "etc/ddr/.xray-desired-publish-pending")?;
                Ok(())
            }
            Err(e) => Err(e),
            Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live xray config is not a regular file",
            )),
            Ok(m) if m.len() > 1024 * 1024 => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live xray config exceeds 1MiB",
            )),
            Ok(_) => {
                let bytes = crate::safe_open::read_capped_nofollow(&cfg, 1024 * 1024)?;
                crate::safe_open::ensure_state_dir(root)?;
                atomic_write(&desired, &bytes, 0o600)?;
                unlink_rel(root, "etc/ddr/.xray-desired-publish-pending")?;
                Ok(())
            }
        }
    })();
    match result {
        Ok(()) => true,
        Err(_) => {
            let _ = crate::safe_open::ensure_state_dir(root);
            let _ = atomic_write(&pending, b"pending\n", 0o600);
            false
        }
    }
}

#[cfg(test)]
mod leg2_tests {
    use super::*;
    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-leg2-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn persist_failure_does_not_register_op() {
        let root = tmp("persist");
        let mut tx = Tx::begin(&root).unwrap();
        // ops.tsv as a directory makes persist_ops fail.
        fs::create_dir_all(tx.journal.join("ops.tsv")).unwrap();
        assert!(tx.write("etc/ddr/x", b"1", 0o600).is_err());
        fs::remove_dir_all(tx.journal.join("ops.tsv")).unwrap();
        // Retry must journal the op before writing.
        tx.write("etc/ddr/x", b"1", 0o600).unwrap();
        let ops = fs::read_to_string(tx.journal.join("ops.tsv")).unwrap();
        assert!(ops.contains("etc/ddr/x"), "ops not persisted: {ops:?}");
        tx.rollback().unwrap();
        assert!(!root.join("etc/ddr/x").exists());
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn rollback_malformed_ops_is_error_and_keeps_journal() {
        let root = tmp("rollback");
        let mut tx = Tx::begin(&root).unwrap();
        tx.write("etc/ddr/x", b"1", 0o600).unwrap();
        let journal = tx.journal.clone();
        fs::write(journal.join("ops.tsv"), "garbage-line\n").unwrap();
        assert!(tx.rollback().is_err());
        assert!(journal.exists(), "journal must survive failed rollback");
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn delete_fifo_refused_and_preserved() {
        let root = tmp("fifo");
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        let fifo = root.join("etc/ddr/pipe");
        let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let mut tx = Tx::begin(&root).unwrap();
        assert!(tx.delete("etc/ddr/pipe").is_err());
        assert!(fifo.exists());
        tx.rollback().unwrap();
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn sweep_a3_delete_then_write_preserves_group_read() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp("a3");
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        let f = root.join("etc/ddr/x");
        fs::write(&f, b"old").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        let gid = fs::metadata(&f).unwrap().gid();
        let mut tx = Tx::begin(&root).unwrap();
        tx.delete("etc/ddr/x").unwrap();
        tx.write("etc/ddr/x", b"new", 0o600).unwrap();
        tx.commit().unwrap();
        let mode = fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        if gid != 0 {
            assert_eq!(mode, 0o640, "group-read lost on delete+recreate");
        }
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn sweep_a8_recover_chronological_not_lexicographic() {
        // Older tx- journal + newer legacy journal, both
        // restoring the same file: chronological order leaves
        // the newer content; lexicographic (legacy first)
        // would leave the older.
        let root = tmp("a8");
        fs::create_dir_all(root.join("etc/ddr/.tx")).unwrap();
        fs::write(root.join("etc/ddr/x"), b"current").unwrap();
        for (name, content) in [("tx-1000-1-aa", "older"), ("2000-1", "newer")] {
            let j = root.join("etc/ddr/.tx").join(name);
            fs::create_dir_all(j.join("backup/etc/ddr")).unwrap();
            fs::write(j.join("backup/etc/ddr/x"), content).unwrap();
            // SAFETY: getuid/getgid always succeed.
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            fs::write(
                j.join("ops.tsv"),
                format!("etc/ddr/x\t1\t600\t{uid}\t{gid}\n"),
            )
            .unwrap();
        }
        recover(&root).unwrap();
        assert_eq!(fs::read(root.join("etc/ddr/x")).unwrap(), b"newer");
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn validate_rel_rejects_dot_and_control() {
        assert!(validate_rel("./etc/ddr/x").is_err());
        assert!(validate_rel("etc/./x").is_err());
        assert!(validate_rel("etc/ddr/x\r").is_err());
        assert!(validate_rel("etc/ddr/x").is_ok());
    }
    #[test]
    fn atomic_write_masks_setuid_bits() {
        let root = tmp("mode");
        let p = root.join("f");
        atomic_write(&p, b"x", 0o4755).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn recover_commit_symlink_is_not_committed() {
        let root = tmp("commitlink");
        let mut tx = Tx::begin(&root).unwrap();
        tx.write("etc/ddr/x", b"1", 0o600).unwrap();
        let journal = tx.journal.clone();
        std::mem::forget(tx);
        std::os::unix::fs::symlink("/dev/null", journal.join("COMMIT")).unwrap();
        // Must not silently discard the journal as committed.
        assert!(recover(&root).is_err());
        assert!(journal.exists());
        let _ = fs::remove_dir_all(&root);
    }

    // H-15: Tx writes land managed ancestor modes (etc/ddr 0711,
    // private subdirs 0700, cn-block 0755) while core config dirs
    // stay abox-*-traversable.
    #[test]
    fn h15_tx_write_managed_ancestor_modes() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp("h15modes");
        let mode = |rel: &str| fs::metadata(root.join(rel)).unwrap().permissions().mode() & 0o777;
        let mut tx = Tx::begin(&root).unwrap();
        tx.write("etc/ddr/users.d/alice.json", b"{}", 0o600)
            .unwrap();
        tx.write("etc/ddr/subscribe/uri-list.txt", b"x", 0o600)
            .unwrap();
        tx.write("etc/ddr/cn-block/abox-cn.json", b"{}", 0o644)
            .unwrap();
        tx.write("etc/sing-box/config.json", b"{}", 0o600).unwrap();
        tx.write("etc/hysteria/config.yaml", b"x", 0o600).unwrap();
        tx.commit().unwrap();
        assert_eq!(mode("etc/ddr"), 0o711);
        assert_eq!(mode("etc/ddr/users.d"), 0o700);
        assert_eq!(mode("etc/ddr/subscribe"), 0o700);
        assert_eq!(mode("etc/ddr/cn-block"), 0o755);
        assert_ne!(mode("etc/sing-box") & 0o001, 0, "core dir traversable");
        assert_ne!(mode("etc/hysteria") & 0o001, 0, "core dir traversable");
        let _ = fs::remove_dir_all(&root);
    }
}

// audit19 regression fixtures (were RED on v202, must stay green)
#[cfg(test)]
mod audit19_tx {
    use super::*;
    #[test]
    fn audit19_backup_retry_after_persist_failure() {
        // The fault gate is process env: arming it in-process
        // poisons every parallel test's writes with ENOSPC (CI
        // proved it twice). Run the body in a child copy of this
        // test binary, filtered to this one test.
        if std::env::var_os("ABOX_AUDIT19_TX_INNER").is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .args([
                    "audit19_backup_retry_after_persist_failure",
                    "--test-threads=1",
                ])
                .env("ABOX_AUDIT19_TX_INNER", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "inner audit19 tx failed:\n{}",
                String::from_utf8_lossy(&out.stdout)
            );
            return;
        }
        let base = std::env::temp_dir().join(format!("abox-audit19-tx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("etc/ddr")).unwrap();
        std::fs::write(base.join("etc/ddr/state"), b"old").unwrap();
        let mut tx = Tx::begin(&base).unwrap();
        std::env::set_var("ABOX_RS_ALLOW_FAULT", "1");
        std::env::set_var("ABOX_RS_FAULT", "enospc@write");
        let first = tx.write("etc/ddr/state", b"new", 0o600);
        std::env::remove_var("ABOX_RS_ALLOW_FAULT");
        std::env::remove_var("ABOX_RS_FAULT");
        assert!(first.is_err(), "fault must fail first write");
        let retry = tx.write("etc/ddr/state", b"new", 0o600);
        let _ = tx.rollback();
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            retry.is_ok(),
            "retry after persist failure poisoned: {retry:?}"
        );
    }
}

// DeepSeek shard-112 regression fixtures (RED on v205 main 84061e1).
#[cfg(test)]
mod deepseek112_tx {
    use super::*;
    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-ds112-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn ds_delete_missing_parent_creates_nothing() {
        let root = tmp("delparent");
        let mut tx = Tx::begin(&root).unwrap();
        tx.delete("a/b").unwrap();
        assert!(!root.join("a").exists(), "delete created parent dir a");
        tx.rollback().unwrap();
        assert!(!root.join("a").exists(), "rollback created parent dir a");
        unlink_rel(&root, "x/y").unwrap();
        assert!(!root.join("x").exists(), "unlink_rel created parent dir x");
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn ds_publish_symlinked_state_dir_deletes_nothing_outside() {
        let root = tmp("pubsymlink");
        let outside = tmp("pubsymlink-out");
        fs::write(outside.join(".xray-desired-config.json"), b"keep").unwrap();
        fs::write(outside.join(".xray-desired-publish-pending"), b"keep").unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("etc/ddr")).unwrap();
        // Live xray config absent: the NotFound branch must not
        // follow the symlinked etc/ddr and delete outside files.
        assert!(!publish_xray_desired(&root));
        assert!(outside.join(".xray-desired-config.json").exists());
        assert!(outside.join(".xray-desired-publish-pending").exists());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
    #[test]
    fn ds_publish_desired_removal_failure_is_reported() {
        let root = tmp("pubfail");
        // desired as a directory: removal must fail, publish must
        // report false and leave the pending marker.
        fs::create_dir_all(root.join("etc/ddr/.xray-desired-config.json")).unwrap();
        assert!(!publish_xray_desired(&root));
        assert!(root.join("etc/ddr/.xray-desired-publish-pending").exists());
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn ds_persist_post_rename_failure_keeps_backup() {
        // Fault env is process-global: run body in a child copy of
        // this test binary (same shape as audit19 fixture).
        if std::env::var_os("ABOX_DS112_INNER").is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .args([
                    "ds_persist_post_rename_failure_keeps_backup",
                    "--test-threads=1",
                ])
                .env("ABOX_DS112_INNER", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "inner ds112 failed:\n{}",
                String::from_utf8_lossy(&out.stdout)
            );
            return;
        }
        let root = tmp("persistpost");
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        fs::write(root.join("etc/ddr/state"), b"old").unwrap();
        let mut tx = Tx::begin(&root).unwrap();
        let journal = tx.journal.clone();
        // after-rename fault = rename landed, then Err (the same
        // shape as a post-rename dir fsync failure): ops.tsv on
        // disk already contains the op.
        std::env::set_var("ABOX_RS_ALLOW_FAULT", "1");
        std::env::set_var("ABOX_RS_FAULT", "enospc@after-rename");
        let first = tx.write("etc/ddr/state", b"new", 0o600);
        std::env::remove_var("ABOX_RS_ALLOW_FAULT");
        std::env::remove_var("ABOX_RS_FAULT");
        assert!(first.is_err());
        let backup = journal.join("backup/etc/ddr/state");
        let backup_kept = backup.exists();
        // Simulate crash: forget the Tx, recover() must roll back
        // from the kept backup, not fail on a missing one.
        std::mem::forget(tx);
        let recovered = recover(&root);
        let content = fs::read(root.join("etc/ddr/state")).unwrap();
        let _ = fs::remove_dir_all(&root);
        assert!(backup_kept, "backup deleted although ops.tsv persisted");
        assert!(recovered.is_ok(), "recover failed: {recovered:?}");
        assert_eq!(content, b"old");
    }
    #[test]
    fn v207_commit_post_rename_failure_never_rolls_back() {
        if std::env::var_os("ABOX_V207_TX_INNER").is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = std::process::Command::new(exe)
                .args([
                    "v207_commit_post_rename_failure_never_rolls_back",
                    "--test-threads=1",
                ])
                .env("ABOX_V207_TX_INNER", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "inner v207 tx failed:\n{}",
                String::from_utf8_lossy(&out.stdout)
            );
            return;
        }
        let root = tmp("commitpost");
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        fs::write(root.join("etc/ddr/state"), b"old").unwrap();
        let mut tx = Tx::begin(&root).unwrap();
        tx.write("etc/ddr/state", b"new", 0o600).unwrap();
        std::env::set_var("ABOX_RS_ALLOW_FAULT", "1");
        std::env::set_var("ABOX_RS_FAULT", "enospc@after-rename");
        let r = tx.commit();
        std::env::remove_var("ABOX_RS_ALLOW_FAULT");
        std::env::remove_var("ABOX_RS_FAULT");
        assert!(r.is_err(), "post-rename COMMIT failure must surface");
        // COMMIT landed: content stays new (no Drop rollback), and
        // recover() discards the committed journal.
        assert_eq!(fs::read(root.join("etc/ddr/state")).unwrap(), b"new");
        recover(&root).unwrap();
        assert_eq!(fs::read(root.join("etc/ddr/state")).unwrap(), b"new");
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod neon_ch_tests {
    use super::*;
    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-neon-ch-tx-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn h02_committed_tombstone_never_rolled_back() {
        let root = tmp("h02");
        fs::create_dir_all(root.join("etc/ddr/.tx")).unwrap();
        fs::write(root.join("etc/ddr/state"), "new").unwrap();
        // Crash mid-cleanup: COMMIT already deleted, ops/backup
        // remain, journal renamed to the committed tombstone.
        let j = root.join("etc/ddr/.tx/tx-123-456-abcdef.committed");
        fs::create_dir_all(j.join("backup/etc/ddr")).unwrap();
        fs::write(j.join("ops.tsv"), "etc/ddr/state\t1\t600\t0\t0\n").unwrap();
        fs::write(j.join("backup/etc/ddr/state"), "old").unwrap();
        recover(&root).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("etc/ddr/state")).unwrap(),
            "new"
        );
        assert!(!j.exists(), "tombstone must be deleted");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h13_commit_publishes_xray_desired_centrally() {
        let root = tmp("h13");
        let mut tx = Tx::begin(&root).unwrap();
        tx.write(
            "usr/local/etc/xray/config.json",
            b"{\"inbounds\":[]}\n",
            0o600,
        )
        .unwrap();
        tx.commit().unwrap();
        let desired = root.join("etc/ddr/.xray-desired-config.json");
        assert_eq!(
            fs::read_to_string(&desired).unwrap(),
            "{\"inbounds\":[]}\n",
            "Tx::commit must publish desired (H-13)"
        );
        // Deleting the live config clears desired.
        let mut tx = Tx::begin(&root).unwrap();
        tx.delete("usr/local/etc/xray/config.json").unwrap();
        tx.commit().unwrap();
        assert!(!desired.exists(), "desired must clear on config delete");
        let _ = fs::remove_dir_all(&root);
    }
}
