//! Phase5A service hosting: systemd units + OpenRC scripts matching
//! the Bash templates (07-core-deploy: Managed-by header, dedicated
//! abox-* user/group, UMask=0077, CAP_NET_BIND_SERVICE, log redirect
//! via /bin/sh -c, Restart=always, LimitNOFILE=1048576), plus core
//! rollback from retained history generations.
//!
//! Only the selected init family's files are written (Bash writes one
//! or the other; writing both pollutes the ownership manifest).
//! After writing, ownership is recorded via schema::record_family so
//! Bash and Rust agree on what uninstall may delete.

use crate::schema::{self, Init};
use crate::tx::{self, Tx};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;

pub struct CoreService {
    pub srv: &'static str,
    pub description: &'static str,
    pub user: &'static str,
    pub bin: &'static str,
    /// argv after the binary (systemd ExecStart + OpenRC command_args).
    pub args: &'static str,
    pub log: &'static str,
    pub caps_systemd: &'static str,
    pub caps_openrc: &'static str,
    /// Extra environment (Bash xray unit: geo dat lookup dir;
    /// without it geosite: rules cannot load). "" = none.
    pub env: &'static str,
}

/// Canonical init unit name for a core/registry name. The hy2
/// registry core runs as unit `hysteria` (etc/systemd/system/
/// hysteria.service, etc/init.d/hysteria) — never
/// `hysteria-server`, which no unit file has ever carried (N3).
pub fn unit_name(core: &str) -> Option<&'static str> {
    match core {
        "xray" => Some("xray"),
        "sing-box" => Some("sing-box"),
        "hy2" | "hysteria" => Some("hysteria"),
        "shadowsocks" => Some("shadowsocks"),
        _ => None,
    }
}

pub fn core_service(srv: &str) -> io::Result<CoreService> {
    Ok(match srv {
        "xray" => CoreService {
            srv: "xray",
            description: "A-Box Xray Service",
            user: "abox-xray",
            bin: "/usr/local/bin/xray",
            args: "run -config /usr/local/etc/xray/config.json",
            log: "/var/log/A-Box-xray.log",
            caps_systemd: "CAP_NET_BIND_SERVICE",
            caps_openrc: "^cap_net_bind_service",
            env: "XRAY_LOCATION_ASSET=/usr/local/share/xray",
        },
        "sing-box" => CoreService {
            srv: "sing-box",
            description: "A-Box sing-box Service",
            user: "abox-singbox",
            bin: "/usr/local/bin/sing-box",
            args: "run -c /etc/sing-box/config.json",
            log: "/var/log/A-Box-sing-box.log",
            caps_systemd: "CAP_NET_BIND_SERVICE",
            caps_openrc: "^cap_net_bind_service",
            env: "",
        },
        "hysteria" => CoreService {
            srv: "hysteria",
            description: "A-Box Hysteria 2 Service",
            user: "abox-hysteria",
            bin: "/usr/local/bin/hysteria",
            args: "server -c /etc/hysteria/config.yaml",
            log: "/var/log/A-Box-hysteria.log",
            caps_systemd: "CAP_NET_BIND_SERVICE",
            caps_openrc: "^cap_net_bind_service",
            env: "",
        },
        "shadowsocks" => CoreService {
            srv: "shadowsocks",
            description: "A-Box Shadowsocks Service",
            user: "abox-shadowsocks",
            bin: "/usr/local/bin/ssserver",
            args: "-c /etc/shadowsocks/config.json",
            log: "/var/log/A-Box-shadowsocks.log",
            caps_systemd: "CAP_NET_BIND_SERVICE",
            caps_openrc: "^cap_net_bind_service",
            env: "",
        },
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown service {other}"),
            ))
        }
    })
}

pub fn systemd_unit_args(svc: &CoreService, args: &str) -> String {
    let env_line = if svc.env.is_empty() {
        String::new()
    } else {
        format!("Environment=\"{}\"\n", svc.env)
    };
    format!(
        "# Managed by A-Box\n\
         [Unit]\n\
         Description={desc}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         User={user}\n\
         Group={user}\n\
         UMask=0077\n\
         CapabilityBoundingSet={caps}\n\
         AmbientCapabilities={caps}\n\
         {env_line}\
         ExecStart=/bin/sh -c 'exec {bin} {args} >>{log} 2>&1'\n\
         NoNewPrivileges=true\n\
         PrivateTmp=true\n\
         Restart=always\n\
         RestartSec=10\n\
         LimitNOFILE=1048576\n\
         LimitNPROC=1048576\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        desc = svc.description,
        user = svc.user,
        caps = svc.caps_systemd,
        bin = svc.bin,
        args = args,
        log = svc.log,
    )
}

pub fn openrc_script_args(svc: &CoreService, args: &str) -> String {
    let env_line = if svc.env.is_empty() {
        String::new()
    } else {
        format!("export {}\n", svc.env)
    };
    format!(
        "#!/sbin/openrc-run\n\
         # Managed by A-Box\n\
         {env_line}\
         description=\"{desc}\"\n\
         command=\"{bin}\"\n\
         command_args=\"{args}\"\n\
         command_background=\"yes\"\n\
         command_user=\"{user}:{user}\"\n\
         capabilities=\"{caps}\"\n\
         umask=077\n\
         output_log=\"{log}\"\n\
         error_log=\"{log}\"\n\
         pidfile=\"/run/{srv}.pid\"\n\
         depend() {{ need net; }}\n",
        desc = svc.description,
        bin = svc.bin,
        args = args,
        user = svc.user,
        caps = svc.caps_openrc,
        log = svc.log,
        srv = svc.srv,
    )
}

pub fn openrc_confd() -> &'static str {
    "rc_ulimit=\"-n 1048576\"\n"
}

/// Whitelist of service identities (mirrors live::ABOX_SERVICE_USERS;
/// duplicated so this module's pure argv builder stays testable).
pub const SERVICE_USERS: &[&str] = &[
    "abox-xray",
    "abox-singbox",
    "abox-hysteria",
    "abox-shadowsocks",
    "abox-argo",
    "abox-ui",
];

const NOLOGIN_SHELLS: &[&str] = &["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"];

/// Exact argv to create one whitelisted system identity (N-03).
/// `tool` is groupadd/addgroup (group) or useradd/adduser (user);
/// the user name must be on the whitelist and the shell a nologin
/// shell -- anything else is refused before any exec. The same
/// shapes are enforced again by live::validate_argv.
pub fn identity_create_argv(tool: &str, user: &str, shell: &str) -> io::Result<Vec<String>> {
    if !SERVICE_USERS.contains(&user) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to create non-whitelisted service user {user:?}"),
        ));
    }
    let v = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    Ok(match tool {
        "groupadd" => v(&["groupadd", "--system", user]),
        "addgroup" => v(&["addgroup", "-S", user]),
        "addgroup-debian" => v(&["addgroup", "--system", user]),
        "useradd" | "adduser" | "adduser-debian" => {
            if !NOLOGIN_SHELLS.contains(&shell) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing login shell {shell:?} for service user {user}"),
                ));
            }
            match tool {
                "useradd" => v(&[
                    "useradd",
                    "--system",
                    "--no-create-home",
                    "--home-dir",
                    "/nonexistent",
                    "--shell",
                    shell,
                    "--gid",
                    user,
                    user,
                ]),
                "adduser" => v(&["adduser", "-S", "-D", "-H", "-s", shell, "-G", user, user]),
                _ => v(&[
                    "adduser",
                    "--system",
                    "--no-create-home",
                    "--home",
                    "/nonexistent",
                    "--shell",
                    shell,
                    "--ingroup",
                    user,
                    user,
                ]),
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown identity tool {other:?}"),
            ))
        }
    })
}

fn parse_passwd_entry(text: &str, user: &str) -> Option<(u32, u32, String)> {
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 7 && f[0] == user {
            return Some((f[2].parse().ok()?, f[3].parse().ok()?, f[6].to_string()));
        }
    }
    None
}

fn parse_group_entry(text: &str, group: &str) -> Option<(u32, Vec<String>)> {
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 3 && f[0] == group {
            let members = if f.len() >= 4 {
                f[3].split(',').map(str::to_string).collect()
            } else {
                Vec::new()
            };
            return Some((f[2].parse().ok()?, members));
        }
    }
    None
}

fn read_etc(root: &Path, rel: &str) -> io::Result<String> {
    crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cannot read {rel} to verify service identity: {e}"),
            )
        })
}

fn is_alpine(root: &Path) -> bool {
    read_etc(root, "etc/os-release")
        .map(|t| t.lines().any(|l| l == "ID=alpine" || l == "ID=\"alpine\""))
        .unwrap_or(false)
}

/// Resolve an identity tool in trusted dirs only; the file must be
/// root-owned and not group/world-writable (same bar as
/// safe_open::resolve_trusted_program, checked here against root).
fn identity_tool(root: &Path, name: &str) -> Option<std::path::PathBuf> {
    identity_tool_owned_by(root, name, 0)
}

/// identity_tool with the required owner explicit. Production
/// always passes 0 (above); the parameter exists so tests can
/// exercise the search order / logical-path binding with a fake
/// tool owned by the test euid -- a non-root CI runner cannot
/// create the root-owned fixture the production bar demands,
/// and asserting only the refusal there would leave the success
/// path untested exactly where CI runs.
fn identity_tool_owned_by(root: &Path, name: &str, owner_uid: u32) -> Option<std::path::PathBuf> {
    for dir in ["usr/sbin", "sbin", "usr/bin", "bin"] {
        let p = root.join(dir).join(name);
        // B-S04: do not follow a planted symlink to a
        // root-owned file elsewhere.
        if let Ok(m) = fs::symlink_metadata(&p) {
            if m.is_file()
                && !m.file_type().is_symlink()
                && m.uid() == owner_uid
                && m.permissions().mode() & 0o111 != 0
                && m.permissions().mode() & 0o022 == 0
            {
                // Production root: exec the logical absolute path.
                return Some(std::path::PathBuf::from(format!("/{dir}/{name}")));
            }
        }
    }
    None
}

/// DS107-1: `prog` is the absolute path identity_tool validated
/// (root-owned, non-writable, trusted dir); exec exactly that
/// file. Passing the bare name re-resolved through
/// safe_open::TRUSTED_DIRS, whose order differs (it also checks
/// /usr/local/* first), so a different same-named tool than the
/// validated one could run.
fn run_identity_argv(prog: &Path, argv: &[String]) -> io::Result<()> {
    let prog_str = prog.to_string_lossy().into_owned();
    let mut refs: Vec<&str> = vec![&prog_str];
    refs.extend(argv[1..].iter().map(String::as_str));
    crate::apply::live::validate_argv(&refs)?;
    let (code, _out, err) = crate::safe_open::run_bounded(
        &prog_str,
        &refs[1..],
        None,
        std::time::Duration::from_secs(30),
        64 * 1024,
        64 * 1024,
    )?;
    if code != 0 {
        return Err(io::Error::other(format!(
            "{} failed (rc={code}): {}",
            argv.join(" "),
            String::from_utf8_lossy(&err).trim()
        )));
    }
    Ok(())
}

/// DS107-3 compensation: remove a just-created service user
/// whose ownership record (or post-create validation) failed,
/// so a retry recreates + records it instead of finding an
/// existing unrecorded account forever. Best-effort: the caller
/// reports both errors when this also fails.
fn delete_created_user(root: &Path, user: &str) -> io::Result<()> {
    for name in ["userdel", "deluser"] {
        if let Some(prog) = identity_tool(root, name) {
            return run_identity_argv(&prog, &[name.to_string(), user.to_string()]);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no userdel/deluser to roll back created service user {user}"),
    ))
}

fn pick_shell(root: &Path) -> io::Result<&'static str> {
    for shell in NOLOGIN_SHELLS {
        let p = root.join(shell.trim_start_matches('/'));
        if fs::symlink_metadata(&p)
            .map(|m| {
                m.is_file() && !m.file_type().is_symlink() && m.permissions().mode() & 0o111 != 0
            })
            .unwrap_or(false)
        {
            return Ok(shell);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no nologin shell (/usr/sbin/nologin, /sbin/nologin, /bin/false) found; \
         refusing to create a service user with a login shell",
    ))
}

/// Record a self-created user for uninstall cleanup (Bash
/// .created-service-users, name:uid lines, 0600, symlink-refused).
fn record_created_user(root: &Path, user: &str, uid: u32) -> io::Result<String> {
    let rel = "etc/ddr/.created-service-users";
    let path = root.join(rel);
    if let Ok(m) = fs::symlink_metadata(&path) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel} is a symlink/non-regular file; refusing"),
            ));
        }
    }
    // DS107-2: only a missing record starts empty. Any other
    // read failure (corrupt UTF-8, over cap, I/O) must abort:
    // treating it as empty overwrote every previously recorded
    // user, losing their uninstall ownership record.
    let mut lines: Vec<String> =
        match crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES) {
            Ok(t) => t.lines().map(str::to_string).collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                "cannot read {rel} to record service user {user}; refusing to overwrite it: {e}"
            ),
                ))
            }
        };
    let entry = format!("{user}:{uid}");
    // Upgrade a legacy bare-name line to the uid-bound form.
    for l in lines.iter_mut() {
        if l == user {
            *l = entry.clone();
        }
    }
    if !lines.iter().any(|l| l == &entry) {
        lines.push(entry);
    }
    crate::safe_open::ensure_state_dir(root)?;
    tx::atomic_write(&path, format!("{}\n", lines.join("\n")).as_bytes(), 0o600)?;
    Ok(rel.to_string())
}

/// Ensure the abox-* system group+user for one core exist and are
/// sane (N-03): whitelisted name, uid/gid != 0, nologin shell,
/// primary group (or membership) correct. Idempotent: an existing
/// sane identity is left untouched; an existing INSANE one (root
/// uid, login shell, wrong group) fails closed instead of being
/// silently used or rewritten. Production root only -- a sandbox
/// root must never create host accounts; returns the group id when
/// known (production) for log ownership.
pub fn ensure_service_identity(
    root: &Path,
    svc: &CoreService,
) -> io::Result<(Option<u32>, Vec<String>)> {
    ensure_identity_for_user(root, svc.user)
}

/// H-18: argo/cloudflared identity. Same fail-closed rules as
/// the core identities (whitelisted name, uid/gid != 0, nologin
/// shell, own group); an existing insane abox-argo (e.g. a
/// foreign account with a login shell) refuses the deploy
/// instead of being silently used. Production root only.
pub fn ensure_argo_identity(root: &Path) -> io::Result<(Option<u32>, Vec<String>)> {
    ensure_identity_for_user(root, "abox-argo")
}

/// A-UI panel identity. Same fail-closed rules; created by
/// `ui install` so a-ui.service can start and the core socket
/// peer check has a real uid to pin. Recorded in
/// .created-service-users like the core identities, so the
/// full uninstall removes it; `ui uninstall` alone keeps it
/// (same convention as core service users on partial removal).
pub fn ensure_ui_identity(root: &Path) -> io::Result<(Option<u32>, Vec<String>)> {
    ensure_identity_for_user(root, "abox-ui")
}

fn ensure_identity_for_user(root: &Path, user: &str) -> io::Result<(Option<u32>, Vec<String>)> {
    if root != Path::new("/") {
        return Ok((None, Vec::new()));
    }
    let alpine = is_alpine(root);
    // Group first.
    let group_text = read_etc(root, "etc/group")?;
    let gid = match parse_group_entry(&group_text, user) {
        Some((gid, _)) => {
            if gid == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("service group {user} has gid 0; refusing"),
                ));
            }
            gid
        }
        None => {
            let (prog, argv) = if let Some(prog) = identity_tool(root, "groupadd") {
                (prog, identity_create_argv("groupadd", user, "")?)
            } else if let Some(prog) = identity_tool(root, "addgroup") {
                let kind = if alpine {
                    "addgroup"
                } else {
                    "addgroup-debian"
                };
                (prog, identity_create_argv(kind, user, "")?)
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "no groupadd/addgroup to create service group {user}; \
                         create it manually (system group, nologin user {user}) and retry"
                    ),
                ));
            };
            run_identity_argv(&prog, &argv)?;
            let text = read_etc(root, "etc/group")?;
            match parse_group_entry(&text, user) {
                Some((gid, _)) if gid != 0 => gid,
                _ => {
                    return Err(io::Error::other(format!(
                        "service group {user} still absent after creation attempt"
                    )))
                }
            }
        }
    };
    // Then the user.
    let passwd_text = read_etc(root, "etc/passwd")?;
    let mut notes = Vec::new();
    let validate = |uid: u32, pgid: u32, shell: &str, root: &Path| -> io::Result<()> {
        if uid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("service user {user} has uid 0; refusing"),
            ));
        }
        if !NOLOGIN_SHELLS.contains(&shell) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "service user {user} has login shell {shell:?}; refusing \
                     (expected a nologin shell)"
                ),
            ));
        }
        if pgid != gid {
            let members = read_etc(root, "etc/group")
                .ok()
                .and_then(|t| parse_group_entry(&t, user))
                .map(|(_, m)| m)
                .unwrap_or_default();
            if !members.iter().any(|m| m == user) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "service user {user} is not in group {user} (primary gid {pgid} != {gid}); refusing"
                    ),
                ));
            }
        }
        Ok(())
    };
    match parse_passwd_entry(&passwd_text, user) {
        Some((uid, pgid, shell)) => validate(uid, pgid, &shell, root)?,
        None => {
            let shell = pick_shell(root)?;
            let (prog, argv) = if let Some(prog) = identity_tool(root, "useradd") {
                (prog, identity_create_argv("useradd", user, shell)?)
            } else if let Some(prog) = identity_tool(root, "adduser") {
                let kind = if alpine { "adduser" } else { "adduser-debian" };
                (prog, identity_create_argv(kind, user, shell)?)
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "no useradd/adduser to create service user {user}; \
                         create it manually (system user, nologin, group {user}) and retry"
                    ),
                ));
            };
            run_identity_argv(&prog, &argv)?;
            // DS107-3 + v207: from here the account may exist.
            // EVERY post-create step (re-read, parse, validate,
            // record) goes through the rollback path; a read/parse
            // failure used to leak an unrecorded account that a
            // retry then treated as pre-existing forever.
            let recorded = (|| -> io::Result<(u32, String)> {
                let text = read_etc(root, "etc/passwd")?;
                let (uid, pgid, shell_now) = parse_passwd_entry(&text, user).ok_or_else(|| {
                    io::Error::other(format!(
                        "service user {user} still absent after creation attempt"
                    ))
                })?;
                validate(uid, pgid, &shell_now, root)?;
                let rel = record_created_user(root, user, uid)?;
                Ok((uid, rel))
            })();
            let (uid, recorded) = match recorded {
                Ok((uid, rel)) => (uid, Ok(rel)),
                Err(e) => (0, Err(e)),
            };
            match recorded {
                Ok(rel) => notes.push(rel),
                Err(e) => {
                    return Err(match delete_created_user(root, user) {
                        Ok(()) => io::Error::new(
                            e.kind(),
                            format!(
                                "{e}; created service user {user} rolled back, fix the cause and retry"
                            ),
                        ),
                        Err(de) => io::Error::new(
                            e.kind(),
                            format!(
                                "{e}; ALSO failed to roll back created service user {user}: {de}; remove it manually or record it in etc/ddr/.created-service-users"
                            ),
                        ),
                    });
                }
            }
            notes.push(format!("created service user {user} (uid {uid})"));
        }
    }
    Ok((Some(gid), notes))
}

/// Pre-create the core log file (N-03): root:<group> 0660 in
/// production, 0660 in a sandbox root. Symlink / non-regular /
/// hard-linked logs are refused (never chown/chmod through them);
/// an existing regular log keeps its contents (append-open).
pub fn ensure_service_log(root: &Path, svc: &CoreService, gid: Option<u32>) -> io::Result<String> {
    let rel = svc.log.trim_start_matches('/');
    // H-15: var/log created 0755 exact, symlink ancestors/leaf
    // refused; an existing dir keeps its platform mode (the
    // traverse check below still applies in production).
    let dir = crate::safe_open::ensure_dir_mode(
        root,
        "var/log",
        &crate::safe_open::EnsureDir {
            mode: 0o755,
            chmod_existing: false,
            chown_root: false,
        },
    )
    .map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("var/log is a symlink/non-directory; refusing to pre-create service logs: {e}"),
        )
    })?;
    if root == Path::new("/") {
        // The service user must be able to traverse /var/log to
        // reach its log; a 0700 root-owned dir would restart-loop
        // exactly like a missing log file.
        let m = fs::metadata(&dir)?;
        let mode = m.permissions().mode();
        let traversable =
            mode & 0o001 != 0 || gid.is_some_and(|g| m.gid() == g && mode & 0o010 != 0);
        if !traversable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "/var/log (mode {:o}) is not traversable by {}; refusing",
                    mode & 0o777,
                    svc.user
                ),
            ));
        }
    }
    let path = root.join(rel);
    // DS107-8: O_NONBLOCK so a planted FIFO cannot hang the
    // append-open before the regular-file check below rejects it
    // (same pattern as ensure_argo_log and safe_open).
    let f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o660)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cannot pre-create service log {rel} (symlink refused): {e}"),
            )
        })?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "service log {rel} is not a singly-linked regular file (nlink={}); refusing",
                m.nlink()
            ),
        ));
    }
    if root == Path::new("/") {
        let gid = gid.ok_or_else(|| {
            io::Error::other(format!(
                "service group {} unknown; cannot own log {rel}",
                svc.user
            ))
        })?;
        if unsafe { libc::fchown(f.as_raw_fd(), 0, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe { libc::fchmod(f.as_raw_fd(), 0o660) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rel.to_string())
}

/// H-18: pre-create one argo unit log etc/ddr/{unit}.log as
/// root:abox-argo 0660 (production) / 0660 (sandbox), so the
/// de-privileged cloudflared can append under both init
/// systems: systemd opens StandardOutput=append: as root, but
/// OpenRC's output_log is opened for command_user. Migrates a
/// legacy root-owned 0600 log in place (contents kept).
/// Symlink / non-regular / hard-linked logs are refused.
pub fn ensure_argo_log(root: &Path, unit: &str, gid: Option<u32>) -> io::Result<String> {
    if !matches!(unit, "argo" | "argo-vmess" | "argo-vless" | "a-ui-tunnel") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown argo unit {unit}"),
        ));
    }
    crate::safe_open::ensure_state_dir(root)?;
    let rel = format!("etc/ddr/{unit}.log");
    let path = root.join(&rel);
    let f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o660)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cannot pre-create argo log {rel} (symlink refused): {e}"),
            )
        })?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "argo log {rel} is not a singly-linked regular file (nlink={}); refusing",
                m.nlink()
            ),
        ));
    }
    if root == Path::new("/") {
        let gid = gid.ok_or_else(|| {
            io::Error::other(format!(
                "service group abox-argo unknown; cannot own log {rel}"
            ))
        })?;
        if unsafe { libc::fchown(f.as_raw_fd(), 0, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe { libc::fchmod(f.as_raw_fd(), 0o660) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rel)
}

/// H-18 migration guard: an existing argo unit file that does
/// not carry the A-Box managed marker is foreign (hand-written
/// or another tool's) and must not be overwritten by a
/// redeploy. A managed legacy unit (root, no User=) is ours
/// and is rewritten de-privileged by the deploy path.
/// Returns Ok(true) when a legacy managed unit is present.
pub fn check_argo_unit_ours(root: &Path, rel: &str) -> io::Result<bool> {
    let path = root.join(rel);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{rel} is a symlink/non-regular file; refusing to overwrite"),
        )),
        Ok(_) => {
            let text =
                crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)?;
            if text.contains("# Managed by A-Box") {
                Ok(true)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{rel} exists without the A-Box managed marker (foreign unit); refusing to overwrite -- remove it manually and re-run"
                    ),
                ))
            }
        }
    }
}

/// Write units for `cores` under the chosen init family in one Tx,
/// then record ownership for each family. Returns changed rel paths
/// plus ownership notes. Live daemon-reload/enable/start is the
/// caller's executor step (live::systemctl/openrc).
pub fn apply_units(root: &Path, cores: &[&str], init: Init) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    // N-03: identity + log pre-creation BEFORE any unit is written.
    // A unit naming a nonexistent User=abox-* (217/USER) or a log
    // the service user cannot create in root-owned /var/log is a
    // restart loop; failing here, before the Tx, is fail-closed.
    let mut changed = Vec::new();
    for core in cores {
        let svc = core_service(core)?;
        let (gid, notes) = ensure_service_identity(root, &svc)?;
        changed.extend(notes);
        changed.push(ensure_service_log(root, &svc, gid)?);
    }
    // v230 C11: cn-on SS unit points at ss-cn(-hktwmo).acl;
    // guarantee that file exists (derive it) before writing a
    // unit that would crash-loop on a missing --acl file.
    // Underivable (geo absent) fails closed before any write.
    let mut derived_acl: Option<(String, Vec<u8>)> = None;
    if cores.contains(&"shadowsocks") && schema::cn_block_state(root) == "true" {
        let policy = schema::load_policy(root);
        let acl_rel = crate::cnblock::ss_acl_rel(&policy);
        if !root.join(acl_rel).is_file() {
            let (files, _summary) = crate::cnblock::derived_files(root, "usr/local/share/xray")
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("ss cn-block ACL {acl_rel} missing and underivable: {e}"),
                    )
                })?;
            derived_acl = files.into_iter().find(|(rel, _)| rel == acl_rel);
            if derived_acl.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("ss cn-block ACL {acl_rel} missing and underivable"),
                ));
            }
        }
    }
    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<()> {
        if cores.contains(&"shadowsocks") {
            tx.write(
                crate::cnblock::SS_BASE_ACL_REL,
                crate::cnblock::ss_base_acl_text().as_bytes(),
                0o644,
            )?;
            if let Some((rel, data)) = &derived_acl {
                tx.write(rel, data, 0o644)?;
            }
        }
        for core in cores {
            let svc = core_service(core)?;
            // shadowsocks cn-block: --acl wiring comes from policy at
            // unit-write time (sync_configs rewires existing units).
            let args_owned;
            let args: &str = if svc.srv == "shadowsocks" {
                // v207: unknown (corrupt/unreadable) policy must not
                // read as disabled and silently drop --acl.
                if schema::cn_block_state(root) == "unknown" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "cn-block policy is unreadable/corrupt; refusing to rewrite shadowsocks unit (would drop --acl)",
                    ));
                }
                let policy = schema::load_policy(root);
                if schema::policy_enabled(&policy) {
                    let acl = if schema::policy_bool(&policy, "block_hktwmo", false) {
                        "/etc/ddr/cn-block/ss-cn-hktwmo.acl"
                    } else {
                        "/etc/ddr/cn-block/ss-cn.acl"
                    };
                    args_owned = format!("{} --acl {acl}", svc.args);
                    &args_owned
                } else {
                    // v229 B3: private-only base ACL stays wired.
                    args_owned = format!("{} --acl /etc/ddr/cn-block/ss-base.acl", svc.args);
                    &args_owned
                }
            } else {
                svc.args
            };
            match init {
                Init::Systemd => {
                    let rel = format!("etc/systemd/system/{}.service", svc.srv);
                    tx.write(&rel, systemd_unit_args(&svc, args).as_bytes(), 0o644)?;
                    changed.push(rel);
                }
                Init::OpenRc => {
                    let rel = format!("etc/conf.d/{}", svc.srv);
                    tx.write(&rel, openrc_confd().as_bytes(), 0o644)?;
                    changed.push(rel);
                    let rel2 = format!("etc/init.d/{}", svc.srv);
                    tx.write(&rel2, openrc_script_args(&svc, args).as_bytes(), 0o755)?;
                    changed.push(rel2);
                }
            }
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            return Err(crate::tx::err_with_rollback(e, tx.rollback()));
        }
    }
    // B-C24: bound unit log growth where logrotate exists.
    if root.join("etc/logrotate.d").is_dir() {
        let cfg = "# Managed by A-Box\n/var/log/A-Box-*.log {\n    size 10M\n    rotate 3\n    missingok\n    notifempty\n    copytruncate\n}\n";
        match tx::atomic_write(&root.join("etc/logrotate.d/abox"), cfg.as_bytes(), 0o644) {
            Ok(()) => changed.push("etc/logrotate.d/abox".into()),
            Err(e) => changed.push(format!("logrotate config failed: {e}")),
        }
    }
    for core in cores {
        // Ownership recording can fail on a drifted tree (symlink,
        // world-writable); surface it, units are already committed
        // and re-running record after fixing the tree converges.
        let notes = schema::record_family(root, core, init)?;
        changed.extend(notes);
    }
    Ok(changed)
}

/// Retained history generations for a core:
/// etc/ddr/core-history/<core>/<sha16>/binary (+ optional version file).
pub fn history_generations(root: &Path, core: &str) -> Vec<(String, Option<String>)> {
    // B-C24: core is a path component; whitelist it.
    if core_service(core).is_err() {
        return Vec::new();
    }
    let dir = root.join(format!("etc/ddr/core-history/{core}"));
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.path().join("binary").is_file() {
                let version = crate::safe_open::read_capped_string(
                    e.path().join("version"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
                out.push((name, version));
            }
        }
    }
    out.sort();
    out
}

/// DS107-4/5: resolve a rollback selector. An exact version
/// label wins (even a short one like "v2", and even when it is
/// also a sha prefix of another generation); otherwise the
/// selector is a sha16 prefix and must be >=4 chars (N-30: an
/// empty/short prefix matches everything). Either way the match
/// must be unique -- silently taking the sorted-first of several
/// candidates rolls back to the wrong generation.
fn select_generation<'a>(
    gens: &'a [(String, Option<String>)],
    core: &str,
    sel: &str,
) -> io::Result<&'a (String, Option<String>)> {
    let by_version: Vec<_> = gens
        .iter()
        .filter(|(_, ver)| ver.as_deref() == Some(sel))
        .collect();
    if by_version.len() == 1 {
        return Ok(by_version[0]);
    }
    if by_version.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "rollback selector {sel:?} matches {} {core} generations by version label; use a sha16 prefix",
                by_version.len()
            ),
        ));
    }
    if sel.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("rollback selector {sel:?} too short (need >=4 chars or a version label)"),
        ));
    }
    let by_prefix: Vec<_> = gens
        .iter()
        .filter(|(sha, _)| sha.starts_with(sel))
        .collect();
    match by_prefix.len() {
        1 => Ok(by_prefix[0]),
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no history generation matching {sel:?} for {core}"),
        )),
        n => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "rollback selector {sel:?} matches {n} {core} generations; use a longer sha16 prefix"
            ),
        )),
    }
}

/// DS107-6: a history binary must be a complete ELF executable
/// for this host, not just carry the 4-byte magic (a truncated
/// "\x7fELF" file passed before and overwrote the core). Checks
/// the ident, class/data/version, ET_EXEC/ET_DYN, e_machine
/// against the host arch, header size, and that the program
/// header table lies inside the file. When the generation dir
/// is named by sha16 (the retain path's naming), the content
/// hash must match the name, binding bytes to generation.
fn validate_history_elf(bytes: &[u8], gen_name: &str) -> io::Result<String> {
    let bad = |why: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("history binary is not a complete host ELF ({why}); refusing rollback"),
        )
    };
    if bytes.len() < 52 || &bytes[..4] != b"\x7fELF" {
        return Err(bad("truncated header"));
    }
    let class = bytes[4]; // 1=32-bit, 2=64-bit
    let data = bytes[5]; // 1=little-endian, 2=big-endian
    if !matches!(class, 1 | 2) || !matches!(data, 1 | 2) || bytes[6] != 1 {
        return Err(bad("bad EI_CLASS/EI_DATA/EI_VERSION"));
    }
    // v207: class/endianness must match this host, not merely be
    // individually valid (32-bit/BE with host e_machine cannot run).
    let want_class = if cfg!(target_pointer_width = "64") {
        2
    } else {
        1
    };
    let want_data = if cfg!(target_endian = "little") { 1 } else { 2 };
    if class != want_class || data != want_data {
        return Err(bad("ELF class/endianness does not match host"));
    }
    let u16_at = |off: usize| -> u16 {
        let b = [bytes[off], bytes[off + 1]];
        if data == 1 {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let u32_at = |off: usize| -> u32 {
        let b = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
        if data == 1 {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    if !matches!(u16_at(16), 2 | 3) {
        return Err(bad("e_type is not ET_EXEC/ET_DYN"));
    }
    let host_machine: Option<u16> = match std::env::consts::ARCH {
        "x86_64" => Some(62),
        "x86" => Some(3),
        "aarch64" => Some(183),
        "arm" => Some(40),
        "riscv64" => Some(243),
        "s390x" => Some(22),
        "powerpc64" => Some(21),
        "loongarch64" => Some(258),
        _ => None,
    };
    if let Some(want) = host_machine {
        if u16_at(18) != want {
            return Err(bad("e_machine does not match host arch"));
        }
    }
    if u32_at(20) != 1 {
        return Err(bad("e_version != 1"));
    }
    let (ehsize_want, phentsize_want) = if class == 2 { (64u16, 56u16) } else { (52, 32) };
    let (phoff, ehsize, phentsize, phnum): (u64, u16, u16, u16) = if class == 2 {
        if bytes.len() < 64 {
            return Err(bad("truncated 64-bit header"));
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[32..40]);
        let phoff = if data == 1 {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        };
        (phoff, u16_at(52), u16_at(54), u16_at(56))
    } else {
        (u32_at(28) as u64, u16_at(40), u16_at(42), u16_at(44))
    };
    if ehsize != ehsize_want || phentsize != phentsize_want {
        return Err(bad("bad e_ehsize/e_phentsize"));
    }
    // PN_XNUM (0xffff) stores the real count in section header 0;
    // a core binary never needs it, and guessing is not allowed.
    if phnum == 0 || phnum == 0xffff {
        return Err(bad("no usable program header count"));
    }
    let ph_end = phoff
        .checked_add((phnum as u64) * (phentsize as u64))
        .ok_or_else(|| bad("program header table overflows"))?;
    if phoff < ehsize as u64 || ph_end > bytes.len() as u64 {
        return Err(bad("program header table outside file"));
    }
    // v207: parse program headers; a header-only truncated ELF
    // must not install. Require >=1 PT_LOAD with a non-empty file
    // range inside the file, and every file-backed segment type
    // (LOAD/DYNAMIC/INTERP/NOTE) in range.
    let u64_at = |off: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[off..off + 8]);
        if data == 1 {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };
    // B-C24: entry point must be non-zero and inside an
    // executable PT_LOAD; p_memsz >= p_filesz; PT_INTERP must
    // be a NUL-terminated absolute path inside the file.
    let e_entry: u64 = if class == 2 {
        u64_at(24)
    } else {
        u32_at(24) as u64
    };
    if e_entry == 0 {
        return Err(bad("e_entry is zero"));
    }
    let mut loadable = false;
    let mut entry_ok = false;
    for i in 0..phnum as u64 {
        let off = (phoff + i * phentsize as u64) as usize;
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if class == 2 {
            (
                u32_at(off),
                u32_at(off + 4),
                u64_at(off + 8),
                u64_at(off + 16),
                u64_at(off + 32),
                u64_at(off + 40),
            )
        } else {
            (
                u32_at(off),
                u32_at(off + 24),
                u32_at(off + 4) as u64,
                u32_at(off + 8) as u64,
                u32_at(off + 16) as u64,
                u32_at(off + 20) as u64,
            )
        };
        if p_memsz < p_filesz {
            return Err(bad("p_memsz < p_filesz"));
        }
        if (1..=4).contains(&p_type) && p_filesz > 0 {
            match p_offset.checked_add(p_filesz) {
                Some(end) if end <= bytes.len() as u64 => {}
                _ => return Err(bad("program segment outside file")),
            }
            if p_type == 1 {
                loadable = true;
                if p_flags & 1 != 0
                    && e_entry >= p_vaddr
                    && e_entry < p_vaddr.saturating_add(p_memsz)
                {
                    entry_ok = true;
                }
            }
            if p_type == 3 {
                let seg = &bytes[p_offset as usize..(p_offset + p_filesz) as usize];
                if seg.first() != Some(&b'/') || seg.last() != Some(&0) {
                    return Err(bad("PT_INTERP is not an absolute NUL-terminated path"));
                }
            }
        }
    }
    if !loadable {
        return Err(bad("no loadable PT_LOAD segment"));
    }
    if !entry_ok {
        return Err(bad("e_entry outside executable PT_LOAD"));
    }
    let sha = tx::sha256_hex(bytes);
    if gen_name.len() == 16
        && gen_name.bytes().all(|b| b.is_ascii_hexdigit())
        && !sha.starts_with(&gen_name.to_ascii_lowercase())
    {
        return Err(bad("content sha256 does not match generation name"));
    }
    Ok(sha)
}

/// Roll a core binary back to a retained generation (by sha16 prefix
/// or version label; default: the only/newest-by-mtime generation).
/// The current binary is itself retained first, so rollback is
/// reversible. Ownership is re-recorded afterwards.
pub fn rollback_core(
    root: &Path,
    core: &str,
    selector: Option<&str>,
    init: Init,
) -> io::Result<Vec<String>> {
    let svc = core_service(core)?;
    let bin_rel = svc.bin.trim_start_matches('/');
    // v207: recover FIRST (Tx::begin runs recover) and keep the
    // tx open: recovery can modify/delete history/current, so
    // snapshots taken before it may install a recovered-away
    // generation or no-op without recovering.
    let mut tx = Tx::begin(root)?;
    let gens = history_generations(root, core);
    if gens.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no retained history for {core}"),
        ));
    }
    let chosen = match selector {
        Some(sel) => select_generation(&gens, core, sel)?,
        None => {
            // Newest by mtime; v207: metadata failure aborts
            // instead of silently picking an arbitrary generation.
            let mut best: Option<(&(String, Option<String>), std::time::SystemTime)> = None;
            for g in &gens {
                let mtime =
                    fs::metadata(root.join(format!("etc/ddr/core-history/{core}/{}/binary", g.0)))
                        .and_then(|m| m.modified())
                        .map_err(|e| {
                            io::Error::new(
                                e.kind(),
                                format!("cannot stat history generation {}: {e}", g.0),
                            )
                        })?;
                if best.is_none_or(|(_, t)| mtime > t) {
                    best = Some((g, mtime));
                }
            }
            best.map(|(g, _)| g).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no retained history for {core}"),
                )
            })?
        }
    };
    let hist_rel = format!("etc/ddr/core-history/{core}/{}/binary", chosen.0);
    let bytes =
        crate::safe_open::read_capped(root.join(&hist_rel), crate::safe_open::CAP_LARGE_BYTES)?;
    let new_sha = validate_history_elf(&bytes, &chosen.0)?;
    // DS107-7: read the current binary once, before any write.
    // Missing is fine (nothing to retain); any other failure
    // aborts instead of silently skipping the retain step and
    // reporting a reversible rollback that is not. (The Tx
    // journal also refuses non-regular/oversized targets, but
    // relying on that left the error late and opaque, and a
    // transient read failure could still slip past it.)
    let current = match crate::safe_open::read_capped(
        root.join(bin_rel),
        crate::safe_open::CAP_LARGE_BYTES,
    ) {
        Ok(cur) => Some(cur),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!(
                "cannot read current {core} binary {bin_rel} to retain it; refusing rollback: {e}"
            ),
            ))
        }
    };
    // N-30: rolling back to the running binary is a no-op, not a
    // "rolled back" success.
    if let Some(cur) = &current {
        if tx::sha256_hex(cur) == new_sha {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{core} already runs generation {} (sha256={new_sha}); nothing to roll back",
                    chosen.0
                ),
            ));
        }
    }
    let mut notes = Vec::new();
    let r = (|| -> io::Result<()> {
        if let Some(old) = &current {
            let old_sha = tx::sha256_hex(old);
            if old_sha != new_sha {
                let rel = format!("etc/ddr/core-history/{core}/{}/binary", &old_sha[..16]);
                tx.write(&rel, old, 0o755)?;
                // B-C24: stale version label in the same
                // generation dir must not describe new bytes.
                let vrel = format!("etc/ddr/core-history/{core}/{}/version", &old_sha[..16]);
                if root.join(&vrel).exists() {
                    tx.delete(&vrel)?;
                }
                notes.push(format!("retained current as {rel}"));
            }
        }
        tx.write(bin_rel, &bytes, 0o755)?;
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            return Err(crate::tx::err_with_rollback(e, tx.rollback()));
        }
    }
    // tx.write already lands 0o755; no post-commit chmod (it
    // followed symlinks and raced the commit).
    notes.push(format!(
        "rolled back {core} to generation {} sha256={new_sha}",
        chosen.0
    ));
    notes.extend(schema::record_family(root, core, init)?);
    Ok(notes)
}

#[cfg(test)]
mod v202_argo_tests {
    use super::*;

    fn sandbox(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("abox-v202-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc/ddr")).unwrap();
        d
    }

    #[test]
    fn argo_identity_whitelisted_and_sandbox_noop() {
        assert!(SERVICE_USERS.contains(&"abox-argo"));
        let argv = identity_create_argv("useradd", "abox-argo", "/usr/sbin/nologin").unwrap();
        assert!(argv.iter().any(|a| a == "abox-argo"));
        // Sandbox root must never create host accounts.
        let root = sandbox("ident");
        let (gid, notes) = ensure_argo_identity(&root).unwrap();
        assert!(gid.is_none() && notes.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn argo_log_precreate_and_legacy_migration() {
        let root = sandbox("log");
        // Legacy root-era log: 0600 with content.
        let log = root.join("etc/ddr/argo-vmess.log");
        fs::write(&log, "old banner\n").unwrap();
        fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).unwrap();
        let rel = ensure_argo_log(&root, "argo-vmess", None).unwrap();
        assert_eq!(rel, "etc/ddr/argo-vmess.log");
        let m = fs::metadata(&log).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o660);
        assert_eq!(fs::read_to_string(&log).unwrap(), "old banner\n");
        // Symlink log refused.
        let link = root.join("etc/ddr/argo.log");
        std::os::unix::fs::symlink(&log, &link).unwrap();
        assert!(ensure_argo_log(&root, "argo", None).is_err());
        assert!(ensure_argo_log(&root, "bogus", None).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn argo_unit_foreign_refused_legacy_ours() {
        let root = sandbox("unit");
        fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
        let rel = "etc/systemd/system/argo.service";
        assert!(!check_argo_unit_ours(&root, rel).unwrap());
        fs::write(root.join(rel), "[Service]\nExecStart=/bin/true\n").unwrap();
        assert!(check_argo_unit_ours(&root, rel).is_err());
        fs::write(
            root.join(rel),
            "# Managed by A-Box\n[Service]\nExecStart=/usr/local/bin/cloudflared tunnel run\n",
        )
        .unwrap();
        assert!(check_argo_unit_ours(&root, rel).unwrap());
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod ds107_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn root(name: &str) -> std::path::PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let r = std::env::temp_dir().join(format!("abox-ds107-{name}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        r
    }
    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    /// Minimal complete 64-bit LE host ELF header + filler.
    fn elf(tag: u8) -> Vec<u8> {
        let mut b = vec![tag; 128];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // little-endian
        b[6] = 1; // EI_VERSION
        b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        let machine: u16 = match std::env::consts::ARCH {
            "x86_64" => 62,
            "aarch64" => 183,
            "arm" => 40,
            "x86" => 3,
            "riscv64" => 243,
            "s390x" => 22,
            "powerpc64" => 21,
            "loongarch64" => 258,
            _ => 62,
        };
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[24..32].copy_from_slice(&64u64.to_le_bytes()); // e_entry in PT_LOAD
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
                                                        // One PT_LOAD covering the whole file (v207 segment gate).
        b[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type=PT_LOAD
        b[68..72].copy_from_slice(&5u32.to_le_bytes()); // p_flags=R+X
        b[72..80].copy_from_slice(&0u64.to_le_bytes());
        b[80..96].copy_from_slice(&[0u8; 16]); // p_vaddr/p_paddr
        b[96..104].copy_from_slice(&128u64.to_le_bytes()); // p_filesz
        b[104..112].copy_from_slice(&128u64.to_le_bytes()); // p_memsz
        b
    }
    fn gen(root: &Path, name: &str, bytes: &[u8], version: Option<&str>) {
        write(
            root,
            &format!("etc/ddr/core-history/xray/{name}/binary"),
            bytes,
        );
        if let Some(v) = version {
            write(
                root,
                &format!("etc/ddr/core-history/xray/{name}/version"),
                format!("{v}\n").as_bytes(),
            );
        }
    }
    #[test]
    fn ds107_short_version_label() {
        let r = root("shortver");
        write(&r, "usr/local/bin/xray", &elf(9));
        gen(&r, "gen-shortver", &elf(3), Some("v2"));
        let out = rollback_core(&r, "xray", Some("v2"), Init::Systemd);
        assert!(out.is_ok(), "short version label refused: {out:?}");
        assert_eq!(fs::read(r.join("usr/local/bin/xray")).unwrap(), elf(3));
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn ds107_ambiguous_prefix() {
        let r = root("ambig");
        write(&r, "usr/local/bin/xray", &elf(9));
        gen(&r, "abcd1111bbbb222g", &elf(3), None);
        gen(&r, "abcd2222bbbb222g", &elf(4), None);
        let out = rollback_core(&r, "xray", Some("abcd"), Init::Systemd);
        assert!(out.is_err(), "ambiguous prefix silently chose: {out:?}");
        assert_eq!(fs::read(r.join("usr/local/bin/xray")).unwrap(), elf(9));
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn ds107_truncated_elf() {
        let r = root("trunc");
        write(&r, "usr/local/bin/xray", &elf(9));
        let sha = tx::sha256_hex(b"\x7fELF");
        gen(&r, &sha[..16], b"\x7fELF", None);
        let out = rollback_core(&r, "xray", Some(&sha[..16]), Init::Systemd);
        assert!(out.is_err(), "truncated ELF accepted: {out:?}");
        assert_eq!(fs::read(r.join("usr/local/bin/xray")).unwrap(), elf(9));
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn ds107_current_unreadable_fifo() {
        let r = root("curfifo");
        let bin = r.join("usr/local/bin/xray");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        let c = std::ffi::CString::new(bin.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o755) }, 0);
        gen(&r, "gen-curfifo", &elf(3), None);
        let out = rollback_core(&r, "xray", Some("gen-"), Init::Systemd);
        assert!(out.is_err(), "unreadable current silently skipped: {out:?}");
        assert!(
            !fs::metadata(&bin).unwrap().is_file(),
            "current FIFO overwritten"
        );
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn ds107_record_corrupt_preserved() {
        let r = root("record");
        write(
            &r,
            "etc/ddr/.created-service-users",
            b"abox-xray:1001\n\xff\xfe\n",
        );
        let out = record_created_user(&r, "abox-hysteria", 1002);
        assert!(out.is_err(), "corrupt record overwritten: {out:?}");
        assert_eq!(
            fs::read(r.join("etc/ddr/.created-service-users")).unwrap(),
            b"abox-xray:1001\n\xff\xfe\n"
        );
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn ds107_argo_log_fifo() {
        let r = root("logfifo");
        let log = r.join("etc/ddr/argo.log");
        let c = std::ffi::CString::new(log.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o660) }, 0);
        let out = ensure_argo_log(&r, "argo", None);
        assert!(out.is_err(), "FIFO log accepted: {out:?}");
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn ds107_ambiguous_version_and_version_beats_prefix() {
        let gens = vec![
            ("v2prefixgen".to_string(), Some("1.0".to_string())),
            ("othergen".to_string(), Some("v2".to_string())),
            ("thirdgen".to_string(), Some("dup".to_string())),
            ("fourthgen".to_string(), Some("dup".to_string())),
        ];
        // Exact short version label wins over sha-prefix match.
        assert_eq!(
            select_generation(&gens, "xray", "v2").unwrap().0,
            "othergen"
        );
        assert!(select_generation(&gens, "xray", "dup").is_err());
        assert!(select_generation(&gens, "xray", "zz").is_err());
        assert!(select_generation(&gens, "xray", "zzzz").is_err());
    }
    #[test]
    fn ds107_elf_header_and_sha_binding() {
        assert!(validate_history_elf(&elf(3), "gen-x").is_ok());
        assert!(validate_history_elf(b"\x7fELF", "gen-x").is_err());
        let mut wrong = elf(3);
        wrong[18..20].copy_from_slice(&0x1234u16.to_le_bytes());
        assert!(validate_history_elf(&wrong, "gen-x").is_err());
        // 16-hex generation name must match content hash.
        assert!(validate_history_elf(&elf(3), "0123456789abcdef").is_err());
        let sha = tx::sha256_hex(&elf(3));
        assert!(validate_history_elf(&elf(3), &sha[..16]).is_ok());
        // v207: segment past EOF / no PT_LOAD / wrong class refuse.
        let mut seg = elf(3);
        seg[96..104].copy_from_slice(&9999u64.to_le_bytes());
        assert!(validate_history_elf(&seg, "gen-x").is_err());
        let mut noload = elf(3);
        noload[64..68].copy_from_slice(&0u32.to_le_bytes());
        assert!(validate_history_elf(&noload, "gen-x").is_err());
        let mut cls = elf(3);
        cls[4] = if cfg!(target_pointer_width = "64") {
            1
        } else {
            2
        };
        assert!(validate_history_elf(&cls, "gen-x").is_err());
    }
    #[test]
    fn ds107_record_preserves_and_upgrades() {
        let r = root("recordok");
        write(
            &r,
            "etc/ddr/.created-service-users",
            b"abox-xray\nabox-hysteria:1002\n",
        );
        record_created_user(&r, "abox-xray", 1001).unwrap();
        record_created_user(&r, "abox-singbox", 1003).unwrap();
        let text = fs::read_to_string(r.join("etc/ddr/.created-service-users")).unwrap();
        assert_eq!(
            text,
            "abox-xray:1001\nabox-hysteria:1002\nabox-singbox:1003\n"
        );
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn ds107_service_log_fifo() {
        let r = root("svclogfifo");
        fs::create_dir_all(r.join("var/log")).unwrap();
        let log = r.join("var/log/A-Box-xray.log");
        let c = std::ffi::CString::new(log.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o660) }, 0);
        let svc = core_service("xray").unwrap();
        assert!(ensure_service_log(&r, &svc, None).is_err());
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn ds107_identity_tool_path_bound_and_validates() {
        // The validated absolute path is what run_identity_argv
        // execs; validate_argv must accept that shape. The fake
        // tool is owned by whoever runs the test: root locally,
        // the runner uid in CI. The search-order / path-binding
        // success path is therefore exercised against the euid
        // owner bar on every host, while the production wrapper
        // (root-owned only) must accept the fake exactly when
        // the test itself runs as root and refuse it otherwise.
        let r = root("identtool");
        write(&r, "usr/sbin/groupadd", b"#!/bin/sh\n");
        write(&r, "bin/groupadd", b"#!/bin/sh\n");
        write(&r, "usr/bin/userdel", b"#!/bin/sh\n");
        let euid = unsafe { libc::geteuid() };
        // usr/sbin wins over bin; the logical absolute path of
        // the validated file is what gets exec'd.
        let prog = identity_tool_owned_by(&r, "groupadd", euid).expect("euid-owned fake tool");
        assert_eq!(prog, std::path::PathBuf::from("/usr/sbin/groupadd"));
        assert_eq!(
            identity_tool_owned_by(&r, "userdel", euid),
            Some(std::path::PathBuf::from("/usr/bin/userdel"))
        );
        // Production bar unchanged: root-owned only.
        assert_eq!(
            identity_tool(&r, "groupadd"),
            (euid == 0).then(|| std::path::PathBuf::from("/usr/sbin/groupadd")),
            "production identity_tool must refuse a non-root-owned tool"
        );
        // Group/world-writable tool refuses under either bar.
        fs::set_permissions(
            r.join("usr/sbin/groupadd"),
            fs::Permissions::from_mode(0o775),
        )
        .unwrap();
        fs::set_permissions(r.join("bin/groupadd"), fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(identity_tool_owned_by(&r, "groupadd", euid), None);
        assert_eq!(identity_tool(&r, "groupadd"), None);
        crate::apply::live::validate_argv(&["/usr/sbin/groupadd", "--system", "abox-xray"])
            .unwrap();
        crate::apply::live::validate_argv(&["/usr/sbin/userdel", "abox-xray"]).unwrap();
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod sweep_v210_b_service {
    use super::*;
    #[test]
    fn history_core_whitelist() {
        let root = std::env::temp_dir();
        assert!(history_generations(&root, "../etc").is_empty());
        assert!(history_generations(&root, "bogus").is_empty());
    }
}

#[cfg(test)]
mod v230_tests {
    use super::*;

    #[test]
    fn v230_c11_apply_units_ss_cn_acl_guaranteed() {
        // cn on, derived ACL missing, geo present: apply_units
        // must derive ss-cn.acl (unit points at it), not write a
        // unit that crash-loops on a missing --acl file.
        let r = std::env::temp_dir().join(format!(
            "abox-v230-svc-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        std::fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true}",
        )
        .unwrap();
        // Minimal geo dat pair so derivation can succeed.
        fn fld(no: u8, payload: &[u8]) -> Vec<u8> {
            let mut v = vec![(no << 3) | 2, payload.len() as u8];
            v.extend_from_slice(payload);
            v
        }
        let dir = r.join("usr/local/share/xray");
        std::fs::create_dir_all(&dir).unwrap();
        let mut dom = vec![0x08, 2];
        dom.extend(fld(2, b"example.cn"));
        let mut entry = fld(1, b"CN");
        entry.extend(fld(2, &dom));
        std::fs::write(dir.join("geosite.dat"), fld(1, &entry)).unwrap();
        let mut cidr = fld(1, &[1, 2, 3, 0]);
        cidr.extend([0x10, 24]);
        let mut gentry = fld(1, b"CN");
        gentry.extend(fld(2, &cidr));
        std::fs::write(dir.join("geoip.dat"), fld(1, &gentry)).unwrap();

        apply_units(&r, &["shadowsocks"], Init::Systemd).unwrap();
        assert!(
            r.join("etc/ddr/cn-block/ss-cn.acl").is_file(),
            "ss-cn.acl not derived by apply_units"
        );
        let unit =
            std::fs::read_to_string(r.join("etc/systemd/system/shadowsocks.service")).unwrap();
        assert!(unit.contains("--acl /etc/ddr/cn-block/ss-cn.acl"), "{unit}");
        let _ = std::fs::remove_dir_all(&r);

        // cn on, geo absent: fail closed, no unit written.
        let r = std::env::temp_dir().join(format!(
            "abox-v230-svc2-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        std::fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true}",
        )
        .unwrap();
        assert!(apply_units(&r, &["shadowsocks"], Init::Systemd).is_err());
        assert!(
            !r.join("etc/systemd/system/shadowsocks.service").exists(),
            "unit written despite underivable ACL"
        );
        let _ = std::fs::remove_dir_all(&r);
    }
}
