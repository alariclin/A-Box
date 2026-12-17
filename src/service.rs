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
    for dir in ["usr/sbin", "sbin", "usr/bin", "bin"] {
        let p = root.join(dir).join(name);
        if let Ok(m) = fs::metadata(&p) {
            if m.is_file()
                && m.uid() == 0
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

fn run_identity_argv(argv: &[String]) -> io::Result<()> {
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    crate::apply::live::validate_argv(&refs)?;
    let (code, _out, err) = crate::safe_open::run_bounded(
        &argv[0],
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

fn pick_shell(root: &Path) -> io::Result<&'static str> {
    for shell in NOLOGIN_SHELLS {
        if root.join(shell.trim_start_matches('/')).exists() {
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
    let mut lines: Vec<String> =
        crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
            .map(|t| t.lines().map(str::to_string).collect())
            .unwrap_or_default();
    let entry = format!("{user}:{uid}");
    if !lines.iter().any(|l| l == &entry || l == user) {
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
            let (tool, argv) = if identity_tool(root, "groupadd").is_some() {
                ("groupadd", identity_create_argv("groupadd", user, "")?)
            } else if identity_tool(root, "addgroup").is_some() {
                let kind = if alpine {
                    "addgroup"
                } else {
                    "addgroup-debian"
                };
                ("addgroup", identity_create_argv(kind, user, "")?)
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "no groupadd/addgroup to create service group {user}; \
                         create it manually (system group, nologin user {user}) and retry"
                    ),
                ));
            };
            let _ = tool;
            run_identity_argv(&argv)?;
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
            let argv = if identity_tool(root, "useradd").is_some() {
                identity_create_argv("useradd", user, shell)?
            } else if identity_tool(root, "adduser").is_some() {
                let kind = if alpine { "adduser" } else { "adduser-debian" };
                identity_create_argv(kind, user, shell)?
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "no useradd/adduser to create service user {user}; \
                         create it manually (system user, nologin, group {user}) and retry"
                    ),
                ));
            };
            run_identity_argv(&argv)?;
            let text = read_etc(root, "etc/passwd")?;
            let (uid, pgid, shell_now) = parse_passwd_entry(&text, user).ok_or_else(|| {
                io::Error::other(format!(
                    "service user {user} still absent after creation attempt"
                ))
            })?;
            validate(uid, pgid, &shell_now, root)?;
            notes.push(record_created_user(root, user, uid)?);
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
    let f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o660)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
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
    if !matches!(unit, "argo" | "argo-vmess" | "argo-vless") {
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
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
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
    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<()> {
        for core in cores {
            let svc = core_service(core)?;
            // shadowsocks cn-block: --acl wiring comes from policy at
            // unit-write time (sync_configs rewires existing units).
            let args_owned;
            let args: &str = if svc.srv == "shadowsocks" {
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
                    svc.args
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
            let _ = tx.rollback();
            return Err(e);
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
    let gens = history_generations(root, core);
    if gens.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no retained history for {core}"),
        ));
    }
    // N-30: an empty selector prefix-matches the first
    // generation; refuse it (and 1-3 char prefixes are too
    // ambiguous to name a generation).
    if let Some(sel) = selector {
        if sel.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("rollback selector {sel:?} too short (need >=4 chars or a version label)"),
            ));
        }
    }
    let chosen = match selector {
        Some(sel) => gens
            .iter()
            .find(|(sha, ver)| sha.starts_with(sel) || ver.as_deref() == Some(sel))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no history generation matching {sel:?} for {core}"),
                )
            })?,
        None => {
            // Newest by mtime of the binary file.
            gens.iter()
                .max_by_key(|(sha, _)| {
                    fs::metadata(root.join(format!("etc/ddr/core-history/{core}/{sha}/binary")))
                        .and_then(|m| m.modified())
                        .ok()
                })
                .ok_or_else(|| {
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
    if bytes.len() < 4 || &bytes[..4] != b"\x7fELF" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "history binary is not ELF; refusing rollback",
        ));
    }
    let new_sha = tx::sha256_hex(&bytes);
    // N-30: rolling back to the running binary is a no-op, not a
    // "rolled back" success.
    if let Ok(cur) =
        crate::safe_open::read_capped(root.join(bin_rel), crate::safe_open::CAP_LARGE_BYTES)
    {
        if tx::sha256_hex(&cur) == new_sha {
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
    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<()> {
        if let Ok(old) =
            crate::safe_open::read_capped(root.join(bin_rel), crate::safe_open::CAP_LARGE_BYTES)
        {
            let old_sha = tx::sha256_hex(&old);
            if old_sha != new_sha {
                let rel = format!("etc/ddr/core-history/{core}/{}/binary", &old_sha[..16]);
                tx.write(&rel, &old, 0o755)?;
                notes.push(format!("retained current as {rel}"));
            }
        }
        tx.write(bin_rel, &bytes, 0o755)?;
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            let _ = tx.rollback();
            return Err(e);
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
