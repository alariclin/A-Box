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
use std::os::unix::fs::PermissionsExt;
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

/// Write units for `cores` under the chosen init family in one Tx,
/// then record ownership for each family. Returns changed rel paths
/// plus ownership notes. Live daemon-reload/enable/start is the
/// caller's executor step (live::systemctl/openrc).
pub fn apply_units(root: &Path, cores: &[&str], init: Init) -> io::Result<Vec<String>> {
    let mut tx = Tx::begin(root)?;
    let mut changed = Vec::new();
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
    let _ = fs::set_permissions(root.join(bin_rel), fs::Permissions::from_mode(0o755));
    notes.push(format!(
        "rolled back {core} to generation {} sha256={new_sha}",
        chosen.0
    ));
    notes.extend(schema::record_family(root, core, init)?);
    Ok(notes)
}
