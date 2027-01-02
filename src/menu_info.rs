//! Main-menu info panel: Bash `_menu_info_collect` +
//! `_menu_info_display` (src/08-argo-traffic.sh) ported to real
//! data under `root` (sandbox root or `/` in production) plus
//! host system probes. An empty sandbox root renders exactly the
//! Bash empty-machine panel: every cell ○, nodes 未部署节点, IPv6
//! 无. No network is touched: the public IP and geo suffix come
//! from the Bash caches (etc/ddr/.public_ip.cache, .ip-geo) only,
//! never a fresh fetch from the menu render path.

use crate::i18n;
use crate::menu::{display_width_pub, Theme};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellState {
    Run,
    Stop,
    None,
}

use CellState::{None as Off, Run, Stop};

/// Everything the panel renders; collect() fills it from disk and
/// host probes, tests inject virtual data.
#[derive(Clone, Debug)]
pub struct PanelData {
    /// 16 status cells in Bash order.
    pub cells: [CellState; 16],
    pub os: String,
    pub kernel: String,
    pub virt: String,
    pub up_days: String,
    pub cpu_model: String,
    pub cpu_n: String,
    pub mem_used: String,
    pub mem_tot: String,
    pub disk: String,
    pub disk_kind: String,
    pub ipv4: String,
    /// " Country · City · kind · origin" or empty.
    pub geo: String,
    pub ipv6: String,
    pub dns4: String,
    pub dns6: String,
    pub dns_mode: String,
    /// User segments: (segment label, user tokens) in panel order.
    pub user_segments: Vec<(String, Vec<String>)>,
    /// Node cells "Vision:443" in panel order.
    pub nodes: Vec<String>,
    /// (node cell, SNI) rows.
    pub sni_rows: Vec<(String, String)>,
}

impl Default for PanelData {
    fn default() -> Self {
        PanelData {
            cells: [Off; 16],
            os: "?".into(),
            kernel: "?".into(),
            virt: "?".into(),
            up_days: "0".into(),
            cpu_model: String::new(),
            cpu_n: "?".into(),
            mem_used: "?".into(),
            mem_tot: "?".into(),
            disk: "?".into(),
            disk_kind: String::new(),
            ipv4: String::new(),
            geo: String::new(),
            ipv6: String::new(),
            dns4: String::new(),
            dns6: String::new(),
            dns_mode: String::new(),
            user_segments: Vec::new(),
            nodes: Vec::new(),
            sni_rows: Vec::new(),
        }
    }
}

pub const CELL_NAMES: [&str; 16] = [
    "Xray",
    "sing-box",
    "Hy2",
    "Trojan",
    "TUIC",
    "AnyTLS",
    "ShadowTLS",
    "SOCKS5",
    "WARP",
    "Cloudflare",
    "Fail2ban",
    "Wallos",
    "Traffic",
    "Docker",
    "BBR",
    "Firewall",
];

fn rp(root: &Path, rel: &str) -> PathBuf {
    root.join(rel)
}

fn is_file(p: &Path) -> bool {
    p.is_file() && !p.is_symlink()
}

fn nonempty_file(p: &Path) -> bool {
    // symlink_metadata: a final symlink is not a regular file
    // here, so a planted link cannot borrow a host file's size
    // to fake a present/blocked state.
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_file() && m.len() > 0)
        .unwrap_or(false)
}

/// DS91: under a sandbox root, no component of a state path may
/// be a symlink -- checking only the final component let a
/// planted `etc`/`etc/ddr`/`users.d` link leak or fake host
/// state. Production root `/` is exempt: its directories are
/// root-owned, an admin-placed link there is deliberate, and
/// final-component rules below still apply. The root itself is
/// the caller's choice and is not checked.
fn chain_no_symlink(root: &Path, p: &Path) -> bool {
    if root == Path::new("/") {
        return true;
    }
    let Ok(rel) = p.strip_prefix(root) else {
        return false;
    };
    let mut cur = root.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if !m.file_type().is_symlink() => {}
            _ => return false,
        }
    }
    true
}

fn state_path(root: &Path, rel: &str) -> Option<PathBuf> {
    let p = rp(root, rel);
    chain_no_symlink(root, &p).then_some(p)
}

fn read_state(root: &Path, rel: &str) -> String {
    state_path(root, rel).map(|p| read(&p)).unwrap_or_default()
}

fn read_jsonc_state(root: &Path, rel: &str) -> Option<Value> {
    state_path(root, rel).and_then(|p| read_jsonc(&p))
}

fn is_file_state(root: &Path, rel: &str) -> bool {
    state_path(root, rel).is_some_and(|p| is_file(&p))
}

fn nonempty_state(root: &Path, rel: &str) -> bool {
    state_path(root, rel).is_some_and(|p| nonempty_file(&p))
}

fn read(p: &Path) -> String {
    if p.is_symlink() {
        return String::new();
    }
    crate::safe_open::read_capped_string(p, crate::safe_open::CAP_CONFIG_BYTES).unwrap_or_default()
}

/// Host system files (os-release is a symlink on Ubuntu/Debian):
/// follow links, unlike state files under root.
fn read_host(p: &Path) -> String {
    crate::safe_open::read_capped_string(p, crate::safe_open::CAP_CONFIG_BYTES).unwrap_or_default()
}

fn read_jsonc(p: &Path) -> Option<Value> {
    let text = read(p);
    if text.is_empty() {
        return None;
    }
    crate::jsonc::parse_jsonc(&text).ok()
}

/// Hard cap for one panel probe. These are all local status reads
/// (systemctl is-active, ss, docker inspect, nft list, uname...);
/// a hung daemon must degrade its cell to unknown, never wedge
/// the menu render. 2s is far above a healthy local reply.
const CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Captured stdout cap for cmd_out (nft ruleset is the largest
/// legitimate reply); past it the reply is discarded as unknown.
const CMD_OUT_CAP: usize = 4 << 20;

/// Spawn `prog args`, wait at most `timeout`, kill on expiry.
/// Returns (success, stdout) or None on spawn failure/timeout/
/// oversize output. DS91: the child runs in its own process
/// group and timeout kills the whole group (mirrors safe_open
/// H-04), and the stdout reader polls with a cancellation flag
/// and is always joined -- a grandchild inheriting the pipe
/// (even one that escaped the group via setsid) cannot leave a
/// reader thread blocked in read() past our return, so repeated
/// redraws cannot accumulate leaked threads.
fn cmd_run(
    prog: &str,
    args: &[&str],
    timeout: std::time::Duration,
    capture: bool,
) -> Option<(bool, String)> {
    use std::io::Read as _;
    use std::os::unix::io::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut cmd = crate::safe_open::hardened_command(prog);
    cmd.process_group(0);
    let mut child = cmd
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(if capture {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let (rtx, rrx) = std::sync::mpsc::channel::<Vec<u8>>();
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let mut reader = None;
    if capture {
        if let Some(mut pipe) = child.stdout.take() {
            let cancel = cancel.clone();
            reader = Some(std::thread::spawn(move || {
                let fd = pipe.as_raw_fd();
                unsafe {
                    let flags = libc::fcntl(fd, libc::F_GETFL);
                    if flags >= 0 {
                        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                    }
                }
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 64 * 1024];
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let r = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if r < 0 {
                        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        break;
                    }
                    if r == 0 {
                        continue;
                    }
                    match pipe.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            if buf.len() <= CMD_OUT_CAP {
                                let keep = (CMD_OUT_CAP + 1 - buf.len()).min(n);
                                buf.extend_from_slice(&chunk[..keep]);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                let _ = rtx.send(buf);
            }));
        }
    }
    let reap_reader = |cancel: &AtomicBool, reader: &mut Option<std::thread::JoinHandle<()>>| {
        cancel.store(true, Ordering::Relaxed);
        if let Some(h) = reader.take() {
            let _ = h.join();
        }
    };
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if std::time::Instant::now() >= deadline => {
                unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                reap_reader(&cancel, &mut reader);
                return None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(1)),
            Err(_) => {
                unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                reap_reader(&cancel, &mut reader);
                return None;
            }
        }
    };
    // Bounded drain: child exited but a grandchild may hold the
    // pipe; the old unbounded join hung the menu render forever.
    let out = if capture {
        // b14-1: on drain timeout the reader has not sent yet
        // (grandchild holds the pipe, or EOF is just late).
        // Reap first -- cancel makes the reader send its buffered
        // output before exiting -- then recover that final buffer
        // instead of discarding the whole reply as empty.
        let buf = match rrx.recv_timeout(std::time::Duration::from_millis(500)) {
            Ok(buf) => {
                reap_reader(&cancel, &mut reader);
                buf
            }
            Err(_) => {
                reap_reader(&cancel, &mut reader);
                rrx.try_recv().unwrap_or_default()
            }
        };
        if buf.len() > CMD_OUT_CAP {
            return None;
        }
        String::from_utf8_lossy(&buf).into_owned()
    } else {
        String::new()
    };
    Some((status.success(), out))
}

fn cmd_ok(prog: &str, args: &[&str]) -> bool {
    cmd_run(prog, args, CMD_TIMEOUT, false)
        .map(|(ok, _)| ok)
        .unwrap_or(false)
}

fn cmd_out(prog: &str, args: &[&str]) -> String {
    cmd_run(prog, args, CMD_TIMEOUT, true)
        .map(|(_, out)| out)
        .unwrap_or_default()
}

fn in_path(prog: &str) -> bool {
    // Trusted dirs only: caller PATH must not plant rc-service.
    crate::safe_open::program_in_trusted_path(prog)
}

/// Bash is_service_running; only meaningful on the live host
/// (root == /). A sandbox root never reports a running service.
fn service_running(root: &Path, name: &str) -> bool {
    if root != Path::new("/") {
        return false;
    }
    if Path::new("/run/systemd/system").is_dir() {
        cmd_ok("systemctl", &["is-active", "--quiet", name])
    } else if in_path("rc-service") {
        cmd_ok("rc-service", &[name, "status"])
    } else {
        false
    }
}

/// Batched service_running: one `systemctl is-active a b c`
/// spawn (one state line per unit, in order) instead of one
/// spawn per unit on every menu redraw. OpenRC has no batch
/// form, so its rc-service probes run concurrently. Same
/// timeout/failure semantics: spawn failure/timeout = not
/// running. Sandbox root never spawns.
fn services_running(root: &Path, names: &[&str]) -> Vec<bool> {
    if root != Path::new("/") || names.is_empty() {
        return vec![false; names.len()];
    }
    if Path::new("/run/systemd/system").is_dir() {
        let mut args: Vec<&str> = vec!["is-active"];
        args.extend_from_slice(names);
        if let Some((_, out)) = cmd_run("systemctl", &args, CMD_TIMEOUT, true) {
            let lines: Vec<&str> = out.lines().collect();
            if lines.len() == names.len() {
                return lines.iter().map(|l| l.trim() == "active").collect();
            }
        }
        return vec![false; names.len()];
    }
    if in_path("rc-service") {
        return std::thread::scope(|scope| {
            let handles: Vec<_> = names
                .iter()
                .map(|n| scope.spawn(move || cmd_ok("rc-service", &[n, "status"])))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(false))
                .collect()
        });
    }
    vec![false; names.len()]
}

/// Bash abox_owns_service: unit file with the exact marker line.
fn owns_service(root: &Path, name: &str) -> bool {
    for rel in [
        format!("etc/systemd/system/{name}.service"),
        format!("etc/init.d/{name}"),
    ] {
        if is_file_state(root, &rel)
            && read_state(root, &rel)
                .lines()
                .any(|l| l == "# Managed by A-Box")
        {
            return true;
        }
    }
    false
}

/// Listening ports from `ss -tuln` (live host only), as
/// (proto, port) pairs; Bash _mi_port_listening semantics.
fn listening(root: &Path) -> Vec<(String, u64)> {
    if root != Path::new("/") || !in_path("ss") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in cmd_out("ss", &["-tuln"]).lines() {
        let mut f = line.split_whitespace();
        let proto = f.next().unwrap_or("");
        let proto = proto.strip_suffix('6').unwrap_or(proto);
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        // Local address is field 5 in ss -tuln output.
        if let Some(local) = line.split_whitespace().nth(4) {
            if let Some(port) = local.rsplit(':').next().and_then(|s| s.parse().ok()) {
                out.push((proto.to_string(), port));
            }
        }
    }
    out
}

fn port_listening(listen: &[(String, u64)], proto: &str, port: u64) -> bool {
    listen.iter().any(|(p, n)| p == proto && *n == port)
}

/// DS91: xray Trojan cell over ALL Trojan inbounds -- any
/// listening port is Run, configured-but-none-listening is
/// Stop, none configured is Off.
fn trojan_xray_cell(xr_cfg: &Option<Value>, listen: &[(String, u64)]) -> CellState {
    let mut st = Off;
    for ib in inbounds(xr_cfg) {
        if ib.get("protocol").and_then(|p| p.as_str()) == Some("trojan") {
            if let Some(p) = port_of(ib) {
                if port_listening(listen, "tcp", p) {
                    return Run;
                }
                st = Stop;
            }
        }
    }
    st
}

/// DS91: BBR cell from the host congestion-control value
/// (production only; sandbox stays Off in collect).
fn bbr_cell(cc: &str) -> CellState {
    if cc.trim() == "bbr" {
        Run
    } else {
        Off
    }
}

/// DS91: block-device source of the `/` mount from /proc/mounts
/// text (last `/` entry wins, octal escapes undone), or None
/// when root is not a plain block device (overlay/tmpfs/nfs) --
/// then the disk kind is unknown, never another disk's.
fn root_mount_source(mounts: &str) -> Option<String> {
    let mut src: Option<String> = None;
    for line in mounts.lines() {
        let mut f = line.split_whitespace();
        let (Some(s), Some(m)) = (f.next(), f.next()) else {
            continue;
        };
        if m == "/" {
            src = Some(
                s.replace("\\040", " ")
                    .replace("\\011", "\t")
                    .replace("\\012", "\n")
                    .replace("\\134", "\\"),
            );
        }
    }
    src.filter(|s| s.starts_with("/dev/"))
}

fn disk_kind_from_rota(rota: &str) -> &'static str {
    match rota.lines().next().map(str::trim) {
        Some("0") => "SSD",
        Some("1") => "HDD",
        _ => "",
    }
}

/// DS91: rotational flag of the device backing `/` from sysfs
/// (partition -> parent disk; /dev/mapper, /dev/root and
/// by-uuid links resolved by canonicalize). Empty when unknown.
fn rota_for_root_source(src: &str) -> String {
    let name = std::fs::canonicalize(src)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| {
            Path::new(src)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        });
    let Some(name) = name.filter(|n| !n.is_empty() && n != "." && n != "..") else {
        return String::new();
    };
    let base = Path::new("/sys/class/block").join(&name);
    let dev = if base.join("partition").exists() {
        std::fs::canonicalize(&base)
            .ok()
            .and_then(|p| {
                p.parent()
                    .and_then(|d| d.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or(name)
    } else {
        name
    };
    read_host(
        &Path::new("/sys/class/block")
            .join(dev)
            .join("queue/rotational"),
    )
}

fn panel_rank(cell: &str) -> u32 {
    let name = cell.split(':').next().unwrap_or("");
    match name {
        "Vision" => 1,
        "XHTTP" => 2,
        "SS" => 3,
        "SOCKS5" | "socks" => 4,
        "Trojan" => 5,
        "AnyTLS" => 6,
        "TUIC" => 7,
        "ShadowTLS" | "shadowtls-ss" => 8,
        "Hy2" => 9,
        "VMess" => 10,
        "VLESS" => 11,
        _ => 12,
    }
}

fn sort_cells(cells: &mut [String]) {
    cells.sort_by_key(|c| panel_rank(c)); // stable, like sort -s
}

/// Bash users_fmt_bytes.
pub fn fmt_bytes(b: u64) -> String {
    if b == 0 {
        return "-".into();
    }
    if b < 1_073_741_824 {
        format!("{:.1}M", b as f64 / 1_048_576.0)
    } else {
        let v = format!("{:.2}", b as f64 / 1_073_741_824.0);
        let v = v.trim_end_matches('0').trim_end_matches('.');
        format!("{v}G")
    }
}

fn core_cell_running(
    root: &Path,
    bin: &str,
    cfg: &str,
    svc: &str,
    svc_running: bool,
) -> (CellState, bool) {
    let bin_path = rp(root, bin);
    // Sandbox: a planted link anywhere in the chain (final
    // included) must not borrow a host binary; production keeps
    // following an admin-placed binary symlink.
    let has_bin = chain_no_symlink(root, &bin_path) && bin_path.is_file();
    let running = has_bin && svc_running;
    let mut st = Off;
    if has_bin {
        if nonempty_state(root, cfg) || owns_service(root, svc) {
            st = Stop;
        }
        if running {
            st = Run;
        }
    }
    (st, running)
}

fn inbounds(cfg: &Option<Value>) -> Vec<&Value> {
    cfg.as_ref()
        .and_then(|v| v.get("inbounds"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

fn port_of(v: &Value) -> Option<u64> {
    // M17: numeric-string ports are accepted elsewhere
    // (parse_server_port); the panel must not drop the node.
    match v.get("port").or_else(|| v.get("listen_port")) {
        Some(Value::Number(n)) => n.as_u64().filter(|p| (1..=65535).contains(p)),
        Some(Value::String(s)) => crate::domain::yaml_trim(s)
            .parse::<u64>()
            .ok()
            .filter(|p| (1..=65535).contains(p)),
        _ => None,
    }
}

fn json_port_value(cfg: &Value) -> Value {
    serde_json::json!({"port": cfg.get("server_port").cloned().unwrap_or(Value::Null)})
}

/// R11-1 local listen read (menu_info compiles standalone in
/// tests, so no domain helper): top-level `listen` value in
/// any legal shape -- block, whole-file-indented, explicit
/// key, flow document, case/escaped-quoted key -- decoded
/// (quotes/escapes/tag/anchor/comment). The old local prefix
/// table missed `Listen:`/escaped/flow/indented/explicit
/// forms and fell back to a possibly stale .env port.
/// Nested trafficStats.listen (deeper than base) never counts.
fn hy2_listen_value_local(yaml: &str) -> Option<String> {
    fn decode_quoted(s: &str) -> Option<(String, &str)> {
        let q = s.chars().next()?;
        if q != '"' && q != '\'' {
            return None;
        }
        let mut out = String::new();
        let mut chars = s[q.len_utf8()..].char_indices();
        while let Some((i, c)) = chars.next() {
            if c == q {
                if q == '\'' && s[q.len_utf8() + i + 1..].starts_with('\'') {
                    chars.next();
                    out.push('\'');
                    continue;
                }
                return Some((out, &s[q.len_utf8() + i + 1..]));
            }
            if q == '"' && c == '\\' {
                let (_, e) = chars.next()?;
                let hex = |chars: &mut std::str::CharIndices<'_>, n: usize| -> Option<char> {
                    let mut v: u32 = 0;
                    for _ in 0..n {
                        let (_, h) = chars.next()?;
                        v = v.checked_mul(16)?.checked_add(h.to_digit(16)?)?;
                    }
                    char::from_u32(v)
                };
                out.push(match e {
                    'x' => hex(&mut chars, 2)?,
                    'u' => hex(&mut chars, 4)?,
                    'U' => hex(&mut chars, 8)?,
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => other,
                });
            } else {
                out.push(c);
            }
        }
        None
    }
    fn strip_prefixes(mut v: &str) -> &str {
        loop {
            v = crate::domain::yaml_trim_start(v);
            if let Some(rest) = v.strip_prefix('#') {
                match rest.find('\n') {
                    Some(i) => {
                        v = &rest[i + 1..];
                        continue;
                    }
                    None => return "",
                }
            }
            let Some(first) = v.chars().next() else {
                return v;
            };
            if first != '&' && first != '!' {
                return v;
            }
            let end = if v.starts_with("!<") {
                match v.find('>') {
                    Some(i) => i + 1,
                    None => return v,
                }
            } else if first == '!' {
                v.find(crate::domain::yaml_ws).unwrap_or(v.len())
            } else {
                v.find(|c: char| {
                    crate::domain::yaml_ws(c) || matches!(c, '[' | ']' | '{' | '}' | ',')
                })
                .unwrap_or(v.len())
            };
            if end <= 1
                && !(first == '!'
                    && (v.len() == 1 || v[1..].chars().next().is_some_and(crate::domain::yaml_ws)))
            {
                return v;
            }
            if crate::domain::yaml_trim(&v[end..]).is_empty()
                || v[end..].starts_with([',', '}', ']'])
            {
                return "";
            }
            v = &v[end..];
        }
    }
    fn decode_value(raw: &str) -> String {
        // R17-3: value may sit after a whole-line comment.
        let mut raw = crate::domain::yaml_trim(raw);
        while let Some(rest) = raw.strip_prefix('#') {
            match rest.find('\n') {
                Some(i) => raw = crate::domain::yaml_trim(&rest[i + 1..]),
                None => return String::new(),
            }
        }
        let mut v = strip_prefixes(raw);
        if v.starts_with('|') || v.starts_with('>') {
            // R24-3: same content bound as domain decode.
            let decoded = crate::domain::yaml_scalar_value(v);
            let decoded = crate::domain::yaml_trim(&decoded);
            if !decoded.is_empty() {
                return decoded.to_string();
            }
        }
        while let Some(rest) = v.strip_prefix('#') {
            match rest.find('\n') {
                Some(i) => v = strip_prefixes(crate::domain::yaml_trim(&rest[i + 1..])),
                None => return String::new(),
            }
        }
        if let Some((decoded, _)) = decode_quoted(v) {
            return crate::domain::yaml_trim(&decoded).to_string();
        }
        let v = match v.find(" #") {
            Some(i) => &v[..i],
            None => v,
        };
        crate::domain::yaml_trim(v).to_string()
    }
    fn key_value_raw(body: &str) -> Option<&str> {
        // (decoded key, value) for a block mapping line.
        // R12-1: anchor/tag-prefixed key (`&a listen:`).
        let body = strip_prefixes(body);
        let quoted_key = body.starts_with(['"', '\'']);
        let (key, rest) = if quoted_key {
            decode_quoted(body)?
        } else {
            let end = body
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
                .unwrap_or(body.len());
            if end == 0 {
                return None;
            }
            (body[..end].to_string(), &body[end..])
        };
        if !key.eq_ignore_ascii_case("listen") {
            return None;
        }
        let spaced_colon = rest.starts_with([' ', '\t', '\n', '\r']);
        let mut rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
        // R21-3: comment between explicit key and colon.
        while let Some(r) = rest.strip_prefix('#') {
            let i = r.find('\n')?;
            rest = r[i + 1..].trim_start_matches([' ', '\t', '\n', '\r']);
        }
        // R16-4: plain glued colon (`listen::8443`) is one
        // plain scalar; quoted keys may glue (`'listen':':8443'`).
        let value = rest.strip_prefix(':')?;
        if !quoted_key && value.starts_with('#') {
            return None;
        }
        if !quoted_key
            && !spaced_colon
            && !value.is_empty()
            && !value.starts_with([' ', '\t', '\n', '\r', ',', '}', ']', '{', '['])
        {
            return None;
        }
        Some(value)
    }
    fn key_value(body: &str) -> Option<String> {
        key_value_raw(body).map(decode_value)
    }
    // R12-1: directive/marker-only lines carry no mapping;
    // base indent and flow decision come from the first real
    // content line (`---` then whole-file indent reads).
    fn doc_body(line: &str) -> Option<&str> {
        let t = line.trim_start_matches([' ', '\t']);
        let t = t.strip_prefix('\u{feff}').unwrap_or(t);
        if line.starts_with('%') {
            return None;
        }
        if let Some(r) = t.strip_prefix("---") {
            if r.is_empty() || r.starts_with([' ', '\t']) {
                let r = crate::domain::yaml_trim_start(r);
                if r.is_empty() || r.starts_with('#') {
                    return None;
                }
                return Some(r);
            }
        }
        Some(t)
    }
    let lines: Vec<&str> = yaml.lines().collect();
    let first_idx = lines.iter().position(|l| {
        !crate::domain::yaml_trim(l).is_empty()
            && !l.trim_start_matches([' ', '\t']).starts_with('#')
            && doc_body(l).is_some()
    })?;
    let first = doc_body(lines[first_idx])?;
    if strip_prefixes(first).starts_with('{') {
        // R12-3: flow document scan tracks depth, quotes and
        // comments; only a depth-1 `listen` is the main port
        // (nested trafficStats.listen and quoted/comment
        // text never count). Plain apostrophes stay literal.
        let mut text = first.to_string();
        for l in &lines[first_idx + 1..] {
            text.push('\n');
            text.push_str(l);
        }
        let mut lex = crate::domain::YamlLex::default();
        let mut pending_entry = false;
        let mut chars = text.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if pending_entry
                && !lex.in_comment()
                && !crate::domain::yaml_ws(c)
                && c != '#'
                && c != '?'
            {
                pending_entry = false;
                let rest = &text[i..];
                let rest = match rest.strip_prefix('?') {
                    Some(r) if r.starts_with([' ', '\t', '\n']) => {
                        crate::domain::yaml_trim_start(r)
                    }
                    _ => rest,
                };
                if let Some(v) = key_value(rest) {
                    let raw = crate::domain::yaml_trim(v.split([',', '}']).next().unwrap_or(""))
                        .to_string();
                    if !raw.is_empty() {
                        return Some(raw);
                    }
                }
            }
            match lex.feed(c, chars.peek().map(|(_, n)| *n)) {
                crate::domain::YamlTok::OpenBrace if lex.depth == 1 => {
                    pending_entry = true;
                }
                crate::domain::YamlTok::Comma if lex.depth == 1 => {
                    pending_entry = true;
                }
                _ => {}
            }
        }
        return None;
    }
    let base = lines[first_idx].len() - lines[first_idx].trim_start_matches([' ', '\t']).len();
    // R12-2: lines starting inside a flow collection or a
    // quoted scalar are continuations, never top-level keys
    // (col0 `listen:` in a multiline masquerade flow value).
    let mut lex = crate::domain::YamlLex::default();
    let mut block_scalar_indent: Option<usize> = None;
    let mut pending_explicit = false;
    let mut pending_explicit_key = false;
    for (idx, line) in lines.iter().enumerate() {
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        if let Some(head) = block_scalar_indent {
            if crate::domain::yaml_trim(line).is_empty() || indent > head {
                continue;
            }
            block_scalar_indent = None;
        }
        let clean = lex.clean();
        lex.feed_line(line);
        if clean && crate::domain::yaml_block_scalar_head(line) {
            block_scalar_indent = Some(indent);
        }
        if pending_explicit_key
            && clean
            && indent > base
            && !crate::domain::yaml_trim(line).is_empty()
            && !line.trim_start_matches([' ', '\t']).starts_with('#')
        {
            // R26-1: prefix-only line keeps pending.
            if strip_prefixes(crate::domain::yaml_trim(line)).is_empty() {
                continue;
            }
            pending_explicit_key = false;
            if let Some(decoded) = crate::domain::yaml_decode_key_node(line, &lines, idx + 1, base)
            {
                if decoded.eq_ignore_ascii_case("listen") {
                    pending_explicit = true;
                }
                continue;
            }
            let k = strip_prefixes(crate::domain::yaml_trim(line));
            let k = k.split(" #").next().unwrap_or(k);
            let k = crate::domain::yaml_trim(k);
            let k = if k.starts_with(['"', '\'']) {
                decode_quoted(k).map(|(d, _)| d).unwrap_or_default()
            } else {
                k.to_string()
            };
            if k.eq_ignore_ascii_case("listen") {
                pending_explicit = true;
            }
            continue;
        }
        if idx < first_idx
            || !clean
            || crate::domain::yaml_trim(line).is_empty()
            || line.trim_start_matches([' ', '\t']).starts_with('#')
            || indent != base
        {
            continue;
        }
        let Some(body) = doc_body(&line[base.min(line.len())..]) else {
            continue;
        };
        if pending_explicit {
            pending_explicit = false;
            if let Some(v) = body.strip_prefix(':') {
                if let Some(joined) =
                    crate::domain::yaml_join_block_scalar_value(v, &lines, idx + 1, base)
                {
                    return Some(decode_value(&joined));
                }
                if let Some(joined) = crate::domain::yaml_join_unclosed_value(v, &lines, idx + 1) {
                    return Some(decode_value(&joined));
                }
                let decoded = decode_value(v);
                if !decoded.is_empty() {
                    return Some(decoded);
                }
                {
                    if let Some(joined) =
                        crate::domain::yaml_join_scalar_continuation(&lines, idx + 1, base)
                    {
                        return Some(decode_value(&joined));
                    }
                }
                return Some(decoded);
            }
            continue;
        }
        if let Some(r) = body.strip_prefix('?') {
            if strip_prefixes(crate::domain::yaml_trim(r)).is_empty() {
                pending_explicit_key = true;
                continue;
            }
            if r.starts_with([' ', '\t']) {
                if let Some(decoded) = crate::domain::yaml_decode_key_node(
                    crate::domain::yaml_trim_start(r),
                    &lines,
                    idx + 1,
                    base,
                ) {
                    if decoded.eq_ignore_ascii_case("listen") {
                        pending_explicit = true;
                    }
                    continue;
                }
                let r = strip_prefixes(crate::domain::yaml_trim_start(r));
                let (key, after) = if r.starts_with(['"', '\'']) {
                    match decode_quoted(r) {
                        Some((k, rest)) => (Some(k), rest),
                        None => (None, ""),
                    }
                } else {
                    let end = r
                        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
                        .unwrap_or(r.len());
                    (Some(r[..end].to_string()), &r[end..])
                };
                if key.is_some_and(|k| k.eq_ignore_ascii_case("listen")) {
                    let after = crate::domain::yaml_trim_start(after);
                    // R24-1: `? listen : v` block form makes
                    // {listen: v} the mapping key, not a field.
                    if after.starts_with(':') {
                        continue;
                    }
                    pending_explicit = true;
                    continue;
                }
            }
        }
        if let Some(raw) = key_value_raw(body) {
            if let Some(joined) =
                crate::domain::yaml_join_block_scalar_value(raw, &lines, idx + 1, base)
            {
                return Some(decode_value(&joined));
            }
            if let Some(joined) = crate::domain::yaml_join_unclosed_value(raw, &lines, idx + 1) {
                return Some(decode_value(&joined));
            }
            let v = decode_value(raw);
            if !v.is_empty() {
                return Some(v);
            }
            // R19-1/R20-1/R23-2: value node on a deeper
            // continuation line (its own prefix included);
            // helper rejects mapping/sequence heads.
            if let Some(joined) =
                crate::domain::yaml_join_scalar_continuation(&lines, idx + 1, base)
            {
                return Some(decode_value(&joined));
            }
            return None;
        }
    }
    None
}

/// Live Hy2 base port from the YAML top-level listen, falling
/// back to the .env record only when the YAML proves nothing.
fn hy2_live_base_port(root: &Path, env: &crate::envfile::EnvFile) -> String {
    let yaml = read_state(root, "etc/hysteria/config.yaml");
    if let Some(spec) = hy2_listen_value_local(&yaml).filter(|s| {
        !s.chars()
            .any(|c| !c.is_ascii_graphic() && !crate::domain::yaml_ws(c))
    }) {
        let anchor = crate::domain::yaml_trim(spec.split(',').next().unwrap_or(""));
        if let Some(p) = anchor
            .rsplit(':')
            .next()
            .and_then(|v| crate::domain::yaml_trim(v).parse::<u16>().ok())
            .filter(|p| *p > 0)
        {
            return p.to_string();
        }
    }
    env.get("HY2_BASE_PORT").to_string()
}

fn geo_lang(lang: &str) -> &'static str {
    match lang {
        "zh" | "zh-tw" => "zh-CN",
        "ja" => "ja",
        "ru" => "ru",
        _ => "en",
    }
}

fn strip_ctrl(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    | '\u{200e}' | '\u{200f}' | '\u{feff}')
        })
        .collect()
}

/// Collect the panel from `root` + host probes (Bash
/// _menu_info_collect, minus the network fetches: public IP and
/// geo are read from the Bash caches under root only).
pub fn collect(root: &Path, lang: &str) -> PanelData {
    let prod = root == Path::new("/");
    let mut d = PanelData::default();
    let xr_cfg = read_jsonc_state(root, "usr/local/etc/xray/config.json");
    let sb_cfg = read_jsonc_state(root, "etc/sing-box/config.json");
    let env = crate::envfile::parse_env(&read_state(root, "etc/ddr/.env"));

    // --- status matrix ---
    // Probe parallelization: every independent probe runs in one
    // scope -- the batched systemctl call, ss, fail2ban, the two
    // Wallos inspects, docker info, firewall, plus the system
    // and network sections (they depend only on root/lang/env;
    // network's sole spawn is `ip -6`, system's first call
    // probes virt/df). Redraw wall time is the slowest probe,
    // not the sum. Each probe keeps its own 2s timeout and
    // failure semantics; results are assigned in the original
    // order, system/network fields merged at their original
    // call points below.
    let svc_names = [
        "xray",
        "sing-box",
        "hysteria",
        "shadowsocks",
        "argo",
        "argo-vmess",
        "argo-vless",
        "abox-wallos-cftunnel",
    ];
    let docker_gate = prod && in_path("docker");
    let (svc, listen, fail2ban_run, wallos_docker, docker_run, fw_cell, system, network) =
        std::thread::scope(|scope| {
            let svc = scope.spawn(|| services_running(root, &svc_names));
            let listen = scope.spawn(|| listening(root));
            let fail2ban = scope.spawn(|| {
                prod && in_path("fail2ban-client") && cmd_ok("fail2ban-client", &["ping"])
            });
            // Wallos (exists, running): the two inspects run
            // concurrently and combine as before -- running is
            // gated on exists. Not merged into one inspect: a
            // single `inspect -f {{.State.Running}}` failure
            // cannot distinguish "no container" from "exists
            // proven, running probe failed", which the two-step
            // form reads as (true, false) -> Stop; the merged
            // form would read (false, false) and could flip the
            // cell to Off when no .abox-state is present.
            let wallos_exists = scope.spawn(move || {
                docker_gate && cmd_ok("docker", &["container", "inspect", "wallos"])
            });
            let wallos_running = scope.spawn(move || {
                docker_gate
                    && cmd_out("docker", &["inspect", "-f", "{{.State.Running}}", "wallos"]).trim()
                        == "true"
            });
            let docker = scope.spawn(move || docker_gate && cmd_ok("docker", &["info"]));
            let fw = scope.spawn(|| firewall_cell(root, prod));
            let system = scope.spawn(|| {
                let mut p = PanelData::default();
                collect_system(&mut p);
                p
            });
            let network = scope.spawn(|| {
                let mut p = PanelData::default();
                collect_network(root, lang, &env, &mut p);
                p
            });
            let wallos_exists = wallos_exists.join().unwrap_or(false);
            let wallos_running = wallos_running.join().unwrap_or(false);
            (
                svc.join().unwrap_or_else(|_| vec![false; svc_names.len()]),
                listen.join().unwrap_or_default(),
                fail2ban.join().unwrap_or(false),
                (wallos_exists, wallos_exists && wallos_running),
                docker.join().unwrap_or(false),
                fw.join().unwrap_or(Off),
                system.join().unwrap_or_default(),
                network.join().unwrap_or_default(),
            )
        });
    let (xst, xrun) = core_cell_running(
        root,
        "usr/local/bin/xray",
        "usr/local/etc/xray/config.json",
        "xray",
        svc[0],
    );
    let (sst, srun) = core_cell_running(
        root,
        "usr/local/bin/sing-box",
        "etc/sing-box/config.json",
        "sing-box",
        svc[1],
    );
    let (hst, hrun) = core_cell_running(
        root,
        "usr/local/bin/hysteria",
        "etc/hysteria/config.yaml",
        "hysteria",
        svc[2],
    );
    d.cells[0] = xst;
    d.cells[1] = sst;
    d.cells[2] = hst;

    let proto_cell = |tag_prefix: &str, proto: &str| -> CellState {
        let mut st = Off;
        for ib in inbounds(&sb_cfg) {
            let tag = ib.get("tag").and_then(|t| t.as_str()).unwrap_or("");
            let base = tag.strip_suffix(|c: char| c.is_ascii_digit());
            let matches = tag == tag_prefix
                || (tag.starts_with(tag_prefix)
                    && tag[tag_prefix.len()..].starts_with('-')
                    && tag[tag_prefix.len() + 1..]
                        .chars()
                        .all(|c| c.is_ascii_digit())
                    && !tag[tag_prefix.len() + 1..].is_empty());
            let _ = base;
            if matches {
                if let Some(p) = port_of(ib) {
                    if port_listening(&listen, proto, p) {
                        return Run;
                    }
                    st = Stop;
                }
            }
        }
        st
    };
    let mut trojan = proto_cell("trojan-landing", "tcp");
    if trojan != Run {
        // DS91: every xray Trojan inbound counts, not just the
        // first -- a later listening port is Run even when the
        // first configured one is down.
        trojan = match (trojan, trojan_xray_cell(&xr_cfg, &listen)) {
            (_, Run) => Run,
            (Stop, _) | (_, Stop) => Stop,
            _ => Off,
        };
    }
    d.cells[3] = trojan;
    d.cells[4] = proto_cell("tuic-in", "udp");
    d.cells[5] = proto_cell("anytls-in", "tcp");
    d.cells[6] = proto_cell("shadowtls-in", "tcp");

    // SOCKS5: config presence x owning core running.
    let xr_socks = inbounds(&xr_cfg)
        .iter()
        .any(|i| i.get("protocol").and_then(|p| p.as_str()) == Some("socks"));
    let sb_socks = inbounds(&sb_cfg).iter().any(|i| {
        matches!(
            i.get("type").and_then(|p| p.as_str()),
            Some("socks") | Some("mixed")
        )
    });
    d.cells[7] = if (xr_socks && xrun) || (sb_socks && srun) {
        Run
    } else if xr_socks || sb_socks {
        Stop
    } else {
        Off
    };

    // WARP (N28): read the actual write path. warp-out is
    // spliced into the live core configs
    // (usr/local/etc/xray/config.json outbounds[],
    // etc/sing-box/config.json endpoints[] since sing-box 1.14
    // removed the WireGuard outbound; a legacy sing-box
    // outbound still counts as present);
    // .routing-state only carries rules/presets and its legacy
    // "outbounds" array is never written by the WARP deploy, so
    // reading it left this cell permanently Off (or stale-On
    // after removal). Run = warp-out in a running core's config,
    // Stop = present but that core is down, Off = absent.
    let has_warp_out = |cfg: &Option<Value>| {
        cfg.as_ref().is_some_and(|v| {
            ["outbounds", "endpoints"].iter().any(|key| {
                v.get(key).and_then(|a| a.as_array()).is_some_and(|a| {
                    a.iter()
                        .any(|o| o.get("tag").and_then(|t| t.as_str()) == Some("warp-out"))
                })
            })
        })
    };
    let (warp_xray, warp_sb) = (has_warp_out(&xr_cfg), has_warp_out(&sb_cfg));
    d.cells[8] = if (warp_xray && xrun) || (warp_sb && srun) {
        Run
    } else if warp_xray || warp_sb {
        Stop
    } else {
        Off
    };

    // Cloudflare: Argo state or Wallos CF tunnel, running if any
    // of the tunnel services is up.
    let wallos_state = read_state(root, "opt/wallos/.abox-state");
    let wallos_mode = wallos_state
        .lines()
        .find_map(|l| l.strip_prefix("MODE="))
        .unwrap_or("")
        .trim()
        .trim_matches('\'');
    let cf_present = is_file_state(root, "etc/ddr/.argo-state") || wallos_mode == "cftunnel";
    let cf_run = svc[4..8].iter().any(|r| *r);
    d.cells[9] = if cf_run {
        Run
    } else if cf_present {
        Stop
    } else {
        Off
    };

    // Fail2ban / Docker / Wallos container: live-host probes only.
    d.cells[10] = if prod && in_path("fail2ban-client") {
        if fail2ban_run {
            Run
        } else {
            Stop
        }
    } else {
        Off
    };
    d.cells[11] = if wallos_docker.0 {
        if wallos_docker.1 {
            Run
        } else {
            Stop
        }
    } else if !wallos_state.is_empty() {
        Stop
    } else {
        Off
    };
    // Traffic (N28): read the actual write paths -- the limit
    // lives in etc/ddr/.env (TRAFFIC_LIMIT_GB, written by the
    // traffic setup) and the blocked period in
    // etc/ddr/.traffic-block-state (written by traffic_tick).
    // The former .traffic-pair-state is written by nothing, so
    // this cell could never light. Run = limit configured and
    // not currently blocked, Stop = blocked this period,
    // Off = no limit configured.
    let traffic_limit_gb: f64 = env.get("TRAFFIC_LIMIT_GB").parse().unwrap_or(0.0);
    d.cells[12] = if !traffic_limit_gb.is_finite() || traffic_limit_gb <= 0.0 {
        Off
    } else if nonempty_state(root, "etc/ddr/.traffic-block-state") {
        Stop
    } else {
        Run
    };
    d.cells[13] = if prod && in_path("docker") {
        if docker_run {
            Run
        } else {
            Stop
        }
    } else {
        Off
    };
    // DS91: BBR is a host probe; the empty-sandbox contract
    // (file header) is every cell Off, like Fail2ban/Docker.
    d.cells[14] = if prod {
        bbr_cell(&read_host(Path::new(
            "/proc/sys/net/ipv4/tcp_congestion_control",
        )))
    } else {
        Off
    };
    d.cells[15] = fw_cell;

    // System/network ran in the probe scope above on scratch
    // PanelData; merge exactly the fields each section sets, at
    // the original call points (d's fields are still default
    // here), so the rendered bytes are unchanged.
    d.os = system.os;
    d.kernel = system.kernel;
    d.virt = system.virt;
    d.up_days = system.up_days;
    d.cpu_model = system.cpu_model;
    d.cpu_n = system.cpu_n;
    d.mem_used = system.mem_used;
    d.mem_tot = system.mem_tot;
    d.disk = system.disk;
    d.disk_kind = system.disk_kind;
    d.ipv4 = network.ipv4;
    d.geo = network.geo;
    d.ipv6 = network.ipv6;
    d.dns4 = network.dns4;
    d.dns6 = network.dns6;
    d.dns_mode = network.dns_mode;
    // M17: standalone shadowsocks is a node too.
    let (_, ssrun) = core_cell_running(
        root,
        "usr/local/bin/ssserver",
        "etc/shadowsocks/config.json",
        "shadowsocks",
        svc[3],
    );
    collect_nodes(
        root, lang, &xr_cfg, &sb_cfg, &env, xrun, srun, hrun, ssrun, &mut d,
    );
    collect_users(root, lang, &xr_cfg, &sb_cfg, &env, &mut d);
    d
}

/// CPU model from cpuinfo text (N-64): x86 "model name", else
/// aarch64 Hardware/model/CPU part, else the arch.
fn cpu_model_from_cpuinfo(cpuinfo: &str) -> String {
    for line in cpuinfo.lines() {
        if line.starts_with("model name") {
            let model = line
                .split_once(':')
                .map(|(_, v)| v.trim())
                .unwrap_or("")
                .replace(" Processor", "")
                .replace("(R)", "")
                .replace("(TM)", "");
            let model = model.split(" CPU @").next().unwrap_or("").trim();
            let m = model
                .split_whitespace()
                .take(3)
                .collect::<Vec<_>>()
                .join(" ");
            if !m.is_empty() {
                return m;
            }
        }
    }
    for key in ["Hardware", "model", "CPU part"] {
        for line in cpuinfo.lines() {
            if line.starts_with(key) {
                if let Some((_, v)) = line.split_once(':') {
                    let v = v.trim();
                    if !v.is_empty() {
                        return if key == "CPU part" {
                            format!("{} {}", std::env::consts::ARCH, v)
                        } else {
                            v.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
                        };
                    }
                }
            }
        }
    }
    std::env::consts::ARCH.to_string()
}

fn firewall_cell(root: &Path, prod: bool) -> CellState {
    if prod {
        // N-64: firewalld hosts (firewall-cmd --state prints
        // "running" and exits 0 only when running).
        if in_path("firewall-cmd") && cmd_out("firewall-cmd", &["--state"]).trim() == "running" {
            return Run;
        }
        if in_path("ufw")
            && cmd_out("ufw", &["status"])
                .to_lowercase()
                .contains("status: active")
        {
            return Run;
        }
        if in_path("iptables") && cmd_out("iptables", &["-S"]).lines().count() > 3 {
            return Run;
        }
        if in_path("nft") && !cmd_out("nft", &["list", "ruleset"]).trim().is_empty() {
            return Run;
        }
        if cmd_ok("systemctl", &["is-failed", "A-Box-firewall.service"]) {
            return Stop;
        }
        // N-64: OpenRC -- an owned A-Box-firewall init script that
        // is not running is Stop, not Off (systemctl is absent).
        if owns_service(root, "A-Box-firewall") {
            return if service_running(root, "A-Box-firewall") {
                Run
            } else {
                Stop
            };
        }
        Off
    } else if owns_service(root, "A-Box-firewall") {
        Stop
    } else {
        Off
    }
}

/// Host facts that cannot change while the menu process lives
/// (leg3 optimization, 2026-12-13): OS, kernel, virtualization,
/// CPU and root-disk size/kind. Probed once per process instead of
/// on every main-menu redraw (invalid input and every submenu
/// return redraws the panel; the serial uname/virt/df/lsblk spawns
/// dominated that redraw). Dynamic facts (uptime, memory) are
/// still re-read on every collect. The three remaining spawns run
/// concurrently; kernel release comes from /proc (the exact string
/// `uname -r` prints), with the spawn kept as fallback.
struct StaticSystem {
    os: String,
    kernel: String,
    virt: String,
    cpu_model: String,
    cpu_n: String,
    disk: String,
    disk_kind: String,
}

/// Disk size field from `df -Ph /` output: the data line must
/// carry the full POSIX field set, else unknown ("?").
fn df_disk_size(df: &str) -> Option<String> {
    let line = df.lines().nth(1)?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 6 {
        return None;
    }
    let sz = fields[1];
    // Size token shape: digits with optional fraction + unit.
    let ok = sz.chars().next().is_some_and(|c| c.is_ascii_digit())
        && sz
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c.is_ascii_alphabetic());
    ok.then(|| sz.to_string())
}

fn probe_static_system() -> StaticSystem {
    let mut st = StaticSystem {
        os: "?".into(),
        kernel: "?".into(),
        virt: "?".into(),
        cpu_model: String::new(),
        cpu_n: "?".into(),
        disk: "?".into(),
        disk_kind: String::new(),
    };
    let os_release = read_host(Path::new("/etc/os-release"));
    for line in os_release.lines() {
        if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            let v = v.trim().trim_matches('"').replace(" GNU/Linux", "");
            if !v.is_empty() {
                st.os = v;
            }
        }
    }
    let kernel_file = read_host(Path::new("/proc/sys/kernel/osrelease"));
    let kernel_owned;
    let kernel = if kernel_file.trim().is_empty() {
        kernel_owned = cmd_out("uname", &["-r"]);
        kernel_owned.trim()
    } else {
        kernel_file.trim()
    };
    if !kernel.is_empty() {
        // Bash keeps the leading x.y.z.
        let mut parts = kernel.splitn(4, '.');
        let nums: Vec<&str> = parts.by_ref().take(3).collect();
        st.kernel = if nums.len() == 3
            && nums
                .iter()
                .all(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit()))
        {
            let third: String = nums[2].chars().take_while(|c| c.is_ascii_digit()).collect();
            format!("{}.{}.{}", nums[0], nums[1], third)
        } else {
            kernel.to_string()
        };
    }
    let cpuinfo = read(Path::new("/proc/cpuinfo"));
    st.cpu_n = cpuinfo
        .lines()
        .filter(|l| l.starts_with("processor"))
        .count()
        .max(1)
        .to_string();
    if !cpuinfo.contains("processor") {
        st.cpu_n = "?".into();
    }
    st.cpu_model = cpu_model_from_cpuinfo(&cpuinfo);
    // Independent spawns, concurrently: wall time is the slowest
    // probe, not the sum. Results are assigned in the original
    // order, so the panel bytes are unchanged.
    // DS91: ROTA of the disk actually backing `/`, not the
    // first enumerated disk (loop devices sort first and lied).
    let rota = root_mount_source(&read_host(Path::new("/proc/mounts")))
        .map(|src| rota_for_root_source(&src))
        .unwrap_or_default();
    let (virt, df) = std::thread::scope(|scope| {
        let virt = scope.spawn(|| {
            if in_path("systemd-detect-virt") {
                cmd_out("systemd-detect-virt", &[])
            } else {
                String::new()
            }
        });
        // M17: -P keeps one line per filesystem (long names
        // otherwise wrap and shift the size field).
        let df = scope.spawn(|| cmd_out("df", &["-Ph", "/"]));
        (
            virt.join().unwrap_or_default(),
            df.join().unwrap_or_default(),
        )
    });
    let virt = virt.trim();
    if !virt.is_empty() {
        st.virt = virt.to_string();
    }
    if let Some(sz) = df_disk_size(&df) {
        st.disk = sz;
    }
    st.disk_kind = disk_kind_from_rota(&rota).to_string();
    st
}

fn collect_system(d: &mut PanelData) {
    static STATIC: std::sync::OnceLock<StaticSystem> = std::sync::OnceLock::new();
    let st = STATIC.get_or_init(probe_static_system);
    d.os = st.os.clone();
    d.kernel = st.kernel.clone();
    d.virt = st.virt.clone();
    d.cpu_model = st.cpu_model.clone();
    d.cpu_n = st.cpu_n.clone();
    d.disk = st.disk.clone();
    d.disk_kind = st.disk_kind.clone();
    if let Ok(up) = read(Path::new("/proc/uptime"))
        .split_whitespace()
        .next()
        .unwrap_or("0")
        .parse::<f64>()
    {
        d.up_days = format!("{}", (up / 86400.0) as u64);
    }
    // Q4: no `free -m` fork; /proc/meminfo carries the same
    // numbers (used = total - available, noted below).
    let meminfo = read(Path::new("/proc/meminfo"));
    let mut tot_kb = 0f64;
    let mut avail_kb = 0f64;
    for line in meminfo.lines() {
        if let Some(v) = line.strip_prefix("MemTotal:") {
            tot_kb = v
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
        }
        if let Some(v) = line.strip_prefix("MemAvailable:") {
            avail_kb = v
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
        }
    }
    if tot_kb > 0.0 {
        // free -m used = total - free - buffers - cache; the
        // closest /proc equivalent is total - available.
        d.mem_tot = format!("{:.1}", tot_kb / 1048576.0);
        d.mem_used = format!("{:.1}", (tot_kb - avail_kb).max(0.0) / 1048576.0);
    }
}

fn valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().map(|n| n <= 255).unwrap_or(false)
        })
}

fn dns_group(root: &Path, v6: bool, env: &crate::envfile::EnvFile) -> String {
    // Bash _dns_current_v4/v6 order: /etc/resolv.conf,
    // /run/systemd/resolve/resolv.conf, .dns-state, .env. Under a
    // sandbox root with no resolv.conf of its own, fall back to
    // the host file (system/network probes are host-real; only
    // deployment state comes from root).
    let mut sources: Vec<String> = Vec::new();
    for rel in ["etc/resolv.conf", "run/systemd/resolve/resolv.conf"] {
        // N-30: on the production root resolv.conf is normally a
        // symlink (systemd-resolved/NetworkManager); read() refuses
        // symlinks and the panel showed no DNS. Host files are
        // followed (read_host); sandbox roots keep the nofollow
        // read so a planted link cannot leak host files as state.
        let text = if root == Path::new("/") {
            read_host(Path::new(&format!("/{rel}")))
        } else {
            read_state(root, rel)
        };
        if !text.is_empty() {
            sources.push(text);
        }
    }
    if sources.is_empty() && root != Path::new("/") {
        sources.push(read_host(Path::new("/etc/resolv.conf")));
        sources.push(read_host(Path::new("/run/systemd/resolve/resolv.conf")));
    }
    for pass in 0..2 {
        for text in &sources {
            let mut found: Vec<String> = Vec::new();
            for line in text.lines() {
                let mut f = line.split_whitespace();
                if f.next() == Some("nameserver") {
                    if let Some(addr) = f.next() {
                        let is6 = addr.contains(':');
                        if is6 != v6 {
                            continue;
                        }
                        if !v6 {
                            // Pass 0: non-loopback. Pass 1 (Bash
                            // sole-loopback fallback): loopback
                            // except the systemd-resolved stubs.
                            let loopback = addr.starts_with("127.");
                            if pass == 0 && loopback {
                                continue;
                            }
                            if pass == 1
                                && (!loopback || addr == "127.0.0.53" || addr == "127.0.0.54")
                            {
                                continue;
                            }
                        }
                        found.push(addr.to_string());
                    }
                }
            }
            let valid: Vec<String> = found
                .into_iter()
                .filter(|a| if v6 { a.contains(':') } else { valid_ipv4(a) })
                .collect();
            if !valid.is_empty() {
                return valid.join(" ");
            }
        }
        if v6 {
            break;
        }
    }
    let state = read_state(root, "etc/ddr/.dns-state");
    let key = if v6 { "v6=" } else { "v4=" };
    for field in state.split(';') {
        let field = field.trim();
        if let Some(v) = field.strip_prefix(key) {
            let v = v.trim_matches(|c| c == '"' || c == '\'' || c == '\r' || c == '\t');
            if !v.is_empty() {
                return v.replace(',', " ");
            }
        }
    }
    let v = env.get(if v6 { "DNS_V6" } else { "DNS_V4" });
    if v.is_empty() {
        String::new()
    } else {
        v.replace(',', " ")
    }
}

fn collect_network(root: &Path, lang: &str, env: &crate::envfile::EnvFile, d: &mut PanelData) {
    // Public IPv4 from the Bash cache only (no fetch in render).
    let cache = read_state(root, "etc/ddr/.public_ip.cache");
    let ip = cache.lines().next().unwrap_or("").trim();
    if valid_ipv4(ip) {
        d.ipv4 = ip.to_string();
    }
    // Geo suffix from etc/ddr/.ip-geo (12-line Bash cache), only
    // when it belongs to the shown IPv4 and the UI language.
    if !d.ipv4.is_empty() {
        let geo = read_state(root, "etc/ddr/.ip-geo");
        let lines: Vec<&str> = geo.lines().collect();
        if lines.len() >= 12
            && lines[0].trim() == d.ipv4
            && lines[1].trim() == "success"
            && lines[11].trim() == geo_lang(lang)
        {
            let country = strip_ctrl(lines[2].trim());
            let city = strip_ctrl(lines[4].trim());
            let cc = lines[3].trim();
            let cc2 = lines[10].trim();
            let mobile = lines[8].trim() == "true";
            let hosting = lines[9].trim() == "true";
            let text = format!("{} {} {}", lines[7], lines[5], lines[6]).to_lowercase();
            let dc = hosting
                || [
                    "amazon",
                    "google",
                    "microsoft",
                    "azure",
                    "alibaba",
                    "tencent",
                    "huawei cloud",
                    "oracle",
                    "digitalocean",
                    "linode",
                    "vultr",
                    "ovh",
                    "hetzner",
                    "contabo",
                    "leaseweb",
                    "choopa",
                    "datacenter",
                    "data center",
                    "data centre",
                    "hosting",
                    "vps",
                    "dedicated",
                    "colocation",
                    "cloudflare",
                    "akamai",
                    "fastly",
                    "scaleway",
                    "upcloud",
                    "kamatera",
                    "hostwinds",
                    "bandwagon",
                    "buyvm",
                    "frantech",
                    "serverius",
                    "selectel",
                    "worldstream",
                    "psychz",
                    "quadranet",
                ]
                .iter()
                .any(|k| text.contains(k));
            // B-C20: no ISP/org evidence at all -> unknown, not
            // a confident residential/native verdict.
            let has_evidence = [lines[5], lines[6], lines[7]]
                .iter()
                .any(|l| !l.trim().is_empty())
                || mobile
                || hosting;
            let kind = if mobile {
                i18n::tr(lang, "mi_cell")
            } else if dc {
                i18n::tr(lang, "mi_dc")
            } else if has_evidence {
                i18n::tr(lang, "mi_res")
            } else {
                "?"
            };
            let anycast = text.contains("as13335")
                || text.contains("as209242")
                || text.contains("cloudflare")
                || (!cc2.is_empty() && !cc.is_empty() && cc2 != cc);
            let origin = if anycast {
                i18n::tr(lang, "mi_anycast")
            } else if !cc.is_empty() && cc2 == cc {
                i18n::tr(lang, "mi_native")
            } else {
                "?"
            };
            if !country.is_empty() {
                d.geo = format!(
                    " {country}{}{kind} · {origin}",
                    if city.is_empty() {
                        " · ".to_string()
                    } else {
                        format!(" · {city} · ")
                    }
                );
            }
        }
    }
    // Global-unicast IPv6 from the host (Bash ip -6 scope global,
    // ULA fc00::/7 dropped). DS91: production only -- the
    // empty-sandbox contract is IPv6 none.
    if root == Path::new("/") && in_path("ip") {
        for line in cmd_out("ip", &["-6", "addr", "show", "scope", "global"]).lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("inet6 ") {
                let addr = rest.split('/').next().unwrap_or("");
                let lower = addr.to_lowercase();
                let ula = (lower.starts_with("fc") || lower.starts_with("fd"))
                    && lower.chars().nth(2).is_some_and(|c| c.is_ascii_hexdigit())
                    && lower.chars().nth(3).is_some_and(|c| c.is_ascii_hexdigit())
                    && lower.chars().nth(4) == Some(':');
                if !addr.is_empty() && !ula {
                    d.ipv6 = addr.to_string();
                    break;
                }
            }
        }
    }
    d.dns4 = dns_group(root, false, env);
    d.dns6 = dns_group(root, true, env);
    let state = read_state(root, "etc/ddr/.dns-state");
    let mut mode = String::new();
    for field in state.split(';') {
        if let Some(v) = field.trim().strip_prefix("mode=") {
            mode = v
                .trim_matches(|c| c == '"' || c == '\'' || c == ' ')
                .to_string();
        }
    }
    if mode.is_empty() {
        let resolved = read_state(root, "etc/systemd/resolved.conf");
        mode = if resolved.lines().any(|l| l.starts_with("DNSOverTLS=yes")) {
            "dot".into()
        } else {
            "plain".into()
        };
    }
    d.dns_mode = match mode.as_str() {
        "dot" => "DoT".into(),
        "doh" => "DoH".into(),
        _ => i18n::tr(lang, "mi_dns_plain").to_string(),
    };
    if mode == "doh" && d.dns4.is_empty() && d.dns6.is_empty() {
        let toml = read_state(root, "etc/dnscrypt-proxy/dnscrypt-proxy.toml");
        for line in toml.lines() {
            if line.starts_with("server_names") {
                if let Some(name) = line.split('\'').nth(1) {
                    d.dns4 = name.to_string();
                }
            }
        }
    }
}

fn xray_node_name(ib: &Value) -> String {
    let proto = ib.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
    match proto {
        "vless" => {
            let flow = ib
                .pointer("/settings/clients/0/flow")
                .and_then(|f| f.as_str())
                .unwrap_or("");
            let network = ib
                .pointer("/streamSettings/network")
                .and_then(|f| f.as_str())
                .unwrap_or("");
            if flow.starts_with("xtls") {
                "Vision".into()
            } else if network == "xhttp" {
                "XHTTP".into()
            } else {
                "VLESS".into()
            }
        }
        "shadowsocks" => "SS".into(),
        "vmess" => "VMess".into(),
        "trojan" => "Trojan".into(),
        "socks" => "SOCKS5".into(),
        other => strip_ctrl(other),
    }
}

fn singbox_node_name(ib: &Value) -> String {
    match ib.get("type").and_then(|p| p.as_str()).unwrap_or("") {
        "vless" => "VLESS".into(),
        "shadowsocks" => "SS".into(),
        "hysteria2" => "Hy2".into(),
        "mixed" | "socks" => "SOCKS5".into(),
        "trojan" => "Trojan".into(),
        "tuic" => "TUIC".into(),
        "anytls" => "AnyTLS".into(),
        "shadowtls" => "ShadowTLS".into(),
        other => strip_ctrl(other),
    }
}

/// ShadowTLS companion SS inbound tag (b15-2): the generator
/// names the inner SS `shadowtls-ss` for `shadowtls-in`, and
/// `<tag>-ss` for later inbounds (shadowtls-in-2-ss). One shared
/// predicate so collection and segment labelling cannot drift.
fn is_shadowtls_companion(tag: &str) -> bool {
    tag == "shadowtls-ss" || (tag.starts_with("shadowtls-in") && tag.ends_with("-ss"))
}

/// Outer ShadowTLS tag paired with a companion tag.
fn shadowtls_outer_tag(tag: &str) -> Option<String> {
    if tag == "shadowtls-ss" {
        Some("shadowtls-in".into())
    } else if is_shadowtls_companion(tag) {
        tag.strip_suffix("-ss").map(str::to_string)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_nodes(
    root: &Path,
    lang: &str,
    xr_cfg: &Option<Value>,
    sb_cfg: &Option<Value>,
    env: &crate::envfile::EnvFile,
    xrun: bool,
    srun: bool,
    hrun: bool,
    ssrun: bool,
    d: &mut PanelData,
) {
    // Bash gates node/SNI collection on the core running; a stopped
    // core's nodes do not list (the cell shows red instead).
    let mut nodes: Vec<String> = Vec::new();
    let mut sni_rows: Vec<(String, String)> = Vec::new();
    if xrun {
        for ib in inbounds(xr_cfg) {
            let tag = ib.get("tag").and_then(|t| t.as_str()).unwrap_or("");
            if tag == "api" {
                continue;
            }
            if let Some(p) = port_of(ib) {
                nodes.push(format!("{}:{p}", xray_node_name(ib)));
            }
            if let Some(sn) = ib
                .pointer("/streamSettings/realitySettings/serverNames/0")
                .and_then(|s| s.as_str())
            {
                if !sn.is_empty() {
                    if let Some(p) = port_of(ib) {
                        let name = xray_node_name(ib);
                        if ["Vision", "XHTTP", "VLESS", "Trojan", "VMess"].contains(&name.as_str())
                        {
                            sni_rows.push((format!("{name}:{p}"), strip_ctrl(sn)));
                        }
                    }
                }
            }
        }
    }
    if srun {
        for ib in inbounds(sb_cfg) {
            let tag = ib.get("tag").and_then(|t| t.as_str()).unwrap_or("");
            let shadow_ss = is_shadowtls_companion(tag);
            if shadow_ss || tag == "vmess-ws-in" || tag == "vless-ws-in" {
                continue;
            }
            if let Some(p) = port_of(ib) {
                nodes.push(format!("{}:{p}", singbox_node_name(ib)));
            }
            let sn = ib
                .pointer("/tls/reality/handshake/server")
                .and_then(|s| s.as_str())
                .or_else(|| ib.pointer("/tls/server_name").and_then(|s| s.as_str()))
                .or_else(|| ib.pointer("/handshake/server").and_then(|s| s.as_str()))
                .unwrap_or("");
            let name = singbox_node_name(ib);
            if !sn.is_empty()
                && ["VLESS", "AnyTLS", "Trojan", "TUIC", "ShadowTLS"].contains(&name.as_str())
            {
                if let Some(p) = port_of(ib) {
                    sni_rows.push((format!("{name}:{p}"), strip_ctrl(sn)));
                }
            }
        }
    }
    if ssrun {
        if let Some(cfg) = read_jsonc_state(root, "etc/shadowsocks/config.json") {
            if let Some(p) = port_of(&json_port_value(&cfg)) {
                nodes.push(format!("SS:{p}"));
            }
        }
    }
    if hrun {
        let base = hy2_live_base_port(root, env);
        let base = base.as_str();
        if !base.is_empty() {
            let mut note = format!("Hy2:{base}");
            if env.get("HY2_HOP") == "true" {
                let (a, b) = (env.get("HY2_RANGE_START"), env.get("HY2_RANGE_END"));
                if !a.is_empty() && !b.is_empty() {
                    note.push(' ');
                    note.push_str(&i18n::trf(lang, "mi_hy2_hop", &[&format!("{a}-{b}")]));
                }
            }
            nodes.push(note);
        }
    }
    sort_cells(&mut nodes);
    d.nodes = nodes;
    // SNI rows: dedupe (cell, sni), stable panel-rank sort.
    let mut seen: Vec<(String, String)> = Vec::new();
    for row in sni_rows {
        if !seen.contains(&row) {
            seen.push(row);
        }
    }
    seen.sort_by_key(|(cell, _)| panel_rank(cell));
    d.sni_rows = seen;
}

fn segment_label(
    core: &str,
    tag: &str,
    xr_cfg: &Option<Value>,
    sb_cfg: &Option<Value>,
    env: &crate::envfile::EnvFile,
    root: &Path,
) -> Option<String> {
    // None = registry not live (inbound gone from its config).
    match core {
        "xray" => {
            for ib in inbounds(xr_cfg) {
                if ib.get("tag").and_then(|t| t.as_str()) == Some(tag) {
                    return Some(match port_of(ib) {
                        Some(p) => format!("{}:{p}", xray_node_name(ib)),
                        None => strip_ctrl(tag),
                    });
                }
            }
            None
        }
        "sing-box" => {
            for ib in inbounds(sb_cfg) {
                if ib.get("tag").and_then(|t| t.as_str()) == Some(tag) {
                    if is_shadowtls_companion(tag) {
                        // Pair with THIS companion's outer inbound
                        // by tag (b15-2); only fall back to the
                        // first ShadowTLS inbound when the paired
                        // outer tag is absent from the config.
                        let outer = shadowtls_outer_tag(tag);
                        let stp = inbounds(sb_cfg)
                            .iter()
                            .find(|i| {
                                outer.as_deref().is_some_and(|o| {
                                    i.get("tag").and_then(|t| t.as_str()) == Some(o)
                                })
                            })
                            .and_then(|i| port_of(i))
                            .or_else(|| {
                                inbounds(sb_cfg)
                                    .iter()
                                    .find(|i| {
                                        i.get("type").and_then(|t| t.as_str()) == Some("shadowtls")
                                    })
                                    .and_then(|i| port_of(i))
                            })
                            .or_else(|| port_of(ib));
                        if let Some(p) = stp {
                            return Some(format!("ShadowTLS:{p}"));
                        }
                    }
                    return Some(match port_of(ib) {
                        Some(p) => format!("{}:{p}", singbox_node_name(ib)),
                        None => strip_ctrl(tag),
                    });
                }
            }
            None
        }
        "hy2" | "hysteria" => {
            if is_file_state(root, "etc/hysteria/config.yaml") {
                let base = hy2_live_base_port(root, env);
                Some(format!(
                    "Hy2:{}",
                    if base.is_empty() { "?" } else { base.as_str() }
                ))
            } else {
                None
            }
        }
        "shadowsocks" => {
            let cfg = read_jsonc_state(root, "etc/shadowsocks/config.json")?;
            let p = port_of(&json_port_value(&cfg))?;
            Some(format!("SS:{p}"))
        }
        _ => None,
    }
}

fn collect_users(
    root: &Path,
    lang: &str,
    xr_cfg: &Option<Value>,
    sb_cfg: &Option<Value>,
    env: &crate::envfile::EnvFile,
    d: &mut PanelData,
) {
    // DS91: enumerate only through a link-free chain; a planted
    // users.d (or ancestor) link must not expose a host registry.
    let dir = state_path(root, "etc/ddr/users.d");
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(dir) = dir.filter(|d| {
        std::fs::symlink_metadata(d)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
    }) {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".json")
                    && ["xray__", "sing-box__", "hy2__", "shadowsocks__"]
                        .iter()
                        .any(|pre| name.starts_with(pre))
                    && is_file(&p)
                    && chain_no_symlink(root, &p)
                {
                    files.push(p);
                }
            }
        }
    }
    files.sort();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.as_secs() as i64)
        .unwrap_or(0);
    let mut segments: Vec<(String, Vec<String>)> = Vec::new();
    for f in files {
        let Some(reg) = read_jsonc(&f) else { continue };
        let core = reg.get("core").and_then(|c| c.as_str()).unwrap_or("");
        let tag = reg.get("tag").and_then(|c| c.as_str()).unwrap_or("");
        let Some(seg) = segment_label(core, tag, xr_cfg, sb_cfg, env, root) else {
            continue;
        };
        let mut tokens: Vec<String> = Vec::new();
        if let Some(users) = reg.get("users").and_then(|u| u.as_array()) {
            for u in users {
                let blocked = u
                    .get("blocked")
                    .and_then(|b| b.as_str())
                    .map(|b| !b.is_empty())
                    .unwrap_or(false);
                let disabled = u.get("disabled").and_then(|b| b.as_bool()).unwrap_or(false);
                if blocked || disabled {
                    continue; // Bash collect filters these out
                }
                let name = strip_ctrl(u.get("name").and_then(|n| n.as_str()).unwrap_or(""));
                let name = name.as_str();
                if name.is_empty() {
                    continue;
                }
                let used = u.get("used_up").and_then(|n| n.as_u64()).unwrap_or(0)
                    + u.get("used_down").and_then(|n| n.as_u64()).unwrap_or(0);
                let mut tok = if core == "sing-box" || used == 0 {
                    format!("{name} -")
                } else {
                    let quota_gb = u
                        .get("quota_gb")
                        .and_then(|n| n.as_f64())
                        .filter(|q| q.is_finite() && *q >= 0.0)
                        .unwrap_or(0.0);
                    let quota = (quota_gb * 1073741824.0) as u64;
                    if quota > 0 {
                        format!("{name} {}/{}", fmt_bytes(used), fmt_bytes(quota))
                    } else {
                        format!("{name} {}", fmt_bytes(used))
                    }
                };
                let expire = u.get("expire_at").and_then(|n| n.as_i64()).unwrap_or(0);
                if expire != 0 && expire <= now {
                    tok.push_str(&format!(" · {}", i18n::tr(lang, "mi_u_expired")));
                } else if expire > now {
                    let days = ((expire - now) as f64 / 86400.0).ceil() as i64;
                    tok.push_str(&format!(
                        " · {}",
                        i18n::trf(lang, "mi_u_days", &[&days.to_string()])
                    ));
                }
                tokens.push(tok);
            }
        }
        if !tokens.is_empty() {
            segments.push((seg, tokens));
        }
    }
    segments.sort_by_key(|(seg, _)| panel_rank(seg));
    d.user_segments = segments;
}

/// Bash singbox_orphan_banner_report line, or None when there is
/// no orphan (the common case: nothing printed). Read-only.
pub fn orphan_line(root: &Path, lang: &str) -> Option<String> {
    // A-Box home gone (fresh / complete uninstall) or config
    // present: no orphan.
    // DS91: a planted ancestor link must neither fake nor
    // suppress the banner; untrusted chain means no banner.
    if !chain_no_symlink(root, &rp(root, "etc/ddr")) || !rp(root, "etc/ddr").is_dir() {
        return None;
    }
    let cfg = rp(root, "etc/sing-box/config.json");
    if cfg.exists() && !cfg.is_symlink() && chain_no_symlink(root, &cfg) {
        return None;
    }
    let manifest = read_state(root, "etc/ddr/.managed-core-files.tsv");
    let manifest_family = manifest.lines().any(|l| {
        let mut f = l.split('\t');
        matches!(f.next(), Some("F") | Some("D")) && f.next() == Some("sing-box")
    });
    let family_paths = [
        "usr/local/bin/sing-box",
        "etc/sing-box",
        "etc/systemd/system/sing-box.service",
        "etc/init.d/sing-box",
        "etc/conf.d/sing-box",
    ];
    let surviving: Vec<&str> = family_paths
        .iter()
        .copied()
        .filter(|rel| {
            let p = rp(root, rel);
            chain_no_symlink(root, &p) && (p.exists() || p.is_symlink())
        })
        .collect();
    let evidence = manifest_family
        || !surviving.is_empty()
        || cfg.is_symlink()
        || service_running(root, "sing-box");
    if !evidence {
        return None;
    }
    // Grade rebuild-offerable; any failure downgrades to suspect.
    let mut suspect = cfg.is_symlink();
    // b15-1 (sandbox root): a family path that exists but sits
    // behind/on a symlink was dropped from `surviving`, so it
    // never reached the grading loop below and the banner could
    // grade detected instead of suspect. Existence (incl.
    // dangling link) with an untrusted chain is itself suspect.
    // Production root: chain_no_symlink is always true, no change.
    for rel in &family_paths {
        let p = rp(root, rel);
        if std::fs::symlink_metadata(&p).is_ok() && !chain_no_symlink(root, &p) {
            suspect = true;
        }
    }
    for rel in &surviving {
        let p = rp(root, rel);
        if p.is_symlink()
            || !manifest
                .lines()
                .any(|l| l.split('\t').nth(2) == Some(&format!("/{rel}")))
        {
            suspect = true;
        }
    }
    let env = crate::envfile::parse_env(&read_state(root, "etc/ddr/.env"));
    if env.get("CORE") != "singbox" || !manifest_family {
        suspect = true;
    }
    let desired = read_state(root, "etc/ddr/.desired_state");
    if !desired.contains("RUNNING") {
        suspect = true;
    }
    if service_running(root, "sing-box") {
        suspect = true;
    }
    Some(
        crate::i18n::tr(
            lang,
            if suspect {
                "v202_orphan_suspect"
            } else {
                "v202_orphan_detected"
            },
        )
        .to_string(),
    )
}

fn label_row(theme: Theme, label: &str, value: &str) -> String {
    format!(
        "  {}  {}\n",
        theme.cyan(&format!("{label}：")),
        theme.lblw(value)
    )
}

fn cont_pad(label: &str) -> String {
    " ".repeat(display_width_pub(label) + 6)
}

/// Pad to `w` terminal cells (display width, not char count):
/// CJK/fullwidth names occupy 2 cells per char and combining
/// marks 0, so char-count padding misaligns the panel columns.
fn pad_display(s: &str, w: usize) -> String {
    let n = display_width_pub(s);
    if n >= w {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(w - n))
    }
}

/// Render the panel (Bash _menu_info_display). Plain theme gives
/// the exact plain text; colored theme paints CYAN labels, LBLW
/// values and the three-state dots.
pub fn render(lang: &str, theme: Theme, d: &PanelData) -> String {
    let tr = |k: &str| i18n::tr(lang, k);
    let rule = theme.cyan(&"═".repeat(80));
    let mut out = String::new();
    // Status matrix: 16 cells, 4 per row, [ name<11 dot ].
    for row in 0..4 {
        let mut line = "  ".to_string();
        for col in 0..4 {
            if col > 0 {
                line.push_str("  ");
            }
            let i = row * 4 + col;
            let dot = theme.status_dot(match d.cells[i] {
                Run => Some(true),
                Stop => Some(false),
                Off => None,
            });
            line.push_str(&format!(
                "[ {} {} ]",
                theme.cyan(&pad_display(CELL_NAMES[i], 11)),
                dot
            ));
        }
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&rule);
    out.push('\n');
    // System / hardware.
    out.push_str(&label_row(
        theme,
        tr("mi_system"),
        &format!(
            "{} · {} {} · {} · {}",
            d.os,
            tr("mi_kernel"),
            d.kernel,
            d.virt,
            i18n::trf(lang, "mi_uptime", &[&d.up_days])
        ),
    ));
    out.push('\n');
    let disk_kind = if d.disk_kind.is_empty() {
        String::new()
    } else {
        format!(" {}", d.disk_kind)
    };
    out.push_str(&label_row(
        theme,
        tr("mi_hw"),
        &format!(
            "{} ({}{}) · {} {}/{}G · {} {}{}",
            d.cpu_model,
            d.cpu_n,
            tr("mi_cores"),
            tr("mi_mem"),
            d.mem_used,
            d.mem_tot,
            tr("mi_disk"),
            d.disk,
            disk_kind
        ),
    ));
    out.push('\n');
    // Network.
    let net_label = tr("mi_net");
    let netpad = cont_pad(net_label);
    let v4dot = if d.ipv4.is_empty() {
        "○".to_string()
    } else {
        theme.green("●")
    };
    let v4shown = if d.ipv4.is_empty() { "?" } else { &d.ipv4 };
    out.push_str(&format!(
        "  {}  {} {} {}\n",
        theme.cyan(&format!("{net_label}：")),
        theme.lblw("IPv4"),
        v4dot,
        theme.lblw(&format!("{v4shown}{}", d.geo))
    ));
    if d.ipv6.is_empty() {
        out.push_str(&format!(
            "{netpad}{} ○ {}\n",
            theme.lblw("IPv6"),
            theme.gray(tr("mi_none"))
        ));
    } else {
        out.push_str(&format!(
            "{netpad}{} {} {}\n",
            theme.lblw("IPv6"),
            theme.green("●"),
            theme.lblw(&d.ipv6)
        ));
    }
    if !d.dns4.is_empty() || !d.dns6.is_empty() || !d.dns_mode.is_empty() {
        let dns4 = if d.dns4.is_empty() {
            tr("mi_none")
        } else {
            &d.dns4
        };
        let dns6 = if d.dns6.is_empty() {
            tr("mi_none")
        } else {
            &d.dns6
        };
        let mode = if d.dns_mode.is_empty() {
            String::new()
        } else {
            format!(" · {}", d.dns_mode)
        };
        out.push_str(&format!(
            "{netpad}{}  {}\n",
            theme.lblw("DNS"),
            theme.lblw(&format!("IPv4 {dns4} · IPv6 {dns6}{mode}"))
        ));
    }
    out.push('\n');
    // Users (only when users or nodes exist).
    if !d.user_segments.is_empty() || !d.nodes.is_empty() {
        if d.user_segments.is_empty() {
            out.push_str(&label_row(theme, tr("mi_users"), tr("mi_users_none")));
        } else {
            for (i, line) in user_lines(d).iter().enumerate() {
                if i == 0 {
                    out.push_str(&label_row(theme, tr("mi_users"), line));
                } else {
                    out.push_str(&format!(
                        "{}{}\n",
                        cont_pad(tr("mi_users")),
                        theme.lblw(line)
                    ));
                }
            }
        }
        out.push('\n');
    }
    // Nodes + SNI.
    if d.nodes.is_empty() {
        out.push_str(&label_row(theme, tr("mi_nodes"), tr("mi_no_nodes")));
    } else {
        let w = d
            .nodes
            .iter()
            .map(|n| display_width_pub(n))
            .max()
            .unwrap_or(14)
            .clamp(14, 20);
        let mut rows: Vec<String> = Vec::new();
        for chunk in d.nodes.chunks(3) {
            let row = match chunk.len() {
                3 => format!(
                    "{} | {} | {}",
                    pad_display(&chunk[0], w),
                    pad_display(&chunk[1], w),
                    chunk[2]
                ),
                2 => format!("{} | {}", pad_display(&chunk[0], w), chunk[1]),
                _ => chunk[0].clone(),
            };
            rows.push(row);
        }
        for (i, row) in rows.iter().enumerate() {
            if i == 0 {
                out.push_str(&label_row(theme, tr("mi_nodes"), row));
            } else {
                out.push_str(&format!(
                    "{}{}\n",
                    cont_pad(tr("mi_nodes")),
                    theme.lblw(row)
                ));
            }
        }
        if !d.sni_rows.is_empty() {
            out.push('\n');
            let sw = d
                .sni_rows
                .iter()
                .map(|(seg, _)| display_width_pub(seg))
                .max()
                .unwrap_or(14)
                .clamp(14, 22);
            for (i, (seg, sni)) in d.sni_rows.iter().enumerate() {
                if i == 0 {
                    out.push_str(&format!(
                        "  {}   {}\n",
                        theme.cyan("SNI："),
                        theme.lblw(&format!("{}  {sni}", pad_display(seg, sw)))
                    ));
                } else {
                    out.push_str(&format!(
                        "          {}\n",
                        theme.lblw(&format!("{}  {sni}", pad_display(seg, sw)))
                    ));
                }
            }
        }
    }
    out.push('\n');
    // Legend.
    // No mi_quick_r legend: the r/R row was removed 2026-12-11.
    out.push_str(&format!(
        "  {}{} {}{}  ·  {} {}\n",
        theme.cyan(&format!("{}：  ", tr("mi_state"))),
        theme.green("●"),
        theme.lblw(&format!("{}  ·  ○ ", tr("mi_run"))),
        theme.lblw(tr("mi_off")),
        theme.red("●"),
        theme.lblw(tr("mi_fault"))
    ));
    out.push_str(&rule);
    out.push('\n');
    out
}

fn user_lines(d: &PanelData) -> Vec<String> {
    // Segment text: label padded to usw (10..22) + two spaces,
    // tokens joined " · ", wrapped at 3 per line.
    let usw = d
        .user_segments
        .iter()
        .map(|(seg, _)| display_width_pub(seg))
        .max()
        .unwrap_or(10)
        .clamp(10, 22);
    let mut segs: Vec<Vec<String>> = Vec::new();
    for (seg, tokens) in &d.user_segments {
        let mut lines: Vec<String> = Vec::new();
        for (i, chunk) in tokens.chunks(3).enumerate() {
            let head = if i == 0 {
                format!("{}  ", pad_display(seg, usw))
            } else {
                " ".repeat(usw + 2)
            };
            lines.push(format!("{head}{}", chunk.join(" · ")));
        }
        segs.push(lines);
    }
    // Fixed-column grid for single-line segments (Bash scheme C).
    let cw = segs
        .iter()
        .filter(|s| s.len() == 1 && display_width_pub(&s[0]) <= 37)
        .map(|s| display_width_pub(&s[0]))
        .max()
        .unwrap_or(0);
    let cols = if cw > 24 { 2 } else { 3 };
    let mut out: Vec<String> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let flush = |row: &mut Vec<String>, out: &mut Vec<String>| {
        if row.is_empty() {
            return;
        }
        let line = row
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if i + 1 == row.len() {
                    c.clone()
                } else {
                    pad_display(c, cw)
                }
            })
            .collect::<Vec<_>>()
            .join(" | ");
        out.push(line.trim_end().to_string());
        row.clear();
    };
    for seg in segs {
        if seg.len() > 1 || display_width_pub(&seg[0]) > 37 {
            flush(&mut row, &mut out);
            out.extend(seg);
        } else {
            row.push(seg[0].clone());
            if row.len() >= cols {
                flush(&mut row, &mut out);
            }
        }
    }
    flush(&mut row, &mut out);
    out
}

#[cfg(test)]
mod n28_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn root(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-menuinfo-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn n28_warp_and_traffic_read_actual_write_paths() {
        let r = root("n28");
        // Empty machine: both Off.
        let d = collect(&r, "zh");
        assert_eq!(d.cells[8], Off);
        assert_eq!(d.cells[12], Off);
        // Legacy routing-state outbounds alone must NOT light WARP
        // (nothing writes warp-out there any more).
        write(
            &r,
            "etc/ddr/.routing-state",
            r#"{"version":1,"outbounds":[{"tag":"warp-out"}],"rules":[]}"#,
        );
        assert_eq!(collect(&r, "zh").cells[8], Off);
        // warp-out spliced into the live xray config (the actual
        // deploy write path): present, core down in sandbox = Stop.
        write(
            &r,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"warp-out","protocol":"wireguard"}]}"#,
        );
        assert_eq!(collect(&r, "zh").cells[8], Stop);
        // Removed from live config: Off again even though the
        // stale routing-state entry remains.
        write(
            &r,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#,
        );
        assert_eq!(collect(&r, "zh").cells[8], Off);
        // sing-box live config counts too (legacy outbound form).
        write(
            &r,
            "etc/sing-box/config.json",
            r#"{"inbounds":[],"outbounds":[{"type":"wireguard","tag":"warp-out"}]}"#,
        );
        assert_eq!(collect(&r, "zh").cells[8], Stop);
        // sing-box 1.14 form: warp-out lives in endpoints[].
        write(
            &r,
            "etc/sing-box/config.json",
            r#"{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"endpoints":[{"type":"wireguard","tag":"warp-out"}]}"#,
        );
        assert_eq!(collect(&r, "zh").cells[8], Stop);
        // Traffic: limit in .env (actual setup write path) lights
        // Run; blocked period file flips to Stop; removing the
        // limit turns it Off regardless of stale state files.
        write(&r, "etc/ddr/.traffic-pair-state", "stale\n");
        assert_eq!(collect(&r, "zh").cells[12], Off);
        write(
            &r,
            "etc/ddr/.env",
            "TRAFFIC_LIMIT_GB='100'\nTRAFFIC_LIMIT_MODE='total'\n",
        );
        assert_eq!(collect(&r, "zh").cells[12], Run);
        write(&r, "etc/ddr/.traffic-block-state", "2026-12\n");
        assert_eq!(collect(&r, "zh").cells[12], Stop);
        write(&r, "etc/ddr/.env", "TRAFFIC_LIMIT_GB='0'\n");
        assert_eq!(collect(&r, "zh").cells[12], Off);
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn b14_cmd_run_recovers_output_when_grandchild_holds_pipe() {
        // Child prints, backgrounds a sleeper inheriting stdout,
        // exits: reader never sees EOF, drain times out, and the
        // buffered output must still be returned (b14-1).
        let (ok, out) = cmd_run(
            "sh",
            &["-c", "echo hello-panel; sleep 3 & exit 0"],
            std::time::Duration::from_secs(5),
            true,
        )
        .unwrap();
        assert!(ok);
        assert_eq!(out.trim(), "hello-panel");
    }

    #[test]
    fn b15_shadowtls_companion_pairing_and_orphan_suspect() {
        assert!(is_shadowtls_companion("shadowtls-ss"));
        assert!(is_shadowtls_companion("shadowtls-in-2-ss"));
        assert!(!is_shadowtls_companion("shadowtls-in"));
        assert_eq!(
            shadowtls_outer_tag("shadowtls-ss").as_deref(),
            Some("shadowtls-in")
        );
        assert_eq!(
            shadowtls_outer_tag("shadowtls-in-2-ss").as_deref(),
            Some("shadowtls-in-2")
        );
        // Second ShadowTLS inbound: companion label shows the
        // paired outer port, not its own SS port or the first
        // outer's port.
        let sb: Value = serde_json::json!({"inbounds": [
            {"type": "shadowtls", "tag": "shadowtls-in", "listen_port": 8443},
            {"type": "shadowsocks", "tag": "shadowtls-ss", "listen_port": 18080},
            {"type": "shadowtls", "tag": "shadowtls-in-2", "listen_port": 9443},
            {"type": "shadowsocks", "tag": "shadowtls-in-2-ss", "listen_port": 28080}
        ]});
        let env = crate::envfile::parse_env("");
        let label = segment_label(
            "sing-box",
            "shadowtls-in-2-ss",
            &None,
            &Some(sb),
            &env,
            Path::new("/nonexistent"),
        );
        assert_eq!(label.as_deref(), Some("ShadowTLS:9443"));

        // b15-1: sandbox orphan whose only family path is a
        // symlink grades suspect, never detected.
        let r = root("orphan-suspect");
        write(&r, "etc/ddr/.env", "CORE='singbox'\n");
        write(&r, "etc/ddr/.desired_state", "RUNNING\n");
        write(
            &r,
            "etc/ddr/.managed-core-files.tsv",
            "F\tsing-box\t/usr/local/bin/sing-box\n",
        );
        std::fs::create_dir_all(r.join("usr/local/bin")).unwrap();
        std::os::unix::fs::symlink("/bin/true", r.join("usr/local/bin/sing-box")).unwrap();
        let line = orphan_line(&r, "en").expect("orphan banner");
        assert_eq!(
            line,
            crate::i18n::tr("en", "v202_orphan_suspect"),
            "symlinked family path must grade suspect"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn cmd_run_times_out_instead_of_wedging_panel() {
        // A hung probe (sleep 5) must be killed at the deadline
        // and reported unknown, for both capture and status forms.
        for capture in [true, false] {
            let started = std::time::Instant::now();
            let out = cmd_run(
                "sleep",
                &["5"],
                std::time::Duration::from_millis(150),
                capture,
            );
            assert!(out.is_none(), "capture={capture}: {out:?}");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(3),
                "capture={capture} blocked {:?}",
                started.elapsed()
            );
        }
        // Fast commands still answer normally.
        let (ok, out) = cmd_run("uname", &["-s"], CMD_TIMEOUT, true).unwrap();
        assert!(ok && !out.trim().is_empty(), "{out:?}");
        assert!(cmd_ok("true", &[]));
        assert!(!cmd_ok("false", &[]));
        assert!(!cmd_ok("abox-no-such-prog-xyz", &[]));
        assert_eq!(cmd_out("abox-no-such-prog-xyz", &[]), "");
    }

    #[test]
    fn services_running_sandbox_never_spawns() {
        // Sandbox root: all false, no systemctl/rc-service spawn.
        assert_eq!(
            services_running(Path::new("/nonexistent"), &["xray", "sing-box"]),
            vec![false, false]
        );
        assert_eq!(services_running(Path::new("/"), &[]), Vec::<bool>::new());
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn n64_cpu_model_aarch64_fallback() {
        let arm = "processor\t: 0\nBogoMIPS\t: 50.00\nFeatures\t: fp asimd\nCPU part\t: 0xd0c\n";
        let m = cpu_model_from_cpuinfo(arm);
        assert!(m.contains("0xd0c"), "{m}");
        assert_eq!(cpu_model_from_cpuinfo("Hardware\t: BCM2835\n"), "BCM2835");
        let x86 = "model name\t: Intel(R) Core(TM) i7-9700 CPU @ 3.00GHz\n";
        assert_eq!(cpu_model_from_cpuinfo(x86), "Intel Core i7-9700");
        assert_eq!(cpu_model_from_cpuinfo(""), std::env::consts::ARCH);
    }
}

#[cfg(test)]
mod ds91_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn root(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-ds91-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    fn link(target: &Path, at: &Path) {
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, at).unwrap();
    }

    #[test]
    fn ds91_ancestor_symlink_must_not_leak_host_state() {
        // Host tree with deployment state; sandbox `etc` is a
        // symlink to it. Final components are regular files, so a
        // final-component-only check passes and leaks.
        let host = root("host");
        write(&host, "etc/ddr/.env", "TRAFFIC_LIMIT_GB='100'\n");
        write(&host, "etc/ddr/.public_ip.cache", "203.0.113.7\n");
        write(&host, "etc/ddr/.traffic-block-state", "2026-12\n");
        let r = root("sbx");
        link(&host.join("etc"), &r.join("etc"));
        let d = collect(&r, "zh");
        assert_eq!(d.ipv4, "", "ancestor link leaked host cache");
        assert_eq!(d.cells[12], Off, "ancestor link leaked traffic state");
        let _ = std::fs::remove_dir_all(&r);
        let _ = std::fs::remove_dir_all(&host);
    }

    #[test]
    fn ds91_users_d_symlink_must_not_enumerate_host_registry() {
        let host = root("uhost");
        write(
            &host,
            "users.d/sing-box__trojan-landing.json",
            r#"{"core":"sing-box","tag":"trojan-landing","users":[{"name":"alice"}]}"#,
        );
        let r = root("usbx");
        write(
            &r,
            "etc/sing-box/config.json",
            r#"{"inbounds":[{"type":"trojan","tag":"trojan-landing","listen_port":443}]}"#,
        );
        link(&host.join("users.d"), &r.join("etc/ddr/users.d"));
        let d = collect(&r, "zh");
        assert!(
            d.user_segments.is_empty(),
            "users.d link leaked registry: {:?}",
            d.user_segments
        );
        let _ = std::fs::remove_dir_all(&r);
        let _ = std::fs::remove_dir_all(&host);
    }

    #[test]
    fn ds91_final_symlink_must_not_fake_traffic_or_argo_state() {
        let host = root("fhost");
        write(&host, "nonempty", "2026-12\n");
        let r = root("fsbx");
        write(&r, "etc/ddr/.env", "TRAFFIC_LIMIT_GB='100'\n");
        link(
            &host.join("nonempty"),
            &r.join("etc/ddr/.traffic-block-state"),
        );
        link(&host.join("nonempty"), &r.join("etc/ddr/.argo-state"));
        let d = collect(&r, "zh");
        assert_eq!(d.cells[12], Run, "linked block-state faked Stop");
        assert_eq!(d.cells[9], Off, "linked argo-state faked Stop");
        let _ = std::fs::remove_dir_all(&r);
        let _ = std::fs::remove_dir_all(&host);
    }

    #[test]
    fn ds91_empty_sandbox_bbr_off_and_no_ipv6() {
        let r = root("empty");
        let d = collect(&r, "zh");
        assert_eq!(d.cells[14], Off, "host BBR leaked into sandbox");
        assert_eq!(d.ipv6, "", "host IPv6 leaked into sandbox");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds91_trojan_any_listening_inbound_is_run() {
        let cfg: Option<Value> = serde_json::from_str(
            r#"{"inbounds":[{"protocol":"trojan","port":8443},{"protocol":"vless","port":443},{"protocol":"trojan","port":9443}]}"#,
        )
        .ok();
        // First Trojan down, second listening: Run (was Stop).
        assert_eq!(trojan_xray_cell(&cfg, &[("tcp".into(), 9443)]), Run);
        assert_eq!(trojan_xray_cell(&cfg, &[]), Stop);
        assert_eq!(trojan_xray_cell(&None, &[("tcp".into(), 443)]), Off);
        let none: Option<Value> =
            serde_json::from_str(r#"{"inbounds":[{"protocol":"vless","port":443}]}"#).ok();
        assert_eq!(trojan_xray_cell(&none, &[("tcp".into(), 443)]), Off);
    }

    #[test]
    fn ds91_disk_kind_from_root_mount_not_first_disk() {
        assert_eq!(
            root_mount_source("overlay / overlay rw 0 0\n"),
            None,
            "overlay root: kind unknown, not loop0's"
        );
        assert_eq!(
            root_mount_source("/dev/loop0 /snap squashfs ro 0 0\n/dev/sda2 / ext4 rw 0 0\n"),
            Some("/dev/sda2".to_string())
        );
        // Last / entry wins (overmount).
        assert_eq!(
            root_mount_source("/dev/sda2 / ext4 rw 0 0\n/dev/mapper/vg-lv / ext4 rw 0 0\n"),
            Some("/dev/mapper/vg-lv".to_string())
        );
        assert_eq!(disk_kind_from_rota("0\n"), "SSD");
        assert_eq!(disk_kind_from_rota("1\n"), "HDD");
        assert_eq!(disk_kind_from_rota(""), "");
    }

    #[test]
    fn ds91_bbr_cell_value() {
        assert_eq!(bbr_cell("bbr\n"), Run);
        assert_eq!(bbr_cell("cubic\n"), Off);
        assert_eq!(bbr_cell(""), Off);
    }

    fn thread_count() -> usize {
        std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix("Threads:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    }

    #[test]
    fn ds91_cmd_run_timeout_reaps_reader_thread() {
        // Grandchild inherits stdout and outlives the killed
        // child; the reader thread must not stay blocked on the
        // pipe after cmd_run returns.
        let _ = cmd_run("true", &[], CMD_TIMEOUT, true);
        std::thread::sleep(std::time::Duration::from_millis(100));
        let before = thread_count();
        for _ in 0..5 {
            let out = cmd_run(
                "sh",
                &["-c", "sleep 3 & wait"],
                std::time::Duration::from_millis(200),
                true,
            );
            assert!(out.is_none());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        let after = thread_count();
        assert!(
            after <= before + 2,
            "reader threads leaked: before={before} after={after}"
        );
    }
}

#[cfg(test)]
mod ds92_tests {
    use super::*;

    fn panel() -> PanelData {
        PanelData::default()
    }

    #[test]
    fn ds92_node_column_pads_by_display_width() {
        // CJK node name: 8 chars but 12 terminal cells; column
        // width clamps to 14 cells, so 2 pad + " | " separator.
        let mut d = panel();
        d.nodes = vec![
            "中文节点:443".into(),
            "Vision:443".into(),
            "Hy2:8443".into(),
        ];
        let out = render("en", Theme::plain(), &d);
        assert!(
            out.contains("中文节点:443   | Vision:443     | Hy2:8443"),
            "{out}"
        );
        // Fullwidth name: 10 chars, 20 cells; width clamps to 20,
        // no pad beyond the separator space.
        d.nodes = vec![
            "Ｖｉｓｉｏｎ：４４３".into(),
            "Vision:443".into(),
            "Hy2:8443".into(),
        ];
        let out = render("en", Theme::plain(), &d);
        assert!(
            out.contains("Ｖｉｓｉｏｎ：４４３ | Vision:443           | Hy2:8443"),
            "{out}"
        );
        // Combining mark: 11 chars, 10 cells; pad 4 + separator.
        d.nodes = vec![
            "e\u{301}clair:443".into(),
            "Vision:443".into(),
            "Hy2:8443".into(),
        ];
        let out = render("en", Theme::plain(), &d);
        assert!(
            out.contains("e\u{301}clair:443     | Vision:443     | Hy2:8443"),
            "{out}"
        );
    }

    #[test]
    fn ds92_sni_column_pads_by_display_width() {
        let mut d = panel();
        d.nodes = vec!["Vision:443".into()];
        d.sni_rows = vec![
            ("中文段:443".into(), "a.example".into()),
            ("Vision:443".into(), "b.example".into()),
        ];
        let out = render("en", Theme::plain(), &d);
        // Both segment names are 10 cells; sw clamps to 14, so
        // 4 pad + 2 separator spaces before each SNI.
        assert!(out.contains("中文段:443      a.example"), "{out}");
        assert!(out.contains("Vision:443      b.example"), "{out}");
    }

    #[test]
    fn ds92_user_segment_pads_by_display_width() {
        let mut d = panel();
        d.user_segments = vec![
            ("中文段".into(), vec!["alice".into()]),
            ("Vision".into(), vec!["bob".into()]),
        ];
        let lines = user_lines(&d);
        assert_eq!(lines, vec!["中文段      alice | Vision      bob"]);
    }

    #[test]
    fn ds92_user_grid_37_threshold_uses_display_width() {
        // Line is 38 cells (12 head + 13 CJK users) but only 25
        // chars: too wide for the grid, must stand alone.
        let mut d = panel();
        d.user_segments = vec![
            ("Vision".into(), vec!["中文用户名中文用户名中文用".into()]),
            ("Hy2".into(), vec!["bob".into()]),
        ];
        let lines = user_lines(&d);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(!lines[0].contains(" | "), "{lines:?}");
        // Line is 32 cells (12 head + 20 combining pairs) but 52
        // chars: fits the grid, must join the next segment.
        d.user_segments = vec![
            ("Vision".into(), vec!["e\u{301}".repeat(20)]),
            ("Hy2".into(), vec!["bob".into()]),
        ];
        let lines = user_lines(&d);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(" | "), "{lines:?}");
    }

    #[test]
    fn ds92_user_grid_24_threshold_uses_display_width() {
        // Each line is 26 cells (12 head + 7 CJK) but 19 chars:
        // cw > 24 means 2 columns, so 3 segments take 2 rows.
        let mut d = panel();
        d.user_segments = vec![
            ("Vision".into(), vec!["中文用户名中文".into()]),
            ("Hy2".into(), vec!["中文用户名中文".into()]),
            ("SS2022".into(), vec!["中文用户名中文".into()]),
        ];
        let lines = user_lines(&d);
        assert_eq!(lines.len(), 2, "{lines:?}");
    }
}

#[cfg(test)]
mod m17_panel_tests {
    use super::*;
    #[test]
    fn m17_df_and_string_ports() {
        assert_eq!(
            df_disk_size(
                "Filesystem Size Used Avail Use% Mounted on\n/dev/sda1 40G 10G 30G 25% /\n"
            )
            .as_deref(),
            Some("40G")
        );
        // Wrapped long filesystem name: field set incomplete.
        assert_eq!(
            df_disk_size("Filesystem Size Used Avail Use% Mounted on\nvery-long-name\n"),
            None
        );
        let cfg = serde_json::json!({"server_port": "8443"});
        assert_eq!(port_of(&json_port_value(&cfg)), Some(8443));
        let ib = serde_json::json!({"listen_port": "443"});
        assert_eq!(port_of(&ib), Some(443));
    }
}

#[cfg(test)]
mod sweep_v210_b_menu_info {
    use super::*;
    use serde_json::json;
    #[test]
    fn raw_fields_sanitized() {
        let ib = json!({"protocol":"evil\u{1b}[31m\u{202e}x"});
        let name = xray_node_name(&ib);
        assert!(
            !name.contains('\u{1b}') && !name.contains('\u{202e}'),
            "{name:?}"
        );
        assert_eq!(strip_ctrl("a\u{7}b"), "ab");
    }
}
#[cfg(test)]
mod round11_menu {
    use super::*;
    #[test]
    fn r11_listen_value_local_all_shapes() {
        for text in [
            "Listen: :8443\n",
            "\"lis\\u0074en\": :8443\n",
            "{listen: ':8443', auth: {type: password}}\n",
            "  listen: :8443\n  auth:\n    type: password\n",
            "? listen\n: :8443\n",
            "listen: !!str :8443\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
        let nested = "trafficStats:\n  listen: 127.0.0.1:9999\n";
        assert_eq!(hy2_listen_value_local(nested), None);
    }
}

#[cfg(test)]
mod round12_menu {
    use super::*;
    #[test]
    fn r12_listen_marker_anchor_and_flow_depth() {
        // R12-1: marker+indent / anchor key read as absent.
        // R12-3: nested flow listen impersonated the main
        // port; quoted/comment text did too.
        for text in [
            "---\n  listen: :8443\n  auth:\n    type: password\n",
            "---\n  {listen: ':8443', auth: {type: password}}\n",
            "&a listen: :8443\n",
            "!!str listen: :8443\n",
            "? listen # mine\n: :8443\n",
            "{trafficStats: {listen: '127.0.0.1:9999'}, listen: ':8443'}\n",
            "{ # mine }\n  listen: ':8443'}\n",
            "listen: :8443\nmasquerade: {type: proxy,\nlisten: ':9999'}\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
        assert_eq!(
            hy2_listen_value_local("{trafficStats: {listen: '127.0.0.1:9999'}}\n"),
            None
        );
        assert_eq!(
            hy2_listen_value_local("{auth: {password: ', listen: :9999'}}\n"),
            None
        );
    }
}

#[cfg(test)]
mod round13_menu {
    use super::*;
    #[test]
    fn r13_plain_and_glued_comment_shapes() {
        for text in [
            "auth:\n  password: a {b\nlisten: :8443\n",
            "auth:\n  password: a 'b\nlisten: :8443\n",
            "acme: {type: dns}# mine {\nlisten: :8443\n",
            "auth:\n  password: 'x'# mine {\nlisten: :8443\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
    }
}

#[cfg(test)]
mod round14_menu {
    use super::*;
    #[test]
    fn r14_flow_comment_before_entry() {
        for text in [
            "{ # mine\n  listen: ':8443'}\n",
            "{auth: x, # mine\n listen: ':8443'}\n",
            "{ # mine }\n listen: ':8443'}\n",
            "auth:\n  password: abc\n    - {def\nlisten: :8443\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
    }
}

#[cfg(test)]
mod round15_menu {
    use super::*;
    #[test]
    fn r15_flow_plain_and_block_scalar_head() {
        for text in [
            "{auth: abc\n    - 'def, listen: ':8443'}\n",
            "'a # b': |\n  x: 'b\nlisten: :8443\n",
            "x:\n    - {'a': '1',\n'b': abc}\n    - {type: other,\nlisten: ':9999'}\nlisten: :8443\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
    }
}

#[cfg(test)]
mod round16_menu {
    use super::*;
    #[test]
    fn r16_explicit_glued_and_unicode() {
        for text in [
            "{? # mine\n listen : ':8443'}\n",
            "{auth: x, ? # mine\n listen : ':8443'}\n",
            "{?listen : ':8443'}\n",
            "{'listen':':8443'}\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
        for text in ["\u{a0}listen: :8443\n", "listen::8443\n"] {
            assert_eq!(hy2_listen_value_local(text), None, "{text:?}");
        }
    }
}

#[cfg(test)]
mod round17_menu {
    use super::*;
    #[test]
    fn r17_flow_value_separators() {
        for text in [
            "{?#mine\n listen : ':8443'}\n",
            "{listen:\n':8443'}\n",
            "{listen:\r\n':8443'}\n",
            "{listen: #mine\n ':8443'}\n",
            "{'listen':#mine\n, listen: ':8443'}\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
    }
}

#[cfg(test)]
mod round18_menu {
    use super::*;
    #[test]
    fn r18_dash_hash_colon_comment_prefix() {
        assert_eq!(
            hy2_listen_value_local("{x: [-#a, b], listen: ':8443'}\n").as_deref(),
            Some(":8443")
        );
        assert_eq!(hy2_listen_value_local("{listen:#mine\n ':8443'}\n"), None);
        assert_eq!(
            hy2_listen_value_local("{listen: &x #a\n ':8443'}\n").as_deref(),
            Some(":8443")
        );
        assert_eq!(
            hy2_listen_value_local("{? &a #mine\n listen : ':8443'}\n").as_deref(),
            Some(":8443")
        );
    }
}

#[cfg(test)]
mod round19_menu {
    use super::*;
    #[test]
    fn r19_block_and_anchor_null() {
        for text in [
            "listen: &x #a\n  ':8443'\n",
            "listen: &x\n  ':8443'\n",
            "?\n  listen\n: ':8443'\n",
            "{listen: &x, listen: ':8443'}\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
        assert_eq!(
            hy2_listen_value_local("{listen: &x, x: 127.0.0.1:9999}\n"),
            None
        );
    }
}

#[cfg(test)]
mod round20_menu {
    use super::*;
    #[test]
    fn r20_continuation_and_explicit() {
        for text in [
            "? listen\n: &x #a\n  ':8443'\n",
            "?\n  'listen'\n: ':8443'\n",
            "?\n  listen #mine\n: ':8443'\n",
            "{? listen\n: ':8443'}\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
        for text in [
            "listen:\n  port: 8443\n",
            "listen: #c\n  port: 8443\n",
            "listen:\n  - :8443\n",
            "listen: &x #a\n  port: 8443\n",
        ] {
            assert_eq!(hy2_listen_value_local(text), None, "{text:?}");
        }
    }
}

#[cfg(test)]
mod round21_menu {
    use super::*;
    #[test]
    fn r21_explicit_comment_and_block_scalar() {
        for text in [
            "{? listen #c\n: ':8443'}\n",
            "{? 'listen' #c\n: ':8443'}\n",
            "listen: &x\n  |\n    :8443\n",
        ] {
            let got = hy2_listen_value_local(text).unwrap_or_default();
            assert!(got.contains(":8443"), "{text:?} got={got:?}");
        }
    }
}

#[cfg(test)]
mod round22_menu {
    use super::*;
    #[test]
    fn r22_continuation_index_inline_block_and_comment_bound() {
        for text in [
            "listen: &x\n\n  :8443\n",
            "listen: &x\n  #c\n  :8443\n",
            "listen: &x |\n  :8443\n",
            "&a listen: |\n  :8443\n",
            "listen: &x\n  |\n    :8443\n   #c\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
        assert_eq!(hy2_listen_value_local("&a listen:\n  'port': 8443\n"), None);
    }
}

#[cfg(test)]
mod round23_menu {
    use super::*;
    #[test]
    fn r23_prefix_on_node_and_block_bound() {
        for text in [
            "listen:\n  &x\n  :8443\n",
            "listen:\n  &x ':8443'\n",
            "? listen\n:\n  &x\n  :8443\n",
            "listen: |2\n     :8443,\n  20000-30000\n",
        ] {
            let got = hy2_listen_value_local(text).unwrap_or_default();
            assert!(got.contains(":8443"), "{text:?} got={got:?}");
        }
        let got =
            hy2_listen_value_local("listen: |2\n     :8443,\n  20000-30000\n").unwrap_or_default();
        assert!(got.contains("20000-30000"), "got={got:?}");
    }
}

#[cfg(test)]
mod round24_menu {
    use super::*;
    #[test]
    fn r24_explicit_mapping_key_base_head_and_unclosed_quote() {
        assert_eq!(hy2_listen_value_local("? listen : ':8443'\n"), None);
        for text in [
            "listen:\n|\n  :8443\n",
            "listen:\n  &x |\n    :8443\n   #c\n",
            "listen: ':8443\n'\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
    }
}

#[cfg(test)]
mod round26_menu {
    use super::*;
    #[test]
    fn r26_explicit_prefix_line_and_block_key() {
        for text in [
            "?\n  &a\n  listen\n: ':8443'\n",
            "? >-\n  listen\n: ':8443'\n",
            "? \"lis\\\n  ten\"\n: ':8443'\n",
        ] {
            assert_eq!(
                hy2_listen_value_local(text).as_deref(),
                Some(":8443"),
                "{text:?}"
            );
        }
    }
}
