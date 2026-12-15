//! Phase4 live execution: Executor (argv whitelist, no shell,
//! timeout), firewall four backends (iptables legacy/nft,
//! nftables, ufw, firewalld), systemctl/OpenRC wrappers.
//!
//! Semantics (specified-IP): when `allowed_sources` is non-empty, only
//! those sources may reach the proxy ports (TCP+UDP, v4+v6); every
//! other source is dropped. The SSH port is always allowed FIRST
//! (anti-lockout) in every backend. Empty sources = feature off:
//! SSH allow only, no DROP (Phase3B behaviour preserved).
//!
//! Live failures return Err after files are persisted; the caller
//! maps that to rc5 (partial apply). Skips (missing unit/binary/
//! systemctl) are reported explicitly, never faked as success.
//!
//! Wiring: apply.rs mounts this file as `apply::live` and re-exports
//! Executor/RecordExecutor/RealExecutor, so main.rs needs no change.
//! To promote to a top-level module instead: add `mod live;` to
//! main.rs and replace the #[path] mount in apply.rs with
//! `pub use crate::live;`.

use crate::tx::{self, Tx};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- Executor

/// Programs the live layer may exec. Bare names (PATH lookup) or
/// absolute paths under /bin, /sbin, /usr/bin, /usr/sbin only --
/// basename matching alone would let /tmp/curl through. Relative
/// paths (./x, bin/x) and shells are refused.
pub const ALLOWED_PROGRAMS: &[&str] = &[
    "systemctl",
    "rc-service",
    "rc-update",
    "iptables",
    "ip6tables",
    "iptables-restore",
    "ip6tables-restore",
    "iptables-legacy",
    "ip6tables-legacy",
    "iptables-legacy-restore",
    "ip6tables-legacy-restore",
    "iptables-nft",
    "ip6tables-nft",
    "iptables-nft-restore",
    "ip6tables-nft-restore",
    "nft",
    "ufw",
    "firewall-cmd",
    "curl",
    // Wallos only: validate_argv additionally requires the exact
    // Wallos install/remove command shapes (see
    // validate_wallos_docker_argv); no other docker argv passes.
    "docker",
    "openssl",
    // Bootstrap/guard legs: exact argv shapes enforced in
    // validate_argv (validate_guard_argv), never blanket-allowed.
    "crontab",
    "sshd",
    "apt-get",
    "dnf",
    "vnstat",
    "ss",
    "xray",
    "date",
    "unzip",
    "tar",
    "sha256sum",
    // Swap/NTP legs: exact argv shapes enforced in
    // validate_guard_argv (fixed /swapfile, set-ntp true only;
    // chmod only `chmod 600 /swapfile`).
    "chmod",
    "fallocate",
    "mkswap",
    "swapon",
    "swapoff",
    "timedatectl",
    // Tune leg: exact argv enforced in validate_guard_argv --
    // `sysctl --system` only (reload /etc/sysctl.d after writing
    // 99-A-Box-tune.conf); no -w/-p/key reads or writes pass.
    "sysctl",
];

pub fn validate_argv(argv: &[&str]) -> io::Result<()> {
    let Some(prog) = argv.first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty argv"));
    };
    if prog.split('/').any(|c| c == "..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("program path with .. refused: {prog}"),
        ));
    }
    let base = if prog.starts_with('/') {
        let (dir, base) = prog.rsplit_once('/').unwrap_or(("", prog));
        // Managed bootstrap binaries: exact install paths (root
        // may be a sandbox prefix in tests) or the cloudflared
        // staging path; argv shapes enforced below.
        let managed = (base == "cloudflared"
            && (*prog == "/usr/local/bin/cloudflared"
                || prog.ends_with("/usr/local/bin/cloudflared")
                || prog.ends_with("/.cloudflared-stage/cloudflared")))
            || (base == "wgcf"
                && (*prog == "/usr/local/bin/wgcf" || prog.ends_with("/usr/local/bin/wgcf")))
            || (base == "xray"
                && (*prog == "/usr/local/bin/xray" || prog.ends_with("/usr/local/bin/xray")));
        if managed
            && !matches!(
                *prog,
                "/usr/local/bin/xray" | "/usr/local/bin/cloudflared" | "/usr/local/bin/wgcf"
            )
        {
            // Sandbox-prefixed managed path (leg2 residual 5): the
            // suffix alone cannot distinguish a sandbox root from
            // /tmp/evil. When the binary exists, it must be owned
            // by root or by our own euid and not group/world
            // writable -- a planted binary owned by another user
            // is refused. A nonexistent path passes validation
            // (spawn will fail honestly; RecordExecutor tests use
            // fictional sandbox paths).
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if let Ok(m) = std::fs::metadata(prog) {
                let euid = unsafe { libc::geteuid() };
                if !m.is_file()
                    || (m.uid() != 0 && m.uid() != euid)
                    || m.permissions().mode() & 0o022 != 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("managed program {prog} has untrusted owner/mode; refusing"),
                    ));
                }
            }
        }
        if !managed && !matches!(dir, "/bin" | "/sbin" | "/usr/bin" | "/usr/sbin") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("program path outside /bin,/sbin,/usr/bin,/usr/sbin refused: {prog}"),
            ));
        }
        base
    } else if prog.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("relative program path refused: {prog}"),
        ));
    } else {
        prog
    };
    if !ALLOWED_PROGRAMS.contains(&base) && !matches!(base, "cloudflared" | "wgcf") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("program not whitelisted: {prog}"),
        ));
    }
    for a in argv {
        if a.bytes().any(|b| b == 0 || (b < 0x20 && b != b'\t')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control character in argv",
            ));
        }
    }
    if base == "docker" {
        validate_wallos_docker_argv(argv)?;
    }
    if base == "curl" {
        // --config only from stdin (secret URL line); a config
        // FILE would let a planted file inject output/upload
        // directives. Upload/form/file-write/proxy-redirect
        // options have no A-Box use and are refused in both
        // `--opt value` and `--opt=value` forms, and inside
        // combined short-flag tokens (leg2 residual 5).
        // Legitimate probe shapes stay: --socks5-hostname
        // (reality probe), --resolve/--cacert (SNI probe).
        const CURL_REFUSED: &[&str] = &[
            "--upload-file",
            "--output-dir",
            "--form",
            "--form-string",
            "--remote-header-name",
            "--remote-name",
            "--remote-name-all",
            "--dump-header",
            "--trace",
            "--trace-ascii",
            "--libcurl",
            "--cookie-jar",
            "--stderr",
            "--cert",
            "--key",
            "--capath",
            "--pinnedpubkey",
            "--engine",
            "--unix-socket",
            "--abstract-unix-socket",
            "--proxy",
            "--socks5",
            "--preproxy",
            "--connect-to",
            "--interface",
            "--local-port",
            "--dns-servers",
            "--doh-url",
            "--alt-svc",
            "--hsts",
            "--netrc-file",
            "--krb",
            "--negotiate",
            "--ntlm",
            "--aws-sigv4",
        ];
        let mut it = argv[1..].iter().peekable();
        while let Some(a) = it.next() {
            let long = a.split('=').next().unwrap_or(a);
            if long == "--config" || *a == "-K" {
                let ok = *a == "--config=-"
                    || (long == "--config" && !a.contains('=') && it.next() == Some(&"-"));
                if !ok {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "curl --config only from stdin",
                    ));
                }
                continue;
            }
            if CURL_REFUSED.contains(&long)
                || matches!(*a, "-T" | "-F" | "-J" | "-O" | "-D" | "-c" | "-x")
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && a.len() > 2
                    && a[1..]
                        .chars()
                        .any(|c| matches!(c, 'T' | 'F' | 'O' | 'J' | 'K' | 'x')))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("curl {a} refused"),
                ));
            }
        }
    }
    validate_guard_argv(base, argv)?;
    Ok(())
}

/// Exact argv shapes for the bootstrap/guard programs. Anything
/// else is refused: these binaries are powerful (package
/// managers, sshd, crontab) and only the A-Box bodies may drive
/// them, in exactly these forms.
fn validate_guard_argv(base: &str, argv: &[&str]) -> io::Result<()> {
    let args = &argv[1..];
    let ok = match base {
        "crontab" => args == ["-l"] || args == ["-"],
        "sshd" => args == ["-t"] || args == ["-T"],
        "apt-get" => args == ["install", "-y", "unattended-upgrades"],
        "dnf" => args == ["install", "-y", "dnf-automatic"],
        "vnstat" => args == ["--json"],
        "date" => args == ["+%Y-%m %H:%M"],
        "ss" => matches!(
            args,
            ["-tlnp"] | ["-ulnp"] | ["-tln"] | ["-uln"] | ["-tulnp"]
        ),
        "chmod" => args == ["600", "/swapfile"],
        "fallocate" => args == ["-l", "2G", "/swapfile"],
        "mkswap" | "swapon" | "swapoff" => args == ["/swapfile"],
        "timedatectl" => args == ["set-ntp", "true"],
        "sysctl" => args == ["--system"],
        "xray" => {
            // API server is loopback with a configurable port
            // (default 10085; leg4 conflict fix): exactly
            // 127.0.0.1:<1-65535>, never another host.
            let api_server = |v: &str| {
                v.strip_prefix("127.0.0.1:")
                    .and_then(|p| p.parse::<u16>().ok())
                    .is_some_and(|p| p >= 1)
            };
            args == ["vlessenc"]
                || (args.len() == 6
                    && args[..3] == ["api", "statsquery", "--server"]
                    && api_server(args[3])
                    && args[4] == "-pattern"
                    && args[5] == "user>>>")
                || (args.len() == 7
                    && args[..3] == ["api", "rmu", "--server"]
                    && api_server(args[3])
                    && args[4] == "-tag"
                    && !args[5].is_empty()
                    && !args[5].starts_with('-')
                    && !args[6].is_empty()
                    && !args[6].starts_with('-'))
                || (args.len() == 5
                    && args[..3] == ["api", "rmi", "--server"]
                    && api_server(args[3])
                    && !args[4].is_empty()
                    && !args[4].starts_with('-'))
                || (args.len() == 4
                    && args[..3] == ["run", "-test", "-config"]
                    && !args[3].starts_with('-')
                    && !args[3].split('/').any(|c| c == ".."))
        }
        // Exact shapes for the formerly blanket-allowed programs
        // (leg2 residual 5). Only the argv forms A-Box bodies
        // actually build pass.
        "systemctl" => {
            let unit_ok = |u: &str| {
                !u.is_empty()
                    && !u.starts_with('-')
                    && u.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'-')
                    })
            };
            args == ["daemon-reload"]
                || (matches!(
                    args.first().copied(),
                    Some("is-active" | "is-enabled" | "is-failed")
                ) && ((args.len() == 2 && unit_ok(args[1]))
                    || (args.len() == 3 && args[1] == "--quiet" && unit_ok(args[2]))))
                || (args.first().copied() == Some("show")
                    && args.len() == 5
                    && args[1] == "-p"
                    && args[2] == "ActiveState"
                    && args[3] == "--value"
                    && unit_ok(args[4]))
                || (matches!(
                    args.first().copied(),
                    Some("start" | "stop" | "restart" | "reload" | "enable" | "disable")
                ) && ((args.len() == 2 && unit_ok(args[1]))
                    || (args.len() == 3 && args[1] == "--now" && unit_ok(args[2]))))
        }
        "tar" => {
            (args.len() == 2 && args[0] == "-tf" && !args[1].starts_with('-'))
                || (args.len() == 5
                    && args[0] == "-xf"
                    && !args[1].starts_with('-')
                    && args[2] == "-C"
                    && !args[3].starts_with('-')
                    && !args[4].starts_with('-')
                    && !args[4].starts_with('/')
                    && !args[4].split('/').any(|c| c == ".."))
        }
        "unzip" => {
            (args.len() == 2 && matches!(args[0], "-Z1" | "-l") && !args[1].starts_with('-'))
                || (args.len() == 3
                    && args[0] == "-p"
                    && !args[1].starts_with('-')
                    && !args[2].starts_with('-')
                    && !args[2].starts_with('/')
                    && !args[2].split('/').any(|c| c == ".."))
        }
        "openssl" => {
            (args.len() == 3
                && args[0] == "rand"
                && args[1] == "-hex"
                && args[2]
                    .parse::<u32>()
                    .is_ok_and(|n| (1..=10_000_000).contains(&n)))
                || (args.len() == 7
                    && args[0] == "s_client"
                    && args[1] == "-connect"
                    && args[3] == "-servername"
                    && args[5] == "-brief"
                    && args[2].ends_with(":443")
                    && !args[2].starts_with('-')
                    && !args[4].starts_with('-'))
                || (args.first().copied() == Some("x509")
                    && args.get(1).copied() == Some("-noout")
                    && ((args.len() == 5
                        && matches!(
                            args[2],
                            "-enddate"
                                | "-startdate"
                                | "-subject"
                                | "-issuer"
                                | "-serial"
                                | "-fingerprint"
                        )
                        && args[3] == "-in"
                        && !args[4].starts_with('-'))
                        || (args.len() == 6
                            && args[2] == "-checkend"
                            && args[3].parse::<u64>().is_ok()
                            && args[4] == "-in"
                            && !args[5].starts_with('-'))))
        }
        "cloudflared" => args == ["--version"],
        "wgcf" => args == ["register", "--accept-tos"] || args == ["generate"],
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{base} argv refused: only the A-Box guard shapes are allowed"),
        ))
    }
}

/// `docker` is whitelisted for Wallos only (S1 live install hit
/// "program not whitelisted: docker", rc4). Docker is effectively
/// root, so blanket-allow would void the whitelist: only the two
/// argv shapes main.rs builds for Wallos pass --
/// `docker rm -f wallos` and the hardened `docker run` launch
/// (fixed name/label/restart, cap-drop + security-opt, TZ env,
/// 1-2 publications of container port 80, db/logos volumes under
/// one data dir, a Wallos image, nothing after the image).
/// Literals mirror wallos_acme's WALLOS_* constants; duplicated
/// here because this file is also mounted standalone by tests
/// without the wallos_acme module.
fn validate_wallos_docker_argv(argv: &[&str]) -> io::Result<()> {
    let err = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "docker argv refused: only the Wallos install/remove command shapes are allowed",
        )
    };
    let args = &argv[1..];
    if args == ["rm", "-f", "wallos"] {
        return Ok(());
    }
    let mut i = 0usize;
    fn expect(args: &[&str], i: &mut usize, tok: &str) -> bool {
        if args.get(*i) == Some(&tok) {
            *i += 1;
            true
        } else {
            false
        }
    }
    for tok in [
        "run",
        "-d",
        "--name",
        "wallos",
        "--restart",
        "unless-stopped",
        "--label",
        "com.alariclin.abox.managed=true",
    ] {
        if !expect(args, &mut i, tok) {
            return Err(err());
        }
    }
    // Hardening pairs, in launch order; at least one of each.
    let mut cap_drops = 0usize;
    while expect(args, &mut i, "--cap-drop") {
        if !expect(args, &mut i, "NET_RAW") {
            return Err(err());
        }
        cap_drops += 1;
    }
    let mut security_opts = 0usize;
    while expect(args, &mut i, "--security-opt") {
        if !expect(args, &mut i, "no-new-privileges:true") {
            return Err(err());
        }
        security_opts += 1;
    }
    if cap_drops == 0 || security_opts == 0 {
        return Err(err());
    }
    if !expect(args, &mut i, "-e") {
        return Err(err());
    }
    let Some(tz) = args.get(i).and_then(|a| a.strip_prefix("TZ=")) else {
        return Err(err());
    };
    if !valid_wallos_tz(tz) {
        return Err(err());
    }
    i += 1;
    // 1 publication, plus the optional IPv6 second one; both must
    // publish the same host port to container 80/tcp.
    let mut host_port: Option<u16> = None;
    let mut publications = 0usize;
    while expect(args, &mut i, "-p") {
        let Some(port) = args.get(i).and_then(|s| wallos_port_spec_host_port(s)) else {
            return Err(err());
        };
        if host_port.is_some_and(|p| p != port) {
            return Err(err());
        }
        host_port = Some(port);
        publications += 1;
        i += 1;
    }
    if !(1..=2).contains(&publications) {
        return Err(err());
    }
    if !expect(args, &mut i, "-v") {
        return Err(err());
    }
    let Some(dir) = args
        .get(i)
        .and_then(|s| wallos_volume_dir(s, "db", "/var/www/html/db"))
    else {
        return Err(err());
    };
    i += 1;
    if !expect(args, &mut i, "-v") {
        return Err(err());
    }
    let Some(dir2) = args
        .get(i)
        .and_then(|s| wallos_volume_dir(s, "logos", "/var/www/html/images/uploads/logos"))
    else {
        return Err(err());
    };
    if dir2 != dir {
        return Err(err());
    }
    i += 1;
    // Image last, no command/args after it.
    match args.get(i) {
        Some(image) if valid_wallos_image(image) && i + 1 == args.len() => Ok(()),
        _ => Err(err()),
    }
}

/// Mirror of wallos_acme::valid_wallos_image.
fn valid_wallos_image(image: &str) -> bool {
    if let Some(hex) = image.strip_prefix("sha256:") {
        return hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(rest) = image.strip_prefix("bellamy/wallos@sha256:") {
        return rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(tag) = image.strip_prefix("bellamy/wallos:") {
        return !tag.is_empty()
            && tag.len() <= 128
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && tag.as_bytes()[0].is_ascii_alphanumeric();
    }
    false
}

/// Mirror of wallos_acme's TZ validation.
fn valid_wallos_tz(tz: &str) -> bool {
    !tz.is_empty()
        && tz.len() <= 64
        && !tz.starts_with('/')
        && !tz.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        && tz
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b'.'))
}

/// Host port of a Wallos publication `bind:hostport:80/tcp`
/// (IPv6 bind bracketed, `::` wildcard unbracketed as
/// `:::hostport:80/tcp`); None for any other shape.
fn wallos_port_spec_host_port(spec: &str) -> Option<u16> {
    let rest = spec.strip_suffix(":80/tcp")?;
    let (bind, port_str) = rest.rsplit_once(':')?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 || port.to_string() != port_str {
        return None;
    }
    let bind_ok = if let Some(inner) = bind.strip_prefix('[').and_then(|b| b.strip_suffix(']')) {
        inner.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        bind.parse::<IpAddr>().is_ok()
    };
    bind_ok.then_some(port)
}

/// Data dir of a Wallos volume `{dir}/{leaf}:{container_path}`;
/// dir must be absolute, colon-free (docker -v separator) and
/// free of `..` components, mirroring WallosSpec::validate.
fn wallos_volume_dir<'a>(spec: &'a str, leaf: &str, container_path: &str) -> Option<&'a str> {
    let dir = spec.strip_suffix(&format!("/{leaf}:{container_path}"))?;
    if !dir.starts_with('/')
        || dir.ends_with('/')
        || dir.contains(':')
        || dir.chars().any(|c| c.is_control())
        || dir.split('/').any(|p| p == "..")
    {
        return None;
    }
    Some(dir)
}

pub trait Executor {
    /// Run argv (no shell), feed stdin, return stdout on success.
    /// Default delegates to run() and drops stdin/stdout, so legacy
    /// impls that only define run() keep compiling; Record/Real
    /// override this. Implement at least one of run/run_stdin.
    fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<String> {
        self.run(argv)?;
        Ok(String::new())
    }
    /// Like run_stdin but a non-zero exit is Ok((false, stdout));
    /// spawn failures (NotFound etc.) stay Err. For probes
    /// (is-active, firewall-cmd --state, iptables -C).
    fn run_status(&mut self, argv: &[&str], stdin: &[u8]) -> io::Result<(bool, String)> {
        match self.run_stdin(argv, stdin) {
            Ok(s) => Ok((true, s)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(e),
            Err(e) => Ok((false, e.to_string())),
        }
    }
    fn run(&mut self, argv: &[&str]) -> io::Result<()> {
        self.run_stdin(argv, b"").map(|_| ())
    }
    /// Like run_status but returns the numeric exit code
    /// (-1 = signal). For callers whose contract distinguishes
    /// codes (rc-service status 3/16/32 = inactive vs other =
    /// unknown; autorecover latch logic). Default folds to
    /// 0/1; RealExecutor returns the real code.
    #[allow(dead_code)] // autorecover leg; standalone harnesses may not call it
    fn run_rc(&mut self, argv: &[&str], stdin: &[u8]) -> io::Result<(i32, String)> {
        let (ok, out) = self.run_status(argv, stdin)?;
        Ok((if ok { 0 } else { 1 }, out))
    }
    /// run_status plus stderr: callers that must distinguish a
    /// benign diagnostic ("no crontab for root") from a real read
    /// failure. Default folds the error text into stderr.
    #[allow(dead_code)] // used by bin instance; standalone test crates may not call it
    fn run_status_stderr(
        &mut self,
        argv: &[&str],
        stdin: &[u8],
    ) -> io::Result<(bool, String, String)> {
        match self.run_stdin(argv, stdin) {
            Ok(s) => Ok((true, s, String::new())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(e),
            Err(e) => Ok((false, String::new(), e.to_string())),
        }
    }
    /// Run with a working directory (wgcf writes its account /
    /// profile into cwd). Default ignores the directory; Record
    /// and Real override.
    #[allow(dead_code)] // used by bin instance; standalone test crates may not call it
    fn run_in_dir(&mut self, dir: &Path, argv: &[&str]) -> io::Result<String> {
        let _ = dir;
        self.run_stdin(argv, b"")
    }
    fn log(&self) -> Vec<String>;
}

/// Sandbox executor: records argv in order, returns canned responses.
/// Tuple shape kept for main.rs compatibility (RecordExecutor(vec![]),
/// exec.0 = command log). Canned responses / stdin captures ride in
/// the same vec as \u{1}-prefixed magic entries, filtered by log();
/// main never creates them, so exec.0 stays a pure command log there.
pub struct RecordExecutor(pub Vec<String>);

const RESP_MAGIC: &str = "\u{1}resp\t";
const FAIL_MAGIC: &str = "\u{1}fail\t";
const STDIN_MAGIC: &str = "\u{1}stdin\t";

impl RecordExecutor {
    pub fn new() -> Self {
        Self(Vec::new())
    }
    /// Canned stdout for the first argv whose joined form starts
    /// with `prefix`.
    #[cfg(test)] // canned-response seam for tests
    pub fn respond(mut self, prefix: &str, stdout: &str) -> Self {
        self.0.push(format!("{RESP_MAGIC}{prefix}\t{stdout}"));
        self
    }
    #[cfg(test)] // canned-failure seam for tests
    pub fn fail_on(mut self, prefix: &str, msg: &str) -> Self {
        self.0.push(format!("{FAIL_MAGIC}{prefix}\t{msg}"));
        self
    }
    #[cfg(test)] // stdin capture readback for tests
    pub fn stdin_log(&self) -> Vec<String> {
        self.0
            .iter()
            .filter_map(|e| e.strip_prefix(STDIN_MAGIC).map(str::to_string))
            .collect()
    }
}

impl Default for RecordExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl Executor for RecordExecutor {
    fn run_stdin(&mut self, argv: &[&str], stdin: &[u8]) -> io::Result<String> {
        validate_argv(argv)?;
        let joined = argv.join(" ");
        // Resolve canned response before mutating the log.
        let mut canned: Option<Result<String, String>> = None;
        for e in &self.0 {
            for (magic, is_err) in [(RESP_MAGIC, false), (FAIL_MAGIC, true)] {
                if let Some(rest) = e.strip_prefix(magic) {
                    if let Some((prefix, payload)) = rest.split_once('\t') {
                        if joined.starts_with(prefix) && canned.is_none() {
                            canned = Some(if is_err {
                                Err(payload.to_string())
                            } else {
                                Ok(payload.to_string())
                            });
                        }
                    }
                }
            }
        }
        self.0.push(joined.clone());
        self.0
            .push(format!("{STDIN_MAGIC}{}", String::from_utf8_lossy(stdin)));
        tx::fault("exec")?;
        match canned {
            Some(Ok(s)) => Ok(s),
            Some(Err(m)) => Err(io::Error::other(format!("{joined}: {m}"))),
            None => Ok(String::new()),
        }
    }
    fn run_in_dir(&mut self, dir: &Path, argv: &[&str]) -> io::Result<String> {
        let out = self.run_stdin(argv, b"")?;
        if let Some(last) = self.0.iter_mut().rev().find(|e| !e.starts_with('\u{1}')) {
            *last = format!("cd {} && {}", dir.display(), last.clone());
        }
        Ok(out)
    }
    fn log(&self) -> Vec<String> {
        self.0
            .iter()
            .filter(|e| !e.starts_with('\u{1}'))
            .cloned()
            .collect()
    }
}

/// Per-stream capture cap for RealExecutor. Every legitimate
/// capture here is a status/JSON/text reply (downloads go to a
/// file via curl -o); 8 MiB is generous headroom, and anything
/// past it is a runaway/hostile child, not data to buffer.
pub const MAX_EXEC_OUTPUT_BYTES: usize = 8 << 20;

/// Read a pipe to EOF storing at most `cap + 1` bytes. Past the
/// cap the stream is still drained (discarding) so the child
/// never blocks on a full pipe, but memory stays bounded even
/// for a detached reader thread after a timeout kill. Returns
/// (stored bytes, exceeded_cap).
fn read_capped<R: Read>(mut pipe: R, cap: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    let mut exceeded = false;
    loop {
        match pipe.read(&mut chunk) {
            // A read error is not EOF: returning the partial
            // buffer as success would fake a complete reply.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
            Ok(0) => break,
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
        }
    }
    Ok((buf, exceeded))
}

/// Production executor: direct exec (never a shell), piped stdio,
/// hard timeout with kill, stdout/stderr each capped at
/// MAX_EXEC_OUTPUT_BYTES (overflow is an error, never a silently
/// truncated success). Default timeout 30s; downloads should
/// construct with a longer one.
pub struct RealExecutor {
    pub log: Vec<String>,
    pub timeout: Duration,
}

impl Default for RealExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl RealExecutor {
    pub fn new() -> Self {
        Self {
            log: Vec::new(),
            timeout: Duration::from_secs(30),
        }
    }
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            log: Vec::new(),
            timeout,
        }
    }
    fn spawn_collect(&mut self, argv: &[&str], stdin: &[u8]) -> io::Result<(i32, String, String)> {
        self.spawn_collect_dir(argv, stdin, None)
    }
    fn spawn_collect_dir(
        &mut self,
        argv: &[&str],
        stdin: &[u8],
        dir: Option<&Path>,
    ) -> io::Result<(i32, String, String)> {
        validate_argv(argv)?;
        self.log.push(argv.join(" "));
        let mut cmd = crate::safe_open::hardened_command(argv[0]);
        cmd.args(&argv[1..]);
        if let Some(dir) = dir {
            cmd.current_dir(dir);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut child_stdin = child.stdin.take().expect("piped stdin");
        let stdin_owned = stdin.to_vec();
        let (wtx, wrx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _ = child_stdin.write_all(&stdin_owned);
            let _ = wtx.send(());
        });
        let out_pipe = child.stdout.take().expect("piped stdout");
        let (otx, orx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = otx.send(read_capped(out_pipe, MAX_EXEC_OUTPUT_BYTES));
        });
        let err_pipe = child.stderr.take().expect("piped stderr");
        let (etx, erx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = etx.send(read_capped(err_pipe, MAX_EXEC_OUTPUT_BYTES));
        });
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .unwrap_or_else(Instant::now);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Do NOT join the pipe threads: a grandchild that
                    // inherited stdout/stderr keeps the pipes open
                    // long after the child dies. Detached threads
                    // exit when the pipes finally close; their
                    // buffers are capped.
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("{} timed out after {:?}", argv.join(" "), self.timeout),
                    ));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
            }
        };
        // Bounded pipe drain: the child exited, but a grandchild
        // holding stdout/stderr/stdin must not hang us past a
        // short grace (the old unbounded join did exactly that).
        let grace_end = Instant::now() + Duration::from_millis(500);
        let wait = |end: Instant| end.saturating_duration_since(Instant::now());
        let timed_out = |what: &str| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{} {what} pipe held open after exit", argv.join(" ")),
            )
        };
        if wrx.recv_timeout(wait(grace_end)).is_err() {
            return Err(timed_out("stdin"));
        }
        let (out_bytes, out_exceeded) = match orx.recv_timeout(wait(grace_end)) {
            Ok(r) => r?,
            Err(_) => return Err(timed_out("stdout")),
        };
        let (err_bytes, err_exceeded) = match erx.recv_timeout(wait(grace_end)) {
            Ok(r) => r?,
            Err(_) => return Err(timed_out("stderr")),
        };
        if out_exceeded || err_exceeded {
            let stream = if out_exceeded { "stdout" } else { "stderr" };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} {stream} exceeds {} MiB capture cap; output truncated, refusing",
                    argv.join(" "),
                    MAX_EXEC_OUTPUT_BYTES >> 20
                ),
            ));
        }
        // Stdout is parsed by callers: non-UTF8 must be an
        // error, not replacement-char masking that a parser
        // could misread as a valid reply (leg2 residual 6).
        // Stderr only feeds error messages, so it stays lossy.
        let stdout = String::from_utf8(out_bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} stdout is not valid UTF-8", argv.join(" ")),
            )
        })?;
        let stderr = String::from_utf8_lossy(&err_bytes).into_owned();
        Ok((status.code().unwrap_or(-1), stdout, stderr))
    }
}

impl Executor for RealExecutor {
    fn run_stdin(&mut self, argv: &[&str], stdin: &[u8]) -> io::Result<String> {
        let (code, stdout, stderr) = self.spawn_collect(argv, stdin)?;
        if code == 0 {
            Ok(stdout)
        } else {
            let tail: String = stderr.trim().chars().take(512).collect();
            let out_tail: String = stdout.trim().chars().take(256).collect();
            Err(io::Error::other(format!(
                "{} failed: {tail} {out_tail}",
                argv.join(" ")
            )))
        }
    }
    fn run_status(&mut self, argv: &[&str], stdin: &[u8]) -> io::Result<(bool, String)> {
        let (code, stdout, _stderr) = self.spawn_collect(argv, stdin)?;
        Ok((code == 0, stdout))
    }
    fn run_rc(&mut self, argv: &[&str], stdin: &[u8]) -> io::Result<(i32, String)> {
        let (code, stdout, _stderr) = self.spawn_collect(argv, stdin)?;
        Ok((code, stdout))
    }
    fn run_status_stderr(
        &mut self,
        argv: &[&str],
        stdin: &[u8],
    ) -> io::Result<(bool, String, String)> {
        let (code, stdout, stderr) = self.spawn_collect(argv, stdin)?;
        Ok((code == 0, stdout, stderr))
    }
    fn run_in_dir(&mut self, dir: &Path, argv: &[&str]) -> io::Result<String> {
        let (code, stdout, stderr) = self.spawn_collect_dir(argv, b"", Some(dir))?;
        if code == 0 {
            Ok(stdout)
        } else {
            let tail: String = stderr.trim().chars().take(512).collect();
            Err(io::Error::other(format!(
                "{} failed: {tail}",
                argv.join(" ")
            )))
        }
    }
    fn log(&self) -> Vec<String> {
        self.log.clone()
    }
}

// ---------------------------------------------------------------- Firewall

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IptablesVariant {
    Legacy,
    Nft,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FwBackend {
    Iptables(IptablesVariant),
    Nftables,
    Ufw,
    Firewalld,
}

impl FwBackend {
    pub fn name(&self) -> &'static str {
        match self {
            FwBackend::Iptables(IptablesVariant::Legacy) => "iptables-legacy",
            FwBackend::Iptables(IptablesVariant::Nft) => "iptables-nft",
            FwBackend::Iptables(IptablesVariant::Unknown) => "iptables",
            FwBackend::Nftables => "nftables",
            FwBackend::Ufw => "ufw",
            FwBackend::Firewalld => "firewalld",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim() {
            "iptables-legacy" => FwBackend::Iptables(IptablesVariant::Legacy),
            "iptables-nft" => FwBackend::Iptables(IptablesVariant::Nft),
            "iptables" => FwBackend::Iptables(IptablesVariant::Unknown),
            "nftables" | "nft" => FwBackend::Nftables,
            "ufw" => FwBackend::Ufw,
            "firewalld" => FwBackend::Firewalld,
            _ => return None,
        })
    }
    fn iptables_bins(&self) -> (&'static str, &'static str, &'static str, &'static str) {
        // (v4, v6, v4-restore, v6-restore)
        match self {
            FwBackend::Iptables(IptablesVariant::Legacy) => (
                "iptables-legacy",
                "ip6tables-legacy",
                "iptables-legacy-restore",
                "ip6tables-legacy-restore",
            ),
            FwBackend::Iptables(IptablesVariant::Nft) => (
                "iptables-nft",
                "ip6tables-nft",
                "iptables-nft-restore",
                "ip6tables-nft-restore",
            ),
            _ => (
                "iptables",
                "ip6tables",
                "iptables-restore",
                "ip6tables-restore",
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub struct FwSpec {
    pub proxy_ports: Vec<u16>,
    pub allowed_sources: Vec<String>,
    pub ssh_port: u16,
}

impl FwSpec {
    pub fn new(proxy_ports: &[u16], allowed_sources: &[String]) -> io::Result<Self> {
        Self::with_ssh_port(proxy_ports, allowed_sources, 22)
    }
    pub fn with_ssh_port(
        proxy_ports: &[u16],
        allowed_sources: &[String],
        ssh_port: u16,
    ) -> io::Result<Self> {
        if ssh_port == 0 || proxy_ports.contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "port 0"));
        }
        let mut ports: Vec<u16> = proxy_ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        let mut sources: Vec<String> = Vec::new();
        for s in allowed_sources {
            validate_source(s)?;
            if !sources.contains(s) {
                sources.push(s.clone());
            }
        }
        Ok(Self {
            proxy_ports: ports,
            allowed_sources: sources,
            ssh_port,
        })
    }
    fn v4_sources(&self) -> Vec<&str> {
        self.allowed_sources
            .iter()
            .filter(|s| !s.contains(':'))
            .map(String::as_str)
            .collect()
    }
    fn v6_sources(&self) -> Vec<&str> {
        self.allowed_sources
            .iter()
            .filter(|s| s.contains(':'))
            .map(String::as_str)
            .collect()
    }
    fn restricted(&self) -> bool {
        !self.allowed_sources.is_empty()
    }
}

fn validate_source(s: &str) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("bad source {s}"));
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().map_err(|_| bad())?)),
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().map_err(|_| bad())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix.is_some_and(|p| p > max) {
        return Err(bad());
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct FwStep {
    pub argv: Vec<String>,
    pub stdin: Option<String>,
    /// Failure is acceptable (e.g. deleting a rule that is absent).
    pub tolerate_failure: bool,
    /// With tolerate_failure: only "does not exist" failures are
    /// tolerated; anything else (permission, syntax, backend down)
    /// is a real error so removal cannot silently leave orphans.
    pub tolerate_not_exist_only: bool,
    /// With tolerate_failure: only "already enabled" failures are
    /// tolerated (firewalld duplicate rich rule); real errors
    /// (invalid rule, backend down) must surface, not be swallowed.
    pub tolerate_already_enabled_only: bool,
    /// If this check argv exits 0, skip the main argv (ensure-jump).
    pub check_argv: Option<Vec<String>>,
}

impl FwStep {
    fn new(argv: &[&str]) -> Self {
        Self {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            stdin: None,
            tolerate_failure: false,
            tolerate_not_exist_only: false,
            tolerate_already_enabled_only: false,
            check_argv: None,
        }
    }
    fn tolerated_already_enabled(mut self) -> Self {
        self.tolerate_failure = true;
        self.tolerate_already_enabled_only = true;
        self
    }
    /// Removal steps: tolerate only already-absent rule/chain/table.
    fn tolerated_not_exist(mut self) -> Self {
        self.tolerate_failure = true;
        self.tolerate_not_exist_only = true;
        self
    }
}

#[derive(Clone, Debug)]
pub struct FwPlan {
    pub backend: FwBackend,
    /// (rel path under root, content) persisted via tx before live exec.
    pub files: Vec<(String, String)>,
    pub steps: Vec<FwStep>,
}

pub const REGISTRY_REL: &str = "etc/ddr/.firewall-native.rules";

pub fn registry_text(backend: FwBackend, spec: &FwSpec) -> String {
    let mut out = format!("# backend={}\n", backend.name());
    for p in &spec.proxy_ports {
        for proto in ["tcp", "udp"] {
            for s in &spec.allowed_sources {
                out.push_str(&format!(
                    "specified-ip|{}|{p}|{proto}|{s}\n",
                    backend.name()
                ));
            }
        }
    }
    out
}

/// Read our own firewall registry under root, N31-hardened: a
/// symlinked `etc`/`etc/ddr` ancestor or a symlinked/non-regular
/// registry file is an error, never followed -- the registry is
/// A-Box state (0600 regular file), and allow_ports_live rewrites
/// it preserving rows, so following a planted link would read
/// (and then bless) foreign content. `Ok(None)` = absent.
/// Capped at 4 MiB like the other state files.
fn read_registry_text(root: &Path) -> io::Result<Option<String>> {
    read_text_under_root_nofollow(root, REGISTRY_REL, 4 << 20)
}

/// Generic form of the registry read for other A-Box-owned text
/// under root (unit files): every ancestor component of `rel`
/// must be a real directory, the final file a regular
/// non-symlink (O_NOFOLLOW handle check), size capped.
fn read_text_under_root_nofollow(root: &Path, rel: &str, cap: u64) -> io::Result<Option<String>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut dir = root.to_path_buf();
    let ancestors: Vec<&str> = rel.split('/').collect();
    for comp in &ancestors[..ancestors.len().saturating_sub(1)] {
        dir.push(comp);
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("dir chain symlinked/not a directory: {}", dir.display()),
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    let path = root.join(rel);
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a regular file (symlink refused)", path.display()),
        ));
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut f).take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} too large", path.display()),
        ));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// Backend recorded by a previous apply, if any (for remove).
/// A symlinked registry reads as no registry (fail-closed: the
/// caller then cannot prove which backend to remove).
pub fn registry_backend(root: &Path) -> Option<FwBackend> {
    let text = read_registry_text(root).ok().flatten()?;
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("# backend=") {
            return FwBackend::parse(name);
        }
        // Tolerate header-less registries: specified-ip|<backend>|...
        let mut parts = line.split('|');
        if parts.next() == Some("specified-ip") {
            if let Some(b) = parts.next().and_then(FwBackend::parse) {
                return Some(b);
            }
        }
    }
    None
}

pub fn generate(backend: FwBackend, spec: &FwSpec) -> FwPlan {
    match backend {
        FwBackend::Iptables(_) => gen_iptables(backend, spec),
        FwBackend::Nftables => gen_nftables(spec),
        FwBackend::Ufw => gen_ufw(spec),
        FwBackend::Firewalld => gen_firewalld(spec),
    }
}

fn iptables_restore_text(spec: &FwSpec, sources: &[&str]) -> String {
    // Dedicated ABOX chain, flushed on each restore: re-apply is
    // idempotent and never touches the user's own INPUT rules.
    let mut out = String::from("*filter\n:ABOX - [0:0]\n-F ABOX\n");
    out.push_str(&format!(
        "-A ABOX -p tcp --dport {} -j ACCEPT\n",
        spec.ssh_port
    ));
    for p in &spec.proxy_ports {
        for s in sources {
            out.push_str(&format!("-A ABOX -p tcp -s {s} --dport {p} -j ACCEPT\n"));
            out.push_str(&format!("-A ABOX -p udp -s {s} --dport {p} -j ACCEPT\n"));
        }
        if spec.restricted() {
            out.push_str(&format!("-A ABOX -p tcp --dport {p} -j DROP\n"));
            out.push_str(&format!("-A ABOX -p udp --dport {p} -j DROP\n"));
        }
    }
    out.push_str("-A ABOX -j RETURN\nCOMMIT\n");
    out
}

fn gen_iptables(backend: FwBackend, spec: &FwSpec) -> FwPlan {
    let (v4bin, v6bin, v4restore, v6restore) = backend.iptables_bins();
    let files = vec![
        (
            "etc/ddr/iptables.v4".to_string(),
            iptables_restore_text(spec, &spec.v4_sources()),
        ),
        (
            "etc/ddr/iptables.v6".to_string(),
            iptables_restore_text(spec, &spec.v6_sources()),
        ),
    ];
    let ensure_jump = |bin: &str| FwStep {
        argv: vec![
            bin.into(),
            "-I".into(),
            "INPUT".into(),
            "1".into(),
            "-j".into(),
            "ABOX".into(),
        ],
        stdin: None,
        tolerate_failure: false,
        tolerate_not_exist_only: false,
        tolerate_already_enabled_only: false,
        check_argv: Some(vec![
            bin.into(),
            "-C".into(),
            "INPUT".into(),
            "-j".into(),
            "ABOX".into(),
        ]),
    };
    FwPlan {
        backend,
        files,
        steps: vec![
            FwStep::new(&[v4restore, "--noflush", "/etc/ddr/iptables.v4"]),
            FwStep::new(&[v6restore, "--noflush", "/etc/ddr/iptables.v6"]),
            ensure_jump(v4bin),
            ensure_jump(v6bin),
        ],
    }
}

fn gen_nftables(spec: &FwSpec) -> FwPlan {
    let ports = spec
        .proxy_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let mut body = String::from(
        "# A-Box specified-IP (nftables). add+flush makes re-apply idempotent.\n\
         add table inet abox\nflush table inet abox\n\
         table inet abox {\n    chain input {\n        \
         type filter hook input priority -10; policy accept;\n",
    );
    body.push_str(&format!(
        "        tcp dport {} accept comment \"abox-ssh\"\n",
        spec.ssh_port
    ));
    if spec.restricted() && !spec.proxy_ports.is_empty() {
        for (family, sources) in [("ip", spec.v4_sources()), ("ip6", spec.v6_sources())] {
            if !sources.is_empty() {
                let set = sources.join(", ");
                body.push_str(&format!(
                    "        {family} saddr {{ {set} }} tcp dport {{ {ports} }} accept\n"
                ));
                body.push_str(&format!(
                    "        {family} saddr {{ {set} }} udp dport {{ {ports} }} accept\n"
                ));
            }
        }
        body.push_str(&format!("        tcp dport {{ {ports} }} drop\n"));
        body.push_str(&format!("        udp dport {{ {ports} }} drop\n"));
    }
    body.push_str("    }\n}\n");
    FwPlan {
        backend: FwBackend::Nftables,
        files: vec![("etc/ddr/fw/abox.nft".to_string(), body)],
        steps: vec![FwStep::new(&["nft", "-f", "/etc/ddr/fw/abox.nft"])],
    }
}

fn ufw_cmds(spec: &FwSpec) -> Vec<Vec<String>> {
    let mut cmds = vec![vec![
        "ufw".into(),
        "allow".into(),
        format!("{}/tcp", spec.ssh_port),
        "comment".into(),
        "abox-ssh".into(),
    ]];
    if spec.restricted() {
        for p in &spec.proxy_ports {
            for proto in ["tcp", "udp"] {
                for s in &spec.allowed_sources {
                    cmds.push(vec![
                        "ufw".into(),
                        "allow".into(),
                        "proto".into(),
                        proto.into(),
                        "from".into(),
                        s.clone(),
                        "to".into(),
                        "any".into(),
                        "port".into(),
                        p.to_string(),
                        "comment".into(),
                        format!("abox-{p}-{proto}"),
                    ]);
                }
            }
        }
        // Deny AFTER allows: ufw is first-match.
        for p in &spec.proxy_ports {
            for proto in ["tcp", "udp"] {
                cmds.push(vec![
                    "ufw".into(),
                    "deny".into(),
                    "proto".into(),
                    proto.into(),
                    "from".into(),
                    "any".into(),
                    "to".into(),
                    "any".into(),
                    "port".into(),
                    p.to_string(),
                    "comment".into(),
                    format!("abox-deny-{p}-{proto}"),
                ]);
            }
        }
    }
    // ufw is first-match and plain `allow` APPENDS: a pre-existing
    // deny would shadow our allows. Prepend every rule in reverse
    // order so SSH, then allows, then denies land ahead of existing
    // rules in exactly this order. `insert 1` is NOT equivalent:
    // S1 dry-run (N21) proved it fails on an empty rule set and for
    // v6 rules, while `prepend` works in both.
    cmds.reverse();
    for cmd in cmds.iter_mut() {
        cmd.insert(1, "prepend".into());
    }
    cmds
}

fn gen_ufw(spec: &FwSpec) -> FwPlan {
    let cmds = ufw_cmds(spec);
    let mut text = String::from(
        "# A-Box specified-IP: ufw final rule order (SSH first); applied reverse with prepend.\n",
    );
    for c in cmds.iter().rev() {
        text.push_str(&c.join(" "));
        text.push('\n');
    }
    FwPlan {
        backend: FwBackend::Ufw,
        files: vec![("etc/ddr/fw/ufw.rules".to_string(), text)],
        steps: cmds
            .iter()
            .map(|c| FwStep::new(&c.iter().map(String::as_str).collect::<Vec<_>>()))
            .collect(),
    }
}

fn firewalld_rich_rules(spec: &FwSpec) -> Vec<String> {
    // Rich-rule priority: lower first. SSH -100, source accept -50,
    // drop +100, so ordering never depends on insertion order.
    let mut rules = Vec::new();
    for family in ["ipv4", "ipv6"] {
        rules.push(format!(
            "rule priority=\"-100\" family=\"{family}\" port port=\"{}\" protocol=\"tcp\" accept",
            spec.ssh_port
        ));
    }
    if spec.restricted() {
        for s in &spec.allowed_sources {
            let family = if s.contains(':') { "ipv6" } else { "ipv4" };
            for p in &spec.proxy_ports {
                for proto in ["tcp", "udp"] {
                    rules.push(format!(
                        "rule priority=\"-50\" family=\"{family}\" source address=\"{s}\" \
                         port port=\"{p}\" protocol=\"{proto}\" accept"
                    ));
                }
            }
        }
        for family in ["ipv4", "ipv6"] {
            for p in &spec.proxy_ports {
                for proto in ["tcp", "udp"] {
                    rules.push(format!(
                        "rule priority=\"100\" family=\"{family}\" \
                         port port=\"{p}\" protocol=\"{proto}\" drop"
                    ));
                }
            }
        }
    }
    rules
}

fn gen_firewalld(spec: &FwSpec) -> FwPlan {
    let rules = firewalld_rich_rules(spec);
    let mut text = String::from("# A-Box specified-IP: firewalld rich rules (default zone).\n");
    let mut steps = Vec::new();
    for r in &rules {
        text.push_str(r);
        text.push('\n');
        // Runtime + permanent, no --reload (reload would drop other
        // runtime-only state). Only ALREADY_ENABLED (duplicate rich
        // rule) is tolerated; any other firewall-cmd failure is a
        // real error and must not be swallowed.
        steps.push(
            FwStep::new(&["firewall-cmd", &format!("--add-rich-rule={r}")])
                .tolerated_already_enabled(),
        );
        steps.push(
            FwStep::new(&[
                "firewall-cmd",
                "--permanent",
                &format!("--add-rich-rule={r}"),
            ])
            .tolerated_already_enabled(),
        );
    }
    FwPlan {
        backend: FwBackend::Firewalld,
        files: vec![("etc/ddr/fw/firewalld.richrules".to_string(), text)],
        steps,
    }
}

/// Live removal steps. SSH allow is deliberately KEPT for ufw/
/// firewalld (it may pre-date us; removing it risks lockout).
/// iptables/nft remove only our own chain/table.
pub fn generate_remove(backend: FwBackend, spec: &FwSpec) -> Vec<FwStep> {
    match backend {
        FwBackend::Iptables(_) => {
            let (v4bin, v6bin, _, _) = backend.iptables_bins();
            let mut steps = Vec::new();
            for bin in [v4bin, v6bin] {
                steps.push(FwStep::new(&[bin, "-D", "INPUT", "-j", "ABOX"]).tolerated_not_exist());
                steps.push(FwStep::new(&[bin, "-F", "ABOX"]).tolerated_not_exist());
                steps.push(FwStep::new(&[bin, "-X", "ABOX"]).tolerated_not_exist());
            }
            steps
        }
        FwBackend::Nftables => {
            vec![FwStep::new(&["nft", "delete", "table", "inet", "abox"]).tolerated_not_exist()]
        }
        FwBackend::Ufw => {
            let mut steps = Vec::new();
            for p in &spec.proxy_ports {
                for proto in ["tcp", "udp"] {
                    for s in &spec.allowed_sources {
                        steps.push(
                            FwStep::new(&[
                                "ufw",
                                "--force",
                                "delete",
                                "allow",
                                "proto",
                                proto,
                                "from",
                                s,
                                "to",
                                "any",
                                "port",
                                &p.to_string(),
                            ])
                            .tolerated_not_exist(),
                        );
                    }
                    steps.push(
                        FwStep::new(&[
                            "ufw",
                            "--force",
                            "delete",
                            "deny",
                            "proto",
                            proto,
                            "from",
                            "any",
                            "to",
                            "any",
                            "port",
                            &p.to_string(),
                        ])
                        .tolerated_not_exist(),
                    );
                }
            }
            steps
        }
        FwBackend::Firewalld => {
            let mut steps = Vec::new();
            for r in firewalld_rich_rules(spec) {
                if r.contains("priority=\"-100\"") {
                    continue; // keep SSH accept
                }
                steps.push(
                    FwStep::new(&["firewall-cmd", &format!("--remove-rich-rule={r}")])
                        .tolerated_not_exist(),
                );
                steps.push(
                    FwStep::new(&[
                        "firewall-cmd",
                        "--permanent",
                        &format!("--remove-rich-rule={r}"),
                    ])
                    .tolerated_not_exist(),
                );
            }
            steps
        }
    }
}

/// Rewrite generated /etc/ddr/* argv paths under the actual root so a
/// sandbox-rooted live apply (test machines) reads the file it wrote.
fn rooted_steps(root: &Path, steps: &[FwStep]) -> Vec<FwStep> {
    if root == Path::new("/") {
        return steps.to_vec();
    }
    let map = |a: &String| -> String {
        match a.strip_prefix("/etc/ddr/") {
            Some(rest) => root
                .join("etc/ddr")
                .join(rest)
                .to_string_lossy()
                .into_owned(),
            None => a.clone(),
        }
    };
    steps
        .iter()
        .map(|st| FwStep {
            argv: st.argv.iter().map(&map).collect(),
            stdin: st.stdin.clone(),
            tolerate_failure: st.tolerate_failure,
            tolerate_not_exist_only: st.tolerate_not_exist_only,
            tolerate_already_enabled_only: st.tolerate_already_enabled_only,
            check_argv: st.check_argv.as_ref().map(|c| c.iter().map(&map).collect()),
        })
        .collect()
}

/// Does this backend error mean the rule/chain/table was already
/// absent (the only removal failure that is safe to tolerate)?
/// Covers iptables ("Bad rule (does a matching rule exist...)",
/// "No chain/target/match by that name"), nft ("No such file or
/// directory"), ufw ("Could not delete non-existent rule") and
/// firewalld (NOT_ENABLED / not enabled).
pub fn is_not_exist_error(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::NotFound {
        return true;
    }
    let m = e.to_string().to_ascii_lowercase();
    [
        "no such",
        "does not exist",
        "not exist",
        "non-existent",
        "nonexistent",
        "no chain/target/match",
        "bad rule",
        "does a matching rule exist",
        "not found",
        "not_enabled",
        "not enabled",
        "no rule",
        "rule does not exist",
    ]
    .iter()
    .any(|needle| m.contains(needle))
}

pub fn is_already_enabled_error(e: &io::Error) -> bool {
    let m = e.to_string().to_ascii_lowercase();
    m.contains("already_enabled") || m.contains("already enabled")
}

fn run_steps(exec: &mut dyn Executor, steps: &[FwStep], what: &str) -> io::Result<()> {
    for (i, step) in steps.iter().enumerate() {
        if let Some(check) = &step.check_argv {
            let refs: Vec<&str> = check.iter().map(String::as_str).collect();
            if let Ok((true, _)) = exec.run_status(&refs, b"") {
                continue; // already in place
            }
        }
        let refs: Vec<&str> = step.argv.iter().map(String::as_str).collect();
        let stdin = step.stdin.as_deref().unwrap_or("").as_bytes();
        if let Err(e) = exec.run_stdin(&refs, stdin) {
            if step.tolerate_failure
                && (!step.tolerate_not_exist_only || is_not_exist_error(&e))
                && (!step.tolerate_already_enabled_only || is_already_enabled_error(&e))
            {
                continue;
            }
            return Err(io::Error::other(format!(
                "live {what} failed at step {}/{} ({}): {e}; \
                 files persisted, partial live state possible (rc5)",
                i + 1,
                steps.len(),
                step.argv.join(" ")
            )));
        }
    }
    Ok(())
}

/// Host IPv6 present? /proc/net/if_inet6 non-empty (root-aware so
/// sandbox roots without proc read as no-IPv6).
pub fn ipv6_enabled(root: &Path) -> bool {
    let path = if root == Path::new("/") {
        Path::new("/proc/net/if_inet6").to_path_buf()
    } else {
        root.join("proc/net/if_inet6")
    };
    crate::safe_open::read_capped_string(path, crate::safe_open::CAP_CONFIG_BYTES)
        .map(|t| !t.trim().is_empty())
        .unwrap_or(false)
}

/// Drop ip6tables steps when they cannot matter: no v6 allowed
/// sources and no IPv6 on the host (ip6tables may not even be
/// installed, e.g. Alpine — running it failed the whole apply).
/// With v6 sources, or IPv6 present (v6 drop still needed), the
/// steps stay.
fn gate_ip6_steps(root: &Path, spec: &FwSpec, steps: Vec<FwStep>) -> Vec<FwStep> {
    if !spec.v6_sources().is_empty() || ipv6_enabled(root) {
        return steps;
    }
    steps
        .into_iter()
        .filter(|st| !st.argv.iter().any(|a| a.contains("ip6tables")))
        .collect()
}

/// Persist generated files + registry in one tx, then live-apply.
/// Err after commit = partial (caller rc5); SSH-first ordering in
/// every backend means a mid-apply failure cannot lock out SSH.
pub fn apply_firewall_live(
    root: &Path,
    backend: FwBackend,
    spec: &FwSpec,
    exec: &mut dyn Executor,
) -> io::Result<Vec<String>> {
    let plan = generate(backend, spec);
    let mut tx = Tx::begin(root)?;
    let mut changed = Vec::new();
    let r = (|| -> io::Result<()> {
        for (rel, content) in &plan.files {
            tx.write(rel, content.as_bytes(), 0o600)?;
            changed.push(rel.clone());
        }
        // Legacy location etc/ddr/.tx/fw/* (pre-N2): delete so a
        // stale copy cannot be mistaken for the live ruleset.
        for (rel, _) in &plan.files {
            if let Some(name) = rel.strip_prefix("etc/ddr/fw/") {
                tx.delete(&format!("etc/ddr/.tx/fw/{name}"))?;
            }
        }
        tx.write(
            REGISTRY_REL,
            registry_text(plan.backend, spec).as_bytes(),
            0o600,
        )?;
        changed.push(REGISTRY_REL.into());
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    let steps = gate_ip6_steps(root, spec, rooted_steps(root, &plan.steps));
    run_steps(exec, &steps, "firewall apply")?;
    Ok(changed)
}

/// Live-remove first (files stay for retry on failure), then delete
/// generated files + registry in one tx.
pub fn remove_firewall_live(
    root: &Path,
    backend: FwBackend,
    spec: &FwSpec,
    exec: &mut dyn Executor,
) -> io::Result<Vec<String>> {
    let steps = gate_ip6_steps(
        root,
        spec,
        rooted_steps(root, &generate_remove(backend, spec)),
    );
    run_steps(exec, &steps, "firewall remove")?;
    let plan = generate(backend, spec);
    let mut tx = Tx::begin(root)?;
    let mut changed = Vec::new();
    let r = (|| -> io::Result<()> {
        for (rel, _) in &plan.files {
            tx.delete(rel)?;
            changed.push(rel.clone());
            if let Some(name) = rel.strip_prefix("etc/ddr/fw/") {
                tx.delete(&format!("etc/ddr/.tx/fw/{name}"))?;
            }
        }
        tx.delete(REGISTRY_REL)?;
        changed.push(REGISTRY_REL.into());
        Ok(())
    })();
    match r {
        Ok(()) => {
            tx.commit()?;
            Ok(changed)
        }
        Err(e) => {
            let _ = tx.rollback();
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- Detect

#[derive(Debug)]
pub struct FwDetect {
    pub backend: Option<FwBackend>,
    pub notes: Vec<String>,
}

/// Backend order mirrors Bash firewall_backend(): active ufw >
/// running firewalld > native nftables > iptables (variant probed
/// from `iptables --version`: "(nf_tables)" / "(legacy)").
/// Bash normalize_port_spec: "443" or a range "20000:20100"
/// ("20000-20100" accepted, canonicalised to colon form).
pub fn normalize_port_spec(raw: &str) -> io::Result<String> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad port spec {raw:?}"),
        )
    };
    let parse = |s: &str| -> io::Result<u16> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        s.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(bad)
    };
    let t = raw.trim();
    if let Some((lo, hi)) = t.split_once(':').or_else(|| t.split_once('-')) {
        let (lo, hi) = (parse(lo)?, parse(hi)?);
        if lo > hi {
            return Err(bad());
        }
        Ok(if lo == hi {
            lo.to_string()
        } else {
            format!("{lo}:{hi}")
        })
    } else {
        Ok(parse(t)?.to_string())
    }
}

/// True when `needle` occurs in `hay` as a bounded token: the
/// bytes either side (when present) are not token characters
/// (alphanumeric, `_`, `:`, `-`, `.`), so "443/tcp" matches in
/// "443/tcp ALLOW" and "443/tcp (v6) ALLOW" but not inside
/// "8443/tcp" or the range "20000:20443/tcp".
fn contains_bounded(hay: &str, needle: &str) -> bool {
    fn token_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-' | b'.')
    }
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    hay.match_indices(needle).any(|(i, _)| {
        let before_ok = i == 0 || !token_byte(h[i - 1]);
        let after = i + n.len();
        let after_ok = after == h.len() || !token_byte(h[after]);
        before_ok && after_ok
    })
}

/// Deploy-time port opening (Bash allowPort + save_firewall_rules):
/// open each (spec, proto) on the detected backend and record
/// ownership in the native registry, preserving existing rows.
/// Native nftables refuses (Bash fw2_nft die). ufw: a foreign
/// same-spec rule is never adopted (ufw allow would rewrite its
/// comment and a later uninstall would delete the admin's rule).
/// iptables: check-then-insert INPUT ACCEPT with A-Box comment,
/// v4 always, v6 when the host has IPv6. firewalld: runtime +
/// permanent add-port (already-enabled tolerated).
pub fn allow_ports_live(
    root: &Path,
    backend: FwBackend,
    allows: &[(String, String)],
    exec: &mut dyn Executor,
) -> io::Result<Vec<String>> {
    if backend == FwBackend::Nftables {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native nftables backend: allowPort refused (Bash fw2_nft); open ports manually or switch backend",
        ));
    }
    // Read (and N31-validate) the registry BEFORE any live step:
    // a symlinked registry must refuse the batch up front, not
    // after the firewall was already mutated.
    let existing_registry = read_registry_text(root)?.unwrap_or_default();
    let mut norm: Vec<(String, String)> = Vec::new();
    for (spec, proto) in allows {
        if proto != "tcp" && proto != "udp" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad proto {proto:?}"),
            ));
        }
        let s = normalize_port_spec(spec)?;
        if !norm.contains(&(s.clone(), proto.clone())) {
            norm.push((s, proto.clone()));
        }
    }
    if backend == FwBackend::Ufw && !norm.is_empty() {
        // Foreign-rule guard: any status line for the spec/proto
        // without our comment refuses the whole batch pre-mutation.
        if let Ok((true, status)) = exec.run_status(&["ufw", "status"], b"") {
            for (spec, proto) in &norm {
                let needle = format!("{spec}/{proto}");
                for line in status.lines() {
                    // Bounded match: plain contains() lets a foreign
                    // 8443/tcp (or 20000:20443/tcp range) masquerade
                    // as 443/tcp and block a legitimate open.
                    if contains_bounded(line, &needle)
                        && line.to_ascii_uppercase().contains("ALLOW")
                        && !contains_bounded(line, &format!("A-Box-{spec}-{proto}"))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "ufw: foreign rule already allows {needle}; refusing to adopt it"
                            ),
                        ));
                    }
                }
            }
        }
    }
    let mut steps: Vec<FwStep> = Vec::new();
    for (spec, proto) in &norm {
        match backend {
            FwBackend::Ufw => steps.push(FwStep::new(&[
                "ufw",
                "allow",
                "proto",
                proto,
                "from",
                "any",
                "to",
                "any",
                "port",
                spec,
                "comment",
                &format!("A-Box-{spec}-{proto}"),
            ])),
            FwBackend::Firewalld => {
                let fw_spec = spec.replace(':', "-");
                steps.push(
                    FwStep::new(&["firewall-cmd", &format!("--add-port={fw_spec}/{proto}")])
                        .tolerated_already_enabled(),
                );
                steps.push(
                    FwStep::new(&[
                        "firewall-cmd",
                        "--permanent",
                        &format!("--add-port={fw_spec}/{proto}"),
                    ])
                    .tolerated_already_enabled(),
                );
            }
            FwBackend::Iptables(_) => {
                let (v4, v6, _, _) = backend.iptables_bins();
                let comment = format!("A-Box-{spec}-{proto}");
                for bin in [v4, v6] {
                    if bin == v6 && !ipv6_enabled(root) {
                        continue;
                    }
                    let mut step = FwStep::new(&[
                        bin,
                        "-I",
                        "INPUT",
                        "-p",
                        proto,
                        "--dport",
                        spec,
                        "-m",
                        "comment",
                        "--comment",
                        &comment,
                        "-j",
                        "ACCEPT",
                    ]);
                    step.check_argv = Some(vec![
                        bin.into(),
                        "-C".into(),
                        "INPUT".into(),
                        "-p".into(),
                        proto.clone(),
                        "--dport".into(),
                        spec.clone(),
                        "-m".into(),
                        "comment".into(),
                        "--comment".into(),
                        comment.clone(),
                        "-j".into(),
                        "ACCEPT".into(),
                    ]);
                    steps.push(step);
                }
            }
            FwBackend::Nftables => unreachable!(),
        }
    }
    run_steps(exec, &steps, "allowPort")?;
    // Record ownership, preserving existing registry rows
    // (validated and read pre-mutation above).
    let mut lines: Vec<String> = existing_registry.lines().map(str::to_string).collect();
    if !lines.iter().any(|l| l.starts_with("# backend=")) {
        lines.insert(0, format!("# backend={}", backend.name()));
    }
    let mut notes = Vec::new();
    for (spec, proto) in &norm {
        let row = format!("allow|{}|{spec}|{proto}|rule", backend.name());
        if !lines.contains(&row) {
            lines.push(row);
        }
        notes.push(format!(
            "firewall: opened {spec}/{proto} ({})",
            backend.name()
        ));
    }
    let mut tx = Tx::begin(root)?;
    let r = tx.write(
        REGISTRY_REL,
        format!("{}\n", lines.join("\n")).as_bytes(),
        0o600,
    );
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    Ok(notes)
}

pub fn detect_backend(exec: &mut dyn Executor) -> FwDetect {
    let mut notes = Vec::new();
    if let Ok((_, out)) = exec.run_status(&["ufw", "status"], b"") {
        if out.to_ascii_lowercase().contains("status: active") {
            return FwDetect {
                backend: Some(FwBackend::Ufw),
                notes,
            };
        }
        notes.push("ufw not active".into());
    } else {
        notes.push("ufw not found".into());
    }
    if let Ok((ok, out)) = exec.run_status(&["firewall-cmd", "--state"], b"") {
        if ok && out.trim() == "running" {
            return FwDetect {
                backend: Some(FwBackend::Firewalld),
                notes,
            };
        }
        notes.push("firewalld not running".into());
    } else {
        notes.push("firewall-cmd not found".into());
    }
    if let Ok((ok, out)) = exec.run_status(&["nft", "-nn", "list", "ruleset"], b"") {
        if ok && nft_ruleset_is_native(&out) {
            return FwDetect {
                backend: Some(FwBackend::Nftables),
                notes,
            };
        }
        notes.push("no native nftables ruleset".into());
    } else {
        notes.push("nft not found".into());
    }
    match exec.run_status(&["iptables", "--version"], b"") {
        Ok((true, out)) => {
            let variant = if out.contains("nf_tables") {
                IptablesVariant::Nft
            } else if out.contains("legacy") {
                IptablesVariant::Legacy
            } else {
                IptablesVariant::Unknown
            };
            FwDetect {
                backend: Some(FwBackend::Iptables(variant)),
                notes,
            }
        }
        _ => {
            notes.push("iptables not found".into());
            FwDetect {
                backend: None,
                notes,
            }
        }
    }
}

/// Native nftables host-firewall detection. Misjudges fixed
/// (Neon batch 2): docker's bridge table, iptables-nft compat
/// tables/chains, firewalld's own table, and our own inet abox
/// table are NOT proof of a native backend. Native = an inet/ip/
/// ip6 table (not abox/firewalld, not an iptables compat name)
/// holding a base chain hooked on input.
pub fn nft_ruleset_is_native(ruleset: &str) -> bool {
    let mut table: Option<(String, String)> = None;
    let mut chain: Option<String> = None;
    for line in ruleset.lines() {
        let t = line.trim();
        let mut it = t.split_whitespace();
        match it.next() {
            Some("table") => {
                let family = it.next().unwrap_or("").to_string();
                let name = it
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c| c == '{' || c == '}')
                    .to_string();
                table = Some((family, name));
                chain = None;
            }
            Some("chain") => {
                chain = it.next().map(|n| n.trim_matches('{').to_string());
            }
            Some("type") => {
                // "type filter hook input priority 0; policy drop;"
                if !t.contains("hook input") {
                    continue;
                }
                let Some((family, name)) = &table else {
                    continue;
                };
                if !matches!(family.as_str(), "inet" | "ip" | "ip6") {
                    continue;
                }
                if matches!(name.as_str(), "abox" | "firewalld") {
                    continue;
                }
                if matches!(family.as_str(), "ip" | "ip6")
                    && matches!(
                        name.as_str(),
                        "filter" | "nat" | "mangle" | "raw" | "security"
                    )
                {
                    continue;
                }
                // iptables-nft compat base chains are UPPERCASE
                // (INPUT/FORWARD/OUTPUT); a lowercase input chain
                // in a non-compat table is native.
                if chain.as_deref() == Some("input") {
                    return true;
                }
                // inet table with any input-hooked base chain whose
                // name is not a compat/firewalld shape.
                if family == "inet"
                    && chain
                        .as_deref()
                        .map(|c| {
                            !matches!(c, "INPUT" | "FORWARD" | "OUTPUT")
                                && !c.starts_with("filter_")
                        })
                        .unwrap_or(false)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

// ---------------------------------------------------------------- Services

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SvcOutcome {
    Done,
    /// Explicitly not run, with reason. Never reported as success.
    Skipped(String),
    Active(bool),
}

#[derive(Clone, Debug)]
#[allow(dead_code)] // fields read by bin instance; standalone test crates may not
pub struct SvcReport {
    pub unit: String,
    pub action: String,
    pub outcome: SvcOutcome,
}

fn valid_unit_name(unit: &str) -> bool {
    !unit.is_empty()
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'-'))
}

/// ExecStart binary from a unit file under root; None if
/// unparseable. Sees through systemd prefixes (-/@/+/!/:/),
/// `/usr/bin/env VAR=.. <bin>`, and the Bash unit shape
/// `/bin/sh -c 'exec <bin> ... >>log 2>&1'` — returning /bin/sh
/// there made a missing core binary look installed.
fn unit_binary(root: &Path, unit: &str) -> Option<String> {
    // N31: nofollow read. A linked unit (symlink) yields None
    // here, which only skips the ExecStart binary pre-check --
    // systemctl itself still runs and judges the unit.
    let text =
        read_text_under_root_nofollow(root, &format!("etc/systemd/system/{unit}.service"), 1 << 20)
            .ok()
            .flatten()?;
    let mut found: Option<String> = None;
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("ExecStart=") {
            let rest = rest.trim();
            if rest.is_empty() {
                found = None; // empty ExecStart= resets the list
                continue;
            }
            found = exec_start_binary(rest);
        }
    }
    found
}

fn exec_start_binary(rest: &str) -> Option<String> {
    let mut tokens = rest.split_whitespace();
    let first = tokens.next()?;
    let first = first.trim_start_matches(['-', '@', '+', '!', ':']);
    let base = first.rsplit('/').next().unwrap_or(first);
    if matches!(base, "sh" | "bash" | "dash" | "ash") {
        // -c '<script>': the real binary follows `exec` (or is the
        // first command word) inside the quoted script.
        let script = rest
            .split_once("-c")
            .map(|(_, s)| s.trim().trim_matches(['\'', '"']))
            .unwrap_or("");
        let script = script.strip_prefix("exec ").unwrap_or(script);
        let bin = script.split_whitespace().next()?;
        return Some(
            bin.trim_matches(['\'', '"', ';'])
                .trim_start_matches(['-', '@', '+', '!', ':'])
                .to_string(),
        );
    }
    if base == "env" {
        for tok in tokens {
            if tok.contains('=') && !tok.starts_with('/') {
                continue;
            }
            return Some(
                tok.trim_start_matches(['-', '@', '+', '!', ':'])
                    .to_string(),
            );
        }
        return None;
    }
    Some(first.to_string())
}

fn binary_missing(root: &Path, bin: &str) -> bool {
    bin.starts_with('/') && !root.join(bin.trim_start_matches('/')).exists()
}

/// systemctl wrapper. `unit=None` only for daemon-reload.
/// Missing unit file / ExecStart binary / systemctl itself =>
/// Skipped(reason) with NO exec. Other failures => Err (rc5 upstream).
pub fn systemctl(
    root: &Path,
    exec: &mut dyn Executor,
    action: &str,
    unit: Option<&str>,
) -> io::Result<SvcReport> {
    let report = |unit: &str, outcome: SvcOutcome| SvcReport {
        unit: unit.to_string(),
        action: action.to_string(),
        outcome,
    };
    if !matches!(
        action,
        "daemon-reload"
            | "enable"
            | "disable"
            | "start"
            | "stop"
            | "restart"
            | "is-active"
            | "is-enabled"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad systemctl action {action}"),
        ));
    }
    let Some(unit) = unit else {
        if action != "daemon-reload" {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unit required"));
        }
        return match exec.run(&["systemctl", "daemon-reload"]) {
            Ok(()) => Ok(report("", SvcOutcome::Done)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(report(
                "",
                SvcOutcome::Skipped("systemctl not found (not a systemd system?)".into()),
            )),
            Err(e) => Err(e),
        };
    };
    if !valid_unit_name(unit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad unit name {unit}"),
        ));
    }
    let unit_file = root.join(format!("etc/systemd/system/{unit}.service"));
    if !unit_file.exists() {
        return Ok(report(
            unit,
            SvcOutcome::Skipped(format!("unit not installed: {}", unit_file.display())),
        ));
    }
    if let Some(bin) = unit_binary(root, unit) {
        if binary_missing(root, &bin) {
            return Ok(report(
                unit,
                SvcOutcome::Skipped(format!("binary not installed: {bin}")),
            ));
        }
    }
    let svc = format!("{unit}.service");
    match action {
        "is-active" | "is-enabled" => match exec.run_status(&["systemctl", action, &svc], b"") {
            Ok((_, out)) => {
                let first = out.lines().next().unwrap_or("").trim();
                let active = if action == "is-active" {
                    first == "active"
                } else {
                    first == "enabled"
                };
                Ok(report(unit, SvcOutcome::Active(active)))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(report(
                unit,
                SvcOutcome::Skipped("systemctl not found (not a systemd system?)".into()),
            )),
            Err(e) => Err(e),
        },
        _ => match exec.run(&["systemctl", action, &svc]) {
            Ok(()) => Ok(report(unit, SvcOutcome::Done)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(report(
                unit,
                SvcOutcome::Skipped("systemctl not found (not a systemd system?)".into()),
            )),
            Err(e) => Err(e),
        },
    }
}

/// OpenRC wrapper: start/stop/restart/status via rc-service,
/// enable/disable via rc-update add/del <svc> default.
/// Same skip discipline as systemctl().
pub fn openrc(
    root: &Path,
    exec: &mut dyn Executor,
    action: &str,
    service: &str,
) -> io::Result<SvcReport> {
    let report = |outcome: SvcOutcome| SvcReport {
        unit: service.to_string(),
        action: action.to_string(),
        outcome,
    };
    // systemctl spellings map onto OpenRC: is-active=status,
    // is-enabled=runlevel membership (checked below, no exec).
    let action = match action {
        "is-active" => "status",
        other => other,
    };
    if !matches!(
        action,
        "start" | "stop" | "restart" | "status" | "enable" | "disable" | "is-enabled"
    ) || !valid_unit_name(service)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad openrc action/service {action} {service}"),
        ));
    }
    let init_file = root.join(format!("etc/init.d/{service}"));
    let Ok(text) =
        crate::safe_open::read_capped_string(&init_file, crate::safe_open::CAP_CONFIG_BYTES)
    else {
        return Ok(report(SvcOutcome::Skipped(format!(
            "init script not installed: {}",
            init_file.display()
        ))));
    };
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("command=") {
            let bin = rest.trim().trim_matches('"');
            if binary_missing(root, bin) {
                return Ok(report(SvcOutcome::Skipped(format!(
                    "binary not installed: {bin}"
                ))));
            }
        }
    }
    if action == "is-enabled" {
        // Runlevel membership IS a symlink; exists() follows it
        // and reads a dangling link as disabled. Presence of the
        // link itself is the enabled state.
        let link = root.join(format!("etc/runlevels/default/{service}"));
        return Ok(report(SvcOutcome::Active(
            std::fs::symlink_metadata(&link).is_ok(),
        )));
    }
    let argv: Vec<&str> = match action {
        "enable" => vec!["rc-update", "add", service, "default"],
        "disable" => vec!["rc-update", "del", service, "default"],
        _ => vec!["rc-service", service, action],
    };
    if action == "status" {
        return match exec.run_status(&argv, b"") {
            Ok((_, out)) => Ok(report(SvcOutcome::Active(
                out.contains("started") && !out.contains("stopped"),
            ))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(report(SvcOutcome::Skipped(
                "rc-service not found (not an OpenRC system?)".into(),
            ))),
            Err(e) => Err(e),
        };
    }
    match exec.run(&argv) {
        Ok(()) => Ok(report(SvcOutcome::Done)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(report(SvcOutcome::Skipped(
            "rc-service/rc-update not found (not an OpenRC system?)".into(),
        ))),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod legf_tests {
    use super::*;

    fn tmp_root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("abox-legf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        dir
    }

    #[test]
    fn ufw_prepend_not_insert_1() {
        // N21: S1 dry-run proved `insert 1` fails on an empty rule
        // set and for v6; `prepend` works in both.
        let spec = FwSpec::new(&[443], &["203.0.113.7/32".to_string()]).unwrap();
        let plan = generate(FwBackend::Ufw, &spec);
        let steps: Vec<String> = plan.steps.iter().map(|s| s.argv.join(" ")).collect();
        assert!(
            steps.iter().all(|s| s.starts_with("ufw prepend ")),
            "{steps:?}"
        );
        assert_eq!(
            steps.last().unwrap(),
            "ufw prepend allow 22/tcp comment abox-ssh"
        );
        assert!(!plan.files[0].1.contains("insert 1"), "{}", plan.files[0].1);
    }

    #[test]
    fn n9_exact_whitelist_shapes() {
        for ok in [
            vec!["chmod", "600", "/swapfile"],
            vec!["/bin/chmod", "600", "/swapfile"],
            vec!["fallocate", "-l", "2G", "/swapfile"],
            vec!["mkswap", "/swapfile"],
            vec!["swapon", "/swapfile"],
            vec!["swapoff", "/swapfile"],
            vec!["sysctl", "--system"],
            vec!["/usr/sbin/sysctl", "--system"],
            vec!["/sbin/sysctl", "--system"],
            vec!["xray", "vlessenc"],
            vec!["/usr/local/bin/xray", "vlessenc"],
            vec!["timedatectl", "set-ntp", "true"],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?}");
        }
        for bad in [
            vec!["chmod", "777", "/swapfile"],
            vec!["chmod", "600", "/etc/passwd"],
            vec!["chmod", "-R", "600", "/swapfile"],
            vec!["chmod", "600"],
            vec!["chmod", "0600", "/swapfile"],
            vec!["fallocate", "-l", "2G", "/etc/passwd"],
            vec!["fallocate", "-l", "99G", "/swapfile"],
            vec!["fallocate", "/swapfile"],
            vec!["mkswap", "/dev/sda1"],
            vec!["mkswap", "-f", "/swapfile"],
            vec!["swapon", "-a"],
            vec!["swapoff", "-a"],
            vec!["swapoff", "/swapfile", "extra"],
            vec!["swapoff", "/dev/zram0"],
            vec!["sysctl"],
            vec!["sysctl", "--system", "extra"],
            vec!["sysctl", "-w", "net.ipv4.ip_forward=1"],
            vec!["sysctl", "-p", "/etc/sysctl.d/99-A-Box-tune.conf"],
            vec!["sysctl", "net.ipv4.ip_forward"],
            vec!["sysctl", "--system=false"],
            vec!["xray", "vlessenc", "extra"],
            vec!["timedatectl", "set-ntp", "false"],
            vec!["timedatectl", "set-timezone", "UTC"],
            vec!["timedatectl"],
        ] {
            assert!(validate_argv(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn allow_ports_ufw_word_boundary_443_vs_8443() {
        // Foreign 8443/tcp must not block opening 443/tcp (substring
        // needle "443/tcp" used to match inside "8443/tcp").
        let r = tmp_root("ufw-boundary");
        let mut rec = RecordExecutor::new().respond(
            "ufw status",
            "Status: active\n8443/tcp ALLOW Anywhere\n8443/tcp (v6) ALLOW Anywhere (v6)\n",
        );
        allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".to_string(), "tcp".to_string())],
            &mut rec,
        )
        .unwrap();
        // Foreign 443/tcp still refuses.
        let mut rec =
            RecordExecutor::new().respond("ufw status", "Status: active\n443/tcp ALLOW Anywhere\n");
        assert!(allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".to_string(), "tcp".to_string())],
            &mut rec,
        )
        .is_err());
        // Our own 8443 rule must not count as foreign 443 either,
        // and a range containing the digits must not match.
        let mut rec = RecordExecutor::new().respond(
            "ufw status",
            "Status: active\n8443/tcp ALLOW Anywhere # A-Box-8443-tcp\n20000:20443/tcp ALLOW Anywhere\n",
        );
        allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".to_string(), "tcp".to_string())],
            &mut rec,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn n31_registry_symlink_refused_and_openrc_dangling_link_enabled() {
        // Symlinked registry file: backend unreadable, and
        // allow_ports refuses BEFORE any live step runs.
        let r = tmp_root("n31-registry");
        let outside = r.join("outside-registry");
        std::fs::write(&outside, "# backend=ufw\n").unwrap();
        std::os::unix::fs::symlink(&outside, r.join(REGISTRY_REL)).unwrap();
        assert_eq!(registry_backend(&r), None);
        let mut rec = RecordExecutor::new();
        assert!(allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".to_string(), "tcp".to_string())],
            &mut rec,
        )
        .is_err());
        assert!(rec.log().is_empty(), "live steps ran: {:?}", rec.log());
        let _ = std::fs::remove_dir_all(&r);

        // Symlinked etc/ddr ancestor: same refusal.
        let r = tmp_root("n31-registry-ancestor");
        let real_ddr = r.join("real-ddr");
        std::fs::create_dir_all(&real_ddr).unwrap();
        std::fs::write(real_ddr.join(".firewall-native.rules"), "# backend=ufw\n").unwrap();
        std::fs::remove_dir_all(r.join("etc/ddr")).unwrap();
        std::os::unix::fs::symlink(&real_ddr, r.join("etc/ddr")).unwrap();
        assert_eq!(registry_backend(&r), None);
        let _ = std::fs::remove_dir_all(&r);

        // OpenRC is-enabled: dangling runlevel symlink still
        // counts as enabled (the link is the state).
        let r = tmp_root("n31-openrc");
        std::fs::create_dir_all(r.join("etc/init.d")).unwrap();
        std::fs::create_dir_all(r.join("etc/runlevels/default")).unwrap();
        std::fs::write(r.join("etc/init.d/xray"), "#!/sbin/openrc-run\n").unwrap();
        std::os::unix::fs::symlink("/nonexistent/xray", r.join("etc/runlevels/default/xray"))
            .unwrap();
        let mut rec = RecordExecutor::new();
        let rep = openrc(&r, &mut rec, "is-enabled", "xray").unwrap();
        assert_eq!(rep.outcome, SvcOutcome::Active(true));
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn tar_checkpoint_exec_shape_refused() {
        // The old timeout fixture drove tar --checkpoint-action=
        // exec=...; that argv shape is now refused outright
        // (leg2 residual 5). The bounded-drain timeout behaviour
        // itself is covered by safe_open::run_bounded tests.
        assert!(validate_argv(&[
            "tar",
            "-cf",
            "/dev/null",
            "--checkpoint=1",
            "--checkpoint-action=exec=sleep 10",
            "-C",
            "/tmp",
            "big.bin",
        ])
        .is_err());
        assert!(validate_argv(&["tar", "-tf", "/tmp/a.tar.gz"]).is_ok());
        assert!(validate_argv(&["tar", "-xf", "/tmp/a.tar.gz", "-C", "/tmp/d", "xray"]).is_ok());
        assert!(validate_argv(&[
            "tar",
            "-xf",
            "/tmp/a.tar.gz",
            "-C",
            "/tmp/d",
            "../etc/passwd"
        ])
        .is_err());
        assert!(validate_argv(&["systemctl", "restart", "xray"]).is_ok());
        assert!(validate_argv(&["systemctl", "mask", "xray"]).is_err());
        assert!(validate_argv(&["systemctl", "restart", "--all"]).is_err());
        assert!(
            validate_argv(&["openssl", "x509", "-noout", "-enddate", "-in", "/tmp/c.crt"]).is_ok()
        );
        assert!(validate_argv(&["openssl", "req", "-x509", "-out", "/tmp/x"]).is_err());
        assert!(validate_argv(&["unzip", "-p", "/tmp/a.zip", "xray"]).is_ok());
        assert!(validate_argv(&["unzip", "-o", "/tmp/a.zip"]).is_err());
        assert!(validate_argv(&["curl", "--form", "a=@/etc/passwd", "https://x"]).is_err());
        assert!(validate_argv(&["curl", "--form=a=@/etc/passwd", "https://x"]).is_err());
        assert!(validate_argv(&["curl", "-fOT", "https://x"]).is_err());
        assert!(validate_argv(&["curl", "-fsSL", "https://x"]).is_ok());
    }

    #[test]
    fn leg2_validate_argv_injection_shapes() {
        assert!(validate_argv(&["/tmp/../usr/local/bin/xray", "vlessenc"]).is_err());
        assert!(validate_argv(&["curl", "--config", "/etc/curlrc", "https://x"]).is_err());
        assert!(validate_argv(&["curl", "--config=-", "https://x"]).is_ok());
        assert!(validate_argv(&["curl", "-T", "/etc/passwd", "https://x"]).is_err());
        assert!(validate_argv(&[
            "xray",
            "api",
            "rmi",
            "--server",
            "127.0.0.1:10085",
            "--help"
        ])
        .is_err());
    }
    #[test]
    fn read_capped_bounds_memory_and_flags_overflow() {
        let data = vec![b'x'; 1000];
        let (buf, exceeded) = read_capped(&data[..], 1000).unwrap();
        assert_eq!(buf.len(), 1000);
        assert!(!exceeded, "exactly at cap is not overflow");
        let (buf, exceeded) = read_capped(&data[..], 999).unwrap();
        assert_eq!(buf.len(), 1000, "stores cap+1 to prove overflow");
        assert!(exceeded);
        let big = vec![b'y'; 5_000_000];
        let (buf, exceeded) = read_capped(&big[..], 1024).unwrap();
        assert_eq!(buf.len(), 1025, "memory bounded regardless of input");
        assert!(exceeded);
    }

    #[test]
    fn real_executor_stdout_cap_errors_instead_of_buffering() {
        // openssl rand -hex 5000000 prints ~10 MB of hex: past the
        // 8 MiB cap, so the run must error (truncated/refusing),
        // not return a 10 MB String. Skipped where openssl is
        // absent (spawn NotFound is not the cap path).
        let mut real = RealExecutor::with_timeout(Duration::from_secs(30));
        match real.run_stdin(&["openssl", "rand", "-hex", "5000000"], b"") {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
                assert!(e.to_string().contains("capture cap"), "{e}");
                assert!(e.to_string().contains("stdout"), "{e}");
            }
            Ok(out) => panic!("oversize stdout accepted: {} bytes", out.len()),
        }
        // Under the cap still works.
        let mut real = RealExecutor::with_timeout(Duration::from_secs(30));
        if let Ok(out) = real.run_stdin(&["openssl", "rand", "-hex", "16"], b"") {
            assert_eq!(out.trim().len(), 32);
        }
    }
}

#[cfg(test)]
mod legc_tests {
    use super::*;

    #[test]
    fn record_executor_stdin_log() {
        let mut exec = RecordExecutor::new()
            .respond("echo", "hi")
            .fail_on("false", "boom");
        let _ = exec.run_stdin(&["curl", "-fsS", "--config", "-"], b"payload");
        assert_eq!(exec.stdin_log(), vec!["payload".to_string()]);
    }
}
