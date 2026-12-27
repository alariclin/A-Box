//! Leg4 liveness probes, Bash parity:
//! - DNS: `dns_probe_once` (10-users-dns.sh) plain UDP query, strict
//!   response validation (id match, QR set, rcode 0, >=1 answer).
//!   DoT/DoH probes (`dns_dot_probe_once` / `dns_doh_probe_once`)
//!   speak real TLS through the system `openssl s_client` / `curl`
//!   (argv, no shell; both already on the live-executor whitelist),
//!   mirroring Bash's python3-ssl probes: certificate chain AND
//!   hostname verification are mandatory and fail-closed
//!   (`-verify_return_error -verify_hostname`, curl's default
//!   verification), the query is a real example.com A query, and
//!   the response must pass the same `dns_response_ok`. A missing
//!   openssl/curl is an error, never a fake pass. The whole
//!   exchange is bounded by one deadline and a 128 KiB output cap
//!   (Bash DNS-10 trickle bound); a complete DoT response ends the
//!   probe immediately because real DoT servers keep the
//!   connection open after answering.
//! - SSH: sshd banner probe + port discovery order from the
//!   fail2ban setup (ss -tlnp sshd ports, else `sshd -T` port,
//!   else 22).
//! - SNI: `sni_probe_domain` (11-dns-backup.sh) curl argv +
//!   metrics validation (pinned resolve, remote_ip must equal the
//!   validated target, strict decimal timings, appconnect > 0).
//!   Scoring stays in health.rs (sni_probe_penalty/sni_raw_score).
//! - Traffic: `core_expected_tls_tcp_targets` +
//!   `core_tls_smoke_probe` (13-clients.sh): per-inbound TLS target
//!   enumeration (diagnosed, never silently skipped) and the raw
//!   TLS 1.2 ClientHello record check (0x16, or 0x15 only for
//!   REALITY / fatal protocol_version 02 46 on plain TLS).

use serde_json::Value;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

// ---------- DNS ----------

/// Build the Bash probe query: RD set, one A/IN question.
pub fn dns_query_packet(name: &str, ident: u16) -> io::Result<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || !name.is_ascii() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "dns name"));
    }
    let mut pkt = Vec::with_capacity(name.len() + 18);
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&[0; 6]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "dns label"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(pkt)
}

/// Response validation: id, QR, opcode 0, not truncated, rcode
/// 0, qd>=1, an>=1, and the question/answer sections actually
/// parse inside the packet (B-C28: a forged/truncated header
/// alone used to pass).
pub fn dns_response_ok(resp: &[u8], ident: u16) -> bool {
    if resp.len() < 12 {
        return false;
    }
    let rid = u16::from_be_bytes([resp[0], resp[1]]);
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let qd = u16::from_be_bytes([resp[4], resp[5]]);
    let an = u16::from_be_bytes([resp[6], resp[7]]);
    if rid != ident
        || flags & 0x8000 == 0
        || flags & 0x7800 != 0
        || flags & 0x0200 != 0
        || flags & 0x000f != 0
        || qd < 1
        || an < 1
    {
        return false;
    }
    fn skip_name(resp: &[u8], mut pos: usize) -> Option<usize> {
        loop {
            let len = *resp.get(pos)? as usize;
            if len == 0 {
                return Some(pos + 1);
            }
            if len & 0xc0 == 0xc0 {
                // compression pointer: 2 bytes, target in range
                let b2 = *resp.get(pos + 1)? as usize;
                let target = ((len & 0x3f) << 8) | b2;
                if target >= resp.len() {
                    return None;
                }
                return Some(pos + 2);
            }
            if len & 0xc0 != 0 || pos + 1 + len > resp.len() {
                return None;
            }
            pos += 1 + len;
        }
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = match skip_name(resp, pos) {
            Some(p) if p + 4 <= resp.len() => p + 4,
            _ => return false,
        };
    }
    for _ in 0..an {
        pos = match skip_name(resp, pos) {
            Some(p) => p,
            None => return false,
        };
        if pos + 10 > resp.len() {
            return false;
        }
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return false;
        }
        pos += rdlen;
    }
    true
}

fn random_u16() -> u16 {
    let mut b = [0u8; 2];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut b).is_ok() {
            return u16::from_be_bytes(b);
        }
    }
    // Fallback only if urandom is unavailable; id is not a secret.
    (std::process::id() as u16) ^ 0x5a5a
}

/// One plain-UDP DNS probe (Bash timeout 1.8s). Stricter than Bash
/// in one place: the reply must come from the queried server
/// address (Bash accepted any source with a matching id).
pub fn dns_probe_once(
    server: IpAddr,
    port: u16,
    name: &str,
    timeout: Duration,
) -> io::Result<Duration> {
    let ident = random_u16();
    let pkt = dns_query_packet(name, ident)?;
    let bind: SocketAddr = if server.is_ipv6() {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    };
    let sock = UdpSocket::bind(bind)?;
    let target = SocketAddr::new(server, port);
    let start = Instant::now();
    let deadline = start + timeout;
    sock.send_to(&pkt, target)?;
    // H-17: stray/wrong-source packets do not fail the probe;
    // keep receiving until the deadline.
    let mut buf = [0u8; 4096];
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "dns probe deadline",
            ));
        }
        sock.set_read_timeout(Some(remain))?;
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from == target && dns_response_ok(&buf[..n], ident) {
                    return Ok(start.elapsed());
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "dns probe deadline",
                ));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Spawn argv (no shell), feed stdin, collect stdout incrementally
/// until `complete(stdout)` holds, the child exits, the output cap
/// trips, or the deadline passes. Returns (stdout, elapsed). The
/// child is killed as soon as the answer is complete: a DoT
/// server legitimately holds the TLS connection open after
/// answering, so waiting for EOF would burn the whole deadline
/// on every successful probe (verified against a local TLS
/// server). Exit status is NOT the verdict -- openssl s_client
/// exits 1 on a server's abrupt close even after a complete,
/// verified response; callers validate the bytes themselves.
fn run_probe_process(
    argv: &[String],
    stdin_data: &[u8],
    timeout: Duration,
    complete: &dyn Fn(&[u8]) -> bool,
) -> io::Result<(Vec<u8>, Duration)> {
    use std::process::Stdio;
    use std::sync::mpsc;
    const CAP: usize = 128 * 1024;
    if argv.is_empty() || argv[0].is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "probe argv is empty",
        ));
    }
    let start = Instant::now();
    let deadline = start + timeout;
    let mut child = crate::safe_open::hardened_command(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("{} probe needs {} on PATH: {e}", argv[0], argv[0]),
            )
        })?;
    if let Some(mut sin) = child.stdin.take() {
        let data = stdin_data.to_vec();
        std::thread::spawn(move || {
            let _ = sin.write_all(&data);
            let _ = sin.flush();
            // Dropping sin closes stdin: s_client/curl see EOF
            // after the query, exactly like Bash's sendall+read.
        });
    }
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(16); // H-17 bounded
    if let Some(mut sout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match sout.read(&mut buf) {
                    // ds99: EINTR is not EOF; retrying keeps the
                    // channel (and the deadline logic) alive.
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
    let mut out: Vec<u8> = Vec::new();
    loop {
        if complete(&out) {
            let _ = child.kill();
            let _ = child.wait();
            return Ok((out, start.elapsed()));
        }
        if out.len() > CAP {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "probe output exceeds cap",
            ));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "probe deadline"));
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(_)) = child.try_wait() {
                    // Child exited, but the reader thread may not
                    // have forwarded the final chunk(s) yet: a
                    // try_recv drain here races it and intermittently
                    // returns a truncated reply (the DoH loopback
                    // flake: missing "\n200" marker). Drain until
                    // the reader disconnects (pipe EOF), bounded by
                    // a short grace so a grandchild holding the pipe
                    // cannot hang the probe.
                    let grace = Instant::now() + Duration::from_millis(500);
                    loop {
                        if complete(&out) || Instant::now() >= grace {
                            break;
                        }
                        // N-59: the grace drain honours the same CAP.
                        if out.len() > CAP {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "probe output exceeds cap",
                            ));
                        }
                        match rx.recv_timeout(Duration::from_millis(50)) {
                            Ok(chunk) => out.extend_from_slice(&chunk),
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                        }
                    }
                    return Ok((out, start.elapsed()));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // ds99: stdout EOF is not child exit -- a child
                // that closes stdout and keeps running must not
                // park the probe in an unbounded wait() past the
                // deadline. Poll try_wait until the deadline,
                // then kill exactly like the deadline branch.
                loop {
                    if complete(&out) {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Ok((out, start.elapsed()));
                    }
                    match child.try_wait() {
                        Ok(Some(_)) => return Ok((out, start.elapsed())),
                        Ok(None) => {}
                        Err(_) => return Ok((out, start.elapsed())),
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "probe deadline"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

/// openssl s_client argv for one DoT query. Verification is
/// fail-closed: `-verify_return_error` aborts the handshake on
/// any chain error and `-verify_hostname` pins the certificate to
/// the DoT authentication name (Bash python ssl
/// create_default_context + server_hostname). `ca_file` is a
/// test-only override; production uses the system trust store.
pub fn dot_openssl_args(
    server: IpAddr,
    port: u16,
    host: &str,
    ca_file: Option<&str>,
) -> Vec<String> {
    let connect = if server.is_ipv6() {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };
    let mut args: Vec<String> = vec![
        "openssl".into(),
        "s_client".into(),
        "-connect".into(),
        connect,
        "-servername".into(),
        host.into(),
        "-verify_hostname".into(),
        host.into(),
        "-verify_return_error".into(),
        "-quiet".into(),
    ];
    if let Some(ca) = ca_file {
        args.push("-CAfile".into());
        args.push(ca.into());
    }
    args
}

/// One DoT probe (Bash `dns_dot_probe_once`): TLS to server:853
/// with SNI/verification name `host`, one length-prefixed query,
/// response validated by `dns_response_ok`. Elapsed includes the
/// TLS handshake, as in Bash.
pub fn dns_dot_probe_once(
    server: IpAddr,
    host: &str,
    name: &str,
    timeout: Duration,
) -> io::Result<Duration> {
    dns_dot_probe_at(server, 853, host, name, timeout, None)
}

fn dns_dot_probe_at(
    server: IpAddr,
    port: u16,
    host: &str,
    name: &str,
    timeout: Duration,
    ca_file: Option<&str>,
) -> io::Result<Duration> {
    if !sni_probe_domain_shape(host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("DoT hostname {host:?} is not a valid domain"),
        ));
    }
    let ident = random_u16();
    let query = dns_query_packet(name, ident)?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    let args = dot_openssl_args(server, port, host, ca_file);
    let (out, elapsed) = run_probe_process(&args, &framed, timeout, &|buf: &[u8]| {
        buf.len() >= 2 && buf.len() >= 2 + u16::from_be_bytes([buf[0], buf[1]]) as usize
    })?;
    if out.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoT probe: no response (TLS verification or connect failed)",
        ));
    }
    let rlen = u16::from_be_bytes([out[0], out[1]]) as usize;
    if rlen < 12 || out.len() < 2 + rlen {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoT probe: truncated response",
        ));
    }
    if !dns_response_ok(&out[2..2 + rlen], ident) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoT response failed validation",
        ));
    }
    Ok(elapsed)
}

/// curl argv for one DoH query (Bash `dns_doh_probe_once`):
/// POST application/dns-message to https://host/dns-query pinned
/// to `server` via --resolve, no proxy, certificate verification
/// on (curl default). The trailing write-out marker carries the
/// HTTP status after the binary body so a non-200 is refused
/// exactly as Bash refuses it. `ca_file` is test-only.
pub fn doh_curl_args(
    server: IpAddr,
    port: u16,
    host: &str,
    timeout: Duration,
    ca_file: Option<&str>,
) -> Vec<String> {
    let resolve = if server.is_ipv6() {
        format!("{host}:{port}:[{server}]")
    } else {
        format!("{host}:{port}:{server}")
    };
    let total_s = timeout.as_secs().max(1);
    let connect_s = total_s.min(4);
    let mut args: Vec<String> = vec![
        "curl".into(),
        "--noproxy".into(),
        "*".into(),
        "-sS".into(),
        "--connect-timeout".into(),
        connect_s.to_string(),
        "--max-time".into(),
        total_s.to_string(),
        "--resolve".into(),
        resolve,
        "-H".into(),
        "Content-Type: application/dns-message".into(),
        "-H".into(),
        "Accept: application/dns-message".into(),
        "--data-binary".into(),
        "@-".into(),
        // A DNS message is at most 65535 bytes; cap the body at
        // the source as well as in run_probe_process.
        "--max-filesize".into(),
        "65536".into(),
        "-w".into(),
        "\n%{http_code}".into(),
    ];
    if let Some(ca) = ca_file {
        args.push("--cacert".into());
        args.push(ca.into());
    }
    let url = if port == 443 {
        format!("https://{host}/dns-query")
    } else {
        format!("https://{host}:{port}/dns-query")
    };
    args.push(url);
    args
}

/// One DoH probe (Bash `dns_doh_probe_once`): HTTPS POST to
/// server:443 with SNI/verification name `host`; HTTP 200 plus a
/// `dns_response_ok` body is the only pass. Elapsed includes the
/// TLS handshake, as in Bash.
pub fn dns_doh_probe_once(
    server: IpAddr,
    host: &str,
    name: &str,
    timeout: Duration,
) -> io::Result<Duration> {
    dns_doh_probe_at(server, 443, host, name, timeout, None)
}

fn dns_doh_probe_at(
    server: IpAddr,
    port: u16,
    host: &str,
    name: &str,
    timeout: Duration,
    ca_file: Option<&str>,
) -> io::Result<Duration> {
    if !sni_probe_domain_shape(host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("DoH hostname {host:?} is not a valid domain"),
        ));
    }
    let ident = random_u16();
    let query = dns_query_packet(name, ident)?;
    let args = doh_curl_args(server, port, host, timeout, ca_file);
    let (out, elapsed) = run_probe_process(&args, &query, timeout, &|_| false)?;
    // Strip the "\nNNN" status marker curl appends after the body.
    if out.len() < 4 || out[out.len() - 4] != b'\n' {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH probe: no response (TLS verification or connect failed)",
        ));
    }
    let code = std::str::from_utf8(&out[out.len() - 3..])
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    if code != Some(200) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DoH probe: HTTP status {code:?}, want 200"),
        ));
    }
    let body = &out[..out.len() - 4];
    if body.len() > 65535 || !dns_response_ok(body, ident) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH response failed validation",
        ));
    }
    Ok(elapsed)
}

/// At-least-2/3 availability gate (dns_measure_v6_pair / prefer rounds):
/// returns (successes, median_ms of successes) and pass means at least 2.
pub fn dns_rounds_verdict(samples_ms: &[Option<f64>]) -> (usize, Option<f64>, bool) {
    // NaN/negative samples are not successes (B-S03).
    let mut ok: Vec<f64> = samples_ms
        .iter()
        .flatten()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    let successes = ok.len();
    let median = if ok.is_empty() {
        None
    } else {
        ok.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let mid = ok.len() / 2;
        Some(if ok.len() % 2 == 1 {
            ok[mid]
        } else {
            (ok[mid - 1] + ok[mid]) / 2.0
        })
    };
    (successes, median, successes >= 2)
}

// ---------- SSH ----------

/// Ports from `ss -tlnp` output lines owned by sshd (fail2ban
/// discovery step 1). Sorted, deduped.
pub fn ssh_ports_from_ss(text: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // ss -tlnp: State Recv-Q Send-Q Local Peer users:(("sshd",...))
        if fields.len() < 6 || fields[0] != "LISTEN" {
            continue;
        }
        let proc_field = fields[5..].join(" ");
        if !proc_field.contains("(\"sshd\"") && !proc_field.contains("((\"sshd\"") {
            continue;
        }
        let local = fields[3];
        if let Some((_, p)) = local.rsplit_once(':') {
            if let Ok(p) = p.parse::<u16>() {
                if p > 0 && !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// Ports from `sshd -T` output (`port N` lines, step 2).
pub fn ssh_ports_from_sshd_t(text: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("port") {
            if let Some(p) = it.next().and_then(|v| v.parse::<u16>().ok()) {
                if p > 0 && !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// Bash order: ss sshd ports, else sshd -T, else [22].
/// Port lines from an sshd_config text (N-27 offline discovery).
/// Only top-level `Port N` (a Match block's Port is not global;
/// sshd actually forbids Port in Match, so any Port line counts),
/// comments ignored.
pub fn ssh_ports_from_config(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        // ds99: sshd_config separates keyword and argument by
        // whitespace or optional whitespace + exactly one '='
        // (Port=2222 / Port = 2222 are legal); the argument may
        // be double-quoted. "Port==2222" stays invalid: after
        // stripping one '=', the value still starts with '='.
        let kw_end = line
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(line.len());
        if !line[..kw_end].eq_ignore_ascii_case("port") {
            continue;
        }
        let rest = line[kw_end..].trim_start();
        let rest = rest.strip_prefix('=').map_or(rest, |r| r.trim_start());
        let Some(v) = rest.split_whitespace().next() else {
            continue;
        };
        let v = v
            .strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .unwrap_or(v);
        if let Ok(n) = v.parse::<u32>() {
            if (1..=65535).contains(&n) && !ports.contains(&(n as u16)) {
                ports.push(n as u16);
            }
        }
    }
    ports
}

pub fn ssh_ports_discover(ss_text: &str, sshd_t_text: &str) -> Vec<u16> {
    let p = ssh_ports_from_ss(ss_text);
    if !p.is_empty() {
        return p;
    }
    let p = ssh_ports_from_sshd_t(sshd_t_text);
    if !p.is_empty() {
        return p;
    }
    vec![22]
}

/// SSH banner liveness: connect, read one line (<=255 bytes per
/// RFC 4253), require the `SSH-` identification prefix.
pub fn ssh_banner_probe(addr: SocketAddr, timeout: Duration) -> io::Result<String> {
    // H-17: one deadline for connect + read (not 2x timeout).
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    let mut terminated = false;
    while buf.len() < 255 {
        // ds99: re-arm the read timeout from the absolute
        // deadline every round; a timeout set once lets a
        // trickling peer stretch the probe to ~2x.
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "ssh banner"));
        }
        stream.set_read_timeout(Some(remain))?;
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    terminated = true;
                    break;
                }
                buf.push(byte[0]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let line = String::from_utf8_lossy(&buf).trim_end().to_string();
    // ds99: RFC 4253 identification is CRLF-terminated within
    // 255 bytes; EOF or a full 255 with no terminator is a
    // truncated line, not a live banner.
    if terminated && line.starts_with("SSH-") {
        Ok(line)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not an SSH banner: {line:?}"),
        ))
    }
}

// ---------- SNI (curl leg) ----------

/// Bash domain gate for sni_probe_domain.
pub fn sni_probe_domain_shape(domain: &str) -> bool {
    if domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || tld.len() > 63 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    })
}

/// Bash `sni_resolve_public_ip` multi-answer screening: dedupe
/// the resolver's answers (first-seen order), then EVERY answer
/// must be public -- one private/loopback/reserved answer in the
/// set refuses the whole domain, because pinning curl to the
/// public one would validate a different endpoint than a client
/// resolving the name might reach. The chosen target is the
/// first answer. Empty answer set refuses too. `is_public` is
/// the caller's Bash `valid_public_ip` (health.rs); it is a
/// predicate here so this file stays standalone-mountable.
pub fn sni_choose_public_ip(
    answers: &[IpAddr],
    is_public: &dyn Fn(IpAddr) -> bool,
) -> Option<IpAddr> {
    let mut deduped: Vec<IpAddr> = Vec::new();
    for ip in answers {
        if !deduped.contains(ip) {
            deduped.push(*ip);
        }
    }
    if deduped.is_empty() || !deduped.iter().all(|ip| is_public(*ip)) {
        return None;
    }
    deduped.first().copied()
}

/// curl argv exactly as Bash builds it (pinned --resolve to the
/// already-validated public IP, no proxy, HEAD, metrics TSV).
#[allow(dead_code)] // caller is the probe unit tests, not the bin
pub fn sni_curl_args(
    domain: &str,
    target_ip: IpAddr,
    timeout_s: u64,
    tls13: bool,
    http2: bool,
) -> Vec<String> {
    sni_curl_args_at(domain, target_ip, 443, timeout_s, tls13, http2)
}

/// `sni_curl_args` against an explicit port. Production always
/// probes :443 (the wrapper above); the port form exists so the
/// local-TLS e2e test can bind an ephemeral port instead of the
/// privileged :443, which non-root CI/sandbox users cannot bind.
pub fn sni_curl_args_at(
    domain: &str,
    target_ip: IpAddr,
    port: u16,
    timeout_s: u64,
    tls13: bool,
    http2: bool,
) -> Vec<String> {
    let resolve = if target_ip.is_ipv6() {
        format!("{domain}:{port}:[{target_ip}]")
    } else {
        format!("{domain}:{port}:{target_ip}")
    };
    let mut args: Vec<String> = vec![
        "curl".into(),
        "--noproxy".into(),
        "*".into(),
        "--resolve".into(),
        resolve,
        "-sSI".into(),
    ];
    if tls13 {
        args.push("--tlsv1.3".into());
    }
    if http2 {
        args.push("--http2".into());
    }
    args.extend([
        "--connect-timeout".into(),
        timeout_s.to_string(),
        "--max-time".into(),
        (timeout_s + 4).to_string(),
        "-o".into(),
        "/dev/null".into(),
        "-w".into(),
        "%{http_code}\t%{time_connect}\t%{time_appconnect}\t%{time_starttransfer}\t%{time_total}\t%{http_version}\t%{remote_ip}".into(),
        if port == 443 {
            format!("https://{domain}/")
        } else {
            format!("https://{domain}:{port}/")
        },
    ]);
    args
}

#[derive(Debug, Clone, PartialEq)]
pub struct SniMetrics {
    pub http_code: u32,
    pub app_s: f64,
    pub start_s: f64,
    pub total_s: f64,
    pub http_version: String,
    pub remote_ip: IpAddr,
}

fn strict_decimal(s: &str) -> Option<f64> {
    // Bash R3-08: ^[0-9]+(\.[0-9]+)?$ — "0.030.1" must not parse.
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    s.parse().ok()
}

/// Parse + validate one curl metrics line; None = probe produced
/// no usable evidence (Bash returns silently, candidate skipped).
pub fn parse_sni_metrics(line: &str, target_ip: IpAddr) -> Option<SniMetrics> {
    let f: Vec<&str> = line.trim_end().split('\t').collect();
    if f.len() != 7 {
        return None;
    }
    let remote_ip: IpAddr = f[6].parse().ok()?;
    if remote_ip != target_ip {
        return None;
    }
    let app_s = strict_decimal(f[2])?;
    let start_s = strict_decimal(f[3])?;
    let total_s = strict_decimal(f[4])?;
    if app_s <= 0.0 {
        return None;
    }
    Some(SniMetrics {
        http_code: f[0].parse().ok()?,
        app_s,
        start_s,
        total_s,
        http_version: f[5].to_string(),
        remote_ip,
    })
}

/// Resolve `domain` once and screen every answer (Bash
/// `sni_resolve_public_ip`): any non-public answer refuses the
/// domain. `is_public` is health::valid_public_ip at the caller.
/// Parse `getent ahosts` output: one `IP STREAM|DGRAM|RAW name`
/// line per answer (duplicates across socket types are deduped
/// later by `sni_choose_public_ip`).
fn parse_getent_ahosts(out: &[u8]) -> Vec<IpAddr> {
    String::from_utf8_lossy(out)
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(|ip| ip.parse::<IpAddr>().ok())
        .collect()
}

pub fn sni_resolve_public_ip(domain: &str, is_public: &dyn Fn(IpAddr) -> bool) -> Option<IpAddr> {
    if !sni_probe_domain_shape(domain) {
        return None;
    }
    // b10-1: Bash wraps getent in `timeout 5`. Resolve in a
    // killable subprocess (run_probe_process kills on deadline)
    // instead of a detached thread: std DNS has no cancellation,
    // so a hanging resolver used to leak a blocked thread + fd
    // per timed-out candidate for the life of the process.
    let args: Vec<String> = vec!["getent".into(), "ahosts".into(), domain.into()];
    let answers = match run_probe_process(&args, b"", Duration::from_secs(5), &|_| false) {
        Ok((out, _)) => parse_getent_ahosts(&out),
        // getent missing (e.g. minimal musl images): fall back to
        // the thread resolver, but bounded -- at most 4 detached
        // resolver threads may be outstanding, past that refuse
        // rather than pile up blocked threads. A getent timeout
        // does NOT fall back (that would re-hang in-process).
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            use std::net::ToSocketAddrs;
            use std::sync::atomic::{AtomicUsize, Ordering};
            static DETACHED: AtomicUsize = AtomicUsize::new(0);
            if DETACHED.fetch_add(1, Ordering::SeqCst) >= 4 {
                DETACHED.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
            let (tx, rx) = std::sync::mpsc::channel::<Vec<IpAddr>>();
            let host = format!("{domain}:443");
            std::thread::spawn(move || {
                let answers: Vec<IpAddr> = host
                    .to_socket_addrs()
                    .map(|it| it.map(|a| a.ip()).collect())
                    .unwrap_or_default();
                DETACHED.fetch_sub(1, Ordering::SeqCst);
                let _ = tx.send(answers);
            });
            rx.recv_timeout(Duration::from_secs(5)).unwrap_or_default()
        }
        Err(_) => Vec::new(),
    };
    sni_choose_public_ip(&answers, is_public)
}

/// Bash feature probe: `--tlsv1.3` / `--http2` are only passed
/// when this curl build advertises them (`curl --help all`), so
/// an old curl degrades to a plain probe instead of failing
/// every candidate on an unknown option.
pub fn sni_curl_features() -> (bool, bool) {
    // N-59: `curl --version` is small and stable; `--help all`
    // grows unboundedly and could trip the probe output CAP,
    // silently disabling tls1.3/http2. Version output lists
    // feature tokens (TLSv1.3 via the SSL backend line is not
    // guaranteed, so fall back to --help all only when the
    // version text carries no TLSv1.3 marker).
    let args: Vec<String> = vec!["curl".into(), "--version".into()];
    let version = run_probe_process(&args, b"", Duration::from_secs(5), &|_| false)
        .ok()
        .map(|(out, _)| String::from_utf8_lossy(&out).into_owned());
    if let Some(text) = &version {
        if text.contains("TLSv1.3") || text.contains("tlsv1.3") {
            return curl_features_merge(Some(text), None);
        }
    }
    let args: Vec<String> = vec!["curl".into(), "--help".into(), "all".into()];
    let help = run_probe_process(&args, b"", Duration::from_secs(5), &|_| false)
        .ok()
        .map(|(out, _)| String::from_utf8_lossy(&out).into_owned());
    curl_features_merge(version.as_deref(), help.as_deref())
}

/// Merge `curl --version` and `curl --help all` evidence.
/// ds99: a positive already proven by --version (the http2
/// feature token is authoritative) must survive a failed or
/// marker-less --help fallback instead of silently downgrading.
fn curl_features_merge(version: Option<&str>, help: Option<&str>) -> (bool, bool) {
    let mut tls13 = false;
    let mut http2 = false;
    if let Some(text) = version {
        tls13 |= text.contains("TLSv1.3") || text.contains("tlsv1.3");
        http2 |= text
            .split_whitespace()
            .any(|t| t.eq_ignore_ascii_case("http2"));
    }
    if let Some(text) = help {
        tls13 |= text.contains("--tlsv1.3");
        http2 |= text.contains("--http2");
    }
    (tls13, http2)
}

/// Stage-1 real probe of one candidate (Bash `sni_probe_domain`):
/// resolve + all-public screen, then curl pinned to the chosen
/// IP. `pinned_ip` skips DNS (operator-supplied, still screened
/// public by the caller predicate). None = no usable evidence,
/// candidate skipped exactly like Bash's silent return.
pub fn sni_stage1_probe(
    domain: &str,
    timeout_s: u64,
    tls13: bool,
    http2: bool,
    pinned_ip: Option<IpAddr>,
    is_public: &dyn Fn(IpAddr) -> bool,
) -> Option<(IpAddr, SniMetrics)> {
    sni_stage1_probe_at(domain, 443, timeout_s, tls13, http2, pinned_ip, is_public)
}

/// `sni_stage1_probe` against an explicit port (see
/// `sni_curl_args_at`: production :443, tests ephemeral).
pub fn sni_stage1_probe_at(
    domain: &str,
    port: u16,
    timeout_s: u64,
    tls13: bool,
    http2: bool,
    pinned_ip: Option<IpAddr>,
    is_public: &dyn Fn(IpAddr) -> bool,
) -> Option<(IpAddr, SniMetrics)> {
    // ds99: the pinned-IP path must not bypass the domain shape
    // gate -- `domain` lands in the curl URL and --resolve, so
    // an unshaped name is a URL/host injection surface.
    if !sni_probe_domain_shape(domain) {
        return None;
    }
    let target = match pinned_ip {
        Some(ip) if is_public(ip) => ip,
        Some(_) => return None,
        None => sni_resolve_public_ip(domain, is_public)?,
    };
    let args = sni_curl_args_at(domain, target, port, timeout_s, tls13, http2);
    // curl's own --max-time is timeout+4; the process deadline
    // adds slack for startup so a hung curl cannot stall a batch.
    let (out, _) =
        run_probe_process(&args, b"", Duration::from_secs(timeout_s + 8), &|_| false).ok()?;
    let line = String::from_utf8_lossy(&out).into_owned();
    let metrics = parse_sni_metrics(line.trim(), target)?;
    Some((target, metrics))
}

/// Stage-2 openssl verdict (Bash `sni_openssl_check`).
/// `tls13`/`san` None = unknown (openssl unavailable): Bash
/// prints the literal `unknown`, which health.rs tiers as U
/// (unverified), never as a pass or a hard failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniStage2 {
    pub tls13: Option<bool>,
    pub alpn: String,
    pub san: Option<bool>,
}

impl SniStage2 {
    pub fn unknown() -> SniStage2 {
        SniStage2 {
            tls13: None,
            alpn: "unknown".into(),
            san: None,
        }
    }
    pub fn failed() -> SniStage2 {
        SniStage2 {
            tls13: Some(false),
            alpn: "none".into(),
            san: Some(false),
        }
    }
}

/// Bash `sni_san_matches_domain`: exact SAN match, or a wildcard
/// covering exactly one label. Names are compared as values,
/// never assembled into a regex from domain text.
///
/// ds99: the match runs on dNSName entries parsed from the
/// certificate DER (`cert::cert_name_facts`), never on openssl's
/// display text: a URI/otherName SAN containing ", DNS:evil.com"
/// renders in that text exactly like a real DNS entry, so text
/// splitting produced SAN false positives (verified against a
/// locally generated certificate).
pub fn sni_san_dns_matches_domain(domain: &str, san_dns: &[String]) -> bool {
    let domain = domain.to_ascii_lowercase();
    if !sni_probe_domain_shape(&domain) {
        return false;
    }
    for name in san_dns {
        let name = name.trim().to_ascii_lowercase();
        if name == domain {
            return true;
        }
        if let Some(suffix) = name.strip_prefix("*.") {
            // A wildcard suffix must contain a dot (*.com never
            // covers example.com) and covers exactly one label.
            if suffix.contains('.') {
                if let Some((_, parent)) = domain.split_once('.') {
                    if parent == suffix {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// SAN verdict straight from the leaf certificate PEM.
/// Unparseable certificate = no match (fail-closed).
pub fn sni_san_matches_pem(domain: &str, pem: &str) -> bool {
    match crate::cert::cert_name_facts(pem.as_bytes()) {
        Some(facts) => sni_san_dns_matches_domain(domain, &facts.san_dns),
        None => false,
    }
}

/// Parse `openssl s_client -showcerts` output: (tls13, alpn,
/// first certificate PEM). ALPN defaults to "none" (Bash).
pub fn parse_sni_openssl_output(out: &str) -> (bool, String, Option<String>) {
    let lower = out.to_ascii_lowercase();
    let tls13 = lower.contains("protocol  : tlsv1.3")
        || lower.contains("protocol: tlsv1.3")
        || lower.contains("protocol version: tlsv1.3")
        || lower.contains("new, tlsv1.3");
    let mut alpn = "none".to_string();
    for line in out.lines() {
        if let Some((_, v)) = line.split_once("ALPN protocol") {
            let v = v.trim().trim_start_matches(':').trim();
            if !v.is_empty() {
                alpn = v.to_ascii_lowercase();
            }
            break;
        }
    }
    let cert = (|| {
        let start = out.find("-----BEGIN CERTIFICATE-----")?;
        let tail = &out[start..];
        let end = tail.find("-----END CERTIFICATE-----")? + "-----END CERTIFICATE-----".len();
        Some(tail[..end].to_string())
    })();
    (tls13, alpn, cert)
}

/// Stage-2 real check: openssl s_client pinned to the stage-1
/// IP with SNI `domain`, ALPN h2/http1.1, TLS1.3 requested;
/// SAN read from the leaf certificate via `openssl x509`.
/// Missing openssl = unknown triple (Bash), any other failure
/// = failed triple, never a fabricated pass.
pub fn sni_openssl_check(domain: &str, target_ip: IpAddr, timeout_s: u64) -> SniStage2 {
    sni_openssl_check_at(domain, target_ip, 443, timeout_s)
}

/// `sni_openssl_check` against an explicit port (see
/// `sni_curl_args_at`: production :443, tests ephemeral).
pub fn sni_openssl_check_at(
    domain: &str,
    target_ip: IpAddr,
    port: u16,
    timeout_s: u64,
) -> SniStage2 {
    // ds99: same shape gate as stage 1 before `domain` becomes
    // the openssl SNI / SAN comparison name.
    if !sni_probe_domain_shape(domain) {
        return SniStage2::failed();
    }
    let connect = if target_ip.is_ipv6() {
        format!("[{target_ip}]:{port}")
    } else {
        format!("{target_ip}:{port}")
    };
    // F2/v207: verify chain + hostname in stage 2 itself; SAN
    // from an unverified cert let a cert swap between stages
    // (or SNI-fingerprinted issuance) still tier A.
    let mut args: Vec<String> = vec![
        "openssl".into(),
        "s_client".into(),
        "-connect".into(),
        connect,
        "-servername".into(),
        domain.into(),
        "-verify_hostname".into(),
        domain.into(),
        "-verify_return_error".into(),
        "-alpn".into(),
        "h2,http/1.1".into(),
        "-tls1_3".into(),
        "-showcerts".into(),
    ];
    // Honour a validated CA bundle override (same gate as
    // hardened_command env) so private-CA setups verify too.
    for k in ["SSL_CERT_FILE", "CURL_CA_BUNDLE"] {
        if let Ok(v) = std::env::var(k) {
            if crate::safe_open::valid_ca_bundle(&v) {
                args.push("-CAfile".into());
                args.push(v);
                break;
            }
        }
    }
    let out = match run_probe_process(&args, b"", Duration::from_secs(timeout_s.max(1)), &|_| {
        false
    }) {
        Ok((out, _)) => String::from_utf8_lossy(&out).replace('\0', ""),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return SniStage2::unknown(),
        Err(_) => return SniStage2::failed(),
    };
    if out.is_empty() {
        return SniStage2::failed();
    }
    let (tls13, alpn, cert) = parse_sni_openssl_output(&out);
    let verified = out.contains("Verify return code: 0");
    let san = match cert.filter(|_| verified) {
        Some(pem) => sni_san_matches_pem(domain, &pem),
        None => false,
    };
    SniStage2 {
        tls13: Some(tls13),
        alpn,
        san: Some(san),
    }
}

/// Parse an ipinfo.io JSON body into (asn, country, org);
/// missing fields read "unknown" (Bash `asn_lookup_ip`).
pub fn parse_ipinfo_json(body: &str) -> (String, String, String) {
    let clean = |s: &str| {
        s.chars()
            .map(|c| {
                if matches!(c, '\t' | '\n' | '\r') {
                    ' '
                } else {
                    c
                }
            })
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let org_raw = v.get("org").and_then(|x| x.as_str()).unwrap_or("");
    let org = {
        let c = clean(org_raw);
        if c.is_empty() {
            "unknown".to_string()
        } else {
            c
        }
    };
    let asn = org
        .split_whitespace()
        .next()
        .filter(|w| {
            w.len() > 2 && w.starts_with("AS") && w[2..].bytes().all(|b| b.is_ascii_digit())
        })
        .unwrap_or("unknown")
        .to_string();
    let country = {
        let c = clean(v.get("country").and_then(|x| x.as_str()).unwrap_or(""));
        if c.is_empty() {
            "unknown".to_string()
        } else {
            c
        }
    };
    (asn, country, org)
}

const SNI_TRACKING_LABELS: &[&str] = &[
    "doubleclick",
    "googlesyndication",
    "googleadservices",
    "facebook",
    "tiktok",
    "tracking",
    "track",
    "ads",
    "analytics",
    "telemetry",
];

fn sni_normalize_one(line: &str) -> Option<String> {
    let mut s = line.trim().to_ascii_lowercase();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    for scheme in ["https://", "http://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest.to_string();
        }
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some(host) = s.strip_suffix(":443") {
        s = host.to_string();
    }
    s.retain(|c| !c.is_whitespace());
    if !sni_probe_domain_shape(&s) {
        return None;
    }
    // Bash tracking filter: (^|\.)(label)\. anywhere in the host.
    let labels: Vec<&str> = s.split('.').collect();
    if labels[..labels.len() - 1]
        .iter()
        .any(|l| SNI_TRACKING_LABELS.contains(l))
    {
        return None;
    }
    Some(s)
}

/// Normalize the seed, filter tracking hosts, dedupe
/// (first-seen order), cap at `cap` (0 = no cap beyond the
/// caller's hard ceiling handling).
///
/// Deliberately NO synthetic subdomain-variant expansion (the
/// old Bash `write_sni_candidate_library` behaviour): expanding
/// strong apexes with api./www./docs./... prefixes without
/// checking existence is what froze the shipped library at
/// 746 usable of 4088 (2026-12-21 live sweep; 2,706 NXDOMAIN),
/// and re-expanding the verified 746-host seed at runtime
/// re-added 1,283 unverified names. New candidates enter only
/// through scripts/refresh-sni-library.py, which DoH-resolves
/// and certificate-verifies each name before it is embedded;
/// an operator seed file is probed exactly as written.
pub fn sni_candidate_library<'a>(seed: impl Iterator<Item = &'a str>, cap: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for host in seed.filter_map(sni_normalize_one) {
        if seen.insert(host.clone()) {
            out.push(host);
            if cap > 0 && out.len() >= cap {
                break;
            }
        }
    }
    out
}

// ---------- Traffic: TLS smoke ----------

/// Modern ClientHello (b10-3): TLS 1.3 + ECDHE suites (ECDSA and
/// RSA), supported_versions/signature_algorithms/supported_groups
/// and an x25519 key_share, so a healthy non-Reality TLS inbound
/// (ECDSA cert, RSA-kex/CBC disabled) answers with a handshake
/// record instead of a fatal alert the strict verdict rejects.
/// The old Bash hello advertised only 0x002f with no extensions.
/// Record/handshake lengths are embedded; keep them in sync when
/// editing (unit test re-derives them).
pub const TLS_CLIENT_HELLO: [u8; 185] = [
    0x16, 0x03, 0x01, 0x00, 0xb4, 0x01, 0x00, 0x00, 0xb0, 0x03, 0x03, 0x00, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
    0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x00, 0x00, 0x1e, 0x13, 0x01,
    0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8,
    0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35, 0x01, 0x00, 0x00, 0x69,
    0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x00, 0x0b,
    0x00, 0x02, 0x01, 0x00, 0x00, 0x0d, 0x00, 0x16, 0x00, 0x14, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01, 0x02, 0x03, 0x00, 0x2b,
    0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00,
    0x20, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
    0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e,
    0x3f, 0x00, 0x17, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00,
];

/// Record verdict, Bash verbatim: full header+payload present,
/// major 0x03, len 1..=16384, type 0x16 always, 0x15 only for
/// REALITY or payload exactly 02 46 (fatal protocol_version).
pub fn tls_record_ok(header: &[u8], payload: &[u8], reality: bool) -> bool {
    if header.len() != 5 || header[1] != 0x03 {
        return false;
    }
    let rlen = u16::from_be_bytes([header[3], header[4]]) as usize;
    if !(1..=16384).contains(&rlen) || payload.len() != rlen {
        return false;
    }
    match header[0] {
        0x16 => true,
        0x15 => reality || payload == [0x02, 0x46],
        _ => false,
    }
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "tls smoke"));
        }
        stream.set_read_timeout(Some(deadline - now))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls record truncated",
                ))
            }
            Ok(n) => filled += n,
            // b10-5: EINTR (SIGCHLD/SIGWINCH without SA_RESTART)
            // is not a probe failure; the deadline check at the
            // loop top still bounds the total wait.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// One TLS smoke probe (Bash timeout 5s for the whole exchange).
pub fn tls_smoke_probe(addr: SocketAddr, reality: bool, timeout: Duration) -> io::Result<()> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tls probe timeout is zero",
        ));
    }
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    // Whole exchange shares one deadline (B-C28).
    let remain = deadline.saturating_duration_since(Instant::now());
    if remain.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "tls probe deadline",
        ));
    }
    stream.set_write_timeout(Some(remain))?;
    stream.write_all(&TLS_CLIENT_HELLO)?;
    let mut header = [0u8; 5];
    read_exact_deadline(&mut stream, &mut header, deadline)?;
    if header[1] != 0x03 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls major"));
    }
    let rlen = u16::from_be_bytes([header[3], header[4]]) as usize;
    if !(1..=16384).contains(&rlen) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls len"));
    }
    let mut payload = vec![0u8; rlen];
    read_exact_deadline(&mut stream, &mut payload, deadline)?;
    if tls_record_ok(&header, &payload, reality) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tls record rejected",
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsTarget {
    pub host: IpAddr,
    pub port: u16,
    pub reality: bool,
}

fn dial_host(listen: Option<&str>, default_loopback: bool) -> Result<Option<IpAddr>, String> {
    // Ok(None) = unix/abstract listener, not a TCP target.
    match listen {
        None | Some("") if default_loopback => Ok(Some(IpAddr::from([127, 0, 0, 1]))),
        None => Ok(Some(IpAddr::from([127, 0, 0, 1]))), // xray default 0.0.0.0
        Some(s) if s.contains('/') || s.starts_with('@') => Ok(None),
        Some("0.0.0.0") => Ok(Some(IpAddr::from([127, 0, 0, 1]))),
        Some("::") => Ok(Some(IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]))),
        Some(s) => {
            let bare = s.trim_start_matches('[').trim_end_matches(']');
            bare.parse::<IpAddr>()
                .map(Some)
                .map_err(|_| format!("hostname listen {s} is not a dialable address"))
        }
    }
}

fn xray_ports(raw: Option<&Value>) -> Result<Vec<u16>, String> {
    let bad = || {
        format!(
            "non-scalar TLS port {}",
            raw.map(|v| v.to_string()).unwrap_or_else(|| "?".into())
        )
    };
    let ports: Vec<u16> = match raw {
        Some(Value::Number(n)) => vec![n
            .as_u64()
            .filter(|p| (1..=65535).contains(p))
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(bad)?],
        Some(Value::String(s)) => {
            let mut out = Vec::new();
            // Unique ports only (<=65535): overlapping ranges must
            // not multiply targets.
            let mut seen = vec![false; 65536];
            for part in s.split(',') {
                let part = part.trim();
                if let Some((lo, hi)) = part.split_once('-') {
                    let lo: u32 = lo.trim().parse().map_err(|_| bad())?;
                    let hi: u32 = hi.trim().parse().map_err(|_| bad())?;
                    if !(1..=65535).contains(&lo) || !(1..=65535).contains(&hi) || lo > hi {
                        return Err(bad());
                    }
                    // ds99: a range names every port in it (the
                    // health/diag enumerators expand ranges too);
                    // probing only `lo` silently skipped the rest.
                    // Cap the width like the diag enumerator
                    // (hi-lo>63): wider is diagnosed, never
                    // silently sampled and never expanded into
                    // thousands of sequential smoke probes.
                    if hi - lo > 63 {
                        return Err(bad());
                    }
                    for p in lo..=hi {
                        if !seen[p as usize] {
                            seen[p as usize] = true;
                            out.push(p as u16);
                        }
                    }
                } else {
                    let p: u32 = part.parse().map_err(|_| bad())?;
                    if !(1..=65535).contains(&p) {
                        return Err(bad());
                    }
                    if !seen[p as usize] {
                        seen[p as usize] = true;
                        out.push(p as u16);
                    }
                }
            }
            out
        }
        _ => return Err(bad()),
    };
    if ports.is_empty() || ports.contains(&0) {
        return Err(bad());
    }
    Ok(ports)
}

/// Enumerate TLS TCP targets (Bash core_expected_tls_tcp_targets).
/// Err = diagnosed selected-but-unusable target / bad shape;
/// Ok(empty) = legitimately nothing to probe. Other cores: empty.
pub fn expected_tls_targets(core: &str, cfg: &Value) -> Result<Vec<TlsTarget>, String> {
    if core != "xray" && core != "singbox" {
        return Ok(Vec::new());
    }
    if !cfg.is_object() {
        return Err("config is not one JSON object".into());
    }
    let inbounds = match cfg.get("inbounds") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("inbounds is not null-or-array".into()),
    };
    let mut out: Vec<TlsTarget> = Vec::new();
    // HashSet dedup: a full port range expands to up to 65535
    // targets, where Vec::contains dedup is O(n^2).
    let mut seen: std::collections::HashSet<TlsTarget> = std::collections::HashSet::new();
    let mut push = |t: TlsTarget| {
        if seen.insert(t.clone()) {
            out.push(t);
        }
    };
    if core == "xray" {
        let api_tag = cfg
            .get("api")
            .and_then(|a| a.get("tag"))
            .and_then(|t| t.as_str());
        for ib in inbounds {
            if api_tag.is_some() && ib.get("tag").and_then(|t| t.as_str()) == api_tag {
                continue;
            }
            let ss = ib.get("streamSettings");
            let security = ss.and_then(|s| s.get("security")).and_then(|v| v.as_str());
            if security != Some("tls") && security != Some("reality") {
                continue;
            }
            let net = ss
                .and_then(|s| s.get("method"))
                .and_then(|v| v.as_str())
                .filter(|m| !m.is_empty())
                .or_else(|| ss.and_then(|s| s.get("network")).and_then(|v| v.as_str()))
                .unwrap_or("tcp");
            let listen = ib.get("listen");
            if matches!(listen, Some(v) if !v.is_null() && !v.is_string()) {
                return Err("non-string listen on a TLS inbound".into());
            }
            let host = dial_host(listen.and_then(|v| v.as_str()), false)?;
            let Some(host) = host else { continue };
            match net {
                "tcp" | "raw" | "ws" | "websocket" | "grpc" | "http" | "h2" | "httpupgrade"
                | "xhttp" | "splithttp" => {}
                "kcp" | "mkcp" | "quic" => continue,
                other => return Err(format!("unclassified TLS transport {other}")),
            }
            for port in xray_ports(ib.get("port"))? {
                push(TlsTarget {
                    host,
                    port,
                    reality: security == Some("reality"),
                });
            }
        }
    } else {
        for ib in inbounds {
            let tls = ib.get("tls");
            if tls.and_then(|t| t.get("enabled")).and_then(|v| v.as_bool()) != Some(true) {
                continue;
            }
            let ty = ib.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if matches!(ty, "tuic" | "hysteria2" | "hysteria") {
                continue;
            }
            if ib.get("network").and_then(|v| v.as_str()) == Some("udp") {
                continue;
            }
            let listen = ib.get("listen");
            if matches!(listen, Some(v) if !v.is_null() && !v.is_string()) {
                return Err("non-string listen on a TLS inbound".into());
            }
            let host = dial_host(listen.and_then(|v| v.as_str()), true)?;
            let Some(host) = host else { continue };
            let port = ib
                .get("listen_port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .ok_or_else(|| {
                    format!(
                        "non-scalar TLS port {}",
                        ib.get("listen_port")
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".into())
                    )
                })?;
            push(TlsTarget {
                host,
                port,
                reality: tls
                    .and_then(|t| t.get("reality"))
                    .and_then(|r| r.get("enabled"))
                    .and_then(|v| v.as_bool())
                    == Some(true),
            });
        }
    }
    Ok(out)
}

/// Probe every enumerated target; first failure fails the gate
/// (Bash core_tls_smoke_probe). Empty target list passes.
pub fn tls_smoke_all(core: &str, cfg: &Value, timeout: Duration) -> io::Result<Vec<TlsTarget>> {
    let targets = expected_tls_targets(core, cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    for t in &targets {
        tls_smoke_probe(SocketAddr::new(t.host, t.port), t.reality, timeout).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "{core} TLS smoke {}:{} reality={}: {e}",
                    t.host, t.port, t.reality
                ),
            )
        })?;
    }
    Ok(targets)
}

// ---------- Reality end-to-end verification (Bash FAIL-1) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealityClass {
    Verified,
    HandshakeFailed,
    Network,
    ProbeUnavailable,
}

/// Bash reality_probe_classify: an HTTP response through the proxy
/// proves the handshake; the core's verification-failure log lines
/// prove the dest unverifiable; anything else is network.
pub fn reality_probe_classify(log: &str, http_code: &str) -> RealityClass {
    let code = http_code.trim();
    // 407/408 are local proxy answers, 5xx may be the proxy
    // itself failing: only an origin-shaped 1xx-4xx proves the
    // handshake carried traffic (B-C28).
    if let Ok(n) = code.parse::<u32>() {
        if (100..=499).contains(&n) && n != 407 && n != 408 {
            return RealityClass::Verified;
        }
    }
    let l = log.to_ascii_lowercase();
    if l.contains("reality verification failed")
        || l.contains("received real certificate")
        || l.contains("invalid sni")
        || (l.contains("reality")
            && (l.contains("handshake failed")
                || l.contains("verification failed")
                || l.contains("handshake invalid")
                || l.contains("verification invalid")))
    {
        return RealityClass::HandshakeFailed;
    }
    RealityClass::Network
}

/// Temporary probe client config (Bash reality_e2e_probe jq shapes):
/// loopback SOCKS/mixed inbound -> Reality outbound to 127.0.0.1:port.
///
/// Authenticated probe client (b10-2): the returned credentials
/// must be presented by the probing curl (`--proxy-user u:p`
/// alongside `--socks5-hostname 127.0.0.1:port`), so a local
/// low-privilege user who spots the loopback listener in
/// /proc/net/tcp cannot ride it as an open proxy through the
/// node's Reality outbound during the probe window. Credentials
/// are hex-only (no URL escaping needed) and fresh per call.
/// `xhttp_path` is required for xhttp transport (b10-4: read it
/// from the inbound's streamSettings.xhttpSettings.path; a
/// missing path is an error, never a guessed default).
pub struct RealityProbeClient {
    pub config: String,
    pub socks_user: String,
    pub socks_pass: String,
}

#[allow(clippy::too_many_arguments)]
pub fn reality_probe_client_config_auth(
    core: &str,
    transport: &str,
    xhttp_path: Option<&str>,
    inbound_port: u16,
    socks_port: u16,
    sni: &str,
    public_key: &str,
    short_id: &str,
    uuid: &str,
) -> io::Result<RealityProbeClient> {
    let mut rand = [0u8; 20];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut rand)?;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let socks_user = format!("probe-{}", hex(&rand[..4]));
    let socks_pass = hex(&rand[4..]);
    let config = reality_probe_client_config_inner(
        core,
        transport,
        xhttp_path,
        (&socks_user, &socks_pass),
        inbound_port,
        socks_port,
        sni,
        public_key,
        short_id,
        uuid,
    )?;
    Ok(RealityProbeClient {
        config,
        socks_user,
        socks_pass,
    })
}

#[allow(clippy::too_many_arguments)]
fn reality_probe_client_config_inner(
    core: &str,
    transport: &str,
    xhttp_path: Option<&str>,
    auth: (&str, &str),
    inbound_port: u16,
    socks_port: u16,
    sni: &str,
    public_key: &str,
    short_id: &str,
    uuid: &str,
) -> io::Result<String> {
    let cfg = match core {
        "xray" => {
            // b10-4 fail-closed, mirroring the sing-box branch:
            // ws/grpc/http/... need transport settings this probe
            // does not shape; generating a bare `network` client
            // would silently mis-probe and misjudge the inbound.
            if !matches!(transport, "tcp" | "raw" | "xhttp") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("reality probe: xray transport {transport} not probeable"),
                ));
            }
            // Flat VLESS outbound settings (v228): the legacy
            // settings.vnext[] shape was REMOVED in xray
            // 26.12.22; the flat address/port/id shape loads on
            // both 26.11.9 and 26.12.22 (measured run -test).
            let mut user = serde_json::json!({
                "address": "127.0.0.1", "port": inbound_port,
                "id": uuid, "encryption": "none"});
            // M18: raw is the new Xray name for tcp; Vision
            // inbounds expect the flow under either spelling.
            if matches!(transport, "tcp" | "raw") {
                user["flow"] = serde_json::json!("xtls-rprx-vision");
            }
            let mut ss = serde_json::json!({
                "network": transport, "security": "reality",
                "realitySettings": {"serverName": sni, "fingerprint": "chrome",
                    "publicKey": public_key, "shortId": short_id, "spiderX": "/"}
            });
            if transport == "xhttp" {
                let path = xhttp_path.filter(|p| p.starts_with('/')).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "reality probe: xhttp path missing/invalid",
                    )
                })?;
                ss["xhttpSettings"] = serde_json::json!({"mode": "auto", "path": path});
            }
            let settings = serde_json::json!({
                "auth": "password",
                "accounts": [{"user": auth.0, "pass": auth.1}],
                "udp": false
            });
            serde_json::json!({
                "log": {"loglevel": "warning"},
                "inbounds": [{"tag": "probe-in", "listen": "127.0.0.1", "port": socks_port,
                    "protocol": "socks", "settings": settings}],
                "outbounds": [{"tag": "probe-out", "protocol": "vless",
                    "settings": user,
                    "streamSettings": ss}]
            })
        }
        // sing-box Reality probe can only shape plain TCP (Vision
        // flow, no transport block; ws/grpc/... would need the
        // server transport path/settings this probe does not
        // know). Refuse explicitly: caller maps Err to
        // ProbeUnavailable (unverified), never a false handshake
        // failure from probing TCP+Vision at a non-TCP inbound.
        "sing-box" if transport != "tcp" && transport != "raw" => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("reality probe: sing-box transport {transport} not probeable"),
            ))
        }
        "sing-box" => {
            let inbound = serde_json::json!({
                "tag": "probe-in", "type": "mixed", "listen": "127.0.0.1",
                "listen_port": socks_port,
                "users": [{"username": auth.0, "password": auth.1}]
            });
            serde_json::json!({
                "log": {"level": "warn", "timestamp": true},
                "inbounds": [inbound],
                "outbounds": [{"tag": "probe-out", "type": "vless", "server": "127.0.0.1",
                    "server_port": inbound_port, "uuid": uuid, "flow": "xtls-rprx-vision",
                    "tls": {"enabled": true, "server_name": sni,
                        "utls": {"enabled": true, "fingerprint": "chrome"},
                        "reality": {"enabled": true, "public_key": public_key,
                            "short_id": short_id}}}]
            })
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("reality probe: unknown core {other}"),
            ))
        }
    };
    serde_json::to_string(&cfg).map_err(io::Error::other)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealityVerifyOutcome {
    Verified {
        sni: String,
        tried: Vec<String>,
    },
    HandshakeFailed {
        sni: String,
        tried: Vec<String>,
        explicit: bool,
    },
    Unverified {
        sni: String,
        class: RealityClass,
    },
}

/// Verify loop (Bash reality_verify_deploy): at most 3 candidates;
/// handshake failure on an auto SNI swaps in the next candidate via
/// `apply` (rewrite+restart) and re-verifies; an explicit SNI is
/// never swapped; network/probe failures are unverified, never
/// blamed on the SNI and never swapped.
pub fn reality_verify_loop(
    initial_sni: &str,
    explicit: bool,
    mut probe: impl FnMut(&str) -> RealityClass,
    mut next_candidate: impl FnMut(&[String]) -> Option<String>,
    mut apply: impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<(RealityVerifyOutcome, Vec<String>)> {
    let mut notes = Vec::new();
    let mut tried: Vec<String> = Vec::new();
    let mut sni = initial_sni.to_string();
    loop {
        tried.push(sni.clone());
        match probe(&sni) {
            RealityClass::Verified => {
                notes.push(format!(
                    "reality e2e verified (SNI {sni}, real handshake succeeded)"
                ));
                return Ok((RealityVerifyOutcome::Verified { sni, tried }, notes));
            }
            class @ (RealityClass::Network | RealityClass::ProbeUnavailable) => {
                notes.push(format!(
                    "reality UNVERIFIED: SNI {sni} could not be judged (not auto-replaced); deployment is not a full success"
                ));
                return Ok((RealityVerifyOutcome::Unverified { sni, class }, notes));
            }
            RealityClass::HandshakeFailed => {
                if explicit {
                    notes.push(format!(
                        "reality NOT ready: specified SNI {sni} failed handshake verification; not auto-replaced"
                    ));
                    return Ok((
                        RealityVerifyOutcome::HandshakeFailed {
                            sni,
                            tried,
                            explicit: true,
                        },
                        notes,
                    ));
                }
                if tried.len() >= 3 {
                    notes.push(format!(
                        "reality NOT ready: every tried candidate failed handshake verification (last SNI {sni})"
                    ));
                    return Ok((
                        RealityVerifyOutcome::HandshakeFailed {
                            sni,
                            tried,
                            explicit: false,
                        },
                        notes,
                    ));
                }
                let Some(candidate) = next_candidate(&tried).filter(|c| !tried.contains(c)) else {
                    notes.push(format!(
                        "reality NOT ready: SNI {sni} failed and no further qualified candidate is available"
                    ));
                    return Ok((
                        RealityVerifyOutcome::HandshakeFailed {
                            sni,
                            tried,
                            explicit: false,
                        },
                        notes,
                    ));
                };
                notes.push(format!(
                    "reality verification failed for SNI {sni}; automatically retrying with candidate {candidate}"
                ));
                apply(&sni, &candidate)?;
                sni = candidate;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn dns_packet_and_validation() {
        let pkt = dns_query_packet("example.com", 0x1234).unwrap();
        assert_eq!(&pkt[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert!(pkt.ends_with(&[0, 0, 1, 0, 1]));
        assert!(dns_query_packet("bad..name", 1).is_err());
        // Header + question (example.com A IN) + answer RR
        // (pointer to question, A IN, ttl, 1.2.3.4).
        let mut resp = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        resp.extend_from_slice(&pkt[12..]);
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert!(dns_response_ok(&resp, 0x1234));
        resp[7] = 0; // an=0
        assert!(!dns_response_ok(&resp, 0x1234));
        assert!(!dns_response_ok(&resp[..11], 0x1234));
    }

    #[test]
    fn dns_probe_loopback() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).unwrap();
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[6] = 0;
            resp[7] = 1;
            resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
            server.send_to(&resp, from).unwrap();
        });
        // This sandbox blocks UDP send entirely (EPERM even on
        // loopback, verified with a Python socket too); there the
        // packet/validation units above are the evidence and the
        // live exchange is exercised wherever UDP is permitted.
        match dns_probe_once(
            addr.ip(),
            addr.port(),
            "example.com",
            Duration::from_secs(2),
        ) {
            Ok(d) => assert!(d < Duration::from_secs(2)),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("dns loopback probe: {e}"),
        }
        // Silent server -> timeout error, not a pass.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let a2 = silent.local_addr().unwrap();
        assert!(dns_probe_once(
            a2.ip(),
            a2.port(),
            "example.com",
            Duration::from_millis(150)
        )
        .is_err());
    }

    #[test]
    fn sni_multi_answer_screening() {
        // Predicate stands in for health::valid_public_ip.
        let public = |ip: IpAddr| !ip.is_loopback() && !ip.is_unspecified();
        let a: IpAddr = "93.184.216.34".parse().unwrap();
        let b: IpAddr = "93.184.216.35".parse().unwrap();
        let priv_ip: IpAddr = "127.0.0.1".parse().unwrap();
        // All public: first answer chosen, duplicates ignored.
        assert_eq!(sni_choose_public_ip(&[a, b, a], &public), Some(a));
        assert_eq!(sni_choose_public_ip(&[b, a], &public), Some(b));
        // ANY non-public answer refuses the whole domain, wherever
        // it sits in the answer set (Bash sni_resolve_public_ip).
        assert_eq!(sni_choose_public_ip(&[a, priv_ip], &public), None);
        assert_eq!(sni_choose_public_ip(&[priv_ip, a], &public), None);
        assert_eq!(sni_choose_public_ip(&[], &public), None);
    }

    /// Local TLS server fixture for the DoT/DoH probes: openssl
    /// self-signed cert for dot.test + a python3 ssl server that
    /// answers one DNS query per connection (framed for DoT, HTTP
    /// for DoH) and then holds the connection open, like a real
    /// DoT server. Returns (port, ca_path, dir) or None when
    /// openssl/python3 are unavailable on this box.
    /// Kills+reaps the fixture child on drop: a detached
    /// sleep-then-kill thread dies with the test process and
    /// leaves the Python listener behind.
    struct FixtureChild(std::process::Child);
    impl Drop for FixtureChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// b11-3: the fixture dir (holds key.pem) is removed on every
    /// exit path, not leaked into shared /tmp. Declared before
    /// the child guard so the child is killed/reaped first.
    struct FixtureDir(std::path::PathBuf);
    impl Drop for FixtureDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tls_dns_fixture(mode: &str) -> Option<(u16, String, FixtureDir, FixtureChild)> {
        use std::process::Stdio;
        use std::sync::atomic::{AtomicU32, Ordering};
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "abox-probe-{mode}-{}-{}-{:x}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        // Exclusive 0700 create: never remove/reuse a pre-planted
        // path, and key.pem is not world-readable via the dir.
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir).ok()?;
        }
        let dir_guard = FixtureDir(dir.clone());
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let ok = crate::safe_open::hardened_command("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .args([
                "-days",
                "2",
                "-nodes",
                "-subj",
                "/CN=dot.test",
                "-addext",
                "subjectAltName=DNS:dot.test",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return None;
        }
        let script = r#"
import socket, ssl, struct, sys, threading, time
mode, cert, key, portfile = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(('127.0.0.1', 0)); ls.listen(8)
open(portfile, 'w').write(str(ls.getsockname()[1]))
def resp(q):
    r = bytearray(q); r[2] = 0x81; r[3] = 0x80; r[6] = 0; r[7] = 1
    return bytes(r) + b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22'
def handle(c):
    try:
        conn = ctx.wrap_socket(c, server_side=True)
        if mode == 'dot':
            hdr = b''
            while len(hdr) < 2:
                chunk = conn.recv(2 - len(hdr))
                if not chunk: return
                hdr += chunk
            (n,) = struct.unpack('!H', hdr); q = b''
            while len(q) < n:
                chunk = conn.recv(n - len(q))
                if not chunk: return
                q += chunk
            body = resp(q)
            conn.sendall(struct.pack('!H', len(body)) + body)
        else:
            buf = b''
            while b'\r\n\r\n' not in buf:
                chunk = conn.recv(65536)
                if not chunk: return
                buf += chunk
            head, _, body = buf.partition(b'\r\n\r\n')
            clen = 0
            for line in head.split(b'\r\n'):
                if line.lower().startswith(b'content-length:'):
                    clen = int(line.split(b':', 1)[1])
            while len(body) < clen:
                chunk = conn.recv(65536)
                if not chunk: return
                body += chunk
            out = resp(body[:clen])
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % len(out) + out)
        time.sleep(5)  # hold open like a real DoT server
        conn.close()
    except Exception:
        pass
while True:
    c, _ = ls.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"#;
        let portfile = dir.join("port");
        let mut child = crate::safe_open::hardened_command("python3")
            .args(["-c", script, mode])
            .arg(&cert)
            .arg(&key)
            .arg(&portfile)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        // The port file is written after bind+listen, so its
        // presence means the server accepts. Wait generously
        // (loaded CI), but bail at once if python died instead
        // of polling a port that will never appear.
        let mut port = None;
        for _ in 0..300 {
            if let Ok(t) =
                crate::safe_open::read_capped_string(&portfile, crate::safe_open::CAP_CONFIG_BYTES)
            {
                if let Ok(p) = t.trim().parse::<u16>() {
                    port = Some(p);
                    break;
                }
            }
            if matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.wait();
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // Guard owns the child from here: timeout/early-return
        // paths above also drop through it once constructed, and
        // the caller binding keeps it alive for the test body.
        let child = FixtureChild(child);
        let port = port?;
        Some((port, cert.to_string_lossy().into_owned(), dir_guard, child))
    }

    /// Positive loopback probes get bounded retries: a transient
    /// scheduling/TLS hiccup on a loaded box must not flake the
    /// suite, while a genuinely broken probe still fails after
    /// 3 attempts. Negative (must-refuse) probes stay single-shot.
    fn probe_retry(what: &str, mut f: impl FnMut() -> io::Result<Duration>) -> Duration {
        let mut last = None;
        for attempt in 0..3 {
            match f() {
                Ok(d) => return d,
                Err(e) => {
                    last = Some(e);
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        }
        panic!(
            "{what} loopback probe failed 3 attempts: {:?}",
            last.unwrap()
        )
    }

    #[test]
    fn dot_doh_probe_loopback_tls() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        // DoT: verified response passes and returns promptly even
        // though the server holds the connection open (5s).
        if let Some((port, ca, _dir, _child)) = tls_dns_fixture("dot") {
            let d = probe_retry("DoT", || {
                dns_dot_probe_at(
                    ip,
                    port,
                    "dot.test",
                    "example.com",
                    Duration::from_secs(8),
                    Some(&ca),
                )
            });
            assert!(
                d < Duration::from_secs(4),
                "DoT probe waited for EOF: {d:?}"
            );
            // Wrong verification hostname: handshake refused.
            assert!(dns_dot_probe_at(
                ip,
                port,
                "wrong.test",
                "example.com",
                Duration::from_secs(8),
                Some(&ca),
            )
            .is_err());
            // Untrusted (self-signed, system store): refused.
            assert!(dns_dot_probe_at(
                ip,
                port,
                "dot.test",
                "example.com",
                Duration::from_secs(8),
                None,
            )
            .is_err());
        }
        // DoH: same fixture over HTTPS POST.
        if let Some((port, ca, _dir, _child)) = tls_dns_fixture("doh") {
            let d = probe_retry("DoH", || {
                dns_doh_probe_at(
                    ip,
                    port,
                    "dot.test",
                    "example.com",
                    Duration::from_secs(8),
                    Some(&ca),
                )
            });
            assert!(d < Duration::from_secs(4), "DoH probe slow: {d:?}");
            assert!(dns_doh_probe_at(
                ip,
                port,
                "dot.test",
                "example.com",
                Duration::from_secs(8),
                None,
            )
            .is_err());
        }
        // Bad hostname shape never reaches the network.
        assert!(dns_dot_probe_once(ip, "BAD HOST", "example.com", Duration::from_secs(1)).is_err());
        assert!(dns_doh_probe_once(
            ip,
            "-bad.example.com",
            "example.com",
            Duration::from_secs(1)
        )
        .is_err());
        // Argv shape: verification flags always present.
        let args = dot_openssl_args(ip, 853, "dns.google", None);
        assert!(args.contains(&"-verify_return_error".to_string()));
        assert!(args.contains(&"-verify_hostname".to_string()));
        let args = doh_curl_args(ip, 443, "dns.google", Duration::from_secs(12), None);
        assert!(args.contains(&"dns.google:443:127.0.0.1".to_string()));
        assert!(args.contains(&"--max-filesize".to_string()));
        assert!(!args.iter().any(|a| a == "-k" || a == "--insecure"));
    }

    #[test]
    fn ssh_ports_and_banner() {
        let ss = "LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n\
                  LISTEN 0 128 [::]:2222 [::]:* users:((\"sshd\",pid=1,fd=4))\n\
                  LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\"xray\",pid=2,fd=3))";
        assert_eq!(ssh_ports_discover(ss, "port 22\n"), vec![2222]);
        assert_eq!(
            ssh_ports_discover("", "port 2200\nport 22\n"),
            vec![22, 2200]
        );
        assert_eq!(ssh_ports_discover("", ""), vec![22]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap();
        });
        assert_eq!(
            ssh_banner_probe(addr, Duration::from_secs(2)).unwrap(),
            "SSH-2.0-OpenSSH_9.6"
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
        });
        assert!(ssh_banner_probe(addr, Duration::from_secs(2)).is_err());
    }

    #[test]
    fn sni_metrics_strict() {
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        let line = "200\t0.010\t0.030\t0.040\t0.050\t2\t93.184.216.34";
        let m = parse_sni_metrics(line, ip).unwrap();
        assert_eq!(m.http_code, 200);
        // remote_ip mismatch / malformed decimal / zero appconnect
        assert!(parse_sni_metrics("200\t0.01\t0.03\t0.04\t0.05\t2\t1.2.3.4", ip).is_none());
        assert!(
            parse_sni_metrics("200\t0.01\t0.030.1\t0.04\t0.05\t2\t93.184.216.34", ip).is_none()
        );
        assert!(parse_sni_metrics("200\t0.01\t0\t0.04\t0.05\t2\t93.184.216.34", ip).is_none());
        let args = sni_curl_args("example.com", ip, 6, true, true);
        assert!(args.contains(&"example.com:443:93.184.216.34".to_string()));
        assert!(args.contains(&"--tlsv1.3".to_string()));
        assert!(sni_probe_domain_shape("www.example.com"));
        assert!(!sni_probe_domain_shape("-bad.example.com"));
        assert!(!sni_probe_domain_shape("EXAMPLE.com"));
    }

    #[test]
    fn sni_stage2_parse_and_san() {
        let out = "CONNECTED\n---\nCertificate chain\n 0 s:CN = www.example.com\n\
                   -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n\
                   ---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n\
                   ALPN protocol: h2\n";
        let (tls13, alpn, cert) = parse_sni_openssl_output(out);
        assert!(tls13);
        assert_eq!(alpn, "h2");
        assert!(cert.unwrap().contains("MIIB"));
        let (tls13, alpn, cert) = parse_sni_openssl_output("Protocol  : TLSv1.2\n");
        assert!(!tls13);
        assert_eq!(alpn, "none");
        assert!(cert.is_none());
        // ds99: SAN entries come from DER dNSNames, not text.
        let san: Vec<String> = ["example.com", "*.example.net", "other.org"]
            .iter()
            .map(|x| x.to_string())
            .collect();
        assert!(sni_san_dns_matches_domain("example.com", &san));
        assert!(sni_san_dns_matches_domain("www.example.net", &san));
        // Wildcard covers exactly one label, never the apex or two.
        assert!(!sni_san_dns_matches_domain("example.net", &san));
        assert!(!sni_san_dns_matches_domain("a.b.example.net", &san));
        assert!(!sni_san_dns_matches_domain("evil-example.com", &san));
        assert_eq!(
            parse_ipinfo_json(r#"{"org":"AS13335 Cloudflare, Inc.","country":"US"}"#),
            (
                "AS13335".into(),
                "US".into(),
                "AS13335 Cloudflare, Inc.".into()
            )
        );
        assert_eq!(
            parse_ipinfo_json("{}"),
            ("unknown".into(), "unknown".into(), "unknown".into())
        );
    }

    #[test]
    fn sni_candidate_library_no_synthetic_variants() {
        let seed = [
            "# comment",
            "https://WWW.Apache.ORG:443/path",
            "www.apache.org",
            "ads.example.com",
            "example.com",
            "not a domain",
            "foo.tracking.example.net",
        ];
        let lib = sni_candidate_library(seed.iter().copied(), 0);
        assert_eq!(lib[0], "www.apache.org");
        assert!(lib.contains(&"example.com".to_string()));
        assert!(!lib
            .iter()
            .any(|h| h.starts_with("ads.") || h.contains(".tracking.")));
        // No synthetic variants: the 2026-12-21 live sweep kept
        // only 746/4088 of the variant-expanded library (2,706
        // NXDOMAIN), and re-expanding the verified seed at
        // runtime re-added 1,283 unverified names. Candidates
        // are exactly the normalized seed, deduped.
        assert_eq!(lib, ["www.apache.org", "example.com"]);
        let capped = sni_candidate_library(seed.iter().copied(), 1);
        assert_eq!(capped, ["www.apache.org"]);
    }

    #[test]
    fn tls_record_rules() {
        assert!(tls_record_ok(&[0x16, 0x03, 0x03, 0, 2], &[1, 2], false));
        assert!(!tls_record_ok(&[0x15, 0x03, 0x03, 0, 2], &[2, 0x28], false));
        assert!(tls_record_ok(&[0x15, 0x03, 0x03, 0, 2], &[2, 0x28], true));
        assert!(tls_record_ok(
            &[0x15, 0x03, 0x03, 0, 2],
            &[0x02, 0x46],
            false
        ));
        assert!(!tls_record_ok(&[0x17, 0x03, 0x03, 0, 2], &[1, 2], true));
        assert!(!tls_record_ok(&[0x16, 0x03, 0x03, 0, 3], &[1, 2], false)); // truncated
        assert!(!tls_record_ok(&[0x16, 0x02, 0x03, 0, 2], &[1, 2], false));
    }

    #[test]
    fn tls_smoke_loopback_and_plain_reject() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hello = [0u8; TLS_CLIENT_HELLO.len()];
            s.read_exact(&mut hello).unwrap();
            assert_eq!(hello, TLS_CLIENT_HELLO);
            s.write_all(&[0x16, 0x03, 0x03, 0, 2, 0x02, 0x00]).unwrap();
        });
        tls_smoke_probe(addr, false, Duration::from_secs(2)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hello = [0u8; TLS_CLIENT_HELLO.len()];
            let _ = s.read_exact(&mut hello);
            s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").unwrap();
        });
        assert!(tls_smoke_probe(addr, false, Duration::from_secs(2)).is_err());
    }

    #[test]
    fn enumerate_targets_parity() {
        let xray = json!({"api":{"tag":"api"},"inbounds":[
            {"tag":"api","port":10085,"streamSettings":{"security":"tls","network":"tcp"}},
            {"tag":"vless","listen":"0.0.0.0","port":"443,8443-8445","streamSettings":{"security":"reality","network":"tcp"}},
            {"tag":"k","port":9443,"streamSettings":{"security":"tls","network":"kcp"}},
            {"tag":"unix","listen":"/run/x.sock","port":443,"streamSettings":{"security":"tls","network":"tcp"}},
            {"tag":"none","port":80,"streamSettings":{"security":"none","network":"tcp"}}
        ]});
        let t = expected_tls_targets("xray", &xray).unwrap();
        // ds99: range 8443-8445 expands to every named port.
        assert_eq!(t.len(), 4);
        assert_eq!(t[0].host, IpAddr::from([127, 0, 0, 1]));
        assert!(t[0].reality && t[0].port == 443 && t[1].port == 8443);
        assert_eq!(t[3].port, 8445);
        // Port ranges expand fully: 443,8443-8445 is four targets.
        assert_eq!(
            t.iter().map(|t| t.port).collect::<Vec<_>>(),
            vec![443, 8443, 8444, 8445]
        );
        assert_eq!(t[0].host, IpAddr::from([127, 0, 0, 1]));
        assert!(t.iter().all(|t| t.reality));
        // Overlapping ranges dedup to unique ports.
        let overlap = json!({"inbounds":[
            {"port":"8443-8445,8444,8443","streamSettings":{"security":"tls","network":"tcp"}}
        ]});
        let t = expected_tls_targets("xray", &overlap).unwrap();
        assert_eq!(
            t.iter().map(|t| t.port).collect::<Vec<_>>(),
            vec![8443, 8444, 8445]
        );
        // JSON null listen = unset (Xray default), not bad shape;
        // and a user tag "__no_api__" is not the API inbound when
        // the config has no api.tag.
        let null_listen = json!({"inbounds":[
            {"tag":"__no_api__","listen":null,"port":443,"streamSettings":{"security":"tls","network":"tcp"}}
        ]});
        let t = expected_tls_targets("xray", &null_listen).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].port, 443);
        // hostname listen / unclassified transport are diagnosed
        let bad = json!({"inbounds":[{"listen":"example.com","port":443,"streamSettings":{"security":"tls","network":"tcp"}}]});
        assert!(expected_tls_targets("xray", &bad).is_err());
        let bad2 = json!({"inbounds":[{"port":443,"streamSettings":{"security":"tls","network":"quic2"}}]});
        assert!(expected_tls_targets("xray", &bad2).is_err());

        let sb = json!({"inbounds":[
            {"type":"vless","listen":"::","listen_port":443,"tls":{"enabled":true,"reality":{"enabled":true}}},
            {"type":"tuic","listen_port":8443,"tls":{"enabled":true}},
            {"type":"trojan","listen_port":9443,"network":"udp","tls":{"enabled":true}},
            {"type":"shadowsocks","listen_port":10443}
        ]});
        let t = expected_tls_targets("singbox", &sb).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].host, IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(expected_tls_targets("hysteria", &json!({"listen":":443"}))
            .unwrap()
            .is_empty());
        assert!(expected_tls_targets("xray", &json!([])).is_err());
    }

    #[test]
    fn reality_classify_and_loop() {
        assert_eq!(reality_probe_classify("", "204"), RealityClass::Verified);
        assert_eq!(
            reality_probe_classify("REALITY verification failed", "000"),
            RealityClass::HandshakeFailed
        );
        assert_eq!(
            reality_probe_classify("dial timeout", "000"),
            RealityClass::Network
        );
        let cfg = reality_probe_client_config_auth(
            "xray",
            "tcp",
            None,
            443,
            1080,
            "www.example.com",
            "PK",
            "abcd",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap()
        .config;
        assert!(cfg.contains("xtls-rprx-vision") && cfg.contains("www.example.com"));
        // v228: flat VLESS settings, no removed vnext shape.
        assert!(!cfg.contains("vnext"), "{cfg}");
        assert!(cfg.contains("\"address\":\"127.0.0.1\""), "{cfg}");
        // M18: xray raw (= tcp) also carries the Vision flow.
        let cfg = reality_probe_client_config_auth(
            "xray",
            "raw",
            None,
            443,
            1080,
            "www.example.com",
            "PK",
            "abcd",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap()
        .config;
        assert!(cfg.contains("xtls-rprx-vision"), "{cfg}");
        // sing-box: tcp keeps Vision flow; a non-TCP transport the
        // probe cannot shape is an explicit error, never a silent
        // TCP+Vision config probing the wrong protocol.
        let cfg = reality_probe_client_config_auth(
            "sing-box",
            "tcp",
            None,
            443,
            1080,
            "www.example.com",
            "PK",
            "abcd",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap()
        .config;
        assert!(cfg.contains("xtls-rprx-vision"));
        for tr in ["ws", "grpc", "httpupgrade", "xhttp"] {
            assert!(
                reality_probe_client_config_auth(
                    "sing-box",
                    tr,
                    None,
                    443,
                    1080,
                    "www.example.com",
                    "PK",
                    "abcd",
                    "11111111-1111-4111-8111-111111111111",
                )
                .is_err(),
                "sing-box transport {tr} must be refused, not probed as tcp"
            );
        }
        // Auto: fail -> swap -> verified.
        let mut applied: Vec<(String, String)> = Vec::new();
        let (outcome, _) = reality_verify_loop(
            "old.example.com",
            false,
            |s| {
                if s == "old.example.com" {
                    RealityClass::HandshakeFailed
                } else {
                    RealityClass::Verified
                }
            },
            |_| Some("new.example.com".into()),
            |old, new| {
                applied.push((old.into(), new.into()));
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(outcome, RealityVerifyOutcome::Verified { .. }));
        assert_eq!(applied.len(), 1);
        // Explicit: never swaps.
        let (outcome, _) = reality_verify_loop(
            "old.example.com",
            true,
            |_| RealityClass::HandshakeFailed,
            |_| Some("new.example.com".into()),
            |_, _| panic!("explicit SNI must not swap"),
        )
        .unwrap();
        assert!(matches!(
            outcome,
            RealityVerifyOutcome::HandshakeFailed { explicit: true, .. }
        ));
        // Network: unverified, no swap.
        let (outcome, _) = reality_verify_loop(
            "old.example.com",
            false,
            |_| RealityClass::Network,
            |_| Some("new.example.com".into()),
            |_, _| panic!("network must not swap"),
        )
        .unwrap();
        assert!(matches!(outcome, RealityVerifyOutcome::Unverified { .. }));
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn n53_n59_h17_san_alpn() {
        // ds99: entries are DER dNSNames; a URI SAN never
        // contributes an entry, so it cannot match.
        assert!(!sni_san_dns_matches_domain("example.com", &[]));
        assert!(!sni_san_dns_matches_domain(
            "example.com",
            &["*.com".to_string()]
        ));
        assert!(sni_san_dns_matches_domain(
            "example.com",
            &["example.com".to_string(), "www.example.com".to_string()]
        ));
        assert!(sni_san_dns_matches_domain(
            "www.example.com",
            &["*.example.com".to_string()]
        ));
        let (_, alpn, _) = parse_sni_openssl_output("ALPN protocol: H2\n");
        assert_eq!(alpn, "h2");
    }
}

#[cfg(test)]
mod ds99_tests {
    use super::*;
    #[test]
    fn ds99_disconnected_child_still_bounded_by_deadline() {
        // Child closes stdout at once but keeps running: the
        // reader disconnects, yet the probe deadline must hold.
        let args: Vec<String> = vec!["sh".into(), "-c".into(), "exec 1>&-; sleep 3".into()];
        let start = Instant::now();
        let r = run_probe_process(&args, b"", Duration::from_millis(400), &|_| false);
        assert!(r.is_err(), "expected deadline error, got {r:?}");
        assert!(
            start.elapsed() < Duration::from_millis(1500),
            "disconnected child overran deadline: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn b10_getent_parse_and_hello_lengths() {
        let out = b"93.184.216.34 STREAM example.com\n93.184.216.34 DGRAM\n2606:2800:21f:cb07:6820:80da:af6b:8b2a STREAM\njunk line\n";
        assert_eq!(parse_getent_ahosts(out).len(), 3);
        // Embedded record/handshake lengths match the array.
        let rec_len = u16::from_be_bytes([TLS_CLIENT_HELLO[3], TLS_CLIENT_HELLO[4]]) as usize;
        assert_eq!(rec_len + 5, TLS_CLIENT_HELLO.len());
        let hs_len = ((TLS_CLIENT_HELLO[6] as usize) << 16)
            | ((TLS_CLIENT_HELLO[7] as usize) << 8)
            | TLS_CLIENT_HELLO[8] as usize;
        assert_eq!(hs_len + 9, TLS_CLIENT_HELLO.len());
        // Modern suites present (TLS1.3 + ECDHE-ECDSA), not only 0x002f.
        assert!(TLS_CLIENT_HELLO.windows(2).any(|w| w == [0x13, 0x01]));
        assert!(TLS_CLIENT_HELLO.windows(2).any(|w| w == [0xc0, 0x2b]));
    }

    #[test]
    fn b10_reality_probe_auth_and_transport_fail_closed() {
        let uuid = "11111111-1111-4111-8111-111111111111";
        // xray ws/grpc: refused, not silently mis-shaped (b10-4).
        for tr in ["ws", "grpc", "httpupgrade"] {
            assert!(reality_probe_client_config_auth(
                "xray",
                tr,
                None,
                443,
                1080,
                "www.example.com",
                "PK",
                "abcd",
                uuid
            )
            .is_err());
        }
        // Auth entry: credentials in config match the returned pair,
        // both cores; xhttp without an explicit path is refused.
        let c = reality_probe_client_config_auth(
            "xray",
            "tcp",
            None,
            443,
            1080,
            "www.example.com",
            "PK",
            "abcd",
            uuid,
        )
        .unwrap();
        assert!(c.config.contains("\"auth\":\"password\""));
        assert!(c.config.contains(&c.socks_user) && c.config.contains(&c.socks_pass));
        let c = reality_probe_client_config_auth(
            "sing-box",
            "tcp",
            None,
            443,
            1080,
            "www.example.com",
            "PK",
            "abcd",
            uuid,
        )
        .unwrap();
        assert!(c.config.contains("\"users\"") && c.config.contains(&c.socks_pass));
        assert!(reality_probe_client_config_auth(
            "xray",
            "xhttp",
            None,
            443,
            1080,
            "www.example.com",
            "PK",
            "abcd",
            uuid
        )
        .is_err());
        let c = reality_probe_client_config_auth(
            "xray",
            "xhttp",
            Some("/custom"),
            443,
            1080,
            "www.example.com",
            "PK",
            "abcd",
            uuid,
        )
        .unwrap();
        assert!(c.config.contains("/custom"));
    }

    #[test]
    fn ds99_curl_features_known_http2_survives_help_failure() {
        // --version proves HTTP2, no TLSv1.3 marker; --help
        // fallback fails (None) or lacks markers: http2 stays.
        let version = "curl 8.0 Features: HTTP2 HSTS";
        assert_eq!(curl_features_merge(Some(version), None), (false, true));
        assert_eq!(
            curl_features_merge(Some(version), Some("--tlsv1.3")),
            (true, true)
        );
        assert_eq!(curl_features_merge(None, None), (false, false));
        assert_eq!(
            curl_features_merge(None, Some("--tlsv1.3 --http2")),
            (true, true)
        );
    }
}

#[cfg(test)]
mod sweep_v210_b_probe {
    use super::*;
    #[test]
    fn dns_and_classify_gates() {
        // header-only forged response (an=1, no body) rejected
        let mut forged = vec![0u8; 12];
        forged[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        forged[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        forged[4..6].copy_from_slice(&1u16.to_be_bytes());
        forged[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(!dns_response_ok(&forged, 0x1234));
        // real-shaped: q example.com A, answer ptr A 1.2.3.4
        let mut pkt = forged.clone();
        pkt.extend_from_slice(&[7]);
        pkt.extend_from_slice(b"example");
        pkt.extend_from_slice(&[3]);
        pkt.extend_from_slice(b"com");
        pkt.extend_from_slice(&[0, 0, 1, 0, 1]);
        pkt.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert!(dns_response_ok(&pkt, 0x1234));
        assert_eq!(reality_probe_classify("", "407"), RealityClass::Network);
        assert_eq!(reality_probe_classify("", "502"), RealityClass::Network);
        assert_eq!(reality_probe_classify("", "404"), RealityClass::Verified);
        assert_eq!(dns_rounds_verdict(&[Some(f64::NAN), Some(-1.0)]).0, 0);
        let ss = "LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n\
                  LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\"sshd-helper\",pid=2,fd=3))";
        assert_eq!(ssh_ports_from_ss(ss), vec![2222]);
    }
}
