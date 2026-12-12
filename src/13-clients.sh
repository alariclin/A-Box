# ABOX-MODULE-BEGIN 13-clients Clash/Mihomo emit, core upgrades, CLI
#   Source: install.sh lines 64540-69269 @ baseline 800a419bab03e7448533eb99072b3f07c8abba18
#   NOTE: this header is stripped by build.sh; it is NOT part of install.sh.
# ABOX-MODULE-END
# Detect the VPS country (ISO-3166 alpha-2, uppercase) from the public egress IP.
# Used to pick bootstrap DNS for the Clash YAML: Chinese defaults must never be
# hard-coded for non-CN VPS. Returns empty on any failure; caller falls back to
# global defaults.
_detect_vps_country() {
    local trace loc
    trace=$(curl -sS --connect-timeout 2 -m 5 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true)
    loc=$(printf '%s\n' "$trace" | grep -m1 '^loc=' | cut -d= -f2 | tr -d '[:space:]')
    [[ "$loc" =~ ^[A-Za-z]{2}$ ]] || return 1
    printf '%s\n' "$loc" | tr 'a-z' 'A-Z'
}

# Bootstrap nameservers for the Clash YAML, chosen by VPS geolocation.
# Prints two plain IPv4 addresses, one per line.
_clash_default_nameservers() {
    local country="${1:-}"
    case "$country" in
        CN) printf '223.5.5.5\n119.29.29.29\n' ;;
        *)  printf '1.1.1.1\n8.8.8.8\n' ;;
    esac
}

write_clash_standalone_yaml() {
    local _nodes="$1" _groups="$2" _rows _record _pk _pub _rc=0
    local _sc="${ABOX_SB_CFG:-/etc/sing-box/config.json}"
    local _xc="${ABOX_XRAY_CFG:-/usr/local/etc/xray/config.json}"
    # H-5 (Gemini): the standalone exporter needs the Xray Reality
    # ML-KEM gate too -- decided by xray_reality_requires_mlkem
    # directly, NOT via clash_reality_mlkem_enabled (that one also
    # requires CORE==xray, which fails for a sing-box main stack with
    # a standalone Xray Trojan inbound).
    local _xray_mlkem='false'
    if xray_reality_requires_mlkem; then _xray_mlkem='true'; fi

    _rows=$(umask 077; mktemp "${_nodes%/*}/.A-Box-clash-records.XXXXXX") || return 1

    if ! python3 -I - "$_sc" "$_xc" "${LINK_IP:-}" "$_xray_mlkem" > "$_rows" <<'PY_CLASH_STANDALONE'
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import uuid

sb_path, xr_path, server, xray_mlkem_arg = sys.argv[1:]
LIMIT = 8 * 1024 * 1024


class Bad(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Bad(reason)


# H-5: the standalone Xray Reality ML-KEM flag ("true"/"false"), decided
# in bash by xray_reality_requires_mlkem. Validated here, after require
# exists; only trojan_xray passes it on (see reality()).
require(xray_mlkem_arg in ("true", "false"), "invalid xray_mlkem flag")
XRAY_MLKEM = xray_mlkem_arg == "true"


def obj(value):
    require(isinstance(value, dict), "invalid object")
    return value


def text(value, reason, empty=False):
    require(isinstance(value, str), reason)
    require(empty or bool(value), reason)
    require("\x00" not in value, reason)
    require(not any(0xD800 <= ord(c) <= 0xDFFF for c in value), reason)
    return value


def first(values, reason):
    require(isinstance(values, list) and bool(values), reason)
    return values[0]


def account(inbound, key):
    return obj(first(inbound.get(key), "missing account"))


def warning(message):
    print(json.dumps({"comment": "P6: " + message}, ensure_ascii=False))


def trusted_read(path):
    text(path, "missing file path")
    flags = os.O_RDONLY | os.O_NONBLOCK
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode), "not a regular file")
        require(st.st_uid in {0, os.geteuid()}, "untrusted file owner")
        require(not (st.st_mode & 0o022), "file is writable by group or others")
        data = stream.read(LIMIT + 1)
        require(len(data) <= LIMIT, "file too large")
        return data


def strip_jsonc_comments(data):
    # R7-F16-6: strip // and /* */ comments, mirroring the
    # jsonc_strip_comments state machine (string-aware: a // inside a
    # string is data, not a comment; backslash escapes inside strings
    # are honored). Unlike that helper, an unterminated block comment
    # raises instead of silently truncating the document.
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8", errors="replace")
    out = []
    i = 0
    n = len(data)
    in_str = False
    esc = False
    bs = chr(92)
    while i < n:
        c = data[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == bs:
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and data[i + 1] == "/":
            while i < n and data[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and data[i + 1] == "*":
            j = data.find("*/", i + 2)
            if j < 0:
                raise ValueError("unterminated JSONC block comment")
            out.append(" ")
            i = j + 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def load(path, label):
    try:
        data = json.loads(strip_jsonc_comments(trusted_read(path)))
        obj(data)
        inbounds = data.get("inbounds", [])
        require(isinstance(inbounds, list), "invalid inbounds")
        require(all(isinstance(i, dict) for i in inbounds), "invalid inbound")
        return inbounds
    except FileNotFoundError:
        return []
    except (OSError, ValueError, UnicodeError):
        warning(label + " source omitted: unreadable, invalid, or untrusted config")
        raise


def tagged(inbounds, tag):
    matches = [i for i in inbounds if i.get("tag") == tag]
    require(len(matches) <= 1, "duplicate inbound tag")
    return matches[0] if matches else None


def normalize_xray_port(port):
    # R7-F16-5: Xray accepts a string port (pure digits, or a "lo-hi"
    # range whose first port is the probe/export target). Anything else
    # (bool, float, list, dict, comma list, inverted or out-of-range
    # range) is rejected by the strict check in common() below.
    if isinstance(port, bool):
        raise Bad("invalid port")
    if isinstance(port, int):
        return port
    if isinstance(port, str):
        if re.fullmatch(r"[0-9]+", port):
            return int(port)
        m = re.fullmatch(r"([0-9]+)-([0-9]+)", port)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            if 1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi:
                return lo
    raise Bad("invalid port")


def common(name, kind, inbound, port_key):
    port = inbound.get(port_key)
    if port_key == "port":
        port = normalize_xray_port(port)
    require(type(port) is int and 1 <= port <= 65535, "invalid port")
    host = text(server, "missing export server")
    require(host != "N/A", "missing export server")
    return {"name": name, "type": kind, "server": host, "port": port}


def short_id(value):
    if isinstance(value, list):
        value = first(value, "missing Reality short ID")
    value = text(value, "missing Reality short ID", empty=True)
    require(re.fullmatch(r"(?:[0-9A-Fa-f]{2}){0,8}", value) is not None,
            "invalid Reality short ID")
    return value


def reality(node, private, sid, mlkem=None):
    private = text(private, "missing Reality private key")
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}", private) is not None,
            "invalid Reality private key")
    node["reality-opts"] = {"public-key": "", "short-id": short_id(sid)}
    # H-5 (Gemini): only the Xray Trojan builder passes mlkem; the
    # sing-box Reality builders (trojan_sb, anytls) leave it None and
    # never write the field (no ML-KEM semantic there).
    if mlkem is not None:
        node["reality-opts"]["support-x25519mlkem768"] = mlkem
    return {"node": node, "private": private}


def sb_reality(inbound):
    tls = obj(inbound.get("tls"))
    require(tls.get("enabled") is True, "TLS is not enabled")
    r = obj(tls.get("reality"))
    require(r.get("enabled") is True, "Reality is not enabled")
    sni = tls.get("server_name")
    if not sni:
        handshake = r.get("handshake", {})
        if isinstance(handshake, dict):
            sni = handshake.get("server")
    return text(sni, "missing SNI"), r


def tcp_transport(inbound):
    transport = inbound.get("transport")
    if transport is None:
        return
    transport = obj(transport)
    require(transport.get("type", "tcp") == "tcp",
            "unsupported non-TCP transport")


def trojan_sb(inbound, inbounds):
    require(inbound.get("type") == "trojan", "unexpected inbound type")
    tcp_transport(inbound)
    sni, r = sb_reality(inbound)
    users = inbound.get("users")
    password = (account(inbound, "users").get("password")
                if users else inbound.get("password"))
    node = common("Trojan-Reality-sing-box", "trojan", inbound, "listen_port")
    node.update({
        "password": text(password, "missing Trojan password"),
        "udp": True,
        "sni": sni,
        "client-fingerprint": "chrome",
    })
    return reality(node, r.get("private_key"), r.get("short_id"))


def trojan_xray(inbound, inbounds):
    require(inbound.get("protocol") == "trojan", "unexpected inbound protocol")
    stream = obj(inbound.get("streamSettings"))
    # R16-F16-02: Xray's TransportProtocol.Build() accepts "raw" as TCP
    # (case "raw", "tcp"), and `method` overrides `network` when set;
    # read method first so `method: "ws"` without `network` is not
    # mis-accepted as TCP (same function, reverse misjudgment).
    _transport = stream.get("method") or stream.get("network", "tcp")
    require(_transport in ("tcp", "raw"),
            "unsupported non-TCP transport")
    require(stream.get("security") == "reality", "Reality is not enabled")
    r = obj(stream.get("realitySettings"))
    settings = obj(inbound.get("settings"))
    client = account(settings, "clients")
    node = common("Trojan-Reality-Xray", "trojan", inbound, "port")
    node.update({
        "password": text(client.get("password"), "missing Trojan password"),
        "udp": True,
        "sni": text(first(r.get("serverNames"), "missing SNI"), "missing SNI"),
        "client-fingerprint": "chrome",
    })
    return reality(node, r.get("privateKey"), r.get("shortIds"), XRAY_MLKEM)


def _tuic_cert_self_signed(cert):
    # G10a-12: positively prove self-signature. Mirrors the bash
    # _tuic_cert_self_signed helper (01-bootstrap.sh, R15-F01-02 /
    # R16-F01-01): issuer == subject alone only proves the
    # certificate is self-issued (RFC 5280); the signature must also
    # verify against the certificate's own public key, which
    # `openssl verify -check_ss_sig` with the certificate as its own
    # trust anchor checks exactly. Returns True only on a positive
    # proof. Any other outcome (signature failure, unreadable,
    # openssl without the options) is False -- "not proven", never
    # "proven otherwise", so the caller stays fail-closed
    # (verification stays on). -no_check_time keeps the question
    # purely "is the signature self-made": expiry is moot once
    # verification is skipped.
    try:
        # Isolate the first certificate (the input may carry a chain).
        first = subprocess.run(
            ["openssl", "x509"],
            input=cert, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=5, check=True,
        ).stdout
        # R16-F01-01: -no-CAstore is an OpenSSL 3.x option; 1.1.1
        # rejects it as unknown, so probe for it once and use the
        # 3.x form only when it exists.
        verify_args = ["-check_ss_sig", "-no-CApath", "-no_check_time"]
        try:
            help_text = subprocess.run(
                ["openssl", "verify", "-help"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=5, check=True,
            ).stdout.decode("utf-8", "replace")
            if "-no-CAstore" in help_text:
                verify_args = ["-check_ss_sig", "-no-CApath",
                               "-no-CAstore", "-no_check_time"]
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        with tempfile.TemporaryDirectory(prefix="A-Box-tuic-cert-") as _td:
            _tmp = os.path.join(_td, "cert.pem")
            with open(_tmp, "wb") as _f:
                _f.write(first)
            result = subprocess.run(
                ["openssl", "verify"] + verify_args +
                ["-CAfile", _tmp, _tmp],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5,
            )
            return result.returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def tuic_cert_policy(tls):
    # R14-F16-01: inline .tls.certificate takes priority over
    # certificate_path (it is the certificate sing-box actually uses;
    # mirrors the bash rebuild_standalone_links three-state logic).
    # A string is used as-is; an array of strings is joined with
    # "\n". Any other inline type fails closed without falling back
    # to the path. Only a positively absent inline certificate
    # authorises the certificate_path branch below.
    inline = tls.get("certificate")
    if inline is not None:
        try:
            if isinstance(inline, str):
                cert = inline.encode("utf-8")
            elif isinstance(inline, list) and all(isinstance(c, str) for c in inline):
                cert = "\n".join(inline).encode("utf-8")
            else:
                raise Bad("unsupported inline TUIC certificate type")
        except UnicodeEncodeError:
            raise Bad("unsupported inline TUIC certificate")
    else:
        path = text(tls.get("certificate_path"), "missing TUIC certificate path")
        # R16-F16-01: trusted_read() raises OSError (missing/unreadable
        # file, O_NOFOLLOW symlink refusal), not Bad; without this the
        # error escapes export()'s `except Bad` and kills the whole
        # Clash export instead of omitting just the TUIC node.
        try:
            cert = trusted_read(path)
        except OSError:
            raise Bad("TUIC certificate unreadable, invalid, or untrusted")
    try:
        result = subprocess.run(
            ["openssl", "x509", "-noout", "-issuer", "-subject",
             "-nameopt", "RFC2253"],
            input=cert, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=5, check=True,
        )
        lines = result.stdout.decode("utf-8").splitlines()
        issuer = next((s[len("issuer="):] for s in lines
                       if s.startswith("issuer=")), "")
        subject = next((s[len("subject="):] for s in lines
                        if s.startswith("subject=")), "")
        require(bool(issuer) and bool(subject), "unusable TUIC certificate")
        if issuer != subject:
            return False
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Bad("TUIC certificate unreadable, invalid, or untrusted")
    # G10a-12: issuer == subject only proves self-issuance; the
    # signature itself must verify against the certificate's own
    # public key (see _tuic_cert_self_signed above).
    return _tuic_cert_self_signed(cert)


def tuic(inbound, inbounds):
    require(inbound.get("type") == "tuic", "unexpected inbound type")
    user = account(inbound, "users")
    user_uuid = text(user.get("uuid"), "missing TUIC UUID")
    try:
        require(str(uuid.UUID(user_uuid)) == user_uuid.lower(), "invalid TUIC UUID")
    except ValueError:
        raise Bad("invalid TUIC UUID")
    require("password" in user, "missing TUIC password")
    password = text(user["password"], "invalid TUIC password", empty=True)
    tls = obj(inbound.get("tls"))
    require(tls.get("enabled") is True, "TLS is not enabled")
    alpn = tls.get("alpn", ["h3"])
    if isinstance(alpn, str):
        alpn = [alpn]
    require(isinstance(alpn, list) and bool(alpn), "invalid TUIC ALPN")
    alpn = [text(a, "invalid TUIC ALPN") for a in alpn]
    cc = inbound.get("congestion_control", "bbr")
    require(cc in ("bbr", "cubic", "new_reno"), "unsupported TUIC congestion controller")
    skip_verify = tuic_cert_policy(tls)
    node = common("TUIC", "tuic", inbound, "listen_port")
    node.update({
        "uuid": user_uuid,
        "password": password,
        "sni": text(tls.get("server_name"), "missing TUIC SNI"),
        "alpn": alpn,
        "congestion-controller": cc,
        "udp-relay-mode": "native",
        "reduce-rtt": False,
        "skip-cert-verify": skip_verify,
    })
    return {"node": node}


def anytls(inbound, inbounds):
    require(inbound.get("type") == "anytls", "unexpected inbound type")
    tcp_transport(inbound)
    sni, r = sb_reality(inbound)
    users = inbound.get("users")
    password = (account(inbound, "users").get("password")
                if users else inbound.get("password"))
    node = common("AnyTLS-Reality", "anytls", inbound, "listen_port")
    node.update({
        "password": text(password, "missing AnyTLS password"),
        "sni": sni,
        "client-fingerprint": "chrome",
        "skip-cert-verify": False,
    })
    return reality(node, r.get("private_key"), r.get("short_id"))


def shadowtls(inbound, inbounds):
    require(inbound.get("type") == "shadowtls", "unexpected inbound type")
    require(type(inbound.get("version")) is int and inbound["version"] == 3,
            "unsupported ShadowTLS version")
    detour = text(inbound.get("detour"), "missing ShadowTLS detour")
    inner = tagged(inbounds, detour)
    require(inner is not None, "missing ShadowTLS detour inbound")
    require(inner.get("type") == "shadowsocks", "detour is not Shadowsocks")
    require(inner.get("method") == "2022-blake3-aes-128-gcm",
            "unsupported ShadowTLS inner cipher")
    handshake = obj(inbound.get("handshake"))
    user = account(inbound, "users")
    node = common("ShadowTLS", "ss", inbound, "listen_port")
    node.update({
        "cipher": inner["method"],
        "password": text(inner.get("password"), "missing ShadowTLS inner password"),
        "udp": False,
        "plugin": "shadow-tls",
        "plugin-opts": {
            "host": text(handshake.get("server"), "missing ShadowTLS handshake host"),
            "password": text(user.get("password"), "missing ShadowTLS outer password"),
            "version": 3,
        },
    })
    return {"node": node}


def snell(inbound, inbounds):
    require(inbound.get("type") == "snell", "unexpected inbound type")
    require(type(inbound.get("version")) is int and inbound["version"] == 6,
            "unsupported Snell version")
    mode = text(inbound.get("mode"), "missing Snell mode")
    require(mode in ("default", "unshaped", "unsafe-raw"),
            "unsupported Snell mode")
    node = common("Snell-V6", "snell", inbound, "listen_port")
    node.update({
        "psk": text(inbound.get("psk"), "missing Snell psk"),
        "version": 6,
        "mode": mode,
        "udp": True,
        "reuse": True,
    })
    return {"node": node}


def socks_sb(inbound, inbounds):
    require(inbound.get("type") in ("socks", "mixed"), "unexpected inbound type")
    user = account(inbound, "users")
    node = common("SOCKS5-sing-box", "socks5", inbound, "listen_port")
    node.update({
        "username": text(user.get("username"), "missing SOCKS5 username"),
        "password": text(user.get("password"), "missing SOCKS5 password"),
        "udp": True,
        "tls": False,
    })
    return {"node": node}


def socks_xray(inbound, inbounds):
    require(inbound.get("protocol") == "socks", "unexpected inbound protocol")
    settings = obj(inbound.get("settings"))
    require(settings.get("auth") == "password", "unsupported SOCKS5 authentication")
    # G10a CL-21: settings.udp absent/false is a legal TCP-only SOCKS
    # inbound (the listener enumerator emits ["tcp"] for it) -- emit
    # it with udp False instead of dropping the node.
    udp = settings.get("udp") is True
    user = account(settings, "accounts")
    node = common("SOCKS5-Xray", "socks5", inbound, "port")
    node.update({
        "username": text(user.get("user"), "missing SOCKS5 username"),
        "password": text(user.get("pass"), "missing SOCKS5 password"),
        "udp": udp,
        "tls": False,
    })
    return {"node": node}


def tagged_all(inbounds, tag):
    # H-24 (Carbon R3): prefix match for multi-instance inbounds
    # (tag == base or tag == base + "-<digits>", the same
    # (-[0-9]+)?$ morphology _standalone_link_survivor uses). Returns
    # (inbound, suffix) pairs in config order; the suffix ("", "-2",
    # "-3", ...) is appended to the node name so instances never
    # collide. tagged() stays exact for the ShadowTLS detour lookup.
    out = []
    for i in inbounds:
        t = i.get("tag")
        if t == tag:
            out.append((i, ""))
        elif isinstance(t, str) and t.startswith(tag + "-"):
            suffix = t[len(tag) + 1:]
            if re.fullmatch(r"[0-9]+", suffix):
                out.append((i, "-" + suffix))
    return out


def export(inbounds, label, tag, builder):
    # H-24: export every matching instance, not just the exact tag.
    # Each instance is tried independently: one bad instance is
    # omitted with a warning instead of dropping the others.
    for inbound, suffix in tagged_all(inbounds, tag):
        try:
            record = builder(inbound, inbounds)
            node = record["node"]
            if suffix:
                node["name"] = node["name"] + suffix
            print(json.dumps(record, ensure_ascii=False))
        except Bad as exc:
            warning(label + "/" + tag + suffix + " omitted: " + str(exc))


sb = load(sb_path, "sing-box")
xr = load(xr_path, "Xray")

export(xr, "Xray", "trojan-landing", trojan_xray)
export(sb, "sing-box", "trojan-landing", trojan_sb)
export(sb, "sing-box", "tuic-in", tuic)
export(sb, "sing-box", "anytls-in", anytls)
export(sb, "sing-box", "shadowtls-in", shadowtls)
export(sb, "sing-box", "snell-in", snell)
export(xr, "Xray", "socks5-landing", socks_xray)
export(sb, "sing-box", "socks5-landing", socks_sb)
PY_CLASH_STANDALONE
    then
        rm -f -- "$_rows"
        return 1
    fi

    # U17: truncate the caller files only after the render succeeded, so
    # a render failure leaves any previous content untouched.
    { : > "$_nodes" && : > "$_groups"; } || { rm -f -- "$_rows"; return 1; }

    while IFS= read -r _record; do
        [[ -n "$_record" ]] || continue
        _pk=$(python3 -I -c \
            'import json,sys; print(json.load(sys.stdin).get("private", ""))' \
            <<< "$_record") || { _rc=1; break; }
        _pub=''
        if [[ -n "$_pk" ]]; then
            if _pub=$(x25519_pub_from_priv "$_pk" 2>/dev/null); then
                [[ "$_pub" =~ ^[A-Za-z0-9_-]{43}$ ]] || _pub=''
            else
                _pub=''
            fi
        fi

        if ! python3 -I -c '
import json
import sys

nodes_path, groups_path, public_key = sys.argv[1:]
record = json.load(sys.stdin)


def scalar(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def fields(stream, mapping, indent):
    prefix = " " * indent
    for key, value in mapping.items():
        if isinstance(value, dict):
            stream.write(prefix + key + ":\n")
            fields(stream, value, indent + 2)
        elif isinstance(value, list):
            stream.write(prefix + key + ":\n")
            for item in value:
                stream.write(prefix + "  - " + scalar(item) + "\n")
        else:
            stream.write(prefix + key + ": " + scalar(value) + "\n")


with open(nodes_path, "a", encoding="utf-8") as nodes:
    if "comment" in record:
        nodes.write("  # " + record["comment"] + "\n")
        sys.exit(0)

    node = record["node"]
    if "private" in record:
        if not public_key:
            nodes.write("  # P6: " + node["name"] +
                        " omitted: Reality public-key derivation failed\n")
            sys.exit(0)
        node["reality-opts"]["public-key"] = public_key

    if node["type"] == "tuic" and node["skip-cert-verify"]:
        nodes.write("  # P6: TUIC uses an unverified self-issued certificate.\n")

    nodes.write("  - name: " + scalar(node["name"]) + "\n")
    fields(nodes, {k: v for k, v in node.items() if k != "name"}, 4)

with open(groups_path, "a", encoding="utf-8") as groups:
    groups.write("      - " + scalar(node["name"]) + "\n")
' "$_nodes" "$_groups" "$_pub" <<< "$_record"
        then
            _rc=1
            break
        fi
    done < "$_rows"

    unset _pk _record
    rm -f -- "$_rows"
    return "$_rc"
}

# U14 (D1): emit one Mihomo vless proxy block (Vision or XHTTP) with the
# version-gated reality-opts. Shared by write_clash_yaml (all users) and
# write_mihomo_user_yaml (one user): same gate value, same node data, so
# the two files can never disagree on fingerprint / ML-KEM / UUID / port /
# SNI / Reality / XHTTP fields. $1 = vision|xhttp, $2 = proxy name,
# $3 = uuid, $4 = clash_mlkem (true|false, from clash_reality_mlkem_enabled).
emit_mihomo_vless_proxy_block() {
    local kind="$1" proxy_name="$2" client_uuid="$3" clash_mlkem="$4"
    # G10a-15: the shared endpoint check (cf. view_config _host_ok):
    # an empty or 'N/A' LINK_IP is not a usable server address.
    # Refuse to emit the node rather than writing server: "" or
    # server: "N/A". Callers handle the refusal: write_mihomo_user_yaml
    # fails the file via _emit_rc; write_clash_yaml never reaches the
    # emitter with a bad host (its per-leg gates below run first).
    [[ -n "${LINK_IP:-}" && "${LINK_IP:-}" != 'N/A' ]] || return 1
    case "$kind" in
        vision)
            cat <<EOF_CLASH
  - name: "$proxy_name"
    type: vless
    server: "${LINK_IP:-}"
    port: ${VLESS_PORT:-443}
    uuid: "$client_uuid"
    udp: true
    tls: true
    servername: "${VISION_SNI:-}"
    client-fingerprint: chrome
    encryption: ""
    network: tcp
    flow: xtls-rprx-vision
    packet-encoding: xudp
    reality-opts:
      public-key: "${PUBLIC_KEY:-}"
      short-id: "${SHORT_ID:-}"
      support-x25519mlkem768: $clash_mlkem
    smux:
      enabled: false
EOF_CLASH
            ;;
        xhttp)
            cat <<EOF_CLASH
  - name: "$proxy_name"
    type: vless
    server: "${LINK_IP:-}"
    port: ${XHTTP_PORT:-2053}
    uuid: "$client_uuid"
    udp: true
    tls: true
    servername: "${XHTTP_SNI:-}"
    client-fingerprint: chrome
    encryption: ""
    network: xhttp
    alpn:
      - h2
    reality-opts:
      public-key: "${PUBLIC_KEY:-}"
      short-id: "${SHORT_ID:-}"
      support-x25519mlkem768: $clash_mlkem
    xhttp-opts:
      path: /xhttp
      host: "${XHTTP_SNI:-}"
      mode: stream-one
    smux:
      enabled: false
EOF_CLASH
            ;;
        *) return 1 ;;
    esac
}

# H-24(3): print one compact JSON object per ENABLED user of a
# registry file ({name, secret, login}), in registry order.
# Returns 1 when the registry is missing, a symlink, unreadable,
# or not parseable as a users registry (callers treat a missing
# file as "no multi-user data" and any other failure as fail-closed).
_clash_registry_users_json() {
    local reg="$1"
    [[ -f "$reg" && ! -L "$reg" && -r "$reg" ]] || return 1
    # G10a-11: validate the document shape BEFORE extracting. jq
    # without -e exits 0 on empty input, and .users[] iterates an
    # object's values, so a zero-byte file and an object-form .users
    # both used to read as a legal (empty) registry and the caller
    # fell back to the stale single-node credential. The slurp
    # check enforces exactly one JSON document, a top-level object,
    # a .users array, and object elements; a legal empty registry
    # ({"users": []}) still passes with no records.
    jq -s -e 'length == 1 and (.[0] | type == "object") and (.[0].users | type == "array") and (all(.[0].users[]; type == "object"))' "$reg" >/dev/null 2>&1 || return 1
    jq -c '.users[] | select(.disabled != true and ((.blocked // "") == "")) | {name: (.name // ""), secret: (.secret // ""), login: (.login // .name // "")}' "$reg" 2>/dev/null || return 1
    return 0
}

# H-24(3): effective Hy2 password for one YAML user. Mirrors the
# users_link hy2 branch: live config first (userpass ->
# "login:secret" of THIS user, password-only -> the bare server
# password); when live is unreadable or lacks the user, registry
# fallback (multi-user -> "login:secret", single user -> bare
# secret). On sing-box core Hy2 is password-only even multi-user
# (R1-11-F05), so the bare registry secret is used directly and no
# live lookup is attempted. Sets _clash_hy2_upass (no stdout); rc 1
# when no credential can be determined.
# a17-N4: the result is returned in a global, NOT printed: the old
# stdout contract forced the caller to read the value through $(...),
# which eats trailing newlines, so the producer had to append the
# __ABOX_TRAILING_NL_KEEP__ sentinel in the _eff branch -- and the
# caller then stripped it unconditionally, truncating a genuine
# password that literally ended in the sentinel string. Called
# directly (never in $(...)), the function strips the sentinel only
# from the _eff-branch value, where it was appended; the other
# branches return their raw values untouched, and a real trailing
# newline survives because no command substitution is involved.
# $1 = login (.login // .name); $2 = registry secret;
# $3 = enabled user count; $4 = core (${CORE}).
_clash_hy2_user_password() {
    local login="$1" reg_secret="$2" encount="${3:-1}" core="${4:-${CORE:-}}" _eff=''
    _clash_hy2_upass=''
    [[ -n "$login" ]] || return 1
    # G10a CL-17(a): the caller reads the registry secret through
    # $(jq -r ...) which strips trailing newlines, so it appends one
    # __ABOX_TRAILING_NL_KEEP__ sentinel (same contract as
    # hy2_effective_password); strip exactly one here, in every
    # branch that uses the registry secret, so a real trailing
    # newline survives and a genuine sentinel suffix is untouched.
    reg_secret=${reg_secret%__ABOX_TRAILING_NL_KEEP__}
    if [[ "$core" == 'singbox' || "$core" == 'sing-box' ]]; then
        [[ -n "$reg_secret" ]] || return 1
        _clash_hy2_upass="$reg_secret"
        return 0
    fi
    _eff=$(hy2_effective_password_for_user "$login" "${ABOX_HY2_CONFIG:-/etc/hysteria/config.yaml}" 2>/dev/null || true)
    if [[ -n "$_eff" ]]; then
        # G10a-13 (a17-N4): strip the sentinel HERE, in the only
        # branch whose value carries one. The producer appends it so
        # the value survives the $(...) above; this function is itself
        # called directly, so the stripped value's real trailing
        # newline (if any) reaches the caller intact.
        _clash_hy2_upass=${_eff%__ABOX_TRAILING_NL_KEEP__}
        return 0
    fi
    if (( encount >= 2 )) && [[ -n "$reg_secret" ]]; then
        _clash_hy2_upass="${login}:${reg_secret}"
        return 0
    fi
    [[ -n "$reg_secret" ]] || return 1
    _clash_hy2_upass="$reg_secret"
    return 0
}

# Plain-XHTTP live state, shared by every consumer that would emit a
# plain (encryption=none) XHTTP link/node: write_clash_yaml,
# write_mihomo_user_yaml and view_config. MODE alone never proves a
# plain XHTTP inbound exists: ALL is a 3-in-1 without one (only a
# historical 4-in-1 live config still carries it), and even an
# explicit XHTTP mode can point at a config where the inbound is
# gone. Tri-state: 0 a readable live config has an exact plain xhttp
# inbound (tag exactly "xhttp", VLESS, xhttp transport, decryption
# none/absent -- xhttp-enc/xhttp-cdn siblings never count), 1 a
# readable live config has no such inbound (authoritative absence),
# 2 the live config is missing/unreadable/unparseable (unverifiable:
# consumers must not guess-emit a link from .env alone).
# Prints a JSON array of the .port values of every exact plain xhttp
# inbound; rc 2 = unverifiable (missing/unreadable/malformed config).
# Strict field types (GPT-D): protocol must be exactly "vless" (false
# or missing is not vless) and decryption must be absent or exactly
# "none" (false is not none) -- the old // defaults coerced both.
_xhttp_plain_live_query() {
    local _cfg='' _stripped=''
    _cfg=$(users_cfg_of xray 2>/dev/null || true)
    [[ -n "$_cfg" && -f "$_cfg" && ! -L "$_cfg" && -s "$_cfg" ]] || return 2
    command -v jq >/dev/null 2>&1 || return 2
    _stripped=$(jsonc_strip_comments "$_cfg" 2>/dev/null) || return 2
    [[ -n "${_stripped//[[:space:]]/}" ]] || return 2
    # Malformed inbounds shape is unverifiable, not absence (same
    # rule as _users_live_inbound_exists).
    printf '%s' "$_stripped" | jq -s -e 'all(.[]; (has("inbounds") | not) or ((.inbounds | type == "array") and (all(.inbounds[]; type == "object" and ((has("tag") | not) or (.tag | type == "string"))))))' >/dev/null 2>&1 || return 2
    printf '%s' "$_stripped" | jq -s -c '[.[] | (.inbounds[]? | select((.protocol == "vless") and (.tag == "xhttp") and (.streamSettings.network == "xhttp") and ((has("settings") | not) or ((.settings | type == "object") and ((.settings | has("decryption") | not) or (.settings.decryption == "none"))))) | .port)]' 2>/dev/null || return 2
}

_xhttp_plain_live_state() {
    local _ports=''
    _ports=$(_xhttp_plain_live_query) || return 2
    [[ "$_ports" != '[]' ]] && return 0
    return 1
}

# GPT-D: the port consumers must emit is the LIVE inbound's port, not
# the .env XHTTP_PORT (a live port change with a stale .env emitted
# dead links). Prints the single distinct valid port; rc 1 = no exact
# inbound / ambiguous / invalid port (emit nothing), rc 2 =
# unverifiable.
_xhttp_plain_live_port() {
    local _ports='' _port=''
    _ports=$(_xhttp_plain_live_query) || return 2
    _port=$(printf '%s' "$_ports" | jq -r 'if length == 0 then empty elif ([.[] | tostring] | unique | length) == 1 then (.[0] | tostring) else empty end' 2>/dev/null) || return 1
    valid_canonical_port "$_port" || return 1
    printf '%s' "$_port"
}

# L6: live-first publishability, shared by write_clash_yaml and
# view_config. A node is publishable only when the live state actually
# serves it: the inbound must exist in the live config AND at least one
# enabled registry user must have a resolvable credential. rc 0 =
# publishable, 1 = not publishable. Fail-open ONLY when the live state
# cannot be read at all (no config file / unverifiable config): the
# .env-driven contexts (self-test, not-installed) keep the old
# behaviour. A readable live config is authoritative: no live inbound,
# or no usable credential, means the node must not be emitted, whatever
# .env/MODE still say. SS is judged on its serving core (CORE ==
# singbox -> sing-box, else xray); Hy2 is judged on both Hy2 homes
# (official yaml and the sing-box hysteria2 inbound) because either
# one can serve it.
_ss_node_publishable() {
    local _core='' _rc=0 _reg='' _enabled=0 _cfg=''
    case "${CORE:-}" in sing-box|singbox) _core='sing-box' ;; shadowsocks) _core='shadowsocks' ;; *) _core='xray' ;; esac
    if [[ "$(ss_impl_effective)" == 'native' ]]; then _core='shadowsocks'; fi
    # L6 regression guard (self-test 2026-11-27): a MISSING live config
    # file is not a deleted inbound -- the core is simply not deployed
    # (yet), e.g. a fresh deploy or the self-test's synthetic env
    # (MODE=SS, SS_PORT set, no config on disk). _users_live_inbound_exists
    # returns rc 1 for a missing file too, so the rc alone cannot tell
    # "deleted" from "never deployed": fail open here, and only refuse
    # below when a config EXISTS and the tag is confirmed absent.
    _cfg=$(users_cfg_of "$_core" 2>/dev/null || true)
    [[ -n "$_cfg" && -f "$_cfg" && ! -L "$_cfg" ]] || return 0
    if declare -F _users_live_inbound_exists >/dev/null 2>&1; then
        _users_live_inbound_exists "$_core" 'ss' || _rc=$?
        case "$_rc" in
            1) return 1 ;; # live inbound confirmed gone (config exists, tag absent)
            2) return 0 ;; # unverifiable live state: fail open
        esac
    fi
    _reg=$(users_reg_file "$_core" 'ss' 2>/dev/null || true)
    if [[ -n "$_reg" && -f "$_reg" && ! -L "$_reg" ]]; then
        _enabled=$(jq -r '[.users[]? | select(.disabled != true and ((.blocked // "") == ""))] | length' "$_reg" 2>/dev/null || echo 0)
        [[ "$_enabled" =~ ^[0-9]+$ ]] || _enabled=0
        (( _enabled > 0 )) || return 1
        if (( _enabled >= 2 )); then
            local _u='' _ok=0
            while IFS= read -r _u; do
                [[ -n "$_u" ]] || continue
                if ss_effective_password_for_user "$_u" "$_core" >/dev/null 2>&1; then _ok=1; break; fi
            done < <(jq -r '.users[]? | select(.disabled != true and ((.blocked // "") == "")) | .name' "$_reg" 2>/dev/null)
            (( _ok == 1 )) || return 1
        else
            ss_effective_password "$_core" >/dev/null 2>&1 || return 1
        fi
    fi
    return 0
}

# a17-N2: the OTHER Hy2 implementation's user state, consulted when
# the serving implementation's config file is missing (see
# _hy2_node_publishable). Tri-state: 0 the other implementation has
# at least one usable user, 1 it exists but has no usable user, 2 it
# is absent/unreadable (a pure .env-driven context).
_hy2_other_impl_users() {
    local _cfg='' _users='' _stripped='' _read_rc=0 _jq_rc=0 _hy2_inbounds=0 _hy2_users=0 _hy2_port='' _eff_core="${CORE:-}"
    if [[ "$(hy2_impl_effective)" == 'native' ]]; then _eff_core='hysteria'; fi
    case "$_eff_core" in
        sing-box|singbox)
            _cfg="${ABOX_HY2_CONFIG:-/etc/hysteria/config.yaml}"
            [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 2
            # q14-N2: users_hy2_read_users is tri-state (rc 0 users /
            # rc 0 '[]' live-deny / rc 2 parsed but no usable
            # credential / rc 1 unreadable or unparseable). Only rc 1
            # (and any unexpected rc) is unverifiable and fails open
            # (return 2); rc 2 and '[]' are authoritative (the other
            # implementation has no usable user: veto).
            _users=$(users_hy2_read_users "$_cfg" 2>/dev/null) || _read_rc=$?
            (( _read_rc == 0 || _read_rc == 2 )) || return 2
            [[ -n "$_users" && "$_users" != '[]' ]] && return 0
            return 1
            ;;
        *)
            _cfg="${ABOX_SB_CFG:-/etc/sing-box/config.json}"
            [[ -f "$_cfg" && ! -L "$_cfg" ]] || return 2
            # q14-N3 (candidate B: endpoint match): only a hysteria2
            # inbound listening on the .env Hy2 port (HY2_BASE_PORT,
            # default 443 -- the port build_singbox_config writes
            # into the deployed inbound) can serve the .env node, so
            # only such an inbound with no usable user vetoes
            # (return 1). An inbound on another port, or no
            # hysteria2 inbound at all, is unrelated to the .env
            # node (return 2). A strip/parse failure, or an
            # unverifiable .env port, is unverifiable (return 2).
            _hy2_port="${HY2_BASE_PORT:-443}"
            valid_canonical_port "$_hy2_port" || return 2
            _stripped=$(jsonc_strip_comments "$_cfg" 2>/dev/null) || return 2
            [[ -n "${_stripped//[[:space:]]/}" ]] || return 2
            _hy2_inbounds=$(printf '%s' "$_stripped" | jq -r --arg p "$_hy2_port" '[.inbounds[]? | select(.type == "hysteria2" and ((.listen_port | tostring) == $p))] | length' 2>/dev/null) || return 2
            _hy2_users=$(printf '%s' "$_stripped" | jq -r --arg p "$_hy2_port" '[.inbounds[]? | select(.type == "hysteria2" and ((.listen_port | tostring) == $p)) | (.users // []) | length] | add // 0' 2>/dev/null) || return 2
            (( _hy2_inbounds == 0 )) && return 2
            (( _hy2_users > 0 )) && return 0
            return 1
            ;;
    esac
}

_hy2_node_publishable() {
    # G10a-09: the check consults ONLY the implementation that serves
    # the current CORE. The old code accepted EITHER implementation
    # (official yaml has users, OR sing-box hysteria2 inbound has
    # users), but the export emits the current core's address, port,
    # credentials and certificate policy -- so the other
    # implementation's users could endorse a node the serving core
    # cannot authenticate. A missing config file for the serving
    # implementation still fails open (nothing readable: .env-driven
    # contexts); a present file with no usable users refuses.
    # a17-N2: the fail-open above has one exception -- when the other
    # implementation's config EXISTS but has no usable user, the stale
    # .env-driven node is refused: no implementation anywhere can
    # authenticate it. An absent other implementation (or one with
    # users) keeps the old fail-open.
    # q14-N2 (candidate A): a present config that cannot be READ is
    # not the same as a present config with no users. A read/parse
    # failure is unverifiable and fails open (the old code refused,
    # so a transient read error silently unpublished a live node and
    # the all-skipped path then replaced a valid stale subscription
    # with an empty render); only a config that parses and yields no
    # usable credential refuses.
    local _cfg='' _users='' _rc=0 _stripped='' _other_rc=0 _read_rc=0 _jq_rc=0 _hy2_port='' _eff_core="${CORE:-}"
    if [[ "$(hy2_impl_effective)" == 'native' ]]; then _eff_core='hysteria'; fi
    case "$_eff_core" in
        sing-box|singbox)
            _cfg="${ABOX_SB_CFG:-/etc/sing-box/config.json}"
            if [[ ! -f "$_cfg" || -L "$_cfg" ]]; then
                _hy2_other_impl_users || _other_rc=$?
                (( _other_rc == 1 )) && return 1
                return 0
            fi
            # G10a CL-19: scope the user count to the exported port
            # (HY2_BASE_PORT, the port build_singbox_config writes
            # into the deployed inbound): users on another port's
            # inbound must not endorse the node this function
            # publishes. Mirrors the port-scoped check in
            # _hy2_other_impl_users (q14-N3). An unverifiable port
            # fails open.
            _hy2_port="${HY2_BASE_PORT:-443}"
            valid_canonical_port "$_hy2_port" || return 0
            # Strip failure is unverifiable: fail open. jq -e: 0
            # users found, 1 parsed but no users, >=2 the input
            # could not be parsed (also unverifiable: fail open).
            _stripped=$(jsonc_strip_comments "$_cfg" 2>/dev/null) || return 0
            if [[ -n "${_stripped//[[:space:]]/}" ]]; then
                printf '%s' "$_stripped" | jq -e --arg p "$_hy2_port" '[.inbounds[]? | select(.type == "hysteria2" and ((.listen_port | tostring) == $p)) | (.users // []) | length] | add > 0' >/dev/null 2>&1; _jq_rc=$?
                case "$_jq_rc" in
                    0) return 0 ;;
                    1) ;;
                    *) return 0 ;;
                esac
            fi
            return 1
            ;;
        *)
            _cfg="${ABOX_HY2_CONFIG:-/etc/hysteria/config.yaml}"
            if [[ ! -f "$_cfg" || -L "$_cfg" ]]; then
                _hy2_other_impl_users || _other_rc=$?
                (( _other_rc == 1 )) && return 1
                return 0
            fi
            # users_hy2_read_users is tri-state (rc 0 users / rc 0
            # '[]' live-deny / rc 2 parsed but no usable credential /
            # rc 1 unreadable or unparseable). Only rc 1 (and any
            # unexpected rc) is unverifiable and fails open; rc 2
            # and '[]' are authoritative and refuse.
            _users=$(users_hy2_read_users "$_cfg" 2>/dev/null) || _read_rc=$?
            (( _read_rc == 0 || _read_rc == 2 )) || return 0
            [[ -n "$_users" && "$_users" != '[]' ]] && return 0
            return 1
            ;;
    esac
}

write_clash_yaml() {
    local out="${CLASH_YAML_PATH:-$ABOX_DIR/A-Box-clash.yaml}" S_IP="${LINK_IP:-}" hy2_name="Hy2" tmp_out out_real base_real clash_hop_port client_uuid proxy_name
    S_IP="${S_IP#[}"; S_IP="${S_IP%]}"
    local hy2_pass_yaml hy2_obfs_yaml ss_pass_yaml clash_mlkem=false clash_mlkem_rc
    local _hy2_eff_pass='' _hy2_eff_obfs='' _hy2_eff_user=''
    local clash_ns1 clash_ns2 clash_country
    local _clash_standalone_nodes_tmp='' _clash_standalone_groups_tmp=''
    if clash_reality_mlkem_enabled; then
        clash_mlkem=true
    else
        clash_mlkem_rc=$?
        (( clash_mlkem_rc == 1 )) || return 1
    fi
    [[ -n "$out" && "$out" == /* ]] || return 1
    # H-24: a bad Hy2 port configuration skips the Hy2 node (and warns)
    # instead of failing the whole YAML (menu 12 must not die on one
    # protocol's port problem).
    local _hy2_ports_bad=0
    if [[ "${HY2_HOP:-}" == true && ( "${MODE:-}" == *'HY2'* || "${MODE:-}" == *'ALL'* ) ]]; then
        if ! valid_hy2_clash_ports "${HY2_CLASH_PORTS:-}" || ! valid_canonical_port "${HY2_BASE_PORT:-}"; then
            msg "${YELLOW}[!] Hy2 Clash ports are invalid; skipping the Hy2 node in Clash YAML.${NC}" >&2
            _hy2_ports_bad=1
        fi
    elif [[ -n "${HY2_BASE_PORT:-}" ]] && ! valid_canonical_port "${HY2_BASE_PORT:-}"; then
        msg "${YELLOW}[!] Hy2 base port '${HY2_BASE_PORT}' is invalid; skipping the Hy2 node in Clash YAML.${NC}" >&2
        _hy2_ports_bad=1
    fi
    [[ -n "${HY2_DOMAIN:-}" ]] && S_IP="${HY2_DOMAIN:-}"
    clash_hop_port="${HY2_BASE_PORT:-443}"
    if [[ ( "${CORE:-}" != singbox || "$(hy2_impl_effective)" == 'native' ) && "${HY2_HOP:-}" == true ]]; then
        if [[ "${HY2_RANGE_START:-}" =~ ^[0-9]+$ ]]; then
            clash_hop_port="${HY2_RANGE_START:-}"
        elif [[ "${HY2_CLASH_PORTS:-}" =~ ^([0-9]+)(-|$) ]]; then
            clash_hop_port="${BASH_REMATCH[1]}"
        fi
    fi
    [[ -n "${HY2_DOMAIN:-}" && ( "${CORE:-}" != 'singbox' || "$(hy2_impl_effective)" == 'native' ) ]] && hy2_name='Hy2'
    ensure_abox_dir_owned "$ABOX_DIR" || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    base_real=$(python3 -I - "$ABOX_DIR" <<'PY_CLASH_REALPATH'
import os, sys
print(os.path.realpath(sys.argv[1]))
PY_CLASH_REALPATH
) || return 1
    out_real=$(python3 -I - "$out" <<'PY_CLASH_REALPATH'
import os, sys
print(os.path.realpath(sys.argv[1]))
PY_CLASH_REALPATH
) || return 1
    [[ "$out_real" == "$base_real"/* ]] || return 1
    [[ ! -L "$out" ]] || return 1
    # R9C16-01: refuse a pre-existing non-regular output target. Without
    # this, mv below moves the generated YAML inside an existing
    # directory, chmod 600 then strips the directory's traverse bit,
    # and the function still reports success with no file at $out.
    [[ ! -e "$out" || -f "$out" ]] || { msg "${RED}Refusing to write Clash config: output path exists and is not a regular file: $out${NC}" >&2; return 1; }
    tmp_out=$(mktemp "$base_real/.A-Box-clash-new.XXXXXX") || return 1
    # TRAP-7: UUID list temp file with explicit status check (no process substitution).
    local _clash_uuid_list_tmp
    _clash_uuid_list_tmp=$(umask 077; mktemp /tmp/A-Box-clash-uuid.XXXXXX) || { rm -f -- "$tmp_out"; return 1; }
    if ! write_full_uuid_list_to_file "$_clash_uuid_list_tmp"; then
        rm -f -- "$tmp_out" "$_clash_uuid_list_tmp"
        msg "${RED}UUID list unreadable or untrusted; refusing to generate incomplete Clash config.${NC}" >&2
        return 1
    fi
    # E62-NEW-01: XHTTP nodes are emitted only for UUIDs the live
    # plain XHTTP inbound actually has, and only when that inbound
    # exists at all (_xhttp_plain_live_state): ALL without a live
    # xhttp inbound (the current 3-in-1) emits no XHTTP node and
    # stays silent, a historical 4-in-1 keeps its node, and an
    # unreadable config never guess-emits from .env/registry. A
    # readable live xhttp inbound is authoritative even when its
    # client list is empty. A plain variable needs no temp-file
    # cleanup on the early returns below.
    local _xhttp_uuid_list='' _xhttp_live_rc=1 _xhttp_live_port=''
    # GPT-D: shadow XHTTP_PORT so the emitter prints the live port
    # (assigned below when the live inbound exists); the .env value
    # is only the fallback for the no-live-inbound warning path.
    local XHTTP_PORT="${XHTTP_PORT:-}"
    if [[ "${CORE:-}" == 'xray' && ( "${MODE:-}" == *'XHTTP'* || "${MODE:-}" == *'ALL'* ) ]]; then
        _xhttp_plain_live_state; _xhttp_live_rc=$?
        if (( _xhttp_live_rc == 0 )); then
            _xhttp_live_port=$(_xhttp_plain_live_port 2>/dev/null) || _xhttp_live_port=''
            _xhttp_uuid_list=$(list_xhttp_live_uuids 2>/dev/null) || _xhttp_uuid_list=''
        elif (( _xhttp_live_rc == 2 )); then
            msg "${YELLOW}[!] Live XHTTP inbound unverifiable (config unreadable); skipping XHTTP nodes in Clash YAML.${NC}" >&2
        elif [[ "${MODE:-}" == *'XHTTP'* ]]; then
            msg "${YELLOW}[!] No live plain XHTTP inbound; skipping XHTTP nodes in Clash YAML.${NC}" >&2
        fi
    else
        _xhttp_uuid_list=$(cat "$_clash_uuid_list_tmp" 2>/dev/null || true)
    fi
    # G10a CL-04: Vision mirrors the XHTTP rule above (E62-NEW-01).
    # The merged registry list is the fallback when the live state
    # cannot be read or has no vision inbound; a readable live
    # vision inbound is authoritative even when its client list is
    # empty. Without this, a UUID the live inbound rejected was
    # still published in the YAML while view_config suppressed its
    # URI/QR.
    local _vision_uuid_list=''
    if [[ "${MODE:-}" == *'VISION'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]]; then
        if ! _vision_uuid_list=$(list_vision_live_uuids 2>/dev/null); then
            _vision_uuid_list=$(cat "$_clash_uuid_list_tmp" 2>/dev/null || true)
        fi
    else
        _vision_uuid_list=$(cat "$_clash_uuid_list_tmp" 2>/dev/null || true)
    fi
    # F-11 fix: clean up tmp_out and _clash_uuid_list_tmp on every early return below.
    # H-24: the YAML password is the effective Hy2 credential
    # (login:secret for multi-user userpass), not the stale .env value.
    local _hy2_eff_pass=''
    # G10a CL-17(b): strip the sentinel ONLY when the value came from
    # hy2_effective_password (which appends exactly one); the
    # HY2_PASS fallback carries none, and a genuine HY2_PASS ending
    # in the sentinel text must survive unstripped.
    if _hy2_eff_pass=$(hy2_effective_password 2>/dev/null); then
        _hy2_eff_pass=${_hy2_eff_pass%__ABOX_TRAILING_NL_KEEP__}
    else
        _hy2_eff_pass=${HY2_PASS:-}
    fi
    hy2_pass_yaml=$(json_escape "$_hy2_eff_pass") || { rm -f -- "$tmp_out" "$_clash_uuid_list_tmp"; return 1; }
    hy2_obfs_yaml=$(json_escape "${HY2_OBFS:-}") || { rm -f -- "$tmp_out" "$_clash_uuid_list_tmp"; return 1; }
    # H-24(3): keep the raw SS password too: the single-user node
    # below is emitted from the resolved (name, password) lists.
    local _ss_eff_pass=''
    _ss_eff_pass=$(ss_effective_password 2>/dev/null || printf '%s' "${SS_PASS:-}")
    ss_pass_yaml=$(json_escape "$_ss_eff_pass") || { rm -f -- "$tmp_out" "$_clash_uuid_list_tmp"; return 1; }
    # SYD-B5 F3: reuse the view_config A3 pin gate for the YAML channel.
    # Effective fingerprint: live-certificate fingerprint when readable,
    # else the stored 64-hex fingerprint; empty means unusable.
    # L4 (A+C): for a sing-box node, a pin is not enough -- the live
    # config must still serve a hysteria2 inbound. A residual cert
    # (or a stale cached fingerprint) plus MODE still claiming HY2
    # used to resurrect a deleted node here; the publisher now asks
    # the same tri-state verdict the cert cleanup uses, and a missing
    # or unverifiable inbound withholds the node. The official-Hy2
    # node (CORE != singbox) is untouched: it has no sing-box inbound
    # to check, and must not disappear because of this gate.
    local hy2_pin_colon hy2_fp_yaml hy2_yaml_emit=false
    local _hy2_sb_live=1 _hy2_sb_state=0
    if [[ "${CORE:-}" == 'singbox' && "$(hy2_impl_effective)" != 'native' && ( "${MODE:-}" == *'HY2'* || "${MODE:-}" == *'ALL'* ) ]]; then
        _singbox_hy2_inbound_state; _hy2_sb_state=$?
        if (( _hy2_sb_state != 0 )); then
            _hy2_sb_live=0
            if (( _hy2_sb_state == 2 )); then
                msg "${YELLOW}[!] Hy2 node omitted from Clash YAML: sing-box config '${ABOX_SB_CFG:-/etc/sing-box/config.json}' is unverifiable; refusing to publish a node that cannot be confirmed live.${NC}" >&2
            else
                msg "${YELLOW}[!] Hy2 node omitted from Clash YAML: no live hysteria2 inbound in the sing-box config; refusing to publish a node with no server behind it.${NC}" >&2
            fi
        fi
    fi
    if (( _hy2_sb_live == 1 )); then
        hy2_pin_colon=$(hy2_cert_pin_colon 2>/dev/null || true)
        if [[ -n "$hy2_pin_colon" ]]; then
            hy2_fp_yaml=$(tr -d ':' <<< "$hy2_pin_colon")
        elif [[ "${HY2_CERT_SHA256_FP:-}" =~ ^[0-9A-Fa-f]{64}$ ]]; then
            hy2_fp_yaml="${HY2_CERT_SHA256_FP:-}"
            # A4: cached fingerprint in use — the live cert could not be read,
            # so this pin was NOT verified against the current certificate.
            msg "${YELLOW}[!] Hy2 pin from cached fingerprint; not verified against the current certificate.${NC}" >&2
        else
            hy2_fp_yaml=''
        fi
    else
        hy2_pin_colon=''
        hy2_fp_yaml=''
    fi
    if [[ "${MODE:-}" == *'HY2'* || "${MODE:-}" == *'ALL'* ]]; then
        if [[ -n "${HY2_DOMAIN:-}" && ( "${CORE:-}" != 'singbox' || "$(hy2_impl_effective)" == 'native' ) ]]; then
            hy2_yaml_emit=true
        elif [[ -n "$hy2_fp_yaml" ]]; then
            hy2_yaml_emit=true
        fi
    fi
    # L4: the gate above already emptied the fingerprint, so the MODE
    # branch cannot re-emit; this is belt-and-braces so a later edit
    # to the pin selection cannot resurrect the node.
    if (( _hy2_sb_live == 0 )); then hy2_yaml_emit=false; fi
    # H-24: Hy2 emission also honors the port flag (a bad port skips
    # the node even when a fingerprint is available).
    if (( _hy2_ports_bad == 1 )); then hy2_yaml_emit=false; fi
    # L6: live-first publishability (see _hy2_node_publishable): a Hy2
    # node whose live auth is deny/empty must not be emitted, whatever
    # .env HY2_PASS still says. The gate runs here, not on the
    # "deleted an inbound" boolean: a deny flip deletes no tag.
    if [[ "$hy2_yaml_emit" == true ]] && ! _hy2_node_publishable; then
        msg "${YELLOW}[!] Hy2 node not publishable (no live Hy2 inbound with usable credentials); skipping the Hy2 node in Clash YAML.${NC}" >&2
        hy2_yaml_emit=false
    fi
    # H-24: per-protocol port gates for the Clash YAML. A port is
    # skipped when it is empty or invalid (D-1): an empty port must
    # not keep the historical :-default (443/2053/8443), which would
    # emit a node pointing at a port that does not exist. Warnings
    # are plain English (precedent: the cached-fingerprint warning
    # above).
    local _vless_port_ok=1 _xhttp_port_ok=1 _ss_port_ok=1
    # G10a-15: the shared endpoint check (cf. view_config _host_ok).
    # An empty or 'N/A' LINK_IP is not a usable server address:
    # Vision / XHTTP / SS always dial LINK_IP, and Hy2 dials it too
    # unless HY2_DOMAIN is set (then the domain is the server). A
    # leg with no usable host is skipped before it is counted or
    # referenced in proxy-groups; the emitter below refuses as well.
    local _clash_host_ok=1
    [[ -n "${LINK_IP:-}" && "${LINK_IP:-}" != 'N/A' ]] || _clash_host_ok=0
    if (( _clash_host_ok == 0 )); then
        case "${MODE:-}" in
            *'VISION'*|*'XHTTP'*|*'SS'*|*'ALL'*) msg "${YELLOW}[!] Public IP is missing or 'N/A'; skipping Clash YAML nodes that dial LINK_IP.${NC}" >&2 ;;
            *'HY2'*) [[ -z "${HY2_DOMAIN:-}" ]] && msg "${YELLOW}[!] Public IP is missing or 'N/A'; skipping Clash YAML nodes that dial LINK_IP.${NC}" >&2 ;;
        esac
    fi
    # G10a-15: Hy2 without a domain dials S_IP (LINK_IP); with no
    # usable host its node would carry server: "".
    if [[ -z "${HY2_DOMAIN:-}" ]] && (( _clash_host_ok == 0 )); then hy2_yaml_emit=false; fi
    # a17-N3: whether any in-scope leg is genuinely unjudgeable for
    # want of LINK_IP. Vision / XHTTP / SS always dial LINK_IP, and
    # Hy2 does too unless HY2_DOMAIN is set (then the domain is the
    # server and the leg was judged without LINK_IP). The stale-file
    # carve-out below applies only while such a leg is in scope; when
    # every in-scope leg is LINK_IP-independent, an all-skipped render
    # means every leg was authoritatively gated dead, and the stale
    # file must still be replaced.
    local _clash_linkip_unknown=0
    if (( _clash_host_ok == 0 )); then
        case "${MODE:-}" in
            *'VISION'*|*'XHTTP'*|*'SS'*|*'ALL'*) _clash_linkip_unknown=1 ;;
            *'HY2'*) [[ -z "${HY2_DOMAIN:-}" ]] && _clash_linkip_unknown=1 ;;
        esac
    fi
    local _vision_emit=0 _xhttp_emit=0 _ss_emit=0 _vision_base_emit=0 _xhttp_base_emit=0
    # H-24(3): nodes actually emitted (multi-user lists below).
    local _hy2_emit=0
    local -a _hy2_names=() _hy2_passes=() _ss_names=() _ss_passes=()
    local -a _hy2_emit_names=() _ss_emit_names=()
    if ! valid_canonical_port "${VLESS_PORT:-}"; then
        # O1 (followup5 D-leg): warn only when a Vision node could
        # have been emitted (MODE scope, same as the emission gate
        # below); a HY2-only deploy must not warn about a port it
        # never uses. The flag still gates emission either way.
        if [[ "${MODE:-}" == *'VISION'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]]; then
            msg "${YELLOW}[!] VLESS port '${VLESS_PORT:-}' is missing or invalid; skipping Vision nodes in Clash YAML.${NC}" >&2
        fi
        _vless_port_ok=0
    fi
    if (( _xhttp_live_rc == 0 )); then
        # GPT-D: emit the live inbound's port, never the stale .env
        # value; an unresolvable live port skips the node.
        if valid_canonical_port "$_xhttp_live_port"; then
            XHTTP_PORT="$_xhttp_live_port"
        else
            msg "${YELLOW}[!] Live XHTTP port is missing or invalid; skipping XHTTP nodes in Clash YAML.${NC}" >&2
            _xhttp_port_ok=0
        fi
    elif ! valid_canonical_port "${XHTTP_PORT:-}"; then
        _xhttp_port_ok=0
    fi
    if ! valid_canonical_port "${SS_PORT:-}"; then
        # O1 (followup5 D-leg): warn only when an SS node could have
        # been emitted (MODE scope, same as the emission gate below).
        # NOTE: on a sing-box ALL overlay with an empty .env SS_PORT
        # the warning still fires (MODE matches) and the live SS node
        # on the 8443 default is still skipped from the YAML -- that
        # is the deliberate H-24 rule (an empty port must not keep
        # the historical default), not noise; fixing the underlying
        # .env persistence gap is a separate item.
        if [[ "${MODE:-}" == *'SS'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]]; then
            msg "${YELLOW}[!] SS port '${SS_PORT:-}' is missing or invalid; skipping the SS node in Clash YAML.${NC}" >&2
        fi
        _ss_port_ok=0
    fi
    # Bootstrap DNS by VPS geolocation; Chinese defaults only for CN VPS.
    clash_country=$(_detect_vps_country 2>/dev/null || true)
    clash_ns1=$(_clash_default_nameservers "$clash_country" 2>/dev/null | sed -n '1p')
    clash_ns2=$(_clash_default_nameservers "$clash_country" 2>/dev/null | sed -n '2p')
    [[ -n "$clash_ns1" && -n "$clash_ns2" ]] || { clash_ns1='1.1.1.1'; clash_ns2='8.8.8.8'; }
    _clash_standalone_nodes_tmp=$(umask 077; mktemp "$base_real/.A-Box-clash-nodes.XXXXXX") || {
        rm -f -- "$tmp_out" "$_clash_uuid_list_tmp"
        return 1
    }
    _clash_standalone_groups_tmp=$(umask 077; mktemp "$base_real/.A-Box-clash-groups.XXXXXX") || {
        rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" "$_clash_standalone_nodes_tmp"
        return 1
    }
    if ! write_clash_standalone_yaml "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"; then
        rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
            "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
        return 1
    fi
    # H-24(3): resolve the Hy2/SS node lists (name, raw password) from
    # the multi-user registries. Arrays need no temp-file cleanup.
    # A registry that EXISTS but cannot be parsed fails the whole
    # YAML (fail-closed: an untrusted user list must not silently
    # drop users); a missing registry, or fewer than two enabled
    # users, keeps the legacy single node. When a multi-user registry
    # is present but NO user's credential resolves, no node is
    # emitted for that protocol (the legacy single node would carry
    # a bare password that cannot authenticate in userpass /
    # clients-form mode); the per-user warnings above already say so.
    local _hy2_reg='' _hy2_tag='hy2-official' _hy2_core='hy2' _ss_reg='' _ss_core='xray'
    local _hy2_users_json='' _ss_users_json=''
    local _hy2_multi=0 _ss_multi=0 _hy2_count=0 _ss_count=0
    if [[ "${CORE:-}" == 'singbox' ]]; then _hy2_core='sing-box'; _hy2_tag='hy2'; _ss_core='sing-box'; fi
    if [[ "$(hy2_impl_effective)" == 'native' ]]; then _hy2_core='hy2'; _hy2_tag='hy2-official'; fi
    if [[ "$(ss_impl_effective)" == 'native' ]]; then _ss_core='shadowsocks'; fi
    _hy2_reg=$(users_reg_file "$_hy2_core" "$_hy2_tag")
    _ss_reg=$(users_reg_file "$_ss_core" 'ss')
    # G10a CL-18: only open the Hy2 registry when this export can
    # emit Hy2 at all -- a Vision-only export must not fail on a
    # leftover unreadable Hy2 registry.
    if [[ "${MODE:-}" == *'HY2'* || "${MODE:-}" == *'ALL'* ]] && [[ -e "$_hy2_reg" || -L "$_hy2_reg" ]]; then
        if ! _hy2_users_json=$(_clash_registry_users_json "$_hy2_reg" 2>/dev/null); then
            rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
                "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
            msg "${RED}Hy2 user registry unreadable; refusing to generate incomplete Clash config.${NC}" >&2
            return 1
        fi
        _hy2_count=$(printf '%s' "$_hy2_users_json" | grep -c . || true)
        if (( _hy2_count >= 2 )); then
            _hy2_multi=1
            local _u='' _uname='' _usecret='' _ulogin='' _upass=''
            while IFS= read -r _u; do
                [[ -n "$_u" ]] || continue
                _uname=$(printf '%s' "$_u" | jq -r '.name // ""' 2>/dev/null || true)
                _usecret=$(printf '%s' "$_u" | jq -r '((.secret // "") + "__ABOX_TRAILING_NL_KEEP__")' 2>/dev/null || true)
                _ulogin=$(printf '%s' "$_u" | jq -r '.login // ""' 2>/dev/null || true)
                [[ -n "$_uname" ]] || continue
                [[ -n "$_ulogin" ]] || _ulogin="$_uname"
                if ! _clash_hy2_user_password "$_ulogin" "$_usecret" "$_hy2_count" "${CORE:-}" 2>/dev/null; then
                    msg "${YELLOW}[!] Skipping Hy2 user '$_uname': no usable credential.${NC}" >&2
                    continue
                fi
                # a17-N4 (G10a CL-17a): the password arrives in
                # _clash_hy2_upass (the function is called directly,
                # never in $(...)); the sentinel was already stripped
                # inside it, in every branch that carries one. No
                # strip here: a genuine password ending in the
                # sentinel text must survive.
                _upass="$_clash_hy2_upass"
                _hy2_names+=("$_uname")
                _hy2_passes+=("$_upass")
            done <<< "$_hy2_users_json"
        fi
    fi
    # G10a CL-18: same as Hy2 above -- only open the SS registry when
    # this export can emit SS at all.
    if [[ "${MODE:-}" == *'SS'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]] && [[ -e "$_ss_reg" || -L "$_ss_reg" ]]; then
        if ! _ss_users_json=$(_clash_registry_users_json "$_ss_reg" 2>/dev/null); then
            rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
                "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
            msg "${RED}SS user registry unreadable; refusing to generate incomplete Clash config.${NC}" >&2
            return 1
        fi
        _ss_count=$(printf '%s' "$_ss_users_json" | grep -c . || true)
        if (( _ss_count >= 2 )); then
            _ss_multi=1
            local _u='' _uname='' _upass=''
            while IFS= read -r _u; do
                [[ -n "$_u" ]] || continue
                _uname=$(printf '%s' "$_u" | jq -r '.name // ""' 2>/dev/null || true)
                [[ -n "$_uname" ]] || continue
                if ! _upass=$(ss_effective_password_for_user "$_uname" 2>/dev/null); then
                    msg "${YELLOW}[!] Skipping SS user '$_uname': no usable credential.${NC}" >&2
                    continue
                fi
                _ss_names+=("$_uname")
                _ss_passes+=("$_upass")
            done <<< "$_ss_users_json"
        fi
    fi
    if (( _hy2_multi == 0 )); then _hy2_names=('main'); _hy2_passes=("$_hy2_eff_pass"); fi
    if (( _ss_multi == 0 )); then _ss_names=('main'); _ss_passes=("$_ss_eff_pass"); fi
    {
        cat <<EOF_CLASH
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: true

dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - ${clash_ns1}
    - ${clash_ns2}
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "*.internal"
    - "*.example"
    - "localhost"
    - "time.apple.com"
    - "captive.apple.com"
    - "detectportal.firefox.com"
    - "msftconnecttest.com"
    - "www.msftconnecttest.com"
    - "msftncsi.com"
    - "www.msftncsi.com"
    - "connectivitycheck.platform.hicloud.com"
    - "connectivitycheck.gstatic.com"
    - "ntp.tencent.com"
  nameserver:
    - https://dns.google/dns-query
    - https://cloudflare-dns.com/dns-query
  fallback:
    - tls://8.8.4.4
    - tls://1.1.1.1

proxies:
EOF_CLASH
        if [[ "${MODE:-}" == *'VISION'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]] && (( _vless_port_ok == 1 )) && (( _clash_host_ok == 1 )); then
            while IFS= read -r client_uuid; do
                [[ -n "$client_uuid" ]] || continue
                _vision_emit=1
                if [[ "$client_uuid" == "${UUID:-}" ]]; then proxy_name='Vision'; _vision_base_emit=1; else proxy_name="Vision-$client_uuid"; fi
                emit_mihomo_vless_proxy_block vision "$proxy_name" "$client_uuid" "$clash_mlkem"
            done <<< "$_vision_uuid_list"
        fi
        if [[ "${CORE:-}" == 'xray' && ( "${MODE:-}" == *'XHTTP'* || "${MODE:-}" == *'ALL'* ) ]] && (( _xhttp_live_rc == 0 )) && (( _xhttp_port_ok == 1 )) && (( _clash_host_ok == 1 )); then
            while IFS= read -r client_uuid; do
                [[ -n "$client_uuid" ]] || continue
                _xhttp_emit=1
                if [[ "$client_uuid" == "${UUID:-}" ]]; then proxy_name='XHTTP'; _xhttp_base_emit=1; else proxy_name="XHTTP-$client_uuid"; fi
                emit_mihomo_vless_proxy_block xhttp "$proxy_name" "$client_uuid" "$clash_mlkem"
            done <<< "$_xhttp_uuid_list"
        fi
        if [[ "${MODE:-}" == *'HY2'* || "${MODE:-}" == *'ALL'* ]]; then
            if (( _hy2_ports_bad == 1 )); then
                echo '  # Hy2 omitted: port configuration invalid; refusing to emit a node with a bad port.'
            elif (( _hy2_sb_live == 0 )); then
                echo '  # Hy2 omitted: no live Hy2 inbound in the sing-box config; refusing to publish a node with no server behind it.'
            elif [[ "$hy2_yaml_emit" != true ]]; then
                echo '  # Hy2 omitted: certificate fingerprint unavailable; refusing to emit an insecure node.'
            else
                # H-24(3): one node per resolved Hy2 user. 08b-H1: the
                # old domain and == true single-node branches are gone
                # (with == true / != true they covered every value and
                # this loop was unreachable); the loop drives all four
                # templates itself (domain/IP x hop/plain), so a domain
                # no longer pins the output to one legacy node.
                # Single-user lists hold exactly the legacy pair, so
                # the single node is byte-identical to before.
                local _hy2_i=0
                for (( _hy2_i = 0; _hy2_i < ${#_hy2_names[@]}; _hy2_i++ )); do
                    if [[ "${_hy2_names[$_hy2_i]}" == 'main' ]]; then hy2_name='Hy2'; else hy2_name="Hy2-${_hy2_names[$_hy2_i]}"; fi
                    hy2_pass_yaml=$(json_escape "${_hy2_passes[$_hy2_i]}") || {
                        rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
                            "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
                        return 1
                    }
                    _hy2_emit=1
                    _hy2_emit_names+=("$hy2_name")
                    if [[ -n "${HY2_DOMAIN:-}" && ( "${CORE:-}" != 'singbox' || "$(hy2_impl_effective)" == 'native' ) ]]; then
                        if [[ "${HY2_HOP:-}" == 'true' ]]; then
                            cat <<EOF_CLASH
  - name: "$hy2_name"
    type: hysteria2
    server: "${HY2_DOMAIN:-}"
    port: $clash_hop_port
    ports: ${HY2_CLASH_PORTS:-}
    hop-interval: 30
    password: ${hy2_pass_yaml}
    alpn:
      - h3
    sni: "${HY2_DOMAIN:-}"
    obfs: salamander
    obfs-password: ${hy2_obfs_yaml}
EOF_CLASH
                        else
                            cat <<EOF_CLASH
  - name: "$hy2_name"
    type: hysteria2
    server: "${HY2_DOMAIN:-}"
    port: ${HY2_BASE_PORT:-443}
    password: ${hy2_pass_yaml}
    alpn:
      - h3
    sni: "${HY2_DOMAIN:-}"
    obfs: salamander
    obfs-password: ${hy2_obfs_yaml}
EOF_CLASH
                        fi
                    elif [[ "${HY2_HOP:-}" == 'true' ]]; then
                        cat <<EOF_CLASH
  - name: "$hy2_name"
    type: hysteria2
    server: "$S_IP"
    port: $clash_hop_port
    ports: ${HY2_CLASH_PORTS:-}
    hop-interval: 30
    password: ${hy2_pass_yaml}
    alpn:
      - h3
    skip-cert-verify: true
    fingerprint: "$hy2_fp_yaml"
    obfs: salamander
    obfs-password: ${hy2_obfs_yaml}
EOF_CLASH
                    else
                        cat <<EOF_CLASH
  - name: "$hy2_name"
    type: hysteria2
    server: "$S_IP"
    port: ${HY2_BASE_PORT:-443}
    password: ${hy2_pass_yaml}
    alpn:
      - h3
    skip-cert-verify: true
    fingerprint: "$hy2_fp_yaml"
    obfs: salamander
    obfs-password: ${hy2_obfs_yaml}
EOF_CLASH
                    fi
                done
            fi
        fi
        # L6: live-first publishability (see _ss_node_publishable): an
        # SS node whose live inbound is gone (or has no usable
        # credential) must not be emitted from stale .env/MODE state.
        if [[ "${MODE:-}" == *'SS'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]] && (( _ss_port_ok == 1 )) && (( _clash_host_ok == 1 )) && _ss_node_publishable; then
            # H-24(3): one node per resolved SS user; the single-user
            # list holds exactly the legacy pair, so the single node
            # is byte-identical to before.
            local _ss_i=0 _ss_node_name=''
            for (( _ss_i = 0; _ss_i < ${#_ss_names[@]}; _ss_i++ )); do
                if [[ "${_ss_names[$_ss_i]}" == 'main' ]]; then _ss_node_name='SS'; else _ss_node_name="SS-${_ss_names[$_ss_i]}"; fi
                ss_pass_yaml=$(json_escape "${_ss_passes[$_ss_i]}") || {
                    rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
                        "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
                    return 1
                }
                _ss_emit=1
                _ss_emit_names+=("$_ss_node_name")
                cat <<EOF_CLASH
  - name: "$_ss_node_name"
    type: ss
    server: "${LINK_IP:-}"
    port: ${SS_PORT:-8443}
    cipher: 2022-blake3-aes-128-gcm
    password: ${ss_pass_yaml}
    udp: true
    smux:
      enabled: false
EOF_CLASH
            done
        fi
        cat -- "$_clash_standalone_nodes_tmp" || {
            rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
                "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
            return 1
        }
        cat <<EOF_CLASH

proxy-groups:
  - name: PROXY
    type: select
    proxies:
EOF_CLASH
        # H-24: proxy-groups list only nodes actually emitted above
        # (emission flags), never MODE alone: a skipped protocol must
        # not leave a dangling group entry. The base names are listed
        # only when the base node itself was emitted: with UUID empty
        # (or absent from the list) only suffixed nodes exist, so the
        # base name must not appear.
        (( _vision_base_emit == 1 )) && echo '      - Vision'
        (( _xhttp_base_emit == 1 )) && echo '      - XHTTP'
        # E62-NEW-01 (candidate B) + G10a CL-04: Vision entries come
        # from the live Vision inbound list, XHTTP entries from the
        # live XHTTP inbound list, matching the node loops above; a
        # shared loop would re-advertise live-absent UUIDs in the group.
        while IFS= read -r client_uuid; do
            [[ -n "$client_uuid" && "$client_uuid" != "${UUID:-}" ]] || continue
            (( _vision_emit == 1 )) && echo "      - Vision-$client_uuid"
        done <<< "$_vision_uuid_list"
        while IFS= read -r client_uuid; do
            [[ -n "$client_uuid" && "$client_uuid" != "${UUID:-}" ]] || continue
            (( _xhttp_emit == 1 )) && echo "      - XHTTP-$client_uuid"
        done <<< "$_xhttp_uuid_list"
        # H-24(3): list exactly the Hy2/SS nodes emitted above.
        for proxy_name in "${_hy2_emit_names[@]}"; do echo "      - $proxy_name"; done
        for proxy_name in "${_ss_emit_names[@]}"; do echo "      - $proxy_name"; done
        cat -- "$_clash_standalone_groups_tmp" || {
            rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
                "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
            return 1
        }
        cat <<EOF_CLASH
      - DIRECT

rules:
  - MATCH,PROXY
EOF_CLASH
    } > "$tmp_out" || {
        rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
            "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
        return 1
    }
    # H-24: fail-closed on an empty export. When every protocol was
    # skipped (e.g. MODE=HY2 with an incomplete port-hop state), the
    # YAML would contain no proxies at all: refuse to emit an empty
    # client config instead of writing a useless file. This keeps the
    # self-test's 'client export accepted incomplete port-hop state'
    # assertion (rc=1, no file) while the per-protocol skip still
    # applies whenever at least one other node is emitted.
    # R60-M3: the emptiness test reads the groups file, not the nodes
    # file: the renderer writes "# ..." comments into the nodes file
    # for omitted nodes (P6 Reality-key failures, unreadable sources)
    # and exits 0, so a comment-only nodes file is non-empty while no
    # proxy was emitted; the groups file is written only when a real
    # node is emitted.
    if (( _vision_emit == 0 )) && (( _xhttp_emit == 0 )) && (( _hy2_emit == 0 )) && (( _ss_emit == 0 )) && [[ ! -s "$_clash_standalone_groups_tmp" ]]; then
        # G10a-08: the stale-file exception is no longer Hy2-only.
        # Every skip that reaches this point is a deliberate gate
        # decision, not a read failure: an unreadable UUID list or
        # registry and a standalone-YAML failure all return 1 before
        # the render, and the live gates (SS inbound confirmed gone,
        # empty registry list, bad port, missing fingerprint) are
        # authoritative state. So when a stale YAML already sits at
        # $out, discarding tmp_out would leave that file publishing
        # ghost nodes: install the generated (empty) file instead so
        # the refresh actually removes them. A fresh path with no
        # file keeps the refusal: there is nothing stale to replace.
        # (The Hy2/sing-box live gate that used to be the only
        # exception is now one instance of this rule.)
        # G10a-15: the one carve-out is an unusable host. A missing
        # LINK_IP means the render lacked the input to judge the
        # LINK_IP legs at all -- a read failure, not a deliberate
        # "the node is gone" decision -- so the stale file is kept
        # (the last good export) instead of being replaced with an
        # empty one. The next refresh with a known host removes the
        # dead nodes then.
        # a17-N3: the carve-out covers only legs that actually depend
        # on the missing LINK_IP (_clash_linkip_unknown). A domain
        # Hy2 leg needs no LINK_IP and was judged dead by the live
        # gate above; when no LINK_IP-dependent leg is in scope, the
        # stale file is replaced exactly as when the host is known.
        local _clash_stale_replace=0
        if [[ -f "$out" ]] && (( _clash_host_ok == 1 )); then
            _clash_stale_replace=1
        elif [[ -f "$out" ]] && (( _clash_linkip_unknown == 0 )) && [[ -n "${MODE:-}" ]]; then
            _clash_stale_replace=1
        fi
        if (( _clash_stale_replace == 1 )); then
            msg "${YELLOW}[!] All protocols were skipped; replacing the stale Clash YAML with the current (empty) output so the removed node stops being published.${NC}" >&2
        else
            msg "${YELLOW}[!] All protocols were skipped; refusing to emit a Clash YAML with no proxies.${NC}" >&2
            rm -f -- "$tmp_out" "$_clash_uuid_list_tmp" \
                "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
            return 1
        fi
    fi
    rm -f -- "$_clash_uuid_list_tmp" \
        "$_clash_standalone_nodes_tmp" "$_clash_standalone_groups_tmp"
    chmod 600 "$tmp_out" || { rm -f -- "$tmp_out"; return 1; }
    [[ $EUID -eq 0 ]] && chown root:root "$tmp_out" || true
    [[ -d "$out" ]] && { rm -f -- "$tmp_out"; return 1; }
    mv -f -- "$tmp_out" "$out" || { rm -f -- "$tmp_out"; return 1; }
    chmod 600 "$out" || return 1
    printf '%s\n' "$out"
}
# U14 (D1): write a single-user Mihomo YAML for one user/node only.
# Same version gate (clash_reality_mlkem_enabled) and the same node data
# as write_clash_yaml, via the shared emit_mihomo_vless_proxy_block, so
# the per-user file agrees with the full YAML field for field. Only the
# requested user's UUID is emitted; other users' credentials never appear.
# Import the file directly in a Mihomo client (local file import); the
# raw vless:// links / QR codes are NOT a complete Mihomo delivery.
# $1 = uuid (default ${UUID:-}); $2 = out path (default
# ${MIHOMO_USER_YAML_PATH:-$ABOX_DIR/A-Box-mihomo-single.yaml}).
# Prints the output path on stdout. Returns 1 on bad uuid / bad path /
# gate or write failure; returns 2 when the node has no VLESS leg to
# deliver (preflight: nothing to write, no file is left behind).
# No public subscription service is created; the file is local-only, 600.
# G10a-10: shared live-inbound membership for the VLESS legs, used
# by view_config (URI, QR and JSON all fold the verdict into the
# _vless_ok / _xhttp_ok flags). $1 = leg (vision|xhttp), $2 = uuid.
# Tri-state: 0 the UUID is a member of the live inbound, 1
# authoritatively absent (the live inbound is readable and the UUID
# is not in it -- a readable inbound is authoritative even when its
# client list is empty), 2 unverifiable (no live inbound for the leg
# or the live config unreadable: not deployed yet, or a read failure).
# Callers fail OPEN on 2: the .env-driven link is the only thing a
# not-yet-deployed stack has. There is deliberately no registry
# fallback here (unlike _mihomo_xhttp_uuid_deliverable below): the
# registry cannot prove the live server will accept the credential.
_vless_live_uuid_member() {
    local _leg="$1" _uuid="$2" _live=''
    case "$_leg" in
        vision) _live=$(list_vision_live_uuids 2>/dev/null) || return 2 ;;
        xhttp) _live=$(list_xhttp_live_uuids 2>/dev/null) || return 2 ;;
        *) return 2 ;;
    esac
    [[ -n "$_live" ]] || return 1
    # a17-N1: compare with shell builtins: the old grep -qxF put the
    # full VLESS UUID into an external process's argv (ps-visible;
    # same class as G-N10). A line-by-line [[ == ]] match is exact
    # (the quoted right side is a literal, never a glob) and keeps the
    # UUID in-process.
    local _l=''
    while IFS= read -r _l; do
        [[ "$_l" == "$_uuid" ]] && return 0
    done <<< "$_live"
    return 1
}
# R60-M2: is this UUID deliverable as an XHTTP node in the
# single-user file? Tri-state: 0 deliverable, 1 authoritatively
# absent (live list readable and the UUID is not in it, or the
# merged-registry fallback readable and the UUID is not in it),
# 2 unverifiable (live unreadable AND the registry unreadable).
# Callers must not treat 2 as "absent": a read failure must not
# withdraw the stale file (G10a-08).
_mihomo_xhttp_uuid_deliverable() {
    local _uuid="$1" _live='' _reg_tmp='' _reg_list='' _l=''
    if _live=$(list_xhttp_live_uuids 2>/dev/null); then
        # Live inbound readable: authoritative even when empty.
        [[ -n "$_live" ]] || return 1
        # a17-N1 (G10a CL-05): compare with shell builtins, like
        # _vless_live_uuid_member: the old grep -qxF put the full
        # VLESS UUID into an external process's argv (ps-visible).
        while IFS= read -r _l; do
            [[ "$_l" == "$_uuid" ]] && return 0
        done <<< "$_live"
        return 1
    fi
    # Live unreadable / no inbound: merged-registry fallback.
    _reg_tmp=$(umask 077; mktemp /tmp/A-Box-mihomo-single-uuid.XXXXXX) || return 2
    if ! write_full_uuid_list_to_file "$_reg_tmp" 2>/dev/null; then
        rm -f -- "$_reg_tmp"
        return 2
    fi
    # G10a CL-16: a read failure of the registry list is unverifiable
    # (rc 2), never authoritative absence (rc 1): the old grep folded
    # its rc 2 into the else branch, and the caller then deleted the
    # last good single-user YAML on a read error.
    # GPT re-review (2026-12-03): the -r check above does not catch
    # a failure to OPEN the file for the loop below (a redirect
    # failure skips the loop body and falls through to rc 1). Read
    # the list with a checked assignment instead: a failed read is
    # rc 2, and the comparison then runs on the in-memory list.
    [[ -r "$_reg_tmp" ]] || { rm -f -- "$_reg_tmp"; return 2; }
    _reg_list=$(cat -- "$_reg_tmp" 2>/dev/null) || { rm -f -- "$_reg_tmp"; return 2; }
    while IFS= read -r _l; do
        if [[ "$_l" == "$_uuid" ]]; then
            rm -f -- "$_reg_tmp"
            return 0
        fi
    done <<< "$_reg_list"
    rm -f -- "$_reg_tmp"
    return 1
}

write_mihomo_user_yaml() {
    local _uuid="${1:-${UUID:-}}" out="${2:-${MIHOMO_USER_YAML_PATH:-$ABOX_DIR/A-Box-mihomo-single.yaml}}"
    local clash_mlkem=false clash_mlkem_rc tmp_out out_real base_real
    local _has_vision=0 _has_xhttp=0 _emit_rc=0
    local XHTTP_PORT="${XHTTP_PORT:-}" # GPT-D: live-port shadow, see below
    local _xhttp_veto_unverifiable=0 _vision_veto_unverifiable=0 _dx_rc=0 _dv_rc=0
    # S1-NEW-06: the UUID gate lives below the stale-file removal, not
    # here: a UUID-less node (Hy2-only .env has UUID="") must still reach
    # the removal branch, or its dead single-user file is never cleaned.
    if clash_reality_mlkem_enabled; then
        clash_mlkem=true
    else
        clash_mlkem_rc=$?
        (( clash_mlkem_rc == 1 )) || return 1
    fi
    [[ -n "$out" && "$out" == /* ]] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    ensure_abox_dir_owned "$ABOX_DIR" || return 1
    base_real=$(python3 -I - "$ABOX_DIR" <<'PY_CLASH_REALPATH'
import os, sys
print(os.path.realpath(sys.argv[1]))
PY_CLASH_REALPATH
) || return 1
    out_real=$(python3 -I - "$out" <<'PY_CLASH_REALPATH'
import os, sys
print(os.path.realpath(sys.argv[1]))
PY_CLASH_REALPATH
) || return 1
    [[ "$out_real" == "$base_real"/* ]] || return 1
    [[ ! -L "$out" ]] || return 1
    [[ ! -e "$out" || -f "$out" ]] || { msg "${RED}Refusing to write Mihomo config: output path exists and is not a regular file: $out${NC}" >&2; return 1; }
    # Nothing to deliver unless a VLESS Reality leg exists for this node.
    # R60-M1: same per-protocol port gates as write_clash_yaml (H-24):
    # an empty or invalid port must not keep the historical :-default
    # (443/2053) and emit a node pointing at a port that does not exist.
    if [[ "${MODE:-}" == *'VISION'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]]; then
        if valid_canonical_port "${VLESS_PORT:-}"; then
            _has_vision=1
        else
            msg "${YELLOW}[!] VLESS port '${VLESS_PORT:-}' is missing or invalid; skipping Vision node in Mihomo single-user YAML.${NC}" >&2
        fi
    fi
    if [[ "${CORE:-}" == 'xray' && ( "${MODE:-}" == *'XHTTP'* || "${MODE:-}" == *'ALL'* ) ]]; then
        # Plain XHTTP exists only when the live config has the exact
        # inbound (historical 4-in-1 included); ALL alone does not
        # imply it, and an unreadable config must not guess-emit.
        local _xhttp_live_rc=1
        _xhttp_plain_live_state; _xhttp_live_rc=$?
        if (( _xhttp_live_rc == 2 )); then
            msg "${YELLOW}[!] Live XHTTP inbound unverifiable (config unreadable); skipping XHTTP node in Mihomo single-user YAML.${NC}" >&2
            _xhttp_veto_unverifiable=1
        elif (( _xhttp_live_rc == 1 )); then
            if [[ "${MODE:-}" == *'XHTTP'* ]]; then
                msg "${YELLOW}[!] No live plain XHTTP inbound; skipping XHTTP node in Mihomo single-user YAML.${NC}" >&2
            fi
        elif XHTTP_PORT=$(_xhttp_plain_live_port 2>/dev/null) && valid_canonical_port "$XHTTP_PORT"; then
            # GPT-D: emit the live inbound's port, not the .env value.
            _has_xhttp=1
        else
            msg "${YELLOW}[!] Live XHTTP port is missing or invalid; skipping XHTTP node in Mihomo single-user YAML.${NC}" >&2
        fi
    fi
    # S1-Low-1 (final-round follow-up): a deploy with no VLESS leg (SS /
    # HY2-only / ...) must not leave a stale single-user file behind: the
    # file can only ever hold Vision / XHTTP nodes, so any content in it
    # is dead the moment this node has no such leg. Reached only after
    # the symlink / non-regular guards above, so $out here is either
    # absent or a regular file under $ABOX_DIR. Best-effort: a removal
    # failure must not fail the deploy (the file is advisory only).
    if (( _has_vision == 0 && _has_xhttp == 0 && _xhttp_veto_unverifiable == 0 )) && [[ -f "$out" ]]; then
        rm -f -- "$out" 2>/dev/null || true
    fi
    # O1 (final round): a node with no VLESS leg at all (Hy2-only /
    # SS-only) has nothing to deliver -- return 2 (the caller stays
    # silent) BEFORE the UUID gate. Hy2-only .env carries UUID="", so
    # the gate below returned 1 and every menu-4 deploy printed a
    # spurious "single-user Mihomo generation failed" warning. An
    # unverifiable XHTTP veto keeps the old path (stale file kept).
    if (( _has_vision == 0 && _has_xhttp == 0 && _xhttp_veto_unverifiable == 0 )); then
        # GPT re-review: if the stale-file removal above failed, the
        # dead file is still there -- warn (rc 1) instead of silence.
        [[ -f "$out" ]] && return 1
        return 2
    fi
    # S1-NEW-06: UUID gate (moved down from the top of this function so
    # the removal above still runs for a UUID-less no-leg node). Still
    # returns 1 on a bad UUID, so the caller warning is unchanged; the
    # removal above already ran under the path guards, so $out here is
    # either absent or a regular file under $ABOX_DIR.
    [[ -n "$_uuid" ]] || return 1
    [[ "$_uuid" =~ ^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$ ]] || return 1
    # G10a CL-04: the Vision leg follows the same live-inbound
    # authority as the XHTTP leg below (and view_config): only an
    # authoritative absence (rc 1) withdraws the node. An
    # unverifiable state (rc 2: no live inbound, unreadable config,
    # not deployed yet) keeps the old .env-driven behaviour -- the
    # predecessor's rc-2 skip broke the self-test isolation block
    # (live unreadable by design) and contradicted view_config,
    # which hides only on rc 1.
    if (( _has_vision == 1 )); then
        _vless_live_uuid_member vision "$_uuid"; _dv_rc=$?
        if (( _dv_rc == 1 )); then
            msg "${YELLOW}[!] Vision client is not in the live Vision inbound; skipping Vision node in Mihomo single-user YAML.${NC}" >&2
            _has_vision=0
        elif (( _dv_rc != 0 )); then
            msg "${YELLOW}[!] Vision client list unverifiable; keeping the .env-driven Vision node in Mihomo single-user YAML.${NC}" >&2
        fi
    fi
    # R60-M2: the XHTTP leg follows the full export's live-list
    # authority (E62-NEW-01 in write_clash_yaml). The check is
    # tri-state: 0 deliverable, 1 authoritatively absent, 2
    # unverifiable. Only the authoritative veto withdraws the stale
    # file below: a read failure must not delete the last good copy.
    if (( _has_xhttp == 1 )); then
        _mihomo_xhttp_uuid_deliverable "$_uuid"; _dx_rc=$?
        if (( _dx_rc == 1 )); then
            msg "${YELLOW}[!] XHTTP client is not in the live XHTTP inbound; skipping XHTTP node in Mihomo single-user YAML.${NC}" >&2
            _has_xhttp=0
        elif (( _dx_rc != 0 )); then
            msg "${YELLOW}[!] XHTTP client list unverifiable; skipping XHTTP node in Mihomo single-user YAML.${NC}" >&2
            _has_xhttp=0
            _xhttp_veto_unverifiable=1
        fi
    fi
    if (( _has_vision == 0 && _has_xhttp == 0 )); then
        # G10a-08: the member check above can clear the last leg
        # after the S1-Low-1 removal already ran (it only runs when
        # no leg was configured at all). With no leg left, any
        # content in the file is dead: remove it so the return-2
        # header promise ("no file is left behind") holds. An
        # unverifiable veto is the exception: keep the stale file,
        # it may still be the last good copy.
        if (( _xhttp_veto_unverifiable == 0 && _vision_veto_unverifiable == 0 )) && [[ -f "$out" ]]; then
            rm -f -- "$out" 2>/dev/null || true
        fi
        return 2
    fi
    tmp_out=$(mktemp "$base_real/.A-Box-mihomo-single-new.XXXXXX") || return 1
    {
        cat <<EOF_MIHOMO_SINGLE
# A-Box single-user Mihomo config: only this user's Vision / XHTTP node.
# Import this file directly in a Mihomo client (local file import).
# Do not scan single vless:// links for Mihomo: they carry no
# reality-opts, and on Xray >= v26.9.8 the handshake needs
# support-x25519mlkem768, which is set below from the installed version.
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: true

proxies:
EOF_MIHOMO_SINGLE
        if (( _has_vision == 1 )); then emit_mihomo_vless_proxy_block vision 'Vision' "$_uuid" "$clash_mlkem" || _emit_rc=1; fi
        if (( _has_xhttp == 1 )); then emit_mihomo_vless_proxy_block xhttp 'XHTTP' "$_uuid" "$clash_mlkem" || _emit_rc=1; fi
        cat <<EOF_MIHOMO_SINGLE
proxy-groups:
  - name: PROXY
    type: select
    proxies:
EOF_MIHOMO_SINGLE
        (( _has_vision == 1 )) && echo '      - Vision'
        (( _has_xhttp == 1 )) && echo '      - XHTTP'
        cat <<EOF_MIHOMO_SINGLE
      - DIRECT

rules:
  - MATCH,PROXY
EOF_MIHOMO_SINGLE
    } > "$tmp_out" || { rm -f -- "$tmp_out"; return 1; }
    (( _emit_rc == 0 )) || { rm -f -- "$tmp_out"; return 1; }
    chmod 600 "$tmp_out" || { rm -f -- "$tmp_out"; return 1; }
    [[ $EUID -eq 0 ]] && chown root:root "$tmp_out" || true
    _abox_mv_replace "$tmp_out" "$out" || { rm -f -- "$tmp_out"; return 1; }
    chmod 600 "$out" || return 1
    printf '%s\n' "$out"
}

ensure_qrencode() {
    command -v qrencode >/dev/null 2>&1 && return 0
    [[ -n "${_QR_ENSURED:-}" ]] && return 1
    _QR_ENSURED=1
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -y -q >/dev/null 2>&1 || true
        apt-get -y install qrencode >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
        dnf -y install qrencode >/dev/null 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
        yum -y install qrencode >/dev/null 2>&1 || true
    elif command -v apk >/dev/null 2>&1; then
        # Alpine <=3.18 ships the qrencode CLI in libqrencode itself;
        # >=3.19 splits it into libqrencode-tools. Try both.
        apk add --no-cache libqrencode-tools >/dev/null 2>&1 || apk add --no-cache libqrencode >/dev/null 2>&1 || true
    fi
    command -v qrencode >/dev/null 2>&1
}
generate_qr() {
    local url=$1
    ensure_qrencode || true
    if command -v qrencode >/dev/null 2>&1; then
        printf '\n%s\n' "${CYAN}$(tr_msg generate_qr_scan_banner)${NC}"
        printf '%s' "$url" | qrencode -s 1 -m 2 -t UTF8
        printf '%s\n\n' "${CYAN}==========================================================${NC}"
    elif [[ -z "${_QR_MISSING_WARNED:-}" ]]; then
        _QR_MISSING_WARNED=1
        msg "${YELLOW}[!] $(tr_msg generate_qr_qrencode_missing)${NC}"
        msg "${YELLOW}    Debian/Ubuntu: sudo apt install -y qrencode${NC}"
        msg "${YELLOW}    Rocky/Alma/Fedora: sudo dnf install -y qrencode${NC}"
        msg "${YELLOW}    Alpine: sudo apk add libqrencode-tools (<=3.18: libqrencode)${NC}"
    fi
}


build_hy2_uri_endpoint() {
    local raw="${HY2_URI_PORTS:-}" range
    if [[ -z "$raw" ]]; then
        if [[ "${HY2_HOP:-false}" == true && "${HY2_HOP_IMPL:-none}" == manual && "${HY2_BASE_PORT:-}" =~ ^[0-9]+$ && "${HY2_RANGE_START:-}" =~ ^[0-9]+$ && "${HY2_RANGE_END:-}" =~ ^[0-9]+$ ]]; then
            range="${HY2_RANGE_START}-${HY2_RANGE_END}"
            raw="${HY2_BASE_PORT},${range}"
        else
            raw="${HY2_BASE_PORT:-443}"
        fi
    fi
    valid_hy2_uri_ports "$raw" || return 1
    printf '%s\t%s\n' "$raw" ''
}

# E19: build the hysteria2:// standalone URL from live state — the same
# shape view_config emits (same pin rule, same branch order). $1 = auth
# password (raw), $2 = obfs password (raw), $3 = host override (IP or
# domain; default HY2_DOMAIN, else LINK_IP/F_IP). $4 = optional username:
# when given, emit the user:pass composite the server expects under
# userpass auth (a bare password is a dead link there); when empty,
# emit the bare password (password auth, and all pre-existing callers).
# Prints the URL on stdout; returns 1 when no usable link can be built (missing secrets,
# bad port endpoint, or the SYD-B4 A3 pin refusal: no pin and (no domain
# or sing-box core)). Callers register the result with
# register_standalone_link; the link file is 600 and may carry the real
# obfs password, like the other standalone links carry real secrets.
hy2_standalone_url() {
    local _pass="${1:-}" _obfs="${2:-}" _host="${3:-}" _user="${4:-}" _port='' _qp='' _pin='' _pe='' _he='' _oe='' _de='' _ui=''
    [[ -n "$_pass" && -n "$_obfs" ]] || return 1
    IFS=$'\t' read -r _port _qp < <(build_hy2_uri_endpoint 2>/dev/null || true) || return 1
    [[ -n "$_port" ]] || return 1
    if [[ -z "$_host" ]]; then
        if [[ -n "${HY2_DOMAIN:-}" ]]; then _host="$HY2_DOMAIN";
        elif [[ -n "${LINK_IP:-}" ]]; then _host="$LINK_IP";
        # S2-NEW-12 follow-up 5: LINK_IP/F_IP are unset in a
        # fresh-deploy process, so the SILENT Hy2 sub-deploy's
        # register step could build no host and never created
        # hy2.link; GLOBAL_PUBLIC_IP is set by pre_install_setup
        # before any deployer runs, so it is the live host here.
        elif [[ -n "${GLOBAL_PUBLIC_IP:-}" ]]; then _host="$GLOBAL_PUBLIC_IP";
        else _host="${F_IP:-}"; fi
    fi
    [[ -n "$_host" && "$_host" != 'N/A' ]] || return 1
    if [[ "$_host" == *:* && "$_host" != \[*\] ]]; then _host="[$_host]"; fi
    _pin=$(hy2_cert_pin_colon 2>/dev/null || true)
    if [[ -z "$_pin" && "${HY2_CERT_SHA256_FP:-}" =~ ^[0-9A-Fa-f]{64}$ ]]; then
        _pin=$(sed 's/\(..\)/\1:/g; s/:$//' <<< "${HY2_CERT_SHA256_FP}")
    fi
    _pe=$(urlencode "$_pin")
    # SYD-B4 A3 (same rule as view_config): a pin branch with no usable
    # pin refuses this link only.
    if [[ -z "$_pe" ]] && [[ -z "${HY2_DOMAIN:-}" || ( "${CORE:-}" == 'singbox' && "$(hy2_impl_effective)" != 'native' ) ]]; then return 1; fi
    _he=$(urlencode "$_pass"); _oe=$(urlencode "$_obfs"); _de=$(urlencode "${HY2_DOMAIN:-}")
    # FUP4: userpass auth needs the composite userinfo; password auth
    # (and every pre-existing 3-arg caller) keeps the bare password.
    _ui="$_he"
    [[ -n "$_user" ]] && _ui="$(urlencode "$_user"):$_he"
    if [[ -n "${HY2_DOMAIN:-}" && ( "${CORE:-}" != 'singbox' || "$(hy2_impl_effective)" == 'native' ) ]]; then
        printf 'hysteria2://%s@%s:%s/?%ssni=%s&obfs=salamander&obfs-password=%s#Hy2' "$_ui" "$_host" "$_port" "$_qp" "$_de" "$_oe"
    elif [[ -n "${HY2_DOMAIN:-}" ]]; then
        printf 'hysteria2://%s@%s:%s/?%sinsecure=1&pinSHA256=%s&obfs=salamander&obfs-password=%s#Hy2' "$_ui" "$_host" "$_port" "$_qp" "$_pe" "$_oe"
    else
        printf 'hysteria2://%s@%s:%s/?%ssni=localhost&insecure=1&pinSHA256=%s&obfs=salamander&obfs-password=%s#Hy2' "$_ui" "$_host" "$_port" "$_qp" "$_pe" "$_oe"
    fi
}


# Registered standalone links, shown with a QR per URI. Usable without
# .env: the files are self-contained (title line + URI lines).
show_standalone_links() {
    if [[ -d "${ABOX_DIR:-/etc/ddr}/standalone-links.d" ]]; then
        local _lf _lt _lu _shown_sa=0
        for _lf in "${ABOX_DIR:-/etc/ddr}/standalone-links.d"/*.link; do
            [[ -f "$_lf" ]] || continue
            if (( ! _shown_sa )); then
                msg "${YELLOW}$(tr_msg show_standalone_links_title)${NC}"
                _shown_sa=1
            fi
            _lt=$(sed -n '1p' "$_lf")
            msg "${BOLD}${CYAN}── ${_lt}${NC}"
            while IFS= read -r _lu; do
                [[ -n "$_lu" ]] || continue
                msg "${GREEN}${_lu}${NC}"
                generate_qr "$_lu"
            done < <(sed -n '2,$p' "$_lf")
        done
    fi
}

# SYD-B3 E15: hysteria pinSHA256 is the whole-certificate SHA256
# fingerprint in colon-hex (the format hysteria validates), NOT the
# SPKI SHA256 base64 (SYD-B's claim, falsified by box matrix 2026-10-31:
# only DER-colon + insecure + SNI=localhost dials through). An explicit
# path argument overrides the CORE-based certificate resolution; the
# caller falls back to the stored .env fingerprint only when the
# certificate is unreadable.
hy2_cert_pin_colon() {
    local crt="${1:-}"
    if [[ -z "$crt" ]]; then
        if [[ "${CORE:-}" == 'singbox' && "$(hy2_impl_effective)" != 'native' ]]; then
            crt='/etc/sing-box/hy2.crt'
        else
            crt='/etc/hysteria/server.crt'
        fi
    fi
    [[ -f "$crt" && ! -L "$crt" ]] || return 1
    local fp
    fp=$(openssl x509 -in "$crt" -noout -fingerprint -sha256 2>/dev/null | sed 's/^[^=]*=//') || return 1
    [[ "$fp" =~ ^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$ ]] || return 1
    printf '%s' "$fp"
}

view_config() {
    local CALLER=${1:-manual}
    clear
    [[ ! -f "$ABOX_ENV" ]] && { msg "${RED}$(tr_msg view_config_no_persisted_vars)${NC}"; show_standalone_links; pause_return; return 0; }
    load_abox_env "$ABOX_ENV" || die "$(tr_msg view_config_state_file_invalid)"
    if [[ -z "${CORE:-}" || -z "${MODE:-}" ]]; then show_standalone_links; pause_return; return 0; fi
    local refreshed_ip
    refreshed_ip=$(refresh_public_ip || true)
    if [[ -n "$refreshed_ip" && "$refreshed_ip" != 'N/A' && "$refreshed_ip" != "${LINK_IP:-}" ]]; then
        LINK_IP="$refreshed_ip"
        write_env || die "$(tr_msg view_config_public_ip_changed_save_failed)"
    fi
    VISION_SNI=${VISION_SNI:-${VLESS_SNI:-}}
    XHTTP_SNI=${XHTTP_SNI:-${VLESS_SNI:-}}
    # U224: capture the global CLASH_SUB_URL before the local below
    # shadows it; otherwise ${CLASH_SUB_URL:-} at assignment time reads
    # the (empty) local and the global fallback never works.
    local _clash_sub_global="${CLASH_SUB_URL:-}"
    local F_IP="${LINK_IP:-}" S_IP VLESS_URL XHTTP_URL HY2_URL SS_URL CLASH_FILE CLASH_SUB_URL CLASH_SCHEME MIHOMO_USER_FILE _mihomo_single_rc=0
    local VISION_SNI_E XHTTP_SNI_E PUBLIC_KEY_E SHORT_ID_E HY2_PASS_E HY2_OBFS_E HY2_DOMAIN_E HY2_PIN_E HY2_URI_PORT HY2_QUERY_PREFIX _hy2_tls_json _hy2_eff_pass _sb_json_started _vless_ok _xhttp_ok _ss_ok _hy2_json_ok _host_ok _hy2_pub_ok _lm_rc _xhttp_live_rc _xhttp_live_port
    # H-24: a bad Hy2 port endpoint skips the Hy2 blocks below (and warns)
    # instead of killing the whole view (menu 12 must not die on one
    # protocol's port problem).
    IFS=$'\t' read -r HY2_URI_PORT HY2_QUERY_PREFIX < <(build_hy2_uri_endpoint) || { msg "${YELLOW}[!] Hy2 port endpoint is invalid; Hy2 links skipped in this view.${NC}"; HY2_URI_PORT=''; HY2_QUERY_PREFIX=''; }
    F_IP=$(uri_host "${LINK_IP:-}")
    [[ -z "${LINK_IP:-}" || "${LINK_IP:-}" == 'N/A' ]] && msg "${YELLOW}[!] $(tr_msg view_config_public_ip_unavailable)${NC}"
    VISION_SNI_E=$(urlencode "${VISION_SNI:-}")
    XHTTP_SNI_E=$(urlencode "${XHTTP_SNI:-}")
    PUBLIC_KEY_E=$(urlencode "${PUBLIC_KEY:-}")
    SHORT_ID_E=$(urlencode "${SHORT_ID:-}")
    # H-24: the URL userinfo carries the effective Hy2 credential
    # (login:secret for multi-user userpass); urlencode turns the ':'
    # into %3A in one pass over the composite string.
    # G10a CL-17(b): strip the sentinel ONLY when the value came from
    # hy2_effective_password (which appends exactly one); the HY2_PASS
    # fallback carries none, and a genuine HY2_PASS ending in the
    # sentinel text must survive unstripped.
    if _hy2_eff_pass=$(hy2_effective_password 2>/dev/null); then
        _hy2_eff_pass=${_hy2_eff_pass%__ABOX_TRAILING_NL_KEEP__}
    else
        _hy2_eff_pass=${HY2_PASS:-}
    fi
    HY2_PASS_E=$(urlencode "$_hy2_eff_pass")
    HY2_OBFS_E=$(urlencode "${HY2_OBFS:-}")
    HY2_DOMAIN_E=$(urlencode "${HY2_DOMAIN:-}")
    # SYD-B3 E15: pinSHA256 is the whole-certificate fingerprint in
    # colon-hex (box matrix 2026-10-31: only DER-colon + insecure=1 +
    # SNI=localhost dials through; SPKI base64 never matches).
    # Recompute from the live certificate; fall back to the stored
    # .env fingerprint (re-colonized) only when it is unreadable.
    # R25-F-S1-09: only a deployed Hy2 has a certificate to check; on a
    # Vision-only (or any non-Hy2) node the unreadable-cert warning is noise.
    if [[ "${MODE:-}" == *'HY2'* || "${MODE:-}" == *'ALL'* ]]; then
        HY2_PIN_E=$(hy2_cert_pin_colon 2>/dev/null || true)
        if [[ -z "$HY2_PIN_E" && "${HY2_CERT_SHA256_FP:-}" =~ ^[0-9A-Fa-f]{64}$ ]]; then
            HY2_PIN_E=$(sed 's/\(..\)/\1:/g; s/:$//' <<< "${HY2_CERT_SHA256_FP:-}")
            # A4: cached fingerprint in use — the live cert could not be read,
            # so this pin was NOT verified against the current certificate.
            msg "${YELLOW}[!] Hy2 pin from cached fingerprint; not verified against the current certificate.${NC}" >&2
        fi
        [[ -n "$HY2_PIN_E" ]] || msg "${YELLOW}[!] Hy2 certificate unreadable; pinSHA256 left empty.${NC}" >&2
    fi
    HY2_PIN_E=$(urlencode "${HY2_PIN_E:-}")
    # H-24: per-protocol port gates (parent decision: skip the block and
    # warn, never die the whole view). A port is skipped when it is set
    # but invalid; an empty port is invalid here because view_config
    # emits the raw value with no default (unlike the Clash YAML's
    # :-defaults). The UUID is required for the VLESS URLs as well.
    _vless_ok=1; _xhttp_ok=1; _ss_ok=1; _hy2_json_ok=1; _sb_json_started=0
    # 08c-M2: LINK_IP empty or 'N/A' is not a usable URI host (the
    # top already warned about it). The port/UUID gates alone still
    # emitted `vless://UUID@:port` or host-`N/A` links plus QR codes,
    # and the XHTTP/SS/Hy2 branches share the same F_IP. A bad host
    # clears all three F_IP gates (the SS/XHTTP JSON blocks below
    # read _ss_ok/_xhttp_ok, so they are covered too); the Hy2
    # blocks below additionally accept a usable HY2_DOMAIN instead
    # of the host.
    _host_ok=1
    [[ -z "${LINK_IP:-}" || "${LINK_IP:-}" == 'N/A' ]] && _host_ok=0
    if (( _host_ok == 0 )); then _vless_ok=0; _xhttp_ok=0; _ss_ok=0; fi
    if [[ "$MODE" == *'VISION'* || "$MODE" == *'ALL'* || "$MODE" == 'VLESS_SS' ]]; then
        if ! valid_canonical_port "${VLESS_PORT:-}" || [[ -z "${UUID:-}" ]]; then
            msg "${YELLOW}[!] VLESS port '${VLESS_PORT:-}' is invalid or UUID is missing; Vision link skipped.${NC}"
            _vless_ok=0
        fi
    fi
    _xhttp_live_rc=1
    if [[ "$CORE" == 'xray' && ( "$MODE" == *'XHTTP'* || "$MODE" == *'ALL'* ) ]]; then
        # Plain XHTTP exists only when the live config has the exact
        # inbound: new ALL (3-in-1) has none and must neither warn
        # about XHTTP_PORT nor emit a link (empty or stale port
        # alike); a historical 4-in-1 keeps its link; an unreadable
        # config must not guess-emit from .env.
        _xhttp_plain_live_state; _xhttp_live_rc=$?
        if (( _xhttp_live_rc == 2 )); then
            msg "${YELLOW}[!] Live XHTTP inbound unverifiable (config unreadable); XHTTP link skipped.${NC}"
            _xhttp_ok=0
        elif (( _xhttp_live_rc == 1 )); then
            if [[ "$MODE" == *'XHTTP'* ]]; then
                msg "${YELLOW}[!] No live plain XHTTP inbound; XHTTP link skipped.${NC}"
            fi
            _xhttp_ok=0
        elif ! _xhttp_live_port=$(_xhttp_plain_live_port 2>/dev/null) || ! valid_canonical_port "$_xhttp_live_port" || [[ -z "${UUID:-}" ]]; then
            # GPT-D: the link carries the live inbound's port; an
            # unresolvable live port emits nothing (no .env guess).
            msg "${YELLOW}[!] Live XHTTP port is invalid or UUID is missing; XHTTP link skipped.${NC}"
            _xhttp_ok=0
        fi
    fi
    if [[ "$MODE" == *'SS'* || "$MODE" == *'ALL'* || "$MODE" == 'VLESS_SS' ]]; then
        if ! valid_canonical_port "${SS_PORT:-}"; then
            msg "${YELLOW}[!] SS port '${SS_PORT:-}' is invalid; Shadowsocks link skipped.${NC}"
            _ss_ok=0
        fi
    fi
    if [[ "$MODE" == *'HY2'* || "$MODE" == *'ALL'* ]]; then
        [[ -z "$HY2_URI_PORT" ]] && _hy2_json_ok=0
        if [[ "${HY2_HOP:-}" != 'true' ]] && ! valid_canonical_port "${HY2_BASE_PORT:-443}"; then
            msg "${YELLOW}[!] Hy2 base port '${HY2_BASE_PORT:-}' is invalid; sing-box Hy2 example skipped.${NC}"
            _hy2_json_ok=0
        fi
    fi
    # L6: live-first publishability, shared with write_clash_yaml (see
    # _ss_node_publishable / _hy2_node_publishable). Folding it into
    # the _ss_ok / _hy2_json_ok flags covers every downstream block
    # that reads them (SS URL, sing-box JSON examples); the Hy2 URL
    # block below does not read _hy2_json_ok, so it gets the
    # _hy2_pub_ok conjunct as well.
    _hy2_pub_ok=1
    if [[ "$MODE" == *'SS'* || "$MODE" == *'ALL'* || "$MODE" == 'VLESS_SS' ]] && (( _ss_ok == 1 )) && ! _ss_node_publishable; then
        msg "${YELLOW}[!] SS node not publishable (no live SS inbound with usable credentials); Shadowsocks link skipped.${NC}"
        _ss_ok=0
    fi
    if [[ "$MODE" == *'HY2'* || "$MODE" == *'ALL'* ]] && ! _hy2_node_publishable; then
        msg "${YELLOW}[!] Hy2 node not publishable (no live Hy2 inbound with usable credentials); Hy2 links skipped.${NC}"
        _hy2_json_ok=0
        _hy2_pub_ok=0
    fi
    # G10a-10: live-inbound membership for the VLESS legs, matching
    # the YAML channel (XHTTP: E62-NEW-01; Vision: the same rule via
    # list_vision_live_uuids). Folding the verdict into _vless_ok /
    # _xhttp_ok covers the URI + QR blocks and the XHTTP JSON block
    # below, which all read those flags. Vision keeps the old rule
    # (only authoritative absence rc 1 hides; rc 2 unverifiable
    # keeps the .env-driven link). XHTTP is stricter: the exact
    # plain inbound must exist (_xhttp_live_rc == 0, gated above),
    # and a membership read that then fails (rc 2) hides the link
    # instead of guessing -- xhttp-enc membership never endorses a
    # plain encryption=none link.
    if [[ "$MODE" == *'VISION'* || "$MODE" == *'ALL'* || "$MODE" == 'VLESS_SS' ]] && (( _vless_ok == 1 )); then
        _vless_live_uuid_member vision "${UUID:-}"; _lm_rc=$?
        if (( _lm_rc == 1 )); then
            msg "${YELLOW}[!] UUID is not in the live Vision inbound; Vision link skipped.${NC}"
            _vless_ok=0
        fi
    fi
    if [[ "$CORE" == 'xray' && ( "$MODE" == *'XHTTP'* || "$MODE" == *'ALL'* ) ]] && (( _xhttp_live_rc == 0 )) && (( _xhttp_ok == 1 )); then
        _vless_live_uuid_member xhttp "${UUID:-}"; _lm_rc=$?
        if (( _lm_rc != 0 )); then
            msg "${YELLOW}[!] UUID is not in the live XHTTP inbound; XHTTP link skipped.${NC}"
            _xhttp_ok=0
        fi
    fi
    msg "${BLUE}======================================================================${NC}"
    msg "${BOLD}${CYAN}$(tprintf view_config_network_params_title "${MODE:-}")${NC}"
    msg "${BLUE}======================================================================${NC}"
    msg "${BOLD}$(tr_msg view_config_engine_stack_label)${NC} ${CORE:-} | ${BOLD}$(tr_msg view_config_mode_label)${NC} ${MODE:-}"
    msg "${BLUE}--------------------------------------------------------------------------------${NC}"
    msg "${YELLOW}[ $(tr_msg view_config_single_node_uri_title) ]${NC}"
    if [[ "${MODE:-}" == *'VISION'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]] && (( _vless_ok == 1 )); then
        VLESS_URL="vless://${UUID:-}@$F_IP:${VLESS_PORT:-}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=$VISION_SNI_E&fp=chrome&pbk=$PUBLIC_KEY_E&sid=$SHORT_ID_E&type=tcp#Vision"
        msg "${BOLD}${CYAN}── $(tprintf view_config_vless_vision_reality_port "${VLESS_PORT:-}")${NC}"
        msg "${GREEN}${VLESS_URL}${NC}"
        if [[ "${CORE:-}" == 'xray' ]] && [[ "$CALLER" != 'deploy' ]] && xray_reality_requires_mlkem; then
            msg "${YELLOW}$(tprintf vc_xray_mlkem_compat "$(effective_xray_version)")${NC}"
        fi
        generate_qr "$VLESS_URL"
    fi
    if [[ "${CORE:-}" == 'xray' && ( "${MODE:-}" == *'XHTTP'* || "${MODE:-}" == *'ALL'* ) ]] && (( _xhttp_live_rc == 0 )) && (( _xhttp_ok == 1 )); then
        XHTTP_URL="vless://${UUID:-}@$F_IP:${_xhttp_live_port:-}?encryption=none&security=reality&sni=$XHTTP_SNI_E&fp=chrome&pbk=$PUBLIC_KEY_E&sid=$SHORT_ID_E&type=xhttp&host=$XHTTP_SNI_E&path=%2Fxhttp&mode=stream-one#XHTTP"
        msg "${BOLD}${CYAN}── $(tprintf view_config_vless_xhttp_reality_port "${_xhttp_live_port:-}")${NC}"
        msg "${GREEN}${XHTTP_URL}${NC}"
        # L-4: pure-XHTTP mode never reaches the VISION branch above,
        # so print the ML-KEM note here too; in ALL/VISION modes the
        # VISION branch already printed it once.
        if [[ "${CORE:-}" == 'xray' ]] && [[ "$CALLER" != 'deploy' ]] && xray_reality_requires_mlkem; then
            if (( _vless_ok == 0 )) || [[ "${MODE:-}" != *'VISION'* && "${MODE:-}" != *'ALL'* && "${MODE:-}" != 'VLESS_SS' ]]; then
                msg "${YELLOW}$(tprintf vc_xray_mlkem_compat "$(effective_xray_version)")${NC}"
            fi
        fi
        generate_qr "$XHTTP_URL"
    fi
    if [[ "${MODE:-}" == *'HY2'* || "${MODE:-}" == *'ALL'* ]] && (( _hy2_pub_ok == 1 )) && [[ -n "$HY2_URI_PORT" ]] && { [[ -n "${HY2_DOMAIN:-}" ]] || (( _host_ok == 1 )); }; then
        # SYD-B4 A3: a pin branch with no usable pin refuses this link
        # only; the rest of view_config continues. Never emit an insecure
        # link with an empty pinSHA256.
        if [[ -z "$HY2_PIN_E" ]] && [[ -z "${HY2_DOMAIN:-}" || ( "${CORE:-}" == 'singbox' && "$(hy2_impl_effective)" != 'native' ) ]]; then
            msg "${RED}[!] $(tr_msg view_config_hy2_fingerprint_unavailable)${NC}"
        else
        if [[ -n "${HY2_DOMAIN:-}" && ( "${CORE:-}" != 'singbox' || "$(hy2_impl_effective)" == 'native' ) ]]; then
            HY2_URL="hysteria2://$HY2_PASS_E@${HY2_DOMAIN:-}:$HY2_URI_PORT/?${HY2_QUERY_PREFIX}sni=$HY2_DOMAIN_E&obfs=salamander&obfs-password=$HY2_OBFS_E#Hy2"
        elif [[ -n "${HY2_DOMAIN:-}" ]]; then
            HY2_URL="hysteria2://$HY2_PASS_E@${HY2_DOMAIN:-}:$HY2_URI_PORT/?${HY2_QUERY_PREFIX}insecure=1&pinSHA256=$HY2_PIN_E&obfs=salamander&obfs-password=$HY2_OBFS_E#Hy2"
        else
            HY2_URL="hysteria2://$HY2_PASS_E@$F_IP:$HY2_URI_PORT/?${HY2_QUERY_PREFIX}sni=localhost&insecure=1&pinSHA256=$HY2_PIN_E&obfs=salamander&obfs-password=$HY2_OBFS_E#Hy2"
        fi
        msg "${BOLD}${CYAN}── $(tprintf view_config_hy2_port "${HY2_URI_PORT}")${NC}"
        msg "${GREEN}${HY2_URL}${NC}"
        [[ "${HY2_HOP:-}" == 'true' ]] && msg "${YELLOW}$(tr_msg view_config_port_hop_interval_note)${NC}"
        generate_qr "$HY2_URL"
        fi
    fi
    if [[ "${MODE:-}" == *'SS'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]] && (( _ss_ok == 1 )); then
        SS_URL=$(build_ss2022_uri "$F_IP" "${SS_PORT:-}" "$(ss_effective_password 2>/dev/null || printf '%s' "${SS_PASS:-}")")
        msg "${BOLD}${CYAN}── $(tprintf view_config_ss2022_port "${SS_PORT:-}")${NC}"
        msg "${GREEN}${SS_URL}${NC}"
        generate_qr "$SS_URL"
    fi

    # 08c-M1: H-24 menu tolerance: a failed Clash YAML must not kill
    # the whole view. The writer refusing an empty config is correct
    # fail-closed; losing the mihomo YAML, the subscription refresh
    # and the return to menu over it is not. Warn and continue with
    # no Clash file; the YAML display below is guarded on it.
    CLASH_FILE=$(write_clash_yaml) || { msg "${YELLOW}[!] $(tr_msg view_config_clash_yaml_failed)${NC}"; CLASH_FILE=''; }
    MIHOMO_USER_FILE=$(write_mihomo_user_yaml 2>/dev/null) || _mihomo_single_rc=$?
    # S2-NEW-03 follow-up: menu 12 reprints the YAML from the live
    # state; refresh the subscription export alongside it so the two
    # artifacts never disagree after an add-user. Deploy callers
    # already refreshed just before this view (CALLER=deploy), so
    # only the manual reprint path refreshes here (no double refresh
    # at deploy end). Best-effort: a stale export must not fail the view.
    if [[ "$CALLER" != 'deploy' ]]; then
        refresh_subscription_after_deploy || true
    fi
    CLASH_SUB_URL="${ABOX_CLASH_SUB_URL:-${_clash_sub_global:-}}"
    if [[ -n "$CLASH_FILE" ]]; then
    msg "${BLUE}--------------------------------------------------------------------------------${NC}"
    msg "${YELLOW}[ $(tr_msg view_config_clash_full_config_title) ]${NC}"
    msg "${GREEN}Local YAML: ${CLASH_FILE}${NC}"
    msg "${YELLOW}$(tr_msg view_config_clash_import_note)${NC}"
    if [[ -n "$CLASH_SUB_URL" ]]; then
        CLASH_SCHEME="clash://install-config?url=$(urlencode "$CLASH_SUB_URL")"
        msg "${GREEN}Subscription URL: ${CLASH_SUB_URL}${NC}"
        generate_qr "$CLASH_SUB_URL"
        msg "${GREEN}Clash Verge Rev URL Scheme: ${CLASH_SCHEME}${NC}"
        generate_qr "$CLASH_SCHEME"
    else
        local _clash_launch=''
        _clash_launch=$(shortcut_primary_names 2>/dev/null | awk '{print $1; exit}' 2>/dev/null || true)
        _clash_launch=${_clash_launch:-ab}
        msg "${YELLOW}$(tprintf view_config_clash_sub_url_missing "${CLASH_FILE}")${NC}"
        msg "${CYAN}ABOX_CLASH_SUB_URL='https://example.com/A-Box-clash.yaml' ${_clash_launch}${NC}"
    fi
    fi

    if [[ -n "${MIHOMO_USER_FILE:-}" ]]; then
        msg "${YELLOW}[ $(tr_msg view_config_mihomo_single_title) ]${NC}"
        msg "${GREEN}Local YAML (this user only): ${MIHOMO_USER_FILE}${NC}"
        msg "${YELLOW}$(tr_msg view_config_mihomo_single_note)${NC}"
    elif [[ "$_mihomo_single_rc" != '2' ]]; then
        msg "${YELLOW}$(tr_msg view_config_mihomo_single_failed)${NC}"
    fi

    if [[ -n "$CLASH_FILE" ]]; then
    msg "${BLUE}--------------------------------------------------------------------------------${NC}"
    msg "${YELLOW}[ $(tr_msg view_config_clash_yaml_preview_title) ]${NC}"
    sed -n '1,220p' "$CLASH_FILE" 2>/dev/null || true
    fi

    printf '\n%s\n' "${YELLOW}--- $(tr_msg view_config_singbox_outbound_example) ---${NC}"
    if [[ "${MODE:-}" == *'HY2'* || "${MODE:-}" == *'ALL'* ]] && (( _hy2_json_ok == 1 )) && { [[ -n "${HY2_DOMAIN:-}" ]] || (( _host_ok == 1 )); }; then
        S_IP="${LINK_IP:-}"
        S_IP="${S_IP#[}"; S_IP="${S_IP%]}"
        [[ -n "${HY2_DOMAIN:-}" ]] && S_IP="${HY2_DOMAIN:-}"
        if [[ "${HY2_HOP:-}" == 'true' ]]; then
            if valid_hy2_sb_ports "${HY2_SB_PORTS:-}"; then
                # U223: check the TLS fragment BEFORE embedding it; the
                # old $(...) inside the heredoc silently produced a
                # dangling comma and a missing tls block on failure.
                _hy2_tls_json=$(singbox_hy2_tls_json) || msg "${RED}[!] $(tr_msg view_config_singbox_tls_failed_skip)${NC}"
                if [[ -n "$_hy2_tls_json" ]]; then
                if (( _sb_json_started == 0 )); then printf '    [\n'; _sb_json_started=1; else printf '    ,\n'; fi
                cat <<EOF_SB
    {
      "type": "hysteria2",
      "server": "$S_IP",
      "server_ports": ["${HY2_SB_PORTS:-}"],
      "hop_interval": "30s",
      "password": $(json_escape "$_hy2_eff_pass"),
${_hy2_tls_json},
      "obfs": {
        "type": "salamander",
        "password": $(json_escape "${HY2_OBFS:-}")
      }
    }
EOF_SB
                fi
            else
                msg "${YELLOW}[!] $(tr_msg view_config_hy2_port_hop_state_invalid)${NC}"
            fi
        else
            _hy2_tls_json=$(singbox_hy2_tls_json) || msg "${RED}[!] $(tr_msg view_config_singbox_tls_failed_skip)${NC}"
            if [[ -n "$_hy2_tls_json" ]]; then
            if (( _sb_json_started == 0 )); then printf '    [\n'; _sb_json_started=1; else printf '    ,\n'; fi
            cat <<EOF_SB
    {
      "type": "hysteria2",
      "server": "$S_IP",
      "server_port": ${HY2_BASE_PORT:-443},
      "password": $(json_escape "$_hy2_eff_pass"),
${_hy2_tls_json},
      "obfs": {
        "type": "salamander",
        "password": $(json_escape "${HY2_OBFS:-}")
      }
    }
EOF_SB
            fi
        fi
    fi
    if [[ "${MODE:-}" == *'SS'* || "${MODE:-}" == *'ALL'* || "${MODE:-}" == 'VLESS_SS' ]] && (( _ss_ok == 1 )); then
        if (( _sb_json_started == 0 )); then printf '    [\n'; _sb_json_started=1; else printf '    ,\n'; fi
        cat <<EOF_SB
    {
      "type": "shadowsocks",
      "server": "${LINK_IP:-}",
      "server_port": ${SS_PORT:-},
      "method": "2022-blake3-aes-128-gcm",
      "password": $(json_escape "$(ss_effective_password 2>/dev/null || printf '%s' "${SS_PASS:-}")")
    }
EOF_SB
    fi
    if (( _sb_json_started == 1 )); then printf '    ]\n'; fi
    if [[ "${CORE:-}" == 'xray' && ( "${MODE:-}" == *'XHTTP'* || "${MODE:-}" == *'ALL'* ) ]] && (( _xhttp_live_rc == 0 )) && (( _xhttp_ok == 1 )); then
        printf '\n%s\n' "${YELLOW}--- v2rayN / v2rayNG XHTTP JSON ---${NC}"
        cat <<EOF_V2N
{
  "v": "2",
  "ps": "XHTTP",
  "add": "${LINK_IP:-}",
  "port": "${_xhttp_live_port:-}",
  "id": "${UUID:-}",
  "net": "xhttp",
  "type": "none",
  "path": "/xhttp",
  "mode": "stream-one",
  "tls": "reality",
  "sni": "${XHTTP_SNI:-}",
  "fp": "chrome",
  "pbk": "${PUBLIC_KEY:-}",
  "sid": "${SHORT_ID:-}"
}
EOF_V2N
    fi
    rebuild_standalone_links || true
    # --- standalone protocols (links registered at deploy time) ---
    show_standalone_links
    msg "${BLUE}--------------------------------------------------------------------------------${NC}"
    [[ "$CALLER" == 'deploy' ]] && msg "${GREEN}$(tr_msg view_config_deploy_done)${NC}"
    pause_return
}

# ============ XHTTP+CDN client renderer (menu-18 CDN wiring) ============
# Renders a minimal Xray client config for the xhttp-cdn inbound and prints
# the matching vless:// link to stdout. The domain is always a runtime
# parameter — no real domain is ever hardcoded here (fixtures use
# cdn.example.invalid). The JSON is written 0600; the link carries no key
# material (only the UUID, which is the client's own credential).
#   abox_render_xhttp_cdn_client <domain> <out_json_file> [profile] [origin] [leaf_cert]
# Profiles (GPT 2026-11-29, problem 2):
#   cdn (default): dials the domain, serverName + alpn, public-PKI
#     verification of the edge. Never carries a source pin: if the caller
#     also requests one (origin/leaf args, or ABOX_CDN_ORIGIN /
#     ABOX_CDN_PIN_CERT set), the call fails with a parameter conflict and
#     writes no mixed output.
#   direct-origin-test: dials the explicit origin target (IP or hostname)
#     while SNI and Host/:authority stay the domain, and pins the leaf
#     certificate taken from a trusted LOCAL file (ABOX_CDN_PIN_CERT or the
#     leaf_cert argument). Never trust-on-first-use from an unverified
#     handshake. The pin is pinnedPeerCertSha256, a 64-char hex string of
#     the DER-encoded leaf (see abox_cdn_leaf_pin). No allowInsecure and no
#     legacy pinnedPeerCertificateChainSha256 in either profile.
# Env: ABOX_CDN_PORT (default 2083), ABOX_CDN_PATH (default /xhttp-cdn),
#      ABOX_CDN_ALPN (default h2), ABOX_CDN_SOCKS_PORT (default 10808),
#      ABOX_CDN_ORIGIN / ABOX_CDN_PIN_CERT (direct-origin-test only),
#      UUID (required).
# Returns 0 on success; prints an error to stderr and returns 1 otherwise.
# On any failure nothing is written (atomic publish: temp file then rename).
# Compute the leaf pin from a trusted LOCAL certificate file.
#   abox_cdn_leaf_pin <domain> <leaf_cert_file>
# Prints the 64-char lowercase hex SHA-256 of the DER encoding of the
# FIRST certificate in the file (PEM/fullchain: openssl x509 reads the
# first cert). The first cert must be the target leaf: it must parse, be
# unexpired, be an end-entity certificate (BasicConstraints CA:FALSE or
# absent; R4-12 -- a CA:TRUE first certificate is a CA, not a leaf, and
# must never be emitted as the purported leaf pin), and cover the domain
# (SAN/CN, same rule as the inbound validator). A CA certificate that does
# not carry the domain SAN is therefore refused twice over.
# The path must be a local file path — not a URL and not inline PEM text.
# Only the pin is printed to stdout (never key material); errors go to
# stderr and return 1. No fallback to an unpinned client on pin failure.
abox_cdn_leaf_pin() {
    local domain="${1:-}" leaf="${2:-}"
    local tmp_der pin _bc=''
    command -v openssl >/dev/null 2>&1 || { printf 'xhttp-cdn: openssl is required for leaf pin\n' >&2; return 1; }
    command -v sha256sum >/dev/null 2>&1 || { printf 'xhttp-cdn: sha256sum is required for leaf pin\n' >&2; return 1; }
    [[ -n "$domain" ]] || { printf 'xhttp-cdn: domain is required\n' >&2; return 1; }
    valid_domain "$domain" || { printf 'xhttp-cdn: invalid domain: %s\n' "$domain" >&2; return 1; }
    case "$leaf" in
        *'://'*|http:*|https:*|ftp:*) printf 'xhttp-cdn: leaf cert must be a local file path, not a URL: %s\n' "$leaf" >&2; return 1 ;;
        '-----BEGIN'*) printf 'xhttp-cdn: leaf cert must be a local file path, not inline PEM text\n' >&2; return 1 ;;
    esac
    case "$leaf" in *$'\n'*) printf 'xhttp-cdn: leaf cert path must be a single local file path\n' >&2; return 1 ;; esac
    [[ -n "$leaf" && -f "$leaf" && -r "$leaf" ]] || { printf 'xhttp-cdn: leaf cert file is not a readable regular file: %s\n' "$leaf" >&2; return 1; }
    openssl x509 -in "$leaf" -noout -checkend 0 </dev/null >/dev/null 2>&1 || { printf 'xhttp-cdn: leaf certificate is expired or unreadable: %s\n' "$leaf" >&2; return 1; }
    # R4-12: reject a CA certificate as the purported leaf pin. An absent
    # basicConstraints extension is an end-entity certificate.
    _bc=$(openssl x509 -in "$leaf" -noout -ext basicConstraints </dev/null 2>/dev/null) || { printf 'xhttp-cdn: cannot read leaf certificate basic constraints: %s\n' "$leaf" >&2; return 1; }
    printf '%s' "$_bc" | grep -q 'CA:TRUE' && { printf 'xhttp-cdn: leaf certificate is a CA certificate, not an end-entity certificate: %s\n' "$leaf" >&2; return 1; }
    # R4-07: coverage via the SAN extension only (see _abox_cdn_cert_covers_host).
    if ! _abox_cdn_cert_covers_host "$domain" "$leaf"; then
        printf 'xhttp-cdn: leaf certificate does not cover hostname: %s\n' "$domain" >&2
        return 1
    fi
    tmp_der=$(mktemp) || { printf 'xhttp-cdn: cannot create temp file\n' >&2; return 1; }
    if ! openssl x509 -in "$leaf" -outform DER -out "$tmp_der" </dev/null >/dev/null 2>&1; then
        rm -f "$tmp_der"; printf 'xhttp-cdn: cannot DER-encode leaf certificate: %s\n' "$leaf" >&2; return 1
    fi
    [[ -s "$tmp_der" ]] || { rm -f "$tmp_der"; printf 'xhttp-cdn: empty DER encoding for leaf certificate: %s\n' "$leaf" >&2; return 1; }
    # R4-16(c): the digest producer's exit status is evidence, not just
    # its stdout. The old pipeline's status was awk's, so a failing
    # sha256sum that still printed 64 hex was accepted as a pin.
    pin=$(sha256sum "$tmp_der" 2>/dev/null) || { rm -f "$tmp_der"; printf 'xhttp-cdn: cannot hash leaf certificate: %s\n' "$leaf" >&2; return 1; }
    rm -f "$tmp_der"
    pin="${pin%% *}"
    [[ "$pin" =~ ^[0-9a-f]{64}$ ]] || { printf 'xhttp-cdn: leaf pin is not 64 hex chars\n' >&2; return 1; }
    # R4-23(c): a failed final stdout write must propagate, not report success.
    printf '%s\n' "$pin" || return 1
    return 0
}
abox_render_xhttp_cdn_client() {
    local domain="${1:-}" out="${2:-}" profile="${3:-cdn}"
    local origin="${4:-${ABOX_CDN_ORIGIN:-}}" leaf="${5:-${ABOX_CDN_PIN_CERT:-}}"
    local port="${ABOX_CDN_PORT:-2083}" path="${ABOX_CDN_PATH:-/xhttp-cdn}"
    # Client dial port: the cdn profile goes through the Cloudflare
    # edge (443), never straight to the origin port; direct-origin-test
    # dials the origin port. ABOX_CDN_CLIENT_PORT overrides either.
    local client_port="${ABOX_CDN_CLIENT_PORT:-}"
    local alpn="${ABOX_CDN_ALPN:-h2}" socks_port="${ABOX_CDN_SOCKS_PORT:-10808}"
    local tmp_out='' _umask link_path pin='' address="$domain" tag='xhttp-cdn' fragment='XHTTP-CDN' _cdn_caller_exit_trap='' _cdn_caller_return_trap=''
    command -v jq >/dev/null 2>&1 || { printf 'xhttp-cdn: jq is required\n' >&2; return 1; }
    [[ -n "$domain" && -n "$out" ]] || { printf 'xhttp-cdn: usage: abox_render_xhttp_cdn_client <domain> <out-json> [profile] [origin] [leaf-cert]\n' >&2; return 1; }
    valid_domain "$domain" || { printf 'xhttp-cdn: invalid domain: %s\n' "$domain" >&2; return 1; }
    [[ -n "${UUID:-}" ]] || { printf 'xhttp-cdn: UUID is required\n' >&2; return 1; }
    valid_port "$port" || { printf 'xhttp-cdn: invalid port: %s\n' "$port" >&2; return 1; }
    valid_port "$socks_port" || { printf 'xhttp-cdn: invalid SOCKS port: %s\n' "$socks_port" >&2; return 1; }
    [[ "$path" =~ ^(/[A-Za-z0-9._-]+)+$ ]] || { printf 'xhttp-cdn: invalid path: %s\n' "$path" >&2; return 1; }
    case "$alpn" in h2|http/1.1) ;; *) printf 'xhttp-cdn: invalid ALPN: %s\n' "$alpn" >&2; return 1 ;; esac
    case "$profile" in
        cdn)
            if [[ -n "$origin" || -n "$leaf" ]]; then
                printf 'xhttp-cdn: profile cdn conflicts with a source pin request (origin/leaf cert); use direct-origin-test\n' >&2
                return 1
            fi
            ;;
        direct-origin-test)
            [[ -n "$origin" ]] || { printf 'xhttp-cdn: direct-origin-test requires an origin dial target\n' >&2; return 1; }
            [[ -n "$leaf" ]] || { printf 'xhttp-cdn: direct-origin-test requires a local leaf certificate file\n' >&2; return 1; }
            if ! valid_ip_address "$origin" && ! valid_domain "$origin"; then
                printf 'xhttp-cdn: invalid origin dial target: %s\n' "$origin" >&2; return 1
            fi
            pin=$(abox_cdn_leaf_pin "$domain" "$leaf") || return 1
            # R4-16(d): the pin helper's exit status is not the whole
            # contract -- the returned VALUE must be a 64-hex pin. A
            # helper that returns 0 with empty stdout must not yield a
            # pin-less client with rc 0 (R4-23(b) by reference).
            [[ "$pin" =~ ^[0-9a-f]{64}$ ]] || { printf 'xhttp-cdn: leaf pin is not 64 hex chars\n' >&2; return 1; }
            address="$origin"
            [[ -n "$client_port" ]] || client_port="$port"
            tag='direct-origin-test'
            fragment='XHTTP-CDN-DIRECT-ORIGIN-TEST'
            ;;
        *) printf 'xhttp-cdn: unknown profile: %s\n' "$profile" >&2; return 1 ;;
    esac
    [[ -n "$client_port" ]] || client_port=443
    valid_port "$client_port" || { printf 'xhttp-cdn: invalid client port: %s\n' "$client_port" >&2; return 1; }
    [[ ! -e "$out" || -f "$out" ]] || { printf 'xhttp-cdn: output path exists and is not a regular file: %s\n' "$out" >&2; return 1; }
    # R4-22: interruption cleanup -- same pattern as
    # abox_render_xhttp_cdn_inbound, installed BEFORE the temp file is
    # created so a TERM in the creation window cannot leak it. The EXIT
    # trap removes the temp and runs the caller's saved EXIT action
    # through the _cdn_fwd_exit forwarder (src/03); the RETURN trap
    # clears it, installs the forwarder for normal return, and
    # reinstalls the caller's RETURN trap. The caller's INT/TERM traps
    # are untouched.
    _cdn_caller_exit_trap=$(trap -p EXIT 2>/dev/null || true)
    _cdn_caller_return_trap=$(trap -p RETURN 2>/dev/null || true)
    trap '_cdn_exit_rc=$?; trap - EXIT; rm -f -- "${tmp_out:-}" 2>/dev/null || true; if [[ -n "${_cdn_caller_exit_trap:-}" ]]; then _CDN_EXIT_STACK_N=${_CDN_EXIT_STACK_N:-0}; _CDN_EXIT_STACK_N=$((_CDN_EXIT_STACK_N + 1)); _CDN_EXIT_STACK[_CDN_EXIT_STACK_N]="$_cdn_caller_exit_trap"; _cdn_fwd_exit "$_CDN_EXIT_STACK_N" "$_cdn_exit_rc"; fi' EXIT
    trap 'rm -f -- "${tmp_out:-}" 2>/dev/null || true; trap - RETURN EXIT; if [[ -n "${_cdn_caller_return_trap:-}" ]]; then eval "$_cdn_caller_return_trap"; fi; if [[ -n "${_cdn_caller_exit_trap:-}" ]]; then _CDN_EXIT_STACK_N=${_CDN_EXIT_STACK_N:-0}; _CDN_EXIT_STACK_N=$((_CDN_EXIT_STACK_N + 1)); _CDN_EXIT_STACK[_CDN_EXIT_STACK_N]="$_cdn_caller_exit_trap"; _cdn_install_fwd_exit "$_CDN_EXIT_STACK_N"; fi; true' RETURN
    tmp_out=$(mktemp "$(dirname -- "$out")/.A-Box-xhttp-cdn-client.XXXXXX") || { printf 'xhttp-cdn: cannot create temp file\n' >&2; return 1; }
    _umask=$(umask); umask 077
    jq -n \
        --arg domain "$domain" \
        --arg address "$address" \
        --arg tag "$tag" \
        --argjson port "$((10#$client_port))" \
        --argjson socks_port "$((10#$socks_port))" \
        --rawfile uuid <(printf '%s' "${UUID:-}") \
        --arg path "$path" \
        --arg alpn "$alpn" \
        --arg pin "$pin" \
        '{
          log:{loglevel:"warning"},
          inbounds:[{listen:"127.0.0.1", port:$socks_port, protocol:"socks", settings:{auth:"noauth", udp:true}, tag:"socks-in"}],
          outbounds:[{
            protocol:"vless", tag:$tag,
            settings:{vnext:[{address:$address, port:$port, users:[{id:$uuid, encryption:"none"}]}]},
            streamSettings:{
              network:"xhttp", security:"tls",
              tlsSettings:({serverName:$domain, alpn:[$alpn]} + (if $pin != "" then {pinnedPeerCertSha256:$pin} else {} end)),
              xhttpSettings:{mode:"packet-up", path:$path}
            }
          }]
        }' > "$tmp_out" || { rm -f "$tmp_out"; umask "$_umask"; printf 'xhttp-cdn: jq render failed\n' >&2; return 1; }
    # R4-23(a): a jq that exits 0 while emitting nothing must not publish
    # an empty file as a successful client config.
    [[ -s "$tmp_out" ]] || { rm -f "$tmp_out"; umask "$_umask"; printf 'xhttp-cdn: jq render produced an empty file\n' >&2; return 1; }
    chmod 600 "$tmp_out" || { rm -f "$tmp_out"; umask "$_umask"; printf 'xhttp-cdn: chmod failed\n' >&2; return 1; }
    mv -f -- "$tmp_out" "$out" || { rm -f "$tmp_out"; umask "$_umask"; printf 'xhttp-cdn: cannot install %s\n' "$out" >&2; return 1; }
    umask "$_umask"
    # The link path segment is the URL-encoded path (only "/" is encoded;
    # the path validator above already excludes query/fragment characters).
    link_path="${path//\//%2F}"
    # R4-17: the JSON pins the leaf (pinnedPeerCertSha256) but the
    # standalone URI printed below carried no pin, so importing the
    # URI alone silently dropped the pin requirement (fail-open
    # export). Carry the same pin in the URI as pinSHA256 -- the
    # codebase's established pin parameter (cf. the Hy2 share links)
    # -- so the URI and the JSON enforce the same leaf. When there is
    # no pin (cdn profile) no parameter is emitted.
    local pin_param=''
    [[ -n "$pin" ]] && pin_param="&pinSHA256=$pin"
    # R4-23(c): a failed final stdout write must propagate, not report
    # success with an undelivered link.
    # G10a-14: the URI authority needs the bracketed form of an IPv6
    # origin (uri_host); the JSON above keeps the bare address, which
    # is what the client config needs.
    printf 'vless://%s@%s:%s?encryption=none&security=tls&sni=%s&fp=chrome&alpn=%s&type=xhttp&host=%s&path=%s&mode=packet-up%s#%s\n' \
        "${UUID:-}" "$(uri_host "$address")" "$((10#$client_port))" "$domain" "$alpn" "$domain" "$link_path" "$pin_param" "$fragment" || return 1
    return 0
}

show_usage() {
    clear
    msg "${CYAN}======================================================================${NC}"
    msg "${BOLD}${GREEN}A-Box / Full Manual / Полное руководство / راهنمای کامل${NC}"
    msg "${CYAN}======================================================================${NC}"
    case "${ABOX_LANG:-zh}" in
        en)
            cat <<'EOF_USAGE'
[Deployment]
1  Xray VLESS Vision REALITY
2  Xray VLESS + Shadowsocks-2022
3  Xray Shadowsocks-2022
4  Official Hysteria 2
5  Xray + Hysteria 2 combined deployment
6  sing-box VLESS Vision REALITY
7  sing-box VLESS + Shadowsocks-2022
8  sing-box Shadowsocks-2022
9  sing-box Hysteria 2
10 sing-box Vision + Hysteria 2 + Shadowsocks-2022 (no XHTTP)

[Operations]
11 Toolbox: the A-Check IP checker, benchmarks, IP/route tests, SNI workflows, WARP, Swap, backup/restore, redacted diagnostics, multi-user/subscription export, node-SNI change, specified-IP access, custom shortcuts, BBR/FQ apply/rollback, host settings and Wallos.
12 Display node parameters and client exports.
13 This manual.
14 Script OTA, Xray Geo data and core-only upgrade.
15 One-click VPS optimization.
16 Remove nodes and reinitialize the environment.
17 Monthly vnStat traffic limits; opening the menu shows usage up to now.
18 More protocols (incl. standalone native Shadowsocks-2022 via shadowsocks-rust). SS-2022/Hysteria 2 deploys ask native vs core built-in; native is the default.
19 Language selection: Simplified Chinese, Traditional Chinese, English, Japanese, Russian, Persian.
20 Full uninstall of the script and cores.
r/R One-click Reality.

BBR/FQ does not run automatically after protocol deployment. Host DNS includes resolver benchmarking, supported DoT/DoH, and rollback. Timezone selection is based on the installed zone database and supports numbered paging/search; Locale and NTP are separate controls.

Wallos is optional. Installation uses the latest non-prerelease upstream release and matching Docker image first, then the `wallos-mirror` recovery release. Data is persisted and backed up before upgrades. Choose the access mode explicitly during installation; Caddy HTTPS is recommended, and plain HTTP is only a disaster-recovery fallback — never enter personal information on an HTTP URL.

Toolbox test scripts use upstream-first download and explicit execution confirmation. When upstream is unavailable, a fixed-name A-Box Release snapshot is accepted only after SHA256 verification. If both sources fail, the script is not executed.
EOF_USAGE
            ;;
        ru)
            cat <<'EOF_USAGE'
[Развёртывание]
1  Xray VLESS Vision REALITY
2  Xray VLESS + Shadowsocks-2022
3  Xray Shadowsocks-2022
4  Официальный Hysteria 2
5  Комбинированная установка Xray + Hysteria 2
6  sing-box VLESS Vision REALITY
7  sing-box VLESS + Shadowsocks-2022
8  sing-box Shadowsocks-2022
9  sing-box Hysteria 2
10 sing-box Vision + Hysteria 2 + Shadowsocks-2022 (без XHTTP)

[Обслуживание]
11 Инструменты: проверка IP A-Check, тесты, качество IP/маршрута, SNI, WARP, Swap, резервное копирование/восстановление, диагностика без секретов, экспорт пользователей/подписок, смена SNI узла, доступ только с указанных IP, свои ярлыки, BBR/FQ и откат, настройки хоста и Wallos.
12 Параметры узлов и экспорт клиентских конфигураций.
13 Это руководство.
14 OTA скрипта, Geo-данные Xray и отдельное обновление ядер.
15 Оптимизация VPS в один клик.
16 Удаление узлов и повторная инициализация окружения.
17 Месячный лимит трафика vnStat; меню показывает расход на текущий момент.
18 Дополнительные протоколы (включая отдельный нативный Shadowsocks-2022 через shadowsocks-rust). При установке SS-2022/Hysteria 2 выбирается нативная или встроенная реализация; по умолчанию нативная.
19 Выбор языка: упрощённый китайский, традиционный китайский, английский, японский, русский, персидский.
20 Полное удаление скрипта и ядер.
r/R Reality в один клик.

BBR/FQ не запускается автоматически после установки протокола. Настройки DNS включают проверку задержки, поддерживаемые DoT/DoH и откат. Часовой пояс выбирается по установленной базе часовых поясов с нумерацией, страницами и поиском; Locale и NTP — отдельные настройки.

Wallos необязателен. Сначала используется последняя стабильная непредварительная версия upstream и соответствующий Docker-образ, затем резервный Release `wallos-mirror`. Данные сохраняются, перед обновлением создаётся резервная копия. Во время установки явно выберите режим доступа; рекомендуется HTTPS через Caddy, а обычный HTTP — только аварийный запасной вариант, никогда не вводите личные данные по HTTP-адресу.

Тестовые скрипты загружаются из upstream и требуют явного подтверждения. При недоступности upstream резервная копия A-Box принимается только после проверки SHA256. Если оба источника недоступны, скрипт не запускается.
EOF_USAGE
            ;;
        fa)
            cat <<'EOF_USAGE'
[نصب]
1  Xray VLESS Vision REALITY
2  Xray VLESS + Shadowsocks-2022
3  Xray Shadowsocks-2022
4  Hysteria 2 رسمی
5  نصب ترکیبی Xray + Hysteria 2
6  sing-box VLESS Vision REALITY
7  sing-box VLESS + Shadowsocks-2022
8  sing-box Shadowsocks-2022
9  sing-box Hysteria 2
10 ترکیب sing-box Vision + Hysteria 2 + Shadowsocks-2022 (بدون XHTTP)

[عملیات]
11 جعبه ابزار: بررسی‌گر IP ‏A-Check، آزمون سرعت، کیفیت IP/مسیر، SNI، WARP، Swap، پشتیبان‌گیری/بازیابی، گزارش عیب‌یابی بدون اسرار، خروجی چندکاربره/اشتراک، تغییر SNI نود، اتصال فقط از IPهای مشخص، میانبرهای سفارشی، اعمال/بازگردانی BBR/FQ، تنظیمات میزبان و Wallos.
12 نمایش پارامترهای نود و خروجی کلاینت.
13 همین راهنما.
14 OTA اسکریپت، داده Geo برای Xray و ارتقای مستقل هسته.
15 بهینه‌سازی VPS با یک کلیک.
16 حذف نودها و راه‌اندازی مجدد محیط.
17 محدودیت ماهانه ترافیک vnStat؛ منو مصرف تا همین لحظه را نشان می‌دهد.
18 پروتکل‌های بیشتر (از جمله Shadowsocks-2022 بومی مستقل با shadowsocks-rust). هنگام نصب SS-2022/Hysteria 2 پیاده‌سازی بومی یا داخلی انتخاب می‌شود؛ پیش‌فرض بومی است.
19 انتخاب زبان: چینی ساده‌شده، چینی سنتی، انگلیسی، ژاپنی، روسی، فارسی.
20 حذف کامل اسکریپت و هسته‌ها.
r/R Reality با یک کلیک.

BBR/FQ پس از نصب پروتکل به‌صورت خودکار اجرا نمی‌شود. تنظیم DNS شامل سنجش واقعی، DoT/DoH در backend پشتیبانی‌شده و بازگردانی است. منطقه زمانی از پایگاه نصب‌شده با انتخاب شماره‌ای، صفحه‌بندی و جست‌وجو انتخاب می‌شود؛ Locale و NTP گزینه‌های مستقل هستند.

Wallos اختیاری است. ابتدا آخرین نسخه پایدار و غیرپیش‌انتشار upstream و تصویر Docker متناظر استفاده می‌شود؛ در صورت خرابی، Release بازیابی `wallos-mirror` جایگزین می‌شود. داده‌ها پایدار می‌مانند و پیش از ارتقا پشتیبان تهیه می‌شود. در زمان نصب حالت دسترسی را صراحتاً انتخاب کنید؛ HTTPS با Caddy توصیه می‌شود و HTTP ساده فقط راه‌حل اضطراری بازیابی است — هرگز اطلاعات شخصی را روی URL ‏HTTP وارد نکنید.

اسکریپت‌های آزمون ابتدا از upstream دریافت و اجرای آن‌ها با تأیید صریح انجام می‌شود. در صورت خرابی upstream، نسخه پشتیبان A-Box فقط پس از تطبیق SHA256 اجرا می‌شود. اگر هر دو منبع در دسترس نباشند، هیچ اسکریپتی اجرا نمی‌شود.
EOF_USAGE
            ;;
        zh-tw)
            cat <<'EOF_USAGE'
【部署類】
1  Xray VLESS Vision REALITY
2  Xray VLESS + Shadowsocks-2022
3  Xray Shadowsocks-2022
4  官方 Hysteria 2
5  Xray + 官方 Hysteria 2 組合部署
6  sing-box VLESS Vision REALITY
7  sing-box VLESS + Shadowsocks-2022
8  sing-box Shadowsocks-2022
9  sing-box Hysteria 2
10 sing-box Vision + Hysteria 2 + Shadowsocks-2022（不含 XHTTP）

【運維類】
11 綜合工具箱：A-Check IP 檢測、測速、IP/回程測試、SNI、WARP、Swap、備份恢復、脫敏診斷、多用戶/訂閱匯出、節點 SNI 修改、指定 IP 連接、自訂快捷指令、BBR/FQ 應用與回滾、主機設定和 Wallos。
12 顯示節點引數與客戶端配置。
13 當前說明書。
14 指令碼 OTA、Xray Geo 資料與核心單獨升級。
15 VPS 一鍵優化。
16 刪除節點並重新初始化環境。
17 vnStat 月流量限制；開啟後顯示截至當前用量。
18 更多協議（含獨立原生 Shadowsocks-2022，shadowsocks-rust）。SS-2022/Hysteria 2 部署時可選原生或核心內建，預設原生。
19 語言設定：簡體中文、繁體中文、English、日本語、Русский、فارسی。
20 徹底解除安裝指令碼與核心。
r/R 一鍵 Reality。

協議安裝後不會自動應用 BBR/FQ。主機設定包含 DNS 真實測速、受支援後端的 DoT/DoH 和回滾。時區列表來自本機已安裝時區資料庫，支援編號、分頁和搜尋；Locale 與 NTP 分開設定。

Wallos 為可選應用。正常情況下優先獲取上游最新正式穩定版及匹配 Docker 映像；上游失敗時才使用 A-Box `wallos-mirror` 災備 Release。資料獨立持久化，升級前備份，健康檢查失敗時嘗試回滾。安裝時請明確選擇存取模式；建議使用 Caddy HTTPS，純 HTTP 只是災備回退——切勿在 HTTP 位址上錄入個人資料。

測速指令碼優先從上游下載，顯示 SHA256 並要求確認；上游不可用時，僅在 SHA256 校驗透過後使用 A-Box `test-tools-mirror`。兩處來源都失敗則不執行。
EOF_USAGE
            ;;
        ja)
            cat <<'EOF_USAGE'
【デプロイ】
1  Xray VLESS Vision REALITY
2  Xray VLESS + Shadowsocks-2022
3  Xray Shadowsocks-2022
4  公式 Hysteria 2
5  Xray + 公式 Hysteria 2 の組み合わせデプロイ
6  sing-box VLESS Vision REALITY
7  sing-box VLESS + Shadowsocks-2022
8  sing-box Shadowsocks-2022
9  sing-box Hysteria 2
10 sing-box Vision + Hysteria 2 + Shadowsocks-2022（XHTTP を含まない）

【運用】
11 ツールボックス：A-Check IP チェック、ベンチマーク、IP / 経路テスト、SNI、WARP、Swap、バックアップ / 復元、匿名化診断、マルチユーザー / 購読エクスポート、ノード SNI 変更、指定IP接続、カスタムショートカット、BBR/FQ の適用とロールバック、ホスト設定と Wallos。
12 ノードのパラメーターとクライアント設定を表示します。
13 現在の説明書を表示します。
14 A-Box スクリプト OTA、Xray Geo データ、コアの個別アップグレード。
15 VPS ワンクリック最適化。
16 ノードを削除し、環境を再初期化します。
17 vnStat 月間トラフィック制限；メニューを開くと現在の使用量が表示されます。
18 その他のプロトコル（独立したネイティブ Shadowsocks-2022、shadowsocks-rust を含む）。SS-2022/Hysteria 2 のデプロイではネイティブかコア内蔵かを選択でき、既定はネイティブです。
19 言語選択：簡体字中国語、繁体字中国語、English、日本語、Русский、فارسی。
20 スクリプトとコアの完全アンインストール。
r/R ワンクリック Reality。

プロトコルのデプロイ後、BBR/FQ は自動的には適用されません。ホスト設定には DNS 実測、サポートされているバックエンドの DoT/DoH、ロールバックが含まれます。タイムゾーン一覧はホストにインストール済みのタイムゾーンデータベースに基づき、番号指定、ページング、検索に対応しています；Locale と NTP は別々に設定します。

Wallos はオプションのアプリです。通常は upstream の最新の正式安定版と対応する Docker イメージを優先的に取得します；upstream が失敗した場合のみ A-Box `wallos-mirror` の災害復旧用 Release を使用します。データは独立して永続化され、アップグレード前にバックアップし、ヘルスチェック失敗時はロールバックを試みます。インストール時にアクセスモードを明示的に選択してください。Caddy による HTTPS を推奨します。平文 HTTP は災害復旧時のフォールバック専用です。HTTP の URL には個人情報を入力しないでください。

テストスクリプトは upstream からのダウンロードを優先し、SHA256 を表示して確認を求めます；upstream が利用できない場合、SHA256 検証に合格した後にのみ A-Box `test-tools-mirror` を使用します。両方のソースが失敗した場合は実行しません。
EOF_USAGE
            ;;
        *)
            cat <<'EOF_USAGE'
【部署类】
1  Xray VLESS Vision REALITY
2  Xray VLESS + Shadowsocks-2022
3  Xray Shadowsocks-2022
4  官方 Hysteria 2
5  Xray + 官方 Hysteria 2 组合部署
6  sing-box VLESS Vision REALITY
7  sing-box VLESS + Shadowsocks-2022
8  sing-box Shadowsocks-2022
9  sing-box Hysteria 2
10 sing-box Vision + Hysteria 2 + Shadowsocks-2022（不含 XHTTP）

【运维类】
11 综合工具箱：A-Check IP 检测、测速、IP/回程测试、SNI、WARP、Swap、备份恢复、脱敏诊断、多用户/订阅导出、节点 SNI 修改、指定 IP 连接、自定义快捷命令、BBR/FQ 应用与回滚、主机设置和 Wallos。
12 显示节点参数与客户端配置。
13 当前说明书。
14 脚本 OTA、Xray Geo 数据与核心单独升级。
15 VPS 一键优化。
16 删除节点并重新初始化环境。
17 vnStat 月流量限制；打开后显示截至当前用量。
18 更多协议（含独立原生 Shadowsocks-2022，shadowsocks-rust）。SS-2022/Hysteria 2 部署时可选原生或核心内置，默认原生。
19 语言设置：简体中文、繁体中文、English、日本語、Русский、فارسی。
20 彻底卸载脚本与核心。
r/R 一键 Reality。

协议安装后不会自动应用 BBR/FQ。主机设置包含 DNS 真实测速、受支持后端的 DoT/DoH 和回滚。时区列表来自本机已安装时区数据库，支持编号、分页和搜索；Locale 与 NTP 分开设置。

Wallos 为可选应用。正常情况下优先获取上游最新正式稳定版及匹配 Docker 镜像；上游失败时才使用 A-Box `wallos-mirror` 灾备 Release。数据独立持久化，升级前备份，健康检查失败时尝试回滚。安装时请明确选择访问模式；推荐使用 Caddy HTTPS，纯 HTTP 只是灾备回退——切勿在 HTTP 地址上录入个人数据。

测速脚本优先从上游下载，显示 SHA256 并要求确认；上游不可用时，仅在 SHA256 校验通过后使用 A-Box `test-tools-mirror`。两处来源都失败则不执行。
EOF_USAGE
            ;;
    esac
    msg "${CYAN}======================================================================${NC}"
    pause_return
}
extract_abox_build_metadata() {
    local file="$1" build epoch
    build=$(awk -F"'" '/^ABOX_BUILD=/{print $2; exit}' "$file")
    epoch=$(awk -F= '/^ABOX_BUILD_EPOCH=[0-9]+$/{print $2; exit}' "$file")
    [[ -n "$build" && "$build" != *'|'* && "$epoch" =~ ^[0-9]+$ && ${#epoch} -le 18 ]] || return 1
    printf '%s|%s\n' "$build" "$epoch"
}

validate_ota_version_direction() {
    local file="$1" target="${2:-$ABOX_DIR/A-Box.sh}" metadata remote_build remote_epoch installed_metadata installed_build installed_epoch
    metadata=$(extract_abox_build_metadata "$file") || { printf '%s\n' "$(tr_msg validate_ota_version_direction_missing_metadata)" >&2; return 1; }
    IFS='|' read -r remote_build remote_epoch <<< "$metadata"
    # The metadata travels as build|epoch; a '|' inside build would shift
    # the epoch field, so re-validate it here before any arithmetic use
    # (an invalid value must fail, never fall through as "not a downgrade").
    if [[ -z "$remote_build" || ! "$remote_epoch" =~ ^[0-9]+$ || ${#remote_epoch} -gt 18 ]]; then
        printf '%s\n' "$(tr_msg validate_ota_version_direction_bad_metadata)" >&2
        return 1
    fi
    # G10a-06: compare against the file about to be replaced (the
    # installed target on disk), not the running process's
    # ABOX_BUILD_EPOCH. Launched from an older copy, the running
    # epoch can be lower than the installed one, and a candidate
    # between the two would silently downgrade the installed file.
    # An installed target whose version cannot be verified (missing
    # file, symlink, or unreadable metadata) fails closed.
    [[ -f "$target" && ! -L "$target" ]] || { printf '%s\n' "$(tr_msg validate_ota_version_direction_installed_unverifiable)" >&2; return 1; }
    installed_metadata=$(extract_abox_build_metadata "$target") || { printf '%s\n' "$(tr_msg validate_ota_version_direction_installed_unverifiable)" >&2; return 1; }
    IFS='|' read -r installed_build installed_epoch <<< "$installed_metadata"
    if [[ -z "$installed_build" || ! "$installed_epoch" =~ ^[0-9]+$ || ${#installed_epoch} -gt 18 ]]; then
        printf '%s\n' "$(tr_msg validate_ota_version_direction_installed_unverifiable)" >&2
        return 1
    fi
    if (( 10#$remote_epoch < 10#$installed_epoch )); then
        [[ "${ABOX_ALLOW_DOWNGRADE:-0}" == 1 ]] || { printf '%s\n' "$(tprintf validate_ota_version_direction_downgrade_refused "${installed_build}" "${installed_epoch}" "${remote_build}" "${remote_epoch}")" >&2; return 1; }
        [[ -n "${ABOX_OTA_SHA256_ALLOWLIST:-}" ]] || { printf '%s\n' "$(tr_msg validate_ota_version_direction_allowlist_required)" >&2; return 1; }
    fi
    OTA_REMOTE_BUILD="$remote_build"
    OTA_REMOTE_EPOCH="$remote_epoch"
}

confirm_ota_script_hash() {
    local sha="$1" url="$2" answer
    if [[ -n "${ABOX_OTA_SHA256_ALLOWLIST:-}" ]]; then
        if sha256_in_allowlist "$sha" "$ABOX_OTA_SHA256_ALLOWLIST"; then
            msg "${GREEN}[*] OTA SHA256 matched ABOX_OTA_SHA256_ALLOWLIST.${NC}"
            return 0
        fi
        printf '%s\n' 'OTA SHA256 is not in ABOX_OTA_SHA256_ALLOWLIST.' >&2
        return 1
    fi
    if [[ "${ABOX_ASSUME_YES_OTA:-}" == '1' ]]; then
        printf '%s\n' "$(tr_msg confirm_ota_script_hash_assume_yes_disabled)" >&2
        return 1
    fi
    case "${ABOX_LANG:-zh}" in
        en)
        msg "${YELLOW}[!] OTA source is pinned to an immutable Git commit. Syntax/fingerprint and SHA256 display are not a cryptographic publisher signature.${NC}"
        msg "${YELLOW}[!] Source: ${url}${NC}"
        read -r -p 'Install this downloaded A-Box script? [y/n] (Enter = No): ' answer || return 1
            ;;
        ru)
        msg "${YELLOW}[!] Источник OTA привязан к неизменному Git-коммиту. Проверка синтаксиса/отпечатка и отображение SHA256 не являются криптографической подписью издателя.${NC}"
        msg "${YELLOW}[!] Источник: ${url}${NC}"
        read -r -p 'Установить этот загруженный скрипт A-Box? [y/n] (Enter = No): ' answer || return 1
            ;;
        fa)
        msg "${YELLOW}[!] منبع OTA به یک کامیت Git تغییرناپذیر سنجاق شده است. نمایش نحو/اثرانگشت و SHA256 امضای رمزنگاری ناشر نیست.${NC}"
        msg "${YELLOW}[!] منبع: ${url}${NC}"
        read -r -p 'این اسکریپت دانلود شده A-Box نصب شود؟ [y/n] (Enter = No): ' answer || return 1
            ;;
        ja)
            msg "${YELLOW}[!] OTA のソースは変更不可能な Git commit に固定されています。構文 / フィンガープリントの確認と SHA256 の表示は、リリース発行者による暗号学的署名の代わりにはなりません。${NC}"
            msg "${YELLOW}[!] ソース: ${url}${NC}"
            read -r -p 'ダウンロードした A-Box スクリプトをインストールしますか？[y/n] (Enter = No): ' answer || return 1
            ;;
        zh-tw)
        msg "${YELLOW}[!] OTA 已固定到不可變 Git commit。語法/指紋檢查與 SHA256 展示仍不是釋出者密碼學簽名。${NC}"
        msg "${YELLOW}[!] 來源：${url}${NC}"
        read -r -p '是否安裝此下載的 A-Box 指令碼？[y/n] (Enter = No): ' answer || return 1
            ;;
        *)
        msg "${YELLOW}[!] OTA 已固定到不可变 Git commit。语法/指纹检查与 SHA256 展示仍不是发布者密码学签名。${NC}"
        msg "${YELLOW}[!] 来源：${url}${NC}"
        read -r -p '是否安装此下载的 A-Box 脚本？[y/n] (Enter = No): ' answer || return 1
            ;;
    esac
    is_yes "$answer"
}

# W7-OBS-2: true when the installed A-Box.sh already has the given
# SHA256 (i.e. the OTA download is byte-identical to what is
# installed). Fails closed on an empty sha, an unreadable installed
# script, or any mismatch -- the caller then proceeds as before.
ota_local_sha_matches() {
    local _sha="${1:-}" _local=''
    [[ -n "$_sha" ]] || return 1
    _local=$(sha256sum "$ABOX_DIR/A-Box.sh" 2>/dev/null | awk '{print $1}') || return 1
    [[ -n "$_local" && "$_local" == "$_sha" ]]
}

# G10a-05: OTA transaction record. update_script publishes two files
# from one pinned commit -- the script and the SNI candidate cache --
# and a signal between the two publishes used to leave a
# new-generation cache with the old-generation script, with nothing
# recording the split. The record below is written BEFORE the script
# swap (the commit point): the marker names the old and new script
# generations, and the pending SNI copy is the normalized cache the
# new script belongs with. Both live under $ABOX_DIR (durable across
# reboots, unlike the /tmp snapshots) and are installed atomically.
# ota_resume_pending_update resolves a record left behind: script
# still old -> the swap never committed, discard it (the cache was
# never published); script already new -> complete the SNI publish;
# anything else -> report and keep the record for manual handling.
# The recovery is idempotent, so a record that cannot be cleared is
# safe to retry at the next startup.
ota_write_transaction_record() {
    local sni_normalized="$1" new_sha="$2" old_sha='' tmp_marker='' tmp_old_marker=''
    local marker="$ABOX_DIR/.ota-transaction" pending="$ABOX_DIR/.ota-pending-sni"
    [[ -n "$new_sha" && "$new_sha" =~ ^[0-9a-f]{64}$ ]] || return 1
    old_sha=$(sha256sum -- "$ABOX_DIR/A-Box.sh" 2>/dev/null | awk '{print $1}') || return 1
    [[ "$old_sha" =~ ^[0-9a-f]{64}$ ]] || return 1
    # q14-N1 (candidate B: backup + rollback): never destroy the old
    # record before the new one is committed. The old code rm -f'd
    # the marker first, so a failure installing the new marker (or a
    # kill in that window) left NO record at all: the previous
    # generation's pending SNI became an orphan the resume step
    # drops. Back the old marker up first; the new marker is
    # committed over it with an atomic rename
    # (install_file_atomically), and only then is the new pending
    # SNI installed. On a pending-install failure the marker is
    # rolled back to the backup (or removed when there was no old
    # record), so a failed write leaves the previous generation
    # resumable instead of orphaned.
    if [[ -f "$marker" && ! -L "$marker" ]]; then
        tmp_old_marker=$(umask 077; mktemp /tmp/A-Box-ota-transaction-old.XXXXXX) || return 1
        cp -- "$marker" "$tmp_old_marker" || { rm -f -- "$tmp_old_marker"; return 1; }
    elif [[ -L "$marker" ]]; then
        # A symlinked marker is not a record (the resume step
        # ignores it); remove the link, do not back it up.
        rm -f -- "$marker" || return 1
    fi
    tmp_marker=$(umask 077; mktemp /tmp/A-Box-ota-transaction.XXXXXX) || { [[ -n "$tmp_old_marker" ]] && rm -f -- "$tmp_old_marker"; return 1; }
    printf 'old_script_sha=%s\nnew_script_sha=%s\n' "$old_sha" "$new_sha" > "$tmp_marker" || { rm -f -- "$tmp_marker"; [[ -n "$tmp_old_marker" ]] && rm -f -- "$tmp_old_marker"; return 1; }
    # Commit the marker FIRST, then the pending SNI. A kill between
    # the two leaves the new marker over the OLD pending file, which
    # the resume step discards (script sha == old generation: the
    # swap never committed) -- never the old marker over the new
    # pending file, which a18-N2 showed would publish the new
    # generation's cache as the old generation's.
    install_file_atomically "$tmp_marker" "$marker" 600 || { rm -f -- "$tmp_marker"; [[ -n "$tmp_old_marker" ]] && rm -f -- "$tmp_old_marker"; return 1; }
    rm -f -- "$tmp_marker"
    if ! install_file_atomically "$sni_normalized" "$pending" 600; then
        if [[ -n "$tmp_old_marker" ]]; then
            install_file_atomically "$tmp_old_marker" "$marker" 600 || true
        else
            rm -f -- "$marker" 2>/dev/null || true
        fi
        [[ -n "$tmp_old_marker" ]] && rm -f -- "$tmp_old_marker"
        return 1
    fi
    [[ -n "$tmp_old_marker" ]] && rm -f -- "$tmp_old_marker"
    return 0
}

ota_clear_transaction_record() {
    rm -f -- "$ABOX_DIR/.ota-transaction" "$ABOX_DIR/.ota-pending-sni" 2>/dev/null || true
    return 0
}

ota_resume_pending_update() {
    # Runs under the runtime lock (enter_runtime, update_script entry).
    # Never dies: an unresolvable record is reported and left for
    # manual handling; startup continues.
    local marker="$ABOX_DIR/.ota-transaction" pending="$ABOX_DIR/.ota-pending-sni"
    local old_sha='' new_sha='' cur_sha=''
    if [[ ! -f "$marker" || -L "$marker" ]]; then
        [[ -e "$pending" || -L "$pending" ]] && rm -f -- "$pending"
        return 0
    fi
    old_sha=$(grep '^old_script_sha=' "$marker" 2>/dev/null | head -n 1 | cut -d= -f2)
    new_sha=$(grep '^new_script_sha=' "$marker" 2>/dev/null | head -n 1 | cut -d= -f2)
    if [[ ! "$old_sha" =~ ^[0-9a-f]{64}$ || ! "$new_sha" =~ ^[0-9a-f]{64}$ ]]; then
        msg "${RED}[!] $(tprintf ota_resume_unreadable_record "$marker")${NC}" >&2
        return 1
    fi
    cur_sha=$(sha256sum -- "$ABOX_DIR/A-Box.sh" 2>/dev/null | awk '{print $1}')
    if [[ ! -f "$pending" || -L "$pending" ]]; then
        # G10a CL-08: a marker with no pending file is the first-OTA
        # kill window (marker committed, pending never installed) or
        # a lost pending. It must not wedge the record forever: when
        # the installed script is the OLD generation the swap never
        # committed, so discard the record; when it is the NEW
        # generation the update itself is in place and there is
        # nothing left to publish, so discard it too (the new
        # generation's SNI cache is lost: warn). Any other generation
        # keeps the record for manual handling.
        if [[ "$cur_sha" == "$old_sha" ]]; then
            ota_clear_transaction_record
            return 0
        elif [[ "$cur_sha" == "$new_sha" ]]; then
            msg "${YELLOW}[!] Interrupted OTA update: the pending SNI cache is missing, but the new script generation is already installed; nothing left to publish.${NC}" >&2
            ota_clear_transaction_record
            return 0
        fi
        msg "${RED}[!] $(tprintf ota_resume_unreadable_record "$marker")${NC}" >&2
        return 1
    fi
    if [[ "$cur_sha" == "$new_sha" ]]; then
        # a18-N5: a record can be retained after a failed persistence
        # validation (update_script keeps it when the rollback also
        # fails). A sha match alone must not publish the pending SNI:
        # re-run the validation the failed attempt never passed. On
        # failure the record is kept for manual handling.
        if ! validate_abox_script_file "$ABOX_DIR/A-Box.sh" "$(tr_msg ss2_ctx_persisted)"; then
            msg "${RED}[!] $(tprintf ota_resume_persist_validation_failed)${NC}" >&2
            return 1
        fi
        if sni_store_candidate_cache "$pending"; then
            ota_clear_transaction_record
            msg "${GREEN}[*] Interrupted OTA update resumed: the SNI cache for the new script generation was published.${NC}"
            return 0
        fi
        msg "${RED}[!] Interrupted OTA update could not publish its SNI cache; the transaction record was kept and will be retried at the next startup.${NC}" >&2
        return 1
    elif [[ "$cur_sha" == "$old_sha" ]]; then
        ota_clear_transaction_record
        return 0
    fi
    msg "${RED}[!] $(tprintf ota_resume_generation_mismatch "$marker")${NC}" >&2
    return 1
}

update_script() {
    clear
    # G10a CL-07 (with G10a-05): resolve any OTA interrupted by a
    # signal before downloading anything new. A failed resume means
    # the old record is unresolvable and kept for manual handling:
    # proceeding would overwrite it (and its pending SNI) with the
    # new record, so a later failure of the new update would lose
    # the old generation's pending SNI cache entirely. Abort instead.
    if ! ota_resume_pending_update; then
        msg "${RED}[!] Interrupted OTA update could not be resolved; the transaction record was kept for manual handling. Aborting this update so the pending SNI cache is not lost.${NC}" >&2
        pause_return
        return 1
    fi
    local OTA_URL OTA_SNI_URL tmp_update tmp_sni_download tmp_sni_normalized tmp_old_script='' tmp_old_sni_cache=''
    local sni_cache old_cache_exists=0 sha script_restore_ok=1
    OTA_URL=$(resolve_abox_main_commit_url) || die "$(tr_msg update_script_resolve_main_commit_failed)"
    [[ "$OTA_URL" =~ ^https://raw\.githubusercontent\.com/alariclin/A-Box/[0-9a-f]{40}/install\.sh$ ]] || die "$(tr_msg update_script_ota_url_not_immutable)"
    OTA_SNI_URL="${OTA_URL%/install.sh}/data/sni-candidates.txt"
    tmp_update=$(umask 077; mktemp /tmp/A-Box-update.XXXXXX) || die "$(tr_msg update_script_tmp_create_failed)"
    tmp_sni_download=$(umask 077; mktemp /tmp/A-Box-update-sni.XXXXXX) || { rm -f -- "$tmp_update"; die "$(tr_msg update_script_sni_tmp_create_failed)"; }
    tmp_sni_normalized=$(umask 077; mktemp /tmp/A-Box-update-sni-normalized.XXXXXX) || { rm -f -- "$tmp_update" "$tmp_sni_download"; die "$(tr_msg update_script_sni_verify_tmp_create_failed)"; }
    msg "${YELLOW}[*] $(tr_msg update_script_syncing_pinned_commit)${NC}"
    if ! curl -fLsS --proto =https --proto-redir =https --connect-timeout 10 -m 60 "$OTA_URL" -o "$tmp_update"; then
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        msg "${RED}[!] $(tr_msg update_script_download_failed_unchanged)${NC}"
        pause_return
        return 1
    fi
    if ! validate_abox_script_file "$tmp_update" "$(tr_msg update_script_ota_script_label)"; then
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        msg "${RED}[!] $(tr_msg update_script_verify_failed_unchanged)${NC}"
        pause_return
        return 1
    fi
    # Check version eligibility before hash confirmation to avoid asking the user
    # to approve a candidate that the direction policy rejects. Passing this check
    # does not authorize installation; hash confirmation is still required before
    # committing either the script or the SNI cache.
    if ! validate_ota_version_direction "$tmp_update"; then
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        msg "${RED}[!] $(tr_msg update_script_version_direction_failed_unchanged)${NC}"
        pause_return
        return 1
    fi
    sha=$(sha256sum "$tmp_update" | awk '{print $1}')
    msg "${YELLOW}[*] OTA SHA256: ${sha}${NC}"
    # W7-OBS-2: the download is byte-identical to the installed
    # script -- report "already latest" instead of asking whether to
    # install it. Nothing is changed (no SNI download, no install).
    if ota_local_sha_matches "$sha"; then
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        msg "${GREEN}$(tr_msg update_script_already_latest)${NC}"
        pause_return
        return 0
    fi
    if ! curl -fLsS --proto =https --proto-redir =https --connect-timeout 8 -m 45 --max-filesize "$ABOX_SNI_CANDIDATE_MAX_BYTES" "$OTA_SNI_URL" -o "$tmp_sni_download" 2>/dev/null || ! sni_normalize_candidate_file "$tmp_sni_download" "$tmp_sni_normalized"; then
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        msg "${RED}[!] $(tr_msg update_script_sni_missing_cancelled)${NC}"
        pause_return
        return 1
    fi
    if ! confirm_ota_script_hash "$sha" "$OTA_URL"; then
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        msg "${YELLOW}[*] OTA update canceled; script and SNI cache were not changed.${NC}"
        pause_return
        return 0
    fi
    msg "${YELLOW}[*] OTA remote build: ${OTA_REMOTE_BUILD} (${OTA_REMOTE_EPOCH})${NC}"

    # Snapshot both current files before changing either one. If a later write
    # or post-write validation fails, restore the old script/cache pair.
    [[ -d "$ABOX_DIR" && ! -L "$ABOX_DIR" ]] && path_owned_by_root "$ABOX_DIR" && path_mode_has_no_group_other_write "$ABOX_DIR" || {
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        die "$(tr_msg update_script_data_dir_check_failed)"
    }
    [[ -f "$ABOX_DIR/A-Box.sh" && ! -L "$ABOX_DIR/A-Box.sh" ]] && \
        path_owned_by_root "$ABOX_DIR/A-Box.sh" && path_mode_has_no_group_other_write "$ABOX_DIR/A-Box.sh" && \
        path_parent_chain_safe "$ABOX_DIR/A-Box.sh" || {
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        die "$(tr_msg update_script_abox_sh_missing_unsafe)"
    }
    tmp_old_script=$(umask 077; mktemp /tmp/A-Box-update-old-script.XXXXXX) || {
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        die "$(tr_msg update_script_ota_snapshot_failed)"
    }
    if ! cp -p -- "$ABOX_DIR/A-Box.sh" "$tmp_old_script"; then
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script"
        die "$(tr_msg update_script_save_current_script_failed)"
    fi
    sni_cache="$ABOX_DIR/A-Box-sni-candidates.txt"
    if [[ -e "$sni_cache" || -L "$sni_cache" ]]; then
        if [[ ! -f "$sni_cache" || -L "$sni_cache" ]] || ! path_owned_by_root "$sni_cache" || \
            ! path_mode_has_no_group_other_write "$sni_cache" || path_tree_has_mountpoint "$sni_cache"; then
            rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script"
            die "$(tr_msg update_script_sni_cache_unsafe)"
        fi
        tmp_old_sni_cache=$(umask 077; mktemp /tmp/A-Box-update-old-sni.XXXXXX) || {
            rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script"
            die "$(tr_msg update_script_sni_snapshot_failed)"
        }
        if ! cp -p -- "$sni_cache" "$tmp_old_sni_cache"; then
            rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script" "$tmp_old_sni_cache"
            die "$(tr_msg update_script_save_sni_cache_failed)"
        fi
        old_cache_exists=1
    fi

    # G10a-05: the script swap is the commit point and the SNI cache
    # is published only after it. The durable transaction record is
    # written first (marker + pending SNI under $ABOX_DIR): a signal
    # during the swap leaves the old script with the old cache (the
    # update simply did not happen) and a record the next
    # lock-holding startup resumes; a signal after the swap leaves
    # the new script with the old cache and the same record, which
    # the resume step completes by publishing the pending SNI. The
    # old /tmp snapshots below are still used by the explicit-failure
    # rollbacks; the SNI snapshot is no longer restored anywhere
    # because the cache is never published before the swap, and
    # sni_store_candidate_cache itself is atomic (a failed publish
    # leaves the old cache intact).
    if ! ota_write_transaction_record "$tmp_sni_normalized" "$sha"; then
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script" "$tmp_old_sni_cache"
        die "$(tr_msg update_script_ota_record_write_failed)"
    fi
    if ! install_binary_atomically "$tmp_update" "$ABOX_DIR/A-Box.sh"; then
        ota_clear_transaction_record
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script" "$tmp_old_sni_cache"
        die "$(tr_msg update_script_ota_atomic_write_failed)"
    fi
    if ! validate_abox_script_file "$ABOX_DIR/A-Box.sh" "$(tr_msg ss2_ctx_persisted)"; then
        rollback_binary_install "$ABOX_DIR/A-Box.sh" "$tmp_old_script" || script_restore_ok=0
        if (( script_restore_ok == 1 )); then
            ota_clear_transaction_record
            rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script" "$tmp_old_sni_cache"
            die "$(tr_msg update_script_ota_persist_verify_failed_restored)"
        fi
        # U226: incomplete rollback keeps the snapshots for manual
        # recovery -- and the transaction record, so the next startup
        # can still complete the SNI publish for the new script.
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        die "$(tprintf update_script_ota_persist_verify_failed_rollback_incomplete "$ABOX_DIR/.ota-transaction")"
    fi
    if ! sni_store_candidate_cache "$tmp_sni_normalized"; then
        rollback_binary_install "$ABOX_DIR/A-Box.sh" "$tmp_old_script" || script_restore_ok=0
        if (( script_restore_ok == 1 )); then
            ota_clear_transaction_record
            rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script" "$tmp_old_sni_cache"
            die "$(tr_msg update_script_ota_sni_commit_failed_restored)"
        fi
        # U226: incomplete rollback keeps the snapshots for manual
        # recovery -- and the transaction record, so the next startup
        # can still complete the SNI publish for the new script.
        rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized"
        die "$(tprintf update_script_ota_sni_commit_failed_rollback_incomplete "$ABOX_DIR/.ota-transaction")"
    fi
    ota_clear_transaction_record
    rm -f -- "$tmp_update" "$tmp_sni_download" "$tmp_sni_normalized" "$tmp_old_script" "$tmp_old_sni_cache"
    msg "${GREEN}$(tr_msg update_script_core_sni_synced)${NC}"
    sleep 2
    export ABOX_INHERITED_LOCK_MODE="$ABOX_RUNTIME_LOCK_MODE"
    exec "$ABOX_DIR/A-Box.sh"
}

force_update_geo() {
    clear
    init_system_environment
    load_optional_abox_env_or_die
    if ! abox_owns_service xray && ! cn_block_enabled; then
        msg "${YELLOW}[!] $(tr_msg force_update_geo_no_xray)${NC}"
        pause_return
        return 0
    fi
    [[ -x "$ABOX_DIR/geo_update.sh" ]] || setup_geo_cron
    msg "${YELLOW}[*] $(tr_msg force_update_geo_fetching)${NC}"
    if ABOX_CALLER_HOLDS_LOCK=1 bash "$ABOX_DIR/geo_update.sh"; then
        msg "${GREEN}$(tr_msg force_update_geo_done)${NC}"
    else
        msg "${RED}[!] $(tr_msg force_update_geo_failed)${NC}"
    fi
    pause_return
}


service_unit_exists() {
    local srv="$1"
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        # S166: exit code alone is not existence (a nonexistent
        # name can list zero units successfully); require an exact
        # first-column match, as __abox_reconcile_systemd_unit does.
        systemctl list-unit-files "${srv}.service" 2>/dev/null | awk -v wanted="${srv}.service" '$1 == wanted { found=1 } END { exit !found }' && return 0
        [[ -f "/etc/systemd/system/${srv}.service" || -f "/lib/systemd/system/${srv}.service" || -f "/usr/lib/systemd/system/${srv}.service" ]] && return 0
    else
        [[ -x "/etc/init.d/${srv}" ]] && return 0
    fi
    return 1
}

# H-23 (Carbon R3): restart gate for config-writing paths. A restart is
# permitted only when the desired state reads RUNNING and the service was
# already running before the change; any failure reading the desired
# state fails closed (no restart). Callers that skip the restart still
# persist the new config on disk.
service_restart_permitted() {
    local svc="$1" _desired
    _desired=$(get_desired_state 2>/dev/null) || return 1
    [[ "$_desired" == RUNNING ]] || return 1
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        systemctl is-active --quiet "$svc" 2>/dev/null || return 1
    else
        rc-service "$svc" status >/dev/null 2>&1 || return 1
    fi
    return 0
}

restart_service_soft() {
    local srv="$1"
    abox_owns_service "$srv" || return 1
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        systemctl daemon-reload >/dev/null 2>&1 || return 1
        systemctl restart "$srv" >/dev/null 2>&1 || return 1
        sleep 2
        systemctl is-active --quiet "$srv" || return 1
        record_core_family_ownership "$srv"
    else
        rc-service "$srv" restart >/dev/null 2>&1 9>&- 10>&- || return 1
        sleep 2
        rc-service "$srv" status >/dev/null 2>&1 || return 1
        record_core_family_ownership "$srv"
    fi
}

enable_abox_service_soft() {
    local srv="$1" state
    abox_owns_service "$srv" || return 1
    if [[ "${INIT_SYS:-}" == systemd ]]; then
        systemctl enable "$srv" >/dev/null 2>&1 || return 1
    elif [[ "${INIT_SYS:-}" == openrc ]]; then
        rc-update add "$srv" default >/dev/null 2>&1 || return 1
    else
        return 1
    fi
    state=$(managed_service_state_value "$srv") || return 1
    [[ "$state" == "$srv|1|enabled" || "$state" == "$srv|0|enabled" ]]
}

start_abox_service_soft() {
    local srv="$1"
    abox_owns_service "$srv" || return 1
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        systemctl daemon-reload >/dev/null 2>&1 || return 1
        systemctl enable "$srv" >/dev/null 2>&1 || return 1
        systemctl restart "$srv" >/dev/null 2>&1 || return 1
        sleep 2
        systemctl is-active --quiet "$srv" || return 1
        record_core_family_ownership "$srv"
    else
        rc-update add "$srv" default >/dev/null 2>&1 || return 1
        rc-service "$srv" restart >/dev/null 2>&1 9>&- 10>&- || return 1
        sleep 2
        rc-service "$srv" status >/dev/null 2>&1 || return 1
        record_core_family_ownership "$srv"
    fi
}

# M-04 (Carbon audit): ensure a managed service is running WITHOUT
# restarting it. service_manager start unconditionally restarts (and its
# die() exits the whole process on failure, so a caller's `|| true` never
# runs); the deployers above already restarted via restart_service_soft,
# so a second restart here only destroys zero-downtime hot-adds and hides
# failures. Returns 1 (never dies) so the caller can roll back.
# Liveness follows the R2C10-02 pattern (managed_service_pid + kill -0).
ensure_service_running_soft() {
    local srv="$1"
    abox_owns_service "$srv" || return 1
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        systemctl enable "$srv" >/dev/null 2>&1 || return 1
        if systemctl is-active --quiet "$srv"; then
            :
        else
            systemctl start "$srv" >/dev/null 2>&1 || return 1
            sleep 2
            systemctl is-active --quiet "$srv" || return 1
            record_core_family_ownership "$srv" || return 1
        fi
    else
        rc-update add "$srv" default >/dev/null 2>&1 || return 1
        if rc-service "$srv" status >/dev/null 2>&1; then
            :
        else
            rc-service "$srv" start >/dev/null 2>&1 9>&- 10>&- || return 1
            sleep 2
            rc-service "$srv" status >/dev/null 2>&1 || return 1
            record_core_family_ownership "$srv" || return 1
        fi
    fi
    local _live_pid='' _tries=0
    while (( _tries < 20 )); do
        _live_pid=$(managed_service_pid "$srv" 2>/dev/null || true)
        if [[ "$_live_pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$_live_pid" 2>/dev/null; then
            return 0
        fi
        _live_pid=''
        sleep 0.25; _tries=$((_tries + 1))
    done
    return 1
}

# P2: Soft-stop a managed service (stop only, do NOT disable).
# Previously called at hysteria smoke test but never defined (command not
# found was swallowed by || true, leaving a stopped service running).
stop_abox_service_soft() {
    local srv="$1"
    abox_owns_service "$srv" || return 1
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        systemctl stop "$srv" >/dev/null 2>&1 || return 1
    else
        rc-service "$srv" stop >/dev/null 2>&1 || return 1
    fi
}

jsonc_strip_comments() {
    local file="$1"
    if command -v python3 >/dev/null 2>&1; then
        python3 -I - "$file" <<'PY_JSONC_STRIP' 2>/dev/null || cat "$file"
import sys
data = open(sys.argv[1], 'r', encoding='utf-8', errors='replace').read()
out = []
i = 0
n = len(data)
in_str = False
esc = False
BS = chr(92)
NL = chr(10)
while i < n:
    c = data[i]
    if in_str:
        out.append(c)
        if esc:
            esc = False
        elif c == BS:
            esc = True
        elif c == '"':
            in_str = False
        i += 1
        continue
    if c == '"':
        in_str = True
        out.append(c)
        i += 1
        continue
    if c == '/' and i + 1 < n and data[i+1] == '/':
        while i < n and data[i] != NL:
            i += 1
        continue
    if c == '/' and i + 1 < n and data[i+1] == '*':
        j = data.find('*/', i + 2)
        if j == -1:
            raise ValueError('unterminated JSONC block comment')
        out.append(' ')
        i = j + 2
        continue
    out.append(c)
    i += 1
sys.stdout.write(''.join(out))
PY_JSONC_STRIP
    else
        cat "$file"
    fi
}

core_expected_listen_ports() {
    local core="$1" cfg="$2"
    case "$core" in
        xray)
            # XRAY-API: exclude the loopback-only gRPC control plane (tag "api")
            # from data-plane health checks; it is infrastructure, not a service port.
            # U228: xray socks listens on UDP only when settings.udp
            # is true (absent/false means TCP-only); emitting udp/ for a
            # TCP-only socks inbound failed the health check outright.
            # G10a-04: the effective transport is method-first
            # (Xray's TransportProtocol.Build(): `method` overrides
            # `network` when set, same rule trojan_xray already uses;
            # an empty method counts as unset). The `effnet` def in
            # the jq below encodes it; core_expected_listen_targets
            # and core_expected_tls_tcp_targets use the same def.
            # q15-N6: a listen that is a Unix path (or "@abstract") with a
            # port is not a TCP/UDP listener: only the unix item is
            # emitted (same rule core_expected_listen_targets already
            # applies; the bare-port enumerator used to emit tcp/<port>
            # for that contradictory shape, which could only fail the
            # health check).
            jsonc_strip_comments "$cfg" 2>/dev/null | jq -r 'def norm: (if type == "number" then tostring elif type == "string" then (if test("^[0-9]+$") then (tonumber | tostring) elif test("^[0-9]+-[0-9]+$") then ((split("-") | map(tonumber)) as $r | "\($r[0])-\($r[1])") else . end) else tostring end); def effnet: (if (.streamSettings.method // "") != "" then .streamSettings.method else (.streamSettings.network // "tcp") end); (.api.tag // "__no_api__") as $apit | ((.inbounds[]? | select(.port != null and .tag != $apit and ((.listen | type) != "string" or ((.listen | contains("/")) | not) and ((.listen | startswith("@")) | not))) | (if .protocol == "shadowsocks" then (if (.settings.network // "tcp") == "tcp" then "tcp/\(.port | norm)" elif (.settings.network // "tcp") == "udp" then "udp/\(.port | norm)" else "tcp/\(.port | norm)\nudp/\(.port | norm)" end) elif .protocol == "socks" then (if .settings.udp == true then "tcp/\(.port | norm)\nudp/\(.port | norm)" else "tcp/\(.port | norm)" end) elif .protocol == "dokodemo-door" then (if (.settings.network // "tcp") == "tcp" then "tcp/\(.port | norm)" elif (.settings.network // "tcp") == "udp" then "udp/\(.port | norm)" else "tcp/\(.port | norm)\nudp/\(.port | norm)" end) elif effnet == "kcp" or effnet == "mkcp" or effnet == "quic" then "udp/\(.port | norm)" else "tcp/\(.port | norm)" end)) , (.inbounds[]? | select((.listen | type == "string") and ((.listen | contains("/")) or (.listen | startswith("@"))) and .tag != $apit) | "unix/\(.listen)"))' 2>/dev/null
            ;;
        singbox)
            jsonc_strip_comments "$cfg" 2>/dev/null | jq -r 'def norm: (if type == "number" then tostring elif type == "string" then (if test("^[0-9]+$") then (tonumber | tostring) elif test("^[0-9]+-[0-9]+$") then ((split("-") | map(tonumber)) as $r | "\($r[0])-\($r[1])") else . end) else tostring end); .inbounds[]? | select(.listen_port != null) | (if .type == "hysteria2" or .type == "tuic" then "udp/\(.listen_port | norm)" elif .type == "shadowsocks" then (if .network == "tcp" then "tcp/\(.listen_port | norm)" elif .network == "udp" then "udp/\(.listen_port | norm)" else "tcp/\(.listen_port | norm)", "udp/\(.listen_port | norm)" end) elif .type == "socks" or .type == "mixed" then "tcp/\(.listen_port | norm)" elif .type == "direct" then (if .network == "tcp" then "tcp/\(.listen_port | norm)" elif .network == "udp" then "udp/\(.listen_port | norm)" else "tcp/\(.listen_port | norm)", "udp/\(.listen_port | norm)" end) else "tcp/\(.listen_port | norm)" end)' 2>/dev/null
            ;;
        hysteria)
            # Hysteria 2 config uses listen: :PORT (or [::]:PORT).
            # Top-level listen only (nested keys ignored); quoted keys accepted; default udp/443 when absent.
            awk '
                {
                    k=$0; gsub(/["'"'"']/, "", k)
                    if ($0 !~ /^[ \t]/ && k ~ /^listen:/) {
                        found=1
                        v=k; sub(/^listen:[ \t\r]*/, "", v); sub(/[ \t\r#].*$/, "", v)
                        sub(/^.*:/, "", v)
                        # C-01: Port ranges like :20000-25000 must use FIRST port, not concat to 2000025000.
                        sub(/-.*$/, "", v)
                        gsub(/[^0-9]/, "", v)
                        # 08d-03: normalize a leading-zero port (Hysteria
                        # accepts listen: :0443) to decimal, so it does
                        # not reach ss matching as udp/0443 (ss shows
                        # :443). The empty check stays on the string form.
                        if (v != "") { v = v + 0; print "udp/" v }
                    }
                }
                END { if (!found) print "udp/443" }
            ' "$cfg" 2>/dev/null
            ;;
        *) return 1 ;;
    esac
}

# G10a-03: expected listeners as proto/address/port triples, plus
# unix/<path> (same shapes as core_expected_listen_ports, with the
# listen address added). core_ports_listening matches the full
# (address, port) pair and the owning process name against these;
# the bare proto/port list cannot tell a foreign listener on another
# address (or another process on the same port) from the core's own.
# Address defaults mirror the binaries: xray binds 0.0.0.0 when
# listen is omitted, sing-box binds 127.0.0.1 (verified against the
# pinned sing-box 1.14.8 binary), hysteria defaults to :443 (all
# interfaces). Brackets are stripped so "[::1]" and "::1" compare
# equal. A listen that is a Unix path (or "@abstract") with a port
# is not a TCP/UDP listener: only the unix target is emitted (the
# bare-port enumerator used to emit tcp/<port> for that contradictory
# shape, which could only fail the health check).
core_expected_listen_targets() {
    local core="$1" cfg="$2"
    case "$core" in
        xray)
            # XRAY-API: exclude the loopback-only gRPC control plane (tag "api")
            # from data-plane health checks; it is infrastructure, not a service port.
            # U228: xray socks listens on UDP only when settings.udp
            # is true (absent/false means TCP-only).
            jsonc_strip_comments "$cfg" 2>/dev/null | jq -r 'def normlist: (if type == "number" then [tostring] elif type == "string" then (if test("^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$") then (split(",") | map(if test("^[0-9]+-[0-9]+$") then . else (tonumber | tostring) end)) else [.] end) else [tostring] end); def effnet: (if (.streamSettings.method // "") != "" then .streamSettings.method else (.streamSettings.network // "tcp") end); def addr: (if (.listen | type) == "string" and .listen != "" then (.listen | gsub("\\[|\\]"; "")) else "0.0.0.0" end); def protos: (if .protocol == "shadowsocks" then (if (.settings.network // "tcp") == "tcp" then ["tcp"] elif (.settings.network // "tcp") == "udp" then ["udp"] else ["tcp","udp"] end) elif .protocol == "socks" then (if .settings.udp == true then ["tcp","udp"] else ["tcp"] end) elif .protocol == "dokodemo-door" then (if (.settings.network // "tcp") == "tcp" then ["tcp"] elif (.settings.network // "tcp") == "udp" then ["udp"] else ["tcp","udp"] end) elif effnet == "kcp" or effnet == "mkcp" or effnet == "quic" then ["udp"] else ["tcp"] end); (.api.tag // "__no_api__") as $apit | ((.inbounds[]? | select(.port != null and .tag != $apit and ((.listen | type) != "string" or ((.listen | contains("/")) | not) and ((.listen | startswith("@")) | not))) | protos[] as $pr | (.port | normlist)[] as $pt | "\($pr)/\(addr)/\($pt)") , (.inbounds[]? | select((.listen | type == "string") and ((.listen | contains("/")) or (.listen | startswith("@"))) and .tag != $apit) | "unix/\(.listen)"))' 2>/dev/null
            ;;
        singbox)
            jsonc_strip_comments "$cfg" 2>/dev/null | jq -r 'def normlist: (if type == "number" then [tostring] elif type == "string" then (if test("^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$") then (split(",") | map(if test("^[0-9]+-[0-9]+$") then . else (tonumber | tostring) end)) else [.] end) else [tostring] end); def addr: (if (.listen | type) == "string" and .listen != "" then (.listen | gsub("\\[|\\]"; "")) else "127.0.0.1" end); .inbounds[]? | select(.listen_port != null) | (if .type == "hysteria2" or .type == "tuic" then ["udp"] elif .type == "shadowsocks" then (if .network == "tcp" then ["tcp"] elif .network == "udp" then ["udp"] else ["tcp","udp"] end) elif .type == "socks" or .type == "mixed" then ["tcp"] elif .type == "direct" then (if .network == "tcp" then ["tcp"] elif .network == "udp" then ["udp"] else ["tcp","udp"] end) else ["tcp"] end) as $prs | $prs[] as $pr | (.listen_port | normlist)[] as $pt | "\($pr)/\(addr)/\($pt)"' 2>/dev/null
            ;;
        hysteria)
            # Hysteria 2 config uses listen: :PORT (or [::]:PORT, or host:PORT).
            # Top-level listen only (nested keys ignored); quoted keys accepted; default udp/0.0.0.0/443 when absent.
            awk '
                {
                    k=$0; gsub(/["'"'"'"]/, "", k)
                    if ($0 !~ /^[ \t]/ && k ~ /^listen:/) {
                        found=1
                        v=k; sub(/^listen:[ \t\r]*/, "", v); sub(/[ \t\r#].*$/, "", v)
                        # Port is after the last ":"; host is before it.
                        p=v; sub(/^.*:/, "", p)
                        h=v; sub(/:[^:]*$/, "", h)
                        gsub(/\[|\]/, "", h)
                        # C-01: Port ranges like :20000-25000 must use FIRST port, not concat to 2000025000.
                        sub(/-.*$/, "", p)
                        gsub(/[^0-9]/, "", p)
                        # 08d-03: normalize a leading-zero port (Hysteria
                        # accepts listen: :0443) to decimal, so it does
                        # not reach ss matching as udp/0443 (ss shows
                        # :443). The empty check stays on the string form.
                        if (p != "") { p = p + 0; if (h == "") h = "0.0.0.0"; print "udp/" h "/" p }
                    }
                }
                END { if (!found) print "udp/0.0.0.0/443" }
            ' "$cfg" 2>/dev/null
            ;;
        *) return 1 ;;
    esac
}

core_ports_listening() {
    local core="$1" cfg="$2" spec proto port flags any=0
    local -a checks=()
    local lo hi p enum_out enum_rc addr rest
    # G10a-03: process names ss -p may report for this core's
    # listeners (xray-latest is the same family under its own
    # service/binary). A listener owned by any other process never
    # counts, even on the right port.
    local _names=''
    case "$core" in
        xray) _names='xray|xray-latest' ;;
        singbox) _names='sing-box' ;;
        hysteria) _names='hysteria' ;;
    esac
    # q15-N3: the ss users field must name the MANAGED core process, not
    # just any same-named binary: a foreign xray on the expected
    # endpoint used to satisfy the check. Resolve the managed PID
    # (systemd MainPID or the OpenRC pidfile, via managed_service_pid)
    # and require pid=<that> in the users entry. When the managed PID
    # cannot be determined, ownership cannot be proven, so the check
    # fails closed -- the same doctrine as a missing users field.
    # (A/B-tested 2026-12-01: a name-only fallback would still pass a
    # foreign process whenever the PID is undetermined.)
    local _svc='' _mpid=''
    case "$core" in
        xray) _svc='xray' ;;
        singbox) _svc='sing-box' ;;
        hysteria) _svc='hysteria' ;;
    esac
    _mpid=$(managed_service_pid "$_svc" 2>/dev/null || true)
    _mpid=${_mpid%%$'\n'*}
    if [[ ! "$_mpid" =~ ^[0-9]+$ || "$_mpid" -le 1 ]]; then
        msg "${RED}[!] $(tprintf core_ports_listening_pid_unknown "${core}")${NC}"
        return 1
    fi
    enum_out=$(core_expected_listen_targets "$core" "$cfg" 2>/dev/null); enum_rc=$?
    if (( enum_rc != 0 )); then
        msg "${RED}[!] $(tprintf core_ports_listening_enum_failed "${core}" "${cfg}")${NC}"
        return 1
    fi
    while IFS= read -r spec; do
        if [[ "$spec" =~ ^unix/(.+)$ ]]; then
            checks+=("$spec")
        elif [[ "$spec" =~ ^(tcp|udp)/([^/]+)/([0-9]+)-([0-9]+)$ ]]; then
            # R4C16-03: expand a range spec to single-port entries so it
            # is probed instead of skipped (a range-only inbound no longer
            # yields any=0, and a failing port inside a range is caught).
            # A reversed range yields no entries (the for loop is skipped).
            # 08d-03: 10# so a leading-zero bound (0443) is decimal 443,
            # not octal 291 in arithmetic context.
            proto="${BASH_REMATCH[1]}"; addr="${BASH_REMATCH[2]}"; lo=$((10#${BASH_REMATCH[3]})); hi=$((10#${BASH_REMATCH[4]}))
            for ((p=lo; p<=hi; p++)); do checks+=("$proto/$addr/$p"); done
        elif [[ "$spec" =~ ^(tcp|udp)/([^/]+)/([0-9]+)$ ]]; then
            # 08d-03: normalize a leading-zero spec (udp/0443) to
            # decimal here too, so the ss match below sees :443.
            checks+=("${BASH_REMATCH[1]}/${BASH_REMATCH[2]}/$((10#${BASH_REMATCH[3]}))")
        else
            # G10a CL-11: an unrecognised spec is a fail-closed
            # diagnostic, never a silent drop -- a comma list or
            # garbage port that reaches this loop must fail the gate,
            # not vanish while the other inbounds pass.
            msg "${RED}[!] Unrecognised listen target '${spec}' for ${core}; refusing to pass the health gate.${NC}"
            return 1
        fi
    done < <(printf '%s\n' "$enum_out" | awk '!seen[$0]++')
    for spec in "${checks[@]}"; do
        if [[ "$spec" == unix/* ]]; then
            sockpath="${spec#unix/}"
            any=1
            # G10a-03: the socket path alone does not prove ownership;
            # the users:((...)) process list must name this core's
            # binary. A line without users:(...) (no -p data) cannot
            # prove ownership and does not count (fail closed).
            # a18-N1: ss needs -p here (like -lntp/-lnup on the
            # TCP/UDP branches) or no users field is ever emitted.
            # q15-N7: match the path as a whole field span, not $5: ss
            # pads columns and a path containing spaces spans several
            # whitespace fields, so $5 held only its first word and
            # such a listener could never match. Strip the first four
            # columns, require the remainder to start with the full
            # path at a field boundary, and (q15-N3) require the
            # managed PID in the users entry.
            if ! ss -H -lnxp 2>/dev/null | awk -v p="$sockpath" -v names="$_names" -v mpid="$_mpid" '{ rest = $0; sub(/^[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", rest); if (index(rest, p) != 1) next; after = substr(rest, length(p) + 1); if (after !~ /^[ \t]/) next; u = index($0, "users:((\""); if (u == 0) next; if (match(substr($0, u), "\"(" names ")\",pid=" mpid "[,)]")) found=1 } END{exit !found}'; then
                msg "${RED}[!] $(tprintf core_ports_listening_unix_not_listening "${core}" "${sockpath}")${NC}"
                return 1
            fi
            continue
        fi
        proto="${spec%%/*}"; rest="${spec#*/}"; addr="${rest%/*}"; port="${rest##*/}"
        any=1
        [[ "$proto" == tcp ]] && flags='-H -lntp' || flags='-H -lnup'
        # G10a-03: match the full (address, port) pair AND the owning
        # process. A port-only suffix match lets a foreign process on
        # another address (e.g. nginx on 127.0.0.1:443) satisfy the
        # check for an expected 0.0.0.0:443 listener, and a foreign
        # process on the same address:port would satisfy it too.
        # Single-protocol ss omits the Netid column, so Local
        # Address:Port is $4. A line without users:(...) (no -p data)
        # cannot prove ownership and does not count (fail closed).
        # a19-N1: ss renders a dual-stack :: listener as *:port, so an
        # expected :: must also accept * (the enumerator never emits
        # *, and an explicit * listen is matched by the same rule).
        # q15-N3: the users entry must carry pid=<managed PID>, not
        # just a matching binary name (see the _mpid gate above).
        # q15-N5: compare addresses in canonical expanded form
        # (canon6): a config spelling like 0:0:0:0:0:0:0:1 is the same
        # listener ss prints as ::1, and only the :: <-> * wildcard
        # special case existed before.
        # shellcheck disable=SC2086
        if ! ss $flags 2>/dev/null | awk -v addr="$addr" -v port="$port" -v names="$_names" -v mpid="$_mpid" '
            function canon6(a,    n, g, i, k, x, out, miss, start, expl, emitted) {
                if (a !~ /:/) return a
                if (a ~ /\./) return a
                a = tolower(a)
                n = split(a, g, ":")
                start = 0
                for (i = 1; i <= n; i++) if (g[i] == "") { start = i; break }
                if (start == 0) {
                    out = ""
                    for (i = 1; i <= n; i++) {
                        x = g[i]; sub(/^0+/, "", x); if (x == "") x = "0"
                        out = out (i > 1 ? ":" : "") x
                    }
                    return out
                }
                expl = 0
                for (i = 1; i <= n; i++) if (g[i] != "") expl++
                miss = 8 - expl
                if (miss < 0) miss = 0
                out = ""; emitted = 0
                i = 1
                while (i <= n) {
                    if (i == start) {
                        for (k = 1; k <= miss; k++) { out = out (emitted ? ":" : "") "0"; emitted++ }
                        while (i <= n && g[i] == "") i++
                        continue
                    }
                    x = g[i]; sub(/^0+/, "", x); if (x == "") x = "0"
                    out = out (emitted ? ":" : "") x; emitted++
                    i++
                }
                return out
            }
            {
                local = $4; pp = local; sub(/^.*:/, "", pp); if (pp != port) next
                aa = local; sub(/:[^:]*$/, "", aa); gsub(/^\[|\]$/, "", aa)
                if (canon6(aa) != canon6(addr) && !(canon6(addr) == "0:0:0:0:0:0:0:0" && aa == "*")) next
                u = index($0, "users:((\""); if (u == 0) next
                if (match(substr($0, u), "\"(" names ")\",pid=" mpid "[,)]")) found=1
            }
            END { exit !found }
        '; then
            msg "${RED}[!] $(tprintf core_ports_listening_port_not_listening "${core}" "${port}" "${proto}")${NC}"
            return 1
        fi
    done
    if (( any == 0 )); then
        msg "${RED}[!] $(tprintf core_ports_listening_no_expected "${core}")${NC}"
        return 1
    fi
    return 0
}

# F-01: data-plane smoke probe. Verifies the listening port actually speaks
# TLS (not just TCP accept) by sending a minimal ClientHello and requiring
# a ServerHello/fallback response. Catches binaries that start and listen
# but cannot complete handshakes (e.g. protocol regressions).
# P1-2: Return only TLS-capable inbound ports (for TLS smoke probe).
# B9-02: core_tls_listen_ports removed (dead code; production uses
# core_expected_tls_tcp_targets). 2026-10-16.

# C-01: Only TLS/REALITY TCP ports may receive a TLS ClientHello probe.
# Probing plain-TCP inbounds (SS, non-TLS vless) or UDP ports causes false failures.
core_expected_tls_tcp_targets() {
    # R15-06/07/08: enumerate per-inbound (host, port) TLS targets as TSV
    # (host<TAB>port, one line per target), NOT bare ports. For xray and
    # singbox, the config is stripped (JSONC) and parsed with each step
    # checked separately: the
    # strip helper falls back to cat when its python fails, so only the
    # parse check can catch a strip failure. The document shape is
    # validated (one object, .inbounds null-or-array) so an empty or
    # unparseable document never becomes a successful no-TLS. A
    # selected-but-unusable target is DIAGNOSED (rc 1), never silently
    # skipped: non-scalar port, hostname listen (listen accepts an IP or
    # a Unix socket, not a hostname), unclassified transport. An omitted
    # sing-box listen binds 127.0.0.1 (verified by running the pinned
    # sing-box 1.14.8 binary; the docs mark listen Required but the
    # binary does not enforce it). Dedup is on host+port
    # (same port on different addresses is legitimate). Unix listeners
    # (path or abstract "@name") are not TCP targets. Xray: any protocol
    # with TLS/REALITY security on a TCP transport (tcp/raw/ws/websocket/
    # grpc/http/h2/httpupgrade/xhttp/splithttp); kcp/mkcp/quic excluded;
    # the "api" control-plane inbound is excluded. sing-box: any type with
    # tls.enabled, except the UDP types tuic/hysteria2/hysteria and any
    # inbound whose configured network is UDP-only.
    local core="$1" cfg="$2"
    local _stripped _strip_rc _doc _doc_rc _targets _enum_rc _line _diag
    [[ -f "$cfg" && ! -L "$cfg" ]] || { msg "${RED}[!] $(tprintf core_expected_tls_tcp_targets_config_missing "${cfg}")${NC}" >&2; return 1; }
    # R1-F16-1: only xray/singbox use the JSON(C) inbound schema below.
    # Hysteria config is YAML and its primary listener is QUIC/UDP;
    # other cores are not enumerated here. Return before parsing so an
    # unparsable-as-JSON config cannot fail the health gate.
    case "$core" in
        xray|singbox) ;;
        *) return 0 ;;
    esac
    _stripped=$(jsonc_strip_comments "$cfg" 2>/dev/null); _strip_rc=$?
    (( _strip_rc == 0 )) || { msg "${RED}[!] $(tprintf core_expected_tls_tcp_targets_strip_failed "${cfg}")${NC}" >&2; return 1; }
    _doc=$(printf '%s' "$_stripped" | jq -s -c 'if length == 1 then .[0] else error("expected exactly one JSON document") end' 2>/dev/null); _doc_rc=$?
    (( _doc_rc == 0 )) || { msg "${RED}[!] $(tprintf core_expected_tls_tcp_targets_parse_failed "${cfg}")${NC}" >&2; return 1; }
    printf '%s' "$_doc" | jq -e 'type == "object" and (.inbounds == null or (.inbounds | type == "array"))' >/dev/null 2>&1 || { msg "${RED}[!] $(tprintf core_expected_tls_tcp_targets_bad_shape "${cfg}")${NC}" >&2; return 1; }
    case "$core" in
        xray)
            # R7-F16-5: a string port is normalized before the scalar
            # check (see the $ports step below): a pure-digit string
            # becomes its number, and a "lo-hi" range contributes only
            # its first port (the probe target is a single port; the
            # range's other ports are not probed). GPT re-review
            # (2026-12-03): Xray also accepts comma lists, including
            # mixed "443,8443-8445" -- each scalar becomes a target
            # and each range contributes its first port. Anything else
            # is still a diagnostic, never silently skipped.
            _targets=$(printf '%s' "$_doc" | jq -c '(.api.tag // "__no_api__") as $apit | .inbounds[]? | select(.tag != $apit) | select(.streamSettings.security == "tls" or .streamSettings.security == "reality") | (.listen // "0.0.0.0") as $listen | (if (.streamSettings.method // "") != "" then .streamSettings.method else (.streamSettings.network // "tcp") end) as $net | if ($listen | type) != "string" then {"diag": "non-string listen on a TLS inbound"} elif ($listen | contains("/") or startswith("@")) then empty elif (["tcp","raw","ws","websocket","grpc","http","h2","httpupgrade","xhttp","splithttp"] | index($net)) then (if $listen == "0.0.0.0" then "127.0.0.1" elif $listen == "::" then "::1" elif ($listen | test("^(\\d{1,3}\\.){3}\\d{1,3}$") or contains(":")) then ($listen | gsub("^\\[|\\]$"; "")) else null end) as $host | (.port) as $raw_port | (if ($raw_port | type) == "number" then [$raw_port] elif ($raw_port | type) == "string" and ($raw_port | test("^[0-9]+$")) then [($raw_port | tonumber)] elif ($raw_port | type) == "string" and ($raw_port | test("^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$")) then (($raw_port | split(",")) as $parts | [$parts[] | if test("^[0-9]+-[0-9]+$") then ((split("-") | map(tonumber)) as $r | if $r[0] >= 1 and $r[0] <= 65535 and $r[1] >= 1 and $r[1] <= 65535 and $r[0] <= $r[1] then $r[0] else null end) else tonumber end] | if any(. == null) then null else . end) else null end) as $ports | if ($ports | type != "array") or ($ports | length) == 0 or ([$ports[] | select(. < 1 or . > 65535)] | length) > 0 then {"diag": ("non-scalar TLS port " + (($raw_port // "?") | tostring))} elif $host == null then {"diag": ("hostname listen " + $listen + " is not a dialable address")} else ($ports[] as $port | {"host": $host, "port": $port, "reality": (.streamSettings.security == "reality")}) end elif $net == "kcp" or $net == "mkcp" or $net == "quic" then empty else {"diag": ("unclassified TLS transport " + ($net | tostring))} end' 2>/dev/null); _enum_rc=$?
            ;;
        singbox)
            _targets=$(printf '%s' "$_doc" | jq -c '.inbounds[]? | select(.tls.enabled == true) | select(.type != "tuic" and .type != "hysteria2" and .type != "hysteria") | select((.network // "tcp") != "udp") | if (.listen | type != "string") and .listen != null then {"diag": "non-string listen on a TLS inbound"} elif ((.listen // "") | contains("/") or startswith("@")) then empty else (if (.listen == null or .listen == "") then "127.0.0.1" elif .listen == "0.0.0.0" then "127.0.0.1" elif .listen == "::" then "::1" elif (.listen | test("^(\\d{1,3}\\.){3}\\d{1,3}$") or contains(":")) then (.listen | gsub("^\\[|\\]$"; "")) else null end) as $host | (.listen_port) as $port | if ($port | type != "number") or $port < 1 or $port > 65535 then {"diag": ("non-scalar TLS port " + (($port // "?") | tostring))} elif $host == null then {"diag": ("hostname listen " + .listen + " is not a dialable address")} else {"host": $host, "port": $port, "reality": (.tls.reality.enabled == true)} end end' 2>/dev/null); _enum_rc=$?
            ;;
        # hysteria (and any other core): no TLS TCP inbounds to enumerate;
        # a parsed config with no targets probes nothing. The health gate
        # calls this probe for hysteria too -- it must not fail there.
        *) return 0 ;;
    esac
    (( _enum_rc == 0 )) || { msg "${RED}[!] $(tprintf core_expected_tls_tcp_targets_enum_failed "${cfg}")${NC}" >&2; return 1; }
    while IFS= read -r _line || [[ -n "$_line" ]]; do
        [[ -n "$_line" ]] || continue
        _diag=$(printf '%s' "$_line" | jq -r 'if has("diag") then .diag else empty end' 2>/dev/null)
        if [[ -n "$_diag" ]]; then
            msg "${RED}[!] $(tprintf core_expected_tls_tcp_targets_diag "${_diag}" "${cfg}")${NC}" >&2
            return 1
        fi
        printf '%s' "$_line" | jq -r '"\(.host)\t\(.port)\t\(if .reality then 1 else 0 end)"' 2>/dev/null || { msg "${RED}[!] $(tprintf core_expected_tls_tcp_targets_bad_target "${cfg}")${NC}" >&2; return 1; }
    done <<< "$_targets"
    return 0
}

core_tls_smoke_probe() {
    local core="$1" cfg="$2" host port reality _targets _enum_rc _dedup _dedup_rc
    # R1-16-F3 (revised R15-07): probe each inbound at ITS OWN listen
    # address -- a :: listener via ::1, a 0.0.0.0 listener via 127.0.0.1,
    # an explicit IP via itself; never the host wildcard preference.
    # R15-06: enumeration runs FIRST and its failure is a gate failure,
    # never a vacuous pass. A parsed config with no TLS inbounds
    # legitimately probes nothing.
    _targets=$(core_expected_tls_tcp_targets "$core" "$cfg"); _enum_rc=$?
    (( _enum_rc == 0 )) || return 1
    # G10a CL-14: the dedup stage runs in a command substitution whose
    # status IS checked -- it used to run in a process substitution
    # whose failure yielded an empty target list and a vacuous pass.
    _dedup=$(printf '%s\n' "$_targets" | awk '!seen[$0]++'); _dedup_rc=$?
    (( _dedup_rc == 0 )) || { msg "${RED}[!] ${core} TLS target dedup failed.${NC}" >&2; return 1; }
    # C-01 NUL: Do NOT store ClientHello in Bash var (Bash strips \x00). Send via printf in subshell.
    # Valid 50-byte TLS 1.2 ClientHello: Record len 0x002d (45), HandshakeType 0x01 (ClientHello), Handshake len 0x000029 (41).
    while IFS=$'\t' read -r host port reality || [[ -n "$host" ]]; do
        [[ -z "$host" && -z "$port" ]] && continue
        [[ -n "$host" && "$port" =~ ^[0-9]+$ && "$reality" =~ ^[01]$ ]] || { msg "${RED}[!] $(tprintf core_tls_smoke_probe_bad_target "${core}" "${host}" "${port}")${NC}" >&2; return 1; }
        # Open TCP, send ClientHello, read the full 5-byte TLS record
        # header plus its declared payload. Only a TLS record proves
        # the data plane is alive: first byte 0x16 (ServerHello, incl.
        # REALITY fallback to a TLS site) or 0x15 (Alert, accepted
        # ONLY for a REALITY inbound, whose fallback site answers a
        # fatal alert -- a plain-TLS endpoint answering an alert
        # cannot complete handshakes and must fail, G10a CL-15 --
        # except a fatal protocol_version alert, which is a TLS
        # 1.3-only listener refusing the TLS 1.2 ClientHello).
        # A non-TLS target is a misconfiguration and fails.
        # Timeout 5s. The destination is passed as DATA ($1/$2), never
        # interpolated into the child shell source: the host comes from
        # config text (R15-07).
        if ! timeout 5 bash -c '
            exec 3<>/dev/tcp/$1/$2 || exit 1
            printf "\x16\x03\x01\x00\x2d\x01\x00\x00\x29\x03\x03\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x00\x00\x02\x00\x2f\x01\x00" >&3 || exit 1
            # 08d-01: read the full 5-byte TLS record header. The old
            # `read -d ""` stopped at the first NUL (the length high
            # byte is usually 0x00), so it verified only the first
            # three bytes and passed a truncated record prefix.
            # head -c reads exact bytes; od turns them into hex
            # (Bash vars cannot hold NULs).
            hdr=$(head -c 5 <&3 | od -An -tx1 | tr -d " \n") || exit 1
            [[ "${#hdr}" == 10 ]] || exit 1
            rtype="${hdr:0:2}"; rlen=$((16#${hdr:6:2} * 256 + 16#${hdr:8:2}))
            [[ "${hdr:2:2}" == 03 ]] || exit 1
            (( rlen >= 1 && rlen <= 16384 )) || exit 1
            # Read the full declared payload: a truncated record
            # (fewer bytes than the header promises) must fail.
            # The payload hex is inspected for the alert case below.
            _payload=$(head -c "$rlen" <&3 | od -An -tx1 | tr -d " \n") || exit 1
            [[ "${#_payload}" == $((rlen * 2)) ]] || exit 1
            # S165: only a TLS record proves the data plane: first
            # byte 0x16 (Handshake/ServerHello) or 0x15 (Alert, $3==1
            # only: a REALITY fallback site -- a plain-TLS endpoint
            # answering an alert cannot complete handshakes, G10a
            # CL-15), major version 0x03, length 1..16384. Plaintext
            # (or any other record type) must fail.
            # GPT re-review (2026-12-03): one plain-TLS alert IS
            # proof of a live TLS speaker -- fatal protocol_version
            # (level 02, desc 46): a TLS 1.3-only listener answers
            # the TLS 1.2 ClientHello exactly this way. Any other
            # alert on a plain-TLS endpoint still fails.
            if [[ "$rtype" == 16 ]]; then
                :
            elif [[ "$rtype" == 15 && "$3" == 1 ]]; then
                :
            elif [[ "$rtype" == 15 && "$3" == 0 && "$_payload" == "0246" ]]; then
                :
            else
                exit 1
            fi
        ' _ "$host" "$port" "$reality" 2>/dev/null; then
            msg "${RED}[!] $(tprintf core_tls_smoke_probe_no_response "${core}" "${host}" "${port}")${NC}" >&2
            return 1
        fi
    done <<< "$_dedup"
    return 0
}

core_post_upgrade_health_gate() {
    local core="$1" cfg bin
    case "$core" in
        xray)
            cfg='/usr/local/etc/xray/config.json'; bin='/usr/local/bin/xray'
            [[ -x "$bin" && -f "$cfg" ]] || return 1
            XRAY_LOCATION_ASSET=/usr/local/share/xray "$bin" run -test -config "$cfg" >/dev/null 2>&1 || return 1
            ;;
        singbox)
            cfg='/etc/sing-box/config.json'; bin='/usr/local/bin/sing-box'
            [[ -x "$bin" && -f "$cfg" ]] || return 1
            "$bin" check -c "$cfg" >/dev/null 2>&1 || return 1
            ;;
        hysteria)
            cfg='/etc/hysteria/config.yaml'; bin='/usr/local/bin/hysteria'
            [[ -x "$bin" && -f "$cfg" ]] || return 1
            ;;
        *) return 1 ;;
    esac
    # P1-1: systemd unit is 'sing-box' (with hyphen), not internal name 'singbox'.
    local svc="$core"
    [[ "$core" == 'singbox' ]] && svc='sing-box'
    is_service_running "$svc" || return 1
    core_ports_listening "$core" "$cfg" || return 1
    # F-01: data-plane smoke probe (TLS handshake check). Set
    # ABOX_SKIP_TRAFFIC_PROBE=1 to bypass (not recommended).
    if [[ "${ABOX_SKIP_TRAFFIC_PROBE:-0}" != "1" ]]; then
        core_tls_smoke_probe "$core" "$cfg" || return 1
    fi
}

# R62-L02: shared version-direction gate for the three core-only
# upgrade functions (xray / sing-box / hysteria). Calls
# core_version_upgrade_decision and maps its outcome: 0 proceeds;
# 3 (current above target) / 4 (already at target) print the
# caller's skip/already message and return 3/4 so the caller can
# return 0; 1 (downgrade refused) / 2 (uncomparable) / unexpected
# die with the caller's message. Message strings are preformatted by
# the caller: each core has its own translation keys and tprintf
# enforces exact arg counts, so the keys cannot be shared. $10 is an
# optional staged temp dir: when given, a die/skip/already outcome
# removes it first (the final gate's tmp; the initial gate passes
# '' because no tmp exists yet) and skip/already also clear
# ABOX_CORE_UPGRADE_TMP, matching the inline code. Returns 0/3/4.
_core_upgrade_version_direction() {
    local current_tag="$1" target_ref="$2" pinned_flag="$3" allow_downgrade="$4"
    local downgrade_msg="$5" incomparable_msg="$6" skip_msg="$7" already_msg="$8" unexpected_msg="$9" tmp_dir="${10:-}"
    local decision=0
    core_version_upgrade_decision "$current_tag" "$target_ref" "$pinned_flag" "$allow_downgrade"
    decision=$?
    case "$decision" in
        0) return 0 ;;
        1) [[ -n "$tmp_dir" ]] && rm -rf -- "$tmp_dir"; die "$downgrade_msg" ;;
        2) [[ -n "$tmp_dir" ]] && rm -rf -- "$tmp_dir"; die "$incomparable_msg" ;;
        3) msg "${YELLOW}[!] ${skip_msg}${NC}"; if [[ -n "$tmp_dir" ]]; then rm -rf -- "$tmp_dir"; ABOX_CORE_UPGRADE_TMP=''; fi; return 3 ;;
        4) msg "${GREEN}[OK] ${already_msg}${NC}"; if [[ -n "$tmp_dir" ]]; then rm -rf -- "$tmp_dir"; ABOX_CORE_UPGRADE_TMP=''; fi; return 4 ;;
        *) [[ -n "$tmp_dir" ]] && rm -rf -- "$tmp_dir"; die "$unexpected_msg" ;;
    esac
}

# R62-L02: shared install/commit tail for the three core-only upgrade
# functions. $1 = service (xray | sing-box | hysteria), $2 = health-gate
# arg (xray | singbox | hysteria), $3 = installed binary path,
# $4 = staged binary path, $5 = staged temp dir, $6 = was_active (0/1),
# $7/$8 = old/new version strings, $9 = backup-failure message,
# ${10} = install-failure message, ${11} = ownership-failure tr_msg key,
# ${12} = OK message, ${13} = optional stopped-state smoke-test function
# (hysteria only: it has no standalone config-check command, so a
# stopped service gets a temporary start + port probe + stop cycle
# instead of a blind OK; the other cores pass '' and skip it).
_core_upgrade_commit_install() {
    local svc="$1" health_arg="$2" bin_path="$3" staged_path="$4" tmp="$5" was_active="$6" old_ver="$7" new_ver="$8"
    local backup_fail_msg="$9" install_fail_msg="${10}" ownership_fail_key="${11}" ok_msg="${12}" smoke_fn="${13:-}"
    local backup=''
    # G10a CL-02: the local binary backup (cp -a) runs BEFORE arming.
    # A copy failure dies with the die hook still empty, so no
    # full-stack rollback fires for a failure that changed nothing.
    # Only the atomic install itself is a mutating step, so the arm
    # sits between the backup copy and the install.
    [[ -f "$bin_path" ]] && { backup="$tmp/$(basename "$bin_path").backup"; cp -a "$bin_path" "$backup" || { rm -rf "$tmp"; die "$backup_fail_msg"; }; }
    # M-11: prechecks are done; arm the transaction now, immediately
    # before the first mutating step (the atomic binary install).
    core_upgrade_transaction_arm
    install_binary_atomically "$staged_path" "$bin_path" || { rm -rf "$tmp"; die "$install_fail_msg"; }
    if [[ "$was_active" == '1' ]]; then
        if ! restart_service_soft "$svc" || ! core_post_upgrade_health_gate "$health_arg"; then
            rollback_core_upgrade_verified "$svc" "$bin_path" "$backup" "$tmp"
        fi
    else
        if [[ -n "$smoke_fn" ]]; then
            if ! "$smoke_fn"; then
                msg "${RED}[!] New Hysteria binary failed smoke test with current config. Rolling back...${NC}"
                rollback_core_upgrade_verified "$svc" "$bin_path" "$backup" "$tmp" "$was_active"
            fi
        fi
        # P1-A: service was stopped, so restart_service_soft (which refreshes
        # the ownership manifest) was skipped. Record the new binary now to
        # keep /etc/ddr/.managed-core-files.tsv in sync.
        record_core_family_ownership "$svc" || { rm -rf "$tmp"; die "$(tr_msg "$ownership_fail_key")"; }
    fi
    msg "${GREEN}[OK] ${ok_msg}${NC} ${old_ver:-unknown} -> ${new_ver:-unknown}"
    rm -rf -- "$tmp"
    ABOX_CORE_UPGRADE_TMP=''
}

upgrade_xray_core_only() {
    local was_active=0 active_state='' backup='' tmp xray_zip xray_ext old_ver new_ver
    abox_owns_service xray || die "$(tr_msg upgrade_xray_core_only_not_abox_managed)"
    msg "${YELLOW}[*] Upgrading Xray-core binary only; node parameters will be preserved...${NC}"
    get_architecture
    active_state=$(service_active_state_value xray 2>/dev/null) || die "$(tr_msg upgrade_xray_core_only_service_state_unknown)"
    case "$active_state" in 1) was_active=1 ;; 0) was_active=0 ;; *) die "$(tr_msg upgrade_xray_core_only_service_state_invalid)" ;; esac
    [[ -x /usr/local/bin/xray ]] && old_ver=$(/usr/local/bin/xray version 2>/dev/null | head -n 1 || true)
    core_version_probe_safe /usr/local/bin/xray "${old_ver:-}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" || die "$(tr_msg upgrade_xray_core_only_read_version_failed)"
    local target_ref current_tag='' decision=0
    # G10a CL-20: a try-latest pin (set by try_latest_upgrade_one via
    # core_set_resolved_target) must survive: clearing it here would
    # make resolve_core_release_target re-query upstream and possibly
    # install a different release than the one displayed. The normal
    # path (no pin) still clears stale state.
    [[ "${ABOX_TRY_LATEST_CORE_STABLE:-0}" == '1' ]] || clear_core_release_resolution XTLS/Xray-core
    resolve_core_release_target XTLS/Xray-core || die "$(tr_msg upgrade_xray_core_only_resolve_target_failed)"
    target_ref="$ABOX_RESOLVED_XRAY_VERSION"
    if [[ -n "${old_ver:-}" ]]; then
        current_tag=$(core_version_from_output "$old_ver" || true)
        if [[ -z "$current_tag" ]]; then
            [[ "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" == 1 ]] || die "$(tr_msg upgrade_xray_core_only_current_version_unparseable)"
        else
            _core_upgrade_version_direction "$current_tag" "$target_ref" "${ABOX_XRAY_VERSION:+1}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" \
                "$(tprintf upgrade_xray_core_only_downgrade_refused "${current_tag}" "${target_ref}")" \
                "$(tr_msg upgrade_xray_core_only_version_uncomparable)" \
                "$(tprintf upgrade_xray_core_only_current_higher_skip "${current_tag}" "${target_ref}")" \
                "$(tprintf upgrade_xray_core_only_already_target "${current_tag}" "${target_ref}")" \
                'Xray version-direction guard returned an unexpected status.' \
                ''
            decision=$?
            case "$decision" in
                0) ;;
                3|4) return 0 ;;
                *) die 'Xray version-direction guard returned an unexpected status.' ;;
            esac
        fi
        [[ "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" == 1 ]] && msg "${YELLOW}[!] ABOX_ALLOW_CORE_DOWNGRADE=1: Xray version-direction guard explicitly bypassed.${NC}"
    fi
    tmp=$(abox_mktemp_exec_dir A-Box-core-xray) || die 'Xray core upgrade temp directory failed.'
    ABOX_CORE_UPGRADE_TMP="$tmp"
    xray_zip="$tmp/xray_core.zip"; xray_ext="$tmp/xray_ext"; mkdir -p "$xray_ext"
    fetch_github_release XTLS/Xray-core xray_core.zip "$xray_zip"
    extract_zip_member_safely "$xray_zip" xray "$xray_ext/xray" || { rm -rf "$tmp"; die 'Xray core archive safe extraction failed.'; }
    [[ -f "$xray_ext/xray" && ! -L "$xray_ext/xray" ]] || { rm -rf "$tmp"; die 'Xray binary not found after safe extraction.'; }
    chmod 755 "$xray_ext/xray" || { rm -rf "$tmp"; die 'Xray staged binary chmod failed.'; }
    new_ver=$("$xray_ext/xray" version 2>/dev/null | head -n 1 || true)
    [[ -n "$new_ver" ]] || { rm -rf "$tmp"; die 'Xray staged binary execution check failed.'; }
    core_binary_matches_release_ref "$ABOX_LAST_CORE_RELEASE_REF" "$new_ver" || { rm -rf "$tmp"; die "$(tprintf upgrade_xray_core_only_final_binary_mismatch "${ABOX_LAST_CORE_RELEASE_REF}")"; }
    if [[ -n "$current_tag" ]]; then
        local final_tag='' final_decision=0
        final_tag=$(core_version_from_output "$new_ver" 2>/dev/null) || { rm -rf "$tmp"; die "$(tr_msg upgrade_xray_core_only_final_version_unparseable)"; }
        _core_upgrade_version_direction "$current_tag" "$final_tag" "${ABOX_XRAY_VERSION:+1}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" \
            "$(tprintf upgrade_xray_core_only_downgrade_final_refused "${current_tag}" "${final_tag}")" \
            "$(tr_msg upgrade_xray_core_only_final_version_uncomparable)" \
            "$(tprintf upgrade_xray_core_only_final_lower_skip "${final_tag}" "${current_tag}")" \
            "$(tprintf upgrade_xray_core_only_final_same_skip "${final_tag}")" \
            "$(tr_msg upgrade_xray_core_only_direction_check_abnormal)" \
            "$tmp"
        final_decision=$?
        case "$final_decision" in
            0) ;;
            3|4) return 0 ;;
            *) rm -rf "$tmp"; die "$(tr_msg upgrade_xray_core_only_direction_check_abnormal)" ;;
        esac
    fi
    if [[ -f /usr/local/etc/xray/config.json ]] && ! XRAY_LOCATION_ASSET=/usr/local/share/xray "$xray_ext/xray" run -test -config /usr/local/etc/xray/config.json >/dev/null 2>&1; then
        rm -rf "$tmp"; die 'New Xray is incompatible with the current config; installed binary was not changed.'
    fi
    # G10a CL-10 (C2 Q8) + GPT re-review (2026-12-03): the legacy
    # retire is a mutation (adopt or retire the legacy instance)
    # and this function arms no deployment transaction, so it must
    # run only after every precheck AND all nonmutating staging and
    # validation have passed -- immediately before the commit
    # install. A staging failure (fetch/extract/version/config
    # check) then dies before anything is mutated; the old position
    # (after prechecks but before staging) left the legacy change
    # un-rolled-back on exactly those failures.
    xray_latest_legacy_retire || { rm -rf "$tmp"; return 1; }
    _core_upgrade_commit_install xray xray /usr/local/bin/xray "$xray_ext/xray" "$tmp" "$was_active" "${old_ver:-}" "${new_ver:-}" \
        'Xray binary backup failed.' 'Xray binary atomic install failed.' \
        'upgrade_xray_core_only_ownership_update_failed' 'Xray-core upgraded.'
}

upgrade_singbox_core_only() {
    local was_active=0 active_state='' backup='' tmp sb_tar sb_ext sb_path old_ver new_ver
    abox_owns_service sing-box || die "$(tr_msg upgrade_singbox_core_only_not_owned)"
    msg "${YELLOW}[*] Upgrading sing-box binary only; node parameters will be preserved...${NC}"
    get_architecture
    active_state=$(service_active_state_value sing-box 2>/dev/null) || die "$(tr_msg upgrade_singbox_core_only_state_unknown)"
    case "$active_state" in 1) was_active=1 ;; 0) was_active=0 ;; *) die "$(tr_msg upgrade_singbox_core_only_state_invalid)" ;; esac
    [[ -x /usr/local/bin/sing-box ]] && old_ver=$(/usr/local/bin/sing-box version 2>/dev/null | head -n 1 || true)
    core_version_probe_safe /usr/local/bin/sing-box "${old_ver:-}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" || die "$(tr_msg upgrade_singbox_core_only_version_unreadable)"
    local target_ref='' current_tag='' decision=0
    [[ "${ABOX_TRY_LATEST_CORE_STABLE:-0}" == '1' ]] || clear_core_release_resolution SagerNet/sing-box
    resolve_core_release_target SagerNet/sing-box || die "$(tr_msg upgrade_singbox_core_only_target_unresolvable)"
    target_ref="$ABOX_RESOLVED_SINGBOX_VERSION"
    if [[ -n "${old_ver:-}" ]]; then
        current_tag=$(core_version_from_output "$old_ver" || true)
        if [[ -z "$current_tag" ]]; then
            [[ "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" == 1 ]] || die "$(tr_msg upgrade_singbox_core_only_current_version_unparseable)"
        else
            _core_upgrade_version_direction "$current_tag" "$target_ref" "${ABOX_SINGBOX_VERSION:+1}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" \
                "$(tprintf upgrade_singbox_core_only_downgrade_refused "${current_tag}" "${target_ref}")" \
                "$(tr_msg upgrade_singbox_core_only_version_incomparable)" \
                "$(tprintf upgrade_singbox_core_only_above_pinned_skip "${current_tag}" "${target_ref}")" \
                "$(tprintf upgrade_singbox_core_only_already_pinned "${current_tag}")" \
                'sing-box version-direction guard returned an unexpected status.' \
                ''
            decision=$?
            case "$decision" in
                0) ;;
                3|4) return 0 ;;
                *) die 'sing-box version-direction guard returned an unexpected status.' ;;
            esac
        fi
        [[ "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" == 1 ]] && msg "${YELLOW}[!] ABOX_ALLOW_CORE_DOWNGRADE=1: sing-box version-direction guard explicitly bypassed.${NC}"
    fi
    tmp=$(abox_mktemp_exec_dir A-Box-core-singbox) || die 'sing-box core upgrade temp directory failed.'
    ABOX_CORE_UPGRADE_TMP="$tmp"
    sb_tar="$tmp/singbox_core.tar.gz"; sb_ext="$tmp/extract"; mkdir -p "$sb_ext"
    fetch_github_release SagerNet/sing-box singbox_core.tar.gz "$sb_tar"
    sb_path="$sb_ext/sing-box"
    extract_tar_regular_basename_safely "$sb_tar" sing-box "$sb_path" || { rm -rf "$tmp"; die 'sing-box archive safe extraction failed.'; }
    [[ -f "$sb_path" && ! -L "$sb_path" ]] || { rm -rf "$tmp"; die 'sing-box binary not found after safe extraction.'; }
    chmod 755 "$sb_path" || { rm -rf "$tmp"; die 'sing-box staged binary chmod failed.'; }
    new_ver=$("$sb_path" version 2>/dev/null | head -n 1 || true)
    [[ -n "$new_ver" ]] || { rm -rf "$tmp"; die 'sing-box staged binary execution check failed.'; }
    core_binary_matches_release_ref "$ABOX_LAST_CORE_RELEASE_REF" "$new_ver" || { rm -rf "$tmp"; die "$(tprintf upgrade_singbox_core_only_final_mismatch "${ABOX_LAST_CORE_RELEASE_REF}")"; }
    if [[ -n "$current_tag" ]]; then
        local final_tag='' final_decision=0
        final_tag=$(core_version_from_output "$new_ver" 2>/dev/null) || { rm -rf "$tmp"; die "$(tr_msg upgrade_singbox_core_only_final_version_unparseable)"; }
        _core_upgrade_version_direction "$current_tag" "$final_tag" "${ABOX_SINGBOX_VERSION:+1}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" \
            "$(tprintf upgrade_singbox_core_only_final_downgrade_refused "${current_tag}" "${final_tag}")" \
            "$(tr_msg upgrade_singbox_core_only_final_version_incomparable)" \
            "$(tprintf upgrade_singbox_core_only_final_below_skip "${final_tag}" "${current_tag}")" \
            "$(tprintf upgrade_singbox_core_only_final_same "${final_tag}")" \
            "$(tr_msg upgrade_singbox_core_only_final_direction_error)" \
            "$tmp"
        final_decision=$?
        case "$final_decision" in
            0) ;;
            3|4) return 0 ;;
            *) rm -rf "$tmp"; die "$(tr_msg upgrade_singbox_core_only_final_direction_error)" ;;
        esac
    fi
    if [[ -f /etc/sing-box/config.json ]] && ! "$sb_path" check -c /etc/sing-box/config.json >/dev/null 2>&1; then
        rm -rf "$tmp"; die 'New sing-box is incompatible with the current config; installed binary was not changed.'
    fi
    _core_upgrade_commit_install sing-box singbox /usr/local/bin/sing-box "$sb_path" "$tmp" "$was_active" "${old_ver:-}" "${new_ver:-}" \
        'sing-box binary backup failed.' 'sing-box binary atomic install failed.' \
        'upgrade_singbox_core_only_ownership_update_fail' 'sing-box upgraded.'
}

upgrade_hysteria_core_only() {
    local was_active=0 active_state='' backup='' tmp hy2_bin old_ver new_ver
    abox_owns_service hysteria || die "$(tr_msg upgrade_hysteria_core_only_not_owned)"
    msg "${YELLOW}[*] Upgrading Hysteria 2 binary only; node parameters will be preserved. Hysteria has no documented standalone config-check command; a staged loopback startup precheck runs before replacement, followed by the existing post-install checks and rollback on failure.${NC}"
    get_architecture
    active_state=$(service_active_state_value hysteria 2>/dev/null) || die "$(tr_msg upgrade_hysteria_core_only_state_unknown)"
    case "$active_state" in 1) was_active=1 ;; 0) was_active=0 ;; *) die "$(tr_msg upgrade_hysteria_core_only_state_invalid)" ;; esac
    [[ -x /usr/local/bin/hysteria ]] && old_ver=$(/usr/local/bin/hysteria version 2>/dev/null | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    core_version_probe_safe /usr/local/bin/hysteria "${old_ver:-}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" || die "$(tr_msg upgrade_hysteria_core_only_version_unreadable)"
    local target_ref='' current_tag='' decision=0
    [[ "${ABOX_TRY_LATEST_CORE_STABLE:-0}" == '1' ]] || clear_core_release_resolution HyNetworks/hysteria
    resolve_core_release_target HyNetworks/hysteria || die "$(tr_msg upgrade_hysteria_core_only_target_unresolvable)"
    target_ref="$ABOX_RESOLVED_HYSTERIA_VERSION"
    if [[ -n "${old_ver:-}" ]]; then
        current_tag=$(core_version_from_output "$old_ver" || true)
        if [[ -z "$current_tag" ]]; then
            [[ "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" == 1 ]] || die "$(tr_msg upgrade_hysteria_core_only_current_version_unparseable)"
        else
            _core_upgrade_version_direction "$current_tag" "$target_ref" "${ABOX_HYSTERIA_APP_VERSION:+1}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" \
                "$(tprintf upgrade_hysteria_core_only_downgrade_refused "${current_tag}" "${target_ref#*/}")" \
                "$(tr_msg upgrade_hysteria_core_only_version_incomparable)" \
                "$(tprintf upgrade_hysteria_core_only_above_pinned_skip "${current_tag}" "${target_ref#*/}")" \
                "$(tprintf upgrade_hysteria_core_only_already_pinned "${current_tag}")" \
                'Hysteria version-direction guard returned an unexpected status.' \
                ''
            decision=$?
            case "$decision" in
                0) ;;
                3|4) return 0 ;;
                *) die 'Hysteria version-direction guard returned an unexpected status.' ;;
            esac
        fi
        [[ "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" == 1 ]] && msg "${YELLOW}[!] ABOX_ALLOW_CORE_DOWNGRADE=1: Hysteria version-direction guard explicitly bypassed.${NC}"
    fi
    tmp=$(abox_mktemp_exec_dir A-Box-core-hysteria) || die 'Hysteria core upgrade temp directory failed.'
    ABOX_CORE_UPGRADE_TMP="$tmp"
    hy2_bin="$tmp/hysteria_core"
    fetch_github_release HyNetworks/hysteria hysteria_core "$hy2_bin"
    chmod 755 "$hy2_bin" || { rm -rf "$tmp"; die 'Hysteria staged binary chmod failed.'; }
    new_ver=$("$hy2_bin" version 2>/dev/null | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    [[ -n "$new_ver" ]] || { rm -rf "$tmp"; die 'Hysteria staged binary execution check failed.'; }
    core_binary_matches_release_ref "$ABOX_LAST_CORE_RELEASE_REF" "$new_ver" || { rm -rf "$tmp"; die "$(tprintf upgrade_hysteria_core_only_final_mismatch "${ABOX_LAST_CORE_RELEASE_REF}")"; }
    if [[ -n "$current_tag" ]]; then
        local final_tag='' final_decision=0
        final_tag=$(core_version_from_output "$new_ver" 2>/dev/null) || { rm -rf "$tmp"; die "$(tr_msg upgrade_hysteria_core_only_final_version_unparseable)"; }
        _core_upgrade_version_direction "$current_tag" "$final_tag" "${ABOX_HYSTERIA_APP_VERSION:+1}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" \
            "$(tprintf upgrade_hysteria_core_only_final_downgrade_refused "${current_tag}" "${final_tag}")" \
            "$(tr_msg upgrade_hysteria_core_only_final_version_incomparable)" \
            "$(tprintf upgrade_hysteria_core_only_final_below_skip "${final_tag}" "${current_tag}")" \
            "$(tprintf upgrade_hysteria_core_only_final_same "${final_tag}")" \
            "$(tr_msg upgrade_hysteria_core_only_final_direction_error)" \
            "$tmp"
        final_decision=$?
        case "$final_decision" in
            0) ;;
            3|4) return 0 ;;
            *) rm -rf "$tmp"; die "$(tr_msg upgrade_hysteria_core_only_final_direction_error)" ;;
        esac
    fi
    if ! hysteria_staged_binary_smoke_test "$hy2_bin"; then
        rm -rf "$tmp"; die 'Hysteria staged startup precheck failed; installed binary was not changed.'
    fi
    _core_upgrade_commit_install hysteria hysteria /usr/local/bin/hysteria "$hy2_bin" "$tmp" "$was_active" "${old_ver:-}" "${new_ver:-}" \
        'Hysteria binary backup failed.' 'Hysteria binary atomic install failed.' \
        'upgrade_hysteria_core_only_ownership_update_fail' 'Hysteria upgraded.' 'hysteria_binary_smoke_test'
}

# H1 (OTA Hy2 gap): staged-startup precheck helpers. The staged binary is
# started directly (never via systemctl), on a temporary loopback copy of
# the current config, and stopped again before any install happens.
# Set while a staged child is alive; the INT/TERM guard uses it to kill
# the child before re-raising so the caller's handler still runs.
_HY2_STAGED_PID=''
_HY2_PREV_INT=''
_HY2_PREV_TERM=''

# True (rc 0) iff PID is already dead or a zombie. /proc/<pid>/stat is
# "<pid> (<comm>) <state> ...": strip greedily through the last ')'
# (comm may itself contain spaces/parens) and read the state field.
hy2_staged_pid_dead() {
    local p="$1" st=''
    kill -0 "$p" 2>/dev/null || return 0
    st=$(sed 's/^.*) //' "/proc/$p/stat" 2>/dev/null | awk '{print $1}' || true)
    [[ "$st" == "Z" ]]
}

# Stop the staged child: SIGTERM, up to 3s grace, then SIGKILL, then reap.
# Returns 0 iff the child is dead/reaped afterwards; 1 if it is still
# alive (the caller must treat that as precheck failure). Never kills by
# name or port owner: only the recorded staged PID.
hy2_staged_kill_child() {
    local p="${_HY2_STAGED_PID:-}" waited=0
    [[ -n "$p" ]] || return 0
    # R15-F16-02: the PID registration is cleared only after the child is
    # confirmed dead (or after the final KILL attempt below). Clearing it
    # before the TERM let a signal landing in between make the trap handler
    # see an empty registration and leave the child without any signal.
    kill -TERM "$p" 2>/dev/null || true
    while (( waited < 3 )); do
        if hy2_staged_pid_dead "$p"; then wait "$p" 2>/dev/null || true; _HY2_STAGED_PID=''; return 0; fi
        sleep 1; waited=$((waited + 1))
    done
    if hy2_staged_pid_dead "$p"; then wait "$p" 2>/dev/null || true; _HY2_STAGED_PID=''; return 0; fi
    kill -KILL "$p" 2>/dev/null || true
    waited=0
    while (( waited < 3 )); do
        if hy2_staged_pid_dead "$p"; then wait "$p" 2>/dev/null || true; _HY2_STAGED_PID=''; return 0; fi
        sleep 1; waited=$((waited + 1))
    done
    if hy2_staged_pid_dead "$p"; then wait "$p" 2>/dev/null || true; _HY2_STAGED_PID=''; return 0; fi
    _HY2_STAGED_PID=''
    return 1
}

# Restore the INT/TERM/HUP traps the staged helper saved on entry
# (sentinel 'trap - INT' / 'trap - TERM' / 'trap - HUP' means "no
# previous trap": remove ours).
hy2_staged_restore_traps() {
    eval "$_HY2_PREV_INT"
    eval "$_HY2_PREV_TERM"
    eval "$_HY2_PREV_HUP"
}

# INT/TERM guard for the staged run: stop the child, restore the caller's
# traps, then re-raise so the caller's handler (e.g. the core-upgrade
# transaction abort) runs. Mirrors the install/restore trap discipline
# used by the core-upgrade transaction itself.
hy2_staged_trap_abort() {
    local sig="$1"
    # R11-F R2-10-3 (scheme D): a signal arriving while the staged
    # server is being started but its PID is not yet registered is
    # only RECORDED here; the smoke test runs the real abort right
    # after registration. This neither drops the abort request (as
    # trap '' would) nor guesses a PID via $! (which could still be
    # a stale unrelated background job). First pending signal wins.
    if [[ "${_HY2_STAGED_STARTING:-0}" == 1 ]]; then
        if [[ -z "${_HY2_STAGED_PENDING_SIG:-}" ]]; then
            _HY2_STAGED_PENDING_SIG="$sig"
        fi
        return 0
    fi
    hy2_staged_kill_child || true
    # The re-raise below kills this shell, so the helper's normal
    # `rm -rf "$work"` never runs: remove the staged work dir here
    # (it holds a copy of the config). `work` is the helper's local,
    # visible via dynamic scoping while the helper is on the stack.
    [[ -n "${work:-}" ]] && rm -rf -- "$work" 2>/dev/null || true
    hy2_staged_restore_traps
    kill -"$sig" "$BASHPID"
}

# True iff ss shows UDP 127.0.0.1:<port> owned by <pid> on the same
# record. Exact endpoint token AND exact numeric PID token: a PID-prefix
# match (pid=123 vs pid=1234), a wildcard/IPv6 listener, another PID on
# the endpoint, or missing process info all fail. ss failure fails.
hy2_ss_owns_port() {
    local pid="$1" port="$2"
    [[ "$pid" =~ ^[0-9]+$ && "$port" =~ ^[0-9]+$ ]] || return 1
    ss -H -4 -lnup 2>/dev/null | awk -v addr="127.0.0.1:${port}" -v pid="$pid" '
        index($0, addr " ") > 0 && $0 ~ "(^|[^0-9])pid=" pid "([^0-9]|$)" { found=1 }
        END { exit !found }'
}

# True iff any UDP listener owns 127.0.0.1:<port> (used for the pre-start
# collision check; ownership by anyone counts as a collision here).
hy2_ss_port_bound() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    ss -H -4 -lnup 2>/dev/null | awk -v addr="127.0.0.1:${port}" '
        index($0, addr " ") > 0 { found=1 }
        END { exit !found }'
}

# H1 (OTA Hy2 gap): pre-install staged startup precheck for a Hysteria
# binary that has been downloaded but NOT yet installed. Runs the staged
# binary with a temporary loopback copy of the current config, requires
# the staged process itself to own the UDP socket, then stops it.
# Coverage (scoped, GPT A' verdict): detects config/initialisation
# failures exercised by that staged environment. Does NOT validate the
# original listener, the full service execution context, or QUIC/Hysteria
# handshakes (that leg stays an open residual, covered by live-traffic
# testing, not by this gate). Runs as root like the other installer
# checks; it does not validate service-user permissions.
# Recognised A-Box ACME profiles are skipped, never started: upstream
# runs certmagic ManageSync synchronously at startup, so a loopback
# staged start could contact external services or modify certificate
# storage. Unrecognised shapes fail (never skip). No new tr_msg keys:
# the die/warning strings follow the hardcoded-English precedent of the
# Xray/sing-box sibling precheck messages.
hysteria_staged_binary_smoke_test() {
    local bin="$1" cfg="${2:-/etc/hysteria/config.yaml}"
    local work='' tmp_cfg='' port='' profile='' pid='' rc=1
    local outcome='' ok='' attempt=0 deadline=0 ready=0 py_rc=0
    command -v python3 >/dev/null 2>&1 || return 1
    command -v ss >/dev/null 2>&1 || return 1
    [[ -x "$bin" && -f "$cfg" && ! -L "$cfg" ]] || return 1
    abox_owns_service hysteria || return 1
    work=$(mktemp -d /tmp/A-Box-hy2-staged.XXXXXX) || return 1
    chmod 700 "$work" || { rm -rf "$work"; return 1; }
    tmp_cfg="$work/config.yaml"
    _HY2_PREV_INT=$(trap -p INT || true); [[ -n "$_HY2_PREV_INT" ]] || _HY2_PREV_INT='trap - INT'
    _HY2_PREV_TERM=$(trap -p TERM || true); [[ -n "$_HY2_PREV_TERM" ]] || _HY2_PREV_TERM='trap - TERM'
    _HY2_PREV_HUP=$(trap -p HUP || true); [[ -n "$_HY2_PREV_HUP" ]] || _HY2_PREV_HUP='trap - HUP'
    # R11-F R2-10-3: start-window state (function locals; the abort
    # helper reads them via dynamic scoping, same as $work below).
    local _HY2_STAGED_STARTING=0 _HY2_STAGED_PENDING_SIG=''
    trap 'hy2_staged_trap_abort INT' INT
    trap 'hy2_staged_trap_abort TERM' TERM
    trap 'hy2_staged_trap_abort HUP' HUP
    deadline=$(( $(date +%s) + 10 ))
    while (( attempt < 3 )); do
        attempt=$((attempt + 1))
        # Fresh recognition + rewrite each attempt (fresh ephemeral port).
        # The recogniser prints "OK <port> <tls|acme>" or "REJECT <reason>".
        outcome=$(python3 -I - "$cfg" "$tmp_cfg" <<'PY_HY2_STAGED' 2>"$work/py.err"
import ipaddress
import os
import socket
import sys

ALLOWED_TOP = {"listen", "tls", "acme", "obfs", "auth", "bandwidth", "masquerade"}

def reject(reason):
    sys.stdout.write("REJECT " + reason + "\n")
    sys.exit(1)

def main():
    cfg = sys.argv[1]
    out = sys.argv[2]
    try:
        # R62-L01: newline="" keeps CR/CRLF intact so the "\r" check
        # below can actually fire; the default universal-newlines mode
        # translated CRLF to "\n" and made the reject branch dead code.
        with open(cfg, "r", encoding="utf-8", newline="") as f:
            raw = f.read()
    except OSError:
        reject("config unreadable")
    if "\r" in raw:
        reject("CRLF config unsupported")
    lines = raw.split("\n")
    top = {}
    top_order = []
    listen_idx = -1
    listen_val = None
    for i, line in enumerate(lines):
        if line == "" or line.startswith("#"):
            continue
        if line.startswith("---") or line.startswith("..."):
            reject("multi-document config unsupported")
        if line[0] in " \t":
            low = line.strip()
            if low.startswith("listen:") or low.startswith("listenHTTP:") or low.startswith("listenHTTPS:"):
                reject("nested listen line unsupported")
            continue
        if line[0] in "\"'":
            reject("quoted top-level key unsupported")
        if ":" not in line:
            reject("unsupported top-level line")
        key = line.split(":", 1)[0]
        if not key or not key[0].isalpha() or not key.replace("_", "").replace("-", "").isalnum():
            reject("unsupported top-level key")
        if key in top:
            reject("duplicate top-level key " + key)
        top[key] = i
        top_order.append(key)
        if key == "listen":
            listen_idx = i
            listen_val = line.split(":", 1)[1].strip()
    unknown = [k for k in top_order if k not in ALLOWED_TOP]
    if unknown:
        reject("unsupported top-level key " + unknown[0])
    if listen_idx < 0:
        reject("missing top-level listen")
    val = listen_val.split("#", 1)[0].strip()
    # G10a CL-13: a quoted listen value is valid YAML (":443"), and
    # an explicit bind address is valid Hysteria syntax ([::]:443,
    # 0.0.0.0:443, 127.0.0.1:443, hostname:443) -- the recogniser
    # only validates the shape (it rewrites listen to an ephemeral
    # loopback port below), so accept every spelling the binary does.
    if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
        val = val[1:-1].strip()
    if val.startswith("["):
        close = val.find("]")
        if close < 0 or len(val) <= close + 1 or val[close + 1] != ":":
            reject("listen value must be :port or host:port")
        host = val[1:close]
        if not host:
            reject("listen value must be :port or host:port")
        # GPT re-review (2026-12-03): the bracketed branch never
        # validated the host, so "[[::]:443" (host "[::") was
        # rewritten to a valid loopback and the smoke test passed a
        # config the binary cannot bind. A bracketed host must be a
        # real IP literal -- character checks alone still admit
        # "[:::]" -- so parse it as an address.
        try:
            ipaddress.ip_address(host)
        except ValueError:
            reject("listen host is not a valid IP literal")
        portpart = val[close + 2:]
    elif ":" in val:
        host, portpart = val.rsplit(":", 1)
        if ":" in host:
            # Unbracketed IPv6 is not valid here; the bracketed form
            # above is the only IPv6 spelling the binary accepts.
            reject("IPv6 listen must be bracketed ([::]:port)")
        if host != "" and not all(c.isalnum() or c in ".-" for c in host):
            reject("listen host has invalid characters")
    else:
        reject("listen value must be :port or host:port")
    if not portpart:
        reject("listen port missing")
    if "-" in portpart:
        pair = portpart.split("-", 1)
        if len(pair) != 2 or not pair[0].isdigit() or not pair[1].isdigit():
            reject("listen range not numeric")
        lo = int(pair[0])
        hi = int(pair[1])
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
            reject("listen range out of bounds")
    else:
        if not portpart.isdigit():
            reject("listen port not numeric")
        lo = int(portpart)
        if not (1 <= lo <= 65535):
            reject("listen port out of bounds")
    has_tls = "tls" in top
    has_acme = "acme" in top
    if has_tls == has_acme:
        reject("config must set exactly one of tls or acme")
    profile = "tls" if has_tls else "acme"
    def block(bkey):
        start = top[bkey]
        end = len(lines)
        for k2, idx in top.items():
            if idx > start and idx < end:
                end = idx
        return lines[start + 1:end]
    if profile == "tls":
        cert = None
        keyf = None
        for ln in block("tls"):
            s = ln.strip()
            if s.startswith("cert:"):
                if cert is not None:
                    reject("duplicate tls cert")
                cert = s.split(":", 1)[1].strip().strip("\"'")
            elif s.startswith("key:"):
                if keyf is not None:
                    reject("duplicate tls key")
                keyf = s.split(":", 1)[1].strip().strip("\"'")
        if not cert or not keyf:
            reject("tls cert/key missing")
        if not cert.startswith("/") or not keyf.startswith("/"):
            reject("tls cert/key must be absolute paths")
    else:
        d = None
        typ = None
        email = None
        domains = 0
        in_domains = False
        for ln in block("acme"):
            if ln.startswith("  ") and not ln.startswith("   "):
                s = ln.strip()
                if s.startswith("dir:"):
                    d = s.split(":", 1)[1].strip().strip("\"'")
                    in_domains = False
                elif s.startswith("type:"):
                    typ = s.split(":", 1)[1].strip().strip("\"'")
                    in_domains = False
                elif s.startswith("email:"):
                    email = s.split(":", 1)[1].strip().strip("\"'")
                    in_domains = False
                elif s.startswith("domains:"):
                    in_domains = True
                else:
                    in_domains = False
            elif ln.startswith("    - ") and in_domains:
                domains += 1
            elif ln.strip() == "":
                continue
            else:
                in_domains = False
        if d != "/etc/hysteria/acme":
            reject("acme dir must be /etc/hysteria/acme")
        if typ not in ("http", "dns"):
            reject("acme type must be http or dns")
        if domains < 1:
            reject("acme domains empty")
        if not email:
            reject("acme email missing")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    finally:
        s.close()
    lines[listen_idx] = "listen: 127.0.0.1:" + str(port)
    try:
        with open(out, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except OSError:
        reject("temp config write failed")
    sys.stdout.write("OK " + str(port) + " " + profile + "\n")

main()
PY_HY2_STAGED
)
        py_rc=$?
        if (( py_rc != 0 )); then
            msg "${RED}[!] Hysteria staged precheck: ${outcome#REJECT }${NC}" >&2
            rc=1; break
        fi
        read -r ok port profile <<<"$outcome"
        if [[ "$ok" != "OK" || ! "$port" =~ ^[0-9]+$ || ( "$profile" != "tls" && "$profile" != "acme" ) ]]; then
            msg "${RED}[!] Hysteria staged precheck: unrecognised recogniser output.${NC}" >&2
            rc=1; break
        fi
        chmod 600 "$tmp_cfg" || { rc=1; break; }
        if [[ "$profile" == "acme" ]]; then
            # a19-N3: an ACME config used to pass this check vacuously
            # (rc 0 with a warning, binary never started), and the
            # staged test is the ONLY check when the service is
            # stopped -- a binary that cannot start with the ACME
            # config would have been committed. Fail closed unless
            # the operator explicitly accepts an unverified install.
            # q15-N8: these two messages used to be hard-coded English
            # passed straight to msg; route them through tprintf so all
            # six languages render them.
            if [[ "${ABOX_ALLOW_HY2_ACME_UNVERIFIED_SMOKE:-0}" == "1" ]]; then
                msg "${YELLOW}[!] $(tprintf hy2_staged_acme_skipped)${NC}"
                rc=0; break
            fi
            msg "${RED}[!] $(tprintf hy2_staged_acme_refused)${NC}" >&2
            rc=1; break
        fi
        # Collision already present on the fresh port: retry with a new one.
        if hy2_ss_port_bound "$port"; then
            if (( attempt < 3 )) && (( $(date +%s) < deadline )); then continue; fi
            msg "${RED}[!] Hysteria staged precheck: loopback port ${port} already in use.${NC}" >&2
            rc=1; break
        fi
        # R11-F R2-10-3: signals between here and PID registration
        # are recorded, not executed, by the trap (see above); the
        # pending request is executed immediately below, once
        # _HY2_STAGED_PID is set. Do not insert work between clearing
        # STARTING and the pending check.
        _HY2_STAGED_STARTING=1
        "$bin" server -c "$tmp_cfg" >"$work/server.log" 2>&1 9>&- 10>&- &
        pid=$!
        _HY2_STAGED_PID="$pid"
        _HY2_STAGED_STARTING=0
        if [[ -n "${_HY2_STAGED_PENDING_SIG:-}" ]]; then
            hy2_staged_trap_abort "$_HY2_STAGED_PENDING_SIG"
        fi
        ready=0
        while (( $(date +%s) < deadline )); do
            if hy2_staged_pid_dead "$pid"; then break; fi
            if hy2_ss_owns_port "$pid" "$port"; then
                if ! hy2_staged_pid_dead "$pid"; then ready=1; break; fi
            fi
            sleep 1
        done
        if ! hy2_staged_kill_child; then
            msg "${RED}[!] Hysteria staged precheck: could not stop the staged server.${NC}" >&2
            rc=1; break
        fi
        if (( ready == 1 )); then rc=0; break; fi
        # Retry ONLY a positively identified local bind collision.
        if grep -q "address already in use" "$work/server.log" 2>/dev/null; then
            if (( attempt < 3 )) && (( $(date +%s) < deadline )); then continue; fi
        fi
        msg "${RED}[!] Hysteria staged precheck: staged server did not reach a listening state.${NC}" >&2
        rc=1; break
    done
    rm -rf "$work"
    hy2_staged_restore_traps
    return "$rc"
}

# G10a-07: smoke-test a Hysteria binary against the current config WITHOUT
# starting the production unit. The old body ran `systemctl start hysteria`
# (or `rc-service restart`) with the production config on the production
# port and stopped it again afterwards -- for a deliberately stopped
# service (manual stop / traffic ban) that transiently exposed the
# service, and enablement bookkeeping could not make the start itself
# safe. Delegate to hysteria_staged_binary_smoke_test instead: the new
# binary directly, staged config on an ephemeral loopback port, killed
# afterwards; the production unit is never touched and no enablement
# state is read or restored. A masked service still refuses (rc 1, the
# caller rolls the upgrade back), and an unreadable enablement state
# still fails closed -- those guards are about the service, not the
# check mechanism. ACME profiles are refused by the staged check
# (rc 1) unless the operator explicitly allows an unverified install
# via ABOX_ALLOW_HY2_ACME_UNVERIFIED_SMOKE=1 (a19-N3: the old
# rc-0-with-warning skip let a binary that cannot start with the ACME
# config be committed when the service was stopped, because the staged
# test is the only check there; starting one would run certmagic
# synchronously, so there is no safe staged start to offer).
hysteria_binary_smoke_test() {
    local cfg='/etc/hysteria/config.yaml'
    local was_enabled_state='' rc_out='' rc_status=0
    [[ -x /usr/local/bin/hysteria && -f "$cfg" ]] || return 1
    abox_owns_service hysteria || return 1
    # Snapshot enablement state with full granularity. systemctl is-enabled
    # can return: enabled, disabled, masked, enabled-runtime, static,
    # indirect, generated, transient, etc. Only masked/unknown gate the
    # check now; the staged run never starts the unit, so no state is
    # changed or restored.
    if [[ "${INIT_SYS:-}" == 'systemd' ]]; then
        # U229: is-enabled prints the state word AND exits non-zero
        # for disabled/masked, so $(... || printf 'unknown') produced
        # "disabled\nunknown" and no case branch matched. Capture the
        # output first; 'unknown' only when nothing was printed.
        was_enabled_state=$(systemctl is-enabled hysteria 2>/dev/null || true)
        [[ -n "$was_enabled_state" ]] || was_enabled_state='unknown'
        # A masked service cannot be started; skip rather than unmasking it.
        if [[ "$was_enabled_state" == 'masked' ]]; then
            msg "${YELLOW}[!] Hysteria service is masked; skipping smoke test.${NC}" >&2
            return 1
        fi
        [[ "$was_enabled_state" != 'unknown' ]] || return 1
    elif [[ "${INIT_SYS:-}" == 'openrc' ]]; then
        # S164: a failed rc-update query must not be read as
        # "disabled": capture output + status first; nonzero means the
        # state is unknown, so fail instead of recording a lie.
        rc_out=$(rc-update show default 2>/dev/null); rc_status=$?
        (( rc_status == 0 )) || return 1
    else
        return 1
    fi
    hysteria_staged_binary_smoke_test /usr/local/bin/hysteria "$cfg"
}

restore_core_upgrade_transaction_traps() {
    # G10a-01: NEVER restore the saved (parent) traps into this
    # subshell. The saved EXIT trap is the parent's
    # `runtime_lock_cleanup`, and the subshell's exit would run it:
    # `flock -u 9` unlocks the open file description the parent still
    # holds, and the fallback validation used to pass with $$ (the
    # parent PID), deleting the parent's fallback lock dir. The
    # transaction is over here (commit), or the rollback arms its own
    # recording traps before this call (a19-N4), so clear the traps
    # instead of reinstalling the parent's. The parent's own
    # trap table is untouched: traps are per-process, and this
    # function only ever runs in the attempt subshell (commit and
    # rollback callers). The saved values are dropped, not restored.
    # a19-N4: preserve an already-armed recording trap -- the rollback
    # arms it BEFORE calling this, so no signal can land between
    # clearing and re-arming; only a non-recording handler is cleared.
    # The commit path never arms a recording trap, so its traps are
    # still cleared exactly as before.
    trap - EXIT
    local _t=''
    for _t in INT TERM HUP; do
        # q15-N2: the probe runs in a command-substitution subshell; a
        # signal landing mid-probe kills it and yields EMPTY output,
        # which used to fall through to `trap -` and clear a live
        # protection handler. An empty probe proves nothing: only
        # clear when the probe positively reports a non-recording
        # handler. (No handler installed also probes empty, and
        # clearing an unset handler is a no-op, so keeping it changes
        # nothing there.)
        case "$(trap -p "$_t" || true)" in
            *_core_tx_record_terminate_request*) : ;;
            '') : ;;
            *) trap - "$_t" ;;
        esac
    done
    ABOX_CORE_TX_PREV_TRAP_EXIT=''; ABOX_CORE_TX_PREV_TRAP_INT=''; ABOX_CORE_TX_PREV_TRAP_TERM=''; ABOX_CORE_TX_PREV_TRAP_HUP=''
}

# S163: record a core-transaction rollback outcome for the parent
# loop. No-op when the caller did not provide a status file (other
# begin callers are unaffected). An unwritable file is removed so the
# parent reads "unknown" and stops, rather than a stale state.
# States: not-started (begin never ran / backup failed), not-modified
# (M-11: prepared but nothing installed yet; a precheck failure needs
# no rollback), active, ok, failed.
core_upgrade_transaction_set_status() {
    [[ -n "${ABOX_CORE_TX_RB_STATUS:-}" ]] || return 0
    printf '%s\n' "$1" > "$ABOX_CORE_TX_RB_STATUS" 2>/dev/null || rm -f -- "$ABOX_CORE_TX_RB_STATUS"
}

# 2ds residual: shared pure-validation gate for a restore archive.
# Mirrors the pure-validation prefix of restore_latest_backup_silent
# (selection, F01 private copy, checksum, HMAC, structure, unpack,
# target-safe, shortcut-safe, init-compatibility, live-manifest) and
# stops BEFORE any destructive step. The core-upgrade rollback calls
# it so a backup that passes checksum/HMAC/structure but fails a
# deeper check aborts BEFORE services are stopped and core families
# force-removed. Pure validation only: the private work dir is
# removed on every return path; the restore itself re-validates
# independently when it runs (the double unpack is deliberate and
# cheap against destroying a live system on a bad backup).
restore_backup_prevalidate() {
    local backup_dir="${1:-$ABOX_DIR/backups}" selected="${2:-}" retain="${3:-0}" work root
    [[ -d "$backup_dir" ]] || { msg "prevalidate gate failed: backup-dir" >&2; return 1; }
    if [[ -n "$selected" ]]; then
        [[ -f "$selected" && "$(dirname "$selected")" == "$backup_dir" ]] || { msg "prevalidate gate failed: selected-path" >&2; return 1; }
    else
        selected=$(python3 -I - "$backup_dir" <<'PY_LATEST_BACKUP'
from pathlib import Path
import sys
root = Path(sys.argv[1])
items = []
for p in root.glob('A-Box-backup-*.tar.gz'):
    try:
        if p.is_file() and not p.is_symlink():
            items.append((p.stat().st_mtime_ns, str(p)))
    except OSError:
        pass
if items:
    print(sorted(items, reverse=True)[0][1])
PY_LATEST_BACKUP
) || { msg "prevalidate gate failed: latest-select" >&2; return 1; }
    fi
    [[ -n "$selected" ]] || { msg "prevalidate gate failed: selected-empty" >&2; return 1; }
    # R15-09: a retained pin is a recovery bundle from an earlier
    # transaction -- never silently overwrite it, and never publish a
    # new one while one is live. A dangling value (dir gone) is cleared.
    if [[ -n "${ABOX_PREVALIDATE_WORK:-}" ]]; then
        if [[ -d "$ABOX_PREVALIDATE_WORK" ]]; then
            msg "prevalidate gate failed: stale retained pin exists: $ABOX_PREVALIDATE_WORK" >&2; return 1
        fi
        ABOX_PREVALIDATE_WORK=''
    fi
    # F01: verify-and-extract must use one pinned copy, not the
    # shared $selected path (a writer on the backup dir could
    # swap it between verify and tar). Copy the archive plus
    # its sidecars (same basenames, so every derived sidecar
    # and key path stays correct) into the private work dir
    # first; every later step uses the copy.
    work=$(mktemp -d /tmp/A-Box-prevalidate.XXXXXX) || { msg "prevalidate gate failed: workdir" >&2; return 1; }; chmod 700 "$work"
    local _rbc="$work/$(basename "$selected")" _rbs=''
    cp -- "$selected" "$_rbc" || { rm -rf "$work"; msg "prevalidate gate failed: private-copy" >&2; return 1; }
    chmod 600 "$_rbc" || { rm -rf "$work"; msg "prevalidate gate failed: private-copy" >&2; return 1; }
    for _rbs in "${selected}.sha256" "${selected}.hmac" "${selected}.key"; do
        if [[ -e "$_rbs" ]]; then
            cp -- "$_rbs" "$work/$(basename "$_rbs")" || { rm -rf "$work"; msg "prevalidate gate failed: private-copy" >&2; return 1; }
        fi
    done
    backup_checksum_verify "$_rbc" "${_rbc}.sha256" || { rm -rf "$work"; msg "prevalidate gate failed: checksum" >&2; return 1; }
    backup_auth_verify "$_rbc" "${_rbc}.hmac" || { rm -rf "$work"; msg "prevalidate gate failed: hmac" >&2; return 1; }
    validate_backup_archive "$_rbc" || { rm -rf "$work"; msg "prevalidate gate failed: archive" >&2; return 1; }
    tar -xzf "$_rbc" -C "$work" || { rm -rf "$work"; msg "prevalidate gate failed: unpack" >&2; return 1; }
    root="$work/root"; assert_restore_target_safe "$root" || { rm -rf "$work"; msg "prevalidate gate failed: target-safe" >&2; return 1; }; assert_restore_shortcut_safe "$root" || { rm -rf "$work"; msg "prevalidate gate failed: shortcut-safe" >&2; return 1; }; validate_backup_core_init_compatibility "$root" || { rm -rf "$work"; msg "prevalidate gate failed: init-compat" >&2; return 1; }
    if [[ -e "$ABOX_CORE_OWNERSHIP" || -L "$ABOX_CORE_OWNERSHIP" ]]; then
        [[ -f "$ABOX_CORE_OWNERSHIP" && ! -L "$ABOX_CORE_OWNERSHIP" ]] || { rm -rf "$work"; msg "prevalidate gate failed: live-manifest" >&2; return 1; }
        # SYD-B7: validate the live manifest BEFORE any destructive step;
        # a corrupt live manifest must fail here, not after stop/remove/clear.
        [[ "$(stat -c %s "$ABOX_CORE_OWNERSHIP" 2>/dev/null || echo 99999999)" -le 4194304 ]] || { rm -rf "$work"; msg "prevalidate gate failed: live-manifest-size" >&2; return 1; }
        _manifest_rows_valid "$ABOX_CORE_OWNERSHIP" || { rm -rf "$work"; msg "prevalidate gate failed: live-manifest-rows" >&2; return 1; }
    fi
    # R15-09: retain the verified copy ONLY on opt-in. Check-only callers
    # keep the old behaviour (the work dir is deleted). The pin is
    # published here -- after every gate above succeeded -- and the
    # rollback consumes it through the existing restore arguments.
    if [[ "$retain" == 1 ]]; then
        ABOX_PREVALIDATE_WORK="$work"
    else
        rm -rf "$work"
    fi
    return 0
}

core_upgrade_rollback_backup_valid() {
    # 2ds residual: the shallow checks below used to live here
    # (checksum/HMAC/structure on the shared path, candidate-exists
    # for the no-selected case). They are subsumed by the shared
    # deep gate, which additionally covers unpack, target-safe,
    # shortcut-safe, init-compat and the live manifest, all on an
    # F01 private copy. A non-backup candidate no longer passes.
    local selected="${1:-}" retain="${2:-0}"
    restore_backup_prevalidate "${ABOX_DIR}/backups" "$selected" "$retain"
}

core_upgrade_transaction_rollback() {
    # F3: signal critical section (same mechanism as src/07, scope
    # limited to this critical section; abort records and staged
    # resume stay out of src/13 per GPT Q6). Mark the section FIRST,
    # before the ACTIVE check, so a second signal arriving anywhere
    # in this function finds the flag set and only records a pending
    # request instead of re-entering a handler or killing the
    # rollback. Every caller of this rollback terminates afterwards
    # (signal abort, EXIT guard, die hook, attempt runner), so a
    # pending request needs no separate exit here; it is honoured by
    # the caller's own exit.
    ABOX_CORE_TX_IN_ROLLBACK=1
    [[ "${ABOX_CORE_UPGRADE_ACTIVE:-0}" == 1 ]] || { ABOX_CORE_TX_IN_ROLLBACK=0; return 0; }
    local backup="${ABOX_CORE_UPGRADE_BACKUP:-}" targets="${ABOX_CORE_UPGRADE_TARGETS:-}" srv core_tmp="${ABOX_CORE_UPGRADE_TMP:-}"
    # Disable recursive EXIT handling but retain backup/target/temp context until
    # the prior snapshot is actually restored and verified.
    ABOX_CORE_UPGRADE_ACTIVE=0
    ABOX_DIE_HOOK=''
    # a19-N4: arm the recording traps FIRST, before any trap is
    # cleared. The old order (restore, then re-arm) left default
    # dispositions in between: a signal in that window killed the
    # rollback outright (the old comment here admitted it). The
    # recording traps are installed while the transaction traps are
    # still up, so there is no unguarded instant; restore below
    # preserves an already-armed recording trap and only clears the
    # EXIT guard (which must go: it would re-enter the rollback).
    # Further INT/TERM/HUP only record a pending request (see
    # _core_tx_record_terminate_request) for the rest of the rollback.
    # This is the ignore the GPT Q3 verdict prescribes (`trap ''`,
    # not `trap -`); the recording form additionally retains the
    # first pending request instead of dropping it.
    _core_tx_arm_rollback_critical_section
    restore_core_upgrade_transaction_traps
    msg "${YELLOW}[!] Core upgrade failed or was interrupted; restoring the exact pre-upgrade snapshot.${NC}"
    # R5C16-03: verify the restore archive BEFORE any destructive step.
    # A missing or invalid backup must abort here, not after services
    # are stopped and core families force-removed (unrecoverable).
    # R15-09: the verified copy is retained (opt-in) and is the object
    # the restore consumes -- the shared backup must not be re-read after
    # the core is deleted. A pin from an earlier transaction is a
    # recovery bundle: refuse rather than overwrite it.
    if [[ -n "${ABOX_PREVALIDATE_WORK:-}" ]]; then
        if [[ -d "$ABOX_PREVALIDATE_WORK" ]]; then
            msg "${RED}[!] Core-upgrade rollback aborted: a retained recovery bundle already exists: ${ABOX_PREVALIDATE_WORK}; manual handling required.${NC}" >&2
            core_upgrade_transaction_set_status failed
            return 1
        fi
        ABOX_PREVALIDATE_WORK=''
    fi
    if ! core_upgrade_rollback_backup_valid "$backup" 1; then
        msg "${RED}[!] Core-upgrade rollback aborted: restore backup missing or invalid: ${backup:-missing}. No services stopped, no core families removed.${NC}" >&2
        core_upgrade_transaction_set_status failed
        return 1
    fi
    # The retained bundle is the restore source from here on. It must
    # be complete (archive present, not a symlink) before any destructive
    # step; a failed stop/remove/restore RETAINS it and names it, so the
    # operator can recover by hand. Only a successful restore deletes it.
    local _pinned_dir="$ABOX_PREVALIDATE_WORK"
    local _pinned_archive="$_pinned_dir/$(basename "$backup")"
    [[ -n "$_pinned_dir" && -f "$_pinned_archive" && ! -L "$_pinned_archive" ]] || { msg "${RED}[!] Core-upgrade rollback aborted: the retained recovery bundle is incomplete: ${_pinned_archive:-missing}.${NC}" >&2; core_upgrade_transaction_set_status failed; return 1; }
    if ! stop_all_managed_services >/dev/null 2>&1; then
        msg "${RED}[!] Core-upgrade rollback aborted: one or more managed services could not be confirmed stopped. Recovery bundle retained: $_pinned_archive${NC}" >&2
        core_upgrade_transaction_set_status failed
        return 1
    fi
    # G10a-02: a failed target removal must NOT abort the rollback
    # here. The services are already stopped; returning now leaves
    # the whole stack down (including cores this upgrade never
    # touched) with the backup unrestored. Record the failure and
    # proceed to the restore: restore_latest_backup_silent re-does
    # the removal under its own ownership gates
    # (remove_owned_core_families_for_restore) and restarts the
    # services from the snapshot's service state, so a removal
    # failure degrades to "state restored, target needs a manual
    # check" instead of a full-stack outage. If the restore also
    # fails, the bundle is retained and the failure is reported as
    # before.
    local _remove_failed=''
    for srv in $targets; do
        case "$srv" in singbox) srv='sing-box' ;; esac
        if ! remove_core_family_force "$srv"; then
            msg "${RED}[!] Core-upgrade rollback: unable to remove ${srv} safely; attempting the backup restore anyway so the stopped services are not left down. Recovery bundle retained: $_pinned_archive${NC}" >&2
            _remove_failed="$srv"
            break
        fi
    done
    if ! restore_latest_backup_silent "$_pinned_dir" "$_pinned_archive"; then
        msg "${RED}[!] Core upgrade rollback failed: ${_pinned_archive}. Recovery bundle retained: ${_pinned_archive}${NC}" >&2
        core_upgrade_transaction_set_status failed
        return 1
    fi
    rm -rf -- "$_pinned_dir" || { msg "${RED}[!] Prior core state restored, but retained-bundle cleanup failed: $_pinned_dir${NC}" >&2; core_upgrade_transaction_set_status failed; return 1; }
    ABOX_PREVALIDATE_WORK=''
    if [[ -n "$core_tmp" ]]; then
        rm -rf -- "$core_tmp" || { msg "${RED}[!] Prior core state restored, but upgrade staging cleanup failed: $core_tmp${NC}" >&2; core_upgrade_transaction_set_status failed; return 1; }
    fi
    ABOX_CORE_UPGRADE_BACKUP=''
    ABOX_CORE_UPGRADE_TARGETS=''
    ABOX_CORE_UPGRADE_TMP=''
    if [[ -n "$_remove_failed" ]]; then
        msg "${RED}[!] Prior core state restored and services restarted, but ${_remove_failed} could not be removed safely during the rollback; verify that core family by hand.${NC}" >&2
        core_upgrade_transaction_set_status failed
        return 1
    fi
    core_upgrade_transaction_set_status ok
    return 0
}

core_upgrade_transaction_signal_abort() {
    local sig="$1" code=130
    [[ "$sig" == TERM ]] && code=143
    [[ "$sig" == HUP ]] && code=129
    # F3: a second signal during an in-flight rollback only records
    # a pending request (the first abort already owns the rollback
    # and will exit with its own first code); it must not re-enter
    # this handler and run a second rollback.
    if [[ "${ABOX_CORE_TX_IN_ROLLBACK:-0}" == 1 ]]; then
        _core_tx_record_terminate_request "$sig" "$code"
        return 0
    fi
    ABOX_CORE_TX_IN_ROLLBACK=1
    core_upgrade_transaction_rollback
    exit "$code"
}

core_upgrade_transaction_exit_guard() {
    local rc="$1"
    if [[ "${ABOX_CORE_UPGRADE_ACTIVE:-0}" == 1 ]]; then core_upgrade_transaction_rollback; fi
    return "$rc"
}

# F3: signal critical section for the core-upgrade rollback (src/13
# counterpart of src/07 _tx_record_terminate_request /
# _tx_arm_rollback_critical_section; see the src/07 comment block for
# the full rationale). The traps record the first termination request
# and ignore the rest while the rollback runs; every rollback caller
# terminates afterwards, so the pending request is honoured by the
# caller's own exit and no separate exit is needed here.
_core_tx_record_terminate_request() {
    local sig="$1" code="${2:-143}"
    if [[ -z "${ABOX_CORE_TX_TERMINATE_PENDING_SIG:-}" ]]; then
        ABOX_CORE_TX_TERMINATE_PENDING_SIG="$sig"
        ABOX_CORE_TX_TERMINATE_PENDING_CODE="$code"
    fi
    return 0
}

_core_tx_arm_rollback_critical_section() {
    ABOX_CORE_TX_IN_ROLLBACK=1
    trap '_core_tx_record_terminate_request HUP 129' HUP
    trap '_core_tx_record_terminate_request INT 130' INT
    trap '_core_tx_record_terminate_request TERM 143' TERM
    return 0
}

install_core_upgrade_transaction_traps() {
    ABOX_CORE_TX_PREV_TRAP_EXIT=$(trap -p EXIT); [[ -n "$ABOX_CORE_TX_PREV_TRAP_EXIT" ]] || ABOX_CORE_TX_PREV_TRAP_EXIT='trap - EXIT'
    ABOX_CORE_TX_PREV_TRAP_INT=$(trap -p INT); [[ -n "$ABOX_CORE_TX_PREV_TRAP_INT" ]] || ABOX_CORE_TX_PREV_TRAP_INT='trap - INT'
    ABOX_CORE_TX_PREV_TRAP_TERM=$(trap -p TERM); [[ -n "$ABOX_CORE_TX_PREV_TRAP_TERM" ]] || ABOX_CORE_TX_PREV_TRAP_TERM='trap - TERM'
    ABOX_CORE_TX_PREV_TRAP_HUP=$(trap -p HUP); [[ -n "$ABOX_CORE_TX_PREV_TRAP_HUP" ]] || ABOX_CORE_TX_PREV_TRAP_HUP='trap - HUP'
    trap 'core_upgrade_transaction_exit_guard "$?"' EXIT
    trap 'core_upgrade_transaction_signal_abort INT' INT
    trap 'core_upgrade_transaction_signal_abort TERM' TERM
    trap 'core_upgrade_transaction_signal_abort HUP' HUP
}

begin_core_upgrade_transaction() {
    ABOX_LAST_BACKUP=''
    # F3: clear any stale critical-section state from an earlier
    # upgrade (all rollback callers terminate, so this is hygiene
    # for a later transaction in the same process).
    ABOX_CORE_TX_IN_ROLLBACK=0
    ABOX_CORE_TX_TERMINATE_PENDING_SIG=''
    ABOX_CORE_TX_TERMINATE_PENDING_CODE=''
    auto_backup_silent 'all-core atomic upgrade' "$ABOX_DIR/backups"
    [[ -n "$ABOX_LAST_BACKUP" && -f "$ABOX_LAST_BACKUP" ]] || die "$(tr_msg begin_core_upgrade_transaction_backup_failed)"
    ABOX_CORE_UPGRADE_BACKUP="$ABOX_LAST_BACKUP"
    ABOX_CORE_UPGRADE_TARGETS="$*"
    # M-11: the transaction is only PREPARED here (backup taken, nothing
    # modified yet). The die hook and traps stay disarmed until
    # core_upgrade_transaction_arm runs just before the atomic binary
    # install, so a precheck failure (download / version direction /
    # staged run -test) exits the subshell without stopping every
    # managed service for a rollback of nothing. Status stays
    # not-modified until armed; a backup failure above dies with the
    # hook still empty, so the parent reads not-started.
    core_upgrade_transaction_set_status not-modified
}

# M-11: arm a prepared core-upgrade transaction just before the atomic
# binary install. Only from here on may a die trigger the full-stack
# rollback; earlier failures exit with status not-modified and no
# rollback. No-op when no prepared transaction exists (an upgrade
# function called outside a transaction keeps its old behaviour).
core_upgrade_transaction_arm() {
    # G10a CL-01: distinguish "no prepared transaction" (no backup
    # recorded: legitimate no-op) from "a prepared transaction whose
    # backup vanished" (must fail: arming would leave the status at
    # not-modified with no rollback hook while the install proceeds).
    # The status is set to failed before dying so the parent loop
    # stops instead of treating it as a precheck failure.
    [[ -z "${ABOX_CORE_UPGRADE_BACKUP:-}" ]] && return 0
    [[ "${ABOX_CORE_UPGRADE_ACTIVE:-0}" == 1 ]] && return 0
    if [[ ! -f "${ABOX_CORE_UPGRADE_BACKUP:-}" ]]; then
        core_upgrade_transaction_set_status failed
        die 'Core-upgrade transaction backup is missing; refusing to arm the transaction.'
    fi
    ABOX_CORE_UPGRADE_ACTIVE=1
    core_upgrade_transaction_set_status active
    ABOX_DIE_HOOK=core_upgrade_transaction_rollback
    install_core_upgrade_transaction_traps
}

commit_core_upgrade_transaction() {
    ABOX_CORE_UPGRADE_ACTIVE=0
    ABOX_CORE_UPGRADE_BACKUP=''
    ABOX_CORE_UPGRADE_TARGETS=''
    ABOX_CORE_UPGRADE_TMP=''
    ABOX_DIE_HOOK=''
    ABOX_CORE_TX_IN_ROLLBACK=0
    ABOX_CORE_TX_TERMINATE_PENDING_SIG=''
    ABOX_CORE_TX_TERMINATE_PENDING_CODE=''
    restore_core_upgrade_transaction_traps
}

# M-11: dispatch one core's upgrade-only step by tag (shared by the
# two core-upgrade loops so the per-core command cannot drift).

upgrade_shadowsocks_core_only() {
    local was_active=0 active_state='' tmp ss_tar ss_bin old_ver new_ver
    abox_owns_service shadowsocks || die 'Shadowsocks service is not A-Box-owned; refusing core-only upgrade.'
    msg "${YELLOW}[*] Upgrading shadowsocks-rust binary only; node parameters will be preserved.${NC}"
    get_architecture
    active_state=$(service_active_state_value shadowsocks 2>/dev/null) || die 'Shadowsocks service state unknown.'
    case "$active_state" in 1) was_active=1 ;; 0) was_active=0 ;; *) die 'Shadowsocks service state invalid.' ;; esac
    [[ -x /usr/local/bin/ssserver ]] && old_ver=$(/usr/local/bin/ssserver --version 2>/dev/null | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    core_version_probe_safe /usr/local/bin/ssserver "${old_ver:-}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" || die 'Shadowsocks current version unreadable.'
    local target_ref='' current_tag='' decision=0
    [[ "${ABOX_TRY_LATEST_CORE_STABLE:-0}" == '1' ]] || clear_core_release_resolution shadowsocks/shadowsocks-rust
    resolve_core_release_target shadowsocks/shadowsocks-rust || die 'Shadowsocks target version unresolvable.'
    target_ref="$ABOX_RESOLVED_SHADOWSOCKS_VERSION"
    if [[ -n "${old_ver:-}" ]]; then
        current_tag=$(core_version_from_output "$old_ver" || true)
        if [[ -z "$current_tag" ]]; then
            [[ "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" == 1 ]] || die 'Shadowsocks current version unparseable.'
        else
            _core_upgrade_version_direction "$current_tag" "$target_ref" "${ABOX_SHADOWSOCKS_VERSION:+1}" "${ABOX_ALLOW_CORE_DOWNGRADE:-0}" \
                "Shadowsocks downgrade refused: ${current_tag} -> ${target_ref}." \
                'Shadowsocks version incomparable.' \
                "Shadowsocks ${current_tag} is above pinned ${target_ref}; skipping." \
                "Shadowsocks already at ${current_tag}." \
                'Shadowsocks version-direction guard returned an unexpected status.' \
                ''
            decision=$?
            case "$decision" in
                0) ;;
                3|4) return 0 ;;
                *) die 'Shadowsocks version-direction guard returned an unexpected status.' ;;
            esac
        fi
    fi
    tmp=$(abox_mktemp_exec_dir A-Box-core-shadowsocks) || die 'Shadowsocks core upgrade temp directory failed.'
    ABOX_CORE_UPGRADE_TMP="$tmp"
    ss_tar="$tmp/ss_core.tar.xz"
    ss_bin="$tmp/ssserver"
    fetch_github_release shadowsocks/shadowsocks-rust ss_core.tar.xz "$ss_tar"
    extract_tar_regular_basename_safely "$ss_tar" ssserver "$ss_bin" xz || { rm -rf "$tmp"; die 'Shadowsocks archive extraction failed.'; }
    chmod 755 "$ss_bin" || { rm -rf "$tmp"; die 'Shadowsocks staged binary chmod failed.'; }
    new_ver=$("$ss_bin" --version 2>/dev/null | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    [[ -n "$new_ver" ]] || { rm -rf "$tmp"; die 'Shadowsocks staged binary execution check failed.'; }
    core_binary_matches_release_ref "$ABOX_LAST_CORE_RELEASE_REF" "$new_ver" || { rm -rf "$tmp"; die "Shadowsocks staged version does not match ${ABOX_LAST_CORE_RELEASE_REF}."; }
    _core_upgrade_commit_install shadowsocks shadowsocks /usr/local/bin/ssserver "$ss_bin" "$tmp" "$was_active" "${old_ver:-}" "${new_ver:-}" \
        'Shadowsocks binary backup failed.' 'Shadowsocks binary atomic install failed.' \
        'upgrade_hysteria_core_only_ownership_update_fail' 'Shadowsocks upgraded.' ''
}

upgrade_core_only_by_tag() {
    # Fusion: a rollback pin holds OTA at the rolled-back version until
    # the operator clears it (try-latest explicitly overrides the pin).
    if [[ "${ABOX_TRY_LATEST_CORE_STABLE:-0}" != '1' ]]; then
        local _pin_core="$1" _pin_ver=''
        case "$_pin_core" in singbox) _pin_core='sing-box' ;; esac
        _pin_ver=$(core_pin_get "$_pin_core" 2>/dev/null || true)
        if [[ -n "$_pin_ver" ]]; then
            # Pins are stored as bare x.y.z (binary version output);
            # release refs require v-prefixed tags (hysteria: app/v).
            _pin_ver="${_pin_ver#app/}"; _pin_ver="${_pin_ver#v}"
            case "$1" in
                xray) ABOX_XRAY_VERSION="v$_pin_ver" ;;
                singbox) ABOX_SINGBOX_VERSION="v$_pin_ver" ;;
                hysteria) ABOX_HYSTERIA_APP_VERSION="app/v$_pin_ver" ;;
                shadowsocks) ABOX_SHADOWSOCKS_VERSION="v$_pin_ver" ;;
            esac
            export ABOX_XRAY_VERSION ABOX_SINGBOX_VERSION ABOX_HYSTERIA_APP_VERSION ABOX_SHADOWSOCKS_VERSION 2>/dev/null || true
        fi
    fi
    case "$1" in
        xray) upgrade_xray_core_only ;;
        singbox) upgrade_singbox_core_only ;;
        hysteria) upgrade_hysteria_core_only ;;
        shadowsocks) upgrade_shadowsocks_core_only ;;
        *) return 1 ;;
    esac
}

# M-11: shared per-core attempt runner for the two core-upgrade loops.
# Runs begin -> "$@" -> commit in a subshell; "$@" is the per-core
# upgrade step. The caller owns the RB status file (via
# ABOX_CORE_TX_RB_STATUS) and reads the outcome from it. Returns the
# subshell status.
core_upgrade_transaction_attempt() {
    local t="$1"; shift
    ( begin_core_upgrade_transaction "$t"
      "$@" || { core_upgrade_transaction_rollback; exit 1; }
      commit_core_upgrade_transaction )
}

# M-11: one try-latest attempt for a core: resolve the latest stable
# candidate, then run the core-only upgrade. Runs inside the attempt
# subshell, so a candidate-resolution die exits with status
# not-modified (nothing installed, no rollback).
try_latest_upgrade_one() {
    local t="$1" latest='' _tl_src=''
    case "$t" in
        xray)
            # G10a CL-20: pin the displayed ref as the resolved target
            # before calling the upgrade: the upgrade re-resolves from
            # upstream, and an upstream change between the two queries
            # would install a different release than the one displayed.
            # core_set_resolved_target validates the ref; the upgrade
            # keeps the pin (it skips its clear when
            # ABOX_TRY_LATEST_CORE_STABLE=1, see upgrade_*_core_only).
            if latest=$(core_latest_stable_release_ref XTLS/Xray-core 2>/dev/null); then
                _tl_src='upstream'
            else
                latest=$(core_release_mirror_version XTLS/Xray-core) || die "$(tr_msg tl_cand_xray)"
                _tl_src='mirror'
            fi
            core_set_resolved_target XTLS/Xray-core "$latest" "$_tl_src" || die "$(tr_msg tl_cand_xray)"
            msg "${YELLOW}$(tprintf tl_try_xray "$latest")${NC}"
            ABOX_TRY_LATEST_CORE_STABLE=1 upgrade_xray_core_only ;;
        singbox)
            if latest=$(core_latest_stable_release_ref SagerNet/sing-box 2>/dev/null); then
                _tl_src='upstream'
            else
                latest=$(core_release_mirror_version SagerNet/sing-box) || die "$(tr_msg tl_cand_sb)"
                _tl_src='mirror'
            fi
            core_set_resolved_target SagerNet/sing-box "$latest" "$_tl_src" || die "$(tr_msg tl_cand_sb)"
            msg "${YELLOW}$(tprintf tl_try_sb "$latest")${NC}"
            ABOX_TRY_LATEST_CORE_STABLE=1 upgrade_singbox_core_only ;;
        hysteria)
            if latest=$(core_latest_stable_release_ref HyNetworks/hysteria 2>/dev/null); then
                _tl_src='upstream'
            else
                latest=$(core_release_mirror_version HyNetworks/hysteria) || die "$(tr_msg tl_cand_hy)"
                _tl_src='mirror'
            fi
            core_set_resolved_target HyNetworks/hysteria "$latest" "$_tl_src" || die "$(tr_msg tl_cand_hy)"
            msg "${YELLOW}$(tprintf tl_try_hy "$latest")${NC}"
            ABOX_TRY_LATEST_CORE_STABLE=1 upgrade_hysteria_core_only ;;
        shadowsocks)
            if latest=$(core_latest_stable_release_ref shadowsocks/shadowsocks-rust 2>/dev/null); then
                _tl_src='upstream'
            else
                latest=$(core_release_mirror_version shadowsocks/shadowsocks-rust) || die 'Shadowsocks latest candidate unresolvable.'
                _tl_src='mirror'
            fi
            core_set_resolved_target shadowsocks/shadowsocks-rust "$latest" "$_tl_src" || die 'Shadowsocks latest candidate unresolvable.'
            msg "${YELLOW}[!] Trying Shadowsocks ${latest} (auto-rollback on failure).${NC}"
            ABOX_TRY_LATEST_CORE_STABLE=1 upgrade_shadowsocks_core_only ;;
    esac
}

upgrade_current_cores_only() {
    clear
    init_system_environment
    load_optional_abox_env_or_die
    local targets=() answer t
    if abox_owns_service xray && { [[ -x /usr/local/bin/xray || -f /usr/local/etc/xray/config.json ]] || service_unit_exists xray; }; then targets+=(xray); fi
    if abox_owns_service sing-box && { [[ -x /usr/local/bin/sing-box || -f /etc/sing-box/config.json ]] || service_unit_exists sing-box; }; then targets+=(singbox); fi
    if abox_owns_service hysteria && { [[ -x /usr/local/bin/hysteria || -f /etc/hysteria/config.yaml ]] || service_unit_exists hysteria; }; then targets+=(hysteria); fi
    if abox_owns_service shadowsocks && { [[ -x /usr/local/bin/ssserver || -f /etc/shadowsocks/config.json ]] || service_unit_exists shadowsocks; }; then targets+=(shadowsocks); fi
    if (( ${#targets[@]} == 0 )); then
        msg "${YELLOW}[!] No A-Box-owned proxy cores detected; foreign same-name installations are intentionally ignored.${NC}"
        pause_return; return 0
    fi
    msg "${CYAN}======================================================================${NC}"
    msg "${BOLD}${GREEN}$(tr_msg upgrade_current_cores_only_title)${NC}"
    msg "${CYAN}======================================================================${NC}"
    msg "Detected A-Box-owned cores: ${targets[*]}"
    msg 'Each staged binary is executed and checked against the current config where supported before atomic replacement.'
    read -r -p 'Continue core-only upgrade? [y/n] (Enter = No): ' answer || { msg "${YELLOW}$(tr_msg tl_cancelled)${NC}"; pause_return; return 0; }
    is_yes "$answer" || { msg "${YELLOW}$(tr_msg tl_cancelled)${NC}"; pause_return; return 0; }
    # Each core gets an independent transaction (begin → upgrade → commit)
    # inside a subshell, so a failure rolls back only that core.
    local failed_cores=() stopped=0 idx=0 rb_ok=0 rb_none=0 rb_bad=0
    for t in "${targets[@]}"; do
        msg "${CYAN}--- Upgrading $t (independent transaction) ---${NC}"
        # Each core runs in a subshell with its own transaction and
        # reports its rollback outcome through a status file, so the
        # parent never claims a rollback it did not observe.
        # S163: not-started -> active -> ok/failed; a missing or
        # unexpected state (e.g. SIGKILL mid-transaction) is unknown.
        local rb_status rb_state _attempt_rc=0
        rb_status=$(mktemp) || { msg "${RED}[!] [$t] cannot create rollback status file; aborting core upgrades.${NC}"; return 1; }
        printf 'not-started\n' > "$rb_status" || { rm -f -- "$rb_status"; msg "${RED}[!] [$t] cannot create rollback status file; aborting core upgrades.${NC}"; return 1; }
        ABOX_CORE_TX_RB_STATUS="$rb_status"
        if core_upgrade_transaction_attempt "$t" upgrade_core_only_by_tag "$t"; then
            rm -f -- "$rb_status"
            msg "${GREEN}[$t] upgrade completed.${NC}"
        else
            _attempt_rc=$?
            rb_state=$(cat "$rb_status" 2>/dev/null || echo unknown)
            rm -f -- "$rb_status"
            # G10a CL-06: the attempt subshell exits 129/130/143 only
            # via core_upgrade_transaction_signal_abort (user Ctrl-C /
            # TERM / HUP after a successful rollback, status ok). The
            # rb status alone cannot tell that from an ordinary
            # per-core failure, so the exit code is the discriminator:
            # a signal abort stops the whole loop, never continues to
            # the next core.
            if (( _attempt_rc == 129 || _attempt_rc == 130 || _attempt_rc == 143 )); then
                msg "${RED}[!] [$t] upgrade interrupted by signal; stopping further core upgrades.${NC}"
                failed_cores+=("$t"); stopped=1
                break
            fi
            case "$rb_state" in
                ok)
                    msg "${YELLOW}[!] [$t] upgrade failed and was rolled back independently; continuing.${NC}"
                    failed_cores+=("$t"); rb_ok=$((rb_ok + 1))
                    ;;
                not-started)
                    msg "${YELLOW}[!] [$t] upgrade failed before any change was made; no rollback needed; continuing.${NC}"
                    failed_cores+=("$t"); rb_none=$((rb_none + 1))
                    ;;
                not-modified)
                    msg "${YELLOW}[!] [$t] upgrade failed during precheck; installed binary was not changed, no rollback needed; continuing.${NC}"
                    failed_cores+=("$t"); rb_none=$((rb_none + 1))
                    ;;
                failed)
                    msg "${RED}[!] [$t] upgrade failed and its rollback FAILED; stopping further core upgrades.${NC}"
                    failed_cores+=("$t"); rb_bad=$((rb_bad + 1)); stopped=1
                    break
                    ;;
                *)
                    msg "${RED}[!] [$t] upgrade failed with rollback state unknown (interrupted mid-transaction); stopping further core upgrades.${NC}"
                    failed_cores+=("$t"); rb_bad=$((rb_bad + 1)); stopped=1
                    break
                    ;;
            esac
        fi
        idx=$((idx+1))
    done
    ABOX_CORE_TX_RB_STATUS=''
    if (( stopped == 1 )); then
        # R16C16-02: the unattempted cores are the targets after the
        # one that stopped the loop, not failed_cores (which holds
        # attempted cores, including the stopping one).
        local unattempted=() j
        for (( j=idx+1; j<${#targets[@]}; j++ )); do unattempted+=("${targets[j]}"); done
        msg "${YELLOW}[!] Core upgrade loop stopped early; failed cores: ${failed_cores[*]}; remaining cores not attempted: ${unattempted[*]}${NC}"
    elif (( ${#failed_cores[@]} > 0 )); then
        # R63a-L01: do not claim every failure was rolled back: only
        # the `ok` class was; `not-started`/`not-modified` needed no
        # rollback, and `failed`/unknown means rollback failed or
        # never reported. Summarise the three classes separately.
        msg "${YELLOW}[!] Completed with failures: ${failed_cores[*]} (rolled back: ${rb_ok}; no rollback needed: ${rb_none}; rollback failed/unknown: ${rb_bad})${NC}"
    else
        msg "${GREEN}All detected core-only upgrades completed. Node parameters were preserved.${NC}"
    fi
    pause_return
}

ota_and_geo_menu() {
    # Submenu loop: sub-functions return here; 0/Enter goes back to the parent menu.
    while true; do
    # P3: Clear stale choice so EOF (Ctrl-D) does not re-execute previous selection.
    ota_choice=''
    clear
    msg "${CYAN}======================================================================${NC}"
    case "${ABOX_LANG:-zh}" in
        en)
        msg "${BOLD}${GREEN}OTA, Geo and Core-only Upgrade${NC}"
        msg "${CYAN}======================================================================${NC}"
        msg "${CYAN}1.${NC} Upgrade A-Box script"
        msg "${CYAN}2.${NC} Update Xray Loyalsoldier Geo resources now"
        msg "${CYAN}3.${NC} Upgrade current installed proxy cores only; preserve node parameters"
        msg "${CYAN}4.${NC} Show compatibility pin docs [U3]"
        msg "${CYAN}5.${NC} DANGER: try upstream latest cores (auto-rollback) [U3]"
        msg "${CYAN}6.${NC} $(tr_msg core_rollback_title)"
        msg "${CYAN}0.${NC} Back"
        read -r -p 'Select [0-6]: ' ota_choice || return 0
        ota_choice=$(normalize_fa_ar_digits "$ota_choice")
            ;;
        ru)
        msg "${BOLD}${GREEN}OTA, Geo и обновление только ядер${NC}"
        msg "${CYAN}======================================================================${NC}"
        msg "${CYAN}1.${NC} Обновить скрипт A-Box"
        msg "${CYAN}2.${NC} Обновить Geo-ресурсы Xray Loyalsoldier"
        msg "${CYAN}3.${NC} Обновить только установленные ядра; сохранить параметры узлов"
        msg "${CYAN}4.${NC} Показать документацию по фиксированным версиям [U3]"
        msg "${CYAN}5.${NC} ОПАСНО: попробовать последние ядра upstream (автооткат) [U3]"
        msg "${CYAN}6.${NC} $(tr_msg core_rollback_title)"
        msg "${CYAN}0.${NC} Назад"
        read -r -p 'Выберите [0-6]: ' ota_choice || return 0
            ;;
        fa)
        msg "${BOLD}${GREEN}ارتقای OTA، Geo و فقط هسته${NC}"
        msg "${CYAN}======================================================================${NC}"
        msg "${CYAN}1.${NC} به‌روزرسانی اسکریپت A-Box"
        msg "${CYAN}2.${NC} به‌روزرسانی منابع Geo Loyalsoldier برای Xray"
        msg "${CYAN}3.${NC} فقط هسته‌های نصب‌شده را ارتقا بده؛ پارامترهای نود حفظ شود"
        msg "${CYAN}4.${NC} نمایش مستندات نسخه‌های ثابت [U3]"
        msg "${CYAN}5.${NC} خطر: امتحان آخرین هسته‌های upstream (بازگشت خودکار) [U3]"
        msg "${CYAN}6.${NC} $(tr_msg core_rollback_title)"
        msg "${CYAN}0.${NC} بازگشت"
        read -r -p 'انتخاب [0-6]: ' ota_choice || return 0
            ;;
        ja)
            msg "${BOLD}${GREEN}スクリプト OTA、Xray Geo データ、コアのみのアップグレード${NC}"
            msg "${CYAN}======================================================================${NC}"
            msg "${CYAN}1.${NC} A-Box スクリプトをアップグレード"
            msg "${CYAN}2.${NC} Xray Loyalsoldier Geo データを直ちに取得して更新"
            msg "${CYAN}3.${NC} インストール済みのプロトコルコアのみをアップグレード（ノードパラメーターはリセットしません）"
            msg "${CYAN}4.${NC} 互換性のある固定バージョンの説明を表示 [U3]"
            msg "${CYAN}5.${NC} 危険: upstream の latest コアを試します（失敗時は自動ロールバック）[U3]"
            msg "${CYAN}6.${NC} $(tr_msg core_rollback_title)"
            msg "${CYAN}0.${NC} メインメニューに戻る"
            read -r -p '0～6 を選択してください: ' ota_choice || return 0
            ;;
        zh-tw)
        msg "${BOLD}${GREEN}指令碼 OTA、Xray Geo 與核心無損升級${NC}"
        msg "${CYAN}======================================================================${NC}"
        msg "${CYAN}1.${NC} 升級 A-Box 核心指令碼"
        msg "${CYAN}2.${NC} 立即拉取並更新 Xray Loyalsoldier Geo 資源"
        msg "${CYAN}3.${NC} 僅升級當前已安裝協議核心，不重置節點引數"
        msg "${CYAN}4.${NC} 檢視相容釘扎說明 [U3]"
        msg "${CYAN}5.${NC} 危險：試用上游 latest 核心（失敗自動回滾）[U3]"
        msg "${CYAN}6.${NC} $(tr_msg core_rollback_title)"
        msg "${CYAN}0.${NC} 返回主選單"
        read -r -p '請選擇 [0-6]: ' ota_choice || return 0
            ;;
        *)
        msg "${BOLD}${GREEN}脚本 OTA、Xray Geo 与核心无损升级${NC}"
        msg "${CYAN}======================================================================${NC}"
        msg "${CYAN}1.${NC} 升级 A-Box 核心脚本"
        msg "${CYAN}2.${NC} 立即拉取并更新 Xray Loyalsoldier Geo 资源"
        msg "${CYAN}3.${NC} 仅升级当前已安装协议核心，不重置节点参数"
        msg "${CYAN}4.${NC} 查看兼容钉扎说明 [U3]"
        msg "${CYAN}5.${NC} 危险：试用上游 latest 核心（失败自动回滚）[U3]"
        msg "${CYAN}6.${NC} $(tr_msg core_rollback_title)"
        msg "${CYAN}0.${NC} 返回主菜单"
        read -r -p '请选择 [0-6]: ' ota_choice || return 0
            ;;
    esac
    # M-36: normalize Persian/Arabic digits for every language branch
    # (the en branch already normalizes at read time; this shared line
    # covers ru/fa/ja/zh-tw/zh). normalize_fa_ar_digits is idempotent.
    ota_choice=$(normalize_fa_ar_digits "$ota_choice")
    case "$ota_choice" in
        1) update_script ;;
        2) force_update_geo ;;
        3) upgrade_current_cores_only ;;
        4) show_core_pin_docs ;;
        5) try_latest_cores_danger ;;
        6) core_rollback_menu ;;
        # 0/Enter goes back (header contract, cf. R16-F16-03):
        # empty input returns instead of "invalid input".
        "" ) return 0 ;;
        0) return 0 ;;
        *) msg "${RED}$(tr_msg invalid_input): $ota_choice${NC}"; sleep 1 ;;
    esac
    done
}


runtime_lock_proc_starttime() {
    local pid="$1"
    # F4: comm (field 2, in parentheses) may contain spaces, which
    # shifts whitespace-split fields so $22 is itrealvalue, not
    # starttime. Strip the pid and the whole parenthesized comm
    # (greedy .* reaches the LAST close paren, so a comm containing
    # parens is handled) and take field 20 of the remainder, i.e.
    # original field 22. No parenthesized comm -> no output.
    awk '{ if (sub(/^[^ ]+ \(.*\) /, "") == 0) exit 1; print $20 }' "/proc/${pid}/stat" 2>/dev/null
}

# R16-01: shared parent-dir safety check for runtime lock paths. A lock
# file/dir is only safe if its parent cannot be used to unlink and
# replace it: the parent must be a real directory owned root:root whose
# mode parses as octal, and group/other write permission is allowed only
# with the sticky bit set. Without the sticky rule, 0777/0770/0775 let
# any local user unlink the lock while an instance holds it and create a
# fresh root-owned lock on another inode, so two instances both pass
# their checks and enter the protected operation. Fail closed on every
# inspection failure.
runtime_lock_parent_dir_safe() {
    local parent="$1" mode
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    [[ "$(stat -c %u:%g "$parent" 2>/dev/null || true)" == 0:0 ]] || return 1
    mode=$(stat -c %a "$parent" 2>/dev/null) || return 1
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    (( (8#$mode & 8#022) == 0 || (8#$mode & 8#1000) != 0 ))
}

open_runtime_flock_fd() {
    local uid gid mode fd_id path_id _flock_fd_owner
    # R16-01: the lock parent must pass the shared sticky rule (see
    # runtime_lock_parent_dir_safe); fchmod(0600) on the file cannot
    # stop a parent-write holder from unlinking the pathname.
    runtime_lock_parent_dir_safe "$(dirname "$LOCK_FILE")" || return 1
    if [[ -e "$LOCK_FILE" || -L "$LOCK_FILE" ]]; then
        [[ -f "$LOCK_FILE" && ! -L "$LOCK_FILE" ]] || return 1
        uid=$(stat -c %u "$LOCK_FILE" 2>/dev/null) || return 1
        gid=$(stat -c %g "$LOCK_FILE" 2>/dev/null) || return 1
        mode=$(stat -c %a "$LOCK_FILE" 2>/dev/null) || return 1
        [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
        # No permission check here: the legacy 0644 case is normalized
        # below by fchmod on the held fd, never by a path-based chmod
        # (a path chmod in the pre-open window follows a swapped link).
    else
        ( umask 077; set -o noclobber; : > "$LOCK_FILE" ) 2>/dev/null || return 1
    fi
    exec 9>>"$LOCK_FILE" || return 1
    # Post-open, pre-harden identity: the path must still name the very
    # inode fd 9 holds. stat WITHOUT -L reports a swapped-in symlink's
    # own inode, never its target's, so any swap is seen before
    # anything is hardened. No path is touched after this point.
    fd_id=$(stat -Lc '%d:%i' /proc/$$/fd/9 2>/dev/null) || { exec 9>&-; return 1; }
    path_id=$(stat -c '%d:%i' "$LOCK_FILE" 2>/dev/null) || { exec 9>&-; return 1; }
    [[ "$fd_id" == "$path_id" ]] || { exec 9>&-; return 1; }
    # Harden the HELD fd: fstat re-validates (regular file, root:root,
    # catching a pre-open regular-file swap), then fchown/fchmod on fd
    # 9 itself. A later swap cannot redirect this hardening anywhere.
    # Upgrade compatibility: older A-Box builds created the root-owned
    # regular lock file with the caller's default umask (commonly
    # 0644); the fchmod below normalizes that exact safe legacy case,
    # and an active older process is still detected by flock.
    # R14-F17-01: python3 may be absent before ensure_commands installs
    # it (same caveat as the fallback lock); refusing here broke
    # bootstrap on minimal systems that DO have flock. Without python3,
    # keep the bash-side re-validation of the HELD fd and skip only the
    # fchown/fchmod normalisation (a legacy 0644 lock file stays 0644
    # until a later python-equipped run normalises it).
    if command -v python3 >/dev/null 2>&1; then
    python3 -I - <<'PY_FLOCK_HARDEN' || { exec 9>&-; return 1; }
import os, stat
st = os.fstat(9)
if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0:
    raise SystemExit(1)
os.fchown(9, 0, 0)
os.fchmod(9, 0o600)
PY_FLOCK_HARDEN
    else
        # NOTE: do NOT use stat %F here: GNU stat reports an empty
        # regular file as 'regular empty file', which would fail a
        # 'regular file' comparison for this (always empty) lock file.
        [[ -f /proc/$$/fd/9 ]] || { exec 9>&-; return 1; }
        _flock_fd_owner=$(stat -Lc '%u:%g' /proc/$$/fd/9 2>/dev/null) || { exec 9>&-; return 1; }
        [[ "$_flock_fd_owner" == '0:0' ]] || { exec 9>&-; return 1; }
    fi
}

validate_inherited_flock_lock() {
    local fd_id path_id
    # R16-01: the inherited lock is only as safe as its parent: an
    # fd/path match alone does not prove nobody can unlink the
    # pathname and substitute another inode.
    runtime_lock_parent_dir_safe "$(dirname "$LOCK_FILE")" || return 1
    [[ -e /proc/$$/fd/9 && -e "$LOCK_FILE" ]] || return 1
    fd_id=$(stat -Lc '%d:%i' /proc/$$/fd/9 2>/dev/null) || return 1
    path_id=$(stat -Lc '%d:%i' "$LOCK_FILE" 2>/dev/null) || return 1
    [[ "$fd_id" == "$path_id" ]] || return 1
    flock -n 9 || return 1
}

validate_owned_fallback_runtime_lock() {
    local pid start uid gid mode
    [[ -d "$LOCK_FALLBACK_DIR" && ! -L "$LOCK_FALLBACK_DIR" ]] || return 1
    uid=$(stat -c %u "$LOCK_FALLBACK_DIR" 2>/dev/null) || return 1
    gid=$(stat -c %g "$LOCK_FALLBACK_DIR" 2>/dev/null) || return 1
    mode=$(stat -c %a "$LOCK_FALLBACK_DIR" 2>/dev/null) || return 1
    [[ "$uid" == 0 && "$gid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 8#077) == 0 )) || return 1
    [[ -f "$LOCK_FALLBACK_DIR/pid" && ! -L "$LOCK_FALLBACK_DIR/pid" && -f "$LOCK_FALLBACK_DIR/starttime" && ! -L "$LOCK_FALLBACK_DIR/starttime" ]] || return 1
    IFS= read -r pid < "$LOCK_FALLBACK_DIR/pid" || return 1
    IFS= read -r start < "$LOCK_FALLBACK_DIR/starttime" || return 1
    # G10a-01: $$ is the PARENT pid in a subshell, so a subshell
    # passed this check and deleted the parent's lock dir. BASHPID is
    # this (sub)shell's own pid: the owner passes, any subshell or
    # forked inheritor fails. In the owning process BASHPID == $$, so
    # the pid check is unchanged there. NOTE the asymmetry in the
    # starttime probe: inside $(...) BASHPID is the substitution
    # subshell's own pid, while $$ stays the main shell's pid -- so
    # the probe must use $$ (the recorded owner), only the comparison
    # uses $BASHPID. The subshell still fails via the pid comparison.
    [[ -n "$start" && "$pid" == "$BASHPID" && "$start" == "$(runtime_lock_proc_starttime $$)" ]] || return 1
}

# a19-N5: true (rc 0) iff a live ANCESTOR of this process holds an fd
# on the runtime lock inode. Only an ancestor can be the lock's owner:
# descendants merely hold dups of our own fd, and a forked inheritor
# (e.g. the geo_update autorecover child, started with
# ABOX_INHERITED_LOCK_MODE=flock) always has the owner as an ancestor.
# An exec'd owner (OTA exec: same process, new image) has no such
# ancestor. Any probe failure is treated as "held" (fail closed:
# never unlock when the ownership cannot be proven). The walk checks
# pid 1 as well: a containerised owner can itself be pid 1, and
# stopping the walk before it let an inheritor release a lock its
# pid-1 ancestor still holds (G10a CL-03). The walk ends when the
# parent chain reaches 0 (pid 1's parent): an orphaned inheritor
# whose owner is gone may release.
_runtime_lock_ancestor_holds_flock() {
    local lock_id='' p='' f='' _ppid='' _fid=''
    [[ -n "${LOCK_FILE:-}" && -e "$LOCK_FILE" ]] || return 0
    lock_id=$(stat -Lc '%d:%i' "$LOCK_FILE" 2>/dev/null) || return 0
    [[ -n "$lock_id" ]] || return 0
    p="${PPID:-}"
    while [[ -n "$p" && "$p" != 0 ]]; do
        # q15-N1: an ancestor whose fd directory cannot be listed
        # (another uid's /proc/<pid>/fd, hidepid) proves nothing about
        # absence: the old walk skipped the unreadable entries, found
        # zero hits and returned 1, so the inheritor unlocked a lock
        # an ancestor may still hold. Fail closed: an uninspectable
        # ancestor counts as holding.
        [[ -r "/proc/$p/fd" ]] || return 0
        for f in /proc/$p/fd/*; do
            [[ -e "$f" ]] || continue
            # A stat failure on an existing entry is the same unknown:
            # the fd may be the lock; never read it as not-the-lock.
            _fid=$(stat -Lc '%d:%i' "$f" 2>/dev/null) || return 0
            [[ "$_fid" == "$lock_id" ]] && return 0
        done
        _ppid=$(grep '^PPid:' "/proc/$p/status" 2>/dev/null | awk '{print $2}' || true)
        [[ -n "$_ppid" ]] || return 0
        p="$_ppid"
    done
    return 1
}

runtime_lock_cleanup() {
    # G10a-01: only the recorded lock-owner process may release the
    # lock. A subshell inherits both fd 9 and the EXIT trap; its
    # `flock -u 9` would unlock the open file description the parent
    # still holds (and the fallback branch is now also BASHPID-gated
    # in validate_owned_fallback_runtime_lock). The owner is recorded
    # by acquire_runtime_lock in ABOX_RUNTIME_LOCK_OWNER_BASHPID
    # ($BASHPID at acquisition, or the 'inherited' sentinel for a
    # forked lock inheritor that must never unlock the ancestor's
    # lock). When no owner was recorded (a lock taken without
    # acquire_runtime_lock), keep the old behaviour.
    if [[ -n "${ABOX_RUNTIME_LOCK_OWNER_BASHPID:-}" && "${ABOX_RUNTIME_LOCK_OWNER_BASHPID}" != "$BASHPID" ]]; then
        # a19-N5: an inherited lock still needs an explicit release
        # from the exec'd owner: closing fd 9 on exit does not release
        # the flock while any child still holds a dup of fd 9. But a
        # forked inheritor (or any subshell, where $$ != $BASHPID)
        # must never unlock the ancestor's lock (G10a-01). Release
        # only when this is the main shell of a process with no live
        # ancestor holding the lock -- i.e. the exec'd owner itself.
        if [[ "${ABOX_RUNTIME_LOCK_OWNER_BASHPID}" == 'inherited' && "${ABOX_RUNTIME_LOCK_MODE:-}" == 'flock' && "$$" == "$BASHPID" ]] && ! _runtime_lock_ancestor_holds_flock; then
            if [[ -e /proc/$$/fd/9 ]]; then
                flock -u 9 2>/dev/null || true
            fi
        fi
        return 0
    fi
    # M-03 (Carbon audit): explicitly release the flock as well. A plain
    # close on process exit releases it, but an explicit unlock also
    # covers children that inherited a copy of fd 9.
    if [[ -e /proc/$$/fd/9 ]]; then
        flock -u 9 2>/dev/null || true
    fi
    if [[ "${ABOX_RUNTIME_LOCK_MODE:-}" == fallback ]] && validate_owned_fallback_runtime_lock; then
        rm -f -- "$LOCK_FALLBACK_DIR/pid" "$LOCK_FALLBACK_DIR/starttime" 2>/dev/null || true
        rmdir -- "$LOCK_FALLBACK_DIR" 2>/dev/null || true
    fi
}

fallback_runtime_lock_held() { # 0 = a live process holds the fallback lock
    # R16-02: tri-state. 0 = a live holder is proven; 1 = definitely no
    # live holder (dir absent, pid dead, or starttime mismatch, i.e. a
    # different process incarnation); 2 = holder state UNKNOWN, fail
    # closed. A failed /proc probe, an unreadable/missing/empty pid or
    # starttime, a non-numeric pid, a symlink dir, or a non-root-owned
    # dir proves nothing about absence, so all of them are 2, never 1.
    # (The old code returned 1 for every one of these, which the
    # flock-branch caller read as "no holder" and then took a second
    # lock.) An empty starttime is unknown too: a legitimate holder
    # always publishes a non-empty starttime (S159).
    local pid start actual
    [[ -e "$LOCK_FALLBACK_DIR" || -L "$LOCK_FALLBACK_DIR" ]] || return 1
    [[ -d "$LOCK_FALLBACK_DIR" && ! -L "$LOCK_FALLBACK_DIR" ]] || return 2
    [[ "$(stat -c %u:%g "$LOCK_FALLBACK_DIR" 2>/dev/null || true)" == 0:0 ]] || return 2
    IFS= read -r pid < "$LOCK_FALLBACK_DIR/pid" || return 2
    IFS= read -r start < "$LOCK_FALLBACK_DIR/starttime" || return 2
    [[ -n "$start" ]] || return 2
    [[ "$pid" =~ ^[0-9]+$ ]] || return 2
    [[ -d "/proc/$pid" ]] || return 1
    actual=$(runtime_lock_proc_starttime "$pid" || true)
    [[ -n "$actual" ]] || return 2
    [[ "$actual" == "$start" ]]
}

acquire_fallback_runtime_lock() {
    # R16-03 (narrow variant, GPT-02): NO automatic reclamation. The old
    # complete/incomplete-metadata reclaim branches moved the canonical
    # dir aside with mv and could orphan a LIVE lock (17-F2): the mv is
    # not atomic with the metadata check, so interleaved reclaimers
    # could steal each other's live locks, and a creator SIGSTOPped
    # before writing its pid could later overwrite the new owner's
    # metadata. The exchange-and-rollback scheme was rejected for the
    # same reason (an interleaved exchange-back can rm -rf a live lock).
    # mkdir success is the only acquisition: an existing canonical dir
    # means another instance may own it, so refuse and say so. A crashed
    # instance's residue is recovered only by explicit manual removal
    # (rm -rf the fallback dir) or a reboot (/run is tmpfs); never
    # automatically. The kernel-lock tier (python fcntl on an inherited
    # fd) was verified working, but it is not made mandatory here:
    # python3 may be absent before ensure_commands installs it, and
    # refusing to run then would break bootstrap on minimal systems.
    # R16-01 parent rule (GPT-01(c)): the fallback dir's parent must
    # pass the same sticky check as the flock lock's parent.
    local _self_start _held_rc _fb_id _fb_rc _fb_umask
    runtime_lock_parent_dir_safe "$(dirname "$LOCK_FALLBACK_DIR")" || return 1
    if ! mkdir -m 700 "$LOCK_FALLBACK_DIR" 2>/dev/null; then
        # Best-effort diagnostic only (read-only classification):
        # live holder / stale residue / unknown. Never removes or moves
        # anything.
        _held_rc=0
        fallback_runtime_lock_held || _held_rc=$?
        case "$_held_rc" in
            0) printf '%s\n' "A-Box fallback lock is held by a live instance (pid $(cat "$LOCK_FALLBACK_DIR/pid" 2>/dev/null || true))." >&2 ;;
            1) printf '%s\n' "A-Box fallback lock dir already exists but no live holder was found; remove it manually if no instance is running: rm -rf -- $LOCK_FALLBACK_DIR" >&2 ;;
            *) printf '%s\n' "A-Box fallback lock dir already exists and its holder state could not be determined; refusing to proceed." >&2 ;;
        esac
        return 1
    fi
    chown root:root "$LOCK_FALLBACK_DIR" || { rmdir "$LOCK_FALLBACK_DIR" 2>/dev/null || true; return 1; }
    # H-09: save/restore the caller umask (bare umask 077 leaked). No
    # subshell wrapper: this function sets the global
    # ABOX_RUNTIME_LOCK_MODE on the success path below.
    _fb_umask=$(umask)
    umask 077
    # Identity pin: record the dir we just created; every later step
    # verifies it is still the same inode before touching it, and
    # cleanup below removes only our own dir.
    _fb_id=$(stat -Lc '%d:%i' "$LOCK_FALLBACK_DIR" 2>/dev/null) || { umask "$_fb_umask"; return 1; }
    _fb_rc=0
    # Noclobber metadata writes: a pre-existing pid/starttime file in
    # a dir we just created means the dir is not fresh; never
    # overwrite it.
    ( set -o noclobber; printf '%s\n' "$$" > "$LOCK_FALLBACK_DIR/pid" ) 2>/dev/null || _fb_rc=1
    if (( _fb_rc == 0 )); then
        # S159: capture starttime first and require it non-empty. The old
        # `printf ... "$(...)" > file || ...` tested printf's status, not
        # the /proc read's: a failed read wrote an empty line and the lock
        # was still granted with an empty starttime (which validate then
        # accepted, empty == empty, while liveness checks demand non-empty).
        _self_start=$(runtime_lock_proc_starttime $$) || _fb_rc=1
        [[ -n "$_self_start" ]] || _fb_rc=1
    fi
    if (( _fb_rc == 0 )); then
        ( set -o noclobber; printf '%s\n' "$_self_start" > "$LOCK_FALLBACK_DIR/starttime" ) 2>/dev/null || _fb_rc=1
    fi
    if (( _fb_rc == 0 )); then
        chmod 600 "$LOCK_FALLBACK_DIR/pid" "$LOCK_FALLBACK_DIR/starttime" || _fb_rc=1
        chown root:root "$LOCK_FALLBACK_DIR/pid" "$LOCK_FALLBACK_DIR/starttime" || _fb_rc=1
    fi
    if (( _fb_rc == 0 )); then
        # Final read-back verification: the published metadata must be
        # ours, in the dir we created. Anything else means the dir was
        # replaced under us; refuse without touching it.
        [[ "$(cat "$LOCK_FALLBACK_DIR/pid" 2>/dev/null || true)" == "$$" ]] || _fb_rc=1
        [[ "$(cat "$LOCK_FALLBACK_DIR/starttime" 2>/dev/null || true)" == "$_self_start" ]] || _fb_rc=1
        [[ "$(stat -Lc '%d:%i' "$LOCK_FALLBACK_DIR" 2>/dev/null || true)" == "$_fb_id" ]] || _fb_rc=1
    fi
    if (( _fb_rc != 0 )); then
        if [[ "$(stat -Lc '%d:%i' "$LOCK_FALLBACK_DIR" 2>/dev/null || true)" == "$_fb_id" ]]; then
            rm -f -- "$LOCK_FALLBACK_DIR/pid" "$LOCK_FALLBACK_DIR/starttime" 2>/dev/null || true
            rmdir -- "$LOCK_FALLBACK_DIR" 2>/dev/null || true
        fi
        umask "$_fb_umask"
        return 1
    fi
    umask "$_fb_umask"
    ABOX_RUNTIME_LOCK_MODE='fallback'
}


# R15-F17-01: probe whether a flock holder exists on LOCK_FILE without
# the flock binary, via python fcntl (same flock(2) lock the flock binary
# takes). Tri-state by exit code, mirroring fallback_runtime_lock_held:
# 0 = no holder (lock free), 10 = a live holder, 20 = unknown (fail closed).
# Any other exit code (e.g. python startup failure, rc 1) is unknown too.
# The file is opened O_RDONLY|O_NOFOLLOW and never created or truncated;
# an absent file means no holder can exist on that path (a holder on an
# unlinked inode is indistinguishable here, exactly as in the flock branch,
# which creates the file when missing). The probe briefly takes the lock
# itself and releases it by closing the fd.
# R16-F17-01: top-level on purpose — acquire_runtime_lock calls
# this probe from a fresh process that never ran the upgrade
# function; a nested definition is only registered when the outer
# function runs, so the no-flock fallback path always died 127.
probe_runtime_flock_holder() {
    python3 -I - "$LOCK_FILE" <<'PY_FLOCK_PROBE'
import fcntl
import os
import stat
import sys

FREE, HELD, UNKNOWN = 0, 10, 20


def probe(path):
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return FREE
    if not stat.S_ISREG(before.st_mode):
        return UNKNOWN
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return UNKNOWN
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
            return UNKNOWN
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return HELD
        after = os.lstat(path)
        if (not stat.S_ISREG(after.st_mode)
                or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)):
            return UNKNOWN
        return FREE
    finally:
        os.close(fd)


try:
    sys.exit(probe(sys.argv[1]))
except Exception:
    sys.exit(UNKNOWN)
PY_FLOCK_PROBE
}

# Neon-final (20261211): same tri-state probe without python3, via
# /proc/locks (0 = free, 10 = held, 20 = unknown/fail closed). Used
# when neither a -w-capable flock nor python3 exists: the old code
# died flock_unverifiable even though the fallback lock was already
# held, breaking bootstrap on minimal Alpine/BusyBox hosts. A FLOCK
# line (holder or blocked waiter, READ or WRITE -- an exclusive
# probe conflicts with both, matching the python probe) whose
# major:minor:inode names LOCK_FILE means held. Unlike the python
# probe this does not briefly take the lock, so the probe/proceed
# race window is the same class the post-publish recheck already
# accepts. Any parse/stat failure is unknown, never free.
probe_runtime_flock_holder_proc() {
    local _id='' _dev='' _maj=0 _min=0 _ino='' _lmaj='' _lmin='' _lino=''
    local -a _f=()
    [[ -r /proc/locks ]] || return 20
    if [[ ! -e "$LOCK_FILE" && ! -L "$LOCK_FILE" ]]; then return 0; fi
    [[ -f "$LOCK_FILE" && ! -L "$LOCK_FILE" ]] || return 20
    # stat %t/%T would be the file's own rdev (0:0 for a regular
    # file), not the filesystem device /proc/locks prints; decode
    # major/minor from the dev_t in %d (Linux encoding).
    _id=$(stat -c '%d:%i' -- "$LOCK_FILE" 2>/dev/null) || return 20
    IFS=: read -r _dev _ino <<< "$_id"
    [[ "$_dev" =~ ^[0-9]+$ && "$_ino" =~ ^[0-9]+$ ]] || return 20
    _maj=$(( ((_dev >> 8) & 0xfff) | ((_dev >> 32) & ~0xfff) ))
    _min=$(( (_dev & 0xff) | ((_dev >> 12) & ~0xff) ))
    while read -r -a _f; do
        # Blocked-waiter lines carry a leading '->' field.
        [[ "${_f[1]:-}" == '->' ]] && _f=("${_f[@]:1}")
        [[ "${_f[1]:-}" == FLOCK ]] || continue
        IFS=: read -r _lmaj _lmin _lino <<< "${_f[5]:-}"
        [[ "$_lmaj" =~ ^[0-9a-fA-F]+$ && "$_lmin" =~ ^[0-9a-fA-F]+$ && "$_lino" =~ ^[0-9]+$ ]] || return 20
        if (( 16#$_lmaj == _maj && 16#$_lmin == _min )) && [[ "$_lino" == "$_ino" ]]; then
            return 10
        fi
    done < /proc/locks
    return 0
}

upgrade_runtime_lock_to_flock_if_possible() {
# After ensure_commands may have installed flock, promote a session that
    # started on LOCK_FALLBACK_DIR onto LOCK_FILE so helpers and main share one object.
    [[ "${ABOX_RUNTIME_LOCK_MODE:-}" == fallback ]] || return 0
    command -v flock >/dev/null 2>&1 || return 0
    _abox_flock_w_ok || return 0
    open_runtime_flock_fd || return 1
    flock -n 9 || {
        # Another process already holds the flock; keep fallback ownership for cleanup.
        eval "exec 9>&-" 2>/dev/null || true
        return 1
    }
    if validate_owned_fallback_runtime_lock; then
        # G10a CL-09: the promotion commits only when the canonical
        # fallback dir is actually gone. The rename is atomic: a
        # failure before it leaves the dir (and its metadata) intact
        # for the fallback path, and the flock is released so the
        # process never holds two lock objects. A failure after the
        # rename cannot resurrect the canonical path: the renamed copy
        # is removed best-effort (tmpfs residue, never a live lock),
        # and a canonical path that reappears (a new instance took
        # the fallback lock in the gap) aborts the promotion instead
        # of double-holding. The old code rm -f'd the metadata and
        # swallowed rmdir failures, then set mode=flock anyway: the
        # dir leaked (cleanup no longer owned it) and a half-deleted
        # dir made fallback_runtime_lock_held return 2 (unknown), so
        # later acquisitions refused.
        local _fb_old="${LOCK_FALLBACK_DIR}.migrating-$$"
        if ! mv -- "$LOCK_FALLBACK_DIR" "$_fb_old" 2>/dev/null; then
            eval "exec 9>&-" 2>/dev/null || true
            return 1
        fi
        rm -rf -- "$_fb_old" 2>/dev/null || true
        if [[ -e "$LOCK_FALLBACK_DIR" || -L "$LOCK_FALLBACK_DIR" ]]; then
            eval "exec 9>&-" 2>/dev/null || true
            return 1
        fi
    else
        eval "exec 9>&-" 2>/dev/null || true
        return 1
    fi
    ABOX_RUNTIME_LOCK_MODE='flock'
}

acquire_runtime_lock() {
    if [[ "${ABOX_INHERITED_LOCK_MODE:-}" == flock ]]; then
        command -v flock >/dev/null 2>&1 || die "$(tr_msg acquire_runtime_lock_inherited_flock_unverifiable)"
        validate_inherited_flock_lock || die "$(tr_msg acquire_runtime_lock_inherited_lock_invalid)"
        ABOX_RUNTIME_LOCK_MODE='flock'
    elif [[ "${ABOX_INHERITED_LOCK_MODE:-}" == fallback ]]; then
        validate_owned_fallback_runtime_lock || die "$(tr_msg acquire_runtime_lock_inherited_fallback_invalid)"
        ABOX_RUNTIME_LOCK_MODE='fallback'
    elif command -v flock >/dev/null 2>&1 && _abox_flock_w_ok; then
        # M-15(2): a flock without -w (BusyBox) stays on the
        # fallback lock (relock waits now use _abox_flock_wait, but
        # the runtime-lock mode gate is kept so helpers and main
        # share one lock object); fall through instead of dying.
        # U133: a live fallback lock means another instance is running even
        # though the flock is free; never hold two lock objects at once.
        # R16-02: fallback_runtime_lock_held is tri-state: 0 live holder,
        # 1 definitely no holder, 2 holder state unknown. Only 1 may
        # proceed; unknown refuses (fail closed) instead of being read
        # as "no holder" and taking a second lock.
        local _fb_held_rc=0
        fallback_runtime_lock_held || _fb_held_rc=$?
        case "$_fb_held_rc" in
            0) die "$(tr_msg acquire_runtime_lock_another_instance_running)" ;;
            1) : ;;
            *) die "$(tr_msg acquire_runtime_lock_fallback_owner_unknown)" ;;
        esac
        open_runtime_flock_fd || die "$(tr_msg acquire_runtime_lock_lock_path_unsafe)"
        flock -n 9 || die "$(tr_msg acquire_runtime_lock_another_instance_running)"
        # 08e-H01 (H19): post-acquire recheck of the fallback lock. The
        # pre-check above and the flock can straddle a scheduling gap in
        # which another instance takes the fallback lock; without this
        # recheck both instances hold different lock objects at once
        # (the fallback branch's R6C17-01 recheck is the mirror image).
        # A live fallback holder — or an unknown holder state — releases
        # the flock and refuses. The EXIT trap is installed only after
        # this branch, so the release here must be explicit.
        local _fb_recheck_rc=0
        fallback_runtime_lock_held || _fb_recheck_rc=$?
        case "$_fb_recheck_rc" in
            1) : ;;
            0) eval "exec 9>&-" 2>/dev/null || true
               die "$(tr_msg acquire_runtime_lock_another_instance_running)" ;;
            *) eval "exec 9>&-" 2>/dev/null || true
               die "$(tr_msg acquire_runtime_lock_fallback_owner_unknown)" ;;
        esac
        ABOX_RUNTIME_LOCK_MODE='flock'
    else
        acquire_fallback_runtime_lock || die "$(tr_msg acquire_runtime_lock_another_instance_no_flock)"
        # R6C17-01: post-publish recheck. Another process may have
        # promoted to flock while this one was scheduled out; holding
        # fallback alongside its flock is double hold. If flock is now
        # available, promotion must succeed; if it is contended, the
        # flock holder is live: release our fallback and refuse. (The
        # EXIT cleanup trap is only installed after this branch, so the
        # release here must be explicit.)
        # R15-F17-01: the reverse check is unconditional now. When flock
        # is unavailable the old code skipped the check entirely and ran on
        # the fallback lock next to a live flock holder (flock binary
        # removed/replaced after the holder took it, or two processes with
        # different PATHs). Without the flock binary, probe the lock file
        # with python fcntl instead; when neither verifier exists the
        # holder state is unknown and this refuses (fail closed, same
        # tri-state discipline as the flock branch above).
        # 08e-H02 (H20): promotion is only attempted when flock can
        # actually take a timed lock. When flock exists but lacks -w
        # (BusyBox), upgrade_runtime_lock_to_flock_if_possible returns 0
        # for "stayed on fallback", which the old bare `command -v flock`
        # test misread as "promotion done" and skipped the reverse probe
        # below entirely — a live flock holder was then never verified.
        # Route that combination to the probe instead. (The upgrade
        # function's own return-0 on missing -w is kept: the
        # ensure_commands caller treats it as "stay on fallback", not
        # as an error.)
        if command -v flock >/dev/null 2>&1 && _abox_flock_w_ok; then
            upgrade_runtime_lock_to_flock_if_possible || { runtime_lock_cleanup; die "$(tr_msg acquire_runtime_lock_another_instance_after_fallback)"; }
        else
            local _flock_probe_rc=0
            if command -v python3 >/dev/null 2>&1; then
                probe_runtime_flock_holder || _flock_probe_rc=$?
            else
                # No python3: /proc/locks fallback probe (same
                # tri-state); unknown still refuses below.
                probe_runtime_flock_holder_proc || _flock_probe_rc=$?
            fi
            case "$_flock_probe_rc" in
                0) : ;;
                10) runtime_lock_cleanup; die "$(tr_msg acquire_runtime_lock_flock_holder)" ;;
                *) runtime_lock_cleanup; die "$(tr_msg acquire_runtime_lock_flock_unverifiable)" ;;
            esac
        fi
    fi
    # G10a-01: record the lock-owner process for runtime_lock_cleanup
    # (see its owner gate). A fresh acquisition is owned by this
    # process ($BASHPID). An inherited lock is owned by this process
    # only when it is the same process re-exec'd (OTA exec: the
    # fallback pid file names this pid); a forked inheritor (e.g. the
    # geo_update autorecover child) must never unlock the ancestor's
    # lock, so it records the 'inherited' sentinel instead. For an
    # inherited flock lock there is no pid record: never claim it --
    # an exec'd owner still releases it by closing fd 9 on exit, and
    # a forked inheritor must not release the ancestor's lock.
    case "${ABOX_INHERITED_LOCK_MODE:-}" in
        flock) ABOX_RUNTIME_LOCK_OWNER_BASHPID='inherited' ;;
        fallback)
            if [[ "$(cat "$LOCK_FALLBACK_DIR/pid" 2>/dev/null || true)" == "$BASHPID" ]]; then
                ABOX_RUNTIME_LOCK_OWNER_BASHPID="$BASHPID"
            else
                ABOX_RUNTIME_LOCK_OWNER_BASHPID='inherited'
            fi ;;
        *) ABOX_RUNTIME_LOCK_OWNER_BASHPID="$BASHPID" ;;
    esac
    unset ABOX_INHERITED_LOCK_MODE
    trap 'runtime_lock_cleanup' EXIT
    trap 'runtime_lock_cleanup; exit 129' HUP
    trap 'runtime_lock_cleanup; exit 130' INT
    trap 'runtime_lock_cleanup; exit 143' TERM
}

enter_runtime() {
    if [[ $EUID -ne 0 ]]; then
        if [[ -f "$0" && -r "$0" && "$0" != 'bash' && "$0" != '-bash' ]] && command -v sudo >/dev/null 2>&1; then
            exec sudo bash "$0" "$@"
        fi
        die "$(tr_msg enter_runtime_pipe_no_sudo)"
    fi
    # Force-heal is call-stack only; never honor a caller-exported env toggle.
    unset ABOX_HEAL_MISSING_MANIFEST 2>/dev/null || true
    # Die-hooks are installed only by in-script transactions; ignore ambient export.
    unset ABOX_DIE_HOOK 2>/dev/null || true
    # A-leg (TTY guard i18n): resolve the language BEFORE the TTY guard.
    # detect_lang() honors --lang (ABOX_LANG_OVERRIDE), then ABOX_LANG,
    # then LANG_FILE; need_interactive_tty() dies with tr_msg tp_tty_menu /
    # tp_tty_open, so calling it first left ABOX_LANG at the 'zh' default
    # and the refusal was always Chinese regardless of --lang / LANG_FILE.
    detect_lang
    need_interactive_tty
    mkdir -p /var/run || die "$(tr_msg enter_runtime_var_run_failed)"
    ensure_abox_dir_owned "$ABOX_DIR" || die "$(tr_msg state_dir_prep)"
    acquire_runtime_lock
    # G10a-05: resume an OTA interrupted between the script swap and
    # the SNI publish (or discard a record whose swap never happened).
    # Best-effort: an unresolvable record is reported by the function
    # itself and left for manual handling; startup continues.
    ota_resume_pending_update || true
    # Registry rewrites (default-name normalization) must run under
    # the runtime lock, not before it.
    users_normalize_all_default_names >/dev/null 2>&1 || true
    initial_language_select
}

expected_managed_services() {
    # M-06: a missing .env is a legitimate empty stack (pure standalone
    # deployments have none), not unreadable state. Only load when the
    # file exists; a present-but-corrupt file must still fail (return 1).
    if [[ -e "$ABOX_ENV" || -L "$ABOX_ENV" ]]; then
        load_abox_env "$ABOX_ENV" || return 1
    else
        clear_abox_env_vars
    fi
    local -a _svcs=()
    case "${CORE:-}" in
        xray) _svcs+=(xray); [[ "${MODE:-}" == *ALL* ]] && _svcs+=(hysteria); [[ "${SS_IMPL:-}" == 'native' ]] && _svcs+=(shadowsocks) ;;
        singbox) _svcs+=(sing-box); [[ "${SS_IMPL:-}" == 'native' ]] && _svcs+=(shadowsocks); [[ "${HY2_IMPL:-}" == 'native' ]] && _svcs+=(hysteria) ;;
        hysteria) _svcs+=(hysteria) ;;
        shadowsocks) _svcs+=(shadowsocks) ;;
        # R26-H-NF-04: no main pair (both-empty after a clear-all) is a
        # legitimate undeployed state, not unreadable state: fall through
        # to the owned-services mirror below. The env has already passed
        # validate_abox_env_semantics inside load_abox_env, so a
        # half-present or corrupt pair cannot reach this branch.
        *) : ;;
    esac
    # R16-04: the main .env CORE/MODE pair is not the whole managed
    # stack. A-Box-owned auxiliary cores deployed outside the main pair
    # (e.g. a toolbox-deployed sing-box SOCKS5/Trojan landing next to
    # a CORE=xray main) are managed too: --stop/--start and the traffic
    # unblock path must cover them, or they keep proxying while the
    # command announces the whole managed stack stopped/started. Mirror
    # expected_service_list (traffic-monitor side): main set first,
    # then every additional owned service from the fixed live slots,
    # deduplicated; ownership is gated by abox_owns_service, never by
    # unit existence alone. xray-latest is retired and is never added
    # to either direction. The traffic-block side already stops the
    # whole owned set (stop_all_owned_services fallback), so widening
    # the unblock/start side to match it is the consistent behavior.
    local _srv _s _dup
    for _srv in xray sing-box hysteria shadowsocks; do
        _dup=0
        for _s in "${_svcs[@]}"; do
            if [[ "$_s" == "$_srv" ]]; then _dup=1; break; fi
        done
        (( _dup == 1 )) && continue
        abox_owns_service "$_srv" 2>/dev/null && _svcs+=("$_srv")
    done
    printf '%s\n' "${_svcs[@]}"
    return 0
}

prepare_noninteractive_file_operation() {
    # L12 (TTY guard i18n, same root cause as the A-leg enter_runtime
    # fix): resolve the language BEFORE any tr_msg use. The top-level
    # ABOX_LANG='zh' init runs before main() dispatches, so without
    # detect_lang() every message on these non-interactive CLI paths
    # (--export-backup-key / --convert-legacy-backup /
    # --xray-config-autorecover / --sni-test) stayed zh even when a
    # language was saved in LANG_FILE.
    detect_lang
    [[ $EUID -eq 0 ]] || die "$(tr_msg prepare_noninteractive_file_operation_root_required)"
    mkdir -p /run || die "$(tr_msg prepare_noninteractive_file_operation_run_failed)"
    ensure_abox_dir_owned "$ABOX_DIR" || die "$(tr_msg state_dir_prep)"
    acquire_runtime_lock
}

prepare_noninteractive_service_control() {
    # N05: resolve the language BEFORE any tr_msg use (same root
    # cause as prepare_noninteractive_file_operation L12): the
    # top-level ABOX_LANG='zh' init runs before main() dispatches
    # --stop/--start here, so without detect_lang() every message
    # on this path stayed zh even with a saved LANG_FILE.
    detect_lang
    [[ $EUID -eq 0 ]] || die "$(tr_msg prepare_noninteractive_service_control_root_required)"
    mkdir -p /var/run || die "$(tr_msg prepare_noninteractive_service_control_var_run_failed)"
    ensure_abox_dir_owned "$ABOX_DIR" || die "$(tr_msg state_dir_prep)"
    acquire_runtime_lock
    if systemd_available; then INIT_SYS='systemd'; elif command -v rc-service >/dev/null 2>&1; then INIT_SYS='openrc'; else die "$(tr_msg prepare_noninteractive_service_control_no_init)"; fi
}

# BUG-28: hoisted from manual_stop_managed_stack()/manual_start_managed_stack().
# $1=changed_pre $2=changed_expected (transaction state files).
__abox_service_tx_rollback() {
    local changed_pre="$1" changed_expected="$2"
    local _tx_pre_keys='' _tx_exp_keys='' _tx_last_pre='' _tx_pre_minus_last=''
    # R10-F17-2 (A'): an empty pre journal with a non-empty expected
    # journal is corrupt input, not "nothing changed". A missing or
    # empty pre with an empty expected journal means nothing changed.
    if [[ ! -s "$changed_pre" ]]; then
        [[ -s "$changed_expected" ]] && return 1
        return 0
    fi
    # A missing/unreadable expected journal is still a hard failure;
    # a legally empty expected file (zero records: the first pre
    # append raced the signal) enters the A' set check below.
    [[ -f "$changed_expected" && ! -L "$changed_expected" ]] || return 1
    # R16-05: the old code skipped restore only when EVERY registered
    # service was still at its pre-state, then handed ALL registrations
    # to the strict expected-state preflight; one changed service made
    # the unchanged services (still at pre-state, not expected-state)
    # fail the whole rollback (return 2), leaving the changed service
    # changed. Restore PER SERVICE instead: a service still at its
    # pre-state needs no restore; only a changed service goes through
    # the strict per-service restore of its own pre/expected pair.
    # (The old all-unchanged shortcut is subsumed: every service is
    # skipped, so the loop below returns 0 silently.)
    # Safeguard 1: validate the complete input journals BEFORE
    # restoring anything (valid rows, unique keys). The service sets
    # must be identical, or expected must equal pre minus exactly the
    # last pre record (R10-F17-2 A': the trailing service whose pre
    # append landed but whose expected append did not). A service
    # with no expected record is never restored; any other mismatch
    # is refused before any restore. The "no partial restore ever"
    # promise no longer holds for that one trailing-item shape.
    validate_services_state_file "$changed_pre" || return 1
    validate_services_state_file "$changed_expected" || return 1
    _tx_pre_keys=$(awk -F'|' 'NF {print $1}' "$changed_pre" | LC_ALL=C sort) || return 1
    _tx_exp_keys=$(awk -F'|' 'NF {print $1}' "$changed_expected" | LC_ALL=C sort) || return 1
    if [[ "$_tx_pre_keys" != "$_tx_exp_keys" ]]; then
        _tx_last_pre=$(awk -F'|' 'NF {k=$1} END {print k}' "$changed_pre") || return 1
        [[ -n "$_tx_last_pre" ]] || return 1
        _tx_pre_minus_last=$(awk -F'|' -v last="$_tx_last_pre" 'NF && $1 != last {print $1}' "$changed_pre" | LC_ALL=C sort) || return 1
        [[ "$_tx_pre_minus_last" == "$_tx_exp_keys" ]] || return 1
    fi
    local _rb_srv _rb_pre _rb_cur _rb_exp _rb_mid _rb_pre_srv _rb_pre_active _rb_pre_enabled _rb_failed=() _rb_conflict=0 _rb_other=0 _rb_txd _rb_sp _rb_se _rb_srv_rc _rb_umask
    _rb_umask=$(umask)
    umask 077
    while IFS='|' read -r _rb_srv _ _ || [[ -n "$_rb_srv" ]]; do
        [[ -n "$_rb_srv" ]] || continue
        _rb_pre=$(awk -F'|' -v target="$_rb_srv" '$1 == target {print; found=1; exit} END {if (!found) exit 1}' "$changed_pre") || { _rb_other=1; _rb_failed+=("$_rb_srv"); continue; }
        _rb_cur=$(managed_service_state_value "$_rb_srv" 2>/dev/null) || { _rb_other=1; _rb_failed+=("$_rb_srv"); continue; }
        [[ "$_rb_cur" == "$_rb_pre" ]] && continue
        # F17-1: a changed service is restored only when its live state
        # is exactly a step-prefix of this transaction's own step:
        # stop-prefix (srv|0|<pre-enabled>) towards srv|0|disabled, or
        # start-prefix (srv|<pre-active>|enabled) towards srv|1|enabled.
        # Any other shape is a conflict: record it and move on to the
        # other services (never blocks them). The temp expected file
        # below then holds the one frozen live observation, still
        # re-checked by the strict preflight.
        _rb_exp=$(awk -F'|' -v target="$_rb_srv" '$1 == target {print; found=1; exit} END {if (!found) exit 1}' "$changed_expected") || { _rb_other=1; _rb_failed+=("$_rb_srv"); continue; }
        _rb_mid=''
        if [[ "$_rb_cur" != "$_rb_exp" ]]; then
            IFS='|' read -r _rb_pre_srv _rb_pre_active _rb_pre_enabled <<< "$_rb_pre"
            if [[ "$_rb_exp" == "$_rb_srv|0|disabled" ]]; then
                _rb_mid="$_rb_srv|0|$_rb_pre_enabled"
            elif [[ "$_rb_exp" == "$_rb_srv|1|enabled" ]]; then
                _rb_mid="$_rb_srv|$_rb_pre_active|enabled"
            fi
            if [[ -z "$_rb_mid" || "$_rb_cur" != "$_rb_mid" ]]; then
                _rb_conflict=1; _rb_failed+=("$_rb_srv"); continue
            fi
        fi
        # Changed: strict per-service restore of this service's own
        # pre/expected pair. Singleton journals live in a fresh private
        # temp dir (0700 root:root, files 0600 root:root); every
        # creation/write/ownership/permission step is checked, and the
        # temp dir is always removed afterwards. A query failure above
        # records the service as failed and moves on (never blocks the
        # other services); a conflict/restore failure is recorded the
        # same way. The caller's original tx journals are untouched, so
        # recovery information is preserved on failure.
        # F17-1: the exemption above is a whitelist, not a shape proof:
        # only the two step-prefixes of this transaction's own step are
        # accepted, and the temp expected file holds the one frozen live
        # observation, still re-checked by the strict preflight. An
        # indistinguishable foreign operation with the same shape (e.g.
        # an admin stop-only) cannot be told apart from P/E/L alone.
        _rb_txd=$(mktemp -d /run/A-Box-service-tx-rollback.XXXXXX) || { _rb_other=1; _rb_failed+=("$_rb_srv"); continue; }
        if ! chmod 700 "$_rb_txd" || { [[ $EUID -eq 0 ]] && ! chown root:root "$_rb_txd"; }; then rm -rf -- "$_rb_txd" 2>/dev/null || true; _rb_other=1; _rb_failed+=("$_rb_srv"); continue; fi
        _rb_sp="$_rb_txd/pre.state"; _rb_se="$_rb_txd/expected.state"
        if ! printf '%s\n' "$_rb_pre" > "$_rb_sp" || ! printf '%s\n' "$_rb_cur" > "$_rb_se"; then rm -rf -- "$_rb_txd" 2>/dev/null || true; _rb_other=1; _rb_failed+=("$_rb_srv"); continue; fi
        if ! chmod 600 "$_rb_sp" "$_rb_se" || { [[ $EUID -eq 0 ]] && ! chown root:root "$_rb_sp" "$_rb_se"; }; then rm -rf -- "$_rb_txd" 2>/dev/null || true; _rb_other=1; _rb_failed+=("$_rb_srv"); continue; fi
        restore_managed_service_state "$_rb_sp" "$_rb_se"
        _rb_srv_rc=$?
        rm -rf -- "$_rb_txd" 2>/dev/null || true
        if (( _rb_srv_rc != 0 )); then
            _rb_failed+=("$_rb_srv")
            if (( _rb_srv_rc == 2 )); then _rb_conflict=1; else _rb_other=1; fi
        fi
    done < "$changed_pre"
    umask "$_rb_umask"
    if (( ${#_rb_failed[@]} == 0 )); then
        return 0
    fi
    printf '%s\n' "A-Box service tx rollback incomplete; failed services: ${_rb_failed[*]}" >&2
    # Preserve status 2 for a conflict-only outcome (callers may
    # distinguish it); any other failure kind aggregates to 1.
    if (( _rb_conflict == 1 && _rb_other == 0 )); then
        return 2
    fi
    return 1
}
# S161: trap/failure-path wrapper: restore block period + desired state
# + service state together, and report any step failure. The signal
# trap previously restored services only, leaving a committed desired
# state / cleared block period behind on a rolled-back stack.
# $1=tx_dir (holds previous.state, block-present.state,
# previous-block.state, changed-pre.state, changed-expected.state).
# Never dies (trap context); returns nonzero if any step failed.
__abox_service_tx_rollback_all() {
    local tx_dir="$1" _w_rc=0 _w_prev='' _w_flag='' _w_block=''
    if [[ -f "$tx_dir/block-present.state" && ! -L "$tx_dir/block-present.state" ]]; then
        if IFS= read -r _w_flag < "$tx_dir/block-present.state" 2>/dev/null; then
            if [[ "$_w_flag" == 1 ]]; then
                if IFS= read -r _w_block < "$tx_dir/previous-block.state" 2>/dev/null; then
                    set_traffic_block_period "$_w_block" >/dev/null 2>&1 || { msg "${RED}[!] service tx rollback: traffic block period restore failed.${NC}" >&2; _w_rc=1; }
                else
                    msg "${RED}[!] service tx rollback: previous block period unreadable.${NC}" >&2; _w_rc=1
                fi
            elif [[ "$_w_flag" == 0 ]]; then
                clear_traffic_block_period >/dev/null 2>&1 || { msg "${RED}[!] service tx rollback: traffic block period clear failed.${NC}" >&2; _w_rc=1; }
            else
                msg "${RED}[!] service tx rollback: block-present state unreadable.${NC}" >&2; _w_rc=1
            fi
        else
            msg "${RED}[!] service tx rollback: block-present state unreadable.${NC}" >&2; _w_rc=1
        fi
    fi
    if [[ -f "$tx_dir/previous.state" && ! -L "$tx_dir/previous.state" ]]; then
        if IFS= read -r _w_prev < "$tx_dir/previous.state" 2>/dev/null && [[ -n "$_w_prev" ]]; then
            set_desired_state "$_w_prev" >/dev/null 2>&1 || { msg "${RED}[!] service tx rollback: desired state restore failed.${NC}" >&2; _w_rc=1; }
        else
            msg "${RED}[!] service tx rollback: previous desired state unreadable.${NC}" >&2; _w_rc=1
        fi
    else
        msg "${RED}[!] service tx rollback: previous desired state missing.${NC}" >&2; _w_rc=1
    fi
    __abox_service_tx_rollback "$tx_dir/changed-pre.state" "$tx_dir/changed-expected.state" || { msg "${RED}[!] service tx rollback: service state restore failed.${NC}" >&2; _w_rc=1; }
    return "$_w_rc"
}
manual_stop_managed_stack() {
    local srv failed=0 services previous_state pre_state changed_pre changed_expected tx_dir before after active enabled
    prepare_noninteractive_service_control
    services=$(expected_managed_services) || die "$(tr_msg manual_stop_managed_stack_state_unreadable)"
    previous_state=$(get_desired_state) || die "$(tr_msg manual_stop_managed_stack_desired_state_unreadable)"
    tx_dir=$(mktemp -d /run/A-Box-service-tx.XXXXXX) || die "$(tr_msg manual_stop_managed_stack_tx_dir_fail)"
    chmod 700 "$tx_dir" || { rm -rf -- "$tx_dir"; die "$(tr_msg manual_stop_managed_stack_tx_dir_perm_fail)"; }
    pre_state="$tx_dir/pre.state"; changed_pre="$tx_dir/changed-pre.state"; changed_expected="$tx_dir/changed-expected.state"
    capture_managed_service_state "$pre_state" || { rm -rf -- "$tx_dir"; die "$(tr_msg manual_stop_managed_stack_snapshot_fail)"; }
    : > "$changed_pre"; : > "$changed_expected"
    # S161: persist the pre-transaction desired state for the trap
    # wrapper: a signal after commit must restore it, not leave the
    # committed value behind on a rolled-back stack.
    printf '%s\n' "$previous_state" > "$tx_dir/previous.state" || { rm -rf -- "$tx_dir"; die "$(tr_msg manual_stop_managed_stack_prev_state_save_fail)"; }
    # U232: a signal mid-transaction must roll the service changes
    # back, not just clean the runtime lock. These replace
    # acquire_runtime_lock's signal traps for the transaction window;
    # they are restored after commit below.
    trap '__abox_service_tx_rollback_all "$tx_dir" >/dev/null 2>&1 || printf '\''%s\n'\'' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; runtime_lock_cleanup; exit 129' HUP
    trap '__abox_service_tx_rollback_all "$tx_dir" >/dev/null 2>&1 || printf '\''%s\n'\'' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; runtime_lock_cleanup; exit 130' INT
    trap '__abox_service_tx_rollback_all "$tx_dir" >/dev/null 2>&1 || printf '\''%s\n'\'' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; runtime_lock_cleanup; exit 143' TERM

    while IFS= read -r srv; do
        [[ -n "$srv" ]] || continue
        before=$(managed_service_state_value "$srv" 2>/dev/null) || { failed=1; break; }
        IFS='|' read -r _ active enabled <<< "$before"
        [[ "$active" == 0 && "$enabled" == disabled ]] && continue
        # S160: register BEFORE mutating (traffic-flow precedent). A
        # signal landing mid-mutation must find the service in the
        # transaction record, or the trap rollback skips it entirely.
        append_managed_service_state_entry "$pre_state" "$changed_pre" "$srv" || { failed=1; break; }
        printf '%s\n' "$srv|0|disabled" >> "$changed_expected" || { failed=1; break; }
        stop_abox_service "$srv" || failed=1
        after=$(managed_service_state_value "$srv" 2>/dev/null || true)
        [[ "$after" == "$srv|0|disabled" ]] || failed=1
        (( failed == 0 )) || break
    done <<< "$services"

    if (( failed != 0 )); then
        if ! __abox_service_tx_rollback_all "$tx_dir"; then printf '%s\n' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; else trap - HUP INT TERM; rm -rf -- "$tx_dir"; fi
        die "$(tr_msg manual_stop_managed_stack_stop_commit_fail)"
    fi
    set_desired_state MANUAL_STOPPED || {
        if ! __abox_service_tx_rollback_all "$tx_dir"; then printf '%s\n' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; else trap - HUP INT TERM; rm -rf -- "$tx_dir"; fi
        die "$(tr_msg manual_stop_managed_stack_submit_fail)"
    }
    # U232: transaction committed; restore the lock traps exactly.
    trap 'runtime_lock_cleanup; exit 129' HUP
    trap 'runtime_lock_cleanup; exit 130' INT
    trap 'runtime_lock_cleanup; exit 143' TERM
    rm -rf -- "$tx_dir" || die "$(tr_msg manual_stop_managed_stack_tx_cleanup_fail)"
    printf 'A-Box managed stack stopped; Intent=MANUAL_STOPPED\n'
}

manual_start_managed_stack() {
    local srv failed=0 services previous_state previous_block_period='' block_state_present=0 before after active enabled tx_dir
    prepare_noninteractive_service_control
    services=$(expected_managed_services) || die "$(tr_msg manual_start_managed_stack_state_unreadable)"
    previous_state=$(get_desired_state) || die "$(tr_msg manual_start_managed_stack_desired_state_unreadable)"
    if [[ -e "$ABOX_TRAFFIC_BLOCK_STATE" || -L "$ABOX_TRAFFIC_BLOCK_STATE" ]]; then
        previous_block_period=$(get_traffic_block_period) || die "$(tr_msg manual_start_managed_stack_block_period_unreadable)"
        block_state_present=1
    fi
    tx_dir=$(mktemp -d /run/A-Box-service-tx.XXXXXX) || die "$(tr_msg manual_start_managed_stack_tx_dir_fail)"
    chmod 700 "$tx_dir" || { rm -rf -- "$tx_dir"; die "$(tr_msg manual_start_managed_stack_tx_dir_perm_fail)"; }
    local pre_state="$tx_dir/pre.state" changed_pre="$tx_dir/changed-pre.state" changed_expected="$tx_dir/changed-expected.state"
    capture_managed_service_state "$pre_state" || { rm -rf -- "$tx_dir"; die "$(tr_msg manual_start_managed_stack_snapshot_fail)"; }
    : > "$changed_pre"; : > "$changed_expected"
    # S161: persist pre-transaction desired state + block period for
    # the trap wrapper (see stop flow).
    printf '%s\n' "$previous_state" > "$tx_dir/previous.state" || { rm -rf -- "$tx_dir"; die "$(tr_msg manual_start_managed_stack_prev_state_save_fail)"; }
    printf '%s\n' "$block_state_present" > "$tx_dir/block-present.state" || { rm -rf -- "$tx_dir"; die "$(tr_msg manual_start_managed_stack_block_flag_save_fail)"; }
    printf '%s\n' "$previous_block_period" > "$tx_dir/previous-block.state" || { rm -rf -- "$tx_dir"; die "$(tr_msg manual_start_managed_stack_block_period_save_fail)"; }
    # U232: a signal mid-transaction must roll the service changes
    # back, not just clean the runtime lock. These replace
    # acquire_runtime_lock's signal traps for the transaction window;
    # they are restored after commit below.
    trap '__abox_service_tx_rollback_all "$tx_dir" >/dev/null 2>&1 || printf '\''%s\n'\'' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; runtime_lock_cleanup; exit 129' HUP
    trap '__abox_service_tx_rollback_all "$tx_dir" >/dev/null 2>&1 || printf '\''%s\n'\'' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; runtime_lock_cleanup; exit 130' INT
    trap '__abox_service_tx_rollback_all "$tx_dir" >/dev/null 2>&1 || printf '\''%s\n'\'' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; runtime_lock_cleanup; exit 143' TERM

    while IFS= read -r srv; do
        [[ -n "$srv" ]] || continue
        abox_owns_service "$srv" || { failed=1; break; }
        before=$(managed_service_state_value "$srv" 2>/dev/null) || { failed=1; break; }
        IFS='|' read -r _ active enabled <<< "$before"
        { [[ "$active" == 1 && "$enabled" == enabled ]] || [[ "$active" == 1 && "$enabled" == enabled-runtime ]] || [[ "$active" == 1 && "$enabled" == indirect ]]; } && continue
        # S160: register BEFORE mutating (see stop flow).
        append_managed_service_state_entry "$pre_state" "$changed_pre" "$srv" || { failed=1; break; }
        printf '%s\n' "$srv|1|enabled" >> "$changed_expected" || { failed=1; break; }
        if [[ "$active" == 1 ]]; then
            enable_abox_service_soft "$srv" || failed=1
        else
            start_abox_service_soft "$srv" || failed=1
        fi
        after=$(managed_service_state_value "$srv" 2>/dev/null || true)
        [[ "$after" == "$srv|1|enabled" ]] || failed=1
        (( failed == 0 )) || break
    done <<< "$services"

    if (( failed == 0 )); then
        clear_traffic_block_period || failed=1
        (( failed != 0 )) || set_desired_state RUNNING || failed=1
    fi
    if (( failed != 0 )); then
        # S162: no more `|| true` file-state restores: the wrapper
        # restores block period + desired state + services together,
        # and tx_dir is deleted only when ALL steps report ok.
        if ! __abox_service_tx_rollback_all "$tx_dir"; then printf '%s\n' "A-Box service rollback incomplete; recovery state preserved at $tx_dir" >&2; else trap - HUP INT TERM; rm -rf -- "$tx_dir"; fi
        die "$(tr_msg manual_start_managed_stack_start_commit_fail)"
    fi
    # U232: transaction committed; restore the lock traps exactly.
    trap 'runtime_lock_cleanup; exit 129' HUP
    trap 'runtime_lock_cleanup; exit 130' INT
    trap 'runtime_lock_cleanup; exit 143' TERM
    rm -rf -- "$tx_dir" || die "$(tr_msg manual_start_managed_stack_tx_cleanup_fail)"
    printf 'A-Box managed stack started; Intent=RUNNING\n'
}


show_cli_help() {
    cat <<'EOF_HELP'
A-Box
Usage:
  bash install.sh                    启动交互菜单 / Start interactive menu
  bash install.sh --lang zh|zh-tw|en|ja|ru|fa 设置脚本界面语言并启动 / Select UI language
  bash install.sh --self-test        运行无副作用静态自测 / Run static self-test
  bash install.sh --status           显示当前配置和服务状态 / Show current status
  bash install.sh --stop             停止托管服务并保持手动停止状态 / Stop managed services
  bash install.sh --start            启动托管服务并恢复运行状态 / Start managed services
  bash install.sh upa                更新 cloudflared 内核到最新版本 / Update the cloudflared core to the latest release
  bash install.sh --vless-enc enable|disable|status
                                      管理 VLESS 原生加密（独立 opt-in 入站，仅 Xray 客户端） / Manage VLESS native encryption (separate opt-in inbounds, Xray clients only)
  bash install.sh cf-register        将已装 cloudflared 登记为目标版本 / Register the installed cloudflared as the target version
  bash install.sh argo-refresh-temp-domains
                                      刷新临时隧道域名并更新已发布链接（探针调用） / Refresh temp tunnel domains and update published links (probe call)
  bash install.sh --version          显示构建版本 / Show build version
  bash install.sh --export-backup-key /secure/path/A-Box-recovery.key
                                      将恢复密钥导出到独立可信介质 / Export the recovery key to separate trusted media
  bash install.sh --convert-legacy-backup OLD.tar.gz /root/converted
                                      安全转换旧版备份为 manifest v3 / Safely convert a legacy backup to manifest v3
  bash install.sh --xray-config-autorecover
                                      xray 配置损坏时从可信备份自动恢复一次（探针调用） / Auto-recover a damaged Xray config once from a trusted backup (probe call)
  bash install.sh deploy|policy|upgrade --manifest FILE (--plan|--apply) [--json]
                                      非交互参数化部署/策略/升级（JSON 清单，密钥单独 0600 文件）/ Parameterized deploy/policy/upgrade from a JSON manifest
  bash install.sh --help             显示命令行帮助 / Show help
EOF_HELP
}

check_i18n_parity_file() {
    local _f="$1" _keys _out _bad
    _keys=$(grep -oE "^_TR_MSG\[['\"]?(zh|en|ru|fa|zh-tw|ja):[A-Za-z0-9_]+['\"]?\]=" "$_f" | sed "s/^_TR_MSG\[['\"]*[^:]*://; s/['\"]*\]=//" | sort -u)
    [[ -n "$_keys" ]] || { echo 'FAIL: i18n key enumeration empty'; return 1; }
    # S172: single-pass count. S167 counted PER language (a total of 6
    # can hide one missing arm cancelled by one duplicate arm, so the
    # per-language verdict stays), but with one full-file grep per key
    # per language: 1192 keys x 6 = 7152 scans. On Alpine's BusyBox
    # grep at ~43ms/scan that is ~300s and blows the 180s harness cap,
    # while GNU grep at ~1ms hides it elsewhere. One grep extracts
    # every lang:key arm, one awk counts per pair; verdicts unchanged.
    _out=$(grep -oE "^_TR_MSG\[['\"]?(zh|en|ru|fa|zh-tw|ja):[A-Za-z0-9_]+['\"]?\]=" "$_f" | sed "s/^_TR_MSG\[['\"]*//; s/['\"]*\]=//" | awk -v keys="$_keys" '
        BEGIN { n = split(keys, ka, "\n"); }
        { cnt[$0]++ }
        END {
            langs[1] = "zh"; langs[2] = "en"; langs[3] = "ru"; langs[4] = "fa"; langs[5] = "zh-tw"; langs[6] = "ja";
            bad = 0;
            for (i = 1; i <= n; i++) {
                k = ka[i];
                for (j = 1; j <= 6; j++) {
                    c = cnt[langs[j] ":" k] + 0;
                    if (c != 1) { printf "FAIL: i18n key %s language %s has %d arm(s), expected 1\n", k, langs[j], c; bad++; }
                }
            }
            printf "BAD=%d\n", bad;
        }')
    _bad=${_out##*BAD=}
    _out=${_out%BAD=*}
    _out=${_out%$'\n'}
    [[ -n "$_out" ]] && printf '%s\n' "$_out"
    # O6-02: the table check above cannot see a call site. Scan the
    # same file for literal tr_msg/tprintf key usages and fail on any
    # key with no table arms (a dangling key used to pass this guard
    # and surface to the user as a raw key). Extraction covers the
    # two real call shapes only: $(tr_msg KEY ...) / $(tprintf KEY
    # ...) and a bare tr_msg/tprintf command at line start. Full-line
    # comments, tr_msg() { stub definitions, and "$var" dynamic keys
    # are excluded; the dynamic keys (tprintf's own "$key", bk_op_*,
    # upgrade_*_ownership_update_fail*) were verified in-table.
    # Single awk pass (S172): no per-key grep, so the check stays
    # fast on BusyBox grep hosts too.
    local _used _uout _ubad
    _used=$( { grep -vE '^[[:space:]]*#' "$_f" | grep -vE 'tr_msg\(\) \{' | grep -oE '\$\((tr_msg|tprintf)[[:space:]]+[A-Za-z0-9_]+' | sed -E 's/.*[[:space:]]//'; grep -vE '^[[:space:]]*#' "$_f" | grep -vE 'tr_msg\(\) \{' | grep -oE '^[[:space:]]*(tr_msg|tprintf)[[:space:]]+[A-Za-z0-9_]+' | sed -E 's/.*(tr_msg|tprintf)[[:space:]]+//'; } | sort -u )
    _uout=$(awk -v keys="$_keys" -v used="$_used" '
        BEGIN { n = split(keys, ka, "\n"); for (i = 1; i <= n; i++) have[ka[i]] = 1; m = split(used, ua, "\n"); bad = 0; for (i = 1; i <= m; i++) { if (ua[i] != "" && !(ua[i] in have)) { printf "FAIL: i18n key %s is used by tr_msg/tprintf but has no table arms\n", ua[i]; bad++; } } printf "UBAD=%d\n", bad; }')
    _ubad=${_uout##*UBAD=}
    _uout=${_uout%UBAD=*}
    _uout=${_uout%$'\n'}
    [[ -n "$_uout" ]] && printf '%s\n' "$_uout"
    _bad=$((_bad + _ubad))
    # R16-06: bash return codes are 8 bits; returning $_bad raw wraps
    # 256/512 to 0 and the self-test would still print SELF_TEST_OK.
    # Clamp to 255 (preserves the 1..255 contribution to the caller's
    # failure count, unlike collapsing to 1).
    (( _bad > 255 )) && _bad=255
    return "$_bad"
}
