#!/usr/bin/env bash
# ==============================A-Box===============================
# A-Box thin bootstrap (Rust switch, v197).
#
# This file replaces the old monolithic Bash A-Box. It only:
#   1. detects the CPU arch (x86_64 / aarch64),
#   2. downloads ota-meta-<arch>.json from the fixed `abox-ota`
#      GitHub Release,
#   3. verifies the meta (Ed25519 signature via openssl, with a
#      hardened pure-Python fallback for OpenSSL 1.1.1; without
#      python3 the canonical bytes are built in shell from the
#      fixed meta field set and still verified with openssl --
#      H-01: unverifiable meta is refused by default, the old
#      HTTPS+sha256-only path needs explicit opt-in
#      ABOX_ALLOW_UNVERIFIED_META=1), and refuses meta older than this
#      bootstrap's build epoch (anti-rollback floor),
#   4. downloads abox-rs-<version>-<arch>, checks sha256+size,
#   5. installs it to /usr/local/bin/abox-rs (root) or
#      ~/.local/bin/abox-rs (non-root) and execs it with "$@".
#
# Compatibility surface kept for the old Bash client OTA path
# (update_script + validate_abox_script_file), the mirror
# workflows' H6 trust-anchor check, and update-core-mirror.sh:
# the fingerprint line above, ABOX_BUILD / ABOX_BUILD_EPOCH,
# ABOX_SIGNING_PUBKEYS in the old array format,
# CLOUDFLARED_VERSION pin line, and `main "$@"` at the end.
#
# Overrides (mirrors / testing):
#   ABOX_OTA_BASE_URL   base URL of the abox-ota release assets
#   ABOX_INSTALL_DIR    install directory for the abox-rs binary
#   ABOX_ALLOW_UNVERIFIED_META=1
#                       compatibility opt-in ONLY: install when
#                       the meta signature cannot be verified at
#                       all (no python3 and no usable openssl).
#                       Default is fail-closed (H-01): sha256 in
#                       an unverified meta proves nothing about
#                       the meta itself.
set -u

# shellcheck disable=SC2034  # compat surface: read by old client OTA + CI gates
ABOX_BUILD='2026-12-31-rust-v233'
# shellcheck disable=SC2034  # compat surface: version-direction check
ABOX_BUILD_EPOCH=20261231233
# Verified fallback floor for cloudflared (read by
# scripts/update-core-mirror.sh via sed; keep this exact format).
# shellcheck disable=SC2034  # compat surface: sed-read by update-core-mirror.sh
CLOUDFLARED_VERSION='2026.12.2'
# Format per entry: "label:base64(raw 32-byte Ed25519 pubkey)".
# Dual-key window: keep primary + next/backup during rotation.
ABOX_SIGNING_PUBKEYS=(
    # Production Ed25519 public key (base64 raw 32 bytes).
    # Private key held in GitHub Actions Secret ABOX_SIGNING_PRIVKEY_B64_ENV.
    'release-2026:7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ='
)

ABOX_OTA_BASE_URL="${ABOX_OTA_BASE_URL:-https://github.com/alariclin/A-Box/releases/download/abox-ota}"

log() { printf '%s\n' "A-Box bootstrap: $*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

manual_hint() {
    # $1 = arch (may be empty), $2 = version (may be empty)
    log "manual fallback:"
    log "  meta:   $ABOX_OTA_BASE_URL/ota-meta-${1:-<arch>}.json"
    log "  binary: $ABOX_OTA_BASE_URL/abox-rs-${2:-<version>}-${1:-<arch>}"
    log "  curl -fsSL $ABOX_OTA_BASE_URL/abox-rs-${2:-<version>}-${1:-<arch>} -o abox-rs && chmod +x abox-rs && ./abox-rs"
}

die() {
    log "ERROR: $1"
    manual_hint "${ARCH:-}" "${META_VERSION:-}"
    exit 1
}

# download URL DEST [MAX_BYTES] -- curl preferred, wget fallback.
download() {
    _url="$1"
    _dest="$2"
    _max="${3:-}"
    if have curl; then
        case "$_url" in
            https://*)
                curl -fsSL --proto '=https' --proto-redir '=https' \
                    ${_max:+--max-filesize "$_max"} \
                    --connect-timeout 15 --retry 2 -o "$_dest" "$_url"
                ;;
            *)
                # Non-HTTPS only happens with an explicit
                # ABOX_OTA_BASE_URL override (mirror / local test).
                curl -fsSL ${_max:+--max-filesize "$_max"} \
                    --connect-timeout 15 --retry 2 \
                    -o "$_dest" "$_url"
                ;;
        esac
    elif have wget; then
        # B-C10: wget has no --max-filesize; stream through
        # head -c cap+1 and reject oversize, with timeouts.
        _wget_opts="--timeout=30 --tries=2"
        case "$_url" in
            https://*)
                # G7: no https->http redirect downgrade when the
                # wget build supports --https-only.
                if wget --help 2>&1 | grep -q -- '--https-only'; then
                    _wget_opts="$_wget_opts --https-only"
                else
                    log "WARNING: wget lacks --https-only; redirect downgrade possible (signature+sha256 still gate)"
                fi
                ;;
        esac
        if [ -n "$_max" ]; then
            # shellcheck disable=SC2086
            # R2-7: pipeline rc is head's; check PIPESTATUS so
            # a failed wget cannot pass as an empty success.
            wget -q $_wget_opts -O - "$_url" | head -c $((_max + 1)) > "$_dest"
            _ps=("${PIPESTATUS[@]}")
            if [ "${_ps[0]}" -ne 0 ] || [ "${_ps[1]}" -ne 0 ]; then
                return 1
            fi
            _got=$(file_size "$_dest")
            case "$_got" in ''|*[!0-9]*) return 1 ;; esac
            if [ "$_got" -gt "$_max" ]; then
                log "ERROR: download exceeds $_max bytes: $_url"
                return 1
            fi
        else
            # shellcheck disable=SC2086
            wget -q $_wget_opts -O "$_dest" "$_url"
        fi
    else
        log "ERROR: neither curl nor wget found"
        return 1
    fi
}

# sha256_of FILE -> lowercase hex on stdout, empty on failure.
sha256_of() {
    if have sha256sum; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}'
    elif have shasum; then
        shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
    elif have openssl; then
        openssl dgst -sha256 -r "$1" 2>/dev/null | awk '{print $1}'
    else
        printf ''
    fi
}

file_size() {
    wc -c < "$1" 2>/dev/null | tr -d ' \t'
}

# --- meta parsing ---------------------------------------------------
# Preferred: python3 (strict JSON). Degraded: grep/sed extraction,
# announced loudly; signature verification then uses the shell+
# openssl path (fixed field set, charset-validated values), and
# any meta shape that path cannot reproduce exactly fails
# verification closed (H-01).
META_PROTOCOL='' META_VERSION='' META_BUILD='' META_BUILD_EPOCH=''
META_ARCH='' META_SEQ='' META_EXPIRES='' META_SHA256='' META_SIZE=''
META_SIGNATURE=''

parse_meta_python() {
    # Prints key=value lines; values are charset-validated in Python
    # so the shell side can consume them without eval.
    python3 - "$1" <<'PY'
import json, re, sys
try:
    meta = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as e:
    sys.exit(f"meta is not valid JSON: {e}")
if not isinstance(meta, dict):
    sys.exit("meta is not a JSON object")
fields = {
    "protocol": r"[A-Za-z0-9._-]+",
    "version": r"[0-9]+(\.[0-9]+)*",
    "build": r"[A-Za-z0-9._-]+",
    "arch": r"[A-Za-z0-9_]+",
    "sha256": r"[0-9a-f]{64}",
    "signature": r"[A-Za-z0-9+/=]*",
}
for key, pat in fields.items():
    val = meta.get(key, "")
    if not isinstance(val, str) or not re.fullmatch(pat, val):
        sys.exit(f"meta field {key} missing or malformed")
    print(f"{key}={val}")
for key in ("build_epoch", "seq", "expires", "size"):
    val = meta.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
        sys.exit(f"meta field {key} missing or not a positive integer")
    print(f"{key}={val}")
PY
}

meta_field_sed() {
    # $1 = file, $2 = key, $3 = value regex (without quotes)
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\\($3\\)\".*/\\1/p" "$1" | head -n 1
}
meta_number_sed() {
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\\([0-9][0-9]*\\).*/\\1/p" "$1" | head -n 1
}

parse_meta_degraded() {
    log "WARNING: python3 not found; parsing meta with grep/sed (degraded)."
    META_PROTOCOL=$(meta_field_sed "$1" protocol '[A-Za-z0-9._-]*')
    META_VERSION=$(meta_field_sed "$1" version '[0-9.]*')
    META_BUILD=$(meta_field_sed "$1" build '[A-Za-z0-9._-]*')
    META_ARCH=$(meta_field_sed "$1" arch '[A-Za-z0-9_]*')
    META_SHA256=$(meta_field_sed "$1" sha256 '[0-9a-f]*')
    META_SIGNATURE=$(meta_field_sed "$1" signature '[A-Za-z0-9+/=]*')
    META_BUILD_EPOCH=$(meta_number_sed "$1" build_epoch)
    META_SEQ=$(meta_number_sed "$1" seq)
    META_EXPIRES=$(meta_number_sed "$1" expires)
    META_SIZE=$(meta_number_sed "$1" size)
}


# verify_ed25519_python WORKDIR PUB_B64 -- pure-python Ed25519
# verify fallback (RFC 8032). OpenSSL 1.1.1 (Debian 10/11,
# Ubuntu 20.04, Rocky/Alma 8) rejects the pkeyutl -rawin form,
# which made bootstrap refuse a valid meta on those systems
# (L0 2026-12-23). Still fail-closed on any error/mismatch.
verify_ed25519_python() {
    python3 - "$1" "$2" <<'PY'
import base64, hashlib, os, sys
workdir, pub_b64 = sys.argv[1], sys.argv[2]
msg = open(os.path.join(workdir, "msg"), "rb").read()
sig = open(os.path.join(workdir, "sig"), "rb").read()
pk = base64.b64decode(pub_b64, validate=True)
q = 2**255 - 19
l = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, q - 2, q) % q
I = pow(2, (q - 1) // 4, q)
def inv(x): return pow(x, q - 2, q)
def xrecover(y):
    xx = (y * y - 1) * inv(d * y * y + 1)
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0: x = (x * I) % q
    if (x * x - xx) % q != 0: sys.exit(1)  # no square root: not on curve
    if x % 2 != 0: x = q - x
    return x
By = 4 * inv(5) % q
B = [xrecover(By) % q, By]
def edwards(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = d * x1 * x2 * y1 * y2
    return [(x1 * y2 + x2 * y1) * inv(1 + t) % q,
            (y1 * y2 + x1 * x2) * inv(1 - t) % q]
def scalarmult(P, e):
    Q = [0, 1]
    while e > 0:
        if e & 1: Q = edwards(Q, P)
        P = edwards(P, P); e >>= 1
    return Q
def decodepoint(s):
    n = int.from_bytes(s, "little")
    y = n & ((1 << 255) - 1); sign = n >> 255
    if y >= q: sys.exit(1)  # non-canonical encoding
    x = xrecover(y)
    if x % 2 != sign: x = q - x
    # On-curve + small-order rejection (ZIP215/RFC8032 hardening):
    if (-x * x + y * y - 1 - d * x * x * y * y) % q != 0: sys.exit(1)
    if scalarmult([x, y], 8) == [0, 1]: sys.exit(1)
    return [x, y]
if len(sig) != 64 or len(pk) != 32: sys.exit(1)
S = int.from_bytes(sig[32:], "little")
if S >= l: sys.exit(1)
h = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little")
ok = scalarmult(B, S) == edwards(decodepoint(sig[:32]),
                                  scalarmult(decodepoint(pk), h))
sys.exit(0 if ok else 1)
PY
}


# verify_meta_crypto WORKDIR PUB_B64 -- openssl first, pure
# python fallback (OpenSSL 1.1.1 systems).
verify_meta_crypto() {
    if have openssl && openssl pkeyutl -verify -pubin \
        -inkey "$1/pub.pem" -rawin -in "$1/msg" \
        -sigfile "$1/sig" >/dev/null 2>&1; then
        return 0
    fi
    verify_ed25519_python "$1" "$2"
}

# verify_meta_signature_shell WORKDIR PUB_B64 -- no-python3 path
# (H-01): rebuild the canonical signing bytes in shell from the
# fixed, charset-validated meta fields (sorted keys, no
# whitespace -- exactly ota-meta.py's canonical_json for this
# field set; extra/escaped fields cannot reproduce and fail
# closed), decode signature/pubkey with openssl base64, and
# verify with openssl pkeyutl. Returns 0 verified, 1 failed,
# 2 cannot verify (openssl missing/unusable).
verify_meta_signature_shell() {
    have openssl || return 2
    [ -n "$META_SIGNATURE" ] || return 1
    # Every interpolated value must be JSON-escape-free; main()
    # already validated most, re-check all here fail-closed.
    case "$META_ARCH$META_BUILD$META_PROTOCOL$META_SHA256$META_VERSION" in
        *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    case "$META_BUILD_EPOCH$META_EXPIRES$META_SEQ$META_SIZE" in
        ''|*[!0-9]*) return 1 ;;
    esac
    {
        printf 'abox-ota-meta-v1\n'
        printf '{"arch":"%s","build":"%s","build_epoch":%s,"expires":%s,"protocol":"%s","seq":%s,"sha256":"%s","size":%s,"version":"%s"}' \
            "$META_ARCH" "$META_BUILD" "$META_BUILD_EPOCH" "$META_EXPIRES" \
            "$META_PROTOCOL" "$META_SEQ" "$META_SHA256" "$META_SIZE" "$META_VERSION"
    } > "$1/msg" || return 2
    printf '%s' "$META_SIGNATURE" | openssl base64 -d -A > "$1/sig" 2>/dev/null \
        || return 1
    [ "$(file_size "$1/sig")" = '64' ] || return 1
    printf '%s' "$2" | openssl base64 -d -A > "$1/pub.raw" 2>/dev/null \
        || return 2
    [ "$(file_size "$1/pub.raw")" = '32' ] || return 2
    # SubjectPublicKeyInfo DER prefix for Ed25519 + raw key, PEM.
    {
        printf '\060\052\060\005\006\003\053\145\160\003\041\000'
        cat "$1/pub.raw"
    } > "$1/pub.der" || return 2
    {
        printf '%s\n' '-----BEGIN PUBLIC KEY-----'
        openssl base64 -e -A -in "$1/pub.der" 2>/dev/null
        printf '\n%s\n' '-----END PUBLIC KEY-----'
    } > "$1/pub.pem" || return 2
    if openssl pkeyutl -verify -pubin -inkey "$1/pub.pem" -rawin \
        -in "$1/msg" -sigfile "$1/sig" >/dev/null 2>&1; then
        return 0
    fi
    # Distinguish "openssl cannot do Ed25519 -rawin" (1.1.1:
    # cannot verify -> rc2, fail-closed/opt-in) from a genuine
    # signature mismatch (rc1). A known-good-shape probe: asking
    # openssl to parse the pubkey must succeed either way; the
    # -rawin rejection happens before signature checking and
    # also rejects a self-consistent test, so probe with the
    # same command on a truncated sig: mismatch and unsupported
    # both fail there too -- instead check the openssl version
    # feature directly.
    case "$(openssl version 2>/dev/null)" in
        'OpenSSL 1.'*|'OpenSSL 0.'*|LibreSSL\ 2.*|LibreSSL\ 3.[0-3].*)
            return 2 ;;
    esac
    return 1
}

# verify_meta_signature META_FILE WORKDIR
# Ed25519 over b"abox-ota-meta-v1\n" || canonical_json(meta-signature),
# exactly the Rust verifier's bytes (src/ed25519.rs). python3 builds
# the canonical bytes + signature file + pubkey PEM; openssl checks.
# Returns 0 verified, 1 failed, 2 cannot verify (tools missing).
verify_meta_signature() {
    if ! have python3; then
        # H-01: shell+openssl verification, no silent skip.
        if [ -z "$META_SIGNATURE" ]; then
            log "meta carries no signature"
            return 1
        fi
        _rc=2
        for _entry in "${ABOX_SIGNING_PUBKEYS[@]}"; do
            _label="${_entry%%:*}"
            _pub="${_entry#*:}"
            verify_meta_signature_shell "$2" "$_pub"
            _rc=$?
            if [ "$_rc" -eq 0 ]; then
                log "meta signature verified via openssl (no python3; key: $_label)"
                return 0
            fi
            [ "$_rc" -eq 1 ] && return 1
        done
        return 2
    fi
    if [ -z "$META_SIGNATURE" ]; then
        log "meta carries no signature"
        return 1
    fi
    _entry=''
    for _entry in "${ABOX_SIGNING_PUBKEYS[@]}"; do
        _label="${_entry%%:*}"
        _pub="${_entry#*:}"
        if python3 - "$1" "$2" "$_pub" <<'PY' && \
           verify_meta_crypto "$2" "$_pub"; then
import base64, json, os, sys
meta_path, workdir, pub_b64 = sys.argv[1], sys.argv[2], sys.argv[3]
meta = json.load(open(meta_path, encoding="utf-8"))
sig = base64.b64decode(meta["signature"], validate=True)
if len(sig) != 64:
    sys.exit("signature is not 64 raw bytes")
body = {k: v for k, v in meta.items() if k != "signature"}
def no_floats(v):
    if isinstance(v, float):
        sys.exit("float in meta is not signable")
    if isinstance(v, list):
        [no_floats(x) for x in v]
    elif isinstance(v, dict):
        [no_floats(x) for x in v.values()]
no_floats(body)
msg = b"abox-ota-meta-v1\n" + json.dumps(
    body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
).encode("utf-8")
raw = base64.b64decode(pub_b64, validate=True)
if len(raw) != 32:
    sys.exit("embedded pubkey is not 32 bytes")
der = bytes.fromhex("302a300506032b6570032100") + raw
pem = ("-----BEGIN PUBLIC KEY-----\n"
       + base64.encodebytes(der).decode().strip()
       + "\n-----END PUBLIC KEY-----\n")
for name, data in (("msg", msg), ("sig", sig), ("pub.pem", pem.encode())):
    with open(os.path.join(workdir, name), "wb") as f:
        f.write(data)
PY
            log "meta signature verified (key: $_label)"
            return 0
        fi
    done
    return 1
}

# attempt_install DIR -- create DIR, stage $PKG inside it, then
# rename onto DIR/abox-rs. Any failure removes the staged file
# and returns nonzero; the caller decides fallback vs die.
# Debian /usr/local/bin is 2775 root:staff: a staff member can
# rename-replace even a 0755 root-owned binary (directory write
# governs replacement). Refusing/chmod-ing the dir would break
# stock Debian / fight the distro convention, so warn loudly and
# verify the installed file mode/owner instead.
warn_writable_install_dir() {
    _mode=$(stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null || printf '')
    case "$_mode" in ''|*[!0-9]*) return 0 ;; esac
    if [ $((0$_mode & 022)) -ne 0 ]; then
        log "WARNING: $1 is mode $_mode (group/world-writable, e.g. Debian staff 2775): a group member can replace abox-rs despite 0755 root ownership; consider chmod 0755 $1 if the group is not trusted"
    fi
}
verify_installed() {
    _mode=$(stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null || printf '')
    [ "$_mode" = '755' ] || { log "installed $1 mode $_mode != 755; refusing"; return 1; }
    if [ "$(id -u 2>/dev/null || printf '1000')" = '0' ]; then
        _uid=$(stat -c %u "$1" 2>/dev/null || stat -f %u "$1" 2>/dev/null || printf '')
        [ "$_uid" = '0' ] || { log "installed $1 owner uid $_uid != root; refusing"; return 1; }
    fi
    warn_writable_install_dir "$(dirname "$1")"
}
attempt_install() {
    _dir="$1"
    mkdir -p "$_dir" 2>/dev/null || return 1
    # v230 C8: refuse a pre-planted dir owned by someone else
    # (symlink target included): staged rename into it would
    # hand the binary to that owner.
    _uid=$(id -u 2>/dev/null || printf '')
    _owner=$(stat -c %u "$_dir" 2>/dev/null || stat -f %u "$_dir" 2>/dev/null || printf '')
    if [ -n "$_uid" ] && [ -n "$_owner" ] && [ "$_owner" != "$_uid" ]; then
        log "install dir $_dir owned by uid $_owner, not $_uid; refusing"
        return 1
    fi
    # G7: unpredictable staged name, created O_EXCL by mktemp --
    # a pre-planted symlink at a guessed name is never followed.
    _staged=$(mktemp "$_dir/.abox-rs.tmp.XXXXXX" 2>/dev/null) || return 1
    # B-C11: verify the staged file (mode/owner/stat) BEFORE
    # rename, so a verify failure never replaces the installed
    # binary; post-rename verify is a re-check only.
    if cp "$PKG" "$_staged" 2>/dev/null \
        && chmod 755 "$_staged" 2>/dev/null \
        && verify_installed "$_staged" \
        && mv -f "$_staged" "$_dir/abox-rs" 2>/dev/null \
        && verify_installed "$_dir/abox-rs"; then
        return 0
    fi
    rm -f "$_staged" 2>/dev/null
    return 1
}

# v230 C8: the per-user install dir needs a real HOME. The old
# The old tmp fallback installed into the predictable,
# world-writable /tmp/.local/bin (pre-plantable symlink/dir).
# Fail closed: set HOME or ABOX_INSTALL_DIR explicitly.
home_install_dir() {
    case "${HOME:-}" in
        /*) printf '%s/.local/bin' "$HOME" ;;
        *) return 1 ;;
    esac
}

main() {
    ARCH=''
    case "$(uname -m 2>/dev/null)" in
        x86_64|amd64) ARCH='x86_64' ;;
        aarch64|arm64) ARCH='aarch64' ;;
        *) die "unsupported architecture: $(uname -m 2>/dev/null) (need x86_64 or aarch64)" ;;
    esac

    WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/abox-bootstrap.XXXXXX") \
        || die "cannot create temp dir"
    # EXIT cleans up; INT/TERM exit with the conventional
    # 128+signal status (which then runs the EXIT cleanup).
    # Single-quoted: WORKDIR is read at exit, never embedded in
    # a re-evaluated string (TMPDIR quote/$(...) injection).
    trap 'rm -rf "$WORKDIR"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    META_FILE="$WORKDIR/ota-meta-$ARCH.json"
    log "fetching $ABOX_OTA_BASE_URL/ota-meta-$ARCH.json"
    download "$ABOX_OTA_BASE_URL/ota-meta-$ARCH.json" "$META_FILE" 1048576 \
        || die "failed to download ota-meta-$ARCH.json"
    [ "$(file_size "$META_FILE")" -le 1048576 ] 2>/dev/null \
        || die "downloaded meta exceeds 1 MiB cap"
    [ -s "$META_FILE" ] || die "downloaded meta is empty"

    if have python3; then
        _parsed=$(parse_meta_python "$META_FILE") \
            || die "meta parse failed (see above)"
        # Consume key=value lines without eval.
        _old_ifs=$IFS
        IFS='
'
        for _line in $_parsed; do
            case "$_line" in
                protocol=*) META_PROTOCOL="${_line#protocol=}" ;;
                version=*) META_VERSION="${_line#version=}" ;;
                build=*) META_BUILD="${_line#build=}" ;;
                arch=*) META_ARCH="${_line#arch=}" ;;
                sha256=*) META_SHA256="${_line#sha256=}" ;;
                signature=*) META_SIGNATURE="${_line#signature=}" ;;
                build_epoch=*) META_BUILD_EPOCH="${_line#build_epoch=}" ;;
                seq=*) META_SEQ="${_line#seq=}" ;;
                expires=*) META_EXPIRES="${_line#expires=}" ;;
                size=*) META_SIZE="${_line#size=}" ;;
            esac
        done
        IFS=$_old_ifs
    else
        parse_meta_degraded "$META_FILE"
    fi

    [ "$META_PROTOCOL" = 'abox-ota-meta-v1' ] \
        || die "meta protocol mismatch: '$META_PROTOCOL'"
    [ "$META_ARCH" = "$ARCH" ] \
        || die "meta arch '$META_ARCH' != this machine '$ARCH'"
    case "$META_VERSION" in
        ''|*[!0-9.]*) die "meta version malformed: '$META_VERSION'" ;;
    esac
    case "$META_SHA256" in
        *[!0-9a-f]*|'') die "meta sha256 malformed" ;;
    esac
    [ "${#META_SHA256}" -eq 64 ] || die "meta sha256 malformed (length)"
    case "$META_SIZE" in
        ''|*[!0-9]*) die "meta size malformed: '$META_SIZE'" ;;
    esac
    # v230 C9: same 64MiB ceiling as the Rust OTA downloader;
    # a signed-but-absurd size must not fill the disk first.
    if [ "${#META_SIZE}" -gt 8 ] || [ "$META_SIZE" -gt 67108864 ] || [ "$META_SIZE" -lt 1 ]; then
        die "meta size $META_SIZE outside 1..67108864 (64MiB ceiling); refusing"
    fi
    _now=$(date +%s 2>/dev/null || printf '')
    case "$_now" in
        ''|*[!0-9]*) die "cannot read current time (date +%s failed); refusing meta" ;;
    esac
    case "$META_EXPIRES" in
        ''|*[!0-9]*) die "meta expires malformed: '$META_EXPIRES'" ;;
    esac
    if [ "$_now" -gt "$META_EXPIRES" ]; then
        die "meta expired (expires=$META_EXPIRES now=$_now); a fresh meta must be published"
    fi
    # G1 anti-rollback floor: a replayed older signed meta (still
    # inside its expiry window) must not downgrade this pinned
    # bootstrap. seq defaults to build_epoch at publish time.
    case "$META_BUILD_EPOCH" in
        ''|*[!0-9]*) die "meta build_epoch malformed: '$META_BUILD_EPOCH'" ;;
    esac
    case "$META_SEQ" in
        ''|*[!0-9]*) die "meta seq malformed: '$META_SEQ'" ;;
    esac
    if [ "$META_BUILD_EPOCH" -lt "$ABOX_BUILD_EPOCH" ] \
        || [ "$META_SEQ" -lt "$ABOX_BUILD_EPOCH" ]; then
        die "meta epoch=$META_BUILD_EPOCH seq=$META_SEQ is older than this bootstrap (epoch $ABOX_BUILD_EPOCH); refusing downgrade replay"
    fi
    log "meta: version=$META_VERSION build=$META_BUILD epoch=$META_BUILD_EPOCH seq=$META_SEQ size=$META_SIZE"

    verify_meta_signature "$META_FILE" "$WORKDIR"
    _verify_rc=$?
    if [ "$_verify_rc" -eq 1 ]; then
        die "meta Ed25519 signature verification FAILED; refusing"
    elif [ "$_verify_rc" -eq 2 ]; then
        # H-01 fail-closed: an unverifiable meta's sha256 only
        # proves the package matches the (untrusted) meta.
        if [ "${ABOX_ALLOW_UNVERIFIED_META:-}" = '1' ]; then
            log "WARNING: meta signature could NOT be verified (no python3, no usable openssl)."
            log "WARNING: ABOX_ALLOW_UNVERIFIED_META=1 set; proceeding on HTTPS + sha256 only (explicit compatibility opt-in)."
        else
            die "meta signature cannot be verified (need python3 or openssl >= 1.1.1 with Ed25519 -rawin support); refusing unverified meta. Compatibility opt-in: ABOX_ALLOW_UNVERIFIED_META=1"
        fi
    fi

    # Install target.
    if [ -n "${ABOX_INSTALL_DIR:-}" ]; then
        INSTALL_DIR="$ABOX_INSTALL_DIR"
    elif [ "$(id -u 2>/dev/null || printf '1000')" = '0' ]; then
        INSTALL_DIR='/usr/local/bin'
    else
        INSTALL_DIR=$(home_install_dir) \
            || die "HOME is unset or not absolute; set HOME or ABOX_INSTALL_DIR (refusing predictable /tmp install dir)"
    fi
    DEST="$INSTALL_DIR/abox-rs"
    # -d follows symlinks: a directory (or symlink to one) at DEST
    # would make mv drop the staged file inside it. Refuse.
    [ ! -d "$DEST" ] || die "$DEST is a directory; refusing to install over it"

    # Already-current fast path: installed binary matches meta sha.
    if [ -x "$DEST" ] && [ "$(sha256_of "$DEST")" = "$META_SHA256" ]; then
        verify_installed "$DEST" || die "existing $DEST failed mode/owner verification"
        log "abox-rs $META_VERSION already installed at $DEST"
        trap - EXIT INT TERM
        rm -rf "$WORKDIR"
        exec "$DEST" "$@"
    fi

    ASSET="abox-rs-$META_VERSION-$ARCH"
    PKG="$WORKDIR/$ASSET"
    log "downloading $ABOX_OTA_BASE_URL/$ASSET"
    download "$ABOX_OTA_BASE_URL/$ASSET" "$PKG" "$META_SIZE" \
        || die "failed to download $ASSET"
    _actual_size=$(file_size "$PKG")
    [ "$_actual_size" = "$META_SIZE" ] \
        || die "size mismatch: got $_actual_size, meta says $META_SIZE"
    _actual_sha=$(sha256_of "$PKG")
    [ -n "$_actual_sha" ] \
        || die "no sha256 tool found (need sha256sum, shasum or openssl)"
    [ "$_actual_sha" = "$META_SHA256" ] \
        || die "sha256 mismatch: got $_actual_sha, meta says $META_SHA256; refusing"
    log "sha256 verified: $_actual_sha"

    chmod 755 "$PKG" || die "chmod failed on downloaded binary"
    # Atomic-ish install via attempt_install (stage + rename).
    # Default (root) dir failing for any reason, mkdir included,
    # falls back to ~/.local/bin; an explicit ABOX_INSTALL_DIR
    # never falls back.
    if attempt_install "$INSTALL_DIR"; then
        log "installed $DEST (abox-rs $META_VERSION)"
    elif [ -z "${ABOX_INSTALL_DIR:-}" ] && _home_dir=$(home_install_dir) && [ "$INSTALL_DIR" != "$_home_dir" ]; then
        INSTALL_DIR="$_home_dir"
        DEST="$INSTALL_DIR/abox-rs"
        [ ! -d "$DEST" ] || die "$DEST is a directory; refusing to install over it"
        attempt_install "$INSTALL_DIR" \
            || die "install to $DEST failed"
        log "installed $DEST (abox-rs $META_VERSION; fallback dir)"
        log "note: add $INSTALL_DIR to PATH if abox-rs is not found later"
    else
        die "install to $DEST failed (permissions?)"
    fi

    trap - EXIT INT TERM
    rm -rf "$WORKDIR"
    exec "$DEST" "$@"
}

main "$@"
