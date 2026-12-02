#!/usr/bin/env bash
# CDN generator leg: XHTTP+CDN inbound generator + client sample.
# No domain is needed for any check here: the CDN hostname is a runtime
# parameter, and the fixtures use the reserved placeholder
# cdn.example.invalid (RFC 2606 .invalid — never resolvable).
#  (2) ALL 3-in-1 baseline (build_xray_config);
# Covers:
#  (1) jq asserts on the new xhttp-cdn inbound (tag/fields/ALPN/cert paths);
#  (2) ALL 3-in-1 baseline (build_xray_config);
#  (3) client config reverse-check (JSON + vless:// link parse back);
#  (4) cert rejection: expired / wrong hostname;
#  (5) cert/key mismatch;
#  (6) port conflict on 2083 refuses without silently switching ports;
#  (7) direct-TLS sustained transfer through a real Xray core (no
#      Cloudflare; the orange-cloud comparison is a separate later step).
# Fixture-first: on unmodified code the generator functions do not exist,
# so extraction fails and this fixture fails. That failure is the evidence.
set -u
source "$(dirname "$0")/fx-lib.sh"

UUID_FX=00000000-0000-4000-8000-000000000000
DOMAIN_FX=cdn.example.invalid
TMP="$(mktemp -d)"
XRAY_PID='' XRAYC_PID='' HTTP_PID='' LISTEN_PID='' XRAYD_PID='' XRAYW_PID=''
cleanup() {
    for p in $XRAY_PID $XRAYC_PID $HTTP_PID $LISTEN_PID $XRAYD_PID $XRAYW_PID; do
        [[ -n "$p" ]] && kill "$p" 2>/dev/null
    done
    sleep 1
    for p in $XRAY_PID $XRAYC_PID $HTTP_PID $LISTEN_PID $XRAYD_PID $XRAYW_PID; do
        if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then kill -9 "$p" 2>/dev/null || true; fi
    done
    rm -rf -- "$TMP"
}
trap cleanup EXIT

failures=0
note() { printf '%s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }
good() { printf 'PASS: %s\n' "$*"; }

for tool in openssl jq python3 curl ss; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SETUP: %s missing, fixture cannot run\n' "$tool" >&2; exit 2; }
done

# --- Xray core: prefer the local cache, else the release zip, else download.
XRAY_BIN="$TMP/xray"
if [[ -f "$HOME/.cache/bleg-cores/extract-xray/xray" ]]; then
    cp "$HOME/.cache/bleg-cores/extract-xray/xray" "$XRAY_BIN" && chmod +x "$XRAY_BIN"
    cp "$HOME/.cache/bleg-cores/extract-xray/geoip.dat" "$HOME/.cache/bleg-cores/extract-xray/geosite.dat" "$TMP/" 2>/dev/null || true
elif [[ -f "$HOME/.cache/bleg-cores/Xray-linux-64.zip" ]]; then
    ( cd "$TMP" && unzip -o -q "$HOME/.cache/bleg-cores/Xray-linux-64.zip" xray geoip.dat geosite.dat ) || { printf 'SETUP: cached zip extract failed\n' >&2; exit 2; }
    chmod +x "$XRAY_BIN"
else
    curl -fsSL --max-time 120 -o "$TMP/Xray-linux-64.zip" 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip' || { printf 'SETUP: Xray download failed\n' >&2; exit 2; }
    ( cd "$TMP" && unzip -o -q Xray-linux-64.zip xray geoip.dat geosite.dat ) || { printf 'SETUP: downloaded zip extract failed\n' >&2; exit 2; }
    chmod +x "$XRAY_BIN"
fi
"$XRAY_BIN" version >/dev/null 2>&1 || { printf 'SETUP: xray binary does not run\n' >&2; exit 2; }
export XRAY_LOCATION_ASSET="$TMP"

# --- Test certificates (all for the reserved placeholder domain).
# The "valid" certs must be genuine end-entity certificates: CA-signed
# (issuer != subject), basicConstraints CA:FALSE, SAN DNS, EKU serverAuth,
# currently valid. R4-06/R4-12 reject CA:TRUE and self-signed certificates,
# so the old `openssl req -x509` self-signed CA:TRUE certs are no longer
# valid fixtures for the positive path.
fx_mk_ca() { # shared test CA for fx_mk_cert
    local ca="$TMP/fx-ca"
    [[ -s "$ca/ca-cert.pem" && -s "$ca/ca-key.pem" ]] && return 0
    rm -rf -- "$ca"; mkdir -p "$ca"
    openssl req -x509 -newkey rsa:2048 -keyout "$ca/ca-key.pem" -out "$ca/ca-cert.pem" \
        -days 3650 -nodes -subj "/CN=Test FX CA" \
        -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1
}
fx_mk_cert() { # <cn> <cert-out> <key-out> [days]
    fx_mk_ca || return 1
    # GPT review: `x509 -req -copy_extensions copy` is an OpenSSL 3.x
    # option, unavailable on OpenSSL 1.1.1 (Debian 10 in the 14-system
    # matrix). Use -extfile, which 1.1.1 and 3.x both support, and keep
    # the CSR extension-free so nothing depends on req -addext either.
    local cn="$1" cert="$2" key="$3" days="${4:-2}" ca="$TMP/fx-ca" csr ext
    csr=$(mktemp "$TMP/fx-csr.XXXXXX") || return 1
    ext=$(mktemp "$TMP/fx-ext.XXXXXX") || { rm -f "$csr"; return 1; }
    printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$cn" > "$ext" || { rm -f "$csr" "$ext"; return 1; }
    openssl req -newkey rsa:2048 -keyout "$key" -out "$csr" -nodes -subj "/CN=$cn" >/dev/null 2>&1 || { rm -f "$csr" "$ext"; return 1; }
    openssl x509 -req -in "$csr" -CA "$ca/ca-cert.pem" -CAkey "$ca/ca-key.pem" \
        -CAcreateserial -out "$cert" -days "$days" -extfile "$ext" >/dev/null 2>&1 || { rm -f "$csr" "$ext"; return 1; }
    rm -f "$csr" "$ext"
    [[ -s "$cert" && -s "$key" ]]
}
fx_mk_expired_cert() { # <cn> <cert-out> <key-out> (via minimal openssl ca)
    local cn="$1" cert="$2" key="$3" ca="$TMP/exp-ca"
    rm -rf -- "$ca"; mkdir -p "$ca/newcerts"
    openssl req -x509 -newkey rsa:2048 -keyout "$ca/ca-key.pem" -out "$ca/ca-cert.pem" \
        -days 3650 -nodes -subj "/CN=Test CA" >/dev/null 2>&1 || return 1
    touch "$ca/index.txt"; printf '1000\n' > "$ca/serial"
    cat > "$ca/ca.conf" <<'EOF_CA'
[ca]
default_ca = myca
[myca]
dir = .
database = $dir/index.txt
new_certs_dir = $dir/newcerts
serial = $dir/serial
private_key = $dir/ca-key.pem
certificate = $dir/ca-cert.pem
default_md = sha256
policy = pol
copy_extensions = copy
[pol]
commonName = supplied
[req]
distinguished_name = dn
[dn]
EOF_CA
    ( cd "$ca" && openssl req -newkey rsa:2048 -keyout "$key" -out req.csr -nodes -subj "/CN=$cn" >/dev/null 2>&1 ) || return 1
    ( cd "$ca" && openssl ca -config ca.conf -in req.csr -out "$cert" \
        -startdate 20200101000000Z -enddate 20210101000000Z -batch >/dev/null 2>&1 ) || return 1
    [[ -s "$cert" && -s "$key" ]]
}
fx_mk_cert "$DOMAIN_FX" "$TMP/ok-cert.pem" "$TMP/ok-key.pem" 2 || { printf 'SETUP: valid cert gen failed\n' >&2; exit 2; }
fx_mk_cert "other.example.invalid" "$TMP/wrong-cert.pem" "$TMP/wrong-key.pem" 2 || { printf 'SETUP: wrong-host cert gen failed\n' >&2; exit 2; }
fx_mk_cert "$DOMAIN_FX" "$TMP/mismatch-cert.pem" "$TMP/mismatch-cert-key.pem" 2 || { printf 'SETUP: mismatch cert gen failed\n' >&2; exit 2; }
fx_mk_cert "$DOMAIN_FX" "$TMP/mismatch-other-cert.pem" "$TMP/mismatch-key.pem" 2 || { printf 'SETUP: mismatch key gen failed\n' >&2; exit 2; }
fx_mk_expired_cert "$DOMAIN_FX" "$TMP/exp-cert.pem" "$TMP/exp-key.pem" || { printf 'SETUP: expired cert gen failed\n' >&2; exit 2; }
openssl x509 -in "$TMP/exp-cert.pem" -noout -checkend 0 >/dev/null 2>&1 && { printf 'SETUP: expired cert is not expired\n' >&2; exit 2; }

# --- Extract the REAL functions from the built install.sh.
fx_extract_func "$INSTALL_SH" _cdn_fwd_exit "$TMP/cdnfwd.sh" || exit 1
fx_extract_func "$INSTALL_SH" _cdn_install_fwd_exit "$TMP/cdninstallfwd.sh" || exit 1
fx_extract_func "$INSTALL_SH" abox_render_xhttp_cdn_inbound "$TMP/gen.sh" || exit 1
fx_extract_func "$INSTALL_SH" abox_render_xhttp_cdn_client "$TMP/client.sh" || exit 1
# H-3 (audit-fix-20261201 follow-up leg H): abox_render_xhttp_cdn_client
# now calls uri_host (src/12-wallos.sh:8504, install.sh:83226); extracted
# verbatim like the other renderers, never a hand copy.
fx_extract_func "$INSTALL_SH" uri_host "$TMP/urihost.sh" || exit 1
fx_extract_func "$INSTALL_SH" abox_cdn_leaf_pin "$TMP/leafpin.sh" || exit 1
fx_extract_func "$INSTALL_SH" abox_validate_xhttp_cdn_cert "$TMP/cert.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_cdn_cert_covers_host "$TMP/covershost.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_cdn_host_covered "$TMP/hostcovered.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_ip_address "$TMP/valid_ip.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_ipv4_cidr "$TMP/valid_ipv4.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_ipv6_cidr "$TMP/valid_ipv6.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_domain "$TMP/valid_domain.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_decimal_upto "$TMP/valid_decimal_upto.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_port "$TMP/valid_port.sh" || exit 1
fx_extract_func "$INSTALL_SH" is_reserved_port "$TMP/is_reserved.sh" || exit 1
fx_extract_func "$INSTALL_SH" port_is_free "$TMP/port_is_free.sh" || exit 1
fx_extract_func "$INSTALL_SH" build_xray_config "$TMP/build_xray.sh" || exit 1
fx_extract_func "$INSTALL_SH" json_sockopt_xray "$TMP/sockopt.sh" || exit 1
fx_extract_i18n "$TMP/i18n.sh" || exit 1
fx_extract_colors "$TMP/colors.sh" || exit 1
{
    fx_msg_stub
    cat "$TMP/colors.sh" "$TMP/i18n.sh"
    # R4-22 forwarder helpers + stack globals (top-level assignments
    # in src/03, not extracted by fx_extract_func): the renderers'
    # RETURN/EXIT traps call them. Without these, the RETURN trap
    # clears this fixture's EXIT cleanup trap and never reinstalls
    # the forwarder, so Xray leaks and the next run finds 2083 busy.
    printf '%s\n' '_CDN_EXIT_STACK=()' '_CDN_EXIT_STACK_N=0'
    cat "$TMP/cdnfwd.sh" "$TMP/cdninstallfwd.sh"
    cat "$TMP/valid_domain.sh" "$TMP/valid_decimal_upto.sh" "$TMP/valid_port.sh" "$TMP/is_reserved.sh" "$TMP/port_is_free.sh"
    cat "$TMP/valid_ip.sh" "$TMP/valid_ipv4.sh" "$TMP/valid_ipv6.sh"
    cat "$TMP/sockopt.sh" "$TMP/hostcovered.sh" "$TMP/covershost.sh" "$TMP/cert.sh" "$TMP/leafpin.sh" "$TMP/gen.sh" "$TMP/client.sh" "$TMP/urihost.sh"
    # wildcard_listen_address is stubbed: this fixture asserts inbound
    # security/mode/path/SNI fields, not the listen address. Its real
    # implementation has duplicate definitions across modules, so
    # extracting "the" one is ambiguous; the listen value is covered
    # separately by the generator's own ABOX_CDN_LISTEN default test.
    printf '%s\n' 'wildcard_listen_address() { printf "0.0.0.0\n"; }'
    cat "$TMP/build_xray.sh"
} > "$TMP/harness.sh"
# shellcheck disable=SC1091
source "$TMP/harness.sh"

export UUID="$UUID_FX"
export ROUTING_STATE_FILE="$TMP/no-routing-state.json"

# --- (1) Render a valid CDN inbound; jq-assert every field.
export ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2 ABOX_CDN_LISTEN=0.0.0.0
unset ABOX_CDN_SKIP_PORT_CHECK
if ! abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/ok-cert.pem" "$TMP/ok-key.pem" "$TMP/cdn-inbound.json"; then
    bad '(1) valid render refused'
else
    jq -e '.tag == "xhttp-cdn"' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) tag must be xhttp-cdn'
    jq -e '.protocol == "vless"' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) protocol must be vless'
    jq -e '.port == 2083' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) port must be 2083'
    jq -e '.listen == "0.0.0.0"' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) listen default must be 0.0.0.0'
    jq -e --arg u "$UUID_FX" '.settings.clients[0].id == $u' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) client id must be the UUID'
    jq -e '.settings.decryption == "none"' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) decryption must be none'
    jq -e '.streamSettings.network == "xhttp"' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) network must be xhttp'
    jq -e '.streamSettings.security == "tls"' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) security must be tls, not reality'
    jq -e '.streamSettings.xhttpSettings.mode == "packet-up"' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) xhttp mode must be packet-up'
    jq -e '.streamSettings.xhttpSettings.path == "/xhttp-cdn"' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) xhttp path must be /xhttp-cdn'
    jq -e '.streamSettings.tlsSettings.alpn == ["h2"]' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) ALPN must be [h2]'
    # R4-20: the inbound must embed the validated bytes inline, not
    # publish the mutable cert/key paths (a later swap of the files
    # must not change the served bytes). The embedded content must
    # equal the validated input files byte for byte.
    # Byte-exact (jq -j adds no newline, so cmp proves the snapshot
    # bytes are identical; a $(cat) expectation would strip trailing
    # newlines and hide a difference).
    jq -j '.streamSettings.tlsSettings.certificates[0].certificate[0]' "$TMP/cdn-inbound.json" | cmp -s - "$TMP/ok-cert.pem" || bad '(1) certificate must embed the validated cert bytes'
    jq -j '.streamSettings.tlsSettings.certificates[0].key[0]' "$TMP/cdn-inbound.json" | cmp -s - "$TMP/ok-key.pem" || bad '(1) key must embed the validated key bytes'
    jq -e '.streamSettings.tlsSettings.certificates[0] | (has("certificateFile") | not) and (has("keyFile") | not)' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) inbound must not publish mutable cert/key paths'
    jq -e '.sniffing.enabled == true' "$TMP/cdn-inbound.json" >/dev/null 2>&1 || bad '(1) sniffing must be enabled'
    [[ "$(stat -c %a "$TMP/cdn-inbound.json" 2>/dev/null)" == '600' ]] || bad '(1) inbound file must be 0600'
fi
# Defaults: unset port/path must fall back to 2083 / /xhttp-cdn.
unset ABOX_CDN_PORT ABOX_CDN_PATH
if ! abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/ok-cert.pem" "$TMP/ok-key.pem" "$TMP/cdn-default.json"; then
    bad '(1) default render refused'
else
    jq -e '.port == 2083 and .streamSettings.xhttpSettings.path == "/xhttp-cdn"' "$TMP/cdn-default.json" >/dev/null 2>&1 || bad '(1) defaults must be port 2083 and path /xhttp-cdn'
fi
# Custom port/path are honored (proves the parameters, not constants).
export ABOX_CDN_PORT=2084 ABOX_CDN_PATH=/xhttp-test
if ! abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/ok-cert.pem" "$TMP/ok-key.pem" "$TMP/cdn-custom.json"; then
    bad '(1) custom render refused'
else
    jq -e '.port == 2084 and .streamSettings.xhttpSettings.path == "/xhttp-test"' "$TMP/cdn-custom.json" >/dev/null 2>&1 || bad '(1) custom port/path must be honored'
fi
export ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn
# Listen override is honored.
export ABOX_CDN_LISTEN=127.0.0.1
if ! abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/ok-cert.pem" "$TMP/ok-key.pem" "$TMP/cdn-loopback.json"; then
    bad '(1) loopback render refused'
else
    jq -e '.listen == "127.0.0.1"' "$TMP/cdn-loopback.json" >/dev/null 2>&1 || bad '(1) ABOX_CDN_LISTEN must be honored'
fi
export ABOX_CDN_LISTEN=0.0.0.0

# --- (2) ALL 3-in-1 baseline: Vision retains Reality; neither xhttp
# nor xhttp-cdn is present (menu 5 is a 3-in-1; plain XHTTP lives only
# under menu 18, covered by the independent XHTTP-mode case below).
# The ENC opt-in variables are unset in the generating subshell so a
# caller-side opt-in cannot pollute the baseline counts.
(
    unset VLESS_ENC_DECRYPTION VLESS_ENC_PORT VLESS_ENC_XHTTP_PORT
    UUID="$UUID_FX" VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com \
    VLESS_PORT=8443 XHTTP_PORT=9443 SS_PORT=2053 HY2_BASE_PORT=443 HY2_UP=100 HY2_DOWN=1000 \
    HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ \
    PK=privatekey PBK=publickey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true \
    ABOX_AUTO_SNI_SELECTED='' ROUTING_STATE_FILE="$TMP/no-routing-state.json" \
    build_xray_config ALL "$TMP/legacy-all.json"
) || bad '(2) build_xray_config ALL failed'
if [[ -f "$TMP/legacy-all.json" ]]; then
    jq -e '([.inbounds[] | select(.protocol == "vless")] | length) == 1' "$TMP/legacy-all.json" >/dev/null 2>&1 || bad '(2) ALL config must have exactly 1 vless inbound'
    jq -e '([.inbounds[] | select(.tag == "xhttp")] | length) == 0' "$TMP/legacy-all.json" >/dev/null 2>&1 || bad '(2) ALL config must not contain an xhttp inbound'
    jq -e '([.inbounds[] | select(.tag == "vision" and .protocol == "vless" and .streamSettings.security == "reality")] | length) == 1' "$TMP/legacy-all.json" >/dev/null 2>&1 || bad '(2) ALL config must have exactly 1 vision inbound retaining Reality'
    jq -e '([.inbounds[] | select(.tag == "xhttp-cdn")] | length) == 0' "$TMP/legacy-all.json" >/dev/null 2>&1 || bad '(2) ALL config must not contain an xhttp-cdn inbound'
fi

# --- (2b) Legacy XHTTP positive coverage, independent XHTTP mode:
# exactly one plain xhttp inbound, with Reality, XHTTP network,
# mode auto and path /xhttp on that same inbound.
(
    unset VLESS_ENC_DECRYPTION VLESS_ENC_PORT VLESS_ENC_XHTTP_PORT
    UUID="$UUID_FX" VLESS_SNI=www.example.com VISION_SNI=www.microsoft.com XHTTP_SNI=www.microsoft.com \
    VLESS_PORT=8443 XHTTP_PORT=9443 SS_PORT=2053 HY2_BASE_PORT=443 HY2_UP=100 HY2_DOWN=1000 \
    HY2_PASS=testpass HY2_OBFS=testobfs HY2_MASQ_URL=https://www.example.com/ \
    PK=privatekey PBK=publickey SHORT_ID=abcd1234 SS_PASS=testsspass ENABLE_KEEPALIVE=true \
    ABOX_AUTO_SNI_SELECTED='' ROUTING_STATE_FILE="$TMP/no-routing-state.json" \
    build_xray_config XHTTP "$TMP/legacy-xhttp.json"
) || bad '(2b) build_xray_config XHTTP failed'
if [[ -f "$TMP/legacy-xhttp.json" ]]; then
    jq -e '([.inbounds[] | select(.tag == "xhttp")] | length) == 1' "$TMP/legacy-xhttp.json" >/dev/null 2>&1 || bad '(2b) XHTTP config must have exactly 1 plain xhttp inbound'
    jq -e '.inbounds[] | select(.tag == "xhttp" and .streamSettings.security == "reality" and .streamSettings.network == "xhttp" and .streamSettings.xhttpSettings.mode == "auto" and .streamSettings.xhttpSettings.path == "/xhttp")' "$TMP/legacy-xhttp.json" >/dev/null 2>&1 || bad '(2b) legacy xhttp inbound must stay reality/xhttp/auto//xhttp on the same inbound'
fi

# --- (3) Client config reverse-check: JSON + vless:// link parse back.
export ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2
LINK_FX=$(abox_render_xhttp_cdn_client "$DOMAIN_FX" "$TMP/cdn-client.json") || bad '(3) client render refused'
if [[ -f "$TMP/cdn-client.json" ]]; then
    jq -e '.outbounds[0].protocol == "vless"' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client outbound must be vless'
    jq -e --arg d "$DOMAIN_FX" '.outbounds[0].settings.vnext[0].address == $d' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client address must be the domain'
    jq -e '.outbounds[0].settings.vnext[0].port == 2083' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client port must be 2083'
    jq -e --arg u "$UUID_FX" '.outbounds[0].settings.vnext[0].users[0].id == $u' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client user id must be the UUID'
    jq -e '.outbounds[0].settings.vnext[0].users[0].encryption == "none"' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client encryption must be none'
    jq -e '.outbounds[0].streamSettings.network == "xhttp"' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client network must be xhttp'
    jq -e '.outbounds[0].streamSettings.security == "tls"' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client security must be tls'
    jq -e --arg d "$DOMAIN_FX" '.outbounds[0].streamSettings.tlsSettings.serverName == $d' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client SNI must be the domain'
    jq -e '.outbounds[0].streamSettings.tlsSettings.alpn == ["h2"]' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client ALPN must be [h2]'
    jq -e '.outbounds[0].streamSettings.xhttpSettings.mode == "packet-up"' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client xhttp mode must be packet-up'
    jq -e '.outbounds[0].streamSettings.xhttpSettings.path == "/xhttp-cdn"' "$TMP/cdn-client.json" >/dev/null 2>&1 || bad '(3) client xhttp path must be /xhttp-cdn'
fi
if [[ -n "${LINK_FX:-}" ]]; then
    LINK_OK=$(LINK_FX="$LINK_FX" UUID_FX="$UUID_FX" DOMAIN_FX="$DOMAIN_FX" python3 - <<'EOF_PY'
import os, sys
from urllib.parse import urlparse, parse_qs
u = urlparse(os.environ["LINK_FX"])
q = parse_qs(u.query)
checks = [
    u.scheme == "vless",
    u.username == os.environ["UUID_FX"],
    u.hostname == os.environ["DOMAIN_FX"],
    u.port == 2083,
    q.get("encryption") == ["none"],
    q.get("security") == ["tls"],
    q.get("sni") == [os.environ["DOMAIN_FX"]],
    q.get("fp") == ["chrome"],
    q.get("alpn") == ["h2"],
    q.get("type") == ["xhttp"],
    q.get("host") == [os.environ["DOMAIN_FX"]],
    q.get("path") == ["/xhttp-cdn"],
    q.get("mode") == ["packet-up"],
    u.fragment == "XHTTP-CDN",
]
print("OK" if all(checks) else "BAD:" + ",".join(str(i) for i, c in enumerate(checks) if not c))
EOF_PY
)
    [[ "$LINK_OK" == 'OK' ]] || bad "(3) vless:// link does not parse back ($LINK_OK)"
else
    bad '(3) client render printed no link'
fi

# --- (4) Cert rejection: expired / wrong hostname. (5) Cert/key mismatch.
rm -f "$TMP/refused.json"
if abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/exp-cert.pem" "$TMP/exp-key.pem" "$TMP/refused.json" 2>"$TMP/refused.err"; then
    bad '(4) expired cert must be refused'
else
    [[ ! -e "$TMP/refused.json" ]] || bad '(4) expired cert must not produce an inbound file'
    grep -qi 'expir' "$TMP/refused.err" || bad '(4) expired-cert error must say expired'
fi
rm -f "$TMP/refused.json"
if abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/wrong-cert.pem" "$TMP/wrong-key.pem" "$TMP/refused.json" 2>"$TMP/refused.err"; then
    bad '(4) wrong-hostname cert must be refused'
else
    [[ ! -e "$TMP/refused.json" ]] || bad '(4) wrong-hostname cert must not produce an inbound file'
    grep -qi 'host\|name\|SAN' "$TMP/refused.err" || bad '(4) wrong-hostname error must name the mismatch'
fi
rm -f "$TMP/refused.json"
if abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/mismatch-cert.pem" "$TMP/mismatch-key.pem" "$TMP/refused.json" 2>"$TMP/refused.err"; then
    bad '(5) cert/key mismatch must be refused'
else
    [[ ! -e "$TMP/refused.json" ]] || bad '(5) cert/key mismatch must not produce an inbound file'
    grep -qi 'match\|mismatch\|key' "$TMP/refused.err" || bad '(5) key-mismatch error must say so'
fi
# Missing files are refused too (no silent fallback to a default cert).
rm -f "$TMP/refused.json"
if abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/no-such-cert.pem" "$TMP/no-such-key.pem" "$TMP/refused.json" 2>/dev/null; then
    bad '(4) missing cert/key must be refused'
else
    [[ ! -e "$TMP/refused.json" ]] || bad '(4) missing cert/key must not produce an inbound file'
fi

# --- (6) Port conflict on 2083 refuses without silently switching ports.
python3 -c 'import socket, time; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 2083)); s.listen(1); time.sleep(60)' &
LISTEN_PID=$!
sleep 1
rm -f "$TMP/refused.json"
if abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/ok-cert.pem" "$TMP/ok-key.pem" "$TMP/refused.json" 2>"$TMP/refused.err"; then
    bad '(6) busy port 2083 must be refused'
else
    [[ ! -e "$TMP/refused.json" ]] || bad '(6) busy port must not produce an inbound file'
    grep -qi '2083' "$TMP/refused.err" || bad '(6) port-conflict error must name port 2083'
fi
kill "$LISTEN_PID" 2>/dev/null; LISTEN_PID=''; sleep 1

# --- (7) Direct-TLS sustained transfer through a real Xray core.
# No Cloudflare here: the orange-cloud comparison is a separate later step.
# curl runs with the proxy env cleared: this sandbox's no_proxy lists
# 127.0.0.1, which would make curl bypass --socks5-hostname and download
# straight from the origin (false pass). A negative control (no proxy up
# yet) must fail first, so the rounds are proven to go through Xray.
export ABOX_CDN_LISTEN=127.0.0.1 ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2
if ! abox_render_xhttp_cdn_inbound "$DOMAIN_FX" "$TMP/ok-cert.pem" "$TMP/ok-key.pem" "$TMP/srv-inbound.json"; then
    bad '(7) loopback inbound render refused'
else
    # Xray's freedom outbound blocks private-range egress by default
    # (finalRules); the loopback origin needs an explicit allow. Test-only:
    # the production config built by build_xray_config is untouched.
    jq -n --slurpfile inb "$TMP/srv-inbound.json" \
        '{log:{loglevel:"warning"}, inbounds:$inb, outbounds:[{protocol:"freedom", tag:"direct", settings:{finalRules:[{action:"allow"}]}}]}' \
        > "$TMP/xray-server.json" || bad '(7) server config assembly failed'
fi
PIN_FX=$(openssl x509 -in "$TMP/ok-cert.pem" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f')
if ! abox_render_xhttp_cdn_client "$DOMAIN_FX" "$TMP/cdn-client-raw.json" >/dev/null; then
    bad '(7) client render refused'
else
    # Direct control: the client connects to 127.0.0.1 while SNI stays the
    # placeholder domain; the pinned cert SHA256 keeps TLS verification real
    # (no allowInsecure anywhere in this test). Xray 26.x renamed the pin
    # field to pinnedPeerCertSha256 (comma-separated string); the old
    # pinnedPeerCertificateChainSha256 name is silently ignored, so using
    # it would leave the self-signed cert unverified-by-pin.
    jq --arg pin "$PIN_FX" \
        '.outbounds[0].settings.vnext[0].address = "127.0.0.1"
         | .outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 = $pin
         | .inbounds = [{listen:"127.0.0.1", port:10808, protocol:"socks", settings:{auth:"noauth", udp:true}, tag:"socks-in"}]
         | .log = {loglevel:"warning"}' \
        "$TMP/cdn-client-raw.json" > "$TMP/xray-client.json" || bad '(7) client config assembly failed'
fi
mkdir -p "$TMP/www"
head -c 26214400 /dev/urandom > "$TMP/www/payload.bin" || bad '(7) payload generation failed'
PAY_SHA=$(sha256sum "$TMP/www/payload.bin" | awk '{print $1}')
# The origin is started directly (no subshell) so $! is the python PID and
# the EXIT trap can kill it; a subshell wrapper would orphan it.
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$TMP/www" >"$TMP/http.log" 2>&1 &
HTTP_PID=$!
wait_port() { # <port> <tries>
    local i
    for i in $(seq 1 "${2:-20}"); do
        ( exec 3<>"/dev/tcp/127.0.0.1/$1" ) 2>/dev/null && return 0
        sleep 0.5
    done
    return 1
}
if ! wait_port 18080 20; then bad '(7) http origin did not listen on 18080'; fi
# Negative control: with no SOCKS proxy listening on 10808, the download
# MUST fail. If it succeeds, curl is bypassing the proxy (this sandbox's
# no_proxy lists 127.0.0.1, so the proxy env must be cleared for the test
# to be real — a bypass would make the rounds below a false pass).
if env -u no_proxy -u NO_PROXY -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
    timeout 10 curl -fsS --socks5-hostname 127.0.0.1:10808 -o "$TMP/neg.bin" 'http://127.0.0.1:18080/payload.bin' 2>/dev/null; then
    bad '(7) negative control: download succeeded with no SOCKS proxy — proxy bypass suspected'
fi
"$XRAY_BIN" run -config "$TMP/xray-server.json" >"$TMP/xray-server.log" 2>&1 &
XRAY_PID=$!
"$XRAY_BIN" run -config "$TMP/xray-client.json" >"$TMP/xray-client.log" 2>&1 &
XRAYC_PID=$!
if ! wait_port 2083 20; then bad '(7) xray server did not listen on 2083'; fi
if ! wait_port 10808 20; then bad '(7) xray client did not listen on 10808'; fi
rounds_ok=0
total_bytes=0
for r in 1 2 3 4 5; do
    if env -u no_proxy -u NO_PROXY -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
        timeout 120 curl -fsS --socks5-hostname 127.0.0.1:10808 -o "$TMP/dl-$r.bin" 'http://127.0.0.1:18080/payload.bin' 2>"$TMP/curl-$r.err"; then
        if [[ "$(sha256sum "$TMP/dl-$r.bin" | awk '{print $1}')" == "$PAY_SHA" ]]; then
            rounds_ok=$((rounds_ok + 1))
            # Delete each verified round at once: /tmp is a small tmpfs and
            # keeping all five 25 MiB downloads fills it (round 4 once
            # failed with curl rc=23 when /tmp hit 100%).
            total_bytes=$((total_bytes + $(stat -c %s "$TMP/dl-$r.bin")))
            rm -f "$TMP/dl-$r.bin"
        else
            bad "(7) round $r payload sha256 mismatch"
        fi
    else
        bad "(7) round $r transfer failed: $(head -c 200 "$TMP/curl-$r.err" 2>/dev/null)"
    fi
done
[[ "$rounds_ok" == '5' ]] || bad "(7) only $rounds_ok/5 sustained rounds passed"
if ! kill -0 "$XRAY_PID" 2>/dev/null; then bad '(7) xray server died during transfer'; fi
if ! kill -0 "$XRAYC_PID" 2>/dev/null; then bad '(7) xray client died during transfer'; fi
[[ "$total_bytes" == '131072000' ]] || bad "(7) total transferred bytes $total_bytes != 131072000"
note "sustained transfer: $rounds_ok/5 rounds x 25 MiB through VLESS+XHTTP+TLS, $total_bytes bytes, sha256 verified"

# --- (8) direct-origin-test profile (GPT 2026-11-29, problem 2, route A).
# The standard cdn profile never carries a source pin; the direct profile
# pins the leaf cert from a trusted LOCAL file (never trust-on-first-use
# from an unverified handshake). A correct pin must pass a real Xray
# loopback handshake; one flipped hex digit must be refused at runtime.
# Independent DER pin (not from the renderer): first cert of the PEM,
# DER-encoded, SHA-256 — never a hash of the PEM text / SPKI / chain.
PIN_EXPECT=$(openssl x509 -in "$TMP/ok-cert.pem" -outform DER 2>/dev/null | sha256sum | awk '{print $1}')
[[ "$PIN_EXPECT" =~ ^[0-9a-f]{64}$ ]] || bad '(8) independent DER pin computation failed'
# (8a) Direct render: dials the origin, SNI/Host stay the domain, pin set.
LINK_DIRECT=$(ABOX_CDN_SOCKS_PORT=10809 abox_render_xhttp_cdn_client "$DOMAIN_FX" "$TMP/direct-client.json" direct-origin-test 127.0.0.1 "$TMP/ok-cert.pem") || bad '(8a) direct-origin-test render refused'
if [[ -f "$TMP/direct-client.json" ]]; then
    jq -e '.outbounds[0].tag == "direct-origin-test"' "$TMP/direct-client.json" >/dev/null 2>&1 || bad '(8a) direct client tag must be direct-origin-test'
    jq -e '.outbounds[0].settings.vnext[0].address == "127.0.0.1"' "$TMP/direct-client.json" >/dev/null 2>&1 || bad '(8a) direct client must dial the origin target'
    jq -e '.outbounds[0].settings.vnext[0].port == 2083' "$TMP/direct-client.json" >/dev/null 2>&1 || bad '(8a) direct client port must be 2083'
    jq -e --arg d "$DOMAIN_FX" '.outbounds[0].streamSettings.tlsSettings.serverName == $d' "$TMP/direct-client.json" >/dev/null 2>&1 || bad '(8a) direct client SNI must stay the domain'
    jq -e --arg p "$PIN_EXPECT" '.outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 == $p' "$TMP/direct-client.json" >/dev/null 2>&1 || bad '(8a) direct client pin must equal the independent DER SHA-256'
    jq -e '.outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 | test("^[0-9a-f]{64}$")' "$TMP/direct-client.json" >/dev/null 2>&1 || bad '(8a) pin must be a 64-char lowercase hex string'
    jq -e '.outbounds[0].streamSettings.tlsSettings | has("pinnedPeerCertSha256") and (has("allowInsecure") | not) and (has("pinnedPeerCertificateChainSha256") | not)' "$TMP/direct-client.json" >/dev/null 2>&1 || bad '(8a) direct client must not carry allowInsecure or the old pin field'
    jq -e '.outbounds[0].streamSettings.tlsSettings.alpn == ["h2"]' "$TMP/direct-client.json" >/dev/null 2>&1 || bad '(8a) direct client ALPN must stay [h2]'
    [[ "$LINK_DIRECT" == *'@127.0.0.1:2083'* ]] || bad '(8a) direct link must dial the origin target'
    [[ "$LINK_DIRECT" == *'sni=cdn.example.invalid'* ]] || bad '(8a) direct link SNI must stay the domain'
    [[ "$LINK_DIRECT" == *'#XHTTP-CDN-DIRECT-ORIGIN-TEST' ]] || bad '(8a) direct link fragment must name the direct profile'
    [[ "$(stat -c %a "$TMP/direct-client.json" 2>/dev/null)" == '600' ]] || bad '(8a) direct client file must be 0600'
fi
# Env-var sources work too (origin + cert), but only for the direct profile.
if ! ABOX_CDN_SOCKS_PORT=10809 ABOX_CDN_ORIGIN=127.0.0.1 ABOX_CDN_PIN_CERT="$TMP/ok-cert.pem" \
    abox_render_xhttp_cdn_client "$DOMAIN_FX" "$TMP/direct-env.json" direct-origin-test >/dev/null; then
    bad '(8a) direct render via ABOX_CDN_ORIGIN/ABOX_CDN_PIN_CERT refused'
else
    jq -e --arg p "$PIN_EXPECT" '.outbounds[0].settings.vnext[0].address == "127.0.0.1" and .outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 == $p' "$TMP/direct-env.json" >/dev/null 2>&1 || bad '(8a) env-sourced direct render must dial origin with the right pin'
fi
# (8b) Parameter conflicts: cdn + any pin request is refused, no mixed output.
rm -f "$TMP/conflict.json"
if ABOX_CDN_PIN_CERT="$TMP/ok-cert.pem" abox_render_xhttp_cdn_client "$DOMAIN_FX" "$TMP/conflict.json" cdn 2>/dev/null; then
    bad '(8b) cdn profile + ABOX_CDN_PIN_CERT must conflict'
else
    [[ ! -e "$TMP/conflict.json" ]] || bad '(8b) cdn+pin conflict must not produce a client file'
fi
rm -f "$TMP/conflict.json"
if abox_render_xhttp_cdn_client "$DOMAIN_FX" "$TMP/conflict.json" cdn 127.0.0.1 "$TMP/ok-cert.pem" 2>/dev/null; then
    bad '(8b) cdn profile + explicit pin cert must conflict'
else
    [[ ! -e "$TMP/conflict.json" ]] || bad '(8b) cdn+pin conflict must not produce a client file'
fi
rm -f "$TMP/conflict.json"
if abox_render_xhttp_cdn_client "$DOMAIN_FX" "$TMP/conflict.json" bogus-profile 2>/dev/null; then
    bad '(8b) unknown profile must be refused'
else
    [[ ! -e "$TMP/conflict.json" ]] || bad '(8b) unknown profile must not produce a client file'
fi
# (8c) Direct fail-closed: missing file / bad PEM / wrong host / expired /
# missing origin / URL path / inline PEM text — all refuse, no file.
printf 'not a pem at all\n' > "$TMP/garbage.pem"
direct_must_fail() { # <label> <args...>
    local label="$1"; shift
    rm -f "$TMP/direct-refused.json"
    if abox_render_xhttp_cdn_client "$DOMAIN_FX" "$TMP/direct-refused.json" "$@" 2>/dev/null; then
        bad "(8c) $label must be refused"
    else
        [[ ! -e "$TMP/direct-refused.json" ]] || bad "(8c) $label must not produce a client file"
    fi
}
direct_must_fail 'direct missing cert file' direct-origin-test 127.0.0.1 "$TMP/no-such-leaf.pem"
direct_must_fail 'direct garbage PEM' direct-origin-test 127.0.0.1 "$TMP/garbage.pem"
direct_must_fail 'direct wrong-host cert' direct-origin-test 127.0.0.1 "$TMP/wrong-cert.pem"
direct_must_fail 'direct expired cert' direct-origin-test 127.0.0.1 "$TMP/exp-cert.pem"
direct_must_fail 'direct missing origin' direct-origin-test
direct_must_fail 'direct URL cert path' direct-origin-test 127.0.0.1 'https://example.invalid/leaf.pem'
direct_must_fail 'direct inline PEM text' direct-origin-test 127.0.0.1 '-----BEGIN CERTIFICATE-----'
# (8d) Forbidden fields must appear in NO output of either profile.
for _jf in "$TMP/cdn-client.json" "$TMP/direct-client.json" "$TMP/cdn-inbound.json" "$TMP/cdn-client-raw.json"; do
    [[ -f "$_jf" ]] || continue
    grep -q 'allowInsecure' "$_jf" && bad "(8d) allowInsecure found in $_jf"
    grep -q 'pinnedPeerCertificateChainSha256' "$_jf" && bad "(8d) old pin field found in $_jf"
done
# (8e) Real Xray loopback: renderer-produced direct client, correct pin.
# Server (2083) and origin (18080) from section (7) are still running.
"$XRAY_BIN" run -config "$TMP/direct-client.json" >"$TMP/xray-direct.log" 2>&1 &
XRAYD_PID=$!
if ! wait_port 10809 20; then bad '(8e) direct xray client did not listen on 10809'; fi
if env -u no_proxy -u NO_PROXY -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
    timeout 120 curl -fsS --socks5-hostname 127.0.0.1:10809 -o "$TMP/dl-direct.bin" 'http://127.0.0.1:18080/payload.bin' 2>"$TMP/curl-direct.err"; then
    [[ "$(sha256sum "$TMP/dl-direct.bin" | awk '{print $1}')" == "$PAY_SHA" ]] || bad '(8e) correct-pin direct transfer sha256 mismatch'
    rm -f "$TMP/dl-direct.bin"
else
    bad "(8e) correct-pin direct transfer failed: $(head -c 200 "$TMP/curl-direct.err" 2>/dev/null)"
fi
kill "$XRAYD_PID" 2>/dev/null; XRAYD_PID=''; sleep 1
# (8f) Same setup, one flipped hex digit in the pin -> runtime refusal.
_first="${PIN_EXPECT:0:1}"; [[ "$_first" == '0' ]] && _rep=1 || _rep=0
PIN_WRONG="${_rep}${PIN_EXPECT:1}"
jq --arg pin "$PIN_WRONG" \
    '.outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 = $pin
     | .inbounds[0].port = 10810' \
    "$TMP/direct-client.json" > "$TMP/xray-client-wrongpin.json" || bad '(8f) wrong-pin client assembly failed'
"$XRAY_BIN" run -config "$TMP/xray-client-wrongpin.json" >"$TMP/xray-wrongpin.log" 2>&1 &
XRAYW_PID=$!
if ! wait_port 10810 20; then bad '(8f) wrong-pin xray client did not listen on 10810'; fi
rm -f "$TMP/dl-wrongpin.bin"
if env -u no_proxy -u NO_PROXY -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
    timeout 30 curl -fsS --socks5-hostname 127.0.0.1:10810 -o "$TMP/dl-wrongpin.bin" 'http://127.0.0.1:18080/payload.bin' 2>/dev/null; then
    bad '(8f) wrong-pin transfer must be refused at runtime'
else
    [[ ! -e "$TMP/dl-wrongpin.bin" ]] || bad '(8f) wrong-pin transfer must not deliver a payload'
    good '(8f) one flipped pin hex digit refused at runtime'
fi
kill "$XRAYW_PID" 2>/dev/null; XRAYW_PID=''; sleep 1
note "direct-origin-test: pin $PIN_EXPECT (DER SHA-256 of leaf), correct-pin transfer OK, wrong-pin refused"

if (( failures == 0 )); then good 'fx-xhttp-cdn-gen: all checks pass'; exit 0; fi
printf 'fx-xhttp-cdn-gen: %s check(s) FAILED\n' "$failures" >&2
exit 1
