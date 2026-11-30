#!/usr/bin/env bash
# B3 Batch T2-Unalloc-2 fix verification (20261130): R4-17, R4-20, R4-22.
# All three live in the XHTTP-CDN render pair: the inbound renderer
# (abox_render_xhttp_cdn_inbound, src/07) and the client renderer
# (abox_render_xhttp_cdn_client, src/13).
#   R4-17: the JSON pinned the leaf (pinnedPeerCertSha256) but the
#     standalone direct URI carried no pin, so importing the URI alone
#     silently dropped the pin requirement. The fix appends
#     pinSHA256=<pin> to the direct URI (cdn profile: no pin, no param).
#   R4-20: the inbound published only the cert/key PATH strings, so a
#     later swap of the files changed the served bytes without any
#     re-validation. The fix reads the validated files once, right
#     after validation, and embeds those exact bytes inline (Xray
#     `certificate`/`key`, both arrays).
#   R4-22: a TERM arriving mid-render leaked the same-directory temp
#     file (no interruption cleanup). The fix installs an EXIT trap
#     that removes it (and executes the caller's saved EXIT action,
#     R3-15 pattern) plus a RETURN trap that clears it and restores
#     the caller's EXIT trap on normal return.
# Asserts FIXED behaviour of the REAL functions extracted from the
# built install.sh, against real openssl-generated certs. The Xray
# load of the inline form is covered by fx-xhttp-cdn-gen.sh (real
# Xray 26.11.9, sustained transfer + correct-pin direct transfer).
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r4.XXXXXX)"; chmod 755 "$T"
export T
mkdir -p "$T/out"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
fx_extract_func "$INSTALL_SH" "abox_render_xhttp_cdn_inbound" "$T/fn-inbound.sh" || exit 1
fx_extract_func "$INSTALL_SH" "abox_validate_xhttp_cdn_cert" "$T/fn-validate.sh" || exit 1
fx_extract_func "$INSTALL_SH" "_abox_cdn_host_covered" "$T/fn-host-covered.sh" || exit 1
fx_extract_func "$INSTALL_SH" "_abox_cdn_cert_covers_host" "$T/fn-covers.sh" || exit 1
fx_extract_func "$INSTALL_SH" "valid_ipv4_cidr" "$T/fn-valid_ipv4.sh" || exit 1
fx_extract_func "$INSTALL_SH" "valid_ipv6_cidr" "$T/fn-valid_ipv6.sh" || exit 1
fx_extract_func "$INSTALL_SH" "valid_ip_address" "$T/fn-valid_ip.sh" || exit 1
fx_extract_func "$INSTALL_SH" "valid_decimal_upto" "$T/fn-valid_decimal.sh" || exit 1
fx_extract_func "$INSTALL_SH" "valid_port" "$T/fn-valid_port.sh" || exit 1
fx_extract_func "$INSTALL_SH" "valid_domain" "$T/fn-valid_domain.sh" || exit 1
fx_extract_func "$INSTALL_SH" "is_reserved_port" "$T/fn-reserved.sh" || exit 1
fx_extract_func "$INSTALL_SH" "port_is_free" "$T/fn-free.sh" || exit 1
fx_extract_func "$INSTALL_SH" "_cdn_fwd_exit" "$T/fn-cdn-fwd.sh" || exit 1
fx_extract_func "$INSTALL_SH" "_cdn_install_fwd_exit" "$T/fn-cdn-install-fwd.sh" || exit 1
fx_extract_func "$INSTALL_SH" "abox_render_xhttp_cdn_client" "$T/fn-client.sh" || exit 1
fx_extract_func "$INSTALL_SH" "abox_cdn_leaf_pin" "$T/fn-pin.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-inbound.sh"
source "$T/fn-validate.sh"
source "$T/fn-host-covered.sh"
source "$T/fn-covers.sh"
source "$T/fn-valid_ipv4.sh"
source "$T/fn-valid_ipv6.sh"
source "$T/fn-valid_ip.sh"
source "$T/fn-valid_decimal.sh"
source "$T/fn-valid_port.sh"
source "$T/fn-valid_domain.sh"
source "$T/fn-reserved.sh"
source "$T/fn-free.sh"
# R4-22 forwarder globals (top-level assignments in src/03, not
# extracted by fx_extract_func): the stack the forwarder pushes the
# caller's saved EXIT trap onto.
_CDN_EXIT_STACK=()
_CDN_EXIT_STACK_N=0
source "$T/fn-cdn-fwd.sh"
source "$T/fn-cdn-install-fwd.sh"
source "$T/fn-client.sh"
source "$T/fn-pin.sh"

# ---- real certs: test CA + CA-signed end-entity leaves A and B ----
# (R4-06 rejects self-signed certs, so a self-signed leaf cannot be
# used; same fx_mk_ca/fx_mk_cert approach as fx-xhttp-cdn-gen.sh.)
fx_mk_ca() {
    local ca="$T/fx-ca"
    [[ -s "$ca/ca-cert.pem" && -s "$ca/ca-key.pem" ]] && return 0
    rm -rf -- "$ca"; mkdir -p "$ca"
    openssl req -x509 -newkey rsa:2048 -keyout "$ca/ca-key.pem" -out "$ca/ca-cert.pem" \
        -days 3650 -nodes -subj "/CN=Test FX CA" \
        -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1
}
fx_mk_cert() { # <cn> <cert-out> <key-out> [days]
    fx_mk_ca || return 1
    local cn="$1" cert="$2" key="$3" days="${4:-2}" ca="$T/fx-ca" csr ext
    csr=$(mktemp "$T/fx-csr.XXXXXX") || return 1
    ext=$(mktemp "$T/fx-ext.XXXXXX") || { rm -f "$csr"; return 1; }
    printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$cn" > "$ext" || { rm -f "$csr" "$ext"; return 1; }
    openssl req -newkey rsa:2048 -keyout "$key" -out "$csr" -nodes -subj "/CN=$cn" >/dev/null 2>&1 || { rm -f "$csr" "$ext"; return 1; }
    openssl x509 -req -in "$csr" -CA "$ca/ca-cert.pem" -CAkey "$ca/ca-key.pem" \
        -CAcreateserial -out "$cert" -days "$days" -extfile "$ext" >/dev/null 2>&1 || { rm -f "$csr" "$ext"; return 1; }
    rm -f "$csr" "$ext"
    [[ -s "$cert" && -s "$key" ]]
}
DOMAIN='d.example.invalid'
fx_mk_cert "$DOMAIN" "$T/A.pem" "$T/kA.key" || { printf 'SETUP: fx_mk_cert A failed\n' >&2; exit 2; }
fx_mk_cert "$DOMAIN" "$T/B.pem" "$T/kB.key" || { printf 'SETUP: fx_mk_cert B failed\n' >&2; exit 2; }
HA=$(openssl x509 -in "$T/A.pem" -outform DER </dev/null 2>/dev/null | sha256sum | awk '{print $1}')
HB=$(openssl x509 -in "$T/B.pem" -outform DER </dev/null 2>/dev/null | sha256sum | awk '{print $1}')
[[ "$HA" =~ ^[0-9a-f]{64}$ && "$HB" =~ ^[0-9a-f]{64}$ && "$HA" != "$HB" ]] || { printf 'SETUP: pin digests bad\n' >&2; exit 2; }

export UUID='00000000-0000-4000-8000-000000000000'
export ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2
export ABOX_CDN_LISTEN=127.0.0.1 ABOX_CDN_SKIP_PORT_CHECK=1

PASS=0; FAIL=0
ok() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1" >&2; }

# ============ R4-17: direct URI carries the pin ============
LINK=$(abox_render_xhttp_cdn_client "$DOMAIN" "$T/out/client-direct.json" "direct-origin-test" "127.0.0.1" "$T/A.pem") || bad 'R4-17: direct client render refused'
if [[ -f "$T/out/client-direct.json" ]]; then
    jq -e --arg h "$HA" '.outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 == $h' \
        "$T/out/client-direct.json" >/dev/null 2>&1 && ok 'R4-17: JSON pins H(A)' || bad 'R4-17: JSON pin != H(A)'
    [[ "$LINK" == *"pinSHA256=$HA"* ]] && ok 'R4-17: direct URI carries pinSHA256=H(A)' || bad 'R4-17: direct URI has no pinSHA256=H(A)'
fi
LINK_CDN=$(abox_render_xhttp_cdn_client "$DOMAIN" "$T/out/client-cdn.json" "cdn") || bad 'R4-17: cdn client render refused'
[[ "$LINK_CDN" != *"pinSHA256="* ]] && ok 'R4-17: cdn profile URI has no pin param' || bad 'R4-17: cdn profile URI must not carry a pin param'
if [[ -f "$T/out/client-cdn.json" ]]; then
    jq -e '.outbounds[0].streamSettings.tlsSettings | has("pinnedPeerCertSha256") | not' \
        "$T/out/client-cdn.json" >/dev/null 2>&1 && ok 'R4-17: cdn JSON has no pin field' || bad 'R4-17: cdn JSON must not pin'
fi

# ============ R4-20: inbound embeds validated bytes, not paths ============
# Byte-exact: jq -j prints the embedded string with no added newline,
# so cmp against the file proves the snapshot bytes are identical
# (a $(cat) expectation would strip trailing newlines and hide a
# difference). The render reads from a protected snapshot validated
# first, via jq --rawfile (no argv exposure of the private key).
abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$T/out/inbound-A.json" || bad 'R4-20: inbound render refused'
if [[ -f "$T/out/inbound-A.json" ]]; then
    jq -j '.streamSettings.tlsSettings.certificates[0].certificate[0]' \
        "$T/out/inbound-A.json" | cmp -s - "$T/A.pem" \
        && ok 'R4-20: certificate embeds validated A bytes (byte-exact)' || bad 'R4-20: certificate != A bytes'
    jq -j '.streamSettings.tlsSettings.certificates[0].key[0]' \
        "$T/out/inbound-A.json" | cmp -s - "$T/kA.key" \
        && ok 'R4-20: key embeds validated A bytes (byte-exact)' || bad 'R4-20: key != A bytes'
    jq -e '.streamSettings.tlsSettings.certificates[0] | (has("certificateFile") | not) and (has("keyFile") | not)' \
        "$T/out/inbound-A.json" >/dev/null 2>&1 && ok 'R4-20: no mutable path fields' || bad 'R4-20: certificateFile/keyFile still published'
fi
# No snapshot files (private-key material) left behind after success.
_snap_left=$(ls "$T/out"/.A-Box-xhttp-cdn-cert.* "$T/out"/.A-Box-xhttp-cdn-key.* 2>/dev/null | wc -l)
[[ "$_snap_left" == 0 ]] && ok 'R4-20: no snapshot files left after success' || bad "R4-20: snapshot files left after success ($_snap_left)"
# Swap the files on disk, render again: the new inbound must embed the
# NEW bytes, and the first inbound must still hold the OLD bytes (the
# published artifact carries the validated generation, not the path).
cp "$T/B.pem" "$T/A.pem"; cp "$T/kB.key" "$T/kA.key"
abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$T/out/inbound-B.json" || bad 'R4-20: post-swap inbound render refused'
if [[ -f "$T/out/inbound-B.json" ]]; then
    jq -j '.streamSettings.tlsSettings.certificates[0].certificate[0]' \
        "$T/out/inbound-B.json" | cmp -s - "$T/B.pem" \
        && ok 'R4-20: post-swap inbound embeds B bytes (byte-exact)' || bad 'R4-20: post-swap inbound != B bytes'
    jq -j '.streamSettings.tlsSettings.certificates[0].certificate[0]' \
        "$T/out/inbound-A.json" | cmp -s - "$T/B.pem" \
        && bad 'R4-20: first inbound changed after swap' || ok 'R4-20: first inbound untouched by swap'
fi
# A mismatched pair must fail validation (of the snapshot) and leave
# no snapshot files behind. (At this point A.pem/kA.key both hold B's
# material after the swap, so use a fresh cert C against B's key.)
fx_mk_cert "$DOMAIN" "$T/C.pem" "$T/kC.key" || { printf 'SETUP: fx_mk_cert C failed\n' >&2; exit 2; }
if abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/C.pem" "$T/kA.key" "$T/out/inbound-mismatch.json" 2>/dev/null; then
    bad 'R4-20: mismatched cert/key must be refused'
else
    ok 'R4-20: mismatched cert/key refused'
fi
_snap_left=$(ls "$T/out"/.A-Box-xhttp-cdn-cert.* "$T/out"/.A-Box-xhttp-cdn-key.* 2>/dev/null | wc -l)
[[ "$_snap_left" == 0 ]] && ok 'R4-20: no snapshot files left after refused render' || bad "R4-20: snapshot files left after refused render ($_snap_left)"
# Restore a valid A pair for the R4-22 section (it renders with A.pem/kA.key).
fx_mk_cert "$DOMAIN" "$T/A.pem" "$T/kA.key" || { printf 'SETUP: fx_mk_cert A restore failed\n' >&2; exit 2; }

# ============ R4-22: TERM mid-render leaves no temp file ============
# _term_case <label> <S|C>: child subshell with a TERM handler (record +
# exit 143, no cleanup); the jq fixture writes "{" to the temp output,
# signals readiness, waits for release. Parent sends TERM, releases,
# waits, then checks child rc / TERM count / old out / temp left / link.
_term_case() {
    local label="$1" rend="$2"
    # NOTE: $label must not be used in the SAME local statement that
    # defines it (bash expands all words before the assignment).
    local out="$T/out/r422-$label.json"
    printf 'OLD\n' > "$out"; chmod 640 "$out"
    rm -f "$T/jq-ready" "$T/jq-release" "$T/child-term.log" "$T/child.rc" "$T/child.out"
    (
        # The child must NOT inherit this fixture's EXIT cleanup trap:
        # it would rm -rf $T when the child exits 143, before the
        # parent can inspect the results.
        trap - EXIT
        trap 'printf "TERM\n" >> "$T/child-term.log"; exit 143' TERM
        jq() { printf '{\n'; : > "$T/jq-ready"; while [[ ! -e "$T/jq-release" ]]; do sleep 0.05; done; return 0; }
        export -f jq 2>/dev/null || true
        if [[ "$rend" == "S" ]]; then
            abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$out" >"$T/child.out" 2>"$T/child.err"
        else
            abox_render_xhttp_cdn_client "$DOMAIN" "$out" "direct-origin-test" "127.0.0.1" "$T/A.pem" >"$T/child.out" 2>"$T/child.err"
        fi
        printf '%s\n' "$?" > "$T/child.rc"
    ) &
    local child=$! w=0
    while [[ ! -e "$T/jq-ready" && "$w" -lt 200 ]]; do sleep 0.05; w=$((w+1)); done
    if [[ ! -e "$T/jq-ready" ]]; then
        bad "R4-22 $label: no jq readiness"; kill -KILL "$child" 2>/dev/null; wait "$child" 2>/dev/null; return
    fi
    kill -TERM "$child" 2>/dev/null || true
    : > "$T/jq-release"
    wait "$child" 2>/dev/null
    local crc=$?
    local term_seen=0
    [[ -f "$T/child-term.log" ]] && term_seen=$(grep -c '^TERM$' "$T/child-term.log" 2>/dev/null || true)
    local left; left=$(ls "$T/out"/.A-Box-xhttp-cdn* 2>/dev/null | wc -l)
    local st; st="bytes=$(wc -c < "$out" | tr -d ' ') mode=$(stat -c %a "$out" 2>/dev/null)"
    [[ "$crc" == 143 ]] && ok "R4-22 $label: child rc=143" || bad "R4-22 $label: child rc=$crc want 143"
    [[ "$term_seen" == 1 ]] && ok "R4-22 $label: TERM recorded once" || bad "R4-22 $label: TERM recorded $term_seen times"
    [[ "$st" == "bytes=4 mode=640" ]] && ok "R4-22 $label: old out unchanged (bytes=4 mode=640)" || bad "R4-22 $label: old out changed ($st)"
    [[ "$left" == 0 ]] && ok "R4-22 $label: no temp left" || bad "R4-22 $label: temp-left=$left"
    grep -q 'vless://' "$T/child.out" 2>/dev/null && bad "R4-22 $label: link printed" || ok "R4-22 $label: no link printed"
}
_term_case "S-term" S
_term_case "C-term" C

printf 'fx-b3-r4: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[[ "$FAIL" == 0 ]]
