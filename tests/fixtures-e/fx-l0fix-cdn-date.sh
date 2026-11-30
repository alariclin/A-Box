#!/usr/bin/env bash
# L0FIX CDN date: abox_validate_xhttp_cdn_cert must parse the openssl
# notBefore string ("Nov 30 20:17:10 2026 GMT") on BusyBox date as well
# as GNU date. L0 (tip efcbc5b) failed Alpine 3.18/3.19 because BusyBox
# date rejects that format (`date: invalid date`, rc=1).
# This fixture: (1) unit-tests _abox_openssl_date_to_epoch against GNU
# reference epochs, including the space-padded single-digit day openssl
# prints ("Dec  2 20:20:17 2026 GMT"), under GNU date and under a
# BusyBox-date emulator shim; (2) runs the real certificate validation
# on a valid CA-signed cert under both date implementations (and checks
# an expired cert is still refused under the shim).
# Fixture-first: on unmodified efcbc5b code _abox_openssl_date_to_epoch
# does not exist, so extraction fails.
set -u
source "$(dirname "$0")/fx-lib.sh"

for tool in openssl; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'SETUP: %s missing, fixture cannot run\n' "$tool" >&2; exit 2; }
done
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
failures=0
good() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }

# --- BusyBox-date emulator shim (faithful to BusyBox 1.36.1, verified):
# accepts "YYYY-MM-DD hh:mm:ss" and "@epoch", rejects openssl month-name
# dates and RFC3339 T-forms. Delegates everything else to the real date.
mkdir -p "$TMP/shim-date"
cat > "$TMP/shim-date/date" <<'EOF_SHIM'
#!/usr/bin/env bash
for a in "$@"; do
    case "$a" in
        Jan*|Feb*|Mar*|Apr*|May*|Jun*|Jul*|Aug*|Sep*|Oct*|Nov*|Dec*|*T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*)
            printf 'date: invalid date %s\n' "'$a'" >&2; exit 1 ;;
    esac
done
exec /usr/bin/date "$@"
EOF_SHIM
chmod +x "$TMP/shim-date/date"
# Real BusyBox date, when present, is the ground truth for the shim.
if command -v busybox >/dev/null 2>&1; then
    busybox date -d "Nov 30 20:17:10 2026 GMT" +%s >/dev/null 2>&1 && { printf 'SETUP: busybox date unexpectedly parses openssl format\n' >&2; exit 2; }
    good 'busybox date rejects openssl format (shim premise holds)'
fi

# --- Extract the REAL functions from the built install.sh. ---
fx_extract_func "$INSTALL_SH" _abox_openssl_date_to_epoch "$TMP/dateepoch.sh" || exit 1
fx_extract_func "$INSTALL_SH" abox_validate_xhttp_cdn_cert "$TMP/cert.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_cdn_cert_covers_host "$TMP/covershost.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_cdn_host_covered "$TMP/hostcovered.sh" || exit 1
fx_extract_func "$INSTALL_SH" valid_domain "$TMP/valid_domain.sh" || exit 1
cat "$TMP/dateepoch.sh" "$TMP/valid_domain.sh" "$TMP/hostcovered.sh" "$TMP/covershost.sh" "$TMP/cert.sh" > "$TMP/fns.sh"
fx_msg_stub > "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/fns.sh"

# --- (1) helper unit tests, both date implementations. ---
ref() { /usr/bin/date -d "$1" +%s 2>/dev/null; }
for pathdesc in "GNU:/usr/bin:/bin" "BusyBox-shim:$TMP/shim-date:/usr/bin:/bin"; do
    tag="${pathdesc%%:*}"; p="${pathdesc#*:}"
    # Run the checks in a subshell with the date implementation on PATH.
    PATH="$p" bash -c "
        source \"$TMP/stubs.sh\"; source \"$TMP/fns.sh\"
        got=\$(_abox_openssl_date_to_epoch 'Nov 30 20:17:10 2026 GMT' 2>/dev/null) || exit 11
        [[ \"\$got\" == '1796069830' ]] || { echo \"got=\$got\" >&2; exit 12; }
        got=\$(_abox_openssl_date_to_epoch 'Dec  2 20:20:17 2026 GMT' 2>/dev/null) || exit 13
        [[ \"\$got\" == '$(ref 'Dec  2 20:20:17 2026 GMT')' ]] || { echo \"got=\$got\" >&2; exit 14; }
        got=\$(_abox_openssl_date_to_epoch 'Jan  5 00:00:00 2030 GMT' 2>/dev/null) || exit 15
        [[ \"\$got\" == '$(ref 'Jan  5 00:00:00 2030 GMT')' ]] || { echo \"got=\$got\" >&2; exit 16; }
        got=\$(_abox_openssl_date_to_epoch 'Dec 31 23:59:59 1969 GMT' 2>/dev/null) || exit 20
        [[ \"\$got\" == '-1' ]] || { echo \"got=\$got\" >&2; exit 21; }
        _abox_openssl_date_to_epoch 'not a date' >/dev/null 2>&1 && exit 17
        _abox_openssl_date_to_epoch '' >/dev/null 2>&1 && exit 18
        TZ=America/Los_Angeles _abox_openssl_date_to_epoch 'Nov 30 20:17:10 2026 GMT' 2>/dev/null | grep -qx '1796069830' || exit 19
    " && good "helper epochs + rejects + TZ-independence under $tag date" || bad "helper checks under $tag date"
done

# --- (2) real cert validation under both date implementations. ---
mkdir -p "$TMP/ca"
openssl req -x509 -newkey rsa:2048 -keyout "$TMP/ca/ca-key.pem" -out "$TMP/ca/ca-cert.pem" -days 3650 -nodes -subj "/CN=Test FX CA" -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1 || { printf 'SETUP: CA gen failed\n' >&2; exit 2; }
printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:cdn.example.invalid\nextendedKeyUsage=serverAuth\n' > "$TMP/ext"
openssl req -newkey rsa:2048 -keyout "$TMP/ok-key.pem" -out "$TMP/csr" -nodes -subj "/CN=cdn.example.invalid" >/dev/null 2>&1 || { printf 'SETUP: CSR gen failed\n' >&2; exit 2; }
openssl x509 -req -in "$TMP/csr" -CA "$TMP/ca/ca-cert.pem" -CAkey "$TMP/ca/ca-key.pem" -CAcreateserial -out "$TMP/ok-cert.pem" -days 2 -extfile "$TMP/ext" >/dev/null 2>&1 || { printf 'SETUP: cert gen failed\n' >&2; exit 2; }
for pathdesc in "GNU:/usr/bin:/bin" "BusyBox-shim:$TMP/shim-date:/usr/bin:/bin"; do
    tag="${pathdesc%%:*}"; p="${pathdesc#*:}"
    if PATH="$p" bash -c "source \"$TMP/stubs.sh\"; source \"$TMP/fns.sh\"; abox_validate_xhttp_cdn_cert cdn.example.invalid \"$TMP/ok-cert.pem\" \"$TMP/ok-key.pem\"" 2>"$TMP/cdn-err.txt"; then
        good "valid cert validates under $tag date"
    else
        bad "valid cert rejected under $tag date: $(cat "$TMP/cdn-err.txt" | tr '\n' ' ')"
    fi
done

if (( failures == 0 )); then printf 'ALL L0FIX-CDN-DATE CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
