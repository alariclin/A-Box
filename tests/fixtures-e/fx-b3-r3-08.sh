#!/usr/bin/env bash
# B3 Batch T1-R3-08 fix verification (20261130): R3-08.
# sni_probe_domain validated its timing fields with `^[0-9.]+$`, which
# accepts "0.030.1"; awk's numeric conversion then silently took the
# leading prefix (0.030), so a malformed measurement became usable raw
# evidence. The fix requires strict decimals `^[0-9]+(\.[0-9]+)?$` on
# t_app, t_start and t_total, and rejects the row otherwise.
# Asserts FIXED behaviour of the REAL sni_probe_domain extracted from
# the built install.sh, with a fake curl emitting chosen metric lines.
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r308.XXXXXX)"; chmod 755 "$T"
export T
mkdir -p "$T/fakebin"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL function from the built install.sh ----
fx_extract_func "$INSTALL_SH" "sni_probe_domain" "$T/fn-sni_probe_domain.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-sni_probe_domain.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
sni_resolve_public_ip() { printf '93.184.216.34\n'; return 0; }
sni_domain_penalty() { printf '0\n'; return 0; }
sni_raw_score() { printf '100\n'; return 0; }

# Fake curl: emits exactly the metric line the case sets in FAKE_METRICS
# (code, t_connect, t_app, t_start, t_total, http_version, remote_ip).
cat > "$T/fakebin/curl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$FAKE_METRICS"
EOF
chmod 755 "$T/fakebin/curl"
export PATH="$T/fakebin:$PATH"

PASS=0; FAIL=0
# _case <label> <metrics> <expect_rows: 0|1>
_case() {
    local _label="$1" _metrics="$2" _expect="$3" _raw="$T/raw.tsv" _n
    : > "$_raw"
    FAKE_METRICS="$_metrics" sni_probe_domain 'good.example.org' "$_raw" 6
    _n=$(wc -l < "$_raw" | tr -d ' ')
    if [[ "$_n" == "$_expect" ]]; then
        PASS=$((PASS + 1)); printf 'PASS: %s (rows=%s)\n' "$_label" "$_n"
    else
        FAIL=$((FAIL + 1)); printf 'FAIL: %s (rows=%s, want %s)\n' "$_label" "$_n" "$_expect"
    fi
}

M() { printf '200\t0.010\t%s\t%s\t%s\t2\t93.184.216.34' "$1" "$2" "$3"; }
_case 'valid decimals' "$(M 0.030 0.030 0.040)" 1
_case 'malformed t_app 0.030.1' "$(M 0.030.1 0.030 0.040)" 0
_case 'malformed t_start 0.030.1' "$(M 0.030 0.030.1 0.040)" 0
_case 'malformed t_total 0.040.5' "$(M 0.030 0.030 0.040.5)" 0
_case 'malformed t_app 1.2.3.4' "$(M 1.2.3.4 0.030 0.040)" 0
_case 'integer t_app 12' "$(M 12 0.030 0.040)" 1
_case 'non-numeric t_app abc' "$(M abc 0.030 0.040)" 0
_case 'zero t_app 0' "$(M 0 0.030 0.040)" 0
_case 'trailing dot t_app 0.' "$(M '0.' 0.030 0.040)" 0
_case 'leading dot t_app .030' "$(M '.030' 0.030 0.040)" 0

printf 'r3-08: %s passed, %s failed\n' "$PASS" "$FAIL"
(( FAIL == 0 )) || exit 1
exit 0
