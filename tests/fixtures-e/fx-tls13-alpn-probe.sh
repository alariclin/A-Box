#!/usr/bin/env bash
# TLS 1.3 ALPN verdict probe (GPT 2026-11-29 ruling, problem 1, route A).
# The old probe read ALPN from the plaintext ServerHello. In TLS 1.3 the
# selected ALPN lives in EncryptedExtensions (type 8, RFC 8446 §4.2/§4.3.1),
# which is only readable with the session key log — so a missing ALPN in
# the ServerHello proves nothing, and a missing decrypted type 8 is
# "insufficient evidence", never a FAIL.
#
# Probe contract (abox_tls13_alpn_probe, src/07-core-deploy.sh):
#   input: TSV records file, one stream per line (tshark -T fields output
#   or an equivalent structured handshake record):
#     stream<TAB>tls_version<TAB>sh_alpn<TAB>ee_status<TAB>ee_alpn<TAB>http_version<TAB>ch_offer<TAB>ch2_offer
#     tls_version: 1.2 | 1.3
#     sh_alpn: h2 | http/1.1 | - (absent)
#     ee_status: decrypted | undecrypted (type 8 not recovered)
#     ee_alpn: h2 | http/1.1 | - (absent)
#     http_version: 2 | 1.1 | - (unknown)
#     ch_offer / ch2_offer: comma list (e.g. h2,http/1.1) or -
#   output: one line per stream: "stream <id> <VERDICT>[ http-mismatch]"
#     VERDICT is PASS-h2 | FAIL-no-alpn | INCONCLUSIVE.
#   verdict rules:
#     TLS 1.2: ServerHello ALPN decides (plaintext): h2 -> PASS-h2, else FAIL-no-alpn.
#     TLS 1.3: ServerHello ALPN is IGNORED; only the decrypted EE decides:
#       undecrypted EE -> INCONCLUSIVE (ee_alpn field ignored entirely,
#         even if the record carries the ground-truth value from s_client);
#       decrypted EE with h2 -> PASS-h2;
#       decrypted EE without h2 -> FAIL-no-alpn.
#     malformed line / unknown version -> INCONCLUSIVE + stderr warning.
#     PASS-h2 with observed HTTP/1.1 appends " http-mismatch" (EE says h2
#     but the stream actually ran HTTP/1.1 — worth flagging, verdict stays).
#   exit: 0 iff every stream is PASS-h2; 1 if any FAIL-no-alpn or
#   INCONCLUSIVE; 2 on usage error (missing/unreadable/empty file).
#
# Cases (the last two must never be conflated):
#   (a) TLS 1.2 SH selects h2 -> PASS-h2
#   (b) TLS 1.3 SH has no ALPN but decrypted EE selects h2 -> PASS-h2
#   (c) decrypted EE has no ALPN -> FAIL-no-alpn (a measured negative)
#   (d) no key log, type 8 not recovered -> INCONCLUSIVE (never PASS/FAIL)
# Negative controls:
#   (N1) controlled no-ALPN TLS 1.3 endpoint, decryptable EE -> FAIL-no-alpn
#   (N2) the same h2-positive packet as (b) but WITHOUT the key log
#        (ee_status=undecrypted, ee_alpn still h2 in the record) ->
#        INCONCLUSIVE: the probe must not peek at undecrypted data.
# Fixture-first: on unmodified code the probe function does not exist,
# so extraction fails and this fixture fails. That failure is the evidence.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)"
cleanup() { rm -rf -- "$TMP"; }
trap cleanup EXIT

failures=0
note() { printf '%s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }
good() { printf 'PASS: %s\n' "$*"; }

# --- Extract the REAL probe function from the built install.sh.
fx_extract_func "$INSTALL_SH" abox_tls13_alpn_probe "$TMP/probe.sh" || exit 1
# shellcheck disable=SC1091
source "$TMP/probe.sh"

# run_probe <records-file> <expected-stdout> <expected-rc> <label>
# expected-stdout is a file; comparison is exact (diff), so a verdict
# word difference or a missing/extra stream line fails loudly.
run_probe() {
    local rec="$1" exp="$2" exprc="$3" label="$4" got rc
    got="$TMP/got.out"
    abox_tls13_alpn_probe "$rec" >"$got" 2>"$TMP/got.err"; rc=$?
    if ! diff -u "$exp" "$got" >"$TMP/diff.out" 2>&1; then
        bad "$label: stdout differs: $(cat "$TMP/diff.out" | head -n 10 | tr '\n' ';')"
        return
    fi
    if [[ "$rc" != "$exprc" ]]; then
        bad "$label: exit code $rc != $exprc"
        return
    fi
    good "$label"
}

mkrec() { # <file> <stream> <tls> <sh_alpn> <ee_status> <ee_alpn> <http> <ch> <ch2>
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" >> "$1"
}
mkexp() { # <file> <line...>
    local f="$1"; shift
    : > "$f"
    for l in "$@"; do printf '%s\n' "$l" >> "$f"; done
}

# --- (a) TLS 1.2 ServerHello selects h2 -> PASS-h2, rc 0.
: > "$TMP/a.tsv"; mkrec "$TMP/a.tsv" 0 1.2 h2 - - 2 'h2,http/1.1' -
mkexp "$TMP/a.exp" 'stream 0 PASS-h2'
run_probe "$TMP/a.tsv" "$TMP/a.exp" 0 '(a) TLS 1.2 SH h2 -> PASS-h2'

# --- (b) TLS 1.3 SH has no ALPN, decrypted EE selects h2 -> PASS-h2, rc 0.
: > "$TMP/b.tsv"; mkrec "$TMP/b.tsv" 3 1.3 - decrypted h2 2 'h2,http/1.1' 'h2,http/1.1'
mkexp "$TMP/b.exp" 'stream 3 PASS-h2'
run_probe "$TMP/b.tsv" "$TMP/b.exp" 0 '(b) TLS 1.3 SH no ALPN, decrypted EE h2 -> PASS-h2'

# --- (c) decrypted EE has no ALPN -> FAIL-no-alpn, rc 1.
: > "$TMP/c.tsv"; mkrec "$TMP/c.tsv" 1 1.3 - decrypted - 1.1 'h2,http/1.1' -
mkexp "$TMP/c.exp" 'stream 1 FAIL-no-alpn'
run_probe "$TMP/c.tsv" "$TMP/c.exp" 1 '(c) decrypted EE no ALPN -> FAIL-no-alpn'

# --- (d) no key log, type 8 not recovered -> INCONCLUSIVE, rc 1.
# The record still carries ee_alpn=h2 (ground truth known from s_client);
# the probe must ignore it without a decrypted EE.
: > "$TMP/d.tsv"; mkrec "$TMP/d.tsv" 2 1.3 - undecrypted h2 - 'h2,http/1.1' -
mkexp "$TMP/d.exp" 'stream 2 INCONCLUSIVE'
run_probe "$TMP/d.tsv" "$TMP/d.exp" 1 '(d) no key log, EE undecrypted -> INCONCLUSIVE (not PASS)'

# --- (N1) negative control: controlled no-ALPN TLS 1.3 endpoint,
# decryptable EE -> FAIL-no-alpn (a measured negative, not "no data").
: > "$TMP/n1.tsv"; mkrec "$TMP/n1.tsv" 0 1.3 - decrypted - 1.1 'http/1.1' -
mkexp "$TMP/n1.exp" 'stream 0 FAIL-no-alpn'
run_probe "$TMP/n1.tsv" "$TMP/n1.exp" 1 '(N1) controlled no-ALPN endpoint, decrypted EE -> FAIL-no-alpn'

# --- (N2) negative control: the SAME h2-positive packet as (b) but
# without the key log -> INCONCLUSIVE. Must not be PASS-h2.
: > "$TMP/n2.tsv"; mkrec "$TMP/n2.tsv" 3 1.3 - undecrypted h2 - 'h2,http/1.1' 'h2,http/1.1'
mkexp "$TMP/n2.exp" 'stream 3 INCONCLUSIVE'
run_probe "$TMP/n2.tsv" "$TMP/n2.exp" 1 '(N2) same h2-positive packet, no key log -> INCONCLUSIVE (not PASS)'

# --- Multi-stream file: per-tcp.stream verdicts, (c) and (d) distinct.
: > "$TMP/multi.tsv"
mkrec "$TMP/multi.tsv" 0 1.2 h2 - - 2 'h2,http/1.1' -
mkrec "$TMP/multi.tsv" 1 1.3 - decrypted h2 2 'h2,http/1.1' 'h2,http/1.1'
mkrec "$TMP/multi.tsv" 2 1.3 - decrypted - 1.1 'h2,http/1.1' -
mkrec "$TMP/multi.tsv" 3 1.3 - undecrypted h2 - 'h2,http/1.1' -
mkrec "$TMP/multi.tsv" 4 1.3 - decrypted http/1.1 1.1 'h2,http/1.1' -
mkexp "$TMP/multi.exp" \
    'stream 0 PASS-h2' \
    'stream 1 PASS-h2' \
    'stream 2 FAIL-no-alpn' \
    'stream 3 INCONCLUSIVE' \
    'stream 4 FAIL-no-alpn'
run_probe "$TMP/multi.tsv" "$TMP/multi.exp" 1 '(multi) per-stream verdicts, (c)/(d) distinct'

# --- HTTP cross-check: EE selects h2 but the stream ran HTTP/1.1 ->
# verdict stays PASS-h2, but the line flags http-mismatch.
: > "$TMP/mm.tsv"; mkrec "$TMP/mm.tsv" 5 1.3 - decrypted h2 1.1 'h2,http/1.1' -
mkexp "$TMP/mm.exp" 'stream 5 PASS-h2 http-mismatch'
run_probe "$TMP/mm.tsv" "$TMP/mm.exp" 0 '(http) EE h2 but HTTP/1.1 -> PASS-h2 http-mismatch'

# --- Malformed input is insufficient evidence, not a false FAIL.
: > "$TMP/bad.tsv"; mkrec "$TMP/bad.tsv" 7 1.1 - decrypted h2 2 'h2' -
printf '9\t1.2\n' >> "$TMP/bad.tsv"
mkexp "$TMP/bad.exp" 'stream 7 INCONCLUSIVE' 'stream 9 INCONCLUSIVE'
run_probe "$TMP/bad.tsv" "$TMP/bad.exp" 1 '(malformed) unknown version / short line -> INCONCLUSIVE'

# --- Usage errors: missing file and empty file -> rc 2, no verdicts.
if abox_tls13_alpn_probe "$TMP/no-such-records.tsv" >"$TMP/missing.out" 2>"$TMP/missing.err"; then
    bad '(usage) missing records file must fail'
elif [[ -s "$TMP/missing.out" ]]; then
    bad '(usage) missing records file must print no verdicts'
else
    good '(usage) missing records file -> rc 2, no verdicts'
fi
: > "$TMP/empty.tsv"
if abox_tls13_alpn_probe "$TMP/empty.tsv" >"$TMP/empty.out" 2>"$TMP/empty.err"; then
    bad '(usage) empty records file must fail'
elif [[ -s "$TMP/empty.out" ]]; then
    bad '(usage) empty records file must print no verdicts'
else
    good '(usage) empty records file -> rc 2, no verdicts'
fi

if (( failures == 0 )); then good 'fx-tls13-alpn-probe: all checks pass'; exit 0; fi
printf 'fx-tls13-alpn-probe: %s check(s) FAILED\n' "$failures" >&2
exit 1
