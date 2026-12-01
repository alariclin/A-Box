#!/usr/bin/env bash
# B3 GPT re-review T2-Unalloc-2 (20261201): R4-20 staging-dir/FIFO/
# leftover-snapshot items + R4-22(a) RETURN-handler window & tmp_out
# init + R4-22(c) $? forwarding in both forwarders + R4-22(e)
# RETURN-inheritance check. Asserts FIXED behaviour of the REAL
# functions extracted from the built install.sh, against real
# openssl-generated certs. Run via tests/fixtures-e/fx-run-all.sh
# (rebuilds first) or standalone after `bash build.sh`.
# Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r4gpt.XXXXXX)"; chmod 755 "$T"
export T
mkdir -p "$T/out"
_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
for _fn in abox_render_xhttp_cdn_inbound abox_validate_xhttp_cdn_cert \
    _abox_cdn_host_covered _abox_cdn_cert_covers_host \
    valid_ipv4_cidr valid_ipv6_cidr valid_ip_address valid_decimal_upto \
    valid_port valid_domain is_reserved_port port_is_free \
    _cdn_fwd_exit _cdn_install_fwd_exit \
    _sni_auto_fwd_exit _sni_auto_install_fwd_exit \
    abox_render_xhttp_cdn_client abox_cdn_leaf_pin; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"
# Forwarder globals (top-level assignments in src/03 and src/11).
_CDN_EXIT_STACK=()
_CDN_EXIT_STACK_N=0
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >&2; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }

# ---- real certs: test CA + CA-signed end-entity leaves A and B ----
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

export UUID='00000000-0000-4000-8000-000000000000'
export ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2
export ABOX_CDN_LISTEN=127.0.0.1 ABOX_CDN_SKIP_PORT_CHECK=1

failures=0
check() { local _label="$1"; shift; if "$@" >/dev/null 2>&1; then printf 'PASS: %s\n' "$_label"; else printf 'FAIL: %s\n' "$_label" >&2; failures=$((failures + 1)); fi; }

# ============ R4-20(a): snapshots live in a private staging dir ============
# A fake jq records its argv (the --rawfile paths) and delegates to the
# real jq. The cert/key snapshot paths must NOT be under dirname(out):
# mode 0600 protects contents, not directory entries -- another
# principal with write access to dirname(out) could replace them.
# (The rendered tmp_out itself must stay in dirname(out): it is mv'd
# to $out, which needs an atomic same-directory rename.)
_real_jq="$(command -v jq)"
jq() {
    printf '%s\n' "$@" > "$T/jq-args.log"
    "$_real_jq" "$@"
}
abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$T/out/inbound-stage.json" >"$T/stage.out" 2>"$T/stage.err" || { printf 'FAIL: R4-20(a) stage render refused\n' >&2; failures=$((failures + 1)); }
_cert_path="$(awk '/^cert_pem$/{getline; print}' "$T/jq-args.log" 2>/dev/null || true)"
_key_path="$(awk '/^key_pem$/{getline; print}' "$T/jq-args.log" 2>/dev/null || true)"
check 'R4-20(a) cert snapshot path captured' test -n "$_cert_path"
check 'R4-20(a) cert snapshot NOT under dirname(out)' test "${_cert_path#"$T/out/"}" == "$_cert_path"
check 'R4-20(a) key snapshot NOT under dirname(out)' test "${_key_path#"$T/out/"}" == "$_key_path"
unset -f jq
# No snapshot files left in dirname(out) after success.
_snap_left=$(ls "$T/out"/.A-Box-xhttp-cdn-cert.* "$T/out"/.A-Box-xhttp-cdn-key.* 2>/dev/null | wc -l)
check 'R4-20(a) no snapshot files in dirname(out) after success' test "$_snap_left" == 0

# ============ R4-20(b): a FIFO cert must be refused, not block the copy ============
# `cp` precedes validation, so a non-regular source (FIFO) blocks the
# copy before validation can reject it. The renderer must check the
# inputs are regular files first and refuse fast.
mkfifo "$T/fifo-cert" 2>/dev/null || true
_fifo_start=$(date +%s)
# Run the render in a subshell under timeout so a blocking cp cannot
# hang the fixture; the subshell re-sources the extracted functions.
_fifo_rc=0
timeout 5 bash -c '
    set -u
    T="$1"; export T ABOX_LANG=en
    export UUID="00000000-0000-4000-8000-000000000000"
    export ABOX_CDN_PORT=2083 ABOX_CDN_PATH=/xhttp-cdn ABOX_CDN_ALPN=h2
    export ABOX_CDN_LISTEN=127.0.0.1 ABOX_CDN_SKIP_PORT_CHECK=1
    _CDN_EXIT_STACK=(); _CDN_EXIT_STACK_N=0
    _SNI_AUTO_EXIT_STACK=(); _SNI_AUTO_EXIT_STACK_N=0
    for _f in "$T"/fn-*.sh; do source "$_f" 2>/dev/null || true; done
    msg() { printf "%s\n" "$*" >&2; }; tr_msg() { printf "%s" "$1"; }; tprintf() { printf "%s" "$1"; }
    abox_render_xhttp_cdn_inbound "d.example.invalid" "$T/fifo-cert" "$T/kA.key" "$T/out/inbound-fifo.json" >"$T/fifo.out" 2>"$T/fifo.err"
' _ "$T" >"$T/fifo-run.out" 2>"$T/fifo-run.err" || _fifo_rc=$?
_fifo_elapsed=$(( $(date +%s) - _fifo_start ))
# rc 1 = refused fast; rc 124 = timeout (cp blocked on the FIFO).
check 'R4-20(b) FIFO cert refused (rc 1, not timeout 124)' test "$_fifo_rc" == 1
check 'R4-20(b) FIFO refusal was fast (<5s)' test "$_fifo_elapsed" -lt 5
rm -f "$T/fifo-cert"

# ============ R4-20(c): snapshot cleanup failure must be loud, not silent success ============
# Stub rm to fail for the key snapshot path: the success-path cleanup
# must verify removal and report failure (rc 1 + warning naming the
# path) instead of `rm -f ... || true` silently reporting success
# with private-key material left on disk.
rm() {
    local _a
    for _a in "$@"; do
        case "$_a" in *.A-Box-xhttp-cdn-key.*) return 1;; esac
    done
    command rm "$@"
}
abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$T/out/inbound-rmfail.json" >"$T/rmfail.out" 2>"$T/rmfail.err"
_rmfail_rc=$?
unset -f rm
check 'R4-20(c) cleanup failure returns 1 (not silent success)' test "$_rmfail_rc" == 1
check 'R4-20(c) cleanup failure warns naming the key snapshot' grep -q 'A-Box-xhttp-cdn-key' "$T/rmfail.err"
# The key snapshot really is still there: take the path the warning
# names and check it exists (the staging dir is a mktemp -d, so the
# path is only known from the warning).
_key_warn_path="$(grep -o '/[^ ]*\.A-Box-xhttp-cdn-key\.[^ ]*' "$T/rmfail.err" | head -1 || true)"
check 'R4-20(c) warning names a real leftover key snapshot' test -n "$_key_warn_path" -a -e "$_key_warn_path"
# Clean up the leftover snapshots the stub preserved (private-key material):
# the staging dir named by the warning (dirname of the key path).
_stage_left="$(dirname -- "$_key_warn_path" 2>/dev/null || true)"
[[ -n "$_stage_left" && "$_stage_left" == /tmp/A-Box-xhttp-cdn-stage.* ]] && command rm -rf -- "$_stage_left" 2>/dev/null || true
command rm -f -- "$T"/.A-Box-xhttp-cdn-key.* "$T/out"/.A-Box-xhttp-cdn-key.* "$T"/.A-Box-xhttp-cdn-cert.* "$T/out"/.A-Box-xhttp-cdn-cert.* 2>/dev/null || true
# A normal render (real rm) still succeeds after the stub is gone.
abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$T/out/inbound-ok.json" >"$T/ok.out" 2>"$T/ok.err"
check 'R4-20(c) normal render still succeeds (rc 0)' test "$?" == 0

# ============ R4-22(a): RETURN handler must rm BEFORE disabling EXIT ============
# The RETURN trap starts with `trap - RETURN EXIT`, which disables the
# EXIT cleanup before `rm` runs -- a TERM landing there leaves populated
# snapshots and skips the caller EXIT action. Deterministic probe: an
# `rm` stub records whether the EXIT trap is still installed at the
# moment the RETURN handler's rm runs. The stub records on every
# snapshot-path rm call; the LAST record is the RETURN handler's (the
# explicit cleanup in the function body runs first).
: > "$T/rm-trap-state.log"
rm() {
    local _a
    for _a in "$@"; do
        case "$_a" in *.A-Box-xhttp-cdn-*|*.A-Box-xhttp-cdn-client.*)
            if [[ -n "$(trap -p EXIT 2>/dev/null || true)" ]]; then printf 'EXIT-INSTALLED\n' >> "$T/rm-trap-state.log"; else printf 'EXIT-CLEARED\n' >> "$T/rm-trap-state.log"; fi
            ;;
        esac
    done
    command rm "$@"
}
abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$T/out/inbound-ret.json" >"$T/ret.out" 2>"$T/ret.err" || { printf 'FAIL: R4-22(a) render for trap-state probe refused\n' >&2; failures=$((failures + 1)); }
unset -f rm
_ret_last="$(tail -1 "$T/rm-trap-state.log" 2>/dev/null || true)"
check 'R4-22(a) EXIT trap still installed during RETURN-handler rm' test "$_ret_last" == 'EXIT-INSTALLED'
# Same ordering in the client renderer (its RETURN trap has the same shape).
: > "$T/rm-trap-state.log"
rm() {
    local _a
    for _a in "$@"; do
        case "$_a" in *.A-Box-xhttp-cdn-client.*)
            if [[ -n "$(trap -p EXIT 2>/dev/null || true)" ]]; then printf 'EXIT-INSTALLED\n' >> "$T/rm-trap-state.log"; else printf 'EXIT-CLEARED\n' >> "$T/rm-trap-state.log"; fi
            ;;
        esac
    done
    command rm "$@"
}
abox_render_xhttp_cdn_client "$DOMAIN" "$T/out/client-ret.json" "cdn" >"$T/retc.out" 2>"$T/retc.err" || { printf 'FAIL: R4-22(a) client render for trap-state probe refused\n' >&2; failures=$((failures + 1)); }
unset -f rm
_retc_last="$(tail -1 "$T/rm-trap-state.log" 2>/dev/null || true)"
check 'R4-22(a) client: EXIT trap still installed during RETURN-handler rm' test "$_retc_last" == 'EXIT-INSTALLED'

# ============ R4-22(a): tmp_out must be explicitly initialised ============
# `local tmp_out` without an initializer inherits a caller's tmp_out
# when `shopt -s localvar_inherit` is set, so the traps' ${tmp_out:-}
# could delete a caller-owned path before mktemp assigns it. Probe:
# with localvar_inherit on and a caller tmp_out pointing at a sentinel
# file, force an early return AFTER the traps are installed but BEFORE
# tmp_out is assigned (cert snapshot mktemp fails: out dir missing).
# The RETURN trap must not delete the sentinel.
printf 'SENTINEL\n' > "$T/sentinel.txt"
(
    trap - EXIT  # subshells inherit the fixture EXIT trap (rm -rf $T)
    shopt -s localvar_inherit
    tmp_out="$T/sentinel.txt"
    abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$T/no-such-dir/out.json" >"$T/sentinel.out" 2>"$T/sentinel.err"
    printf '%s\n' "$?" > "$T/sentinel.rc"
) 2>/dev/null
_sentinel_rc="$(cat "$T/sentinel.rc" 2>/dev/null || true)"
check 'R4-22(a) tmp_out init: early return rc 1' test "$_sentinel_rc" == 1
check 'R4-22(a) tmp_out init: caller sentinel NOT deleted by traps' test -f "$T/sentinel.txt"
# Same for the client renderer (its tmp_out is also uninitialised).
printf 'SENTINEL\n' > "$T/sentinel-c.txt"
(
    trap - EXIT  # subshells inherit the fixture EXIT trap (rm -rf $T)
    shopt -s localvar_inherit
    tmp_out="$T/sentinel-c.txt"
    abox_render_xhttp_cdn_client "$DOMAIN" "$T/no-such-dir/client.json" "cdn" >"$T/sentinel-c.out" 2>"$T/sentinel-c.err"
    printf '%s\n' "$?" > "$T/sentinel-c.rc"
) 2>/dev/null
_sentinel_crc="$(cat "$T/sentinel-c.rc" 2>/dev/null || true)"
check 'R4-22(a) client tmp_out init: early return rc 1' test "$_sentinel_crc" == 1
check 'R4-22(a) client tmp_out init: caller sentinel NOT deleted by traps' test -f "$T/sentinel-c.txt"

# ============ R4-22(c): both forwarders must forward $? to the saved action ============
# A saved EXIT action recording $? must see the original exit code, not
# 0 (errexit on) or 1 (errexit off) -- the old body ran `[[ -n $_e ]] &&
# set -e` between `(exit $_rc)` and the eval, clobbering $?. Cover both
# forwarders, errexit on/off, original exits 0 and 37, and two sequential
# calls (each variant is its own subshell: install the forwarder for a
# recorded action, exit with the code, read the log).
# F-S1-01 (20261201, GPT-arbitrated): the SNI forwarder variants run
# in a REAL child process (bash driver script), i.e. an owner shell
# (BASHPID == $$), NOT a ( ) subshell. A forwarder installed in a
# subshell must never execute a saved caller EXIT action (T15i), so
# the old ( ) harness asserted a contract F-S1-01 deliberately
# removed; the $?-forwarding contract itself still holds in the owner
# shell and is what the SNI cases pin. The CDN forwarder has no
# BASHPID guard, so its variants stay in ( ) subshells as before
# (the resulting SNI/CDN asymmetry is accepted: a CDN change would
# need its own evidence of a caller action being replayed where it
# should not be).
cat > "$T/fwd-driver.sh" <<'DRIVER_EOF'
#!/usr/bin/env bash
# args: <fw: sni|cdn> <errexit: on|off> <exitcode> <logfile> <T>
set -u
_fw="$1"; _e="$2"; _code="$3"; FWDRC_LOG="$4"; export FWDRC_LOG
T="$5"
for _f in "$T"/fn-*.sh; do source "$_f" 2>/dev/null || true; done
_SNI_AUTO_EXIT_STACK=(); _SNI_AUTO_EXIT_STACK_N=0
_CDN_EXIT_STACK=(); _CDN_EXIT_STACK_N=0
record_rc() { printf '%s\n' "$?" >> "$FWDRC_LOG"; }
: > "$FWDRC_LOG"
[[ "$_e" == on ]] && set -e || set +e
trap 'record_rc' EXIT
_entry=$(trap -p EXIT); trap - EXIT
if [[ "$_fw" == sni ]]; then
    _SNI_AUTO_EXIT_STACK_N=1; _SNI_AUTO_EXIT_STACK[1]="$_entry"
    _sni_auto_install_fwd_exit 1
else
    _CDN_EXIT_STACK_N=1; _CDN_EXIT_STACK[1]="$_entry"
    _cdn_install_fwd_exit 1
fi
exit "$_code"
DRIVER_EOF
chmod 755 "$T/fwd-driver.sh"
record_rc() { printf '%s\n' "$?" >> "$FWDRC_LOG"; }
_fwd_rc_case() { # <fw: sni|cdn> <errexit: on|off> <exitcode>
    local _fw="$1" _e="$2" _code="$3"
    FWDRC_LOG="$T/fwd-rc-$_fw-$_e-$_code.log"; export FWDRC_LOG
    : > "$FWDRC_LOG"
    if [[ "$_fw" == sni ]]; then
        # Owner-shell child (F-S1-01): the forwarder must run there.
        bash "$T/fwd-driver.sh" "$_fw" "$_e" "$_code" "$FWDRC_LOG" "$T" >"$T/fwd-out.txt" 2>"$T/fwd-err.txt"
    else
    (
        trap - EXIT  # subshells inherit the fixture EXIT trap (rm -rf $T)
        [[ "$_e" == on ]] && set -e || set +e
        trap 'record_rc' EXIT
        _entry=$(trap -p EXIT); trap - EXIT
        _CDN_EXIT_STACK=(); _CDN_EXIT_STACK_N=0
        _CDN_EXIT_STACK_N=1; _CDN_EXIT_STACK[1]="$_entry"
        _cdn_install_fwd_exit 1
        exit "$_code"
    ) >"$T/fwd-out.txt" 2>"$T/fwd-err.txt"
    fi
    check "R4-22(c) $_fw forwarder: action sees \$?=$_code (errexit $_e)" grep -qx "$_code" "$FWDRC_LOG"
}
for _fw in sni cdn; do
    for _e in on off; do
        for _code in 0 37; do
            _fwd_rc_case "$_fw" "$_e" "$_code"
        done
    done
done
# Two sequential calls: the stack must pop each consumed entry, so a
# second forwarder in the same shell still forwards its own rc.
# Runs in a REAL child process (owner shell, F-S1-01 -- see the
# R4-22(c) note above), not a ( ) subshell.
cat > "$T/fwd-seq-driver.sh" <<'DRIVER_EOF'
#!/usr/bin/env bash
set -u
T="$1"
for _f in "$T"/fn-*.sh; do source "$_f" 2>/dev/null || true; done
_SNI_AUTO_EXIT_STACK=(); _SNI_AUTO_EXIT_STACK_N=0
record_rc() { printf '%s\n' "$?" >> "$FWDRC_LOG"; }
FWDRC_LOG="$T/fwd-seq.log"; export FWDRC_LOG
: > "$FWDRC_LOG"
trap 'record_rc' EXIT
_e1=$(trap -p EXIT); trap - EXIT
_SNI_AUTO_EXIT_STACK_N=1; _SNI_AUTO_EXIT_STACK[1]="$_e1"
_sni_auto_install_fwd_exit 1
# A second, independent forwarder call in the same shell (fresh stack
# entry, different rc) must also forward correctly.
_sni_auto_fwd_exit 1 37
printf 'SEQ-DONE\n' >> "$FWDRC_LOG"
DRIVER_EOF
chmod 755 "$T/fwd-seq-driver.sh"
bash "$T/fwd-seq-driver.sh" "$T" >"$T/fwd-seq.out" 2>"$T/fwd-seq.err"
_seq_first="$(head -1 "$T/fwd-seq.log" 2>/dev/null || true)"
check 'R4-22(c) sequential forwarder calls: first call forwards rc 37' test "$_seq_first" == 37
# The consumed entry must be popped: calling the same index again must
# be a no-op (no second record).
_seq_lines="$(grep -c '^37$' "$T/fwd-seq.log" 2>/dev/null || true)"
check 'R4-22(c) popped entry is not replayed (exactly one 37 record)' test "$_seq_lines" == 1

# ============ R4-22(e): RETURN must not fire on a helper return ============
# functrace / localvar_inherit are not used anywhere in src/ (verified
# below), so a RETURN trap installed by the renderer cannot fire when a
# called helper returns. Positive check: a validate stub records that
# the snapshots still exist when it returns; the render then succeeds,
# which proves jq read them after the validate return.
_validate_snap_ok=0
abox_validate_xhttp_cdn_cert() {
    if [[ -e "$2" && -e "$3" ]]; then _validate_snap_ok=1; else _validate_snap_ok=0; fi
    return 0
}
abox_render_xhttp_cdn_inbound "$DOMAIN" "$T/A.pem" "$T/kA.key" "$T/out/inbound-e.json" >"$T/e.out" 2>"$T/e.err"
_e_rc=$?
check 'R4-22(e) render with validate stub succeeds' test "$_e_rc" == 0
check 'R4-22(e) snapshots existed at validate return' test "$_validate_snap_ok" == 1
unset -f abox_validate_xhttp_cdn_cert
# The codebase must not set functrace / localvar_inherit (else the
# RETURN-inheritance concern would be live, not theoretical).
check 'R4-22(e) no functrace (set -T) in src/' test "$(grep -rn 'set -T\|functrace' "$_root/src/" 2>/dev/null | wc -l)" == 0
check 'R4-22(e) no localvar_inherit in src/' test "$(grep -rn 'localvar_inherit' "$_root/src/" 2>/dev/null | wc -l)" == 0

if (( failures == 0 )); then printf 'ALL B3-R4-GPT CHECKS PASS\n'; exit 0; fi
printf 'fx-b3-r4-gpt: %s FAILURES\n' "$failures" >&2
exit 1
