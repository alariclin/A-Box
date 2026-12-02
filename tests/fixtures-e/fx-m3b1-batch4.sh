#!/usr/bin/env bash
# M3-B1 Batch 4 fix verification (20261130): P0-1 P0-2 P0-3 P0-7
# P1-15 P1-16 P1-17 P1-18 (generated firewall restore script).
# Asserts FIXED behaviour of the REAL generated-script functions
# (rendered by write_abox_firewall_restore_script from the built
# install.sh, extracted via load_fw_funcs) and of the full generated
# script run in a child bash with mock iptables (never the host
# firewall). Run via tests/fixtures-e/fx-run-all.sh or standalone
# after `bash build.sh`. Exits non-zero on any failure.
# Modelling mirrors the phase-1 repro fixtures (t06/t10/t11).
# /etc/ddr snapshots are seeded for the BASELINE build (which reads
# them); the FIXED build reads the snapshots beside the script
# (P1-17). /etc/ddr is created only if absent and removed again only
# if this fixture created it.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/m3b1-batch4.XXXXXX)"; chmod 755 "$T"
ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"; chmod 755 "$ABOX_DIR" "$T"
export ABOX_DIR T
MSGLOG="$T/msg.log"; : > "$MSGLOG"; SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
DDR_CREATED=0
if [[ ! -e /etc/ddr ]]; then mkdir -p /etc/ddr; DDR_CREATED=1; fi
trap 'command rm -rf -- "$T" 2>/dev/null; command rm -f -- /run/A-Box-firewall-restore.lock /run/A-Box-firewall-reorder.lock /run/A-Box-firewall-restore-backup.* /run/A-Box-firewall-restore-clamped.* /run/A-Box-firewall-restore-rollback.* /run/A-Box-firewall-restore-live.* /run/A-Box-firewall-restore-cmp.* 2>/dev/null; [[ "$DDR_CREATED" == 1 ]] && command rm -rf -- /etc/ddr; true' EXIT

PASS=0; FAIL=0
ok() { # ok <label> <command...>
    local _label="$1"; shift
    if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label"; fi
}
ok_rc() { # ok_rc <label> <want> <got>
    if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "PASS: $1 (rc=$3)";
    else FAIL=$((FAIL+1)); echo "FAIL: $1 (want rc=$2 got rc=$3)"; fi
}
ok_str() { # ok_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then PASS=$((PASS+1)); echo "PASS: $_label";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (missing [$_str] in $_file)"; fi
}
ok_not_str() { # ok_not_str <label> <file> <fixed-string>
    local _label="$1" _file="$2" _str="$3"
    if grep -Fq -- "$_str" "$_file" 2>/dev/null; then FAIL=$((FAIL+1)); echo "FAIL: $_label (unexpected [$_str] in $_file)";
    else PASS=$((PASS+1)); echo "PASS: $_label"; fi
}
ok_count() { # ok_count <label> <file> <fixed-string> <want-count>
    local _label="$1" _file="$2" _str="$3" _want="$4" _got
    _got=$(grep -Fc -- "$_str" "$_file" 2>/dev/null || true)
    if [[ "$_got" == "$_want" ]]; then PASS=$((PASS+1)); echo "PASS: $_label (count=$_got)";
    else FAIL=$((FAIL+1)); echo "FAIL: $_label (want count=$_want got $_got)"; fi
}

# ---- extract the real 04 module from the built install.sh ----
S=$(grep -n '^managed_auxiliary_paths() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
E=$(grep -n '^save_firewall_rules() {' "$INSTALL_SH" | head -1 | cut -d: -f1)
[[ -n "$S" && -n "$E" ]] || { fx_fail 'cannot locate 04 module range in install.sh'; exit 1; }
E=$((E - 1))
sed -n "${S},${E}p" "$INSTALL_SH" > "$T/mod04.sh"
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/mod04.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tprintf() { printf 'tprintf:%s' "$*"; }
tr_msg() { printf 'tr_msg:%s' "$*"; }
die() { printf 'DIE: %s\n' "$*" >> "$MSGLOG"; exit 1; }
is_yes() { case "${1:-}" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac; }

# ---- mock iptables (state-file backed; never the host firewall) ----
# Adapted from the phase-1 mock (m3/fixtures/mock-iptables.sh) with two
# controlled hooks: SAVE_COUNT_MODE=1 makes iptables-save return the
# fixed pre-op save on its FIRST call and the live state afterwards
# (P0-3: the backup predates the concurrent rule); INJECT_F2=1 makes a
# failing --noflush restore first append a concurrent foreign rule F2
# to the live chain (P0-3: another manager adds a rule mid-leg).
mock_ipt_init() { # mock_ipt_init <dir> [filter-policy]
    MOCK_DIR="$1"
    mkdir -p "$MOCK_DIR/restore-inputs"
    : > "$MOCK_DIR/calls.log"
    printf -- '-P INPUT %s\n' "${2:-ACCEPT}" > "$MOCK_DIR/filter.txt"
    printf -- '-P PREROUTING ACCEPT\n' > "$MOCK_DIR/nat.txt"
    printf '0\n' > "$MOCK_DIR/restore-count"
    export MOCK_DIR
}
_mock_norm() { # _mock_norm <line>
    local _l="$1"
    _l="${_l#-A INPUT }"; _l="${_l#-A PREROUTING }"
    _l="${_l//\"/}"
    printf '%s' "$_l" | tr -s ' '
}
_mock_table_file() { case "$1" in INPUT) printf '%s/filter.txt' "$MOCK_DIR" ;; PREROUTING) printf '%s/nat.txt' "$MOCK_DIR" ;; *) printf '%s/filter.txt' "$MOCK_DIR" ;; esac; }
_mock_policy() { awk '/^-P / {print $3; exit}' "$1"; }
iptables() {
    local -a _a=("$@") _rest=()
    printf 'IPT:%s\n' "$*" >> "$MOCK_DIR/calls.log"
    [[ "${_a[0]:-}" == "-w" ]] && _a=("${_a[@]:1}")
    local _table=filter _op='' _chain='' _i=0
    while (( _i < ${#_a[@]} )); do
        case "${_a[_i]}" in
            -t) _table="${_a[_i+1]}"; _i=$(( _i + 2 )) ;;
            *) break ;;
        esac
    done
    _rest=("${_a[@]:_i}")
    _op="${_rest[0]:-}"
    case "$_op" in
        --version) printf 'iptables v1.8.7 (legacy)\n'; return 0 ;;
        -S)
            _chain="${_rest[1]:-INPUT}"
            cat -- "$(_mock_table_file "$_chain")"
            return 0 ;;
        -D)
            _chain="${_rest[1]:-INPUT}"
            local _f _spec _norm _found=0 _line
            _f="$(_mock_table_file "$_chain")"
            _spec="$(_mock_norm "${_rest[*]:2}")"
            local _tmp="$MOCK_DIR/.del.tmp"; : > "$_tmp"
            while IFS= read -r _line; do
                if (( _found == 0 )) && [[ "$_line" == -A* ]] && [[ "$(_mock_norm "$_line")" == "$_spec" ]]; then
                    _found=1; continue
                fi
                printf '%s\n' "$_line" >> "$_tmp"
            done < "$_f"
            mv -- "$_tmp" "$_f"
            (( _found == 1 )) ;;
        -I)
            _chain="${_rest[1]:-INPUT}"
            local _n="${_rest[2]}" _f _spec _tmp _ln=0 _ins=0
            _f="$(_mock_table_file "$_chain")"
            _spec="${_rest[*]:3}"
            _tmp="$MOCK_DIR/.ins.tmp"; : > "$_tmp"
            while IFS= read -r _line; do
                if [[ "$_line" == -A* ]]; then
                    _ln=$(( _ln + 1 ))
                    if (( _ins == 0 && _ln == _n )); then
                        printf -- '-A %s %s\n' "$_chain" "$_spec" >> "$_tmp"; _ins=1
                    fi
                fi
                printf '%s\n' "$_line" >> "$_tmp"
            done < "$_f"
            (( _ins == 0 )) && printf -- '-A %s %s\n' "$_chain" "$_spec" >> "$_tmp"
            mv -- "$_tmp" "$_f"
            return 0 ;;
        -P)
            _chain="${_rest[1]:-INPUT}"
            local _f _tmp _done=0 _line
            _f="$(_mock_table_file "$_chain")"
            _tmp="$MOCK_DIR/.pol.tmp"; : > "$_tmp"
            while IFS= read -r _line; do
                if [[ "$_line" == -P* ]]; then printf -- '-P %s %s\n' "$_chain" "${_rest[2]}" >> "$_tmp"; _done=1; continue; fi
                printf '%s\n' "$_line" >> "$_tmp"
            done < "$_f"
            (( _done == 0 )) && printf -- '-P %s %s\n' "$_chain" "${_rest[2]}" >> "$_tmp"
            mv -- "$_tmp" "$_f"
            return 0 ;;
        -C)
            _chain="${_rest[1]:-INPUT}"
            local _f _spec _line
            _f="$(_mock_table_file "$_chain")"
            _spec="$(_mock_norm "${_rest[*]:2}")"
            while IFS= read -r _line; do
                [[ "$_line" == -A* ]] && [[ "$(_mock_norm "$_line")" == "$_spec" ]] && return 0
            done < "$_f"
            return 1 ;;
        *) return 0 ;;
    esac
}
_mock_save_live() {
    local _pol _line
    _pol="$(_mock_policy "$MOCK_DIR/filter.txt")"
    printf '*filter\n:INPUT %s [0:0]\n' "$_pol"
    while IFS= read -r _line; do [[ "$_line" == -A* ]] && printf '%s\n' "$_line"; done < "$MOCK_DIR/filter.txt"
    printf 'COMMIT\n'
    _pol="$(_mock_policy "$MOCK_DIR/nat.txt")"
    printf '*nat\n:PREROUTING %s [0:0]\n' "$_pol"
    while IFS= read -r _line; do [[ "$_line" == -A* ]] && printf '%s\n' "$_line"; done < "$MOCK_DIR/nat.txt"
    printf 'COMMIT\n'
    return 0
}
iptables-save() {
    printf 'IPT-SAVE\n' >> "$MOCK_DIR/calls.log"
    if [[ "${SAVE_COUNT_MODE:-0}" == 1 ]]; then
        local _n; _n=$(cat "$T/save-count"); _n=$(( _n + 1 )); printf '%s\n' "$_n" > "$T/save-count"
        if (( _n == 1 )) && [[ -f "$MOCK_DIR/save-fixed.txt" ]]; then cat -- "$MOCK_DIR/save-fixed.txt"; return 0; fi
        _mock_save_live; return 0
    fi
    if [[ -f "$MOCK_DIR/save-fixed.txt" ]]; then cat -- "$MOCK_DIR/save-fixed.txt"; return 0; fi
    _mock_save_live; return 0
}
_mock_restore_apply() { # _mock_restore_apply <input-file> <mode:append|replace>
    local _in="$1" _mode="$2" _table='' _line _pol
    while IFS= read -r _line; do
        case "$_line" in
            '*filter') _table=filter ;;
            '*nat') _table=nat ;;
            COMMIT) _table='' ;;
            :INPUT\ *) _pol="${_line#:INPUT }"; _pol="${_pol%% *}"; [[ "$_mode" == replace ]] && sed -i "s/^-P INPUT .*/-P INPUT $_pol/" "$MOCK_DIR/filter.txt" ;;
            :PREROUTING\ *) _pol="${_line#:PREROUTING }"; _pol="${_pol%% *}"; [[ "$_mode" == replace ]] && sed -i "s/^-P PREROUTING .*/-P PREROUTING $_pol/" "$MOCK_DIR/nat.txt" ;;
            -A\ *)
                case "$_table" in
                    filter) if [[ "$_mode" == replace ]]; then printf '%s\n' "$_line" >> "$MOCK_DIR/.rb-filter.tmp"; else printf '%s\n' "$_line" >> "$MOCK_DIR/filter.txt"; fi ;;
                    nat) if [[ "$_mode" == replace ]]; then printf '%s\n' "$_line" >> "$MOCK_DIR/.rb-nat.tmp"; else printf '%s\n' "$_line" >> "$MOCK_DIR/nat.txt"; fi ;;
                esac ;;
        esac
    done < "$_in"
    if [[ "$_mode" == replace ]]; then
        { grep -m1 '^-P ' "$MOCK_DIR/filter.txt"; cat "$MOCK_DIR/.rb-filter.tmp" 2>/dev/null; } > "$MOCK_DIR/filter.txt.new" && mv "$MOCK_DIR/filter.txt.new" "$MOCK_DIR/filter.txt"
        { grep -m1 '^-P ' "$MOCK_DIR/nat.txt"; cat "$MOCK_DIR/.rb-nat.tmp" 2>/dev/null; } > "$MOCK_DIR/nat.txt.new" && mv "$MOCK_DIR/nat.txt.new" "$MOCK_DIR/nat.txt"
        rm -f "$MOCK_DIR/.rb-filter.tmp" "$MOCK_DIR/.rb-nat.tmp"
    fi
}
iptables-restore() {
    printf 'IPT-RESTORE:%s\n' "$*" >> "$MOCK_DIR/calls.log"
    local _n _in _has_test=0 _has_noflush=0 _a
    for _a in "$@"; do [[ "$_a" == "--test" ]] && _has_test=1; [[ "$_a" == "--noflush" ]] && _has_noflush=1; done
    # --version answers without reading stdin (like the real binary);
    # every other invocation reads the payload from stdin.
    for _a in "$@"; do [[ "$_a" == "--version" ]] && { printf 'iptables-restore v1.8.7 (legacy)\n'; return 0; }; done
    _n=$(cat "$MOCK_DIR/restore-count"); _n=$(( _n + 1 )); printf '%s\n' "$_n" > "$MOCK_DIR/restore-count"
    _in="$MOCK_DIR/restore-inputs/$_n"; cat > "$_in"
    if [[ "${INJECT_F2:-0}" == 1 ]] && (( _has_noflush == 1 )) && (( _has_test == 0 )); then
        printf -- '-A INPUT -s 192.0.2.2 -j ACCEPT -m comment --comment "F2"\n' >> "$MOCK_DIR/filter.txt"
    fi
    case "${MOCK_MODE:-happy}" in
        restore-fail)
            (( _has_test == 1 )) && return 0
            return 1 ;;
        rollback-ok)
            (( _has_test == 1 )) && return 0
            (( _has_noflush == 1 )) && return 1
            _mock_restore_apply "$_in" replace
            # RES-LEG1 (P0-3c): a concurrent rule added after the
            # flush's table processing survives the flush. Fires
            # once per mock dir (a second flush apply must not
            # re-add it and mask a wipe).
            if [[ "${INJECT_F2_AFTER_FLUSH:-0}" == 1 && ! -e "$MOCK_DIR/.f2-after-flush-fired" ]]; then
                : > "$MOCK_DIR/.f2-after-flush-fired"
                printf -- '-A INPUT -s 192.0.2.2 -j ACCEPT -m comment --comment "F2"\n' >> "$MOCK_DIR/filter.txt"
            fi
            return 0 ;;
        rollback-partial)
            # M3-P0-2 (20261130): a failed flush-restore that already
            # committed the tables (iptables-restore is not atomic
            # across tables): apply, then report failure, so the
            # clamp is gone while _rb_ok stays 0. --noflush applies
            # (the main leg) fail without applying, as in
            # restore-fail.
            (( _has_test == 1 )) && return 0
            (( _has_noflush == 1 )) && return 1
            _mock_restore_apply "$_in" replace
            # RES-LEG1 (P0-3d): a concurrent rule added after a
            # failed first flush attempt, before the retry. Fires
            # once per mock dir: the retry (attempt 2) must wipe
            # it on the baseline, proving the retry ran unguarded.
            if [[ "${INJECT_F2_AFTER_FAIL:-0}" == 1 && ! -e "$MOCK_DIR/.f2-after-fail-fired" ]]; then
                : > "$MOCK_DIR/.f2-after-fail-fired"
                printf -- '-A INPUT -s 192.0.2.2 -j ACCEPT -m comment --comment "F2"\n' >> "$MOCK_DIR/filter.txt"
            fi
            return 1 ;;
        *) # happy: --test ok; --noflush appends; flush replaces
            (( _has_test == 1 )) && return 0
            if (( _has_noflush == 1 )); then _mock_restore_apply "$_in" append; else _mock_restore_apply "$_in" replace; fi
            return 0 ;;
    esac
}
ip6tables() {
    printf 'IP6T:%s\n' "$*" >> "$MOCK_DIR/calls.log"
    [[ "${1:-}" == "-w" ]] && shift
    case "${1:-}" in
        --version) printf 'ip6tables v1.8.7 (legacy)\n'; return 0 ;;
        # M3-P0-7b/P1-18 (20261130): IP6T_S_OK=1 makes -S answer, so a
        # test can drive the v6 preflight that needs a usable query.
        # Default 0 keeps the historical "unusable" behaviour.
        -S) [[ "${IP6T_S_OK:-0}" == 1 ]] && return 0; return 1 ;;
        *) return 1 ;; # unusable: every query/apply fails
    esac
}
ip() { printf 'IP-CMD:%s\n' "$*" >> "$MOCK_DIR/calls.log"; return 1; }

# ---- render + extract the generated restore script's functions ----
load_fw_funcs() { # load_fw_funcs <gen-dir>
    local _gen="$1"
    local _script="$_gen/firewall_restore.sh" _out="$_gen/fw-funcs.sh"
    local _a0 _a1 _b0 _b1 _f
    ABOX_DIR="$_gen"
    write_abox_firewall_restore_script || { echo 'FW-FUNCS: render failed' >&2; return 1; }
    _a0=$(grep -n '^read_ip_pref() {' "$_script" | cut -d: -f1)
    _a1=$(grep -n '^# D1: whole-restore lock' "$_script" | cut -d: -f1)
    _b0=$(grep -n '^snapshot_owned() {' "$_script" | cut -d: -f1)
    [[ -z "$_b0" ]] && _b0=$(grep -n '^snapshot_valid() {' "$_script" | cut -d: -f1)
    _b1=$(grep -n '^# D1: validate before deleting' "$_script" | cut -d: -f1)
    [[ -n "$_a0" && -n "$_a1" && -n "$_b0" && -n "$_b1" ]] || { echo 'FW-FUNCS: markers not found' >&2; return 1; }
    _a1=$(( _a1 - 1 )); _b1=$(( _b1 - 1 ))
    { sed -n "${_a0},${_a1}p" "$_script"; sed -n "${_b0},${_b1}p" "$_script"; } > "$_out"
    bash -n "$_out" || { echo 'FW-FUNCS: syntax check failed' >&2; return 1; }
    # shellcheck disable=SC1090
    source "$_out" || { echo 'FW-FUNCS: source failed' >&2; return 1; }
    for _f in reorder_plain_accepts reorder_policy restore_one clean_chain _fw_restore_leg snapshot_valid snapshot_test_valid; do
        type "$_f" >/dev/null 2>&1 || { echo "FW-FUNCS: $_f not defined after extract" >&2; return 1; }
    done
    FW_FUNCS_FILE="$_out"
    export FW_FUNCS_FILE
    return 0
}
mock_ipt_init "$T/mock"
if ! load_fw_funcs "$T/gen"; then echo 'FATAL: load_fw_funcs failed'; exit 1; fi
echo "fw-funcs loaded from $FW_FUNCS_FILE"
HAVE_SNAPSHOT_OWNED=0
type snapshot_owned >/dev/null 2>&1 && HAVE_SNAPSHOT_OWNED=1
echo "HAVE_SNAPSHOT_OWNED=$HAVE_SNAPSHOT_OWNED"
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2

echo '=== P1-15: restore_one retries EVERY apply failure as though -w were unsupported ==='
# Fake restore backend: answers --version per FAKE_W_RC, records each
# apply, commits per table, and (FAKE_FAIL_AT_NAT=1) fails the first
# apply as soon as the *nat table starts (filter already committed).
printf '0\n' > "$T/fake-count"; : > "$T/committed.txt"; : > "$T/committed-nat.txt"
fake_restore_impl() {
    printf 'FAKE:%s\n' "$*" >> "$SPY"
    if [[ "${1:-}" == "-w" && "${2:-}" == "--version" ]]; then
        return "${FAKE_W_RC:-0}"
    fi
    if [[ "${1:-}" == "-w" ]] && [[ "${FAKE_W_RC:-0}" == 1 ]]; then
        return 1 # -w unsupported: fail before touching the payload
    fi
    local _n _in _table='' _line
    _n=$(cat "$T/fake-count"); _n=$(( _n + 1 )); printf '%s\n' "$_n" > "$T/fake-count"
    _in="$T/fake-in-$_n"; cat > "$_in"
    while IFS= read -r _line; do
        case "$_line" in
            '*filter') _table=filter ;;
            '*nat') _table=nat ;;
            COMMIT) _table='' ;;
            -A\ *)
                if [[ "$_table" == filter ]]; then printf '%s\n' "$_line" >> "$T/committed.txt";
                elif [[ "$_table" == nat ]]; then printf '%s\n' "$_line" >> "$T/committed-nat.txt"; fi ;;
        esac
        if [[ "${FAKE_FAIL_AT_NAT:-0}" == 1 ]] && (( _n == 1 )) && [[ "$_line" == '*nat' ]]; then return 1; fi
    done < "$_in"
    return 0
}
# Two names for the same backend: _iptables_probe_w caches -w support
# per command name, so 15a (-w supported) and 15b (-w unsupported)
# must use different names or the 15a cache would poison 15b.
fake_restore_a() { fake_restore_impl "$@"; }
fake_restore_b() { fake_restore_impl "$@"; }
cat > "$T/restore15.txt" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.0.1:443
COMMIT
EOF
FAKE_W_RC=0; FAKE_FAIL_AT_NAT=1
printf '0\n' > "$T/fake-count"; : > "$T/committed.txt"; : > "$T/committed-nat.txt"
restore_one "$T/restore15.txt" fake_restore_a > "$T/p115a.out" 2>&1; _rc=$?
ok_rc 'P1-15a apply failing at the second table returns 1' 1 "$_rc"
ok_count 'P1-15a exactly one apply call (no blind retry)' "$SPY" '--noflush' 1
_nf=$(grep -c 'dport 443 -j ACCEPT' "$T/committed.txt" 2>/dev/null || true)
if [[ "$_nf" == 1 ]]; then PASS=$((PASS+1)); echo 'PASS: P1-15a filter rule committed once';
else FAIL=$((FAIL+1)); echo "FAIL: P1-15a filter rule commits=$_nf, expected 1"; fi
_nn=$(grep -c 'DNAT' "$T/committed-nat.txt" 2>/dev/null || true)
if [[ "$_nn" == 0 ]]; then PASS=$((PASS+1)); echo 'PASS: P1-15a nat rule never committed';
else FAIL=$((FAIL+1)); echo "FAIL: P1-15a nat rule commits=$_nn, expected 0"; fi
FAKE_W_RC=1; FAKE_FAIL_AT_NAT=0
printf '0\n' > "$T/fake-count"; : > "$T/committed.txt"; : > "$T/committed-nat.txt"; : > "$SPY"
restore_one "$T/restore15.txt" fake_restore_b > "$T/p115b.out" 2>&1; _rc=$?
ok_rc 'P1-15b -w unsupported still succeeds via a single no-w apply' 0 "$_rc"
ok_count 'P1-15b exactly one apply call' "$SPY" '--noflush' 1
ok_not_str 'P1-15b the single apply ran without -w' "$SPY" 'FAKE:-w --noflush'
_nf=$(grep -c 'dport 443 -j ACCEPT' "$T/committed.txt" 2>/dev/null || true)
if [[ "$_nf" == 1 ]]; then PASS=$((PASS+1)); echo 'PASS: P1-15b filter rule committed once';
else FAIL=$((FAIL+1)); echo "FAIL: P1-15b filter rule commits=$_nf, expected 1"; fi

echo '=== P0-1: reorder_plain_accepts mistakes the temporary clamp for the terminal rule ==='
: > "$MOCK_DIR/calls.log"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -j DROP -m comment --comment "A-Box-restore-clamp"
-A INPUT -s 1.2.3.4 -p tcp -m tcp --dport 443 -j DROP
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
EOF
reorder_plain_accepts iptables > "$T/p01a.out" 2>&1; _rc=$?
ok_rc 'P0-1a reorder_plain_accepts rc' 0 "$_rc"
_iptables_do iptables -D INPUT -j DROP -m comment --comment "A-Box-restore-clamp" >/dev/null 2>&1
cp -- "$MOCK_DIR/filter.txt" "$T/p01a-final.txt"
_accept_ln=$(grep -n 'A-Box-443-tcp.*-j ACCEPT' "$T/p01a-final.txt" | cut -d: -f1)
_deny_ln=$(grep -n '\-s 1.2.3.4' "$T/p01a-final.txt" | cut -d: -f1)
echo "accept_line=$_accept_ln deny_line=$_deny_ln"
if [[ -n "$_accept_ln" && -n "$_deny_ln" && "$_accept_ln" -gt "$_deny_ln" ]]; then
    PASS=$((PASS+1)); echo 'PASS: P0-1a managed ACCEPT stays after the foreign source-specific deny'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P0-1a ACCEPT ended up before the foreign deny (deny shadowed)'
fi
ok_not_str 'P0-1a no insert at terminal_idx=1 (the clamp)' "$MOCK_DIR/calls.log" '-I INPUT 1 -p tcp -m tcp --dport 443'
: > "$MOCK_DIR/calls.log"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -j DROP -m comment --comment "A-Box-restore-clamp"
-A INPUT -j DROP
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
EOF
reorder_plain_accepts iptables > "$T/p01b.out" 2>&1; _rc=$?
ok_rc 'P0-1b control: reorder with a real terminal DROP rc' 0 "$_rc"
_iptables_do iptables -D INPUT -j DROP -m comment --comment "A-Box-restore-clamp" >/dev/null 2>&1
cp -- "$MOCK_DIR/filter.txt" "$T/p01b-final.txt"
_accept_ln=$(grep -n 'A-Box-443-tcp.*-j ACCEPT' "$T/p01b-final.txt" | cut -d: -f1)
_drop_ln=$(grep -n '^-A INPUT -j DROP$' "$T/p01b-final.txt" | cut -d: -f1)
echo "accept_line=$_accept_ln drop_line=$_drop_ln"
if [[ -n "$_accept_ln" && -n "$_drop_ln" && "$_accept_ln" -lt "$_drop_ln" ]]; then
    PASS=$((PASS+1)); echo 'PASS: P0-1b control: ACCEPT still moves before a real terminal DROP'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P0-1b control: ACCEPT did not move before the real terminal DROP'
fi
ok_str 'P0-1b control: insert at terminal_idx=2 (the real DROP, not the clamp)' "$MOCK_DIR/calls.log" '-I INPUT 2 -p tcp -m tcp --dport 443'

echo '=== P1-16: reorder_policy DROP-pair scan recognises only plain ports, not ranges ==='
# M3-P1-16 (GPT arbitration, 20261130): the old test seeded an
# already-ordered WL-before-DROP pair and stubbed reorder_one, so it
# proved dispatch, not ordering. Seed a MISORDERED pair (DROP before
# WL) and run the REAL reorder, then read the resulting mock chain.
: > "$SPY"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -p tcp -m tcp --dport 8000:8010 -m comment --comment "A-Box-8000:8010-tcp-DROP" -j DROP
-A INPUT -p tcp -m tcp --dport 8000:8010 -m comment --comment "A-Box-8000:8010-tcp-WL" -j ACCEPT
EOF
reorder_policy iptables WL DROP > "$T/p116a.out" 2>&1; _rc=$?
ok_rc 'P1-16a range pair reorder_policy rc' 0 "$_rc"
_wl_ln=$(grep -n 'A-Box-8000:8010-tcp-WL' "$MOCK_DIR/filter.txt" | cut -d: -f1)
_dr_ln=$(grep -n 'A-Box-8000:8010-tcp-DROP' "$MOCK_DIR/filter.txt" | cut -d: -f1)
if [[ -n "$_wl_ln" && -n "$_dr_ln" && "$_wl_ln" -lt "$_dr_ln" ]]; then PASS=$((PASS+1)); echo 'PASS: P1-16a range WL moved before DROP in the live chain';
else FAIL=$((FAIL+1)); echo "FAIL: P1-16a range pair still misordered (WL=$_wl_ln DROP=$_dr_ln)"; fi
: > "$SPY"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP" -j DROP
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT
EOF
reorder_policy iptables WL DROP > "$T/p116b.out" 2>&1; _rc=$?
ok_rc 'P1-16b control plain-port reorder_policy rc' 0 "$_rc"
_wl_ln=$(grep -n 'A-Box-443-tcp-WL' "$MOCK_DIR/filter.txt" | cut -d: -f1)
_dr_ln=$(grep -n 'A-Box-443-tcp-DROP' "$MOCK_DIR/filter.txt" | cut -d: -f1)
if [[ -n "$_wl_ln" && -n "$_dr_ln" && "$_wl_ln" -lt "$_dr_ln" ]]; then PASS=$((PASS+1)); echo 'PASS: P1-16b control plain-port WL moved before DROP in the live chain';
else FAIL=$((FAIL+1)); echo "FAIL: P1-16b control plain-port pair still misordered (WL=$_wl_ln DROP=$_dr_ln)"; fi
command rm -f -- /run/A-Box-firewall-reorder.lock 2>/dev/null

echo '=== P0-7 (function level): snapshot_valid / snapshot_owned ==='
cat > "$T/snap-owned.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
COMMIT
EOF
cat > "$T/snap-foreign.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 203.0.113.0/24 -j ACCEPT -m comment --comment "FOREIGN-RULE"
COMMIT
EOF
cat > "$T/snap-mixed.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
-A INPUT -s 203.0.113.0/24 -j ACCEPT -m comment --comment "FOREIGN-RULE"
COMMIT
EOF
ln -s "$T/snap-owned.v4" "$T/snap-link.v4"
snapshot_valid "$T/snap-link.v4" > "$T/p07a.out" 2>&1; _rc=$?
ok_rc 'P0-7a snapshot_valid refuses a symlink to an owned snapshot' 1 "$_rc"
snapshot_valid "$T/snap-foreign.v4" > "$T/p07b.out" 2>&1; _rc=$?
ok_rc 'P0-7b snapshot_valid refuses a foreign snapshot (valid syntax, foreign comment)' 1 "$_rc"
if [[ "$HAVE_SNAPSHOT_OWNED" == 1 ]]; then
    PASS=$((PASS+1)); echo 'PASS: P0-7c snapshot_owned is defined'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P0-7c snapshot_owned is defined (missing: no ownership preflight)'
fi
if [[ "$HAVE_SNAPSHOT_OWNED" == 1 ]]; then
    snapshot_owned "$T/snap-link.v4" > "$T/p07d.out" 2>&1; _rc=$?
    ok_rc 'P0-7d snapshot_owned refuses the symlink' 1 "$_rc"
    snapshot_owned "$T/snap-foreign.v4" > "$T/p07d2.out" 2>&1; _rc=$?
    ok_rc 'P0-7d2 snapshot_owned refuses the foreign snapshot' 1 "$_rc"
else
    FAIL=$((FAIL+1)); echo 'FAIL: P0-7d snapshot_owned refuses the symlink (function missing)'
    FAIL=$((FAIL+1)); echo 'FAIL: P0-7d2 snapshot_owned refuses the foreign snapshot (function missing)'
fi
snapshot_valid "$T/snap-owned.v4" > "$T/p07e.out" 2>&1; _rc=$?
ok_rc 'P0-7e control: snapshot_valid accepts a legit owned snapshot' 0 "$_rc"
snapshot_valid "$T/snap-mixed.v4" > "$T/p07f.out" 2>&1; _rc=$?
ok_rc 'P0-7f snapshot_valid refuses a mixed snapshot (one foreign rule)' 1 "$_rc"

echo '=== P1-17: generated restore script hardcodes /etc/ddr snapshots ==='
GEN17="$T/gen17"; ABOX_DIR="$GEN17"
write_abox_firewall_restore_script > "$T/p117.out" 2>&1; _rc=$?
ok_rc 'P1-17 write_abox_firewall_restore_script rc' 0 "$_rc"
ok_not_str 'P1-17a generated script has no literal /etc/ddr/iptables.v4' "$GEN17/firewall_restore.sh" '/etc/ddr/iptables.v4'
ok_not_str 'P1-17b generated script has no literal /etc/ddr/iptables.v6' "$GEN17/firewall_restore.sh" '/etc/ddr/iptables.v6'
ok_str 'P1-17c snapshots resolve via dirname $0' "$GEN17/firewall_restore.sh" 'SNAP_V4="$(dirname "$0")/iptables.v4"'
# Functional: the ABOX_DIR snapshot carries port 444, the /etc/ddr
# snapshot carries port 445. Only the ABOX_DIR one may be applied.
cat > "$GEN17/iptables.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 444 -m comment --comment "A-Box-444-tcp" -j ACCEPT
COMMIT
EOF
cat > /etc/ddr/iptables.v4 <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 445 -m comment --comment "A-Box-445-tcp" -j ACCEPT
COMMIT
EOF
: > "$GEN17/iptables.v6"; : > /etc/ddr/iptables.v6
mock_ipt_init "$T/mock17"
export -f iptables iptables-save iptables-restore ip6tables ip
export -f _mock_norm _mock_table_file _mock_policy _mock_restore_apply _mock_save_live
MOCK_MODE=happy; SAVE_COUNT_MODE=0; INJECT_F2=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
bash "$GEN17/firewall_restore.sh" > "$T/gen17-out.txt" 2>&1; _rc17=$?
echo "P1-17 functional run rc=$_rc17 (fixed build: 1 via the P1-18 v6 refusal; baseline: 0)"
ok_str 'P1-17d functional: the ABOX_DIR snapshot (port 444) was applied' "$MOCK_DIR/filter.txt" 'A-Box-444-tcp'
ok_not_str 'P1-17e functional: the /etc/ddr snapshot (port 445) was NOT applied' "$MOCK_DIR/filter.txt" 'A-Box-445-tcp'
ABOX_DIR="$T/ddr"

# ---- full generated-script runs (child bash + mock iptables) ----
run_gen() { # run_gen <gen-script>
    bash "$1" > "$T/gen-out.txt" 2>&1
    echo $?
}
export -f iptables iptables-save iptables-restore ip6tables ip
export -f _mock_norm _mock_table_file _mock_policy _mock_restore_apply _mock_save_live
seed_owned_v4() { # seed_owned_v4 <gen-dir> : owned ACCEPT 443 snapshot at both paths
    cat > "$1/iptables.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
COMMIT
EOF
    cp -- "$1/iptables.v4" /etc/ddr/iptables.v4
    : > "$1/iptables.v6"; : > /etc/ddr/iptables.v6
}

echo '=== P0-2: failure tail deletes the head clamp regardless of _rb_ok ==='
GEN02="$T/gen02"; ABOX_DIR="$GEN02"
write_abox_firewall_restore_script > "$T/p02-render.out" 2>&1 || { fx_fail 'P0-2 render failed'; exit 1; }
seed_owned_v4 "$GEN02"
rm -f "$T/mock02/save-fixed.txt" 2>/dev/null; : > "$T/save-count"
mock_ipt_init "$T/mock02"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP" -j DROP
-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 443 -j ACCEPT
EOF
MOCK_MODE=restore-fail; SAVE_COUNT_MODE=0; INJECT_F2=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
_rc=$(run_gen "$GEN02/firewall_restore.sh")
ok_rc 'P0-2 generated script rc (1=leg failed)' 1 "$_rc"
ok_str 'P0-2 head clamp is KEPT after the failed rollback' "$MOCK_DIR/filter.txt" 'A-Box-restore-clamp'
ok_str 'P0-2 foreign ACCEPT still present (now shadowed by the kept clamp)' "$MOCK_DIR/filter.txt" '10.0.0.0/8'
ok_not_str 'P0-2 managed DROP is gone (clean removed it, rollback failed)' "$MOCK_DIR/filter.txt" 'A-Box-443-tcp-DROP'
ok_str 'P0-2 policy was re-enforced to DROP' "$MOCK_DIR/filter.txt" '-P INPUT DROP'
ok_count 'P0-2 only the install-time stale clamp delete ran (no failure-tail delete)' "$MOCK_DIR/calls.log" '-D INPUT -j DROP -m comment --comment A-Box-restore-clamp' 1
ok_str 'P0-2 failure says the clamp was KEPT' "$T/gen-out.txt" 'KEPT as the only head protection'
ABOX_DIR="$T/ddr"

echo '=== P0-3: outer rollback discards a concurrently added rule ==='
GEN03="$T/gen03"; ABOX_DIR="$GEN03"
write_abox_firewall_restore_script > "$T/p03-render.out" 2>&1 || { fx_fail 'P0-3 render failed'; exit 1; }
seed_owned_v4 "$GEN03"
mock_ipt_init "$T/mock03"
cat > "$MOCK_DIR/save-fixed.txt" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 192.0.2.1 -j ACCEPT -m comment --comment "F1"
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
COMMIT
EOF
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -s 192.0.2.1 -j ACCEPT -m comment --comment "F1"
EOF
printf '0\n' > "$T/save-count"
MOCK_MODE=rollback-ok; SAVE_COUNT_MODE=1; INJECT_F2=1
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
_rc=$(run_gen "$GEN03/firewall_restore.sh")
ok_rc 'P0-3 generated script rc (1=leg failed)' 1 "$_rc"
ok_str 'P0-3 pre-op rule F1 is still present' "$MOCK_DIR/filter.txt" 'F1'
ok_str 'P0-3 concurrently added rule F2 was KEPT (no flush-restore over it)' "$MOCK_DIR/filter.txt" 'F2'
ok_str 'P0-3 head clamp is kept (rollback skipped on conflict)' "$MOCK_DIR/filter.txt" 'A-Box-restore-clamp'
ok_str 'P0-3 failure reports a recovery conflict' "$T/gen-out.txt" 'recovery conflict'
ok_count 'P0-3 only the install-time stale clamp delete ran' "$MOCK_DIR/calls.log" '-D INPUT -j DROP -m comment --comment A-Box-restore-clamp' 1
if [[ "$(cat "$T/save-count")" == 2 ]]; then PASS=$((PASS+1)); echo 'PASS: P0-3 the leg re-saved live state before deciding (2 saves)';
else FAIL=$((FAIL+1)); echo "FAIL: P0-3 save count=$(cat "$T/save-count"), expected 2"; fi
# Control: no concurrent change -> the rollback still runs.
rm -f "$MOCK_DIR/save-fixed.txt"
mock_ipt_init "$T/mock03"
cat > "$MOCK_DIR/save-fixed.txt" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 192.0.2.1 -j ACCEPT -m comment --comment "F1"
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
COMMIT
EOF
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -s 192.0.2.1 -j ACCEPT -m comment --comment "F1"
EOF
printf '0\n' > "$T/save-count"
MOCK_MODE=rollback-ok; SAVE_COUNT_MODE=1; INJECT_F2=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
_rc=$(run_gen "$GEN03/firewall_restore.sh")
ok_rc 'P0-3 control (no concurrent change): rc 1' 1 "$_rc"
ok_str 'P0-3 control: pre-op rule F1 was restored by the rollback' "$MOCK_DIR/filter.txt" 'F1'
ok_str 'P0-3 control: rollback reports the backup was restored' "$T/gen-out.txt" 'pre-delete backup restored'
ABOX_DIR="$T/ddr"

echo '=== P1-18: empty v6 snapshot + unusable IPv6 query falls through to exit 0 ==='
GEN18="$T/gen18"; ABOX_DIR="$GEN18"
write_abox_firewall_restore_script > "$T/p118-render.out" 2>&1 || { fx_fail 'P1-18 render failed'; exit 1; }
seed_owned_v4 "$GEN18"
rm -f "$T/mock18/save-fixed.txt" 2>/dev/null; : > "$T/save-count"
mock_ipt_init "$T/mock18"
MOCK_MODE=happy; SAVE_COUNT_MODE=0; INJECT_F2=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
_rc=$(run_gen "$GEN18/firewall_restore.sh")
ok_rc 'P1-18 empty v6 snapshot + unusable ip6tables returns 1' 1 "$_rc"
ok_str 'P1-18 failure says the v6 state could not be verified' "$T/gen-out.txt" 'could not be verified'
ok_str 'P1-18 the v6 query was attempted (ip6tables present)' "$MOCK_DIR/calls.log" 'IP6T:-w -S INPUT'
# Control: non-empty v6 snapshot + unusable ip6tables -> exit 1 on both builds.
cat > "$GEN18/iptables.v6" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
COMMIT
EOF
cp -- "$GEN18/iptables.v6" /etc/ddr/iptables.v6
mock_ipt_init "$T/mock18"
_rc=$(run_gen "$GEN18/firewall_restore.sh")
ok_rc 'P1-18 control (non-empty v6 snapshot): rc 1' 1 "$_rc"
ABOX_DIR="$T/ddr"

echo '=== P0-7 (full script): boot restore applies a foreign snapshot ==='
GEN07="$T/gen07"; ABOX_DIR="$GEN07"
write_abox_firewall_restore_script > "$T/p07-render.out" 2>&1 || { fx_fail 'P0-7 render failed'; exit 1; }
cat > "$T/foreign.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 203.0.113.0/24 -j ACCEPT -m comment --comment "FOREIGN-RULE"
COMMIT
EOF
rm -f "$GEN07/iptables.v4" /etc/ddr/iptables.v4
ln -s "$T/foreign.v4" "$GEN07/iptables.v4"
ln -s "$T/foreign.v4" /etc/ddr/iptables.v4
: > "$GEN07/iptables.v6"; : > /etc/ddr/iptables.v6
rm -f "$T/mock07/save-fixed.txt" 2>/dev/null; : > "$T/save-count"
mock_ipt_init "$T/mock07"
MOCK_MODE=happy; SAVE_COUNT_MODE=0; INJECT_F2=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
_rc=$(run_gen "$GEN07/firewall_restore.sh")
ok_rc 'P0-7 full script refuses the foreign snapshot (rc 1)' 1 "$_rc"
ok_str 'P0-7 full script says the snapshot is not A-Box owned' "$T/gen-out.txt" 'not A-Box owned'
ok_not_str 'P0-7 foreign rule is NOT live after the refused restore' "$MOCK_DIR/filter.txt" '203.0.113.0/24'
if grep -rq -- 'FOREIGN-RULE' "$MOCK_DIR/restore-inputs/" 2>/dev/null; then
    FAIL=$((FAIL+1)); echo 'FAIL: P0-7 foreign rule was carried into an apply payload'
else
    PASS=$((PASS+1)); echo 'PASS: P0-7 foreign rule never reached an apply payload'
fi
# Control: legit owned snapshot at both paths -> the v4 rule is applied.
rm -f "$GEN07/iptables.v4" /etc/ddr/iptables.v4
seed_owned_v4 "$GEN07"
mock_ipt_init "$T/mock07"
_rc=$(run_gen "$GEN07/firewall_restore.sh")
echo "P0-7 control run rc=$_rc (fixed build: 1 via the P1-18 v6 refusal; baseline: 0)"
ok_str 'P0-7 control: the owned snapshot rule is applied' "$MOCK_DIR/filter.txt" 'A-Box-443-tcp'
ABOX_DIR="$T/ddr"

echo '=== P0-3 (function level): _fw_foreign_rules_match ==='
# (a) an extraction failure must fail closed: A has only owned rules
# (empty foreign extraction, success); B is unreadable (extraction
# fails, also empty). Old code compared two empty outputs as equal.
cat > "$T/fm-a.txt" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
COMMIT
EOF
_fw_foreign_rules_match "$T/fm-a.txt" "$T/fm-missing.txt" > "$T/p03a.out" 2>&1; _rc=$?
ok_rc 'P0-3a unreadable file fails closed (rc 1)' 1 "$_rc"
_fw_foreign_rules_match "$T/fm-a.txt" "$T/fm-a.txt" > "$T/p03a2.out" 2>&1; _rc=$?
ok_rc 'P0-3a2 control: identical files match (rc 0)' 0 "$_rc"
# (b) a foreign policy change is visible: :FORWARD ACCEPT -> DROP.
cat > "$T/fm-b1.txt" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
COMMIT
EOF
sed 's/^:FORWARD ACCEPT/:FORWARD DROP/' "$T/fm-b1.txt" > "$T/fm-b2.txt"
_fw_foreign_rules_match "$T/fm-b1.txt" "$T/fm-b2.txt" > "$T/p03b.out" 2>&1; _rc=$?
ok_rc 'P0-3b foreign :FORWARD policy change is a mismatch (rc 1)' 1 "$_rc"
# (b) counters must not false-positive: only [n:n] differs.
sed 's/\[0:0\]/[123:4567]/g' "$T/fm-b1.txt" > "$T/fm-b3.txt"
_fw_foreign_rules_match "$T/fm-b1.txt" "$T/fm-b3.txt" > "$T/p03b2.out" 2>&1; _rc=$?
ok_rc 'P0-3b2 control: counter-only difference still matches (rc 0)' 0 "$_rc"
# (b) the filter :INPUT policy is OURS (the leg sets DROP itself), so
# it must not force a conflict: ACCEPT vs DROP still matches.
sed 's/^:INPUT ACCEPT/:INPUT DROP/' "$T/fm-b1.txt" > "$T/fm-b4.txt"
_fw_foreign_rules_match "$T/fm-b1.txt" "$T/fm-b4.txt" > "$T/p03b3.out" 2>&1; _rc=$?
ok_rc 'P0-3b3 control: :INPUT policy change is not a foreign change (rc 0)' 0 "$_rc"
# (b) a new table is visible.
cp -- "$T/fm-b1.txt" "$T/fm-b5.txt"
printf '*mangle\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n' >> "$T/fm-b5.txt"
_fw_foreign_rules_match "$T/fm-b1.txt" "$T/fm-b5.txt" > "$T/p03b4.out" 2>&1; _rc=$?
ok_rc 'P0-3b4 an added table is a mismatch (rc 1)' 1 "$_rc"

echo '=== P0-6 (function level): the snapshot regex needs the closing quote right after the tag ==='
cat > "$T/snap-note.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp maintenance note" -j ACCEPT
COMMIT
EOF
snapshot_owned "$T/snap-note.v4" > "$T/p06n.out" 2>&1; _rc=$?
ok_rc 'P0-6h snapshot_owned refuses "A-Box-443-tcp maintenance note" (rc 1)' 1 "$_rc"
if _fw_foreign_rules "$T/snap-note.v4" 2>/dev/null | grep -Fq 'maintenance note'; then PASS=$((PASS+1)); echo 'PASS: P0-6i the maintenance-note rule is foreign to _fw_foreign_rules';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-6i the maintenance-note rule was treated as owned'; fi
cat > "$T/snap-note-uq.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
COMMIT
EOF
snapshot_owned "$T/snap-note-uq.v4" > "$T/p06n2.out" 2>&1; _rc=$?
ok_rc 'P0-6j control: quoted owned comment still accepted (rc 0)' 0 "$_rc"
sed 's/--comment "A-Box-443-tcp"/--comment A-Box-443-tcp/' "$T/snap-note-uq.v4" > "$T/snap-note-uq2.v4"
snapshot_owned "$T/snap-note-uq2.v4" > "$T/p06n3.out" 2>&1; _rc=$?
ok_rc 'P0-6k control: unquoted owned comment still accepted (rc 0)' 0 "$_rc"

echo '=== P0-7a (function level): generated snapshot_owned checks structure, not just -A lines ==='
cat > "$T/snap-fwd.v4" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
COMMIT
EOF
snapshot_owned "$T/snap-fwd.v4" > "$T/p07a1.out" 2>&1; _rc=$?
ok_rc 'P0-7a1 snapshot_owned refuses a foreign :FORWARD declaration (rc 1)' 1 "$_rc"
cat > "$T/snap-nohdr.v4" <<'EOF'
:INPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
COMMIT
EOF
snapshot_owned "$T/snap-nohdr.v4" > "$T/p07a2.out" 2>&1; _rc=$?
ok_rc 'P0-7a2 snapshot_owned refuses a snapshot with no *table header (rc 1)' 1 "$_rc"

echo '=== P0-2b: a failed rollback that already replaced the filter table must re-insert the clamp ==='
GEN02B="$T/gen02b"; ABOX_DIR="$GEN02B"
write_abox_firewall_restore_script > "$T/p02b-render.out" 2>&1 || { fx_fail 'P0-2b render failed'; exit 1; }
seed_owned_v4 "$GEN02B"
rm -f "$T/mock02b/save-fixed.txt" 2>/dev/null; : > "$T/save-count"
mock_ipt_init "$T/mock02b"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP" -j DROP
-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 443 -j ACCEPT
EOF
MOCK_MODE=rollback-partial; SAVE_COUNT_MODE=0; INJECT_F2=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
_rc=$(run_gen "$GEN02B/firewall_restore.sh")
ok_rc 'P0-2b generated script rc (1=leg failed)' 1 "$_rc"
ok_str 'P0-2b the head clamp was re-inserted after the failed rollback' "$MOCK_DIR/filter.txt" 'A-Box-restore-clamp'
if grep -m1 '^-A INPUT' "$MOCK_DIR/filter.txt" | grep -Fq 'A-Box-restore-clamp'; then PASS=$((PASS+1)); echo 'PASS: P0-2b the clamp is the first INPUT rule (head protection)';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-2b the clamp is not the first INPUT rule'; fi
ok_str 'P0-2b failure says the clamp was re-inserted' "$T/gen-out.txt" 're-inserted'
ok_not_str 'P0-2b failure does not claim the clamp was KEPT' "$T/gen-out.txt" 'KEPT as the only head protection'
ABOX_DIR="$T/ddr"

echo '=== P0-7b (full script): a foreign IPv6 snapshot is refused BEFORE the v4 leg mutates ==='
GEN07B="$T/gen07b"; ABOX_DIR="$GEN07B"
write_abox_firewall_restore_script > "$T/p07b-render.out" 2>&1 || { fx_fail 'P0-7b render failed'; exit 1; }
seed_owned_v4 "$GEN07B"
cat > "$GEN07B/iptables.v6" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 203.0.113.0/24 -j ACCEPT -m comment --comment "FOREIGN-RULE"
COMMIT
EOF
cp -- "$GEN07B/iptables.v6" /etc/ddr/iptables.v6
rm -f "$T/mock07b/save-fixed.txt" 2>/dev/null; : > "$T/save-count"
mock_ipt_init "$T/mock07b"
MOCK_MODE=happy; SAVE_COUNT_MODE=0; INJECT_F2=0; IP6T_S_OK=1
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2 IP6T_S_OK
_rc=$(run_gen "$GEN07B/firewall_restore.sh")
ok_rc 'P0-7b full script refuses the foreign v6 snapshot (rc 1)' 1 "$_rc"
ok_str 'P0-7b failure says the IPv6 snapshot is not A-Box owned' "$T/gen-out.txt" 'IPv6 snapshot is not A-Box owned'
ok_not_str 'P0-7b the v4 snapshot was NOT applied before the refusal' "$MOCK_DIR/filter.txt" 'A-Box-443-tcp'
IP6T_S_OK=0; export IP6T_S_OK
ABOX_DIR="$T/ddr"

echo '=== P1-18a: no ip6tables binary at all is a verified IPv4-only host (exit 0) ==='
GEN18A="$T/gen18a"; ABOX_DIR="$GEN18A"
write_abox_firewall_restore_script > "$T/p118a-render.out" 2>&1 || { fx_fail 'P1-18a render failed'; exit 1; }
seed_owned_v4 "$GEN18A"
rm -f "$T/mock18a/save-fixed.txt" 2>/dev/null; : > "$T/save-count"
mock_ipt_init "$T/mock18a"
MOCK_MODE=happy; SAVE_COUNT_MODE=0; INJECT_F2=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
# Hide /usr/sbin (the real ip6tables binary) behind a tmpfs in a user
# + mount namespace, so `command -v ip6tables` fails in the child.
# The mock backends are exported shell functions and do not need it,
# but the mock ip6tables function itself must also be unset -- a
# tmpfs over /usr/sbin only hides the real binary, not the exported
# function (verified 20261130: tmpfs alone leaves `command -v
# ip6tables` finding the function; tmpfs + `unset -f ip6tables`
# makes it rc=1).
if unshare -rm true 2>/dev/null; then
    unshare -rm bash -c 'mount -t tmpfs tmpfs /usr/sbin 2>/dev/null && unset -f ip6tables && bash "$0" > "$1" 2>&1; echo $? > "$2"' "$GEN18A/firewall_restore.sh" "$T/gen-out.txt" "$T/gen18a-rc" 2>/dev/null
    _rc=$(cat "$T/gen18a-rc" 2>/dev/null || echo 99)
    ok_rc 'P1-18a no ip6tables binary: exit 0 (IPv4-only, exempt)' 0 "$_rc"
    ok_str 'P1-18a the v4 snapshot was still applied' "$MOCK_DIR/filter.txt" 'A-Box-443-tcp'
    ok_not_str 'P1-18a no unverifiable-v6 failure is reported' "$T/gen-out.txt" 'could not be verified'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P1-18a unshare unavailable (cannot hide /usr/sbin/ip6tables in this environment)'
fi
ABOX_DIR="$T/ddr"

echo '=== P1-18b: binary present but query failed, no usable IPv6 address (exit 1) ==='
GEN18B="$T/gen18b"; ABOX_DIR="$GEN18B"
write_abox_firewall_restore_script > "$T/p118b-render.out" 2>&1 || { fx_fail 'P1-18b render failed'; exit 1; }
seed_owned_v4 "$GEN18B"
rm -f "$T/mock18b/save-fixed.txt" 2>/dev/null; : > "$T/save-count"
mock_ipt_init "$T/mock18b"
MOCK_MODE=happy; SAVE_COUNT_MODE=0; INJECT_F2=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2
# Make host_has_usable_ipv6 answer "no usable IPv6": the mock `ip`
# already fails, and this grep shim hides /proc/net/if_inet6 (whose
# real content would otherwise count as address evidence). The shim
# is scoped to this one run and delegates every other grep.
grep() {
    case "$*" in
        *"/proc/net/if_inet6"*) return 1 ;;
    esac
    command grep "$@"
}
export -f grep
_rc=$(run_gen "$GEN18B/firewall_restore.sh")
unset -f grep
ok_rc 'P1-18b binary present, query failed, no usable IPv6: exit 1' 1 "$_rc"
ok_str 'P1-18b failure says the v6 state could not be verified' "$T/gen-out.txt" 'could not be verified'
ABOX_DIR="$T/ddr"

echo '=== P0-1c (RES-LEG1 follow-up): the clamp exclusion must be anchored, not a substring ==='
# A foreign rule whose comment merely CONTAINS the clamp token
# ("A-Box-restore-clamp-stale") is a real terminal rule: the
# substring skip in reorder_plain_accepts ignored it, so the
# managed ACCEPT was never moved before it. The anchored form
# (same as _fw_restore_leg's _clamp_re) counts it as terminal.
: > "$MOCK_DIR/calls.log"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -j DROP -m comment --comment "A-Box-restore-clamp"
-A INPUT -m comment --comment "A-Box-restore-clamp-stale" -j DROP
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT
EOF
reorder_plain_accepts iptables > "$T/p01c.out" 2>&1; _rc=$?
ok_rc 'P0-1c reorder_plain_accepts rc' 0 "$_rc"
_iptables_do iptables -D INPUT -j DROP -m comment --comment "A-Box-restore-clamp" >/dev/null 2>&1
cp -- "$MOCK_DIR/filter.txt" "$T/p01c-final.txt"
_accept_ln=$(grep -n 'A-Box-443-tcp.*-j ACCEPT' "$T/p01c-final.txt" | cut -d: -f1)
_stale_ln=$(grep -n 'A-Box-restore-clamp-stale' "$T/p01c-final.txt" | cut -d: -f1)
echo "accept_line=$_accept_ln stale_drop_line=$_stale_ln"
if [[ -n "$_accept_ln" && -n "$_stale_ln" && "$_accept_ln" -lt "$_stale_ln" ]]; then
    PASS=$((PASS+1)); echo 'PASS: P0-1c ACCEPT moves before the foreign DROP whose comment merely mentions the clamp token'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P0-1c ACCEPT stayed after the clamp-mentioning foreign DROP (treated as the clamp itself)'
fi
ok_str 'P0-1c insert at terminal_idx=2 (the foreign DROP, not the clamp)' "$MOCK_DIR/calls.log" '-I INPUT 2 -p tcp -m tcp --dport 443'

echo '=== P0-1d (RES-LEG1 follow-up): _fw_foreign_rules must not hide a clamp-mentioning foreign rule ==='
cat > "$T/ff-clamp.txt" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -j DROP -m comment --comment "A-Box-restore-clamp"
-A INPUT -m comment --comment "A-Box-restore-clamp-stale" -j DROP
COMMIT
EOF
if _fw_foreign_rules "$T/ff-clamp.txt" 2>/dev/null | grep -Fq 'A-Box-restore-clamp-stale'; then PASS=$((PASS+1)); echo 'PASS: P0-1d the clamp-mentioning foreign rule IS foreign to _fw_foreign_rules';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-1d the clamp-mentioning foreign rule was hidden by the substring exclusion'; fi
if _fw_foreign_rules "$T/ff-clamp.txt" 2>/dev/null | grep -Fq -- '-A INPUT -j DROP -m comment --comment "A-Box-restore-clamp"'; then FAIL=$((FAIL+1)); echo 'FAIL: P0-1d control: the real clamp line was listed as foreign';
else PASS=$((PASS+1)); echo 'PASS: P0-1d control: the real clamp line is still excluded'; fi

echo '=== P0-1e (RES-LEG1 item 6 extension): the reorder ACCEPT regex must not match a foreign maintenance note ==='
# A foreign ACCEPT whose comment starts with an owned tag plus
# extra words ("A-Box-444-tcp maintenance note") is not a managed
# rule. The loose `"?([[:space:]]|$)` tail let the space after
# the tag satisfy the terminator, so reorder_plain_accepts moved
# it before the terminal DROP (fail-open). Same tightening as
# snapshot_owned / _fw_foreign_rules / clean_chain.
: > "$MOCK_DIR/calls.log"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -j DROP
-A INPUT -p tcp -m tcp --dport 444 -m comment --comment "A-Box-444-tcp maintenance note" -j ACCEPT
EOF
reorder_plain_accepts iptables > "$T/p01e.out" 2>&1; _rc=$?
ok_rc 'P0-1e reorder_plain_accepts rc' 0 "$_rc"
_accept_ln=$(grep -n 'A-Box-444-tcp maintenance note' "$MOCK_DIR/filter.txt" | cut -d: -f1)
_drop_ln=$(grep -n '^-A INPUT -j DROP$' "$MOCK_DIR/filter.txt" | cut -d: -f1)
echo "note_accept_line=$_accept_ln drop_line=$_drop_ln"
if [[ -n "$_accept_ln" && -n "$_drop_ln" && "$_accept_ln" -gt "$_drop_ln" ]]; then
    PASS=$((PASS+1)); echo 'PASS: P0-1e foreign maintenance-note ACCEPT stays after the terminal DROP (not moved)'
else
    FAIL=$((FAIL+1)); echo 'FAIL: P0-1e foreign maintenance-note ACCEPT was moved before the terminal DROP'
fi
ok_not_str 'P0-1e no insert at terminal_idx=1 for the foreign note ACCEPT' "$MOCK_DIR/calls.log" '-I INPUT 1 -p tcp -m tcp --dport 444'

echo '=== P0-1f/g (RES-LEG1 item 6): reorder_one / reorder_policy must not treat a maintenance-note DROP as owned ==='
# (f) scan case: ONLY a foreign DROP whose comment starts with an
# owned DROP tag plus extra words. The loose DROP-pair scan
# dispatched reorder_one for it, and the loose wl/drop_re then
# classified it as a target, so the rebuild deleted it.
: > "$SPY"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP maintenance note" -j DROP
EOF
reorder_policy iptables WL DROP > "$T/p01f.out" 2>&1; _rc=$?
ok_rc 'P0-1f reorder_policy rc' 0 "$_rc"
if grep -Fq 'A-Box-443-tcp-DROP maintenance note' "$MOCK_DIR/filter.txt"; then PASS=$((PASS+1)); echo 'PASS: P0-1f foreign maintenance-note DROP survives reorder_policy';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-1f foreign maintenance-note DROP was deleted as an owned rule'; fi
command rm -f -- /run/A-Box-firewall-reorder.lock 2>/dev/null
# (g) classify case: a genuine misordered WL/DROP pair for 443 plus
# a foreign maintenance-note DROP for the same port. The pair must
# still be reordered (WL before DROP) while the foreign note rule
# is preserved as foreign by the rebuild.
: > "$SPY"
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP" -j DROP
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-WL" -j ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp-DROP maintenance note" -j DROP
EOF
reorder_policy iptables WL DROP > "$T/p01g.out" 2>&1; _rc=$?
ok_rc 'P0-1g reorder_policy rc' 0 "$_rc"
cp -- "$MOCK_DIR/filter.txt" "$T/p01g-final.txt"
echo 'P0-1g final chain:'; cat "$MOCK_DIR/filter.txt"
if grep -Fq 'A-Box-443-tcp-DROP maintenance note' "$MOCK_DIR/filter.txt"; then PASS=$((PASS+1)); echo 'PASS: P0-1g foreign maintenance-note DROP survives the pair rebuild';
else FAIL=$((FAIL+1)); echo 'FAIL: P0-1g foreign maintenance-note DROP was deleted by the pair rebuild'; fi
_wl_ln=$(grep -n 'A-Box-443-tcp-WL' "$MOCK_DIR/filter.txt" | cut -d: -f1)
# The rebuilt DROP is unquoted in the mock chain (reorder strips
# quotes when it re-inserts), so match the tag followed by -j DROP
# -- not a closing quote. The note rule has extra words before -j.
_dr_ln=$(grep -n 'A-Box-443-tcp-DROP -j DROP' "$MOCK_DIR/filter.txt" | cut -d: -f1)
if [[ -n "$_wl_ln" && -n "$_dr_ln" && "$_wl_ln" -lt "$_dr_ln" ]]; then PASS=$((PASS+1)); echo 'PASS: P0-1g control: genuine WL still moved before genuine DROP';
else FAIL=$((FAIL+1)); echo "FAIL: P0-1g control: genuine pair not reordered (WL=$_wl_ln DROP=$_dr_ln)"; fi
command rm -f -- /run/A-Box-firewall-reorder.lock 2>/dev/null

echo '=== P0-3c (RES-LEG1 follow-up): a foreign rule that survives the flush must fail the rollback ==='
# (c): the pre-flush comparison cannot cover the window between
# the fresh save and the flush. A foreign rule added after the
# flush (e.g. into an already-processed table) survives it, so a
# successful flush must be verified AFTER it -- otherwise the leg
# claims "backup restored" although live state moved under it.
# Mock hook INJECT_F2_AFTER_FLUSH appends F2 after the flush apply.
GEN03C="$T/gen03c"; ABOX_DIR="$GEN03C"
write_abox_firewall_restore_script > "$T/p03c-render.out" 2>&1 || { fx_fail 'P0-3c render failed'; exit 1; }
seed_owned_v4 "$GEN03C"
mock_ipt_init "$T/mock03c"
cat > "$MOCK_DIR/save-fixed.txt" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 192.0.2.1 -j ACCEPT -m comment --comment "F1"
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
COMMIT
EOF
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -s 192.0.2.1 -j ACCEPT -m comment --comment "F1"
EOF
printf '0\n' > "$T/save-count"
MOCK_MODE=rollback-ok; SAVE_COUNT_MODE=1; INJECT_F2=0; INJECT_F2_AFTER_FLUSH=1; INJECT_F2_AFTER_FAIL=0
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2 INJECT_F2_AFTER_FLUSH INJECT_F2_AFTER_FAIL
_rc=$(run_gen "$GEN03C/firewall_restore.sh")
ok_rc 'P0-3c generated script rc (1=leg failed)' 1 "$_rc"
ok_str 'P0-3c hook fired: F2 is live after the flush' "$MOCK_DIR/filter.txt" 'F2'
ok_not_str 'P0-3c rollback is NOT claimed successful' "$T/gen-out.txt" 'pre-delete backup restored'
ok_str 'P0-3c failure reports the rollback changed during recovery' "$T/gen-out.txt" 'changed during rollback'
ok_str 'P0-3c head clamp was re-inserted (rollback not claimed)' "$T/gen-out.txt" 're-inserted'
if [[ "$(cat "$T/save-count")" == 3 ]]; then PASS=$((PASS+1)); echo 'PASS: P0-3c the leg re-saved live state after the flush (3 saves)';
else FAIL=$((FAIL+1)); echo "FAIL: P0-3c save count=$(cat "$T/save-count"), expected 3 (backup + pre-flush + post-flush)"; fi
ABOX_DIR="$T/ddr"

echo '=== P0-3d (RES-LEG1 follow-up): the flush retry must re-compare before retrying ==='
# (d): the first flush attempt may fail after a partial apply, and
# the blind `-w` retry would then flush-restore over any foreign
# rule added in between. Mock hook INJECT_F2_AFTER_FAIL appends F2
# after a failed flush apply (rollback-partial), before the retry.
GEN03D="$T/gen03d"; ABOX_DIR="$GEN03D"
write_abox_firewall_restore_script > "$T/p03d-render.out" 2>&1 || { fx_fail 'P0-3d render failed'; exit 1; }
seed_owned_v4 "$GEN03D"
mock_ipt_init "$T/mock03d"
cat > "$MOCK_DIR/save-fixed.txt" <<'EOF'
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 192.0.2.1 -j ACCEPT -m comment --comment "F1"
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
COMMIT
EOF
cat > "$MOCK_DIR/filter.txt" <<'EOF'
-P INPUT ACCEPT
-A INPUT -s 192.0.2.1 -j ACCEPT -m comment --comment "F1"
EOF
printf '0\n' > "$T/save-count"
MOCK_MODE=rollback-partial; SAVE_COUNT_MODE=1; INJECT_F2=0; INJECT_F2_AFTER_FLUSH=0; INJECT_F2_AFTER_FAIL=1
export MOCK_MODE SAVE_COUNT_MODE INJECT_F2 INJECT_F2_AFTER_FLUSH INJECT_F2_AFTER_FAIL
_rc=$(run_gen "$GEN03D/firewall_restore.sh")
ok_rc 'P0-3d generated script rc (1=leg failed)' 1 "$_rc"
ok_str 'P0-3d concurrently added rule F2 was KEPT (retry refused)' "$MOCK_DIR/filter.txt" 'F2'
ok_str 'P0-3d failure reports the retry was refused' "$T/gen-out.txt" 'refusing flush-restore retry'
ok_str 'P0-3d head clamp was re-inserted' "$T/gen-out.txt" 're-inserted'
if [[ "$(cat "$T/save-count")" == 3 ]]; then PASS=$((PASS+1)); echo 'PASS: P0-3d the leg re-saved live state before the retry (3 saves)';
else FAIL=$((FAIL+1)); echo "FAIL: P0-3d save count=$(cat "$T/save-count"), expected 3 (backup + pre-flush + pre-retry)"; fi
# P0-2b already covers the retry-still-works control
# (rollback-partial, no injection: the retry runs, clamp re-inserted).
ABOX_DIR="$T/ddr"

echo "RESULT: PASS=$PASS FAIL=$FAIL"
[[ "$FAIL" == 0 ]]
