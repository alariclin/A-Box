#!/usr/bin/env bash
# fx-nobs1.sh — N-obs-1 (2026-12-01).
#
# clean_nat_rules v4 branch (src/05-firewall.sh) used a broad substring
# grep on "protocol not supported", so the mixed diagnostic
# "permission denied; protocol not supported by diagnostic helper"
# (A1 r2-14 variant b, same defect class as R2-14(b)) was read as
# "no NAT table": break without failed=1, and with a clean v6 leg the
# function returned 0 with the owned HY2-HOP IPv4 rule uncleaned.
# The fix is the R2-14(b) strict classifier (v8, same as clean_chain):
# a mixed diagnostic must fail closed, never read as "no NAT table";
# the whole diagnostic is rejected, not one anchored line.
#
# Asserts FIXED behaviour of the REAL clean_nat_rules extracted from
# the built install.sh, driven against a file-backed fake iptables
# model. Run standalone after `bash build.sh`:
#   bash fx-nobs1.sh (via fx-run-all.sh, which rebuilds first)
# Exits non-zero on any failure.
# On UNMODIFIED code the expected result is FAIL on N1/N5/N6 only
# (the defect cases); all controls must pass, which proves the
# fixture discriminates the defect instead of the harness.
set -u
set -o pipefail # production parity: generated restore script sets pipefail
source "$(dirname "$0")/fx-lib.sh"

[[ -f "$INSTALL_SH" ]] || { printf 'ABORT: install.sh not found at %s\n' "$INSTALL_SH" >&2; exit 2; }

TMP="$(mktemp -d /tmp/abox-nobs1.XXXXXX)"
BIN="$TMP/bin"; STATE="$TMP/state"; LOG="$TMP/log"; EXT="$TMP/extracted"
mkdir -p "$BIN" "$STATE" "$LOG" "$EXT"
trap 'rm -rf -- "$TMP"' EXIT

# ---- mock iptables/ip6tables (one script, two names) ---------------------
# State: $MOCK_STATE/nat.v4 and nat.v6, one rule per line, exactly as
# `iptables -S` prints them (comments quoted). Log: every invocation.
# Modes (per family, via $MOCK_MODE_4 / $MOCK_MODE_6):
#   ok | perm | notexist | nft | custom
# custom prints $MOCK_ERR_4 / $MOCK_ERR_6 verbatim (may be multi-line)
# and exits $MOCK_RC_4 / $MOCK_RC_6 (default 1). --version always
# succeeds (so -w is probed and stripped, as with a real binary).
cat > "$BIN/mock-ipt.sh" <<'EOF_MOCK_IPT'
#!/usr/bin/env bash
name="$(basename "$0")"
printf '%s %s\n' "$name" "$*" >> "$MOCK_LOG/$name.log"
if [[ "$name" == ip6tables ]]; then suf=v6; mode="${MOCK_MODE_6:-ok}"; err="${MOCK_ERR_6:-}"; rc="${MOCK_RC_6:-1}";
else suf=v4; mode="${MOCK_MODE_4:-ok}"; err="${MOCK_ERR_4:-}"; rc="${MOCK_RC_4:-1}"; fi
st="$MOCK_STATE/nat.$suf"
args=("$@")
[[ "${args[0]:-}" == "-w" ]] && args=("${args[@]:1}")
for a in "${args[@]}"; do
    if [[ "$a" == --version ]]; then echo "iptables v1.8.10 (nf_tables)"; exit 0; fi
done
if [[ "$mode" != ok ]]; then
    case "$mode" in
        perm) printf '%s: Permission denied (you must be root).\n' "$name" >&2 ;;
        notexist) printf '%s: Table does not exist (do you need to insmod?).\n' "$name" >&2 ;;
        nft) printf '%s v1.8.7 (nf_tables): table '"'"'nat'"'"' is incompatible, use '"'"'nft'"'"' tool.\n' "$name" >&2 ;;
        custom) printf '%s\n' "$err" >&2 ;;
        *) printf '%s: unknown mock mode %s.\n' "$name" "$mode" >&2 ;;
    esac
    exit "$rc"
fi
if [[ "${args[0]:-}" == "-t" && "${args[1]:-}" == "nat" ]]; then
    case "${args[2]:-}" in
        -S)
            chain="${args[3]:-}"
            if [[ -n "$chain" ]]; then
                printf -- '-P %s ACCEPT\n' "$chain"
                grep -h -- "^-A $chain " "$st" 2>/dev/null || true
            else
                cat "$st" 2>/dev/null || true
            fi
            exit 0 ;;
        -D)
            chain="${args[3]}"; spec="${args[*]:4}"
            target="-A $chain $spec"
            found=0; tmp="$st.tmp"; : > "$tmp"
            while IFS= read -r line || [[ -n "$line" ]]; do
                s="${line//\"/}"
                if (( found == 0 )) && [[ "$s" == "$target" ]]; then found=1; continue; fi
                printf '%s\n' "$line" >> "$tmp"
            done < "$st"
            mv -- "$tmp" "$st"
            (( found == 1 )) ;;
    esac
fi
exit 0
EOF_MOCK_IPT
cp "$BIN/mock-ipt.sh" "$BIN/iptables"
cp "$BIN/mock-ipt.sh" "$BIN/ip6tables"
chmod +x "$BIN/mock-ipt.sh" "$BIN/iptables" "$BIN/ip6tables"

export MOCK_STATE="$STATE" MOCK_LOG="$LOG"
export PATH="$BIN:/usr/bin:/bin"

# ---- extract REAL functions verbatim from install.sh --------------------
: > "$EXT/functions.sh"
for _fn in _iptables_cmd_approved _iptables_probe_w _iptables_q _iptables_do \
           _iptables_cmds_init _iptables_family_ok host_has_usable_ipv6 clean_nat_rules; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$EXT/fn.$_fn" || exit 2
    cat "$EXT/fn.$_fn" >> "$EXT/functions.sh"
done
# 05-firewall.sh redefines host_has_usable_ipv6; install.sh is built
# 04-before-05, so the 05 copy wins at runtime (bash last-definition
# wins). fx_extract_func takes the FIRST match, so append the 2nd
# (05) occurrence as well.
fx_extract_occ() {
    local file="$1" name="$2" occ="$3" out="$4" s e
    s=$(grep -n "^${name}() {" "$file" | sed -n "${occ}p" | cut -d: -f1)
    [[ -n "$s" ]] || return 1
    e=$(awk -v s="$s" 'NR > s && /^[A-Za-z_][A-Za-z0-9_]*[(][)] \{/ { print NR - 1; exit }' "$file")
    [[ -n "$e" ]] || e=$(wc -l < "$file")
    sed -n "${s},${e}p" "$file" > "$out"
}
fx_extract_occ "$INSTALL_SH" host_has_usable_ipv6 2 "$EXT/fn.host_has_usable_ipv6-05" || exit 2
cat "$EXT/fn.host_has_usable_ipv6-05" >> "$EXT/functions.sh"
fx_extract_colors "$EXT/colors.sh" || exit 2
{
    fx_msg_stub
    cat "$EXT/colors.sh"
    cat <<'EOF_STUB'
tr_msg() { printf '%s' "$1"; }
# Backend gate is not under test here: always report plain iptables.
firewall_backend() { printf 'iptables\n'; }
has_ipv6() { return 1; }
EOF_STUB
    cat "$EXT/functions.sh"
} > "$EXT/harness.sh"
# shellcheck disable=SC1091
source "$EXT/harness.sh"

# ---- helpers --------------------------------------------------------------
group_start() {
    # shellcheck disable=SC1091
    source "$EXT/functions.sh"
    local v
    for v in $(compgen -v _IPT_W_ 2>/dev/null || true); do unset "$v"; done
    unset _IPT_W_CUR 2>/dev/null || true
    export MOCK_MODE_4=ok MOCK_MODE_6=ok MOCK_RC_4=1 MOCK_RC_6=1
    unset MOCK_ERR_4 MOCK_ERR_6
    : > "$STATE/nat.v4"; : > "$STATE/nat.v6"
    : > "$LOG/iptables.log"; : > "$LOG/ip6tables.log"
    IPT="$BIN/iptables"; IPT6="$BIN/ip6tables"
    export PATH="$BIN:/usr/bin:/bin"
}

OWN4='-A PREROUTING -p udp --dport 20000 -j DNAT --to-destination 127.0.0.1:20000 -m comment --comment "A-Box-HY2-HOP"'
OWN6='-A PREROUTING -p udp --dport 20000 -j DNAT --to-destination [::1]:20000 -m comment --comment "A-Box-HY2-HOP"'

_pass=0; _fail=0
check() { # check <name> <test...>
    local _name="$1"; shift
    if "$@" >/dev/null 2>&1; then _pass=$(( _pass + 1 )); printf 'PASS: %s\n' "$_name";
    else _fail=$(( _fail + 1 )); printf 'FAIL: %s\n' "$_name"; fi
}

# ================= N1: variant-b mixed diagnostic (THE DEFECT) ===========
# Both IPv4 listing attempts fail with the A1 r2-14 variant-b mixed
# diagnostic. The old substring grep matches "protocol not supported",
# breaks without failed=1, and with a clean v6 leg returns 0 with the
# owned rule intact. Fixed behaviour: rc != 0, zero -D calls.
printf '== N1: variant-b mixed diagnostic ==\n'
group_start
printf '%s\n' "$OWN4" > "$STATE/nat.v4"
export MOCK_MODE_4=custom MOCK_RC_4=3
export MOCK_ERR_4='permission denied; protocol not supported by diagnostic helper'
clean_nat_rules; _rc=$?
check 'N1.1 clean_nat_rules rc != 0 on mixed diagnostic' test "$_rc" != 0
check 'N1.2 no -D attempted on mixed diagnostic' test "$(grep -c ' -D ' "$LOG/iptables.log" 2>/dev/null || true)" == 0
check 'N1.3 owned IPv4 rule intact on mixed diagnostic' grep -qF 'A-Box-HY2-HOP' "$STATE/nat.v4"

# ================= N2: canonical no-NAT diagnostic (control) =============
# A genuinely missing v4 table is still tolerated (M-14(3)), and the
# v6 leg still runs afterwards.
printf '== N2: canonical Table-does-not-exist ==\n'
group_start
export MOCK_MODE_4=notexist
printf '%s\n' "$OWN6" > "$STATE/nat.v6"
clean_nat_rules; _rc=$?
check 'N2.1 clean_nat_rules rc 0 on genuine Table-does-not-exist' test "$_rc" == 0
check 'N2.2 v6 owned rule still cleaned after v4 exemption' test "$(grep -c 'A-Box-HY2-HOP' "$STATE/nat.v6" 2>/dev/null || true)" == 0

# ================= N3: bare protocol-not-supported (control) =============
# A bare "protocol not supported" (sole diagnostic, e.g. IPv6-disabled
# kernel) stays exempt under the strict classifier.
printf '== N3: bare protocol-not-supported ==\n'
group_start
export MOCK_MODE_4=custom MOCK_ERR_4='protocol not supported'
printf '%s\n' "$OWN6" > "$STATE/nat.v6"
clean_nat_rules; _rc=$?
check 'N3.1 clean_nat_rules rc 0 on bare protocol-not-supported' test "$_rc" == 0
check 'N3.2 v6 owned rule still cleaned after bare exemption' test "$(grep -c 'A-Box-HY2-HOP' "$STATE/nat.v6" 2>/dev/null || true)" == 0

# ================= N4: legacy init-prefix missing table (control) ========
printf '== N4: legacy init-prefix Table-does-not-exist ==\n'
group_start
export MOCK_MODE_4=custom MOCK_ERR_4="can't initialize iptables table 'nat': Table does not exist (do you need to insmod?)"
printf '%s\n' "$OWN6" > "$STATE/nat.v6"
clean_nat_rules; _rc=$?
check 'N4.1 clean_nat_rules rc 0 on legacy init-prefix Table-does-not-exist' test "$_rc" == 0
check 'N4.2 v6 owned rule still cleaned after legacy exemption' test "$(grep -c 'A-Box-HY2-HOP' "$STATE/nat.v6" 2>/dev/null || true)" == 0

# ================= N5: second-line hidden error ==========================
# Whole-diagnostic rejection: the first line looks like a clean
# exemption, but a second failure on a later line must fail closed.
printf '== N5: second-line second failure ==\n'
group_start
printf '%s\n' "$OWN4" > "$STATE/nat.v4"
export MOCK_MODE_4=custom MOCK_RC_4=1
export MOCK_ERR_4="$(printf 'iptables: Protocol not supported\nip6tables: Input/output error')"
clean_nat_rules; _rc=$?
check 'N5.1 clean_nat_rules rc != 0 on second-line second failure' test "$_rc" != 0
check 'N5.2 no -D attempted on second-line second failure' test "$(grep -c ' -D ' "$LOG/iptables.log" 2>/dev/null || true)" == 0
check 'N5.3 owned IPv4 rule intact on second-line second failure' grep -qF 'A-Box-HY2-HOP' "$STATE/nat.v4"

# ================= N6: lock-timeout prefix ===============================
# A generic prefix strip would discard the real failure in
# `xtables lock timeout: Protocol not supported`; the strict
# classifier (explicit prefixes only + `lock` veto) fails closed.
printf '== N6: lock-timeout prefix ==\n'
group_start
printf '%s\n' "$OWN4" > "$STATE/nat.v4"
export MOCK_MODE_4=custom MOCK_ERR_4='xtables lock timeout: Protocol not supported'
clean_nat_rules; _rc=$?
check 'N6.1 clean_nat_rules rc != 0 on lock-timeout prefix' test "$_rc" != 0
check 'N6.2 no -D attempted on lock-timeout prefix' test "$(grep -c ' -D ' "$LOG/iptables.log" 2>/dev/null || true)" == 0
check 'N6.3 owned IPv4 rule intact on lock-timeout prefix' grep -qF 'A-Box-HY2-HOP' "$STATE/nat.v4"

# ================= N7: successful listing deletes owned rule (control) ===
printf '== N7: successful listing ==\n'
group_start
printf '%s\n' "$OWN4" > "$STATE/nat.v4"
clean_nat_rules; _rc=$?
check 'N7.1 clean_nat_rules rc 0 with readable owned rule' test "$_rc" == 0
check 'N7.2 owned IPv4 rule deleted' test "$(grep -c 'A-Box-HY2-HOP' "$STATE/nat.v4" 2>/dev/null || true)" == 0
check 'N7.3 exactly one -D on successful clean' test "$(grep -c ' -D ' "$LOG/iptables.log" 2>/dev/null || true)" == 1

# ================= N8: v4 permission error (sanity control) =============
printf '== N8: v4 permission error ==\n'
group_start
printf '%s\n' "$OWN4" > "$STATE/nat.v4"
export MOCK_MODE_4=perm
clean_nat_rules; _rc=$?
check 'N8.1 clean_nat_rules rc != 0 on v4 permission error' test "$_rc" != 0
check 'N8.2 no -D attempted on v4 permission error' test "$(grep -c ' -D ' "$LOG/iptables.log" 2>/dev/null || true)" == 0

# ================= N9: v6 nft-incompatible whitelist untouched ==========
# P1-12a (arbitrated NOT fixed): the v6 `incompatible` exemption
# stays. Proves the fix touched only the v4 branch.
printf '== N9: v6 nft-incompatible whitelist ==\n'
group_start
printf '%s\n' "$OWN4" > "$STATE/nat.v4"
export MOCK_MODE_6=nft
clean_nat_rules; _rc=$?
check 'N9.1 clean_nat_rules rc 0 when v6 is nft-incompatible' test "$_rc" == 0
check 'N9.2 v4 owned rule still cleaned when v6 is nft-incompatible' test "$(grep -c 'A-Box-HY2-HOP' "$STATE/nat.v4" 2>/dev/null || true)" == 0

printf 'RESULT: PASS=%s FAIL=%s\n' "$_pass" "$_fail"
(( _fail == 0 ))
