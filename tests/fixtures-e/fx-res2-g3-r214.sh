#!/usr/bin/env bash
# Group 3 (R2-14(b) residuals, LIM-R214-1): two repairable classifier
# gaps in the v8 strict "NAT table missing" classifier, which is
# copy-pasted in six places (clean_chain, _fw_nat_guard,
# _fw_restore_leg in src/04; clean_nat_rules v4+v6 in src/05;
# _hy2hop_fetch_ipt_listing in src/09).
#
# (1) IPv6 AF exemption: `Address family not supported by protocol`
# is exempted whenever the querying binary is ip6tables -- but the
# identical stock text is also what a systemd RestrictAddressFamilies
# unit produces while the NAT table EXISTS (v5 comment). Fix: exempt
# only when the host provably has no usable IPv6
# (host_has_usable_ipv6, which reads /proc/net/if_inet6 + `ip -6
# addr` -- netlink/procfs, no AF_INET6 socket, so an AF restriction
# cannot fake it). A host WITH usable IPv6 that reports AF-unsupported
# is restricted, not table-less, and must fail closed.
# (2) BusyBox modprobe without /lib/modules: real BusyBox 1.35.0
# prints `modprobe: can't change directory to '/lib/modules': No such
# file or directory` (verified 2026-12-02 in this sandbox, no
# /lib/modules present). v8 strips only three modprobe preamble forms,
# none of which matches this line, so the first line is unclassifiable
# AND the veto fires on "No such file or directory" in the preamble --
# a fail-closed mis-refusal (availability-only). Fix: strip this
# fourth stock preamble form, and run the veto against the STRIPPED
# body instead of the raw diagnostic. The v6 "preamble cannot launder
# a permission failure" rationale still holds: the strip matches only
# exact stock modprobe forms, and a permission/lock failure on any
# other line is still vetoed (controls A5/C5 below); the only veto
# phrase any stock preamble contains is "No such file or directory"
# in this one chdir line, where it means "modules dir absent"
# (genuinely no loadable NAT backend), not a permission failure.
#
# Method: drive the REAL functions extracted from the built
# install.sh against per-binary fake iptables/ip6tables. FAILS on
# unfixed code (A1, A4, A8, A9, B1, B2, C1, C3).
# Run: bash fx-res2-g3-r214.sh (via fx-run-all.sh).
# Exits non-zero on any failure.
set -u
set -o pipefail
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/res2-g3.XXXXXX)"; chmod 755 "$T"
export T
trap 'command rm -rf -- "$T"' EXIT
mkdir -p "$T/model" "$T/fakebin"
umask 027

for _fn in _iptables_family_ok clean_chain _fw_nat_guard _iptables_q _iptables_do _iptables_probe_w _iptables_cmd_approved; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done
fx_extract_func "$INSTALL_SH" clean_nat_rules "$T/fn-clean_nat_rules.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-clean_nat_rules.sh"
fx_extract_func "$INSTALL_SH" _hy2hop_fetch_ipt_listing "$T/fn-hy2hop.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-hy2hop.sh"

# Controlled host_has_usable_ipv6 stub (overrides the extracted copy):
# HOST_V6_RC=0 means the host HAS usable IPv6, 1 means it has none.
host_has_usable_ipv6() { return "${HOST_V6_RC:-1}"; }
firewall_backend() { printf 'iptables\n'; return 0; }
_iptables_cmds_init() { IPT='iptables'; IPT6='ip6tables'; return 0; }
msg() { printf '%s\n' "$*" >> "$T/msg.log"; }
tr_msg() { printf '%s' "$1"; }

# ---- per-binary fake iptables/ip6tables ----
cat > "$T/fakebin/iptables" <<'FAKE_EOF'
#!/usr/bin/env bash
M="${T:?}/model"
_name="$(basename "$0")"
if [[ "$_name" == *ip6tables* ]]; then F="${NAT6_FAIL:-0}"; E="${NAT6_ERR:-}"; R="${NAT6_RC:-1}"; else F="${NAT_FAIL:-0}"; E="${NAT_ERR:-}"; R="${NAT_RC:-1}"; fi
args=(); table=filter
while (( $# )); do
  case "$1" in
    -w|--noflush) shift;;
    -t) table="$2"; shift 2;;
    *) args+=("$1"); shift;;
  esac
done
case "${args[0]:-}" in
  --version) exit 0;;
  -C) exit 1;;
  -S)
    if [[ "$table" == nat ]]; then
      if [[ "$F" == 1 ]]; then printf '%s\n' "$E" >&2; exit "$R"; fi
      cat "$M/nat.rules" 2>/dev/null || true; exit 0
    fi
    cat "$M/filter.rules" 2>/dev/null || true; exit 0;;
  -D)
    _f="$M/filter.rules"; [[ "$table" == nat ]] && _f="$M/nat.rules"
    _want="-A ${args[*]:1}"
    grep -vFx -- "$_want" "$_f" 2>/dev/null > "$_f.tmp" || true
    mv "$_f.tmp" "$_f"; exit 0;;
  *) exit 0;;
esac
FAKE_EOF
chmod +x "$T/fakebin/iptables"
cp "$T/fakebin/iptables" "$T/fakebin/ip6tables"
export PATH="$T/fakebin:$PATH"

OWNED='-A PREROUTING -p udp --dport 10000:20000 -j REDIRECT --to-ports 10000 -m comment --comment A-Box-HY2-HOP'
_pass=0; _fail=0
check() { # check <name> <test...>
    local _name="$1"; shift
    if "$@" >/dev/null 2>&1; then _pass=$(( _pass + 1 )); printf 'PASS: %s\n' "$_name";
    else _fail=$(( _fail + 1 )); printf 'FAIL: %s\n' "$_name"; fi
}
reset_model() {
    export NAT_FAIL=0 NAT6_FAIL=0; unset NAT_ERR NAT6_ERR NAT_RC NAT6_RC
    printf '%s\n' "$OWNED" > "$T/model/nat.rules"
    : > "$T/model/filter.rules"
    unset _IPT_W_iptables _IPT_W_ip6tables
}

AF_DIAG='ip6tables v1.8.10 (legacy): Address family not supported by protocol'
AF_DIAG_BARE='Address family not supported by protocol'
BB_DIAG="$(printf "modprobe: can't change directory to '/lib/modules': No such file or directory\niptables v1.8.10 (legacy): can't initialize iptables table \`nat': Table does not exist (do you need to insmod?)\nPerhaps iptables or your kernel needs to be upgraded.")"
BB_DIAG_PERM="$(printf "modprobe: can't change directory to '/lib/modules': No such file or directory\niptables v1.8.10 (legacy): can't initialize iptables table \`nat': Permission denied (you must be root)\nPerhaps iptables or your kernel needs to be upgraded.")"
BB_DIAG_TRAIL="$(printf "modprobe: can't change directory to '/lib/modules': No such file or directory\niptables v1.8.10 (legacy): can't initialize iptables table \`nat': Table does not exist (do you need to insmod?)\niptables: Permission denied (you must be root)")"
KMOD_DIAG="$(printf "modprobe: FATAL: Module ip_tables not found in directory /lib/modules/6.18\niptables v1.8.10 (legacy): can't initialize iptables table \`nat': Table does not exist (do you need to insmod?)\nPerhaps iptables or your kernel needs to be upgraded.")"
MIXED_DIAG='permission denied; protocol not supported by diagnostic helper'

# ---- Section A: clean_chain / _fw_nat_guard (src/04) ----
# A1: AF diagnostic, ip6tables, host HAS usable IPv6 -> must REFUSE.
reset_model; export HOST_V6_RC=0 NAT6_FAIL=1 NAT6_ERR="$AF_DIAG" NAT6_RC=1
clean_chain ip6tables nat PREROUTING; _rc=$?
check 'A1: clean_chain refuses AF diagnostic when host has usable IPv6' test "$_rc" != 0
# A1b: same, bare form (no versioned prefix).
reset_model; export HOST_V6_RC=0 NAT6_FAIL=1 NAT6_ERR="$AF_DIAG_BARE" NAT6_RC=1
clean_chain ip6tables nat PREROUTING; _rc=$?
check 'A1b: clean_chain refuses bare AF diagnostic when host has usable IPv6' test "$_rc" != 0
# A2: AF diagnostic, ip6tables, host has NO usable IPv6 -> exempt.
reset_model; export HOST_V6_RC=1 NAT6_FAIL=1 NAT6_ERR="$AF_DIAG" NAT6_RC=1
clean_chain ip6tables nat PREROUTING; _rc=$?
check 'A2: clean_chain exempts AF diagnostic when host has no usable IPv6' test "$_rc" == 0
# A3: AF diagnostic via the v4 binary -> refuse (AF_INET is never
# legitimately absent); the gate must not leak to v4.
reset_model; export HOST_V6_RC=1 NAT_FAIL=1 NAT_ERR="$AF_DIAG" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'A3: clean_chain refuses AF diagnostic via v4 binary' test "$_rc" != 0
# A4: BusyBox no-/lib/modules diagnostic -> exempt.
reset_model; export NAT_FAIL=1 NAT_ERR="$BB_DIAG" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'A4: clean_chain exempts BusyBox no-modules diagnostic' test "$_rc" == 0
# A5: BusyBox preamble must not launder a real permission failure
# (permission on the init line, after the stripped preamble).
reset_model; export NAT_FAIL=1 NAT_ERR="$BB_DIAG_PERM" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'A5: clean_chain refuses BusyBox preamble + permission init line' test "$_rc" != 0
# A5b: permission failure on a trailing line after a clean exemption.
reset_model; export NAT_FAIL=1 NAT_ERR="$BB_DIAG_TRAIL" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'A5b: clean_chain refuses BusyBox diagnostic + trailing permission line' test "$_rc" != 0
# A6: kmod preamble still exempt (regression guard).
reset_model; export NAT_FAIL=1 NAT_ERR="$KMOD_DIAG" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'A6: clean_chain exempts kmod preamble diagnostic' test "$_rc" == 0
# A7: mixed permission diagnostic still refused (regression guard).
reset_model; export NAT_FAIL=1 NAT_ERR="$MIXED_DIAG" NAT_RC=3
clean_chain iptables nat PREROUTING; _rc=$?
check 'A7: clean_chain refuses mixed permission diagnostic' test "$_rc" != 0
# A8/A9: same two fixes through _fw_nat_guard (exits, so subshell).
reset_model; export HOST_V6_RC=0 NAT6_FAIL=1 NAT6_ERR="$AF_DIAG" NAT6_RC=1
( _fw_nat_guard ip6tables IPv6 ); _rc=$?
check 'A8: _fw_nat_guard refuses AF diagnostic when host has usable IPv6' test "$_rc" != 0
reset_model; export NAT_FAIL=1 NAT_ERR="$BB_DIAG" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check 'A9: _fw_nat_guard exempts BusyBox no-modules diagnostic' test "$_rc" == 0

# ---- Section B: clean_nat_rules (src/05) ----
# B1: v4 BusyBox diagnostic -> exempt, rc 0 (v6 query succeeds empty).
reset_model; export NAT_FAIL=1 NAT_ERR="$BB_DIAG" NAT_RC=1
clean_nat_rules; _rc=$?
check 'B1: clean_nat_rules exempts v4 BusyBox diagnostic' test "$_rc" == 0
# B2: v6 AF diagnostic, host HAS usable IPv6 -> refuse, rc 1.
reset_model; export HOST_V6_RC=0 NAT6_FAIL=1 NAT6_ERR="$AF_DIAG" NAT6_RC=1
clean_nat_rules; _rc=$?
check 'B2: clean_nat_rules refuses v6 AF diagnostic when host has usable IPv6' test "$_rc" != 0
# B3: v6 AF diagnostic, host has NO usable IPv6 -> exempt, rc 0.
reset_model; export HOST_V6_RC=1 NAT6_FAIL=1 NAT6_ERR="$AF_DIAG" NAT6_RC=1
clean_nat_rules; _rc=$?
check 'B3: clean_nat_rules exempts v6 AF diagnostic when host has no usable IPv6' test "$_rc" == 0
# B4: v6 mixed permission diagnostic -> refuse.
reset_model; export NAT6_FAIL=1 NAT6_ERR="$MIXED_DIAG" NAT6_RC=3
clean_nat_rules; _rc=$?
check 'B4: clean_nat_rules refuses v6 mixed permission diagnostic' test "$_rc" != 0

# ---- Section C: _hy2hop_fetch_ipt_listing (src/09) ----
# C1: AF diagnostic via ip6tables, host HAS usable IPv6 -> rc 2.
reset_model; export HOST_V6_RC=0 NAT6_FAIL=1 NAT6_ERR="$AF_DIAG" NAT6_RC=1
_hy2hop_fetch_ipt_listing ip6tables >/dev/null 2>&1; _rc=$?
check 'C1: _hy2hop_fetch refuses AF diagnostic when host has usable IPv6' test "$_rc" == 2
# C2: AF diagnostic, host has NO usable IPv6 -> rc 0, empty listing.
reset_model; export HOST_V6_RC=1 NAT6_FAIL=1 NAT6_ERR="$AF_DIAG" NAT6_RC=1
_out="$(_hy2hop_fetch_ipt_listing ip6tables 2>/dev/null)"; _rc=$?
check 'C2: _hy2hop_fetch exempts AF diagnostic when host has no usable IPv6' test "$_rc" == 0
check 'C2: _hy2hop_fetch AF exemption yields an empty listing' test -z "$_out"
# C3: BusyBox diagnostic via iptables -> rc 0, empty listing.
reset_model; export NAT_FAIL=1 NAT_ERR="$BB_DIAG" NAT_RC=1
_out="$(_hy2hop_fetch_ipt_listing iptables 2>/dev/null)"; _rc=$?
check 'C3: _hy2hop_fetch exempts BusyBox no-modules diagnostic' test "$_rc" == 0
check 'C3: _hy2hop_fetch BusyBox exemption yields an empty listing' test -z "$_out"
# C4: mixed permission diagnostic -> rc 2.
reset_model; export NAT_FAIL=1 NAT_ERR="$MIXED_DIAG" NAT_RC=3
_hy2hop_fetch_ipt_listing iptables >/dev/null 2>&1; _rc=$?
check 'C4: _hy2hop_fetch refuses mixed permission diagnostic' test "$_rc" == 2
# C5: BusyBox preamble must not launder a permission failure here either.
reset_model; export NAT_FAIL=1 NAT_ERR="$BB_DIAG_PERM" NAT_RC=1
_hy2hop_fetch_ipt_listing iptables >/dev/null 2>&1; _rc=$?
check 'C5: _hy2hop_fetch refuses BusyBox preamble + permission init line' test "$_rc" == 2

printf 'G3: %s passed, %s failed\n' "$_pass" "$_fail"
(( _fail == 0 ))
