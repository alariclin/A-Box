#!/usr/bin/env bash
# R2-14(b) fix verification (reverify-defects-20261130, leg r2).
# _fw_nat_guard / clean_chain / _fw_restore_leg NAT re-read in
# src/04-registry.sh used a broad substring match on
# "protocol not supported", so the mixed diagnostic
# "permission denied; protocol not supported by diagnostic helper"
# (NAT table EXISTS but unread) was read as "no NAT table" and R
# returned 0 with the owned HY2-HOP NAT rule uncleaned (A1 r2-14(b)).
# The fix is a strict fail-closed classifier: any permission/access/
# lock/timeout signal refuses the exemption, and the remaining
# diagnostic must BE a table-missing statement (binary prefix and
# insmod hint stripped), not merely contain one.
#
# Asserts FIXED behaviour of the REAL clean_chain / _fw_nat_guard
# extracted from the built install.sh, driven against a file-backed
# fake iptables model. The leg-level re-read (04:5386) shares the
# identical inline classifier; the leg itself is verified end to end
# by the A1 original case r2-14.sh (a PASS, b PASS after the fix).
# Run standalone after `bash build.sh`:
#   bash fx-r2-14b.sh (via fx-run-all.sh, which rebuilds first)
# Exits non-zero on any failure.
set -u
set -o pipefail # production parity: generated restore script sets pipefail
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/r2-14b.XXXXXX)"; chmod 755 "$T"
export T
trap 'command rm -rf -- "$T"' EXIT
mkdir -p "$T/model" "$T/fakebin"
umask 027

for _fn in clean_chain _fw_nat_guard _iptables_q _iptables_do _iptables_probe_w _iptables_cmd_approved host_has_usable_ipv6; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done

# v9 (residuals-20261202 leg2): the bare-AF exemption is gated on
# `! host_has_usable_ipv6`, so this fixture's AF tests must run with
# a host that has NO usable IPv6 -- otherwise the real helper (which
# answers 0 on a host with IPv6, e.g. this sandbox) would close the
# exemption and the two AF checks below would fail. The host state is
# the test's premise, not its subject; the has-IPv6-must-refuse
# direction is covered by fx-res2-g3-r214.sh (A1b).
host_has_usable_ipv6() { return 1; }

# ---- file-backed fake iptables/ip6tables ----
# Env knobs: NAT_FAIL=1 makes `-t nat -S` fail; NAT_ERR is the exact
# diagnostic on stderr; NAT_RC is its exit code (default 1).
cat > "$T/fakebin/iptables" <<'FAKE_EOF'
#!/usr/bin/env bash
M="${T:?}/model"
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
  -S)
    if [[ "$table" == nat ]]; then
      if [[ "${NAT_FAIL:-0}" == 1 ]]; then printf '%s\n' "${NAT_ERR:-}" >&2; exit "${NAT_RC:-1}"; fi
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
    export NAT_FAIL=0; unset NAT_ERR NAT_RC
    printf '%s\n' "$OWNED" > "$T/model/nat.rules"
    : > "$T/model/filter.rules"
    unset _IPT_W_iptables _IPT_W_ip6tables
}

# ---- clean_chain: NAT table genuinely missing -> rc 0 ----
reset_model
export NAT_FAIL=1 NAT_ERR='iptables: Table does not exist' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on genuine Table-does-not-exist' test "$_rc" == 0

# ---- clean_chain: A1(b) mixed diagnostic -> rc 1, rule intact ----
reset_model
export NAT_FAIL=1 NAT_ERR='permission denied; protocol not supported by diagnostic helper' NAT_RC=3
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on mixed permission+protocol diagnostic' test "$_rc" != 0
check 'clean_chain leaves owned NAT rule on mixed diagnostic' grep -qF 'A-Box-HY2-HOP' "$T/model/nat.rules"

# ---- clean_chain: bare "protocol not supported" stays exempt ----
reset_model
export NAT_FAIL=1 NAT_ERR='protocol not supported' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on bare protocol-not-supported' test "$_rc" == 0

# ---- clean_chain: qualified "protocol not supported by ..." -> rc 1 ----
reset_model
export NAT_FAIL=1 NAT_ERR='protocol not supported by diagnostic helper' NAT_RC=3
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on qualified protocol-not-supported' test "$_rc" != 0
check 'clean_chain leaves owned NAT rule on qualified diagnostic' grep -qF 'A-Box-HY2-HOP' "$T/model/nat.rules"

# ---- clean_chain: legacy permission error -> rc 1 ----
reset_model
export NAT_FAIL=1 NAT_ERR="iptables: can't initialize iptables table 'nat': Permission denied (you must be root)" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on legacy permission-denied init error' test "$_rc" != 0

# ---- clean_chain: legacy genuine missing (init prefix) -> rc 0 ----
reset_model
export NAT_FAIL=1 NAT_ERR="can't initialize iptables table 'nat': Table does not exist (do you need to insmod?)" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on legacy init-prefix Table-does-not-exist' test "$_rc" == 0

# ---- clean_chain: xtables lock busy -> rc 1 (transient, not missing) ----
reset_model
export NAT_FAIL=1 NAT_ERR='xtables lock busy' NAT_RC=4
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on xtables lock busy' test "$_rc" != 0

# ---- GPT re-review arbitration (v2 classifier) ----
# GPT-1: a generic prefix strip discarded the real failure in
# `xtables lock timeout: Protocol not supported`, and a multi-line
# lock warning + trailing `ip6tables: Protocol not supported` also
# passed. Both must fail closed now (explicit prefixes only, first
# line only, `lock` veto).
reset_model
export NAT_FAIL=1 NAT_ERR='xtables lock timeout: Protocol not supported' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on lock-timeout prefix + protocol-not-supported' test "$_rc" != 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf 'Another app is currently holding the xtables lock. Perhaps you want to use the -w option?\nip6tables: Protocol not supported')" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on multi-line lock warning + protocol-not-supported' test "$_rc" != 0

# GPT-2: the versioned legacy missing-table diagnostic must stay
# exempt (binary prefix strip, then init prefix strip), with or
# without the trailing upgrade-hint line.
reset_model
export NAT_FAIL=1 NAT_ERR="iptables v1.8.7 (legacy): can't initialize iptables table 'nat': Table does not exist (do you need to insmod?)" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on versioned legacy Table-does-not-exist' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "iptables v1.8.7 (legacy): can't initialize iptables table 'nat': Table does not exist (do you need to insmod?)\nPerhaps iptables or your kernel needs to be upgraded.")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on versioned legacy + upgrade-hint second line' test "$_rc" == 0

# GPT grammar note: another table's absence is not evidence about nat.
reset_model
export NAT_FAIL=1 NAT_ERR="table 'filter' does not exist" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on table-filter-does-not-exist' test "$_rc" != 0

# GPT-1/2 through the guard as well.
reset_model
export NAT_FAIL=1 NAT_ERR='xtables lock timeout: Protocol not supported' NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard exit 1 on lock-timeout prefix + protocol-not-supported' test "$_rc" != 0

reset_model
export NAT_FAIL=1 NAT_ERR="iptables v1.8.7 (legacy): can't initialize iptables table 'nat': Table does not exist (do you need to insmod?)" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on versioned legacy Table-does-not-exist' test "$_rc" == 0

# ---- GPT round-2 arbitration (v3 classifier) ----
# Item 1: stock legacy forms use a backtick quote (`nat') and the
# ip6tables variant says `initialize ip6tables table`. Both must
# stay exempt.
reset_model
export NAT_FAIL=1 NAT_ERR="iptables v1.8.7 (legacy): can't initialize iptables table \`nat': Table does not exist (do you need to insmod?)" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on backtick-quote legacy Table-does-not-exist' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="ip6tables v1.8.7 (legacy): can't initialize ip6tables table 'nat': Table does not exist (do you need to insmod?)" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on ip6tables-table legacy Table-does-not-exist' test "$_rc" == 0

# Item 2a: a non-nat table name is not evidence about nat.
reset_model
export NAT_FAIL=1 NAT_ERR="table 'ip6' does not exist" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on table-ip6-does-not-exist' test "$_rc" != 0

# Item 2b: a second failure on a later line must fail closed, even
# when the first line looks like a clean exemption.
reset_model
export NAT_FAIL=1 NAT_ERR="$(printf 'ip6tables: Protocol not supported\nip6tables: Input/output error')" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on second-line second failure' test "$_rc" != 0

# Item 3: huge genuine first line under pipefail -- the first line
# is taken by parameter expansion, so no producer can SIGPIPE the
# classifier into a false rejection. (70 KB pad: over the 64 KB pipe
# buffer, under the 128 KB single-env-string limit.)
reset_model
_PAD="$(printf '%*s' 70000 '')"
export NAT_FAIL=1 NAT_ERR="$(printf 'Protocol not supported\n%s' "$_PAD")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on huge genuine first line under pipefail' test "$_rc" == 0
unset _PAD

# ---- GPT round-3 arbitration (v4 classifier) ----
# Item 4: global quote stripping is gone -- a quoted multiword
# table name must not collapse into a nat token.
reset_model
export NAT_FAIL=1 NAT_ERR='table "ip6 nat" does not exist' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on quoted multiword table name' test "$_rc" != 0

# Item 2: the ip6tables trailing advisory must stay exempt.
reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "ip6tables v1.8.7 (legacy): can't initialize ip6tables table \`nat': Table does not exist (do you need to insmod?)\nPerhaps ip6tables or your kernel needs to be upgraded.")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on ip6tables legacy + ip6tables upgrade-hint' test "$_rc" == 0

# Item 3: the stock AF_INET6-unavailable legacy form and the bare
# address-family diagnostic are genuine missing-table evidence.
# NOTE (v5): the binary must match the diagnostic -- the bare-AF
# exemption is gated on the ip6tables query.
reset_model
export NAT_FAIL=1 NAT_ERR="ip6tables v1.8.7 (legacy): can't initialize ip6tables table \`nat': Address family not supported by protocol" NAT_RC=1
clean_chain ip6tables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on ip6tables legacy address-family-not-supported' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR='Address family not supported by protocol' NAT_RC=1
clean_chain ip6tables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on bare address-family-not-supported' test "$_rc" == 0

# Item 1: a huge bad trailing region must fail closed even under
# pipefail -- the trailing check reads all input (no `-q`), so no
# SIGPIPE can flip it into a false exemption. (v3 could flip this
# via the same race -- 4/6 at a 120 KB pad -- but the race is
# nondeterministic inside the 128 KB env limit, so this case is a
# v4 regression guard, not a v3 discriminator.)
reset_model
_PAD="$(printf '%*s' 70000 '')"
export NAT_FAIL=1 NAT_ERR="$(printf 'Protocol not supported\nInput/output error\n%s' "$_PAD")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on huge bad trailing region under pipefail' test "$_rc" != 0
unset _PAD

# ---- GPT round-4 arbitration (v5 classifier) ----
# Item 1: an IPv4 address-family diagnostic must fail closed -- the
# diagnostic text cannot distinguish "family absent" from "caller
# restricted" (systemd RestrictAddressFamilies prints the identical
# stock form while the table EXISTS), and AF_INET is never
# legitimately absent, so the exemption is ip6tables-only.
reset_model
export NAT_FAIL=1 NAT_ERR="iptables v1.8.9 (legacy): can't initialize iptables table \`nat': Address family not supported by protocol" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on iptables legacy address-family-not-supported' test "$_rc" != 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "iptables v1.8.9 (legacy): can't initialize iptables table \`nat': Address family not supported by protocol\nPerhaps iptables or your kernel needs to be upgraded.")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on iptables legacy AF + upgrade-hint' test "$_rc" != 0

reset_model
export NAT_FAIL=1 NAT_ERR='Address family not supported by protocol' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on bare address-family via iptables binary' test "$_rc" != 0

# Item 2: libiptc "iptables who?" means the legacy backend is absent
# (getsockopt ENOPROTOOPT) -- the table genuinely cannot exist.
reset_model
export NAT_FAIL=1 NAT_ERR="iptables v1.8.9 (legacy): can't initialize iptables table \`nat': iptables who? (do you need to insmod?)" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on iptables legacy who-question' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "iptables v1.8.9 (legacy): can't initialize iptables table \`nat': iptables who? (do you need to insmod?)\nPerhaps iptables or your kernel needs to be upgraded.")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on iptables legacy who-question + upgrade-hint' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR='iptables who?' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on bare iptables-who-question' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR='ip6tables who?' NAT_RC=1
clean_chain ip6tables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on bare ip6tables-who-question' test "$_rc" == 0

# ---- GPT round-5 arbitration (v6 classifier) ----
# The legacy frontend retries init via modprobe without quieting its
# stderr, so a genuinely missing backend prints a stock modprobe
# FATAL preamble line before the iptables error. The preamble is
# stripped before classification; the veto still reads the full
# diagnostic, so it cannot launder a real failure.
reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "modprobe: FATAL: Module ip_tables not found in directory /lib/modules/5.15.0\niptables v1.8.9 (legacy): can't initialize iptables table \`nat': iptables who? (do you need to insmod?)")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on modprobe preamble + who-question' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "modprobe: FATAL: Module ip_tables not found in directory /lib/modules/6.18.34+rpt-rpi-v8\niptables v1.8.11 (legacy): can't initialize iptables table \`nat': Table does not exist (do you need to insmod?)")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on modprobe preamble + Table-does-not-exist' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "modprobe: FATAL: Module ip_tables not found in directory /lib/modules/5.15.0\niptables: can't initialize iptables table 'nat': Permission denied (you must be root)")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on modprobe preamble + permission denied' test "$_rc" != 0

reset_model
export NAT_FAIL=1 NAT_ERR='modprobe: FATAL: Module ip_tables not found in directory /lib/modules/5.15.0' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on modprobe preamble alone' test "$_rc" != 0

# ---- GPT round-6 arbitration (v7 classifier) ----
# (1) BusyBox modprobe prints `modprobe: module <name> not found in
# modules.dep` (Alpine stock form) -- also a strippable preamble.
reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "modprobe: module ip_tables not found in modules.dep\niptables v1.8.7 (legacy): can't initialize iptables table \`nat': iptables who? (do you need to insmod?)")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on busybox modprobe preamble + who-question' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "modprobe: module ip_tables not found in modules.dep\niptables v1.8.7 (legacy): can't initialize iptables table \`nat': Table does not exist (do you need to insmod?)")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on busybox modprobe preamble + Table-does-not-exist' test "$_rc" == 0

# (2) The nft frontend wraps the errno: `Failed to initialize nft:
# Protocol not supported` (kernel without NETLINK_NETFILTER) -- the
# wrapper is stripped in normalization.
reset_model
export NAT_FAIL=1 NAT_ERR='iptables v1.8.4 (nf_tables): Failed to initialize nft: Protocol not supported' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on nft-init-wrapped protocol-not-supported' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR='iptables v1.8.4 (nf_tables): Failed to initialize nft: Operation not permitted' NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on nft-init-wrapped operation-not-permitted' test "$_rc" != 0

# ---- GPT round-7 arbitration (v8 classifier) ----
# Stock module-init-tools (pre-kmod) prints the missing-module error
# WITHOUT the `modprobe:` prefix: `FATAL: Module ip_tables not
# found.` -- also a strippable preamble.
reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "FATAL: Module ip_tables not found.\niptables v1.4.7: can't initialize iptables table \`nat': iptables who? (do you need to insmod?)")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 on unprefixed FATAL preamble + who-question' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "FATAL: Module ip_tables not found.\niptables: can't initialize iptables table 'nat': Permission denied (you must be root)")" NAT_RC=1
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 1 on unprefixed FATAL preamble + permission denied' test "$_rc" != 0

# Items 1/2b through the guard as well.
reset_model
export NAT_FAIL=1 NAT_ERR="iptables v1.8.7 (legacy): can't initialize iptables table \`nat': Table does not exist (do you need to insmod?)" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on backtick-quote legacy Table-does-not-exist' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf 'ip6tables: Protocol not supported\nip6tables: Input/output error')" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard exit 1 on second-line second failure' test "$_rc" != 0

# ---- GPT round-3 arbitration through the guard (v4) ----
# NOTE (v5): the binary must match the diagnostic (bare-AF exemption
# is gated on the ip6tables query).
reset_model
export NAT_FAIL=1 NAT_ERR="ip6tables v1.8.7 (legacy): can't initialize ip6tables table \`nat': Address family not supported by protocol" NAT_RC=1
( _fw_nat_guard ip6tables IPv6 ); _rc=$?
check '_fw_nat_guard rc 0 on ip6tables legacy address-family-not-supported' test "$_rc" == 0

reset_model
_PAD="$(printf '%*s' 70000 '')"
export NAT_FAIL=1 NAT_ERR="$(printf 'Protocol not supported\nInput/output error\n%s' "$_PAD")" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard exit 1 on huge bad trailing region under pipefail' test "$_rc" != 0
unset _PAD
# (Same note as the clean_chain case above: v4 regression guard;
# the v3 SIGPIPE flip is a real but nondeterministic race.)

# ---- GPT round-4 arbitration through the guard (v5) ----
reset_model
export NAT_FAIL=1 NAT_ERR="iptables v1.8.9 (legacy): can't initialize iptables table \`nat': Address family not supported by protocol" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard exit 1 on iptables legacy address-family-not-supported' test "$_rc" != 0

reset_model
export NAT_FAIL=1 NAT_ERR="iptables v1.8.9 (legacy): can't initialize iptables table \`nat': iptables who? (do you need to insmod?)" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on iptables legacy who-question' test "$_rc" == 0

# ---- GPT round-5 arbitration through the guard (v6) ----
reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "modprobe: FATAL: Module ip_tables not found in directory /lib/modules/5.15.0\niptables v1.8.9 (legacy): can't initialize iptables table \`nat': iptables who? (do you need to insmod?)")" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on modprobe preamble + who-question' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "modprobe: FATAL: Module ip_tables not found in directory /lib/modules/5.15.0\niptables: can't initialize iptables table 'nat': Permission denied (you must be root)")" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard exit 1 on modprobe preamble + permission denied' test "$_rc" != 0

# ---- GPT round-6 arbitration through the guard (v7) ----
reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "modprobe: module ip_tables not found in modules.dep\niptables v1.8.7 (legacy): can't initialize iptables table \`nat': iptables who? (do you need to insmod?)")" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on busybox modprobe preamble + who-question' test "$_rc" == 0

reset_model
export NAT_FAIL=1 NAT_ERR='iptables v1.8.4 (nf_tables): Failed to initialize nft: Protocol not supported' NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on nft-init-wrapped protocol-not-supported' test "$_rc" == 0

# ---- GPT round-7 arbitration through the guard (v8) ----
reset_model
export NAT_FAIL=1 NAT_ERR="$(printf "FATAL: Module ip_tables not found.\niptables v1.4.7: can't initialize iptables table \`nat': iptables who? (do you need to insmod?)")" NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on unprefixed FATAL preamble + who-question' test "$_rc" == 0

# ---- clean_chain: readable owned rule is deleted, rc 0 ----
reset_model
clean_chain iptables nat PREROUTING; _rc=$?
check 'clean_chain rc 0 with readable owned rule' test "$_rc" == 0
check 'clean_chain deletes the owned NAT rule' test "$(grep -c 'A-Box-HY2-HOP' "$T/model/nat.rules" 2>/dev/null || true)" == 0

# ---- _fw_nat_guard: mixed diagnostic -> exit 1 (subshell: guard exits) ----
reset_model
export NAT_FAIL=1 NAT_ERR='permission denied; protocol not supported by diagnostic helper' NAT_RC=3
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard exit 1 on mixed diagnostic' test "$_rc" != 0

# ---- _fw_nat_guard: genuine missing -> rc 0 ----
reset_model
export NAT_FAIL=1 NAT_ERR='iptables: Table does not exist' NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on genuine Table-does-not-exist' test "$_rc" == 0

# ---- _fw_nat_guard: bare protocol not supported -> rc 0 ----
reset_model
export NAT_FAIL=1 NAT_ERR='protocol not supported' NAT_RC=1
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on bare protocol-not-supported' test "$_rc" == 0

# ---- _fw_nat_guard: live owned rule, readable table -> exit 1 ----
reset_model
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard exit 1 with live owned NAT rule' test "$_rc" != 0

# ---- _fw_nat_guard: clean readable table -> rc 0 ----
reset_model
: > "$T/model/nat.rules"
( _fw_nat_guard iptables IPv4 ); _rc=$?
check '_fw_nat_guard rc 0 on clean readable table' test "$_rc" == 0

printf 'RESULT: PASS=%s FAIL=%s\n' "$_pass" "$_fail"
(( _fail == 0 ))
