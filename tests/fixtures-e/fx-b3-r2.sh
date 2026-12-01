#!/usr/bin/env bash
# B3 Batch T1-R2 fix verification (20261130): R2-26, R2-09a/b, R2-04.
# Asserts FIXED behaviour of the REAL functions extracted from the built
# install.sh, with the kernel-facing backends stubbed. The A1 namespace
# cases r2-26/r2-09a/r2-09b/r2-04/r2-02/r2-24 verify the full path
# against the fake-iptables model; this fixture pins the same fixes at
# the unit level so a later refactor cannot silently drop them.
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r2.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
export ABOX_DIR="$T/ddr"; mkdir -p "$ABOX_DIR"
export ABOX_LANG=en

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
for _fn in save_firewall_rules _iptables_save_complete extract_abox_iptables_rules _snapshot_has_header allowPort normalize_port_spec valid_port valid_port_range valid_decimal_upto _allowport_ipt_apply_v6 _iptables_delete_owned_rule _iptables_family_ok _iptables_cmd_approved _iptables_probe_w _iptables_q _iptables_do iptables_rule_check restore_one; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done
fx_extract_i18n "$T/i18n.sh" || exit 1
# shellcheck disable=SC1091
source "$T/i18n.sh"
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
die() { printf 'DIE %s\n' "$*" >> "$MSGLOG"; exit 1; }
firewall_backend() { printf 'iptables\n'; }
remove_abox_firewall_persistence() { return 0; }
install_abox_firewall_persistence_service() { return 0; }
host_has_usable_ipv6() { return "${HOST6_RC:-0}"; }
has_ipv6() { return "${HAS6_RC:-1}"; }
# --- fake iptables-save/ip6tables-save (shell functions, not binaries) ---
# Full dump: filter+nat with COMMIT and one A-Box rule. Truncated dump:
# header + :INPUT only, no COMMIT, exit code controlled by SAVE_RC.
iptables-save() {
    printf '*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 9443 -m comment --comment "A-Box-9443-tcp" -j ACCEPT\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n'
    return "${SAVE4_RC:-0}"
}
ip6tables-save() {
    if [[ "${SAVE6_TRUNC:-0}" == 1 ]]; then
        printf '*filter\n:INPUT ACCEPT [0:0]\n'
        return "${SAVE6_RC:-0}"
    fi
    if [[ "${SAVE6_TRUNC:-0}" == 2 ]]; then
        # GPT residual on R2-26: a complete first table + a truncated
        # second table (header, no COMMIT) still satisfies a single
        # '^COMMIT$' grep. The full check must reject this too.
        printf '*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 9443 -m comment --comment "A-Box-9443-tcp" -j ACCEPT\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n'
        return "${SAVE6_RC:-0}"
    fi
    printf '*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 9443 -m comment --comment "A-Box-9443-tcp" -j ACCEPT\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n'
    return "${SAVE6_RC:-0}"
}
export -f iptables-save ip6tables-save
failures=0
check() { # $1=label $2...=test command
    local _label="$1"; shift
    if "$@"; then fx_pass "$_label"; else fx_fail "$_label"; failures=$((failures + 1)); fi
}
mkdir -p "$T/fxbin"
for _b in iptables ip6tables; do printf '#!/bin/bash\nexit 0\n' > "$T/fxbin/$_b"; chmod 755 "$T/fxbin/$_b"; done
export IPT="$T/fxbin/iptables" IPT6="$T/fxbin/ip6tables"
export PATH="$T/fxbin:$PATH"
# ---- R2-04: unapproved IPT6 identity is never dispatched ----
OBSERVER="$T/unapproved-tool"
printf '#!/bin/bash\nprintf "%%s\\n" "$*" >> "%s/unapproved.log"\nexit 0\n' "$T" > "$OBSERVER"
chmod 755 "$OBSERVER"
: > "$T/unapproved.log"
_iptables_q "$OBSERVER" -S INPUT >/dev/null 2>&1; _rc=$?
check 'R2-04 _iptables_q refuses unapproved identity' test "$_rc" == 2
check 'R2-04 unapproved tool never executed (query)' test ! -s "$T/unapproved.log"
_iptables_do "$OBSERVER" -I INPUT -p tcp --dport 9443 -j ACCEPT >/dev/null 2>&1; _rc=$?
check 'R2-04 _iptables_do refuses unapproved identity' test "$_rc" == 2
check 'R2-04 unapproved tool never executed (insert)' test ! -s "$T/unapproved.log"
# Positive control: an approved ip6tables name is dispatched.
REAL6="$T/fxbin/ip6tables"
: > "$T/unapproved.log"
_iptables_q "$REAL6" -S INPUT >/dev/null 2>&1; _rc=$?
check 'R2-04 control: approved ip6tables identity is dispatched' test "$_rc" == 0
# Bare-name control (P0-6 mock convention): a shell function named
# mock_iptables must still be dispatchable -- only slash paths are gated.
mock_iptables() { printf 'mock %s\n' "$*" >> "$SPY"; return 0; }
_iptables_q mock_iptables -S INPUT >/dev/null 2>&1; _rc=$?
check 'R2-04 control: bare-name mock is dispatched (slash paths only are gated)' test "$_rc" == 0
unset -f mock_iptables
# restore_one (GPT review residual): the only direct _iptables_probe_w
# call site outside _iptables_q/_iptables_do -- same identity gate.
printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 9443 -m comment --comment "A-Box-9443-tcp" -j ACCEPT\nCOMMIT\n' > "$T/restore.in"
printf '#!/bin/bash\nprintf "%%s\\n" "$*" >> "%s/restore.log"\nexit 0\n' "$T" > "$T/fxbin/iptables-restore"
chmod 755 "$T/fxbin/iptables-restore"
: > "$T/unapproved.log"; : > "$T/restore.log"
restore_one "$T/restore.in" "$OBSERVER"; _rc=$?
check 'R2-04 restore_one refuses unapproved identity' test "$_rc" == 1
check 'R2-04 restore_one never executes unapproved tool' test ! -s "$T/unapproved.log"
restore_one "$T/restore.in" "$T/fxbin/iptables-restore"; _rc=$?
check 'R2-04 restore_one dispatches approved restore identity' test "$_rc" == 0
check 'R2-04 restore_one probed -w then applied once' grep -q -- '-w --noflush' "$T/restore.log"

# --- tiny rule-state model for the allowPort tests ---
# $T/rules4 / $T/rules6 hold "spec proto" lines present in each family.
RULES4="$T/rules4"; RULES6="$T/rules6"; : > "$RULES4"; : > "$RULES6"
export RULES4 RULES6
iptables_rule_check() {
    local _cmd="$1"; shift
    local _spec='' _proto='' _a
    while (( $# > 0 )); do case "$1" in --dport) _spec="$2"; shift 2;; -p) _proto="$2"; shift 2;; *) shift;; esac; done
    local _f="$RULES4"; [[ "${_cmd##*/}" == *6* ]] && _f="$RULES6"
    if grep -qx -- "$_spec $_proto" "$_f" 2>/dev/null; then return 0; else return 1; fi
}
_iptables_q() {
    printf 'q %s %s\n' "$1" "$*" >> "$SPY"
    local _cmd="$1"
    _iptables_cmd_approved "$_cmd" || return 2
    return 0
}
_iptables_do() {
    printf 'do %s %s\n' "$1" "$*" >> "$SPY"
    local _cmd="$1"; shift
    _iptables_cmd_approved "$_cmd" || return 2
    # Simulate -I (add) / -D (delete) of the A-Box ACCEPT rule.
    local _op="$1"; shift
    local _spec='' _proto='' _a
    while (( $# > 0 )); do case "$1" in --dport) _spec="$2"; shift 2;; -p) _proto="$2"; shift 2;; *) shift;; esac; done
    local _f="$RULES4"; [[ "${_cmd##*/}" == *6* ]] && _f="$RULES6"
    if [[ "${_cmd##*/}" == *6* && "${ALLOW_V6_FAIL:-0}" == 1 && "$_op" == -I ]]; then return 1; fi
    case "$_op" in
        -I) grep -qx -- "$_spec $_proto" "$_f" 2>/dev/null || printf '%s %s\n' "$_spec" "$_proto" >> "$_f"; return 0 ;;
        -D) grep -vx -- "$_spec $_proto" "$_f" > "$_f.tmp" 2>/dev/null || true; command mv -- "$_f.tmp" "$_f"; return 0 ;;
        *) return 0 ;;
    esac
}
# Fake xtables binaries (names only; never executed by the stubs above).

seed_pair() {
    printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 9443 -m comment --comment "A-Box-9443-tcp" -j ACCEPT\nCOMMIT\n' > "$ABOX_DIR/iptables.v4"
    printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 9443 -m comment --comment "A-Box-9443-tcp" -j ACCEPT\nCOMMIT\n' > "$ABOX_DIR/iptables.v6"
    chmod 600 "$ABOX_DIR/iptables.v4" "$ABOX_DIR/iptables.v6"
}

# ---- R2-26: rc0 truncated v6 dump must fail, old pair retained ----
seed_pair; _o4=$(sha256sum "$ABOX_DIR/iptables.v4" | awk '{print $1}'); _o6=$(sha256sum "$ABOX_DIR/iptables.v6" | awk '{print $1}')
SAVE6_TRUNC=1 SAVE6_RC=0 HOST6_RC=0
save_firewall_rules; _rc=$?
check 'R2-26 truncated rc0 v6 dump fails the save' test "$_rc" != 0
check 'R2-26 old .v4 retained after truncated v6 dump' test "$(sha256sum "$ABOX_DIR/iptables.v4" | awk '{print $1}')" == "$_o4"
check 'R2-26 old .v6 retained after truncated v6 dump' test "$(sha256sum "$ABOX_DIR/iptables.v6" | awk '{print $1}')" == "$_o6"

# ---- R2-26 symmetric: truncated v4 dump must fail, old pair retained ----
seed_pair; _o4=$(sha256sum "$ABOX_DIR/iptables.v4" | awk '{print $1}'); _o6=$(sha256sum "$ABOX_DIR/iptables.v6" | awk '{print $1}')
# Truncate v4 by pointing iptables-save at the truncated printer.
iptables-save() { printf '*filter\n:INPUT DROP [0:0]\n'; return 0; }
export -f iptables-save
SAVE6_TRUNC=0 SAVE6_RC=0 HOST6_RC=0
save_firewall_rules; _rc=$?
check 'R2-26 truncated rc0 v4 dump fails the save' test "$_rc" != 0
check 'R2-26 old .v4 retained after truncated v4 dump' test "$(sha256sum "$ABOX_DIR/iptables.v4" | awk '{print $1}')" == "$_o4"
check 'R2-26 old .v6 retained after truncated v4 dump' test "$(sha256sum "$ABOX_DIR/iptables.v6" | awk '{print $1}')" == "$_o6"
unset -f iptables-save
# Restore the full v4 printer for the control below.
iptables-save() {
    printf '*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 9443 -m comment --comment "A-Box-9443-tcp" -j ACCEPT\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n'
    return "${SAVE4_RC:-0}"
}
export -f iptables-save

# ---- R2-26 control: two full dumps succeed and publish ----
seed_pair; SAVE6_TRUNC=0 SAVE6_RC=0 HOST6_RC=0
save_firewall_rules; _rc=$?
check 'R2-26 control: full dumps save successfully' test "$_rc" == 0

# ---- R2-26 residual (GPT review): complete filter + truncated nat ----
seed_pair; _o4=$(sha256sum "$ABOX_DIR/iptables.v4" | awk '{print $1}'); _o6=$(sha256sum "$ABOX_DIR/iptables.v6" | awk '{print $1}')
SAVE6_TRUNC=2 SAVE6_RC=0 HOST6_RC=0
save_firewall_rules; _rc=$?
check 'R2-26 residual: truncated second table fails the save' test "$_rc" != 0
check 'R2-26 residual: old .v4 retained' test "$(sha256sum "$ABOX_DIR/iptables.v4" | awk '{print $1}')" == "$_o4"
check 'R2-26 residual: old .v6 retained' test "$(sha256sum "$ABOX_DIR/iptables.v6" | awk '{print $1}')" == "$_o6"

# ---- R2-09a: has_ipv6 false but host objectively has v6 -> dual required ----
: > "$RULES4"; : > "$RULES6"; : > "$SPY"
HAS6_RC=1 HOST6_RC=0 ALLOW_V6_FAIL=0
( allowPort 9443 tcp ); _rc=$?
check 'R2-09a allowPort rc 0 with dual success' test "$_rc" == 0
check 'R2-09a v4 rule installed' grep -qx '9443 tcp' "$RULES4"
check 'R2-09a v6 rule installed despite has_ipv6=false' grep -qx '9443 tcp' "$RULES6"

# ---- R2-09b: v6 failure after v4 insert rolls v4 back, no success ----
: > "$RULES4"; : > "$RULES6"; : > "$SPY"
HAS6_RC=1 HOST6_RC=0 ALLOW_V6_FAIL=1
( allowPort 9443 tcp ); _rc=$?
check 'R2-09b allowPort rc!=0 when v6 apply fails' test "$_rc" != 0
check 'R2-09b v4 rule rolled back after v6 failure' test "$(grep -c . "$RULES4" || true)" == 0
check 'R2-09b no v6 rule left' test "$(grep -c . "$RULES6" || true)" == 0

# ---- R2-02 control: truly no IPv6 -> IPv4-only success, no v6 calls ----
: > "$RULES4"; : > "$RULES6"; : > "$SPY"
HAS6_RC=1 HOST6_RC=1 ALLOW_V6_FAIL=0
( allowPort 9443 tcp ); _rc=$?
check 'R2-02 control: IPv4-only rc 0 when host has no usable IPv6' test "$_rc" == 0
check 'R2-02 control: v4 rule installed' grep -qx '9443 tcp' "$RULES4"
check 'R2-02 control: no v6 dispatch' test "$(grep -c 'ip6tables' "$SPY" || true)" == 0

if (( failures == 0 )); then printf 'ALL B3-R2 CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
