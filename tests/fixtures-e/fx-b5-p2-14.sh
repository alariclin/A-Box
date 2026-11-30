#!/usr/bin/env bash
# B5 P2-14 (fix verification): the install tail must not swallow an
# old-port import failure, and reclaim's internal import must cover
# the OLD ports (not only the new state).
# Fixed behavior:
#  - the tail's explicit import of old 8080/tcp fails (the register
#    is faulted) -> the tail prints a loud warning NAMING 8080/tcp
#    (no `|| true` silence), and the reclaim below retries the same
#    port through _wallos_reclaim_import_extra (register attempted
#    for 8080/tcp at least twice: tail import + reclaim retry).
#    The tail itself still returns 0 (the install succeeded; a stale
#    firewall rule is a warning, not an install failure).
#  - a direct reclaim with _wallos_reclaim_import_extra=('8080/tcp')
#    also attempts the old port and fails LOUDLY (rc=1 + warning)
#    instead of silently succeeding while the old port stays live.
# FAILS on unfixed code (no warning naming 8080, only one register
# attempt, reclaim rc=0).
# Method: extract the REAL install tail from the built install.sh at
# runtime (content anchors), wrap it as wallos_install_tail(), and
# drive it. The register is faulted only for 8080/tcp (logging
# wrapper); the ledger line makes 8080/tcp look live.
set -u
source "$(dirname "$0")/b5-prelude.sh"

# Extract the install tail from the built install.sh by content
# anchors: start = the `if (( running == 1 )); then` line just above
# the `wallos_upgrade_journal_write committed` call; end = the
# `[[ -z "$backup" ]] || msg "$(tprintf wl_backup "$backup")"` line.
_start=$(grep -n "wallos_upgrade_journal_write committed" "$INSTALL_SH" | head -1 | cut -d: -f1)
_end=$(grep -n 'tprintf wl_backup "\$backup"' "$INSTALL_SH" | head -1 | cut -d: -f1)
_start=$((_start - 1))
{
    printf 'wallos_install_tail() {\n'
    sed -n "${_start},${_end}p" "$INSTALL_SH"
    printf '}\n'
} > "$TMP/tail.sh"
source "$TMP/tail.sh"

# Logging wrapper around the real register: every call is logged;
# 8080/tcp is faulted (simulates the register failing for the old
# port, as in the original defect).
eval "$(declare -f wallos_fw_register_opened | sed 's/^wallos_fw_register_opened()/_wallos_fw_register_opened_real()/')"
wallos_fw_register_opened() {
    printf 'register %s/%s\n' "${1:-}" "${2:-tcp}" >> "$TMP/reg-calls.log"
    if [[ "${1:-}" == '8080' ]]; then return 1; fi
    _wallos_fw_register_opened_real "$@"
}
wallos_php_gate_warn() { return 0; }
wallos_bruteforce_protection() { return 0; }
wallos_public_urls() { return 0; }

write_state 'IMAGE=bellamy/wallos:2.0.0
VERSION=2.0.0
PORT=9090
TZ=UTC
BIND=127.0.0.1
MODE=http
PUBPORT='
touch "$WALLOS_DIR/.A-Box-managed"
# firewall_state_file_safe requires mode 600 + gid 0 (see P2-11):
# without it the import's liveness probe errors (rc=2) before it ever
# reaches the register, so the attempt-count assertion fails on a
# fixture artifact, not the product.
( umask 077; printf 'ufw|8080|tcp|rule\n' > "$ABOX_FW_STATE" )
chgrp 0 "$ABOX_FW_STATE"
mkdir -p "$WALLOS_DIR/backups"
: > "$TMP/reg-calls.log"

run_tail() {
    local _tail_bind="${1:-0.0.0.0}" _tail_log="${2:-$TMP/tail14.log}"
    local running=1 old_image='bellamy/wallos:2.0.0' old_port=8080 old_tz=UTC old_bind="$_tail_bind"
    local backup="$WALLOS_DIR/backups/wallos-20261130T000000Z.tar.gz" was_running=1
    local old_image_id="$IMG_ID"
    local old_container_id="$OLD_ID"
    local _wallos_created_id="$NEW_ID"
    local _old_pubport='' wmode=http port=9090 pubport=9090 bind_address='127.0.0.1' security_note=''
    local -a _fw_added=()
    : > "$backup"
    wallos_install_tail </dev/null >"$_tail_log" 2>&1
    echo $? > "$TMP/rc14"
}
run_tail '0.0.0.0' "$TMP/tail14.log"; rc14=$(cat "$TMP/rc14")
reg8080_after_tail=$(grep -c '^register 8080/tcp$' "$TMP/reg-calls.log" || true)
if [[ "$rc14" == 0 ]] \
   && grep -q 'Failed to import the previous Wallos firewall opening 8080/tcp' "$TMP/tail14.log" \
   && grep -q 'Failed to reclaim a stale Wallos firewall opening' "$TMP/tail14.log" \
   && (( reg8080_after_tail >= 2 )); then
    good "P2-14(tail): old 8080/tcp still live and its import fails -> tail warns loudly NAMING 8080/tcp ('Failed to import the previous Wallos firewall opening 8080/tcp'), the reclaim retries it (register attempted $reg8080_after_tail times for 8080/tcp: tail import + reclaim retry) and warns ('Failed to reclaim a stale Wallos firewall opening'); tail rc stays 0 (install succeeded, stale rule is a warning)"
else
    bad "P2-14(tail): rc=$rc14 reg8080_attempts=$reg8080_after_tail log=$(head -c 500 "$TMP/tail14.log")"
fi

# --- Direct reclaim: the old port must be attempted and fail loudly ---
printf '9090/tcp\n' > "$WALLOS_DIR/.fw-opened"
_wallos_reclaim_import_extra=('8080/tcp')
wallos_fw_reclaim_registered 9090/tcp >"$TMP/rec14.log" 2>&1; rc_rec14=$?
reg8080_total=$(grep -c '^register 8080/tcp$' "$TMP/reg-calls.log" || true)
if [[ "$rc_rec14" == 1 ]] && (( reg8080_total >= 3 )) \
   && grep -q 'Could not fully verify the Wallos firewall registry' "$TMP/rec14.log"; then
    good "P2-14(reclaim): direct reclaim with _wallos_reclaim_import_extra=('8080/tcp') attempts the OLD port ($reg8080_total register attempts total) and fails LOUDLY rc=1 ('Could not fully verify the Wallos firewall registry') instead of silently succeeding while 8080/tcp stays live"
else
    bad "P2-14(reclaim): rc=$rc_rec14 reg8080_attempts=$reg8080_total log=$(head -c 300 "$TMP/rec14.log")"
fi

# --- Loopback old BIND (GPT arbitration): old port is not a public Wallos opening ---
reg_before_lb=$(grep -c '^register 8080/tcp$' "$TMP/reg-calls.log" || true)
run_tail '127.0.0.1' "$TMP/tail14-lb.log"; rc14lb=$(cat "$TMP/rc14")
reg_after_lb=$(grep -c '^register 8080/tcp$' "$TMP/reg-calls.log" || true)
if [[ "$rc14lb" == 0 ]] \
   && ! grep -q 'Failed to import the previous Wallos firewall opening 8080/tcp' "$TMP/tail14-lb.log" \
   && ! grep -q 'Failed to reclaim a stale Wallos firewall opening' "$TMP/tail14-lb.log" \
   && [[ "$reg_after_lb" == "$reg_before_lb" ]]; then
    good "P2-14(loopback, GPT arbitration): old BIND=127.0.0.1 -> the tail does NOT import old 8080/tcp (register attempts for 8080/tcp unchanged at $reg_after_lb) and warns about nothing: a loopback-only old container never opened a public rule, so a generic live rule for its port belongs to some other feature and must not be claimed"
else
    bad "P2-14(loopback): rc=$rc14lb reg8080_before=$reg_before_lb reg8080_after=$reg_after_lb log=$(head -c 400 "$TMP/tail14-lb.log")"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
