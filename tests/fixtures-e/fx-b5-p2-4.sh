#!/usr/bin/env bash
# B5 P2-4 (fix verification): once the container is gone, a menu
# re-run must still perform the uninstall cleanup (registry leftovers
# retried, not leaked forever).
# Fixed behavior: container already gone -> menu prints
# wl_remove_absent AND runs the cleanup (https/cftunnel/fail2ban
# teardowns + firewall reclaim), and says the leftover cleanup was
# retried. FAILS on unfixed code (zero cleanup calls, registry kept).
# Method: drive the REAL wallos_menu option 4 twice -- (A) container
# already gone with leftovers present, (B) container present (control).
# The 4 teardown functions are logging stubs (dispatch observation);
# the firewall delete helpers are logging stubs returning 0 so that a
# REAL reclaim, if called, empties the registry.
set -u
source "$(dirname "$0")/b5-prelude.sh"

confirm_yes_no() { return 0; }
wallos_https_teardown() { printf 'https\n' >> "$TMP/calls.log"; return 0; }
wallos_cftunnel_teardown() { printf 'cftunnel\n' >> "$TMP/calls.log"; return 0; }
wallos_cleanup_fail2ban_leftovers() { printf 'f2b\n' >> "$TMP/calls.log"; return 0; }
wallos_remove_abox_iptables_accept() { printf 'del-iptables %s/%s\n' "$1" "$2" >> "$TMP/calls.log"; return 0; }
remove_abox_native_firewall_rule() { printf 'del-native %s/%s\n' "$1" "$2" >> "$TMP/calls.log"; return 0; }
save_firewall_rules() { return 0; }

write_state 'IMAGE=bellamy/wallos:2.0.0
VERSION=2.0.0
PORT=8080
TZ=UTC
BIND=0.0.0.0
MODE=https
PUBPORT=8443'
touch "$WALLOS_DIR/.A-Box-managed"

# --- Scenario A: container already gone, leftovers present ---
docker_gone
printf '8080/tcp\n8443/tcp\n' > "$WALLOS_DIR/.fw-opened"
: > "$TMP/calls.log"
printf '4\n0\n' | wallos_menu > "$TMP/menu4a.log" 2>&1; rca=$?
absent_msg=$(tr_msg wl_remove_absent 2>/dev/null || true)
cleanup_msg=$(tr_msg wl_remove_absent_cleanup 2>/dev/null || true)
reg="$WALLOS_DIR/.fw-opened"
if [[ "$rca" == 0 ]] && grep -qF "$absent_msg" "$TMP/menu4a.log" \
   && grep -qF "$cleanup_msg" "$TMP/menu4a.log" \
   && grep -q '^https$' "$TMP/calls.log" \
   && grep -q '^cftunnel$' "$TMP/calls.log" \
   && grep -q '^f2b$' "$TMP/calls.log" \
   && grep -q 'del-iptables 8080/tcp' "$TMP/calls.log" \
   && { [[ ! -f "$reg" ]] || [[ ! -s "$reg" ]]; }; then
    good "P2-4(A): container gone -> menu prints wl_remove_absent + leftover-cleanup note, and runs the full cleanup (https + cftunnel + f2b teardowns, firewall delete for 8080/tcp); the registry is now empty, so a previous partial uninstall's leftovers are retried instead of leaking forever"
else
    bad "P2-4(A): rc=$rca absent_msg_present=$(grep -cF "$absent_msg" "$TMP/menu4a.log" || true) cleanup_msg_present=$(grep -cF "$cleanup_msg" "$TMP/menu4a.log" || true) calls=[$(cat "$TMP/calls.log" 2>/dev/null | tr '\n' ' ')] registry=[$(cat "$WALLOS_DIR/.fw-opened" 2>/dev/null | tr '\n' ' ')]"
fi

# --- Scenario B (control): container present, removal succeeds ---
docker_present
: > "$TMP/calls.log"
printf '4\n0\n' | wallos_menu > "$TMP/menu4b.log" 2>&1; rcb=$?
removed_msg=$(tr_msg wl_removed 2>/dev/null || true)
if [[ "$rcb" == 0 ]] && grep -qF "$removed_msg" "$TMP/menu4b.log" \
   && grep -q '^https$' "$TMP/calls.log" \
   && grep -q '^cftunnel$' "$TMP/calls.log" \
   && grep -q '^f2b$' "$TMP/calls.log" \
   && grep -q 'del-iptables 8080/tcp' "$TMP/calls.log" \
   && ! grep -qF "$cleanup_msg" "$TMP/menu4b.log"; then
    good "P2-4(B, control): container present -> removal succeeds and all cleanup runs (https + cftunnel + f2b teardowns, firewall delete for 8080/tcp); the absent-cleanup note is NOT printed on the success path"
else
    bad "P2-4(B): rc=$rcb removed_msg_present=$(grep -cF "$removed_msg" "$TMP/menu4b.log" || true) cleanup_msg_present=$(grep -cF "$cleanup_msg" "$TMP/menu4b.log" || true) calls=[$(cat "$TMP/calls.log" 2>/dev/null | tr '\n' ' ')]"
fi

# --- Scenario C (GPT arbitration): Docker daemon unreachable -> refuse, no cleanup ---
docker_gone
INSPECT_ERR=daemon; export INSPECT_ERR
printf '8080/tcp\n8443/tcp\n' > "$WALLOS_DIR/.fw-opened"
: > "$TMP/calls.log"
printf '4\n0\n' | wallos_menu > "$TMP/menu4c.log" 2>&1; rcc=$?
unknown_msg=$(tr_msg wl_remove_unknown 2>/dev/null || true)
if [[ "$rcc" == 0 ]] && grep -qF "$unknown_msg" "$TMP/menu4c.log" \
   && [[ ! -s "$TMP/calls.log" ]] \
   && grep -q '^8080/tcp$' "$WALLOS_DIR/.fw-opened" \
   && grep -q '^8443/tcp$' "$WALLOS_DIR/.fw-opened"; then
    good "P2-4(C, GPT arbitration): Docker daemon unreachable -> menu prints wl_remove_unknown and runs ZERO cleanup (no https/cftunnel/f2b teardowns, no firewall deletes); the registry is untouched, so a transient daemon failure can never tear down a still-running container's front/tunnel/firewall"
else
    bad "P2-4(C): rc=$rcc unknown_msg_present=$(grep -cF "$unknown_msg" "$TMP/menu4c.log" || true) calls=[$(cat "$TMP/calls.log" 2>/dev/null | tr '\n' ' ')] registry=[$(cat "$WALLOS_DIR/.fw-opened" 2>/dev/null | tr '\n' ' ')]"
fi
unset INSPECT_ERR

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
