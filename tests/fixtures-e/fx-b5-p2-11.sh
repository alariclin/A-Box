#!/usr/bin/env bash
# B5 P2-11 (fix verification): the legacy-registry import must only
# register a rule it can attribute to Wallos. A generic ledger line
# (no Wallos identifier) plus a loopback-only state (BIND=127.0.0.1)
# is NOT attribution.
# Fixed behavior: import rc=0, but the registry does NOT gain
# 8080/tcp, and a subsequent reclaim deletes nothing (there is
# nothing of Wallos's to reclaim). FAILS on unfixed code (the
# import registers 8080/tcp and the reclaim deletes it).
# Control: the same ledger line with a PUBLIC state (BIND=0.0.0.0)
# IS Wallos-consistent and still imports (the fix must not
# over-block legitimate imports).
set -u
source "$(dirname "$0")/b5-prelude.sh"

wallos_remove_abox_iptables_accept() { printf 'del-iptables %s/%s\n' "$1" "$2" >> "$TMP/calls.log"; return 0; }
remove_abox_native_firewall_rule() { printf 'del-native %s/%s\n' "$1" "$2" >> "$TMP/calls.log"; return 0; }
save_firewall_rules() { return 0; }

# --- Fault case: loopback-only state + generic ledger line ---
write_state 'IMAGE=bellamy/wallos:2.0.0
VERSION=2.0.0
PORT=8080
TZ=UTC
BIND=127.0.0.1
MODE=https
PUBPORT='
touch "$WALLOS_DIR/.A-Box-managed"
# firewall_state_file_safe requires mode 600 + gid 0 (plain `>` under
# the exec wrapper's umask 0007 lands at 660/nogroup and the probe
# then errors instead of reading the ledger).
( umask 077; printf 'ufw|8080|tcp|rule\n' > "$ABOX_FW_STATE" )
chgrp 0 "$ABOX_FW_STATE"
: > "$TMP/calls.log"
wallos_fw_import_legacy_registry >"$TMP/imp11.log" 2>&1; rc_imp=$?
reg="$WALLOS_DIR/.fw-opened"
if [[ "$rc_imp" == 0 ]] && { [[ ! -f "$reg" ]] || ! grep -q '^8080/tcp$' "$reg"; }; then
    good "P2-11(import): loopback-only state (BIND=127.0.0.1) + generic ledger line -> import rc=0 but 8080/tcp is NOT registered as Wallos's"
else
    bad "P2-11(import): rc=$rc_imp registry=[$(cat "$reg" 2>/dev/null | tr '\n' ' ')]"
fi
wallos_fw_reclaim_registered >"$TMP/rec11.log" 2>&1; rc_rec=$?
if [[ "$rc_rec" == 0 ]] && ! grep -q 'del-iptables 8080/tcp' "$TMP/calls.log" \
   && ! grep -q 'del-native 8080/tcp' "$TMP/calls.log"; then
    good "P2-11(reclaim): after the refused import, reclaim deletes nothing for 8080/tcp (no Wallos opening to reclaim, rc=0)"
else
    bad "P2-11(reclaim): rc=$rc_rec calls=[$(cat "$TMP/calls.log" 2>/dev/null | tr '\n' ' ')]"
fi

# --- Control: the same ledger line with a PUBLIC state imports fine ---
write_state 'IMAGE=bellamy/wallos:2.0.0
VERSION=2.0.0
PORT=8080
TZ=UTC
BIND=0.0.0.0
MODE=https
PUBPORT='
rm -f -- "$WALLOS_DIR/.fw-opened"
wallos_fw_import_legacy_registry >"$TMP/imp11c.log" 2>&1; rc_impc=$?
if [[ "$rc_impc" == 0 ]] && grep -q '^8080/tcp$' "$WALLOS_DIR/.fw-opened"; then
    good "P2-11(control): public state (BIND=0.0.0.0) + the same generic ledger line -> 8080/tcp IS imported (Wallos-consistent); the fix does not over-block legitimate imports"
else
    bad "P2-11(control): rc=$rc_impc registry=[$(cat "$WALLOS_DIR/.fw-opened" 2>/dev/null | tr '\n' ' ')]"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
