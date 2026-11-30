#!/usr/bin/env bash
# B5 P2-12 (fix verification): an iptables-only opening must return
# its rollback entry on stdout, and an after-read failure must roll
# back the ledger entry instead of leaving it orphaned.
# Fixed behavior:
#  (A) iptables-only opening, allowPort rc=0, rule went absent->live:
#      rc=0 and stdout carries the synthetic rollback entry
#      "iptables|8080|tcp".
#  (B) ledger present, after-read fails: rc=1, stdout EMPTY, a loud
#      error on stderr, and the ledger line is gone (rolled back).
# FAILS on unfixed code ((A) stdout empty; (B) ledger line kept).
# Method: call the REAL _wallos_fw_open_tracked. (A) uses a STATEFUL
# iptables stub (-C answers from a recorded-rules file) + an
# allowPort stub that records the rule it opens. (B) uses the plain
# stubs + a counting _wallos_fw_ledger_lines wrapper (1st call
# returns the pre-seeded line, later calls fail) and the REAL
# delete/forget helpers.
set -u
source "$(dirname "$0")/b5-prelude.sh"

# --- (A): stateful iptables stub + recording allowPort ---
install_stateful_iptables() {
    cat > "$TMP/bin/iptables" <<'EOF_IPT_STATE'
#!/usr/bin/env bash
# Stateful iptables stub for P2-12(A): -C answers from $TMP/ipt-rules,
# -A records, everything else exits 1.
R="$TMP/ipt-rules"; : >> "$R"
proto=""; dport=""; prev=""
for a in "$@"; do
  [[ "$prev" == -p ]] && proto="$a"
  [[ "$prev" == --dport ]] && dport="$a"
  prev="$a"
done
case "$1" in
  -C) grep -qF "INPUT -p $proto --dport $dport -j ACCEPT" "$R" ;;
  -A) printf 'INPUT -p %s --dport %s -j ACCEPT\n' "$proto" "$dport" >> "$R" ;;
  *) exit 1 ;;
esac
EOF_IPT_STATE
    chmod +x "$TMP/bin/iptables"
    : > "$TMP/ipt-rules"
}
install_stateful_iptables
allowPort() { printf 'INPUT -p %s --dport %s -j ACCEPT\n' "${2:-tcp}" "${1:-8080}" >> "$TMP/ipt-rules"; return 0; }
out12a=$(_wallos_fw_open_tracked 8080 tcp 2>"$TMP/fw12a.err"); rc12a=$?
if [[ "$rc12a" == 0 ]] && [[ "$out12a" == 'iptables|8080|tcp' ]]; then
    good "P2-12(A): iptables-only opening rc=0 and stdout carries the synthetic rollback entry 'iptables|8080|tcp' (rule went absent->live, so the caller can roll it back)"
else
    bad "P2-12(A): rc=$rc12a stdout=[$out12a] stderr=$(cat "$TMP/fw12a.err")"
fi

# --- (B): after-read failure must roll back THIS call's new entry ---
# Restore the plain (always-failing) iptables stub from the prelude.
cat > "$TMP/bin/iptables" <<'EOF_IPT_DUMB'
#!/usr/bin/env bash
printf 'iptables %s\n' "$*" >> "$TMP/iptables.log"
exit 1
EOF_IPT_DUMB
chmod +x "$TMP/bin/iptables"
# The ledger starts EMPTY (no entry for 8080/tcp). allowPort writes
# the entry during the call (as the real one does), so the orphaned
# entry is genuinely this call's -- not a pre-existing rule. (GPT
# arbitration: the rollback must only undo what this call added; a
# rule already live before the call predates it and must not be
# deleted.)
rm -f -- "$ABOX_FW_STATE"
# Counting wrapper: 1st call (the _before read) returns EMPTY (rc 0,
# no output); every later call fails (the after-read failure).
_wll_n_file="$TMP/wll-n"; : > "$_wll_n_file"
_wll_body='local _n; _n=$(wc -l < "$_wll_n_file"); printf "x\n" >> "$_wll_n_file"; if (( _n == 0 )); then return 0; fi; return 1'
eval "_wallos_fw_ledger_lines() { $_wll_body; }"
# allowPort for (B): writes the ledger entry (mode 600, gid 0) and
# records the iptables rule, then succeeds.
allowPort() {
    ( umask 077; printf 'ufw|%s|%s|rule\n' "$1" "$2" > "$ABOX_FW_STATE" )
    chgrp 0 "$ABOX_FW_STATE" 2>/dev/null || true
    printf 'INPUT -p %s --dport %s -j ACCEPT\n' "${2:-tcp}" "${1:-8080}" >> "$TMP/ipt-rules"
    return 0
}
# Deleters succeed (logging stubs): the rule really is removed, so
# the record may be forgotten.
wallos_remove_abox_iptables_accept() { printf 'del-iptables %s/%s\n' "$1" "$2" >> "$TMP/del12b.log"; return 0; }
remove_abox_native_firewall_rule() { printf 'del-native %s/%s\n' "$1" "$2" >> "$TMP/del12b.log"; return 0; }
out12b=$(_wallos_fw_open_tracked 8080 tcp 2>"$TMP/fw12b.err"); rc12b=$?
if [[ "$rc12b" == 1 ]] && [[ -z "$out12b" ]] \
   && grep -q 'could not be tracked' "$TMP/fw12b.err" \
   && grep -q 'rolled back' "$TMP/fw12b.err" \
   && { [[ ! -f "$ABOX_FW_STATE" ]] || ! grep -q 'ufw|8080|tcp|rule' "$ABOX_FW_STATE"; }; then
    good "P2-12(B): ledger empty before, allowPort writes the entry, after-read fails -> rc=1, stdout EMPTY, loud 'could not be tracked ... rolled back' error, and THIS call's new ledger entry is gone (rolled back, not orphaned)"
else
    bad "P2-12(B): rc=$rc12b stdout=[$out12b] stderr=$(cat "$TMP/fw12b.err") ledger=[$(cat "$ABOX_FW_STATE" 2>/dev/null | tr '\n' ' ')]"
fi

# --- (B2, GPT arbitration): if the rollback delete itself fails, the record must be kept ---
rm -f -- "$ABOX_FW_STATE"
: > "$TMP/wll-n"   # reset the counting wrapper: _before empty, _after fails
wallos_remove_abox_iptables_accept() { printf 'del-iptables %s/%s FAIL\n' "$1" "$2" >> "$TMP/del12b2.log"; return 1; }
remove_abox_native_firewall_rule() { printf 'del-native %s/%s FAIL\n' "$1" "$2" >> "$TMP/del12b2.log"; return 1; }
out12b2=$(_wallos_fw_open_tracked 8080 tcp 2>"$TMP/fw12b2.err"); rc12b2=$?
if [[ "$rc12b2" == 1 ]] && [[ -z "$out12b2" ]] \
   && grep -q 'could not be tracked' "$TMP/fw12b2.err" \
   && grep -q 'could not be confirmed' "$TMP/fw12b2.err" \
   && grep -qxF 'ufw|8080|tcp|rule' "$ABOX_FW_STATE"; then
    good "P2-12(B2, GPT arbitration): after-read fails AND the rollback delete fails -> rc=1, stdout EMPTY, 'rollback could not be confirmed' error, and the ledger entry is KEPT (never deregister on an unverified delete)"
else
    bad "P2-12(B2): rc=$rc12b2 stdout=[$out12b2] stderr=$(cat "$TMP/fw12b2.err") ledger=[$(cat "$ABOX_FW_STATE" 2>/dev/null | tr '\n' ' ')]"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
