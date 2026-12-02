#!/usr/bin/env bash
# B3 Batch T2-R2a fix verification (20261130): R2-15, R2-20, R2-21.
# All three live in the firewall restore leg (src/04-registry.sh):
#  R2-21: clean_chain treated an awk failure (empty stdout) as a
#         verified "no owned rules" and reported success.
#  R2-15: a snapshot that passed the OUTER validation but failed the
#         leg's own snapshot_valid fell into the tmp='' clean-only
#         path: live A-Box rules were deleted with nothing to restore
#         them from, and the leg reported success.
#  R2-20: a late clamp-verification failure returned 1 AFTER the final
#         ACCEPT policy was in place, bypassing the rollback/re-clamp
#         block and leaving an unverified final ACCEPT.
# Asserts FIXED behaviour of the REAL clean_chain / _fw_restore_leg /
# snapshot_valid / restore_one extracted from the built install.sh,
# driven against a file-backed fake iptables model. reorder_policy is
# stubbed (its own reorder logic is covered by the A1 cases and the
# existing fixtures); the A1 cases r2-15/r2-20/r2-21 verify the same
# defects end-to-end.
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r2t2a.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
export ABOX_LANG=en
mkdir -p "$T/model" "$T/fakebin" "$T/bin"
umask 027

_trap_cleanup() {
    # GPT re-review: the trap must only remove files THIS run created.
    # /run/A-Box-firewall-restore-backup.* may hold another restore's
    # preserved pre-delete backup; a host-wide glob deletes it. Only
    # files absent from the startup snapshot are removed.
    local _f
    for _f in /run/A-Box-firewall-restore-backup.* /run/A-Box-firewall-restore-clamped.* /run/A-Box-firewall-restore-live.* /run/A-Box-firewall-restore-rollback.* /run/A-Box-firewall-restore-cmp.*; do
        [[ -e "$_f" ]] || continue
        grep -qxF -- "$_f" "$T/run-before.list" 2>/dev/null && continue
        rm -f -- "$_f"
    done
    command rm -rf -- "$T"; true
}
trap '_trap_cleanup' EXIT
# Snapshot the pre-existing /run files before any test runs, so the
# trap above can tell this run's files from another restore's.
for _g in backup clamped live rollback cmp; do ls /run/A-Box-firewall-restore-${_g}.* 2>/dev/null; done > "$T/run-before.list" || true

# _fw_restore_leg cannot use fx_extract_func: the next function header
# after it is far past the generated restore script's top-level code,
# which would execute (and exit 1) at source time. Cut at its own
# closing `}` (first column-0 `}` after the header).
_fx_extract_leg() {
    local s e
    s=$(grep -n "^_fw_restore_leg() {" "$INSTALL_SH" | head -1 | cut -d: -f1)
    [[ -n "$s" ]] || return 1
    e=$(awk -v s="$s" 'NR > s && /^}$/ { print NR; exit }' "$INSTALL_SH")
    [[ -n "$e" ]] || return 1
    sed -n "${s},${e}p" "$INSTALL_SH" > "$T/fn-_fw_restore_leg.sh"
}
for _fn in clean_chain snapshot_valid snapshot_owned snapshot_test_valid restore_one _fw_foreign_rules_match _fw_foreign_rules _fw_live_matches_backup _iptables_q _iptables_do _iptables_probe_w _iptables_cmd_approved host_has_usable_ipv6; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1091
    source "$T/fn-$_fn.sh"
done
_fx_extract_leg || exit 1
# shellcheck disable=SC1091
source "$T/fn-_fw_restore_leg.sh"
fx_extract_i18n "$T/i18n.sh" || exit 1
# shellcheck disable=SC1091
source "$T/i18n.sh"
fx_extract_colors "$T/colors.sh"
# shellcheck disable=SC1091
source "$T/colors.sh"

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
reorder_policy() { printf 'reorder %s\n' "$1" >> "$SPY"; return "${REORDER_RC:-0}"; }

# ---- file-backed fake iptables model ----
# $T/model/filter.policy, filter.rules (one -A line each), nat.rules.
# Env knobs (per test): VERIFY_FAIL=1 (-S INPUT fails once the clamp
# was removed and none remains), DEL_CLAMP_FAIL=1 (-D of the clamp fails).
cat > "$T/fakebin/iptables" <<'FAKE_EOF'
#!/usr/bin/env bash
# Minimal model-backed fake iptables/ip6tables for the restore-leg fixture.
M="${T:?}/model"
pol() { cat "$M/filter.policy" 2>/dev/null || echo DROP; }
rules() { cat "$M/filter.rules" 2>/dev/null || true; }
# Strip -w/--noflush/--test/-t <table> wrappers; report the core op.
args=(); table=filter; testmode=0
while (( $# )); do
  case "$1" in
    -w|--noflush) shift;;
    --test) testmode=1; shift;;
    -t) table="$2"; shift 2;;
    *) args+=("$1"); shift;;
  esac
done
case "${args[0]:-}" in
  --version) exit 0;;
  -S)
    if [[ "$table" == nat ]]; then
      [[ -f "$M/nat-missing" ]] && { echo "iptables: Table does not exist" >&2; exit 1; }
      cat "$M/nat.rules" 2>/dev/null || true; exit 0
    fi
    if [[ "${VERIFY_FAIL:-0}" == 1 && -f "$M/.clamp-removed" ]] && ! grep -q 'A-Box-restore-clamp' "$M/filter.rules" 2>/dev/null; then
      exit 4
    fi
    printf -- '-P INPUT %s\n' "$(pol)"
    rules
    exit 0;;
  -P) printf '%s\n' "${args[2]}" > "$M/filter.policy"; exit 0;;
  -I)
    # -I INPUT <n> <rule...>: insert a -A line at position n (1-based).
    _n="${args[2]}"; _rule="${args[*]:3}"
    if [[ "$_rule" == *'A-Box-restore-clamp'* ]]; then _rule='-A INPUT -j DROP -m comment --comment "A-Box-restore-clamp"'; else _rule="-A INPUT $_rule"; fi
    _tmp="$M/.ins"; : > "$_tmp"
    _i=0
    while IFS= read -r _l || [[ -n "$_l" ]]; do
      _i=$(( _i + 1 ))
      [[ "$_i" == "$_n" ]] && printf '%s\n' "$_rule" >> "$_tmp"
      printf '%s\n' "$_l" >> "$_tmp"
    done < "$M/filter.rules" 2>/dev/null
    [[ "$_i" -lt "$_n" ]] && printf '%s\n' "$_rule" >> "$_tmp"
    mv "$_tmp" "$M/filter.rules"
    # GPT re-review race hook: a concurrent writer (deploy/reorder do
    # not take the restore lock) adds its owned rule while the leg
    # installs the clamp -- between the leg's live check and
    # clean_chain's re-list.
    if [[ "${INJECT_RACE:-0}" == 1 && "$_rule" == *'A-Box-restore-clamp'* ]]; then
      printf '%s\n' '-A INPUT -p tcp -m tcp --dport 9444 -m comment --comment "A-Box-9444-tcp-WL" -j ACCEPT' >> "$M/filter.rules"
    fi
    exit 0;;
  -D)
    _rule="${args[*]:2}"
    if [[ "$_rule" == *'A-Box-restore-clamp'* && "${DEL_CLAMP_FAIL:-0}" == 1 ]]; then exit 1; fi
    if [[ "$_rule" == *'A-Box-restore-clamp'* ]]; then touch "$M/.clamp-removed"; fi
    # Rebuild dropping the first line whose comment matches the -D comment.
    _tmp2="$M/.del2"; : > "$_tmp2"; _done=0
    _want=$(printf '%s' "$_rule" | grep -o 'A-Box-[^ "]*' | head -n 1)
    while IFS= read -r _l || [[ -n "$_l" ]]; do
      if [[ "$_done" == 0 && -n "$_want" && "$_l" == *"$_want"* ]]; then _done=1; continue; fi
      printf '%s\n' "$_l" >> "$_tmp2"
    done < "$M/filter.rules" 2>/dev/null
    mv "$_tmp2" "$M/filter.rules"
    # GPT re-review lookalike hook: a concurrent writer adds a foreign
    # rule whose comment merely CONTAINS 'A-Box-restore-clamp' just
    # after the leg deletes the real clamp -- the verification must
    # not mistake it for the clamp.
    if [[ "${INJECT_LOOKALIKE:-0}" == 1 && "$_done" == 1 ]]; then
      printf '%s\n' '-A INPUT -p tcp -m tcp --dport 9445 -m comment --comment "A-Box-restore-clamp-stale" -j DROP' >> "$M/filter.rules"
    fi
    [[ "$_done" == 1 ]];;
  *) exit 0;;
esac
FAKE_EOF
chmod 755 "$T/fakebin/iptables"
ln -sf iptables "$T/fakebin/ip6tables"
# iptables-save: dump the model as a save file.
cat > "$T/fakebin/iptables-save" <<'FAKE_EOF'
#!/usr/bin/env bash
M="${T:?}/model"
printf '*filter\n:INPUT %s [0:0]\n' "$(cat "$M/filter.policy" 2>/dev/null || echo DROP)"
cat "$M/filter.rules" 2>/dev/null || true
printf 'COMMIT\n'
FAKE_EOF
chmod 755 "$T/fakebin/iptables-save"
ln -sf iptables-save "$T/fakebin/ip6tables-save"
# iptables-restore: --test validates; otherwise applies the *filter section.
# --noflush appends the file's rules to the existing model (the real
# --noflush never flushes: the installed clamp survives the restore).
# Without --noflush the model is replaced (flush semantics, as the
# leg's rollback flush-restore relies on).
cat > "$T/fakebin/iptables-restore" <<'FAKE_EOF'
#!/usr/bin/env bash
M="${T:?}/model"
testmode=0; noflush=0; for a in "$@"; do [[ "$a" == --test ]] && testmode=1; [[ "$a" == --noflush ]] && noflush=1; done
_in=$(cat)
printf '%s' "$_in" | grep -q '^\*filter' || exit 1
printf '%s' "$_in" | grep -q '^COMMIT' || exit 1
[[ "$testmode" == 1 ]] && exit 0
_pol=$(printf '%s' "$_in" | awk '/^:INPUT[ \t]/ {print $2; exit}')
[[ -n "$_pol" ]] && printf '%s\n' "$_pol" > "$M/filter.policy"
if [[ "$noflush" == 1 ]]; then
  printf '%s' "$_in" | awk '/^\*filter$/ {f=1; next} /^COMMIT$/ {f=0} f && /^-A /' >> "$M/filter.rules"
else
  printf '%s' "$_in" | awk '/^\*filter$/ {f=1; next} /^COMMIT$/ {f=0} f && /^-A /' > "$M/filter.rules"
fi
exit 0
FAKE_EOF
chmod 755 "$T/fakebin/iptables-restore"
ln -sf iptables-restore "$T/fakebin/ip6tables-restore"
export PATH="$T/fakebin:/usr/bin:/bin"

D6='-A INPUT -p tcp -m tcp --dport 9443 -m comment --comment "A-Box-9443-tcp-DROP6" -j DROP'
setup_model() { # $1=policy $2=rule-or-EMPTY (live INPUT)
    printf '%s\n' "${1:-DROP}" > "$T/model/filter.policy"
    : > "$T/model/filter.rules"
    [[ -n "${2:-}" ]] && printf '%s\n' "$2" >> "$T/model/filter.rules"
    : > "$T/model/nat.rules"
    rm -f "$T/model/.clamp-removed" "$T/model/nat-missing"
}
make_snapshot() { # $1=out $2=policy $3=rule-or-EMPTY
    { printf '*filter\n:INPUT %s [0:0]\n' "$2"; [[ -n "${3:-}" ]] && printf '%s\n' "$3"; printf 'COMMIT\n'; } > "$1"
    chmod 600 "$1"
}
live_has() { grep -qF -- "$1" "$T/model/filter.rules" 2>/dev/null; }
live_policy() { cat "$T/model/filter.policy" 2>/dev/null; }
live_clamp() { grep -c 'A-Box-restore-clamp' "$T/model/filter.rules" 2>/dev/null || true; }
# Exact count of the REAL clamp line (a lookalike comment containing
# the substring must not count).
live_clamp_exact() { grep -cF -- '-A INPUT -j DROP -m comment --comment "A-Box-restore-clamp"' "$T/model/filter.rules" 2>/dev/null || true; }

failures=0
check() { local _label="$1"; shift; if "$@"; then fx_pass "$_label"; else fx_fail "$_label"; failures=$((failures + 1)); fi; }

# ---- R2-21: clean_chain with a failing awk ----
# Fake awk: the owned-rule selection program (contains sub(/^-A /,"-D "))
# fails rc 2 with empty stdout; every other awk delegates to the real one.
cat > "$T/fakebin/awk" <<'FAKE_EOF'
#!/usr/bin/env bash
for a in "$@"; do case "$a" in *'sub(/^-A /,"-D ")'*) exit 2;; esac; done
exec /usr/bin/awk "$@"
FAKE_EOF
chmod 755 "$T/fakebin/awk"
setup_model DROP "$D6"
clean_chain ip6tables filter INPUT; _rc=$?
check 'R2-21 clean_chain rc 1 when the selection awk fails' test "$_rc" != 0
check 'R2-21 clean_chain leaves the live rule untouched on awk failure' live_has "$D6"
rm -f "$T/fakebin/awk"; hash -r
setup_model DROP "$D6"
clean_chain ip6tables filter INPUT; _rc=$?
check 'R2-21 clean_chain rc 0 with a working awk' test "$_rc" == 0
check 'R2-21 clean_chain removes the owned rule with a working awk' test "$(grep -c 'A-Box-9443' "$T/model/filter.rules" 2>/dev/null || true)" == 0

# ---- RES-LEG1 (item 6): clean_chain must not delete a foreign rule whose comment starts with an owned tag ----
# A foreign admin note "A-Box-444-tcp maintenance note" shares the
# tag prefix but is not an A-Box rule (the closing quote is not
# right after the tag). The loose `"?([ \t\r]|$)` tail let the
# space after the tag satisfy the terminator, so clean_chain
# deleted it. The genuine 443 rule (listed second, distinct port
# so the fake -D's first-token match cannot collide) must still
# be deleted. The note rule is listed FIRST: the loose awk picks
# the first owned-looking rule, so the baseline deletes the note.
setup_model DROP '-A INPUT -p tcp -m tcp --dport 444 -m comment --comment "A-Box-444-tcp maintenance note" -j ACCEPT'
printf '%s\n' '-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "A-Box-443-tcp" -j ACCEPT' >> "$T/model/filter.rules"
clean_chain ip6tables filter INPUT; _rc=$?
check 'RES-LEG1 clean_chain rc 0' test "$_rc" == 0
check 'RES-LEG1 foreign maintenance-note rule survives clean_chain' grep -q 'A-Box-444-tcp maintenance note' "$T/model/filter.rules"
check 'RES-LEG1 genuine owned rule is still deleted by clean_chain' test "$(grep -c 'A-Box-443-tcp' "$T/model/filter.rules" 2>/dev/null || true)" == 0

# ---- R2-15: snapshot passes the OUTER view, fails the leg's view ----
# Counting-grep shim: the 2nd+ grep mentioning the snapshot path fails,
# modelling the view that vanished between outer validation and the leg.
SNAP="$T/iptables.v6"
make_snapshot "$SNAP" DROP "$D6"
cat > "$T/fakebin/grep" <<'FAKE_EOF'
#!/usr/bin/env bash
for a in "$@"; do case "$a" in *iptables.v6*)
  _c=0; [[ -f "${T:?}/.grep-v6-count" ]] && _c=$(cat "${T:?}/.grep-v6-count" 2>/dev/null || echo 0)
  _c=$(( _c + 1 )); printf '%s' "$_c" > "${T:?}/.grep-v6-count"
  (( _c >= 2 )) && exit 1
  exec /bin/grep "$@";;
esac; done
exec /bin/grep "$@"
FAKE_EOF
chmod 755 "$T/fakebin/grep"
export PATH="$T/fakebin:/usr/bin:/bin"
setup_model DROP "$D6"
rm -f "$T/.grep-v6-count"
SNAP_SHA0=$(sha256sum "$SNAP" | awk '{print $1}')
snapshot_valid "$SNAP"; _outer=$?   # outer validation: 1st grep, passes
check 'R2-15 outer snapshot_valid passes (1st view)' test "$_outer" == 0
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r215.err" 2>&1; _rc=$?
check 'R2-15 leg rc 1 when its snapshot view vanished' test "$_rc" != 0
check 'R2-15 leg keeps the live D6 rule' live_has "$D6"
check 'R2-15 leg leaves the snapshot file unchanged' test "$(sha256sum "$SNAP" | awk '{print $1}')" == "$SNAP_SHA0"
check 'R2-15 leg installs no clamp' test "$(live_clamp)" == 0
check 'R2-15 leg says it refused' grep -q 'refusing to delete' "$T/r215.err"
rm -f "$T/fakebin/grep"; hash -r
# Positive control: valid snapshot, no shims -> rc 0, rule restored,
# backup removed, policy from the snapshot. (Backup counts are
# differential: earlier tests intentionally leave backups behind.)
_bk_before=$(ls /run/A-Box-firewall-restore-backup.* 2>/dev/null | wc -l)
setup_model DROP "$D6"
make_snapshot "$SNAP" ACCEPT "$D6"
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r215c.err" 2>&1; _rc=$?
check 'R2-15 control: leg rc 0 with a valid snapshot' test "$_rc" == 0
check 'R2-15 control: D6 restored from the snapshot' live_has "$D6"
check 'R2-15 control: policy is the snapshot policy (ACCEPT)' test "$(live_policy)" == ACCEPT
check 'R2-15 control: no clamp left behind' test "$(live_clamp)" == 0
check 'R2-15 control: no restore backup left behind' test "$(ls /run/A-Box-firewall-restore-backup.* 2>/dev/null | wc -l)" == "$_bk_before"

# ---- R2-20: late clamp-verification failure must roll back ----
_bk_before=$(ls /run/A-Box-firewall-restore-backup.* 2>/dev/null | wc -l)
setup_model DROP "$D6"
make_snapshot "$SNAP" ACCEPT "$D6"
export VERIFY_FAIL=1
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r220.err" 2>&1; _rc=$?
unset VERIFY_FAIL
check 'R2-20 verification failure -> rc 1' test "$_rc" != 0
check 'R2-20 verification failure -> policy rolled back to DROP (not unverified ACCEPT)' test "$(live_policy)" == DROP
check 'R2-20 verification failure -> backup preserved for manual recovery' test "$(ls /run/A-Box-firewall-restore-backup.* 2>/dev/null | wc -l)" -gt "$_bk_before"
check 'R2-20 verification failure -> reports the verification failure' grep -q 'could not verify the temporary clamp rule is gone' "$T/r220.err"
check 'R2-20 verification failure -> reports the rollback' grep -q 'pre-delete backup restored' "$T/r220.err"
# Control: clamp delete fails -> keep the old behaviour (rc 1, clamp
# kept, "could not be removed" reported).
setup_model DROP "$D6"
make_snapshot "$SNAP" ACCEPT "$D6"
export DEL_CLAMP_FAIL=1
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r220c.err" 2>&1; _rc=$?
unset DEL_CLAMP_FAIL
check 'R2-20 control: unremovable clamp -> rc 1' test "$_rc" != 0
check 'R2-20 control: clamp kept as head protection' test "$(live_clamp)" -gt 0
check 'R2-20 control: reports could not be removed' grep -q 'could not be removed' "$T/r220c.err"

# ---- GPT re-review (R2-15 race): a writer adds an owned rule after
# the leg's live check but before clean_chain lists. The leg enters
# clean-only (tmp='') with no snapshot to restore from: the writer's
# rule must survive and the leg must still succeed.
WRITER='-A INPUT -p tcp -m tcp --dport 9444 -m comment --comment "A-Box-9444-tcp-WL" -j ACCEPT'
# Invalid snapshot (foreign rule) + no live rules at check time.
setup_model DROP ''
{ printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 1 -j ACCEPT\nCOMMIT\n'; } > "$SNAP"; chmod 600 "$SNAP"
export INJECT_RACE=1
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r215race.err" 2>&1; _rc=$?
unset INJECT_RACE
check 'R2-15 race: leg rc 0 on the clean-only path' test "$_rc" == 0
check 'R2-15 race: writer rule survives the clean-only leg' live_has "$WRITER"
check 'R2-15 race: no clamp left behind' test "$(live_clamp)" == 0
check 'R2-15 race: policy is the live policy (DROP)' test "$(live_policy)" == DROP

# ---- GPT re-review (R2-15 -s scope): a snapshot truncated to zero
# fails snapshot_valid AND -s, so the old leg entered clean-only
# without the live check. Empty + live rule must refuse like a
# present-but-invalid snapshot; empty + no live rules must succeed.
: > "$SNAP"; chmod 600 "$SNAP"
setup_model DROP "$D6"
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r215empty.err" 2>&1; _rc=$?
check 'R2-15 empty snapshot + live rule -> rc 1' test "$_rc" != 0
check 'R2-15 empty snapshot + live rule -> D6 kept' live_has "$D6"
check 'R2-15 empty snapshot + live rule -> says it refused' grep -q 'refusing to delete' "$T/r215empty.err"
setup_model DROP ''
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r215empty0.err" 2>&1; _rc=$?
check 'R2-15 empty snapshot + no live rules -> rc 0' test "$_rc" == 0
check 'R2-15 empty snapshot + no live rules -> no clamp left behind' test "$(live_clamp)" == 0

# ---- GPT re-review (R2-20 grep rc 2): a verification grep that
# errors (exit 2) is not a verified absence. The leg must fail closed
# (rollback to the DROP-clamped backup, rc 1), not report success.
cat > "$T/fakebin/grep" <<'FAKE_EOF'
#!/usr/bin/env bash
for a in "$@"; do case "$a" in *'A-Box-restore-clamp'*) exit 2;; esac; done
exec /bin/grep "$@"
FAKE_EOF
chmod 755 "$T/fakebin/grep"
# Bash hashes command paths: without this, the leg keeps calling the
# /usr/bin/grep hashed during the earlier tests, not the new shim.
hash -r
_bk_before=$(ls /run/A-Box-firewall-restore-backup.* 2>/dev/null | wc -l)
setup_model DROP "$D6"
make_snapshot "$SNAP" ACCEPT "$D6"
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r220grep.err" 2>&1; _rc=$?
rm -f "$T/fakebin/grep"; hash -r
check 'R2-20 grep rc 2 -> leg rc 1 (fail closed)' test "$_rc" != 0
check 'R2-20 grep rc 2 -> policy rolled back to DROP' test "$(live_policy)" == DROP
check 'R2-20 grep rc 2 -> backup preserved for manual recovery' test "$(ls /run/A-Box-firewall-restore-backup.* 2>/dev/null | wc -l)" -gt "$_bk_before"
check 'R2-20 grep rc 2 -> reports the verification failure' grep -q 'could not verify the temporary clamp rule is gone' "$T/r220grep.err"

# ---- GPT re-review (R2-20 exact match): a foreign rule whose comment
# merely CONTAINS 'A-Box-restore-clamp' must not count as the clamp.
# The lookalike is injected just after the real clamp is deleted, so
# it is live at verification time; the real clamp is gone, so the leg
# must succeed (rc 0) and leave the foreign rule alone.
LOOKALIKE='-A INPUT -p tcp -m tcp --dport 9445 -m comment --comment "A-Box-restore-clamp-stale" -j DROP'
setup_model DROP "$D6"
make_snapshot "$SNAP" ACCEPT "$D6"
export INJECT_LOOKALIKE=1
_fw_restore_leg ip6tables ip6tables-save ip6tables-restore "$SNAP" WL6 DROP6 > "$T/r220like.err" 2>&1; _rc=$?
unset INJECT_LOOKALIKE
check 'R2-20 lookalike comment -> leg rc 0' test "$_rc" == 0
check 'R2-20 lookalike comment -> foreign rule left alone' live_has "$LOOKALIKE"
check 'R2-20 lookalike comment -> no real clamp left behind' test "$(live_clamp_exact)" == 0
check 'R2-20 lookalike comment -> policy is the snapshot policy (ACCEPT)' test "$(live_policy)" == ACCEPT

# ---- GPT re-review (trap scoping): the EXIT trap must keep a backup
# file that predates this run and remove one this run created.
# Invoke the real trap in a subshell with T pointed at a scratch dir
# holding a copy of the startup snapshot (so the real $T is untouched).
_S=$(mktemp -d); cp "$T/run-before.list" "$_S/run-before.list" 2>/dev/null || : > "$_S/run-before.list"
_PLANTED=/run/A-Box-firewall-restore-backup.planted-gpt; printf 'planted\n' > "$_PLANTED"
_OWN=/run/A-Box-firewall-restore-backup.own-gpt; printf 'own\n' > "$_OWN"
printf '%s\n' "$_PLANTED" >> "$_S/run-before.list"
( T="$_S"; _trap_cleanup )
check 'trap keeps a pre-existing foreign backup' test -f "$_PLANTED"
check 'trap removes a run-created backup' test ! -e "$_OWN"
rm -f -- "$_PLANTED" "$_OWN"

if (( failures == 0 )); then printf 'ALL B3-R2-T2A CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
