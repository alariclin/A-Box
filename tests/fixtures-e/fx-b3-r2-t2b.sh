#!/usr/bin/env bash
# B3 Batch T2-R2b fix verification (20261130): R2-29, R2-32, R2-34.
# All three live in the native firewall layer (src/05-firewall.sh):
#  R2-29: save_firewall_rules dispatched on firewall_backend with no
#         default arm: an empty or unknown successful probe output fell
#         through to the native save and published snapshots.
#  R2-32: apply_native_firewall_rules_from_state (UFW branch) treated
#         any unexpected query status (not 0/1/2) as "absent" and
#         allowed; and a partial (v4-only) allow was left live while
#         the run reported failure.
#  R2-34: the same function's replay loop never checked whether it
#         actually read every record: a mid-read truncation looks like
#         EOF (failed stays 0) and an incomplete replay reports
#         success; a swapped-in directory crashed under set -u instead
#         of failing cleanly.
# Asserts FIXED behaviour of the REAL functions extracted from the built
# install.sh, driven against file-backed fake ufw / firewall-cmd /
# iptables-save models. The A1 cases r2-29/r2-32/r2-34 verify the same
# defects end-to-end (r2-32/r2-34 stub the state validation there; this
# fixture uses the real validation with canonical record formats).
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r2t2b.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
export ABOX_LANG=en
export ABOX_DIR="$T/abox"
export ABOX_FW_STATE="$T/fw-state"
mkdir -p "$ABOX_DIR" "$T/model" "$T/fakebin"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
# H-1 (audit-fix-20261201 follow-up leg H): apply_native_firewall_rules_from_state
# now takes _abox_fw_state_lock at entry and installs a RETURN trap calling
# _abox_fw_state_unlock; both are extracted verbatim from the built
# install.sh (src/05-firewall.sh:576/622). Without the lock every apply
# fails rc 1; without the unlock the RETURN trap prints "command not
# found" and leaks the lock fd on every successful apply.
for _fn in save_firewall_rules _iptables_save_complete _snapshot_has_header extract_abox_iptables_rules apply_native_firewall_rules_from_state _abox_fw_state_lock _abox_fw_state_unlock _ufw_rollback_first_creation _ufw_owned_family_counts ufw_owned_rule_exists ufw_rule_exists ufw_rule_state ufw_global_rule_numbers _ufw_matching_rules _ufw_matching_rules_retry _ufw_owned_families_complete _ufw_missing_family_has_foreign ufw_delete_owned_rules ufw_ipv6_enabled normalize_port_spec valid_port valid_port_range valid_decimal_upto validate_native_firewall_state_file firewall_state_file_safe native_firewall_record_valid firewalld_port_state port_spec_for_firewalld firewalld_cmd_zone firewalld_zone_for_abox host_has_usable_ipv6; do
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
tr_msg() { printf '%s' "$1"; }
remove_abox_firewall_persistence() { printf 'remove-persistence\n' >> "$SPY"; return "${REMOVE_RC:-0}"; }
install_abox_firewall_persistence_service() { printf 'install-persistence\n' >> "$SPY"; return 0; }
firewall_backend() {
    # B3-T2-R2b hook: swap the live state file for a different valid file
    # (one record for another port) between validation and the replay
    # loop; the pre-probe file is saved for the swap-back hook.
    if [[ "${SWAP_ON_PROBE:-0}" == 1 ]]; then cp "$ABOX_FW_STATE" "$T/fw-state.A"; printf 'ufw|9444|tcp|rule\n' > "$ABOX_FW_STATE"; fi
    printf '%s\n' "$BACKEND_OUT"; return "${BACKEND_RC:-0}";
}

# ---- fake iptables-save / ip6tables-save (complete dumps) ----
cat > "$T/fakebin/iptables-save" <<'FAKE_EOF'
#!/usr/bin/env bash
printf '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 9443 -m comment --comment "A-Box-9443-tcp-DROP" -j DROP\nCOMMIT\n'
FAKE_EOF
cat > "$T/fakebin/ip6tables-save" <<'FAKE_EOF'
#!/usr/bin/env bash
printf '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 9443 -m comment --comment "A-Box-9443-tcp-DROP6" -j DROP\nCOMMIT\n'
FAKE_EOF
chmod 755 "$T/fakebin/iptables-save" "$T/fakebin/ip6tables-save"

# ---- fake ufw (model-backed) ----
# $T/model/ufw.rules lines: v4|8443/tcp|# A-Box-8443-tcp
#                            v6|8443/tcp|# A-Box-8443-tcp
#                            v6|8443/tcp|# foreign
cat > "$T/fakebin/ufw" <<'FAKE_EOF'
#!/usr/bin/env bash
M="${T:?}/model/ufw.rules"
: >> "$M"
printf 'ufw %s\n' "$*" >> "${SPY:?}"
case "$1" in
  status)
    if [[ "${2:-}" == numbered ]]; then
      printf 'Status: active\n\nTo                         Action      From\n--                         ------      ----\n'
      _n=0
      while IFS='|' read -r _fam _spec _comment || [[ -n "$_fam" ]]; do
        [[ -n "$_fam" ]] || continue
        _n=$(( _n + 1 ))
        if [[ "$_fam" == v6 ]]; then printf '[ %s] %s (v6) ALLOW IN Anywhere (v6) %s\n' "$_n" "$_spec" "$_comment"
        else printf '[ %s] %s ALLOW IN Anywhere %s\n' "$_n" "$_spec" "$_comment"; fi
      done < "$M"
    else
      printf 'Status: active\n'
    fi
    exit 0;;
  allow)
    # allow proto <proto> from any to any port <spec> comment "<comment>"
    # $1=allow $2=proto $3=<proto> $4=from $5=any $6=to $7=any $8=port
    # $9=<spec> $10=comment $11=<comment>
    _proto="$3"; _spec="$9"; _comment="# ${11}"
    printf 'v4|%s/%s|%s\n' "$_spec" "$_proto" "$_comment" >> "$M"
    if [[ "${ALLOW_V4_ONLY:-0}" != 1 ]]; then printf 'v6|%s/%s|%s\n' "$_spec" "$_proto" "$_comment" >> "$M"; fi
    # B3-T2-R2b hooks: a concurrent writer's duplicate owned rule, and a
    # state-file swap-back (restore the pre-probe file after the allow).
    if [[ "${ALLOW_WRITER_DUP:-0}" == 1 ]]; then printf 'v4|%s/%s|%s\n' "$_spec" "$_proto" "$_comment" >> "$M"; fi
    if [[ "${SWAPBACK_ON_ALLOW:-0}" == 1 && -f "${T:?}/fw-state.A" ]]; then cat "${T:?}/fw-state.A" > "${ABOX_FW_STATE:?}"; fi
    if [[ "${ALLOW_FAIL_PARTIAL:-0}" == 1 ]]; then exit 1; fi
    exit 0;;
  --force)
    # --force delete <number>
    if [[ "${DELETE_FAIL:-0}" == 1 ]]; then exit 1; fi
    _num="${3}"
    _tmp="$M.tmp"; : > "$_tmp"; _n=0; _done=0
    while IFS='|' read -r _fam _spec _comment || [[ -n "$_fam" ]]; do
      [[ -n "$_fam" ]] || continue
      _n=$(( _n + 1 ))
      if [[ "$_done" == 0 && "$_n" == "$_num" ]]; then _done=1; continue; fi
      printf '%s|%s|%s\n' "$_fam" "$_spec" "$_comment" >> "$_tmp"
    done < "$M"
    mv "$_tmp" "$M"
    [[ "$_done" == 1 ]];;
  *) exit 0;;
esac
FAKE_EOF
chmod 755 "$T/fakebin/ufw"

# ---- fake firewall-cmd (model-backed) ----
# $T/model/fw.runtime / fw.permanent: one "<port>/<proto>" per line.
cat > "$T/fakebin/firewall-cmd" <<'FAKE_EOF'
#!/usr/bin/env bash
R="${T:?}/model/fw.runtime"; P="${T:?}/model/fw.permanent"
: >> "$R"; : >> "$P"
printf 'firewall-cmd %s\n' "$*" >> "${SPY:?}"
zone=public; perm=0; op=''; port=''
for a in "$@"; do
  case "$a" in
    --state) printf 'running\n'; exit 0;;
    --zone=*) zone="${a#--zone=}";;
    --permanent) perm=1;;
    --query-port=*) op=query; port="${a#--query-port=}";;
    --add-port=*) op=add; port="${a#--add-port=}";;
  esac
done
_f="$R"; [[ "$perm" == 1 ]] && _f="$P"
case "$op" in
  query) grep -qxF -- "$port" "$_f" 2>/dev/null;;
  add)
    if [[ "${TRUNCATE_ON_ADD:-0}" == 1 && ! -f "${T:?}/model/.truncated" ]]; then
      touch "${T:?}/model/.truncated"
      : > "${ABOX_FW_STATE:?}"
    fi
    grep -qxF -- "$port" "$_f" 2>/dev/null || printf '%s\n' "$port" >> "$_f"
    exit 0;;
  *) exit 0;;
esac
FAKE_EOF
chmod 755 "$T/fakebin/firewall-cmd"
export PATH="$T/fakebin:/usr/bin:/bin"

failures=0
check() { local _label="$1"; shift; if "$@"; then fx_pass "$_label"; else fx_fail "$_label"; failures=$((failures + 1)); fi; }
EMPTY_SHA='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

# ================= R2-29: save_firewall_rules backend dispatch =================
snap_setup() {
    printf '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 9443 -m comment --comment "A-Box-9443-tcp-DROP" -j DROP\nCOMMIT\n' > "$ABOX_DIR/iptables.v4"
    printf '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 9443 -m comment --comment "A-Box-9443-tcp-DROP6" -j DROP\nCOMMIT\n' > "$ABOX_DIR/iptables.v6"
    chmod 600 "$ABOX_DIR/iptables.v4" "$ABOX_DIR/iptables.v6"
}
snap_sha() { sha256sum "$ABOX_DIR/iptables.v4" "$ABOX_DIR/iptables.v6" 2>/dev/null | awk '{print $1}' | tr '\n' ' '; }
snap_setup; _before=$(snap_sha)
BACKEND_OUT=''; BACKEND_RC=0
save_firewall_rules > "$T/r229a.err" 2>&1; _rc=$?
check 'R2-29 empty probe rc 0 -> save rc 1' test "$_rc" != 0
check 'R2-29 empty probe rc 0 -> snapshots untouched' test "$(snap_sha)" == "$_before"
snap_setup; _before=$(snap_sha)
BACKEND_OUT='unknown'; BACKEND_RC=0
save_firewall_rules > "$T/r229b.err" 2>&1; _rc=$?
check 'R2-29 unknown probe -> save rc 1' test "$_rc" != 0
check 'R2-29 unknown probe -> snapshots untouched' test "$(snap_sha)" == "$_before"
snap_setup; _before=$(snap_sha)
BACKEND_OUT='ufw'; BACKEND_RC=0; REMOVE_RC=1
save_firewall_rules > "$T/r229c.err" 2>&1; _rc=$?
check 'R2-29 ufw + removal fails -> save rc 1' test "$_rc" != 0
check 'R2-29 ufw + removal fails -> snapshots untouched' test "$(snap_sha)" == "$_before"
snap_setup
BACKEND_OUT='ufw'; BACKEND_RC=0; REMOVE_RC=0
save_firewall_rules > "$T/r229d.err" 2>&1; _rc=$?
check 'R2-29 ufw + removal succeeds -> save rc 0 (migration only)' test "$_rc" == 0
snap_setup
BACKEND_OUT='nftables-unsupported'; BACKEND_RC=0
save_firewall_rules > "$T/r229e.err" 2>&1; _rc=$?
check 'R2-29 nftables-unsupported -> save rc 1' test "$_rc" != 0
snap_setup; _before=$(snap_sha)
BACKEND_OUT='iptables'; BACKEND_RC=0
save_firewall_rules > "$T/r229f.err" 2>&1; _rc=$?
check 'R2-29 iptables probe -> save rc 0' test "$_rc" == 0
check 'R2-29 iptables probe -> v4 snapshot (re)published' grep -q 'A-Box-9443-tcp-DROP' "$ABOX_DIR/iptables.v4"
check 'R2-29 iptables probe -> v6 snapshot (re)published' grep -q 'A-Box-9443-tcp-DROP6' "$ABOX_DIR/iptables.v6"
unset REMOVE_RC

# ================= R2-32: UFW allow status handling =================
write_ufw_state() { printf 'ufw|8443|tcp|rule\n' > "$ABOX_FW_STATE"; chmod 600 "$ABOX_FW_STATE"; }
ufw_model_sha() { sha256sum "$T/model/ufw.rules" 2>/dev/null | awk '{print $1}'; }
ufw_model_reset() { : > "$T/model/ufw.rules"; }
BACKEND_OUT='ufw'; BACKEND_RC=0
# (c) owned query returns 3 -> must not allow.
ufw_model_reset; write_ufw_state; : > "$SPY"
ufw_owned_rule_exists() { return 3; }
apply_native_firewall_rules_from_state > "$T/r232a.err" 2>&1; _rc=$?
check 'R2-32 owned query rc 3 -> apply rc 1' test "$_rc" != 0
check 'R2-32 owned query rc 3 -> no allow attempted' test "$(grep -c '^ufw allow' "$SPY" || true)" == 0
check 'R2-32 owned query rc 3 -> model unchanged' test "$(ufw_model_sha)" == "$EMPTY_SHA"
unset -f ufw_owned_rule_exists
source "$T/fn-ufw_owned_rule_exists.sh"
# (d) owned absent (1), foreign query returns 3 -> must not allow.
ufw_model_reset; write_ufw_state; : > "$SPY"
ufw_owned_rule_exists() { return 1; }
ufw_rule_exists() { return 3; }
apply_native_firewall_rules_from_state > "$T/r232b.err" 2>&1; _rc=$?
check 'R2-32 foreign query rc 3 -> apply rc 1' test "$_rc" != 0
check 'R2-32 foreign query rc 3 -> no allow attempted' test "$(grep -c '^ufw allow' "$SPY" || true)" == 0
check 'R2-32 foreign query rc 3 -> model unchanged' test "$(ufw_model_sha)" == "$EMPTY_SHA"
unset -f ufw_owned_rule_exists ufw_rule_exists
source "$T/fn-ufw_owned_rule_exists.sh"
source "$T/fn-ufw_rule_exists.sh"
# (e) both missing, allow creates only v4 -> rc 1 AND the partial add reversed.
ufw_model_reset; write_ufw_state; : > "$SPY"
export ALLOW_V4_ONLY=1
apply_native_firewall_rules_from_state > "$T/r232c.err" 2>&1; _rc=$?
unset ALLOW_V4_ONLY
check 'R2-32 v4-only allow -> apply rc 1' test "$_rc" != 0
check 'R2-32 v4-only allow -> partial v4 add reversed (model empty)' test "$(ufw_model_sha)" == "$EMPTY_SHA"
check 'R2-32 v4-only allow -> a delete reversed it' grep -q '^ufw --force delete' "$SPY"
# Control: full allow (both families) -> rc 0, both owned rules present.
ufw_model_reset; write_ufw_state; : > "$SPY"
apply_native_firewall_rules_from_state > "$T/r232d.err" 2>&1; _rc=$?
check 'R2-32 control: full allow -> apply rc 0' test "$_rc" == 0
check 'R2-32 control: v4 owned rule present' grep -q '^v4|8443/tcp|# A-Box-8443-tcp$' "$T/model/ufw.rules"
check 'R2-32 control: v6 owned rule present' grep -q '^v6|8443/tcp|# A-Box-8443-tcp$' "$T/model/ufw.rules"
# Regression guard (A1 variant a): owned v4 + foreign v6 -> rc 1, unchanged.
ufw_model_reset; write_ufw_state; : > "$SPY"
printf 'v4|8443/tcp|# A-Box-8443-tcp\nv6|8443/tcp|# foreign\n' > "$T/model/ufw.rules"
_before=$(ufw_model_sha)
apply_native_firewall_rules_from_state > "$T/r232e.err" 2>&1; _rc=$?
check 'R2-32 guard: owned v4 + foreign v6 -> apply rc 1' test "$_rc" != 0
check 'R2-32 guard: owned v4 + foreign v6 -> model unchanged' test "$(ufw_model_sha)" == "$_before"

# ================= R2-34: firewalld replay loop =================
write_fw_state() { # $1.. = records
    rm -rf "$ABOX_FW_STATE"; local _l; for _l in "$@"; do printf '%s\n' "$_l" >> "$ABOX_FW_STATE"; done; chmod 600 "$ABOX_FW_STATE"; }
fw_has() { # $1=runtime|permanent $2=port/proto
    grep -qxF -- "$2" "$T/model/fw.$1" 2>/dev/null; }
fw_missing() { ! fw_has "$1" "$2"; }
BACKEND_OUT='firewalld'; BACKEND_RC=0
# (a) dirswap: the probe swaps the state file for a directory.
write_fw_state 'firewalld|8443|tcp|runtime|public'
firewall_backend() { rm -f "$ABOX_FW_STATE"; mkdir "$ABOX_FW_STATE"; printf 'firewalld\n'; return 0; }
: > "$SPY"
apply_native_firewall_rules_from_state > "$T/r234a.err" 2>&1; _rc=$?
check 'R2-34 dirswap -> apply rc 1 (clean failure, no crash)' test "$_rc" != 0
check 'R2-34 dirswap -> clean refusal message' grep -q 'no longer a regular file' "$T/r234a.err"
check 'R2-34 dirswap -> no firewall-cmd add attempted' test "$(grep -c 'firewall-cmd.*--add-port' "$SPY" || true)" == 0
rm -rf "$ABOX_FW_STATE"
firewall_backend() {
    if [[ "${SWAP_ON_PROBE:-0}" == 1 ]]; then cp "$ABOX_FW_STATE" "$T/fw-state.A"; printf 'ufw|9444|tcp|rule\n' > "$ABOX_FW_STATE"; fi
    printf '%s\n' "$BACKEND_OUT"; return "${BACKEND_RC:-0}";
}
# (b) truncate: the first --add-port truncates the state file mid-loop.
write_fw_state 'firewalld|8443|tcp|runtime|public' 'firewalld|8443|tcp|permanent|public'
: > "$T/model/fw.runtime"; : > "$T/model/fw.permanent"; rm -f "$T/model/.truncated"; : > "$SPY"
export TRUNCATE_ON_ADD=1
apply_native_firewall_rules_from_state > "$T/r234b.err" 2>&1; _rc=$?
unset TRUNCATE_ON_ADD
check 'R2-34 truncate -> apply rc 1' test "$_rc" != 0
check 'R2-34 truncate -> runtime record was applied' fw_has runtime '8443/tcp'
check 'R2-34 truncate -> permanent record NOT applied (incomplete replay)' fw_missing permanent '8443/tcp'
check 'R2-34 truncate -> reports the incomplete replay' grep -q 'only 1 of 2 state records were processed' "$T/r234b.err"
# Control: normal replay -> rc 0, both applied.
write_fw_state 'firewalld|8443|tcp|runtime|public' 'firewalld|8443|tcp|permanent|public'
: > "$T/model/fw.runtime"; : > "$T/model/fw.permanent"; rm -f "$T/model/.truncated"; : > "$SPY"
apply_native_firewall_rules_from_state > "$T/r234c.err" 2>&1; _rc=$?
check 'R2-34 control: normal replay -> apply rc 0' test "$_rc" == 0
check 'R2-34 control: runtime applied' fw_has runtime '8443/tcp'
check 'R2-34 control: permanent applied' fw_has permanent '8443/tcp'

# ================= R2-32 (GPT re-review): allow failure + rollback reporting =================
# (runs after the R2-34 section, so re-select the ufw backend here)
BACKEND_OUT='ufw'; BACKEND_RC=0
# (f) allow fails after adding v4 -> rc 1 AND the partial add reversed.
ufw_model_reset; write_ufw_state; : > "$SPY"
export ALLOW_V4_ONLY=1 ALLOW_FAIL_PARTIAL=1
apply_native_firewall_rules_from_state > "$T/r232f.err" 2>&1; _rc=$?
unset ALLOW_V4_ONLY ALLOW_FAIL_PARTIAL
check 'R2-32 allow fails after v4 add -> apply rc 1' test "$_rc" != 0
check 'R2-32 allow fails after v4 add -> partial v4 add reversed (model empty)' test "$(ufw_model_sha)" == "$EMPTY_SHA"
check 'R2-32 allow fails after v4 add -> a delete was attempted' grep -q '^ufw --force delete' "$SPY"
# (g) v4-only allow + rollback delete fails -> rc 1 AND the failure is reported loudly.
ufw_model_reset; write_ufw_state; : > "$SPY"
export ALLOW_V4_ONLY=1 DELETE_FAIL=1
apply_native_firewall_rules_from_state > "$T/r232g.err" 2>&1; _rc=$?
unset ALLOW_V4_ONLY DELETE_FAIL
check 'R2-32 rollback delete fails -> apply rc 1' test "$_rc" != 0
check 'R2-32 rollback delete fails -> failure reported' grep -q 'rollback removal failed' "$T/r232g.err"
check 'R2-32 rollback delete fails -> partial v4 add still live (loud residue)' grep -q '^v4|8443/tcp|# A-Box-8443-tcp$' "$T/model/ufw.rules"
# (h) concurrent writer adds a duplicate owned rule -> blanket delete refused.
ufw_model_reset; write_ufw_state; : > "$SPY"
export ALLOW_V4_ONLY=1 ALLOW_WRITER_DUP=1
apply_native_firewall_rules_from_state > "$T/r232h.err" 2>&1; _rc=$?
unset ALLOW_V4_ONLY ALLOW_WRITER_DUP
check 'R2-32 writer duplicate -> apply rc 1' test "$_rc" != 0
check 'R2-32 writer duplicate -> no blanket delete attempted' test "$(grep -c '^ufw --force delete' "$SPY" || true)" == 0
check 'R2-32 writer duplicate -> both v4 rules survive' test "$(grep -c '^v4|8443/tcp|# A-Box-8443-tcp$' "$T/model/ufw.rules" || true)" == 2
check 'R2-32 writer duplicate -> provenance refusal reported' grep -q 'concurrent writer' "$T/r232h.err"

# ================= R2-34 (GPT re-review): swap + fingerprinting =================
# (d) swap: the probe swaps the state file for another valid file; the
# first allow swaps it back. The swapped record must never be applied
# and the run must refuse loudly (before the loop, so the validated
# record is not applied either).
BACKEND_OUT='ufw'; BACKEND_RC=0
ufw_model_reset; write_ufw_state; : > "$SPY"; rm -f "$T/fw-state.A"
export SWAP_ON_PROBE=1 SWAPBACK_ON_ALLOW=1
apply_native_firewall_rules_from_state > "$T/r234d.err" 2>&1; _rc=$?
unset SWAP_ON_PROBE SWAPBACK_ON_ALLOW
check 'R2-34 swap -> apply rc 1' test "$_rc" != 0
check 'R2-34 swap -> swapped record NOT applied (no 9444 rule)' test "$(grep -c '^v[46]|9444/tcp|' "$T/model/ufw.rules" || true)" == 0
check 'R2-34 swap -> validated record NOT applied either (refused before the loop)' test "$(grep -c '^v[46]|8443/tcp|' "$T/model/ufw.rules" || true)" == 0
check 'R2-34 swap -> change reported' grep -q 'changed during replay' "$T/r234d.err"
# (e) empty state file: valid input, zero records -> rc 0, no arithmetic error.
: > "$ABOX_FW_STATE"; chmod 600 "$ABOX_FW_STATE"
ufw_model_reset; : > "$SPY"
apply_native_firewall_rules_from_state > "$T/r234e.err" 2>&1; _rc=$?
check 'R2-34 empty state -> apply rc 0' test "$_rc" == 0
check 'R2-34 empty state -> no arithmetic syntax error' test "$(grep -c 'syntax error' "$T/r234e.err" || true)" == 0

if (( failures == 0 )); then printf 'ALL B3-R2-T2B CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
