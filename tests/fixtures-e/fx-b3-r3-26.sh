#!/usr/bin/env bash
# B3 Batch T1-R3-26 fix verification (20261130): R3-26.
# _nsni_apply gated its restart block on a FRESH is_service_running
# check, so a service that was running at entry and died mid-flight
# (e.g. the permission step stopped it) skipped restart AND liveness
# entirely, yet still published the new SNI and returned rc 0.
# The fix gates the block on the RECORDED _was_running instead.
# R3-26b (GPT re-review, 20261130): the mirror image -- a service
# started by another actor after the entry capture was never
# restarted, so the new link was published while the process still
# served the old SNI; and a rollback after a mid-apply start never
# restarted either, leaving the new config live in memory while the
# files said old. The fix re-reads liveness before the restart block
# (_running_now) for the restart block and the handshake gate, and
# _nsni_rollback restarts whenever the service is running now.
# Asserts FIXED behaviour of the REAL _nsni_apply/_nsni_rollback
# extracted from the built install.sh. The A1 case r3-26 covers the
# same defect end-to-end (it passes via the rollback branch there,
# because the harness model has no real unit file so the real
# restart_service_soft refuses); this fixture pins all three
# branches with stubbed service primitives.
# Run via tests/fixtures-e/fx-run-all.sh (rebuilds first) or standalone
# after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r326.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
export ABOX_LANG=en
export ABOX_DIR="$T/abox"
mkdir -p "$ABOX_DIR/standalone-links.d" "$T/fakebin"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
for _fn in _nsni_apply _nsni_rollback; do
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
is_service_running() { [[ "$(cat "$T/svc.state" 2>/dev/null || echo inactive)" == active ]]; }
restart_service_soft() { printf 'restart %s\n' "$1" >> "$SPY"; printf 'active\n' > "$T/svc.state"; return "${RESTART_RC:-0}"; }
ensure_service_running_soft() { [[ "$(cat "$T/svc.state" 2>/dev/null || echo inactive)" == active ]] || return 1; return "${ENSURE_RC:-0}"; }
generate_self_signed_cert_atomically() { [[ "${CERT_STARTS:-0}" == 1 ]] && printf 'active\n' > "$T/svc.state"; if [[ "${CERT_RC:-0}" != 0 ]]; then return 1; fi; printf 'NEW-KEY\n' > "$1"; printf 'NEW-CERT:new.example.org\n' > "$2"; chmod 600 "$1" "$2"; return 0; }
prepare_abox_runtime_permissions() { [[ "${PERM_KILLS:-1}" == 1 ]] && printf 'inactive\n' > "$T/svc.state"; [[ "${PERM_STARTS:-0}" == 1 ]] && printf 'active\n' > "$T/svc.state"; return 0; }
_nsni_handshake_check() { return "${HS_RC:-0}"; }
install_file_atomically() { [[ "${COMMIT_STARTS:-0}" == 1 ]] && printf 'active\n' > "$T/svc.state"; cp -a "$1" "$2" && chmod "$3" "$2"; }
users_link_stem() { printf 'blue\n'; }
refresh_subscription_after_deploy() { return 0; }
is_systemd() { return 0; }
# Fake sing-box validator (SB_PATH) and fake systemctl (rollback path).
printf '#!/usr/bin/env bash\nexit 0\n' > "$T/fakebin/sing-box"; chmod 755 "$T/fakebin/sing-box"
export SB_PATH="$T/fakebin/sing-box"
cat > "$T/fakebin/systemctl" <<'EOF'
#!/usr/bin/env bash
# restart <srv>: mark the service active again (a real restart starts it).
if [[ "$1" == restart ]]; then printf 'active\n' > "$T/svc.state"; printf 'systemctl restart %s\n' "$2" >> "$SPY"; fi
exit 0
EOF
chmod 755 "$T/fakebin/systemctl"
export PATH="$T/fakebin:$PATH"

OLD='old.example.org'; NEW='new.example.org'
CFG="$T/config.json"; KEY="$T/blue.key"; CRT="$T/blue.crt"; LINK="$ABOX_DIR/standalone-links.d/blue.link"
setup_case() { # $1=initial svc state (active|inactive)
    printf 'active\n' > "$T/svc.state"; [[ "${1:-active}" == active ]] || printf 'inactive\n' > "$T/svc.state"
    cat > "$CFG" <<EOF
{"inbounds": [{"tag": "blue", "type": "tuic", "tls": {"server_name": "$OLD"}}]}
EOF
    chmod 640 "$CFG"
    printf 'OLD-KEY\n' > "$KEY"; printf 'OLD-CERT:old.example.org\n' > "$CRT"; chmod 640 "$KEY" "$CRT"
    printf 'tuic://user@1.2.3.4:443?sni=%s&allow_insecure=0#blue\n' "$OLD" > "$LINK"
    : > "$SPY"; : > "$MSGLOG"
    unset RESTART_RC ENSURE_RC PERM_KILLS PERM_STARTS CERT_RC CERT_STARTS COMMIT_STARTS HS_RC
}
setup_case_reality() { # reality-sb variant; $1=initial svc state
    printf 'active\n' > "$T/svc.state"; [[ "${1:-active}" == active ]] || printf 'inactive\n' > "$T/svc.state"
    cat > "$CFG" <<EOF
{"inbounds": [{"tag": "blue", "type": "vless", "tls": {"reality": {"handshake": {"server": "$OLD"}}, "server_name": "$OLD"}}]}
EOF
    chmod 640 "$CFG"
    printf 'OLD-KEY\n' > "$KEY"; printf 'OLD-CERT:old.example.org\n' > "$CRT"; chmod 640 "$KEY" "$CRT"
    printf 'vless://user@1.2.3.4:443?sni=%s#blue\n' "$OLD" > "$LINK"
    : > "$SPY"; : > "$MSGLOG"
    unset RESTART_RC ENSURE_RC PERM_KILLS PERM_STARTS CERT_RC CERT_STARTS COMMIT_STARTS HS_RC
}
cfg_sni_reality() { jq -r '.inbounds[] | select(.tag=="blue") | .tls.server_name' "$CFG" 2>/dev/null; }
cfg_sni() { jq -r '.inbounds[] | select(.tag=="blue") | .tls.server_name' "$CFG" 2>/dev/null; }
link_sni() { grep -o 'sni=[^&#]*' "$LINK" 2>/dev/null | head -n 1 | sed 's/^sni=//'; }

failures=0
check() { local _label="$1"; shift; if "$@"; then fx_pass "$_label"; else fx_fail "$_label"; failures=$((failures + 1)); fi
}

# 1. Was running, dies in the permission step, restart recovers it:
#    rc 0, restart called, new SNI published, service active again.
setup_case active; PERM_KILLS=1; RESTART_RC=0; ENSURE_RC=0
_nsni_apply sing-box blue tuic "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26 died mid-flight + restart recovers -> rc 0' test "$_rc" == 0
check 'R3-26 died mid-flight + restart recovers -> restart called' grep -q '^restart sing-box$' "$SPY"
check 'R3-26 died mid-flight + restart recovers -> config has new SNI' test "$(cfg_sni)" == "$NEW"
check 'R3-26 died mid-flight + restart recovers -> link has new SNI' test "$(link_sni)" == "$NEW"
check 'R3-26 died mid-flight + restart recovers -> service active' test "$(cat "$T/svc.state")" == active

# 2. Was running, dies in the permission step, restart CANNOT recover:
#    rc 1, old SNI restored in config and link, old key/crt restored.
setup_case active; PERM_KILLS=1; RESTART_RC=1
_nsni_apply sing-box blue tuic "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26 died mid-flight + restart fails -> rc 1' test "$_rc" != 0
check 'R3-26 died mid-flight + restart fails -> config restored to old SNI' test "$(cfg_sni)" == "$OLD"
check 'R3-26 died mid-flight + restart fails -> link restored to old SNI' test "$(link_sni)" == "$OLD"
check 'R3-26 died mid-flight + restart fails -> key restored' test "$(cat "$KEY")" == 'OLD-KEY'
check 'R3-26 died mid-flight + restart fails -> crt restored' test "$(cat "$CRT")" == 'OLD-CERT:old.example.org'

# 3. Was stopped at entry: no restart is attempted (old behaviour
#    preserved), rotation still publishes rc 0 with the new SNI.
setup_case inactive; PERM_KILLS=0
_nsni_apply sing-box blue tuic "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26 stopped at entry -> rc 0' test "$_rc" == 0
check 'R3-26 stopped at entry -> restart NOT called' test "$(grep -c '^restart sing-box$' "$SPY" || true)" == 0
check 'R3-26 stopped at entry -> config has new SNI' test "$(cfg_sni)" == "$NEW"
check 'R3-26 stopped at entry -> link has new SNI' test "$(link_sni)" == "$NEW"
check 'R3-26 stopped at entry -> service stays stopped' test "$(cat "$T/svc.state")" == inactive

# 4. Was running and stays running: restart still runs (normal path).
setup_case active; PERM_KILLS=0; RESTART_RC=0; ENSURE_RC=0
_nsni_apply sing-box blue tuic "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26 stays running -> rc 0' test "$_rc" == 0
check 'R3-26 stays running -> restart called' grep -q '^restart sing-box$' "$SPY"
check 'R3-26 stays running -> config has new SNI' test "$(cfg_sni)" == "$NEW"

# 5. R3-26b coverage gap (GPT re-review): restart succeeds but the
#    liveness check fails -- the ensure failure alone must roll back
#    and return 1, with all four old values restored.
setup_case active; PERM_KILLS=1; RESTART_RC=0; ENSURE_RC=1
_nsni_apply sing-box blue tuic "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26b ensure-only failure -> rc 1' test "$_rc" != 0
check 'R3-26b ensure-only failure -> config restored to old SNI' test "$(cfg_sni)" == "$OLD"
check 'R3-26b ensure-only failure -> link restored to old SNI' test "$(link_sni)" == "$OLD"
check 'R3-26b ensure-only failure -> key restored' test "$(cat "$KEY")" == 'OLD-KEY'
check 'R3-26b ensure-only failure -> crt restored' test "$(cat "$CRT")" == 'OLD-CERT:old.example.org'

# 6. R3-26b external start: stopped at entry, another actor starts the
#    service mid-apply (permission step) -- it must be restarted so the
#    published link matches what the process serves.
setup_case inactive; PERM_KILLS=0; PERM_STARTS=1; RESTART_RC=0; ENSURE_RC=0
_nsni_apply sing-box blue tuic "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26b external start -> rc 0' test "$_rc" == 0
check 'R3-26b external start -> restart called' grep -q '^restart sing-box$' "$SPY"
check 'R3-26b external start -> config has new SNI' test "$(cfg_sni)" == "$NEW"
check 'R3-26b external start -> link has new SNI' test "$(link_sni)" == "$NEW"
check 'R3-26b external start -> service active' test "$(cat "$T/svc.state")" == active

# 7. R3-26b external start + cert regen fails: rollback restores the
#    old files AND restarts the running service, so the process
#    converges to the restored files instead of serving the new
#    config from memory while the files say old. The start is
#    simulated inside the regen window (the permission step, which
#    carries the tuic start hook, never runs on a regen failure).
setup_case inactive; PERM_KILLS=0; CERT_STARTS=1; CERT_RC=1
_nsni_apply sing-box blue tuic "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26b external start + cert fail -> rc 1' test "$_rc" != 0
check 'R3-26b external start + cert fail -> config restored to old SNI' test "$(cfg_sni)" == "$OLD"
check 'R3-26b external start + cert fail -> link restored to old SNI' test "$(link_sni)" == "$OLD"
check 'R3-26b external start + cert fail -> key restored' test "$(cat "$KEY")" == 'OLD-KEY'
check 'R3-26b external start + cert fail -> crt restored' test "$(cat "$CRT")" == 'OLD-CERT:old.example.org'
check 'R3-26b external start + cert fail -> rollback restarted the running service' grep -q '^systemctl restart sing-box$' "$SPY"

# 8. R3-26b external start + handshake failure (reality-sb): the
#    handshake gate must also use the live state -- a failing new SNI
#    must roll back, not be published unverified. The start is
#    simulated at the config commit (the permission step, which
#    carries the tuic start hook, never runs on the reality path).
setup_case_reality inactive; PERM_KILLS=0; COMMIT_STARTS=1; RESTART_RC=0; ENSURE_RC=0; HS_RC=1
_nsni_apply sing-box blue reality-sb "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26b external start + handshake fail -> rc 1' test "$_rc" != 0
check 'R3-26b external start + handshake fail -> config restored to old SNI' test "$(cfg_sni_reality)" == "$OLD"
check 'R3-26b external start + handshake fail -> link restored to old SNI' test "$(link_sni)" == "$OLD"

# 9. R3-26c: a reality link with sni as the LAST query parameter
#    (sni=<old>#blue) must rotate normally -- the old [^&] extraction
#    swallowed the fragment into the value and the preflight refused.
setup_case_reality active; PERM_KILLS=0; RESTART_RC=0; ENSURE_RC=0; HS_RC=0
_nsni_apply sing-box blue reality-sb "$CFG" "$OLD" "$NEW" "$KEY" "$CRT"; _rc=$?
check 'R3-26c sni-last link -> rc 0' test "$_rc" == 0
check 'R3-26c sni-last link -> config has new SNI' test "$(cfg_sni_reality)" == "$NEW"
check 'R3-26c sni-last link -> link has new SNI' test "$(link_sni)" == "$NEW"

if (( failures == 0 )); then printf 'ALL B3-R3-26 CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
