#!/usr/bin/env bash
# B3 Batch T1-R3-26 fix verification (20261130): R3-26.
# _nsni_apply gated its restart block on a FRESH is_service_running
# check, so a service that was running at entry and died mid-flight
# (e.g. the permission step stopped it) skipped restart AND liveness
# entirely, yet still published the new SNI and returned rc 0.
# The fix gates the block on the RECORDED _was_running instead.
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
generate_self_signed_cert_atomically() { printf 'NEW-KEY\n' > "$1"; printf 'NEW-CERT:new.example.org\n' > "$2"; chmod 600 "$1" "$2"; return 0; }
prepare_abox_runtime_permissions() { [[ "${PERM_KILLS:-1}" == 1 ]] && printf 'inactive\n' > "$T/svc.state"; return 0; }
install_file_atomically() { cp -a "$1" "$2" && chmod "$3" "$2"; }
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
    unset RESTART_RC ENSURE_RC PERM_KILLS
}
cfg_sni() { jq -r '.inbounds[] | select(.tag=="blue") | .tls.server_name' "$CFG" 2>/dev/null; }
link_sni() { grep -o 'sni=[^&]*' "$LINK" 2>/dev/null | head -n 1 | sed 's/^sni=//'; }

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

if (( failures == 0 )); then printf 'ALL B3-R3-26 CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
