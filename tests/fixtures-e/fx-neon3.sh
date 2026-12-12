#!/usr/bin/env bash
# fx-neon3.sh — Neon third-round Bash leg (2026-12-11).
# Extracts REAL functions from built install.sh; mocks only binaries.
# Groups: flock -w (BusyBox), trial single-slot, notify token argv,
# hy2 quota bucket+persistence, hy2 config newline, table inet abox,
# autoupdate fedora/alpine-crond, AP-06 anti-pattern rule.
# On unmodified code every group is expected to FAIL (reproduction).
set -u
source "$(dirname "$0")/fx-lib.sh"
[[ -f "$INSTALL_SH" ]] || { printf 'ABORT: no install.sh\n' >&2; exit 2; }
TMP="$(mktemp -d /tmp/abox-neon3.XXXXXX)"
BIN="$TMP/bin"; EXT="$TMP/ext"; mkdir -p "$BIN" "$EXT"
trap 'rm -rf -- "$TMP"' EXIT
FAILURES=0
fail() { printf 'FAIL: %s\n' "$*" >&2; FAILURES=$((FAILURES+1)); }
pass() { printf 'PASS: %s\n' "$*"; }
REAL_FLOCK="$(command -v flock)"
export REAL_FLOCK

# BusyBox-like flock: rejects -w/--wait, delegates -n/-u/-s to real flock.
cat > "$BIN/flock" <<'EOF_FLOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FLOCK_LOG"
for a in "$@"; do
  case "$a" in -w|--wait|--timeout|-w*) printf 'flock: unrecognized option: w\n' >&2; exit 1;; esac
done
exec "$REAL_FLOCK" "$@"
EOF_FLOCK
# Mock curl: log argv and stdin separately, succeed.
cat > "$BIN/curl" <<'EOF_CURL'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_ARGV_LOG"
case " $* " in *' --config '*) cat >> "$CURL_STDIN_LOG" ;; esac
printf '%s\n' '---CALL---' >> "$CURL_STDIN_LOG"
exit 0
EOF_CURL
# Mock nft: print ruleset file.
cat > "$BIN/nft" <<'EOF_NFT'
#!/usr/bin/env bash
cat -- "$NFT_RULESET"
EOF_NFT
# Mock rc-service / rc-update / systemctl for autoupdate group.
cat > "$BIN/rc-service" <<'EOF_RC'
#!/usr/bin/env bash
printf 'rc-service %s\n' "$*" >> "$RC_LOG"
case "$2" in
  status) [[ "${RC_STATUS_RC:-0}" == 0 ]] ;;
  start) [[ "${RC_START_RC:-0}" == 0 ]] ;;
  *) exit 0 ;;
esac
EOF_RC
cat > "$BIN/rc-update" <<'EOF_RCU'
#!/usr/bin/env bash
printf 'rc-update %s\n' "$*" >> "$RC_LOG"
exit "${RC_UPDATE_RC:-0}"
EOF_RCU
cat > "$BIN/systemctl" <<'EOF_SC'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "$RC_LOG"
exit 0
EOF_SC
chmod +x "$BIN"/*
export FLOCK_LOG="$TMP/flock.log" CURL_ARGV_LOG="$TMP/curl-argv.log" \
       CURL_STDIN_LOG="$TMP/curl-stdin.log" NFT_RULESET="$TMP/nft.ruleset" \
       RC_LOG="$TMP/rc.log"
: > "$FLOCK_LOG"; : > "$CURL_ARGV_LOG"; : > "$CURL_STDIN_LOG"; : > "$RC_LOG"; : > "$NFT_RULESET"
export PATH="$BIN:/usr/bin:/bin"

# Extract real functions (optional ones may not exist pre-fix).
: > "$EXT/functions.sh"
for _fn in _abox_flock_w_ok _abox_flock_wait _abox_flock_wait_run \
           _abox_chown_like _abox_chmod_like \
           _abox_fw_state_lock _abox_fw_state_unlock \
           users_reg_lock_file users_reg_encode_component \
           users_reg_lock_acquire users_reg_lock_release \
           opt_state_dir opt_notify_file opt_hy2_stats_port \
           opt_ensure_state_dir opt_write_state hy2_stats_secret \
           hy2_stats_yaml_block hy2_stats_ensure_config \
           hy2_stats_snapshot hy2_traffic_cumulative hy2_quota_reconcile \
           opt_notify_configured opt_notify_send opt_notify_once \
           opt_trial_file opt_trial_begin opt_trial_confirm \
           opt_trial_check opt_trial_check_now \
           opt_autoupdate_status opt_autoupdate_enable opt_autoupdate_disable \
           ufw_is_active nftables_native_rules_present firewall_backend; do
    if fx_extract_func "$INSTALL_SH" "$_fn" "$EXT/fn.$_fn" 2>/dev/null; then
        cat "$EXT/fn.$_fn" >> "$EXT/functions.sh"
    else
        printf 'MISSING: %s\n' "$_fn" >&2
    fi
done
fx_extract_colors "$EXT/colors.sh" || exit 2
{
    cat "$EXT/colors.sh"
    cat <<'EOF_STUB'
msg() { printf '%s\n' "$*"; }
die() { printf 'DIE: %s\n' "$*" >&2; exit 1; }
tr_msg() { printf '%s' "$1"; }
tprintf() { local k="$1"; shift; printf '%s %s' "$k" "$*"; }
normalize_fa_ar_digits() { printf '%s' "$1"; }
init_system_environment() { :; }
install_optional_package() { printf 'install_optional_package %s\n' "$1" >> "$RC_LOG"; return 0; }
openrc_cron_service_name() { printf 'crond\n'; }
EOF_STUB
    cat "$EXT/functions.sh"
} > "$EXT/harness.sh"
# shellcheck disable=SC1091
source "$EXT/harness.sh"

# ================= G1: flock -w under BusyBox flock =================
printf '== G1 flock ==\n'
if declare -F _abox_flock_wait >/dev/null; then pass 'G1.0 _abox_flock_wait exists'; else fail 'G1.0 _abox_flock_wait missing'; fi
# Static: no flock -w outside the capability probe.
_w_sites=$(grep -n 'flock -w\|flock --wait\|flock --timeout' "$INSTALL_SH" | grep -v 'flock -w 0 9' || true)
# comments mentioning flock -w are not calls: drop comment-only lines
_w_sites=$(printf '%s\n' "$_w_sites" | grep -vE '^[0-9]+:[[:space:]]*#' || true)
if [[ -z "${_w_sites//[[:space:]]/}" ]]; then pass 'G1.1 no flock -w call sites outside probe'; else fail "G1.1 flock -w sites remain: $_w_sites"; fi
# fw state lock under BusyBox flock
mkdir -p "$TMP/aboxdir"; ABOX_DIR="$TMP/aboxdir"; export ABOX_DIR
: > "$FLOCK_LOG"
if _abox_fw_state_lock; then
    pass 'G1.2 _abox_fw_state_lock acquires under BusyBox flock'
    _abox_fw_state_unlock
else fail 'G1.2 _abox_fw_state_lock failed under BusyBox flock'; fi
grep -q -- '-w' "$FLOCK_LOG" && fail 'G1.2 flock -w was invoked' || pass 'G1.2 no -w invoked'
# users registry lock under BusyBox flock
mkdir -p "$TMP/usersreg"
: > "$FLOCK_LOG"
if users_reg_lock_acquire hy2 tag1 "$TMP/usersreg/reg.json" 2; then
    pass 'G1.3 users_reg_lock_acquire under BusyBox flock'
    users_reg_lock_release
else fail 'G1.3 users_reg_lock_acquire failed under BusyBox flock'; fi
# wait helper: contention times out bounded, then succeeds after release
if declare -F _abox_flock_wait >/dev/null; then
    _lk="$TMP/wait.lock"; : > "$_lk"
    ( exec 8>>"$_lk"; "$REAL_FLOCK" -n 8 || exit 1; sleep 3 ) &
    _holder=$!
    sleep 0.5
    _t0=$(date +%s)
    exec 7>>"$_lk"
    if _abox_flock_wait 1 7; then fail 'G1.4 wait succeeded while held'; else pass 'G1.4 wait times out while held'; fi
    _t1=$(date +%s)
    (( _t1 - _t0 <= 3 )) && pass 'G1.4 timeout bounded' || fail "G1.4 timeout took $((_t1-_t0))s"
    wait "$_holder" 2>/dev/null
    if _abox_flock_wait 2 7; then pass 'G1.5 wait succeeds after release'; else fail 'G1.5 wait failed after release'; fi
    exec 7>&-
    # wait_run: command runs under lock, stdin passes through
    _out=$(printf 'payload\n' | _abox_flock_wait_run 2 "$_lk" cat)
    [[ "$_out" == payload ]] && pass 'G1.6 wait_run stdin passthrough' || fail "G1.6 wait_run out=$_out"
fi

# ================= G2: trial single slot =================
printf '== G2 trial ==\n'
export ABOX_OPT_STATE_DIR="$TMP/optstate"
mkdir -p "$TMP/trial"
printf 'original\n' > "$TMP/trial/target.conf"
if opt_trial_begin first "$TMP/trial/target.conf" 10; then pass 'G2.1 first begin ok'; else fail 'G2.1 first begin failed'; fi
printf 'changed\n' > "$TMP/trial/target.conf"
_deadline1=$(jq -r .deadline "$ABOX_OPT_STATE_DIR/trial.json")
if opt_trial_begin second "$TMP/trial/target.conf" 10; then
    fail 'G2.2 second begin overwrote pending trial'
else pass 'G2.2 second begin refused while unconfirmed'; fi
[[ "$(cat "$ABOX_OPT_STATE_DIR/trial-snapshot")" == original ]] \
    && pass 'G2.3 snapshot still original' || fail 'G2.3 snapshot overwritten'
[[ "$(jq -r .deadline "$ABOX_OPT_STATE_DIR/trial.json")" == "$_deadline1" ]] \
    && pass 'G2.4 deadline unchanged' || fail 'G2.4 deadline moved'
opt_trial_confirm >/dev/null
if opt_trial_begin third "$TMP/trial/target.conf" 10; then pass 'G2.5 begin after confirm ok'; else fail 'G2.5 begin after confirm failed'; fi
opt_trial_confirm >/dev/null

# ================= G3: notify token not in argv =================
printf '== G3 notify ==\n'
export ABOX_NOTIFY_FILE="$TMP/.notify.json"
printf '%s' '{"telegram":{"bot_token":"123456:AAEexample-token_123","chat_id":"42"}}' > "$ABOX_NOTIFY_FILE"
: > "$CURL_ARGV_LOG"; : > "$CURL_STDIN_LOG"
if opt_notify_send Title Body; then pass 'G3.1 telegram send rc0'; else fail 'G3.1 telegram send failed'; fi
if grep -q 'AAEexample-token' "$CURL_ARGV_LOG"; then fail 'G3.2 bot token in curl argv (ps leak)'; else pass 'G3.2 bot token absent from argv'; fi
if grep -q 'AAEexample-token' "$CURL_STDIN_LOG"; then pass 'G3.3 bot token delivered via stdin config'; else fail 'G3.3 token not in stdin config'; fi
grep -q -- '--config' "$CURL_ARGV_LOG" && pass 'G3.4 curl --config used' || fail 'G3.4 curl --config missing'

# ================= G4: hy2 config newline =================
printf '== G4 hy2 config ==\n'
mkdir -p "$TMP/hy2cfg"
printf 'listen: :443' > "$TMP/hy2cfg/config.yaml"   # no trailing newline
hy2_stats_ensure_config "$TMP/hy2cfg/config.yaml"; _rc=$?
[[ $_rc == 3 ]] && pass 'G4.1 ensure rc=3 changed' || fail "G4.1 ensure rc=$_rc"
grep -q '^trafficStats:' "$TMP/hy2cfg/config.yaml" \
    && pass 'G4.2 trafficStats on own line' || fail 'G4.2 trafficStats glued to previous line'
grep -q '^listen: :443$' "$TMP/hy2cfg/config.yaml" \
    && pass 'G4.3 previous line intact' || fail 'G4.3 previous line corrupted'

# ================= G5: quota bucket + persistence =================
printf '== G5 quota ==\n'
export ABOX_OPT_STATE_DIR="$TMP/optstate5" ABOX_USERS_DIR="$TMP/users5"
mkdir -p "$ABOX_USERS_DIR"
printf '%s' '{"core":"hy2","users":[{"login":"alice","quota_gb":1}]}' > "$ABOX_USERS_DIR/hy2.json"
printf '%s' '{"ntfy_url":"https://ntfy.example.invalid/topic"}' > "$ABOX_NOTIFY_FILE"
_stats="$TMP/stats5.json"; export ABOX_HY2_STATS_FIXTURE="$_stats"
: > "$CURL_ARGV_LOG"; : > "$CURL_STDIN_LOG"
# 90% of 1GiB
printf '%s' '{"alice":{"tx":970000000,"rx":0}}' > "$_stats"
_out=$(hy2_quota_reconcile 2>&1)
printf '%s\n' "$_out" | grep -q '90' && pass 'G5.1 90% reported' || fail "G5.1 out=$_out"
# 95%: same 80 bucket, must NOT notify again
printf '%s' '{"alice":{"tx":1025000000,"rx":0}}' > "$_stats"
hy2_quota_reconcile >/dev/null 2>&1
_n=$(grep -c 'ntfy.example' "$CURL_ARGV_LOG" "$CURL_STDIN_LOG" 2>/dev/null | awk -F: '{s+=$2} END{print s+0}')
[[ "$_n" == 1 ]] && pass 'G5.2 80-bucket deduped (1 notify)' || fail "G5.2 notify count=$_n expected 1"
# restart: raw drops to 0.2GiB; cumulative 0.95+0.2=1.15GiB -> 115% bucket 100
printf '%s' '{"alice":{"tx":214748364,"rx":0}}' > "$_stats"
_out=$(hy2_quota_reconcile 2>&1)
printf '%s\n' "$_out" | grep -Eq '11[0-9]' && pass 'G5.3 cumulative survives restart (>110%)' || fail "G5.3 out=$_out"
_n=$(grep -c 'ntfy.example' "$CURL_ARGV_LOG" "$CURL_STDIN_LOG" 2>/dev/null | awk -F: '{s+=$2} END{print s+0}')
[[ "$_n" == 2 ]] && pass 'G5.4 100-bucket notified once more' || fail "G5.4 notify count=$_n expected 2"
# raw grows a little: still bucket 100, deduped
printf '%s' '{"alice":{"tx":268435456,"rx":0}}' > "$_stats"
hy2_quota_reconcile >/dev/null 2>&1
_n=$(grep -c 'ntfy.example' "$CURL_ARGV_LOG" "$CURL_STDIN_LOG" 2>/dev/null | awk -F: '{s+=$2} END{print s+0}')
[[ "$_n" == 2 ]] && pass 'G5.5 100-bucket deduped' || fail "G5.5 notify count=$_n expected 2"

# ================= G6: table inet abox =================
printf '== G6 abox table ==\n'
cat > "$NFT_RULESET" <<'EOF_ABOX'
table inet abox {
	chain input {
		type filter hook input priority 0; policy accept;
	}
}
EOF_ABOX
[[ "$(firewall_backend 2>/dev/null)" == iptables ]] \
    && pass 'G6.1 table inet abox alone -> iptables' || fail "G6.1 -> $(firewall_backend 2>/dev/null)"
cat >> "$NFT_RULESET" <<'EOF_FOREIGN'
table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
	}
}
EOF_FOREIGN
[[ "$(firewall_backend 2>/dev/null)" == nftables-unsupported ]] \
    && pass 'G6.2 foreign inet table still unsupported' || fail "G6.2 -> $(firewall_backend 2>/dev/null)"
cat > "$NFT_RULESET" <<'EOF_IPABOX'
table ip abox {
	chain input {
		type filter hook input priority 0; policy accept;
	}
}
EOF_IPABOX
[[ "$(firewall_backend 2>/dev/null)" == nftables-unsupported ]] \
    && pass 'G6.3 table ip abox (wrong family) still unsupported' || fail "G6.3 -> $(firewall_backend 2>/dev/null)"

# ================= G7: autoupdate fedora + alpine crond =================
printf '== G7 autoupdate ==\n'
: > "$RC_LOG"
release=fedora
if opt_autoupdate_enable >/dev/null 2>&1; then pass 'G7.1 fedora enable ok'; else fail 'G7.1 fedora enable refused'; fi
grep -q 'dnf-automatic' "$RC_LOG" && pass 'G7.2 fedora uses dnf-automatic' || fail 'G7.2 dnf-automatic not used'
export ABOX_AUTOUPDATE_PERIODIC_FILE="$TMP/periodic/abox-apk-upgrade"
mkdir -p "$TMP/periodic"
: > "$RC_LOG"; release=alpine; export RC_STATUS_RC=0 RC_START_RC=0
if opt_autoupdate_enable >/dev/null 2>&1; then pass 'G7.3 alpine enable ok with crond'; else fail 'G7.3 alpine enable failed with crond ok'; fi
[[ -f "$ABOX_AUTOUPDATE_PERIODIC_FILE" ]] && pass 'G7.4 periodic script written' || fail 'G7.4 periodic script missing'
grep -Eq 'rc-(service|update).*crond' "$RC_LOG" && pass 'G7.5 crond checked/enabled' || fail 'G7.5 crond never checked'
rm -f "$ABOX_AUTOUPDATE_PERIODIC_FILE"
: > "$RC_LOG"; export RC_STATUS_RC=1 RC_START_RC=1
if opt_autoupdate_enable >/dev/null 2>&1; then
    fail 'G7.6 alpine enable claimed success with crond down'
else pass 'G7.6 alpine enable fails when crond cannot start'; fi
[[ ! -f "$ABOX_AUTOUPDATE_PERIODIC_FILE" ]] \
    && pass 'G7.7 periodic script rolled back on crond failure' || fail 'G7.7 script left behind on failure'
unset release

# ================= G8: AP-06 anti-pattern =================
printf '== G8 anti-pattern ==\n'
REPO="$(cd "$(dirname "$INSTALL_SH")" && pwd)"
if python3 "$REPO/scripts/ci-check-anti-patterns.py" "$INSTALL_SH" >/dev/null 2>&1; then
    pass 'G8.1 anti-pattern gate passes on install.sh'
else fail 'G8.1 anti-pattern gate fails on install.sh'; fi
printf 'foo() {\n    flock -w 5 9\n}\n' > "$TMP/ap06.sh"
if python3 "$REPO/scripts/ci-check-anti-patterns.py" "$TMP/ap06.sh" >/dev/null 2>&1; then
    fail 'G8.2 AP-06 does not catch flock -w'
else pass 'G8.2 AP-06 catches flock -w'; fi

printf 'FAILURES=%s\n' "$FAILURES"
(( FAILURES == 0 ))
