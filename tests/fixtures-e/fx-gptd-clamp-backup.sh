#!/usr/bin/env bash
# GPT-D item7 (High): _fw_restore_leg clamp-install failure branch --
# INPUT already clamped to DROP, restoring the live policy fails, yet
# the branch deleted $backup, losing the manual-recovery copy. Fix:
# delete the backup only when the policy restore succeeds; on failure
# keep it and print its path.
# Fixture-first: backup is deleted and no path printed pre-fix.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)" || exit 1
[[ -n "$TMP" && -d "$TMP" ]] || exit 1
trap 'rm -rf -- "$TMP"' EXIT
failures=0

fx_extract_func "$INSTALL_SH" _fw_restore_leg "$TMP/leg.sh" || exit 1
# The leg lives in a generated-script heredoc; extraction overruns
# into trailing top-level code. Cut at the function's closing brace.
awk '/^}$/ { print; exit } { print }' "$TMP/leg.sh" > "$TMP/leg-cut.sh" && mv "$TMP/leg-cut.sh" "$TMP/leg.sh"

snapshot_valid() { return 1; }
_iptables_q() { return 0; }
host_has_usable_ipv6() { return 1; }
save_stub() { printf '*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n'; }
# $1=cmd; then -P INPUT <policy> | -D INPUT ... | -I INPUT 1 ...
RESTORE_OK=0
_iptables_do() {
    case "$2 $3 ${4:-}" in
        '-P INPUT DROP') return 0 ;;
        '-P INPUT ACCEPT') [[ "$RESTORE_OK" == 1 ]] ;;
        '-D INPUT '*) return 0 ;;
        '-I INPUT 1') return 1 ;;  # clamp rule install fails
        *) return 0 ;;
    esac
}
# shellcheck disable=SC1091
source "$TMP/leg.sh"

run_leg() { # $1=restore_ok; echoes stderr to $TMP/err, sets LEG_RC
    RESTORE_OK="$1"
    ls /run/A-Box-firewall-restore-backup.* 2>/dev/null | sort > "$TMP/before"
    _fw_restore_leg iptables save_stub iptables-restore "$TMP/snap" wl drop 2> "$TMP/err"
    LEG_RC=$?
    ls /run/A-Box-firewall-restore-backup.* 2>/dev/null | sort > "$TMP/after"
    NEW_BACKUP=$(comm -13 "$TMP/before" "$TMP/after" | head -1)
}

# Restore fails: backup kept + path printed.
run_leg 0
if [[ "$LEG_RC" != 0 && -n "$NEW_BACKUP" && -f "$NEW_BACKUP" ]] && grep -qF "$NEW_BACKUP" "$TMP/err"; then
    fx_pass "policy restore failed: backup kept at $NEW_BACKUP and path printed"
else
    fx_fail "policy restore failed: rc=$LEG_RC new_backup=[$NEW_BACKUP] err=[$(cat "$TMP/err")]"
    failures=$((failures + 1))
fi
[[ -n "${NEW_BACKUP:-}" ]] && rm -f -- "$NEW_BACKUP"

# Restore succeeds: backup removed (old behaviour preserved).
run_leg 1
if [[ "$LEG_RC" != 0 && -z "$NEW_BACKUP" ]]; then
    fx_pass 'policy restore succeeded: backup removed'
else
    fx_fail "policy restore succeeded: rc=$LEG_RC new_backup=[$NEW_BACKUP]"
    failures=$((failures + 1))
    [[ -n "${NEW_BACKUP:-}" ]] && rm -f -- "$NEW_BACKUP"
fi

if (( failures == 0 )); then printf 'ALL PASS\n'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
