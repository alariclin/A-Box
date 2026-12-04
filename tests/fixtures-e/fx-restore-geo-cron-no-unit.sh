#!/usr/bin/env bash
# FIX4 repro (20261204): restoring a trusted backup whose cron file
# carries a GEO block while the restored tree has no xray.service
# (S1 baseline shape: MODE=ALL, xray running without an A-Box unit)
# deterministically fails. restore_abox_cron_from_backup calls
# setup_geo_cron scripts-only, whose not-owned branch deletes
# geo_update.sh and returns 0; the script-existence check then fails
# and the whole restore rolls back. Asserts FIXED behaviour of the
# REAL restore chain extracted from the built install.sh: GEO is
# downgraded to absent (xray definitively not owned, rc 1) and the
# restore succeeds with PROBE/USERGUARD installed and no GEO block.
# On unmodified code the no-unit case FAILS (defect evidence); the
# with-unit control passes on both, proving the missing unit is the
# sole offender. Negative cases pin fail-closed: owned-but-script-
# missing, other-block-script-missing, and owns query error (rc>=2)
# must all still refuse.
# Run standalone after `bash build.sh`. Exits non-zero on any failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/fx-restore-geo.XXXXXX)"; chmod 755 "$T"
export T
trap 'command rm -rf -- "$T"' EXIT

# ---- extract the REAL functions under test from built install.sh ----
# restore chain + GEO setup + ownership predicate are real; only leaf
# surroundings are stubbed below (crontab IO, atomic writer, the
# other three setup_* helpers, mount predicate, unit-path resolver
# whose real body hardcodes /etc paths the fixture must not touch).
for _fn in service_file_is_abox_managed abox_owns_service \
    auxiliary_content_is_abox_managed remove_owned_runtime_helper \
    validate_abox_cron_file strip_abox_cron_blocks_from_file \
    shell_single_quote valid_traffic_limit_gb \
    _abox_cron_normalize_line _abox_cron_bare_line_owner \
    _current_abox_cron_blocks parse_backup_cron_expectations \
    restore_user_guard_cron_block _refresh_restore_cron_actuals \
    _merge_abox_cron_from_expectations \
    _restore_abox_cron_prepare_present_scripts \
    restore_abox_cron_from_backup; do
    fx_extract_func "$INSTALL_SH" "$_fn" "$T/fn-$_fn.sh" || exit 1
    # shellcheck disable=SC1090
    source "$T/fn-$_fn.sh"
done
# setup_geo_cron embeds a heredoc whose inner functions sit at column
# 0, so fx_extract_func would truncate it; extract to the next real
# top-level function instead.
fx_extract_until "$INSTALL_SH" '^setup_geo_cron\(\) \{' \
    '^_apply_ss_whitelist_txn\(\) \{' "$T/fn-setup_geo_cron.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-setup_geo_cron.sh"

# ---- stubbed surroundings (never the functions under test) ----
GREEN='' YELLOW='' RED='' CYAN='' NC=''
msg() { printf '%s\n' "$*"; }
tr_msg() { printf '%s' "$1"; }
die() { printf 'DIE: %s\n' "$*" >&2; exit 99; }
# Unit-path resolver: same contract, fixture-local root.
service_unit_path() { printf '%s/units/%s.service\n' "$T" "$1"; }
path_tree_has_mountpoint() { return 1; }
# Atomic writer: faithful file+mode write; FX_WRITER_NOOP=1 models a
# writer that reports success without producing the script.
write_file_atomically_from_stdin() {
    if [[ "${FX_WRITER_NOOP:-0}" == 1 ]]; then cat >/dev/null; return 0; fi
    cat > "$1" || return 1
    chmod "$2" "$1"
}
# The other three setup_* helpers: write their script (scripts-only
# contract). FX_FAIL_PROBE=1 models PROBE setup returning 0 without
# producing its script, so the existence check must refuse.
setup_health_monitor() {
    [[ "${FX_FAIL_PROBE:-0}" == 1 ]] && return 0
    printf '#!/usr/bin/env bash\n# Managed by A-Box\n' > "$ABOX_DIR/socket_probe.sh"
    chmod 700 "$ABOX_DIR/socket_probe.sh"
}
setup_traffic_monitor() {
    printf '#!/usr/bin/env bash\n# Managed by A-Box\n' > "$ABOX_DIR/traffic_monitor.sh"
    chmod 700 "$ABOX_DIR/traffic_monitor.sh"
}
setup_user_guard() {
    printf '#!/usr/bin/env bash\n# Managed by A-Box\n' > "$ABOX_DIR/user-guard-runner.sh"
    chmod 700 "$ABOX_DIR/user-guard-runner.sh"
}
remove_abox_cron_block() { return 0; }
install_abox_cron_block() { return 0; }
# File-backed crontab.
read_crontab_to_file() { cp -- "$T/crontab.live" "$1"; }
commit_crontab_if_unchanged() { cp -- "$2" "$T/crontab.live"; }

export INIT_SYS=systemd
ABOX_DIR="$T/ddr"; export ABOX_DIR
ABOX_USERS_DIR="$T/ddr/users.d"; export ABOX_USERS_DIR
TRAFFIC_LIMIT_GB=''; export TRAFFIC_LIMIT_GB
FX_WRITER_NOOP=0 FX_FAIL_PROBE=0

failures=0 total=0
check() { # $1=label $2=want $3=got
    total=$((total + 1))
    if [[ "$2" == "$3" ]]; then fx_pass "$1"; else fx_fail "$1 (want [$2] got [$3])"; failures=$((failures + 1)); fi
}

# reset_state <unit:yes|no> <geo-in-backup:yes|no>
reset_state() {
    command rm -rf -- "$T/ddr" "$T/units" "$T/backup"
    mkdir -p "$T/ddr/users.d" "$T/units" "$T/backup/root" "$T/backup/meta"
    if [[ "$1" == yes ]]; then
        printf '# Managed by A-Box\n[Unit]\nDescription=xray\n' > "$T/units/xray.service"
    fi
    # Pre-existing managed geo helper (S1 baseline had one live).
    printf '#!/usr/bin/env bash\n# Managed by A-Box\n# Geo update_geo_ownership\n' \
        > "$T/ddr/geo_update.sh"
    chmod 700 "$T/ddr/geo_update.sh"
    {
        printf '# A-Box PROBE BEGIN\n* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1\n# A-Box PROBE END\n'
        if [[ "$2" == yes ]]; then
            printf '# A-Box GEO BEGIN\n0 3 * * 1 /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1\n# A-Box GEO END\n'
        fi
        printf '# A-Box USERGUARD BEGIN\n*/5 * * * * /bin/bash /etc/ddr/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1\n# A-Box USERGUARD END\n'
    } > "$T/backup/meta/cron.abox.txt"
    {
        printf '17 * * * * /usr/bin/true # external line, must survive\n'
        cat "$T/backup/meta/cron.abox.txt"
    } > "$T/crontab.live"
    FX_WRITER_NOOP=0 FX_FAIL_PROBE=0
}

# ---- REPRO: no xray unit, backup carries GEO (S1 baseline shape) ----
reset_state no yes
restore_abox_cron_from_backup "$T/backup/root"; _rc=$?
check 'no-unit restore succeeds (GEO downgraded)' 0 "$_rc"
check 'GEO expectation downgraded to absent' 'absent' "${ABOX_RESTORE_CRON_GEO:-}"
check 'cron restore complete' 1 "${ABOX_RESTORE_CRON_COMPLETE:-}"
grep -q '# A-Box GEO BEGIN' "$T/crontab.live"; _g=$?
check 'merged crontab has no GEO block' 1 "$_g"
grep -q '# A-Box PROBE BEGIN' "$T/crontab.live"; _g=$?
check 'merged crontab keeps PROBE block' 0 "$_g"
grep -q '# A-Box USERGUARD BEGIN' "$T/crontab.live"; _g=$?
check 'merged crontab keeps USERGUARD block' 0 "$_g"
grep -q 'external line' "$T/crontab.live"; _g=$?
check 'merged crontab keeps external line' 0 "$_g"
[[ -f "$T/ddr/geo_update.sh" ]]; _g=$?
check 'geo helper left as-is (absent-block policy)' 0 "$_g"

# ---- CONTROL: unit present, same backup (passes old and fixed) ----
reset_state yes yes
restore_abox_cron_from_backup "$T/backup/root"; _rc=$?
check 'with-unit restore succeeds' 0 "$_rc"
check 'GEO expectation stays installed (backup)' 'installed (backup)' "${ABOX_RESTORE_CRON_GEO:-}"
check 'cron restore complete (control)' 1 "${ABOX_RESTORE_CRON_COMPLETE:-}"
grep -q '# A-Box GEO BEGIN' "$T/crontab.live"; _g=$?
check 'merged crontab has GEO block (control)' 0 "$_g"
[[ -f "$T/ddr/geo_update.sh" && -x "$T/ddr/geo_update.sh" ]]; _g=$?
check 'geo helper present and executable (control)' 0 "$_g"

# ---- NEG-A: owned, but geo script cannot be produced -> refuse ----
# Real setup_geo_cron dies on the missing script (sed/grep verify),
# so run in a subshell and require a non-zero refusal either way.
reset_state yes yes
command rm -f -- "$T/ddr/geo_update.sh"
FX_WRITER_NOOP=1
( restore_abox_cron_from_backup "$T/backup/root" ) >/dev/null 2>&1; _rc=$?
[[ "$_rc" != 0 ]]; _g=$?
check 'owned but geo script missing still refuses' 0 "$_g"

# ---- NEG-B: other block script missing -> refuse ----
reset_state yes yes
command rm -f -- "$T/ddr/socket_probe.sh"
FX_FAIL_PROBE=1
restore_abox_cron_from_backup "$T/backup/root" >/dev/null 2>&1; _rc=$?
check 'PROBE script missing still refuses' 1 "$_rc"

# ---- NEG-C: owns query error (rc>=2) -> refuse, no downgrade ----
# Models the BKR-01 trichotomy third state (e.g. grep rc 2 on an
# unreadable unit); only this case overrides the predicate.
reset_state no yes
abox_owns_service() { return 2; }
restore_abox_cron_from_backup "$T/backup/root" >/dev/null 2>&1; _rc=$?
check 'owns query error still refuses' 1 "$_rc"
check 'owns query error does not downgrade GEO' 'installed (backup)' "${ABOX_RESTORE_CRON_GEO:-}"
grep -q '# A-Box GEO BEGIN' "$T/crontab.live"; _g=$?
check 'owns query error leaves live crontab untouched' 0 "$_g"
# Restore the real predicate for any later case.
# shellcheck disable=SC1091
source "$T/fn-abox_owns_service.sh"

# ---- SANITY: no unit, backup has no GEO -> succeeds, no GEO ----
reset_state no no
restore_abox_cron_from_backup "$T/backup/root"; _rc=$?
check 'no-unit no-GEO restore succeeds' 0 "$_rc"
check 'cron restore complete (sanity)' 1 "${ABOX_RESTORE_CRON_COMPLETE:-}"
grep -q '# A-Box GEO BEGIN' "$T/crontab.live"; _g=$?
check 'merged crontab has no GEO block (sanity)' 1 "$_g"

printf 'RESULT: PASS=%s FAIL=%s\n' "$((total - failures))" "$failures"
exit "$failures"
