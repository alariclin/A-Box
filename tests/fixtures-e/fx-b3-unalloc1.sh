#!/usr/bin/env bash
# B3 GPT re-review T2-Unalloc-1 (20261201): R1-10 numeric ownership +
# R3-14 job/trap ownership. GPT answer: gpt-unalloc1-answer.md.
#  (1) R1-10: %U:%G false rewrite on a noncanonical name-service
#      mapping (root resolves to UID 0 but reverse lookup returns
#      another UID-0 name). Fix: compare numeric %a:%u:%g.
#  (2) Kill lists retain reaped PIDs: a waited probe PID can be
#      reused by an unrelated process and the RETURN trap then sends
#      TERM to it. Fix: per-batch arrays, cleared after each wait.
#  (3) Launch and registration are not atomic w.r.t. traps: TERM
#      between `&` and the PID assignment leaves the probe
#      unsignalled. Fix: block TERM/INT across fork+register.
#  (4) Wait expressions scoped only under extra assumptions: zero
#      launches expands `wait ${list:-}` to bare `wait` (caller's
#      jobs); space-delimited strings break when IFS excludes space.
#      Fix: arrays + nonempty guard + current batch.
#  (7a) A saved EXIT action reading "$1" sees the forwarder's stack
#      index, not the exiting shell's $1. Fix: forward "$@" through
#      the forwarder (trap passes "$?" "$@" explicitly).
#  (7d) No pop: repeated calls grow retained stack entries. Fix:
#      unset the consumed entry.
#  (8) On TERM during a capture the selector's TERM handler reinstalls
#      the saved EXIT declaration unconditionally, so a saved parent
#      cleanup can run in the capture. Fix: INT/TERM use the same
#      gated restore as RETURN (helper).
#  (7b)/(7c) were already fixed in f3668e6 (set-e dance + quoted
#  case) -- verified in current code, not re-fixed here.
#  (5)/(6) are known limitations (see PROGRESS.md): the other-traps
#  gate is a heuristic, not an ownership test; stdout type is not
#  shell type (tee pipe). Both need a fan-out isolation redesign
#  that conflicts with R3-15 immediate rollback; deferred.
# Asserts FIXED behaviour of the REAL functions extracted from the
# built install.sh. Run via tests/fixtures-e/fx-run-all.sh (rebuilds
# first) or standalone after `bash build.sh`. Exits non-zero on any
# failure.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-unalloc1.XXXXXX)"; chmod 755 "$T"
export T
MSGLOG="$T/msg.log"; : > "$MSGLOG"
SPY="$T/spy.log"; : > "$SPY"
export MSGLOG SPY
export ABOX_LANG=en
export ABOX_DIR="$T/abox"
mkdir -p "$ABOX_DIR" "$T/model" "$T/fakebin"
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

# ---- extract the REAL functions from the built install.sh ----
for _fn in shortcut_write_state shortcut_validate_name shortcut_state_path \
    sni_auto_select_default run_builtin_sni_radar \
    _sni_auto_fwd_exit _sni_auto_install_fwd_exit \
    _sni_auto_restore_exit_trap _sni_radar_restore_exit_trap \
    valid_sni valid_domain sni_report_fit_tier sni_load_last_successful \
    valid_decimal_upto die; do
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
# SNI forwarder globals (top-level assignments in src/11).
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0

# ---- stubs (defined AFTER sourcing, per fixture rule) ----
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
pause_return() { return 0; }

failures=0
check() { local _label="$1"; shift; if "$@"; then printf 'PASS: %s\n' "$_label"; else printf 'FAIL: %s\n' "$_label" >&2; failures=$((failures + 1)); fi; }

# ================= R1-10: numeric ownership =================
# Fake stat: %U:%G answers a noncanonical UID-0 name (as if the
# name service resolved UID 0 to another account); every other
# format passes through to the real stat. Installed in PATH + hash -r
# (bash caches command paths; a stale hash would keep the real stat).
mkdir -p "$T/fakebin"
cat > "$T/fakebin/stat" <<'FAKE_EOF'
#!/usr/bin/env bash
for _a in "$@"; do
  case "$_a" in *%U*|*%G*) printf 'toor:root\n'; exit 0;; esac
done
exec /usr/bin/stat "$@"
FAKE_EOF
chmod 755 "$T/fakebin/stat"
_real_stat() { /usr/bin/stat -c '%i %a %u:%g' "$ABOX_DIR/.shortcut" 2>/dev/null || echo MISSING; }

# Control: identical rewrite without the fake stat is a no-op.
shortcut_write_state 'ab abox' || { printf 'FAIL: R1-10 setup write rc\n' >&2; failures=$((failures + 1)); }
_ino1="$(_real_stat)"
shortcut_write_state 'ab abox' || { printf 'FAIL: R1-10 no-op rc\n' >&2; failures=$((failures + 1)); }
check 'R1-10 control: identical rewrite keeps inode' test "$(_real_stat)" == "$_ino1"
# With the noncanonical mapping: identical bytes + 600 + UID/GID 0:0
# must still be a no-op (old code rewrites: %U:%G is toor:root).
export PATH="$T/fakebin:/usr/bin:/bin"
hash -r
shortcut_write_state 'ab abox' || { printf 'FAIL: R1-10 noncanonical rc\n' >&2; failures=$((failures + 1)); }
check 'R1-10 noncanonical mapping: identical rewrite keeps inode' test "$(_real_stat)" == "$_ino1"
# Controls under the fake stat: a wrong mode and changed bytes still rewrite.
chmod 644 "$ABOX_DIR/.shortcut"
shortcut_write_state 'ab abox' || { printf 'FAIL: R1-10 mode-repair rc\n' >&2; failures=$((failures + 1)); }
check 'R1-10 noncanonical mapping: wrong mode still rewrites' test "$(_real_stat)" != "$_ino1"
check 'R1-10 noncanonical mapping: mode repaired to 600' test "$(/usr/bin/stat -c %a "$ABOX_DIR/.shortcut")" == 600
_ino2="$(_real_stat)"
shortcut_write_state 'ab abox sb' || { printf 'FAIL: R1-10 changed rc\n' >&2; failures=$((failures + 1)); }
check 'R1-10 noncanonical mapping: changed bytes still rewrite' test "$(_real_stat)" != "$_ino2"
export PATH="/usr/bin:/bin"
hash -r

# ================= SNI stubs (selector + radar) =================
# Deterministic pool: 4 domains, batch size 2, 2 batches.
# Batch 0: d1,d2. Batch 1: d3,d4. (ABOX_SNI_ROTATE_OFFSET=0.)
: > "$T/fx-seed.txt"
for _d in d1 d2 d3 d4; do printf '%s.example.org\n' "$_d" >> "$T/fx-seed.txt"; done
FX_PASS_DOMAINS='d4.example.org'
FX_PROBE_SLEEP=0
FX_PROBE_KILL_PARENT=0
FX_PROBE_WRITE_PPID=0
sni_load_candidate_seed() { [[ "${FX_NOTRAP_RETURN:-0}" == 1 ]] && trap - RETURN; cp -f "$T/fx-seed.txt" "$1" 2>/dev/null; return 0; }
sni_build_diverse_candidate_pool() { [[ "${FX_NOTRAP_RETURN:-0}" == 1 ]] && trap - RETURN; cp -f "$1" "$2" 2>/dev/null; return 0; }
sni_probe_domain() { # $1 domain $2 raw $3 timeout
    local domain="$1" raw="$2" _pp=""
    if [[ "$FX_PROBE_WRITE_PPID" == 1 ]]; then printf '%s\n' "$BASHPID" > "$T/probe.pid"; fi
    # NOTE: $PPID is unreliable in this sandbox (reports the session
    # supervisor, not the immediate parent); the test child writes its own
    # BASHPID to $T/child.pid before launching the selector/radar.
    if [[ "$FX_PROBE_KILL_PARENT" == 1 ]]; then _pp="$(cat "$T/child.pid" 2>/dev/null || true)"; [[ -n "$_pp" ]] && kill -TERM "$_pp" 2>/dev/null || true; fi
    if [[ -n "$FX_PROBE_SLEEP" && "$FX_PROBE_SLEEP" != 0 ]]; then sleep "$FX_PROBE_SLEEP"; fi
    case " $FX_PASS_DOMAINS " in *" $domain "*) printf '%s\t%s\tapp=0.04s\tttfb=0.1s\ttotal=0.11s\thttp=2\tcode=200\tip=1.1.1.1\n' '1000' "$domain" >> "$raw" ;; esac
    return 0
}
sni_verify_raw_report() { # $1 raw_sorted $2 verified: every raw row verifies as C
    local raw_sorted="$1" verified="$2" line score domain c3 c4 c5 c6 c7 c8
    : > "$verified" || return 1
    while IFS=$'\t' read -r score domain c3 c4 c5 c6 c7 c8; do
        [[ -n "$domain" ]] || continue
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\ttls13=1\talpn=h2\tsan=1\tasn=unknown\tcountry=unknown\tasnmatch=0\tsamecountry=0\torg=unknown\tcdnpenalty=0\n' \
            "$score" "$domain" "$c3" "$c4" "$c5" "$c6" "$c7" "$c8" >> "$verified"
    done < "$raw_sorted"
    return 0
}
sni_probe_candidate_tier() { printf 'C\n'; return 0; }
sni_dns_resolvable() { return 0; }
get_public_ip() { printf '1.2.3.4\n'; return 0; }
asn_lookup_ip() { printf 'asn=unknown\tcountry=unknown\torg=unknown'; return 0; }
write_sni_candidate_library() { printf 'd1.example.org\n' > "$2"; return 0; }

run_selector() { # $1=batch_size $2=max_batches; stdout to file, rc in $?
    ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$T/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=0 \
        ABOX_SNI_BATCH_SIZE="$1" ABOX_SNI_MAX_BATCHES="$2" ABOX_SNI_PROBE_BUDGET_S=300 \
        sni_auto_select_default </dev/null >"$T/sel-out.txt" 2>"$T/sel-err.txt"
    return $?
}

# (2) Kill lists retain reaped PIDs: the RETURN trap must not be
# handed PIDs that were already waited for. A stub `kill` records
# what the trap would kill. Batch 0 (d1,d2) is waited for, then
# batch 1 (d3,d4) selects; at RETURN time no probe is live.
: > "$T/kill.log"
FX_PROBE_SLEEP=0
(
    kill() { printf 'KILL:%s\n' "$*" >> "$T/kill.log"; return 0; }
    run_selector 2 2
    printf 'SEL-RC=%s\n' "$?" >> "$T/kill.log"
)
check 'R3-14 (2) selector returns 0 with d4 selected' grep -q '^d4\.example\.org$' "$T/sel-out.txt"
check 'R3-14 (2) RETURN trap kills no reaped PID (kill log empty of PIDs)' test "$(grep -c '^KILL:' "$T/kill.log" || true)" == 0
# (4) IFS: with IFS excluding space, the wait must still name each
# probe PID. Probes sleep 0.5s before appending, so a missed wait
# returns before the rows exist and nothing is selected.
(
    IFS=$'\n'
    FX_PASS_DOMAINS='d1.example.org d2.example.org'
    FX_PROBE_SLEEP=0.5
    run_selector 2 1
    printf 'SEL-RC=%s\n' "$?" >> "$T/sel-out.txt"
)
check 'R3-14 (4) IFS without space: selector still selects' grep -q '^d1\.example\.org$' "$T/sel-out.txt"
FX_PASS_DOMAINS='d4.example.org'
FX_PROBE_SLEEP=0

# (3) Launch/registration atomicity (selector): a DEBUG trap slows
# the parent before the PID-assignment command only. The trap needs
# `set -T` to fire inside the selector function, and its body is
# gated on BASHPID==$_child_pid so it does NOT slow the probe subshell
# (inherited with -T). The probe kills the child shell (whose PID
# the child wrote to $T/child.pid; $PPID is unreliable here).
# Old code: the TERM trap fires with the probe unregistered -> orphan.
# New code: TERM is blocked across fork+register -> no orphan.
# FX_NOTRAP_RETURN=1 keeps the selector's RETURN trap from firing on
# the library stubs' returns under `set -T` (it would `rm -rf` the
# workdir and clear the TERM trap, voiding the test); it clears only
# RETURN, leaving the TERM trap under test intact.
rm -f "$T/probe.pid" "$T/child.pid"
FX_PROBE_SLEEP=3 FX_PROBE_KILL_PARENT=1 FX_PROBE_WRITE_PPID=1 FX_NOTRAP_RETURN=1
export FX_PROBE_SLEEP FX_PROBE_KILL_PARENT FX_PROBE_WRITE_PPID FX_NOTRAP_RETURN
(
    set -T
    printf '%s' "$BASHPID" > "$T/child.pid"
    _child_pid="$BASHPID"
    trap '[[ "$BASHPID" == "$_child_pid" ]] && case "$BASH_COMMAND" in _sni_auto_*pids*) sleep 0.3;; esac' DEBUG
    run_selector 2 1
    printf 'SEL-RC=%s\n' "$?" >> "$T/sel-rc.txt"
) 2>/dev/null
unset FX_PROBE_SLEEP FX_PROBE_KILL_PARENT FX_PROBE_WRITE_PPID FX_NOTRAP_RETURN
_probe_pid="$(cat "$T/probe.pid" 2>/dev/null || true)"
if [[ -n "$_probe_pid" ]] && kill -0 "$_probe_pid" 2>/dev/null; then
    kill "$_probe_pid" 2>/dev/null || true
    printf 'FAIL: R3-14 (3) selector TERM window left an orphan probe (pid %s)\n' "$_probe_pid" >&2
    failures=$((failures + 1))
else
    printf 'PASS: R3-14 (3) selector TERM window left no orphan probe\n'
fi
FX_PROBE_KILL_PARENT=0 FX_PROBE_WRITE_PPID=0

# (7a) A saved EXIT action reading "$1" must see the exiting shell's
# $1, not the forwarder's stack index. Owner-shell child (F-S1-01,
# GPT-arbitrated): the selector runs the probe path and returns
# normally in a REAL child process (bash driver script, BASHPID == $$),
# NOT a ( ) subshell -- a forwarder installed in a subshell must never
# execute a saved caller EXIT action (T15i), so the old ( ) harness
# asserted a contract F-S1-01 deliberately removed. The driver reuses
# this fixture's exact SNI stubs + run_selector. NOTE the mechanism
# change: in an owner shell the selector's RETURN handler reinstalls
# the saved trap DIRECTLY (eval), not via the forwarder, so this case
# pins the reinstall-$1 path; the forwarder-$@ path is covered by the
# direct unit case below (the selector never installs a forwarder
# under the new code).
: > "$T/dollar1.log"
cat > "$T/driver-7a.sh" <<'DRIVER_EOF'
#!/usr/bin/env bash
set -u
T="$1"
export ABOX_DIR="$T/abox" ABOX_LANG=en
source "$T/colors.sh"
source "$T/i18n.sh"
for _f in "$T"/fn-*.sh; do source "$_f" 2>/dev/null || true; done
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0
MSGLOG="$T/msg.log"; export MSGLOG
msg() { printf '%s\n' "$*" >> "$MSGLOG"; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
pause_return() { return 0; }
FX_PASS_DOMAINS='d4.example.org'
FX_PROBE_SLEEP=0 FX_PROBE_KILL_PARENT=0 FX_PROBE_WRITE_PPID=0
export FX_PASS_DOMAINS FX_PROBE_SLEEP FX_PROBE_KILL_PARENT FX_PROBE_WRITE_PPID
sni_load_candidate_seed() { [[ "${FX_NOTRAP_RETURN:-0}" == 1 ]] && trap - RETURN; cp -f "$T/fx-seed.txt" "$1" 2>/dev/null; return 0; }
sni_build_diverse_candidate_pool() { [[ "${FX_NOTRAP_RETURN:-0}" == 1 ]] && trap - RETURN; cp -f "$1" "$2" 2>/dev/null; return 0; }
sni_probe_domain() { # $1 domain $2 raw $3 timeout
    local domain="$1" raw="$2" _pp=""
    if [[ "$FX_PROBE_WRITE_PPID" == 1 ]]; then printf '%s\n' "$BASHPID" > "$T/probe.pid"; fi
    if [[ "$FX_PROBE_KILL_PARENT" == 1 ]]; then _pp="$(cat "$T/child.pid" 2>/dev/null || true)"; [[ -n "$_pp" ]] && kill -TERM "$_pp" 2>/dev/null || true; fi
    if [[ -n "$FX_PROBE_SLEEP" && "$FX_PROBE_SLEEP" != 0 ]]; then sleep "$FX_PROBE_SLEEP"; fi
    case " $FX_PASS_DOMAINS " in *" $domain "*) printf '%s\t%s\tapp=0.04s\tttfb=0.1s\ttotal=0.11s\thttp=2\tcode=200\tip=1.1.1.1\n' '1000' "$domain" >> "$raw" ;; esac
    return 0
}
sni_verify_raw_report() { # $1 raw_sorted $2 verified: every raw row verifies as C
    local raw_sorted="$1" verified="$2" line score domain c3 c4 c5 c6 c7 c8
    : > "$verified" || return 1
    while IFS=$'\t' read -r score domain c3 c4 c5 c6 c7 c8; do
        [[ -n "$domain" ]] || continue
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\ttls13=1\talpn=h2\tsan=1\tasn=unknown\tcountry=unknown\tasnmatch=0\tsamecountry=0\torg=unknown\tcdnpenalty=0\n' \
            "$score" "$domain" "$c3" "$c4" "$c5" "$c6" "$c7" "$c8" >> "$verified"
    done < "$raw_sorted"
    return 0
}
sni_probe_candidate_tier() { printf 'C\n'; return 0; }
sni_dns_resolvable() { return 0; }
get_public_ip() { printf '1.2.3.4\n'; return 0; }
asn_lookup_ip() { printf 'asn=unknown\tcountry=unknown\torg=unknown'; return 0; }
write_sni_candidate_library() { printf 'd1.example.org\n' > "$2"; return 0; }
run_selector() { # $1=batch_size $2=max_batches; stdout to file, rc in $?
    ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$T/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=0 \
        ABOX_SNI_BATCH_SIZE="$1" ABOX_SNI_MAX_BATCHES="$2" ABOX_SNI_PROBE_BUDGET_S=300 \
        sni_auto_select_default </dev/null >"$T/sel-out.txt" 2>"$T/sel-err.txt"
    return $?
}
set -- EXPECTED_PARAM
trap ':' RETURN; trap ':' INT; trap ':' TERM
trap 'printf "%s\n" "$1" >> "$T/dollar1.log"' EXIT
run_selector 2 1 >/dev/null 2>&1
DRIVER_EOF
chmod 755 "$T/driver-7a.sh"
bash "$T/driver-7a.sh" "$T" 2>/dev/null
check 'R3-14 (7a) saved EXIT action sees shell $1, not the stack index' grep -qx 'EXPECTED_PARAM' "$T/dollar1.log"
# (7a-direct) The forwarder itself must forward "$@" to the saved
# action (GPT arbitration on the (7a) conversion: the converted case
# above pins the direct-reinstall path, not the forwarder-$@ path).
# Fresh owner-shell child, same SNI definitions, no selector call:
# install a forwarder for an action recording $1 and exit 0.
cat > "$T/driver-7a-fwd.sh" <<'DRIVER_EOF'
#!/usr/bin/env bash
set -u
T="$1"
source "$T/fn-_sni_auto_fwd_exit.sh"
source "$T/fn-_sni_auto_install_fwd_exit.sh"
_SNI_AUTO_EXIT_STACK=(); _SNI_AUTO_EXIT_STACK_N=0
_log="$T/dollar1-fwd.log"
: > "$_log"
set -- EXPECTED_PARAM
trap 'printf "%s\n" "$1" >> "$_log"' EXIT
_entry=$(trap -p EXIT); trap - EXIT
_SNI_AUTO_EXIT_STACK_N=1; _SNI_AUTO_EXIT_STACK[1]="$_entry"
_sni_auto_install_fwd_exit 1
exit 0
DRIVER_EOF
chmod 755 "$T/driver-7a-fwd.sh"
: > "$T/dollar1-fwd.log"
bash "$T/driver-7a-fwd.sh" "$T" >/dev/null 2>&1
_fwd7a_rc=$?
check 'R3-14 (7a) direct forwarder in owner shell exits 0' test "$_fwd7a_rc" == 0
check 'R3-14 (7a) direct forwarder passes shell $1 to the saved action (exactly once)' test "$(grep -c '^EXPECTED_PARAM$' "$T/dollar1-fwd.log" 2>/dev/null || true)" == 1

# (7d) Pop: the forwarder must unset the stack entry it consumed.
# Direct unit test: build a stack entry from a real `trap -p` line,
# call the forwarder, and check the marker ran and the entry is gone.
: > "$T/pop-marker.log"
( trap 'printf "POP-MARKER\n" >> "$T/pop-marker.log"' EXIT; _entry=$(trap -p EXIT); trap - EXIT; printf '%s' "$_entry" > "$T/pop-entry.txt" )
_pop_entry="$(cat "$T/pop-entry.txt")"
_SNI_AUTO_EXIT_STACK=(); _SNI_AUTO_EXIT_STACK_N=0
_SNI_AUTO_EXIT_STACK[1]="$_pop_entry"; _SNI_AUTO_EXIT_STACK_N=1
_sni_auto_fwd_exit 1 0
check 'R3-14 (7d) forwarder runs the saved action' grep -qx 'POP-MARKER' "$T/pop-marker.log"
check 'R3-14 (7d) forwarder pops the consumed stack entry' test -z "${_SNI_AUTO_EXIT_STACK[1]:-}"

# (8) TERM during a capture: the selector runs inside $( ), a TERM
# arrives mid-probe, and the saved parent EXIT action (which prints
# a marker to stdout) must NOT run in the capture. The capture runs
# in the background so the parent can send the TERM; the result is
# collected through a file.
FX_PROBE_SLEEP=5 FX_PROBE_KILL_PARENT=0 FX_PROBE_WRITE_PPID=1
export FX_PROBE_SLEEP FX_PROBE_KILL_PARENT FX_PROBE_WRITE_PPID
rm -f "$T/probe.pid" "$T/cap.pid" "$T/cap-out.txt"
# Wrapper: records the capture subshell's own PID (BASHPID) before
# running the selector, so the parent can TERM the capture exactly.
_cap_sel() { printf '%s' "$BASHPID" > "$T/cap.pid"; ABOX_SNI_CANDIDATE_SOURCE_OVERRIDE="$T/fx-seed.txt" ABOX_SNI_ROTATE_OFFSET=0 ABOX_SNI_BATCH_SIZE=2 ABOX_SNI_MAX_BATCHES=1 ABOX_SNI_PROBE_BUDGET_S=300 sni_auto_select_default </dev/null 2>/dev/null; }
(
    trap ':' RETURN; trap ':' INT; trap ':' TERM
    trap 'printf "CAPTURE-MARKER\n"' EXIT
    _cap="$(_cap_sel)"
    printf '%s' "$_cap" > "$T/cap-out.txt"
) &
_cap_bg=$!
# Wait until the probe has actually started (probe.pid) before
# sending the TERM, so it lands mid-probe, not during setup.
for _i in $(seq 1 50); do [[ -f "$T/probe.pid" && -f "$T/cap.pid" ]] && break; sleep 0.1; done
_cap_pid="$(cat "$T/cap.pid" 2>/dev/null || true)"
if [[ -n "$_cap_pid" ]]; then kill -TERM "$_cap_pid" 2>/dev/null || true; fi
wait "$_cap_bg" 2>/dev/null || true
unset FX_PROBE_SLEEP FX_PROBE_KILL_PARENT FX_PROBE_WRITE_PPID
check 'R3-14 (8) TERM during capture: parent EXIT action did not pollute the capture' test "$(grep -c 'CAPTURE-MARKER' "$T/cap-out.txt" 2>/dev/null || true)" == 0
# The orphan probe from this test (if any) must not linger.
_probe_pid="$(cat "$T/probe.pid" 2>/dev/null || true)"
if [[ -n "$_probe_pid" ]] && kill -0 "$_probe_pid" 2>/dev/null; then kill "$_probe_pid" 2>/dev/null || true; fi

# (4) Radar zero-launch bare wait: an empty candidate library reaches
# the final wait with no probes launched. A caller latch job is
# sleeping; old code expands to bare `wait` and hangs on the latch.
# New code guards the wait and dies on empty results at once.
cat > "$T/run-radar-empty.sh" <<'DRIVER_EOF'
#!/usr/bin/env bash
set -u
T="$1"
source "$T/colors.sh"
source "$T/i18n.sh"
source "$T/fn-run_builtin_sni_radar.sh"
source "$T/fn-valid_decimal_upto.sh"
source "$T/fn-die.sh"
source "$T/fn-_sni_auto_fwd_exit.sh"
source "$T/fn-_sni_auto_install_fwd_exit.sh"
_SNI_AUTO_EXIT_STACK=()
_SNI_AUTO_EXIT_STACK_N=0
msg() { printf '%s\n' "$*" >&2; }
tr_msg() { printf '%s' "$1"; }
tprintf() { printf '%s' "$1"; }
write_sni_candidate_library() { : > "$2"; return 0; }
export ABOX_DIR="$2"
run_builtin_sni_radar full test >"$T/radar-out.txt" 2>"$T/radar-err.txt"
DRIVER_EOF
chmod 755 "$T/run-radar-empty.sh"
sleep 6 & _latch=$!
_radar_start=$(date +%s)
timeout 4 bash "$T/run-radar-empty.sh" "$T" "$ABOX_DIR" 2>/dev/null
_radar_rc=$?
_radar_elapsed=$(( $(date +%s) - _radar_start ))
kill "$_latch" 2>/dev/null || true
wait "$_latch" 2>/dev/null || true
check 'R3-14 (4) radar empty library: no bare wait on caller latch (fast return)' test "$_radar_elapsed" -lt 4
check 'R3-14 (4) radar empty library: timed out (rc 124) means bare wait' test "$_radar_rc" != 124

# (3) Launch/registration atomicity (radar): same DEBUG-trap window
# as the selector, against the radar's launch site (set -T +
# BASHPID==$$ guard; child PID via $T/child.pid).
write_sni_candidate_library() { printf 'd1.example.org\n' > "$2"; return 0; }
rm -f "$T/probe.pid" "$T/child.pid"
FX_PROBE_SLEEP=3 FX_PROBE_KILL_PARENT=1 FX_PROBE_WRITE_PPID=1
export FX_PROBE_SLEEP FX_PROBE_KILL_PARENT FX_PROBE_WRITE_PPID
(
    set -T
    printf '%s' "$BASHPID" > "$T/child.pid"
    _child_pid="$BASHPID"
    trap '[[ "$BASHPID" == "$_child_pid" ]] && case "$BASH_COMMAND" in _sni_radar_*pids*) sleep 0.3;; esac' DEBUG
    export ABOX_DIR="$T/abox"
    run_builtin_sni_radar full "test" >"$T/radar-out.txt" 2>"$T/radar-err.txt"
    printf 'RADAR-RC=%s\n' "$?" >> "$T/radar-rc.txt"
) 2>/dev/null
unset FX_PROBE_SLEEP FX_PROBE_KILL_PARENT FX_PROBE_WRITE_PPID
_probe_pid="$(cat "$T/probe.pid" 2>/dev/null || true)"
if [[ -n "$_probe_pid" ]] && kill -0 "$_probe_pid" 2>/dev/null; then
    kill "$_probe_pid" 2>/dev/null || true
    printf 'FAIL: R3-14 (3) radar TERM window left an orphan probe (pid %s)\n' "$_probe_pid" >&2
    failures=$((failures + 1))
else
    printf 'PASS: R3-14 (3) radar TERM window left no orphan probe\n'
fi

if (( failures == 0 )); then printf 'ALL B3-UNALLOC1 CHECKS PASS\n'; exit 0; fi
printf '%s check(s) FAILED\n' "$failures" >&2
exit 1
