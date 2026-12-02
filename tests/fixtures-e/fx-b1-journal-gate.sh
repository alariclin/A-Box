#!/usr/bin/env bash
# B-1 gate probe: recovery must accept the historical 7/8/9/10-line
# journal key sets AND the new 11-line set (a16-N2 writer always
# emits 11 lines), and must refuse any journal whose KEY SET is not
# exactly one of those -- a line-count-only gate silently accepts an
# 11-line journal with old_bind6 swapped for a junk line, dropping
# the preserved v6 bind without a word.
# Method: hand-built phase=stopping journals (container present but
# stopped, so the stopping branch restarts it) + the real
# wallos_recover_interrupted_upgrade from the built install.sh.
# Expectations:
#   ok         -> rc=0, journal dropped, container restarted
#   refuse-pin -> rc=1, journal kept, NOT started, gate PASSED
#                 (no 'incomplete' message: the pin check refused)
#   incomplete -> rc=1, journal kept, NOT started, WITH the
#                 'journal incomplete' message (gate refused)
#   refuse-val -> rc=1, journal kept, NOT started, gate PASSED
#                 (value validation refused, no 'incomplete' msg)
# FAILS on unfixed code (11-line journals rejected by the 7-10 gate).
set -u
source "$(dirname "$0")/b5-prelude.sh"

journal="$WALLOS_DIR/.upgrade-transaction"
BACKUP_PATH="$WALLOS_DIR/backups/wallos-2.0.0.tar.gz"

setup_case() {
    rm -f -- "$journal"
    docker_present
    printf '0\n' > "$TMP/dstate/running"
    : > "$TMP/docker.log"
    mkdir -p "$WALLOS_DIR/backups"
    : > "$BACKUP_PATH"
}

run_recovery() { # $1 = case id; expects $journal already written
    local cid="$1"
    wallos_recover_interrupted_upgrade </dev/null >"$TMP/b1-$cid.log" 2>&1
    printf '%s' "$?"
}

check_ok() { # $1 = case id, $2 = rc
    if [[ "$2" == 0 ]] && grep -q '^start ' "$TMP/docker.log" \
       && [[ ! -e "$journal" ]] && [[ "$(cat "$TMP/dstate/running")" == 1 ]]; then
        good "B-1($1): rc=0, container restarted, journal dropped"
    else
        bad "B-1($1): expected ok, got rc=$2 docker_log=[$(tr '\n' ' ' < "$TMP/docker.log")] journal_exists=$([ -e "$journal" ] && echo yes || echo no) running=$(cat "$TMP/dstate/running") log=$(cat "$TMP/b1-$1.log")"
    fi
}

check_refuse() { # $1 = case id, $2 = rc, $3 = want-incomplete (yes/no)
    local want="$3" has_incomplete=no
    grep -q '日志不完整' "$TMP/b1-$1.log" && has_incomplete=yes
    if [[ "$2" == 1 ]] && ! grep -q '^start ' "$TMP/docker.log" \
       && [[ -f "$journal" ]] && [[ "$(cat "$TMP/dstate/running")" == 0 ]] \
       && [[ "$has_incomplete" == "$want" ]]; then
        good "B-1($1): rc=1, journal kept, container NOT started, incomplete-msg=$has_incomplete (want $want)"
    else
        bad "B-1($1): expected refuse(incomplete=$want), got rc=$2 docker_log=[$(tr '\n' ' ' < "$TMP/docker.log")] journal_exists=$([ -e "$journal" ] && echo yes || echo no) running=$(cat "$TMP/dstate/running") incomplete-msg=$has_incomplete log=$(cat "$TMP/b1-$1.log")"
    fi
}

# FU-Q1-4: a refusal must ALSO name its reason, so a pre-gate early
# exit (e.g. a permission refusal) cannot satisfy the same check as
# a genuine pin/value refusal. $1 = case id, $2 = fixed string that
# must appear in the recovery log.
check_refuse_reason() { # $1 = case id, $2 = reason substring
    if grep -Fq -- "$2" "$TMP/b1-$1.log"; then
        good "B-1($1): refusal names its reason ([$2])"
    else
        bad "B-1($1): refusal does NOT name its reason (want [$2] in log=[$(cat "$TMP/b1-$1.log")])"
    fi
}

# FU-Q1-3: the sort must not run for an illegal line count. A logging
# sort wrapper records every invocation; the count gate refuses
# before any key sorting, so the log must stay empty on G14.
sort() {
    printf 'SORT-CALLED\n' >> "$TMP/sort-calls.log"
    command sort "$@"
}

# --- G1: 11-line full new set (old_bind6=::) -> ok ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6=::'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
check_ok G1 "$(run_recovery G1)"

# --- G2: 11-line, old_bind6 empty (the writer's real no-v6 shape) -> ok ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6='
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
check_ok G2 "$(run_recovery G2)"

# --- G3: 10-line old set (no old_bind6) -> ok ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
check_ok G3 "$(run_recovery G3)"

# --- G4: 9-line old set (no new_container_id) -> ok ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
  } > "$journal" )
check_ok G4 "$(run_recovery G4)"

# --- G5: 8-line old set (no old_container_id) -> refuse-pin (gate passes) ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
  } > "$journal" )
check_refuse G5 "$(run_recovery G5)" no
# FU2-Q6-1: name the ACTUAL product refusal message, not just the
# field name -- 'old_container_id' also appears in unrelated
# diagnostic lines, so the old check could pass on the wrong line.
check_refuse_reason G5 'journal has no pinned old_container_id'

# --- G6: 7-line old set (no old_image_id, no old_container_id) -> refuse-pin ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
  } > "$journal" )
check_refuse G6 "$(run_recovery G6)" no
check_refuse_reason G6 'journal has no pinned old_container_id'

# --- G7: 6-line (was_running dropped) -> incomplete ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo "backup=$BACKUP_PATH"
  } > "$journal" )
check_refuse G7 "$(run_recovery G7)" yes

# --- G8: 12-line (11 + junk line) -> incomplete ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6=::'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
    echo 'bogus=x'
  } > "$journal" )
check_refuse G8 "$(run_recovery G8)" yes

# --- G9 (discriminator): 11 lines, old_bind6 swapped for a junk key -> incomplete ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'bogus=x'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
check_refuse G9 "$(run_recovery G9)" yes

# --- G10 (discriminator): 11 lines, old_image_id swapped for a duplicate old_bind6 -> incomplete ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6=::'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo 'old_bind6=::'
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
check_refuse G10 "$(run_recovery G10)" yes

# --- G11 (discriminator): 11 lines, backup swapped for a junk key -> incomplete ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6=::'
    echo 'bogus=x'
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
check_refuse G11 "$(run_recovery G11)" yes

# --- G12: 11 lines, old_bind6 present but an invalid IP -> refuse-val (gate passes) ---
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6=999.999.999.999'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
check_refuse G12 "$(run_recovery G12)" no
# FU2-Q6-1: same fix as G5/G6 -- the actual product message.
check_refuse_reason G12 'journal old_bind6 value is not a valid IP address'

# --- G13 (FU-Q1-1): 11 lines, old_bind6 present but BARE (no '=') -> incomplete ---
# A bare key used to pass the key-set gate (awk -F= takes the whole
# line as $1) and was only refused later, silently, at value
# validation. The gate must judge it incomplete. G2 (legal empty
# old_bind6=) is the control: same key, empty value, must pass.
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
check_refuse G13 "$(run_recovery G13)" yes

# --- G14 (FU-Q1-3): illegal line count refuses BEFORE any key sorting ---
# 12 lines (11 + junk) is an illegal count: the count gate must
# refuse it as incomplete without running sort at all. The logging
# sort wrapper above proves it: the call log must stay empty.
# FU2-Q6-2: the old check (`[[ ! -s log ]]`) was also true when the
# probe log did not exist at all, so a probe that never ran passed
# the same check. First prove the probe CAN record, with a legal
# 11-line journal that takes the key-sorting path (G1 shape); then
# clear the log and run G14, requiring the log to EXIST and be empty.
# (The product calls plain `sort`, not `command sort`, and no
# sub-process re-execs it from PATH -- src/12-wallos.sh:2323 -- so no
# PATH-wrapper coverage is needed here.)
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6=::'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
  } > "$journal" )
: > "$TMP/sort-calls.log"
check_ok G14-PROBE "$(run_recovery G14-PROBE)"
if [[ -s "$TMP/sort-calls.log" ]]; then
    good "B-1(G14-PROBE): legal line count takes the key-sorting path (probe records sort calls)"
else
    bad "B-1(G14-PROBE): sort probe recorded NOTHING on a legal journal -- the probe itself is blind (sort-calls log missing/empty)"
fi
setup_case
( umask 077
  { echo 'phase=stopping'
    echo 'old_image=bellamy/wallos:2.0.0'
    echo 'old_port=8080'
    echo 'old_tz=UTC'
    echo 'old_bind=0.0.0.0'
    echo 'old_bind6=::'
    echo "backup=$BACKUP_PATH"
    echo 'was_running=1'
    echo "old_image_id=$IMG_ID"
    echo "old_container_id=$OLD_ID"
    echo 'new_container_id='
    echo 'bogus=x'
  } > "$journal" )
: > "$TMP/sort-calls.log"
check_refuse G14 "$(run_recovery G14)" yes
if [[ -f "$TMP/sort-calls.log" && ! -s "$TMP/sort-calls.log" ]]; then
    good "B-1(G14): illegal line count refused without running sort (sort log exists and is empty)"
else
    bad "B-1(G14): sort RAN while refusing an illegal line count (sort-calls=[$(cat "$TMP/sort-calls.log" 2>/dev/null)])"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
