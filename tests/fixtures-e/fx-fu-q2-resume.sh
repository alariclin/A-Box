#!/usr/bin/env bash
# FU-Q2 regression (audit-followup-20261202): B-5 resume must refuse
# ambiguous sidecar deletion. Asserts the FIXED behaviour, so this
# fixture FAILS on the cdd0828 baseline and PASSES once the fixes land.
# Method: real _wallos_db_repair_resume_interrupted from the built
# install.sh via b5-prelude.sh (same extraction as fx-b5-p2-15.sh).
#   Q2-1  double hit (pre==new==live) with no swap record -> refuse
#         (rc 1, WAL kept, journal kept), both branches; with a
#         swap=done record + matching sidecar records -> cleanup ok.
#   Q2-2  live==new only, WAL holding a committed row -> refuse and
#         the row survives; with matching sidecar records -> cleanup ok;
#         with a mismatching record -> refuse.
#   Q2-3  phase=failed followed by phase=active -> refuse (one parsed
#         phase shared by gate and message: message says active).
#   Q2-4  both hashes empty, backup gone, container running -> refuse
#         WITHOUT stopping it first; abort restarts a stopped container.
#   Q2-5  the manual-clear command in the refusal message is quoted
#         (printf %q): running it verbatim deletes the real journal
#         and leaves an unrelated same-prefix file alone.
set -u
source "$(dirname "$0")/b5-prelude.sh"

call_resume() { # runs resume with caller locals set; prints rc
    local _cid="$1" _was_running="$2" _had_container="$3" _db="$4"
    _wallos_db_repair_resume_interrupted </dev/null >"$TMP/resume-$5.log" 2>&1
    printf '%s' "$?"
}
setup_db() { # $1=live-db-mode: plain | row ; rebuilds live db + sidecars + backup
    rm -rf -- "$WALLOS_DIR/db" "$WALLOS_DIR/backups" "$WALLOS_DIR/.db-repair-journal"
    mkdir -p "$WALLOS_DIR/db" "$WALLOS_DIR/backups"
    mk_db "$WALLOS_DIR/db/wallos.db"
    if [[ "$1" == row ]]; then
        python3 - "$WALLOS_DIR/db/wallos.db" <<'PYEOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1]); c.execute('INSERT INTO user(id) VALUES (1)'); c.commit(); c.close()
PYEOF
    fi
    printf 'wal-content\n' > "$WALLOS_DIR/db/wallos.db-wal"
    printf 'shm-content\n' > "$WALLOS_DIR/db/wallos.db-shm"
    printf 'journal-content\n' > "$WALLOS_DIR/db/wallos.db-journal"
    mkdir -p "$WALLOS_DIR/backups/bk1"
    cp -- "$WALLOS_DIR/db/wallos.db" "$WALLOS_DIR/backups/bk1/wallos.db"
    cp -- "$WALLOS_DIR/db/wallos.db-wal" "$WALLOS_DIR/backups/bk1/wallos.db-wal"
    cp -- "$WALLOS_DIR/db/wallos.db-shm" "$WALLOS_DIR/backups/bk1/wallos.db-shm"
    cp -- "$WALLOS_DIR/db/wallos.db-journal" "$WALLOS_DIR/backups/bk1/wallos.db-journal"
}
write_journal() { # $1=phase-line(s) $2=pre $3=new $4=backup-dir-or-empty $5=extra-lines-or-empty
    { printf '%s\n' "$1"
      printf 'db=%s\n' "$WALLOS_DIR/db/wallos.db"
      [[ -n "$4" ]] && printf 'backup=%s\n' "$4"
      printf 'image=bellamy/wallos:2.0.0\ncontainer=%s\n' "$OLD_ID"
      printf 'pre_repair_hash=%s\n' "$2"
      printf 'new_db_hash=%s\n' "$3"
      printf 'started=2026-12-02T00:00:00Z\n'
      [[ -n "${5:-}" ]] && printf '%s\n' "$5"
    } > "$WALLOS_DIR/.db-repair-journal"
}
sidecar_records() { # prints swap=done + one sidecar= line per present sidecar
    printf '%s\n' 'swap=done'
    local _s _h _z
    for _s in wallos.db-wal wallos.db-shm wallos.db-journal; do
        [[ -f "$WALLOS_DIR/db/$_s" ]] || continue
        _h=$(sha256sum "$WALLOS_DIR/db/$_s" | awk '{print $1}')
        _z=$(stat -c %s -- "$WALLOS_DIR/db/$_s")
        printf 'sidecar=%s:%s:%s\n' "$_s" "$_h" "$_z"
    done
}
docker_stopped() { docker_present; printf '0\n' > "$TMP/dstate/running"; : > "$TMP/docker.log"; }
docker_running() { docker_present; printf '1\n' > "$TMP/dstate/running"; : > "$TMP/docker.log"; }
row_count() {
    python3 - "$WALLOS_DIR/db/wallos.db" <<'PYEOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
try:
    print(c.execute('select count(*) from user').fetchone()[0])
except Exception:
    print('ERR')
PYEOF
}
hash_with_row() { # $1=row id; sha256 of a TEMP copy of the live main
    # file with that row inserted into the MAIN file (the live set is
    # never touched -- the old `setup_db row` round-trip rebuilt the
    # whole live set just to learn one hash).
    local _tmpdb="$TMP/hash-with-row-$1.db"
    cp -- "$WALLOS_DIR/db/wallos.db" "$_tmpdb"
    python3 - "$_tmpdb" "$1" <<'PYEOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute('INSERT INTO user(id) VALUES (?)', (int(sys.argv[2]),))
c.commit(); c.close()
PYEOF
    sha256sum "$_tmpdb" | awk '{print $1}'
}
count_id42() { # $1=db path; prints the count of rows with id=42
    python3 - "$1" <<'PYEOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
try:
    print(c.execute('select count(*) from user where id=42').fetchone()[0])
except Exception:
    print('ERR')
PYEOF
}

# ---- Q2-1 MAIN: double hit, backup present, NO swap record -> refuse ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
write_journal 'phase=active' "$live_h" "$live_h" "$WALLOS_DIR/backups/bk1" ''
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q21main)
if [[ "$rc" == 1 && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-1-MAIN: double hit, no swap record -> refuse (rc=1, WAL kept, journal kept)"
else
    bad "FU-Q2-1-MAIN: double hit, no swap record: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo DELETED) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo DROPPED)"
fi

# ---- Q2-1 TERM: double hit, backup GONE, phase=failed, NO swap record -> refuse ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
rm -rf -- "$WALLOS_DIR/backups"
write_journal 'phase=failed' "$live_h" "$live_h" '' ''
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q21term)
if [[ "$rc" == 1 && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-1-TERM: double hit, backup gone, phase=failed, no swap record -> refuse (rc=1, WAL kept, journal kept)"
else
    bad "FU-Q2-1-TERM: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo DELETED) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo DROPPED)"
fi

# ---- Q2-1 POS: double hit + swap=done + matching sidecar records -> cleanup ok ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
recs=$(sidecar_records)
write_journal 'phase=active' "$live_h" "$live_h" "$WALLOS_DIR/backups/bk1" "$recs"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q21pos)
if [[ "$rc" == 0 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && ! -e "$WALLOS_DIR/db/wallos.db-shm" && ! -e "$WALLOS_DIR/db/wallos.db-journal" && ! -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-1-POS: double hit + swap=done + matching sidecar records -> cleanup succeeds (rc=0, sidecars deleted, journal dropped)"
else
    bad "FU-Q2-1-POS: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo deleted) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo dropped) log=$(cat "$TMP/resume-q21pos.log")"
fi

# ---- Q2-2: live==new only, WAL holds a COMMITTED row (real SQLite WAL), no records -> refuse, row survives ----
# FU2-Q5-5: ONE setup, no fake sidecars in the WAL's way, no repeated
# setup_db round-trips. The live db gets a REAL WAL (row 42 committed
# into it, never checkpointed); the backup is the PRE-REPAIR snapshot
# (its db hashes to pre_repair_hash); the live main hashes to
# new_db_hash. The two hashes are asserted different before the call,
# so the case is live==new ONLY, not a double hit.
setup_db plain; docker_stopped
# Drop the fake sidecars setup_db planted: the WAL below must be real.
rm -f -- "$WALLOS_DIR/db/wallos.db-wal" "$WALLOS_DIR/db/wallos.db-shm" "$WALLOS_DIR/db/wallos.db-journal"
# Pre-repair snapshot: the live main file plus row 1 in the MAIN file
# (a byte-distinct old db). The backup represents the pre-repair state.
cp -- "$WALLOS_DIR/db/wallos.db" "$TMP/pre-repair.db"
python3 - "$TMP/pre-repair.db" <<'PYEOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1]); c.execute('INSERT INTO user(id) VALUES (1)'); c.commit(); c.close()
PYEOF
row_h=$(sha256sum "$TMP/pre-repair.db" | awk '{print $1}')
rm -rf -- "$WALLOS_DIR/backups/bk1"; mkdir -p "$WALLOS_DIR/backups/bk1"
cp -- "$TMP/pre-repair.db" "$WALLOS_DIR/backups/bk1/wallos.db"
# Real WAL on the live db: row 42 committed into the -wal, never checkpointed.
python3 - "$WALLOS_DIR/db/wallos.db" <<'PYEOF'
import sqlite3, sys, os
p = sys.argv[1]
c = sqlite3.connect(p)
c.execute('PRAGMA journal_mode=WAL')
c.execute('PRAGMA wal_autocheckpoint=0')
c.execute('INSERT INTO user(id) VALUES (42)')
c.commit()
sys.stdout.flush(); os._exit(0)
PYEOF
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
# Prove the setup before the call: live==new only (hashes differ),
# backup is the pre-repair state, and the -wal is real and non-empty.
# NOTE: the live db is NEVER opened by a probe here -- opening it
# would checkpoint the WAL into the main file on close and delete
# the very evidence this case is about (the INSERT above used
# os._exit(0) for the same reason). WAL mode is verified on the
# disposable copy below instead.
_bak_h=$(sha256sum "$WALLOS_DIR/backups/bk1/wallos.db" | awk '{print $1}')
if [[ "$live_h" != "$row_h" && "$_bak_h" == "$row_h" && -s "$WALLOS_DIR/db/wallos.db-wal" ]]; then
    good "FU-Q2-2-SETUP: live==new only (live != pre), backup hashes to pre_repair_hash, real -wal present"
else
    bad "FU-Q2-2-SETUP: live=$live_h pre=$row_h backup=$_bak_h wal=$([ -s "$WALLOS_DIR/db/wallos.db-wal" ] && echo present || echo MISSING)"
fi
# Independent-copy check, before the call: main alone has no 42,
# main + WAL has 42, and the copy reports journal_mode=wal.
rm -rf -- "$TMP/walcheck"; mkdir -p "$TMP/walcheck"
cp -- "$WALLOS_DIR/db/wallos.db" "$TMP/walcheck/main-only.db"
cp -- "$WALLOS_DIR/db/wallos.db" "$TMP/walcheck/with-wal.db"
cp -- "$WALLOS_DIR/db/wallos.db-wal" "$TMP/walcheck/with-wal.db-wal"
_main_only_42=$(count_id42 "$TMP/walcheck/main-only.db")
_with_wal_42=$(count_id42 "$TMP/walcheck/with-wal.db")
_wal_mode=$(python3 - "$TMP/walcheck/with-wal.db" <<'PYEOF'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
try:
    print(c.execute('PRAGMA journal_mode').fetchone()[0])
except Exception:
    print('ERR')
PYEOF
)
if [[ "$_main_only_42" == 0 && "$_with_wal_42" == 1 && "$_wal_mode" == wal ]]; then
    good "FU-Q2-2-SETUP: independent copies prove main-alone has no 42, main+WAL has 42 (journal_mode=wal)"
else
    bad "FU-Q2-2-SETUP: main-alone 42-count=$_main_only_42 with-WAL 42-count=$_with_wal_42 journal_mode=$_wal_mode (want 0 / 1 / wal)"
fi
write_journal 'phase=active' "$row_h" "$live_h" "$WALLOS_DIR/backups/bk1" ''
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q22)
# NOTE: capture the WAL state BEFORE counting rows: opening the db
# with sqlite3 checkpoints the WAL into the main file and removes
# the -wal on close, so a row count taken first would delete the
# very evidence this check is about.
wal_kept=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no)
# Query id=42 on an independent COPY (main + WAL), so the live set
# itself is never opened or checkpointed by the check.
rm -rf -- "$TMP/walcheck-after"; mkdir -p "$TMP/walcheck-after"
cp -- "$WALLOS_DIR/db/wallos.db" "$TMP/walcheck-after/db.db"
[[ -e "$WALLOS_DIR/db/wallos.db-wal" ]] && cp -- "$WALLOS_DIR/db/wallos.db-wal" "$TMP/walcheck-after/db.db-wal"
n42=$(count_id42 "$TMP/walcheck-after/db.db")
if [[ "$rc" == 1 && "$wal_kept" == yes && "$n42" == 1 && -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-2: live==new only, WAL holds committed row 42, no sidecar records -> refuse (rc=1, WAL kept, row 42 still visible, journal kept)"
else
    bad "FU-Q2-2: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo DELETED) id42-rows=$n42 journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo dropped)"
fi

# ---- Q2-2 POS: live==new + swap=done + matching sidecar records -> cleanup ok ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
row_h=$(hash_with_row 1)
recs=$(sidecar_records)
write_journal 'phase=active' "$row_h" "$live_h" "$WALLOS_DIR/backups/bk1" "$recs"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q22pos)
# FU2-Q5-11: check ALL created and recorded sidecars, like Q2-1-POS
# does -- the old check only looked at the -wal and the journal.
if [[ "$rc" == 0 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && ! -e "$WALLOS_DIR/db/wallos.db-shm" && ! -e "$WALLOS_DIR/db/wallos.db-journal" && ! -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-2-POS: live==new + swap=done + matching sidecar records -> stale sidecars deleted (rc=0, all sidecars gone, journal dropped)"
else
    bad "FU-Q2-2-POS: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo deleted) shm=$([ -e "$WALLOS_DIR/db/wallos.db-shm" ] && echo kept || echo deleted) journal-sidecar=$([ -e "$WALLOS_DIR/db/wallos.db-journal" ] && echo kept || echo deleted) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo dropped) log=$(cat "$TMP/resume-q22pos.log")"
fi

# ---- Q2-2 MISMATCH: live==new + swap=done + a WRONG sidecar record -> refuse ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
row_h=$(hash_with_row 1)
recs=$(sidecar_records)
recs_bad=$(printf '%s\n' "$recs" | sed 's/^sidecar=wallos.db-wal:\([0-9a-f]*\):/sidecar=wallos.db-wal:0000000000000000000000000000000000000000000000000000000000000000:/')
write_journal 'phase=active' "$row_h" "$live_h" "$WALLOS_DIR/backups/bk1" "$recs_bad"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q22mm)
if [[ "$rc" == 1 && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-2-MISMATCH: live==new + swap=done + mismatching WAL record -> refuse (rc=1, WAL kept, journal kept)"
else
    bad "FU-Q2-2-MISMATCH: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo DELETED) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo DROPPED)"
fi

# ---- Q2-3: phase=failed followed by phase=active, live==new -> refuse ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
rm -rf -- "$WALLOS_DIR/backups"
{ printf 'phase=failed\n'; printf 'phase=active\n'; printf 'db=%s\n' "$WALLOS_DIR/db/wallos.db"
  printf 'image=bellamy/wallos:2.0.0\ncontainer=%s\n' "$OLD_ID"
  printf 'pre_repair_hash=%s\nnew_db_hash=%s\nstarted=2026-12-02T00:00:00Z\n' "$live_h" "$live_h"
} > "$WALLOS_DIR/.db-repair-journal"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q23)
# FU2-Q5-4: the refusal must be PROVED to come from the phase
# conflict, not from the double-hit gate (which also refuses this
# journal): the log must name the conflict. The control below is the
# same journal with only the `phase=active` line removed -- it must
# still refuse (double hit, no swap record) but WITHOUT the conflict
# phrase, so the two refusals are distinguishable.
if [[ "$rc" == 1 && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/.db-repair-journal" ]] && grep -q 'conflicting phase records' "$TMP/resume-q23.log"; then
    good "FU-Q2-3: conflicting phases (failed then active), live==new -> refuse (rc=1, WAL kept, journal kept) with the conflict named in the log"
else
    bad "FU-Q2-3: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo DELETED) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo DROPPED) conflict-named=$(grep -q 'conflicting phase records' "$TMP/resume-q23.log" && echo yes || echo no)"
fi
# ---- Q2-3 CONTROL: same journal, only `phase=failed` (no conflict) ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
rm -rf -- "$WALLOS_DIR/backups"
{ printf 'phase=failed\n'; printf 'db=%s\n' "$WALLOS_DIR/db/wallos.db"
  printf 'image=bellamy/wallos:2.0.0\ncontainer=%s\n' "$OLD_ID"
  printf 'pre_repair_hash=%s\nnew_db_hash=%s\nstarted=2026-12-02T00:00:00Z\n' "$live_h" "$live_h"
} > "$WALLOS_DIR/.db-repair-journal"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q23ctrl)
if [[ "$rc" == 1 && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/.db-repair-journal" ]] && ! grep -q 'conflicting phase records' "$TMP/resume-q23ctrl.log" && grep -q 'no swap record' "$TMP/resume-q23ctrl.log"; then
    good "FU-Q2-3-CTRL: no conflict (only phase=failed) -> still refuses (rc=1, WAL kept, journal kept) but via the double-hit gate ('no swap record'), not the conflict"
else
    bad "FU-Q2-3-CTRL: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo DELETED) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo DROPPED) conflict-named=$(grep -q 'conflicting phase records' "$TMP/resume-q23ctrl.log" && echo yes || echo no) log=$(cat "$TMP/resume-q23ctrl.log" | tr '\n' ' ')"
fi
# companion: same conflicting phases, no hash match -> refusal message reports the single parsed phase (active)
setup_db plain; docker_stopped
rm -rf -- "$WALLOS_DIR/backups"
{ printf 'phase=failed\n'; printf 'phase=active\n'; printf 'db=%s\n' "$WALLOS_DIR/db/wallos.db"
  printf 'image=bellamy/wallos:2.0.0\ncontainer=%s\n' "$OLD_ID"
  printf 'pre_repair_hash=%s\nnew_db_hash=%s\nstarted=2026-12-02T00:00:00Z\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
} > "$WALLOS_DIR/.db-repair-journal"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q23b)
# FU2-Q5-4: the companion must name the conflict, not just print
# 'phase: active' -- the backup-gone refusal prints the same phase
# text, so the old check could not tell the two refusals apart.
if [[ "$rc" == 1 ]] && grep -q 'conflicting phase records' "$TMP/resume-q23b.log"; then
    good "FU-Q2-3-COMPANION: conflicting phases, no hash match -> refuse with the conflict named (message says 'phase: active')"
else
    bad "FU-Q2-3-COMPANION: rc=$rc log=$(cat "$TMP/resume-q23b.log" | tr '\n' ' ')"
fi
# ---- Q2-3 COMPANION CONTROL: same journal, only `phase=active` ----
setup_db plain; docker_stopped
rm -rf -- "$WALLOS_DIR/backups"
{ printf 'phase=active\n'; printf 'db=%s\n' "$WALLOS_DIR/db/wallos.db"
  printf 'image=bellamy/wallos:2.0.0\ncontainer=%s\n' "$OLD_ID"
  printf 'pre_repair_hash=%s\nnew_db_hash=%s\nstarted=2026-12-02T00:00:00Z\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
} > "$WALLOS_DIR/.db-repair-journal"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q23bctrl)
if [[ "$rc" == 1 ]] && ! grep -q 'conflicting phase records' "$TMP/resume-q23bctrl.log" && grep -q 'phase: active' "$TMP/resume-q23bctrl.log"; then
    good "FU-Q2-3-COMPANION-CTRL: no conflict (only phase=active) -> still refuses (rc=1) via the backup-gone path ('phase: active' in log, no conflict named)"
else
    bad "FU-Q2-3-COMPANION-CTRL: rc=$rc log=$(cat "$TMP/resume-q23bctrl.log" | tr '\n' ' ')"
fi

# ---- Q2-4: both hashes empty, backup gone, phase=failed, container RUNNING -> refuse WITHOUT stopping ----
setup_db plain; docker_running
rm -rf -- "$WALLOS_DIR/backups"
write_journal 'phase=failed' '' '' ''
rc=$(call_resume "$OLD_ID" 1 1 "$WALLOS_DIR/db/wallos.db" q24)
if [[ "$rc" == 1 ]] && ! grep -q '^stop ' "$TMP/docker.log" && [[ "$(cat "$TMP/dstate/running")" == 1 ]] && [[ -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-4: both hashes empty, backup gone -> refuse BEFORE stopping (rc=1, no stop issued, container still running, journal kept)"
else
    bad "FU-Q2-4: rc=$rc docker=[$(cat "$TMP/docker.log" | tr '\n' ' ')] running=$(cat "$TMP/dstate/running") journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo dropped)"
fi
# ... and a stop-then-refuse MUST restore the running state (the shared abort path)
# FU2-Q5-10: the snippet above is kept as a HELPER unit test only --
# it proves abort restarts a stopped container, not that a resume
# failure is wired to abort. The wiring is covered by the real-caller
# case below instead.
: > "$TMP/docker.log"; printf '0\n' > "$TMP/dstate/running"
_wallos_db_repair_abort "$OLD_ID" 1 '' '' >/dev/null 2>&1
if [[ "$(cat "$TMP/dstate/running")" == 1 ]] && grep -q '^start ' "$TMP/docker.log"; then
    good "FU-Q2-4-ABORT: abort after a stop restores the running state (start issued, running=1)"
else
    bad "FU-Q2-4-ABORT: running=$(cat "$TMP/dstate/running") docker=[$(cat "$TMP/docker.log" | tr '\n' ' ')]"
fi
# ---- Q2-4-WIRING: the REAL caller wires a stop-then-refuse to abort ----
# Drive the real wallos_db_repair_poisoned with a running container
# and a journal that makes resume stop the container and then refuse
# (terminal branch: phase=failed, live==new, double hit, no swap
# record, backup gone).
# FU3-Q1b-1 (supersedes the pre-FU3 expectation below): a resume
# refusal proves nothing about the live set -- the double hit with
# no swap record cannot tell the pre-repair db from the new db --
# so the resume failure now reaches the shared abort with
# _no_restart=1: docker.log must show the stop with NO start, the
# container ends STOPPED, and the journal is kept for the next run
# (or a human) to resume from a known state. Restarting here would
# hand an unverified live set to a running container. The abort
# helper's own restart behaviour is still pinned by the
# FU-Q2-4-ABORT helper unit test above (direct abort call, default
# _no_restart=0).
setup_db plain; docker_running
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
rm -rf -- "$WALLOS_DIR/backups"
write_journal 'phase=failed' "$live_h" "$live_h" '' ''
: > "$TMP/docker.log"
( wallos_db_repair_poisoned </dev/null >"$TMP/repair-q24wiring.log" 2>&1; echo $? > "$TMP/rc-q24wiring" )
_rc_wiring=$(cat "$TMP/rc-q24wiring")
_stop_line=$(grep -n '^stop ' "$TMP/docker.log" | head -1 | cut -d: -f1)
_start_line=$(grep -n '^start ' "$TMP/docker.log" | head -1 | cut -d: -f1)
if [[ "$_rc_wiring" == 1 && -n "$_stop_line" && -z "$_start_line" ]] && [[ "$(cat "$TMP/dstate/running")" == 0 ]] && [[ -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-4-WIRING: real caller: resume fails after stopping (rc=1) and abort leaves the container STOPPED (stop #$_stop_line, no start, running=0, journal kept) -- FU3-Q1b-1: an unproven live set is never restarted"
else
    bad "FU-Q2-4-WIRING: rc=$_rc_wiring stop=#$_stop_line start=#$_start_line running=$(cat "$TMP/dstate/running") journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo dropped) docker=[$(tr '\n' ' ' < "$TMP/docker.log")] log=$(cat "$TMP/repair-q24wiring.log" | tr '\n' ' ')"
fi

# ---- Q2-5: manual-clear command with a space in the path is quoted ----
# FU2-Q5-2: the old setup ran a verbatim `rm -rf -- "/tmp/arb q2"
# /tmp/arb` at startup and teardown, deleting shared /tmp paths the
# fixture never created. Every run now uses its own isolated directory
# under /tmp and only ever removes that directory (asserted to sit
# under /tmp first).
Q2_ISO=$(mktemp -d /tmp/fu-q2-iso.XXXXXXXXXX)
[[ -n "$Q2_ISO" && "$Q2_ISO" == /tmp/fu-q2-iso.* ]] || { printf 'FAIL: isolated dir setup failed\n' >&2; exit 1; }
mkdir -p "$Q2_ISO/arb q2/db" "$Q2_ISO/arb q2/backups"
printf 'decoy-content\n' > "$Q2_ISO/arb"
WALLOS_DIR_SAVED="$WALLOS_DIR"
WALLOS_DIR="$Q2_ISO/arb q2"
mkdir -p "$WALLOS_DIR/db"
mk_db "$WALLOS_DIR/db/wallos.db"
: > "$TMP/docker.log"; printf '0\n' > "$TMP/dstate/running"; printf '1\n' > "$TMP/dstate/present"
{ printf 'phase=failed\n'; printf 'db=%s\n' "$WALLOS_DIR/db/wallos.db"
  printf 'image=bellamy/wallos:2.0.0\ncontainer=%s\n' "$OLD_ID"
  printf 'pre_repair_hash=\nnew_db_hash=\nstarted=2026-12-02T00:00:00Z\n'
} > "$WALLOS_DIR/.db-repair-journal"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q25)
msgtext=$(cat "$TMP/resume-q25.log")
# The message is colour-wrapped, so the rendered command carries a
# trailing ANSI reset that a terminal copy would not show (it is
# invisible when copied); strip ANSI escapes before running it --
# the assertion is about word-splitting (quoting), not the colour.
rendered=$(printf '%s' "$msgtext" | grep -o 'rm -f -- .*' | head -1 | sed -e 's/\x1b\[[0-9;]*m//g')
# FU2-Q5-3: the old check never proved the rendered command did the
# deleting -- the journal was already gone and the empty command
# still satisfied it. Assert the refusal first (rc==1, journal still
# there, a non-empty command extracted), then run it, require
# cmd_rc==0, and only then check the journal is gone and the decoy
# survived.
if [[ "$rc" == 1 ]] && [[ -e "$WALLOS_DIR/.db-repair-journal" ]] && [[ -n "$rendered" ]]; then
    good "FU-Q2-5-PRE: resume refuses (rc=1) with the journal still present and a non-empty rendered command extracted [$rendered]"
else
    bad "FU-Q2-5-PRE: resume must refuse (rc=1) with the journal present and a non-empty command (rc=$rc journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo present || echo GONE) rendered=[$rendered])"
fi
bash -c "$rendered" 2>/dev/null; cmd_rc=$?
if [[ "$cmd_rc" == 0 ]] && [[ -e "$Q2_ISO/arb" ]] && [[ ! -e "$Q2_ISO/arb q2/.db-repair-journal" ]]; then
    good "FU-Q2-5: rendered command [$rendered] deletes the real journal and leaves the unrelated $Q2_ISO/arb decoy alone (cmd-rc=$cmd_rc)"
else
    bad "FU-Q2-5: rendered=[$rendered] decoy=$([ -e "$Q2_ISO/arb" ] && echo STILL-THERE || echo DELETED) journal=$([ -e "$Q2_ISO/arb q2/.db-repair-journal" ] && echo KEPT || echo DELETED) cmd-rc=$cmd_rc"
fi
[[ -n "$Q2_ISO" && "$Q2_ISO" == /tmp/fu-q2-iso.* ]] && rm -rf -- "$Q2_ISO"
WALLOS_DIR="$WALLOS_DIR_SAVED"

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
