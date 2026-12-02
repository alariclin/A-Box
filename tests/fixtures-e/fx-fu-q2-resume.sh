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
setup_db plain; docker_stopped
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
setup_db row; row_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
setup_db plain; docker_stopped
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
write_journal 'phase=active' "$row_h" "$live_h" "$WALLOS_DIR/backups/bk1" ''
cp -- "$WALLOS_DIR/db/wallos.db" "$WALLOS_DIR/backups/bk1/wallos.db"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q22)
# NOTE: capture the WAL state BEFORE counting rows: opening the db
# with sqlite3 checkpoints the WAL into the main file and removes
# the -wal on close, so a row count taken first would delete the
# very evidence this check is about.
wal_kept=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo yes || echo no)
nrows=$(row_count)
if [[ "$rc" == 1 && "$wal_kept" == yes && "$nrows" == 1 && -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-2: live==new only, WAL holds committed row 42, no sidecar records -> refuse (rc=1, WAL kept, row 42 still visible, journal kept)"
else
    bad "FU-Q2-2: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo DELETED) visible-rows=$nrows journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo dropped)"
fi

# ---- Q2-2 POS: live==new + swap=done + matching sidecar records -> cleanup ok ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
setup_db row; row_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
recs=$(sidecar_records)
write_journal 'phase=active' "$row_h" "$live_h" "$WALLOS_DIR/backups/bk1" "$recs"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q22pos)
if [[ "$rc" == 0 && ! -e "$WALLOS_DIR/db/wallos.db-wal" && ! -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-2-POS: live==new + swap=done + matching sidecar records -> stale sidecars deleted (rc=0, journal dropped)"
else
    bad "FU-Q2-2-POS: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo deleted) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo dropped) log=$(cat "$TMP/resume-q22pos.log")"
fi

# ---- Q2-2 MISMATCH: live==new + swap=done + a WRONG sidecar record -> refuse ----
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
setup_db row; row_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
setup_db plain; docker_stopped
live_h=$(sha256sum "$WALLOS_DIR/db/wallos.db" | awk '{print $1}')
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
if [[ "$rc" == 1 && -e "$WALLOS_DIR/db/wallos.db-wal" && -e "$WALLOS_DIR/.db-repair-journal" ]]; then
    good "FU-Q2-3: conflicting phases (failed then active), live==new -> refuse (rc=1, WAL kept, journal kept)"
else
    bad "FU-Q2-3: rc=$rc wal=$([ -e "$WALLOS_DIR/db/wallos.db-wal" ] && echo kept || echo DELETED) journal=$([ -e "$WALLOS_DIR/.db-repair-journal" ] && echo kept || echo DROPPED)"
fi
# companion: same conflicting phases, no hash match -> refusal message reports the single parsed phase (active)
setup_db plain; docker_stopped
rm -rf -- "$WALLOS_DIR/backups"
{ printf 'phase=failed\n'; printf 'phase=active\n'; printf 'db=%s\n' "$WALLOS_DIR/db/wallos.db"
  printf 'image=bellamy/wallos:2.0.0\ncontainer=%s\n' "$OLD_ID"
  printf 'pre_repair_hash=%s\nnew_db_hash=%s\nstarted=2026-12-02T00:00:00Z\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
} > "$WALLOS_DIR/.db-repair-journal"
rc=$(call_resume "$OLD_ID" 0 1 "$WALLOS_DIR/db/wallos.db" q23b)
if [[ "$rc" == 1 ]] && grep -q 'phase: active' "$TMP/resume-q23b.log"; then
    good "FU-Q2-3-COMPANION: conflicting phases, no hash match -> refuse with one parsed phase (message says 'phase: active')"
else
    bad "FU-Q2-3-COMPANION: rc=$rc log=$(cat "$TMP/resume-q23b.log" | tr '\n' ' ')"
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
: > "$TMP/docker.log"; printf '0\n' > "$TMP/dstate/running"
_wallos_db_repair_abort "$OLD_ID" 1 '' '' >/dev/null 2>&1
if [[ "$(cat "$TMP/dstate/running")" == 1 ]] && grep -q '^start ' "$TMP/docker.log"; then
    good "FU-Q2-4-ABORT: abort after a stop restores the running state (start issued, running=1)"
else
    bad "FU-Q2-4-ABORT: running=$(cat "$TMP/dstate/running") docker=[$(cat "$TMP/docker.log" | tr '\n' ' ')]"
fi

# ---- Q2-5: manual-clear command with a space in the path is quoted ----
rm -rf -- "/tmp/arb q2" /tmp/arb
mkdir -p "/tmp/arb q2/db" "/tmp/arb q2/backups"
printf 'decoy-content\n' > /tmp/arb
WALLOS_DIR_SAVED="$WALLOS_DIR"
WALLOS_DIR="/tmp/arb q2"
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
bash -c "$rendered" 2>/dev/null; cmd_rc=$?
if [[ -e /tmp/arb ]] && [[ ! -e "/tmp/arb q2/.db-repair-journal" ]]; then
    good "FU-Q2-5: rendered command [$rendered] deletes the real journal and leaves the unrelated /tmp/arb decoy alone (cmd-rc=$cmd_rc)"
else
    bad "FU-Q2-5: rendered=[$rendered] decoy=$([ -e /tmp/arb ] && echo STILL-THERE || echo DELETED) journal=$([ -e "/tmp/arb q2/.db-repair-journal" ] && echo KEPT || echo DELETED) cmd-rc=$cmd_rc"
fi
rm -rf -- "/tmp/arb q2" /tmp/arb
WALLOS_DIR="$WALLOS_DIR_SAVED"

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
