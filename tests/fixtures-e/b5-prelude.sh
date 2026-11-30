#!/usr/bin/env bash
# Shared prelude for B5 (P2-4/5/9/11/12/14/15/21) fix-verification
# fixtures. Adapted from the P2-M7 deep-flow harness
# (~/workspace/finalcheck/p2-m7-20261130/fixtures/p2m7-prelude.sh),
# with the assertions flipped: these fixtures assert the FIXED
# behavior (they FAIL on unfixed code, PASS on fixed code).
# Extracts the REAL wallos closure from the built install.sh at
# runtime (never a hand copy) and sources it. Sourced by each
# fx-b5-p2-*.sh; not run directly.
# Docker/iptables/curl are stubbed (stateful, mode-driven); everything
# else under test is the real extracted code.
FX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="${INSTALL_SH:-$FX_DIR/../../install.sh}"
export INSTALL_SH
TMP="$(mktemp -d /tmp/b5-p2.XXXXXXXXXX)"
chmod 755 "$TMP"
trap 'rm -rf -- "$TMP"' EXIT
failures=0
bad() { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }
good() { printf 'PASS: %s\n' "$*"; }

RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[0;33m'; NC=$'\033[0m'
BOLD=$'\033[1m'; CYAN=$'\033[0;36m'; GRAY=$'\033[0;90m'; BLUE=$'\033[0;34m'; LBLW=$'\033[1;37m'

OLD_ID="$(printf 'b%.0s' {1..64})"
NEW_ID="$(printf 'c%.0s' {1..64})"
IMG_ID="sha256:$(printf 'a%.0s' {1..64})"
export OLD_ID NEW_ID IMG_ID

ABOX_DIR="$TMP/abox"; ABOX_ENV="$TMP/abox/.env"
ABOX_FW_STATE="$TMP/abox/.firewall-native.rules"
WALLOS_DIR="$TMP/wallos"; WALLOS_CADDY_LOG="$TMP/caddy.log"
ABOX_CF_PROTOCOL_FILE="$TMP/cf-protocol"; WALLOS_CF_TOKEN_FILE="$TMP/.wallos-cf-token"
WALLOS_DOCKER_HARDENING=(--cap-drop NET_RAW --security-opt no-new-privileges)
ABOX_LANG='zh'; INIT_SYS=systemd
WALLOS_IMAGE_RESULT=''; WALLOS_CREATED_CONTAINER_ID=''
IPT=iptables; IPT6=ip6tables
mkdir -p "$ABOX_DIR" "$WALLOS_DIR" "$TMP/dstate"
export ABOX_DIR ABOX_ENV ABOX_FW_STATE WALLOS_DIR WALLOS_CADDY_LOG ABOX_CF_PROTOCOL_FILE WALLOS_CF_TOKEN_FILE ABOX_LANG INIT_SYS IPT IPT6 TMP
printf '0\n' > "$TMP/dstate/present"; printf '0\n' > "$TMP/dstate/running"
: > "$TMP/docker.log"

python3 "$FX_DIR/extract-wallos-closure.py" "$INSTALL_SH" "$TMP/closure.sh" $(cat "$FX_DIR/wallos-roots-b5.txt" | tr '\n' ' ') > "$TMP/closure-extract.log" 2>&1 || { printf 'closure extraction failed\n' >&2; cat "$TMP/closure-extract.log" >&2; exit 1; }
source "$TMP/closure.sh"

# --- command stubs (deterministic, no network, no real daemons) ---
clear() { :; }
sleep() { :; }

mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'EOF_DOCKER'
#!/usr/bin/env bash
# Stateful docker stub. State files: $TMP/dstate/{present,running}.
# Modes via env: HOSTIP_MODE=ok|fail|empty|emptyip, START_MODE=ok|fail,
# STOP_MODE=ok|fail. Every call is logged to $TMP/docker.log.
S="$TMP/dstate"; LOG="$TMP/docker.log"
present=$(cat "$S/present" 2>/dev/null || echo 0)
running=$(cat "$S/running" 2>/dev/null || echo 0)
log() { printf '%s\n' "$*" >> "$LOG"; }
case "$1" in
  info) exit 0 ;;
  container)
    if [[ "$2" == inspect ]]; then
      # INSPECT_ERR=daemon (P2-4 arbitration): the daemon itself is
      # unreachable -- NOT "no such container". _wallos_container_gone
      # must refuse to classify this as gone.
      if [[ "${INSPECT_ERR:-}" == daemon ]]; then printf 'Error: Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n' >&2; log "container inspect $3 -> FAIL (daemon unreachable)"; exit 1; fi
      if [[ "$present" == 1 ]]; then log "container inspect $3 -> ok"; exit 0;
      else printf 'Error: No such container: wallos\n' >&2; log "container inspect $3 -> no such container"; exit 1; fi
    fi
    exit 0 ;;
  inspect)
    fmt="$3"; target="${4:-wallos}"
    case "$fmt" in
      *'json .HostConfig.PortBindings'*)
        # B5 (P2-9): the fixed code reads the whole PortBindings
        # object and parses it with jq. Modes mirror HOSTIP_MODE:
        # ok = public 0.0.0.0 binding, empty = no binding at all,
        # emptyip = binding with empty HostIp (all interfaces),
        # fail = daemon timeout.
        case "${HOSTIP_MODE:-ok}" in
          ok) printf '{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}\n'; exit 0 ;;
          empty) printf '{}\n'; exit 0 ;;
          emptyip) printf '{"80/tcp":[{"HostIp":"","HostPort":"8080"}]}\n'; exit 0 ;;
          # emptyout (P2-9 arbitration): inspect succeeds but prints
          # nothing. jq on empty input exits 0 with no output, so
          # without a non-empty guard this would be misread as an
          # empty HostIp (all interfaces) instead of a failed query.
          emptyout) exit 0 ;;
          fail) printf 'Error: daemon timeout\n' >&2; log "inspect PortBindings -> FAIL (daemon timeout)"; exit 1 ;;
        esac ;;
      *'{{.Id}}'*)
        if [[ "$present" == 1 || "$target" == "$NEW_ID" ]]; then printf '%s\n' "$OLD_ID"; exit 0; else exit 1; fi ;;
      *'State.Running'*)
        if [[ "$running" == 1 ]]; then printf 'true\n'; else printf 'false\n'; fi; exit 0 ;;
      *'State.Restarting'*) printf 'false\n'; exit 0 ;;
      *'State.Health'*) printf 'healthy\n'; exit 0 ;;
      *'RestartCount'*) printf '0\n'; exit 0 ;;
      *'Config.Image'*) printf 'bellamy/wallos:2.0.0\n'; exit 0 ;;
      *'{{.Image}}'*) printf '%s\n' "$IMG_ID"; exit 0 ;;
      *'com.alariclin.abox.managed'*)
        if [[ "$present" == 1 || "$target" == "$NEW_ID" || "$target" == "$OLD_ID" ]]; then printf 'true\n'; exit 0; else exit 1; fi ;;
      *'HostIp'*)
        case "${HOSTIP_MODE:-ok}" in
          ok) printf '0.0.0.0\n'; exit 0 ;;
          empty) printf '\n'; exit 0 ;;
          fail) printf 'Error: daemon timeout\n' >&2; log "inspect HostIp -> FAIL (daemon timeout)"; exit 1 ;;
        esac ;;
      *) if [[ "$present" == 1 ]]; then printf '{}\n'; exit 0; else exit 1; fi ;;
    esac ;;
  stop)
    log "stop $2"; if [[ "${STOP_MODE:-ok}" == fail ]]; then exit 1; fi
    printf '0\n' > "$S/running"; exit 0 ;;
  start)
    log "start $2"; if [[ "${START_MODE:-ok}" == fail ]]; then exit 1; fi
    printf '1\n' > "$S/running"; exit 0 ;;
  rm)
    log "rm $*"; printf '0\n' > "$S/present"; printf '0\n' > "$S/running"; exit 0 ;;
  run)
    log "run $*"
    cidfile=''; prev=''
    for a in "$@"; do if [[ "$prev" == --cidfile ]]; then cidfile="$a"; fi; prev="$a"; done
    [[ -n "$cidfile" ]] && printf '%s' "$NEW_ID" > "$cidfile"
    printf '1\n' > "$S/present"; printf '1\n' > "$S/running"; exit 0 ;;
  ps)
    if [[ "$present" == 1 ]]; then printf 'wallos\n'; fi; exit 0 ;;
  port)
    if [[ "$present" == 1 ]]; then printf '8080/tcp -> 0.0.0.0:8080\n'; fi; exit 0 ;;
  image)
    printf '{}\n'; exit 0 ;;
  exec) printf 'PHP 8.3.36RC1 (cli) (built: Nov 1 2026)\n'; exit 0 ;;
  *) log "docker $* (unhandled)"; exit 0 ;;
esac
EOF_DOCKER
cat > "$TMP/bin/iptables" <<'EOF_IPT'
#!/usr/bin/env bash
printf 'iptables %s\n' "$*" >> "$TMP/iptables.log"
exit 1
EOF_IPT
cat > "$TMP/bin/ip6tables" <<'EOF_IPT6'
#!/usr/bin/env bash
printf 'ip6tables %s\n' "$*" >> "$TMP/iptables.log"
exit 1
EOF_IPT6
cat > "$TMP/bin/curl" <<'EOF_CURL'
#!/usr/bin/env bash
exit 1
EOF_CURL
cat > "$TMP/bin/ufw" <<'EOF_UFW'
#!/usr/bin/env bash
printf 'ufw %s\n' "$*" >> "$TMP/ufw.log"
exit 1
EOF_UFW
chmod +x "$TMP/bin/"*
export PATH="$TMP/bin:$PATH"
export TMP DOCKER_MODE

write_state() { # $1=full state content
    printf '%s\n' "$1" > "$WALLOS_DIR/.abox-state"
}
mk_db() { # $1=db path; creates user+subscriptions tables (idempotent)
    python3 - "$1" <<'PY_DB'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute('CREATE TABLE IF NOT EXISTS user(id INTEGER PRIMARY KEY)')
c.execute('CREATE TABLE IF NOT EXISTS subscriptions(id INTEGER PRIMARY KEY)')
c.commit(); c.close()
PY_DB
}
docker_present() { printf '1\n' > "$TMP/dstate/present"; printf '1\n' > "$TMP/dstate/running"; }
docker_gone() { printf '0\n' > "$TMP/dstate/present"; printf '0\n' > "$TMP/dstate/running"; }
