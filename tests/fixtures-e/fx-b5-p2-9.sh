#!/usr/bin/env bash
# B5 P2-9 (fix verification): a failed old-port-bind read must fail
# the upgrade (rc!=0, old container left running), never be mistaken
# for "the old container published nothing".
# Fixed behavior:
#  - HostIp query succeeds -> new container keeps the publication.
#  - HostIp query FAILS (daemon timeout) -> upgrade REFUSES (rc=1,
#    "port binding unknown"), the old container is never stopped.
#  - No binding at all (PortBindings {}) -> upgrade proceeds rc=0
#    with no -p (correct: nothing was published). This is the
#    anti-regression control: a naive "fail on empty" fix would
#    break every unpublished upgrade (real Docker 29 fails the old
#    HostIp template with "index of untyped nil" when PortBindings
#    is empty -- verified on S1).
#  - Binding with empty HostIp (Docker spells all-interfaces as "")
#    -> preserved as -p 0.0.0.0:8080:80/tcp.
# FAILS on unfixed code (fail case completes rc=0 with no -p).
# Method: drive the REAL wallos_install_or_update upgrade flow and
# compare the `docker run` args. The old container DID publish
# (docker port shows 8080/tcp -> 0.0.0.0:8080; state BIND=0.0.0.0).
set -u
source "$(dirname "$0")/b5-prelude.sh"

confirm_yes_no() { return 0; }
wallos_pull_or_restore_image() { WALLOS_IMAGE_RESULT='bellamy/wallos:2.0.0'; WALLOS_IMAGE_VERSION='2.0.0'; return 0; }
wallos_preseed_db() { return 0; }
wallos_wait_healthy() { return 0; }
wallos_bruteforce_protection() { return 0; }
wallos_php_gate_warn() { return 0; }
# Downstream of the docker-run assertion: the real allowPort refuses in
# this sandbox (firewall_backend sees the host's nftables setup and
# returns the fw2_nft refusal); stub it + save_firewall_rules so the
# upgrade can reach the journal commit. The -p assertion is unaffected.
allowPort() { return 0; }
save_firewall_rules() { return 0; }
wallos_create_backup() { mkdir -p "$WALLOS_DIR/backups"; local f="$WALLOS_DIR/backups/wallos-$1.tar.gz"; : > "$f"; printf '%s\n' "$f"; }

setup_upgrade() {
    write_state 'IMAGE=bellamy/wallos:2.0.0
VERSION=2.0.0
PORT=8080
TZ=UTC
BIND=0.0.0.0
MODE=local'
    touch "$WALLOS_DIR/.A-Box-managed"
    docker_present
    rm -f -- "$WALLOS_DIR/.upgrade-transaction" "$WALLOS_DIR/.upgrade-transaction.cid"
    mkdir -p "$WALLOS_DIR/db" "$WALLOS_DIR/logos"; mk_db "$WALLOS_DIR/db/wallos.db"
    : > "$TMP/docker.log"
}

# --- Control: HostIp query succeeds -> new container keeps the publication ---
setup_upgrade
HOSTIP_MODE=ok; export HOSTIP_MODE
old_port_line=$(docker port wallos 2>/dev/null || true)
wallos_install_or_update </dev/null >"$TMP/iu9-ok.log" 2>&1; rc_ok=$?
run_ok=$(grep '^run ' "$TMP/docker.log" || true)
if [[ "$rc_ok" == 0 ]] && [[ "$old_port_line" == '8080/tcp -> 0.0.0.0:8080' ]] \
   && grep -qF -- '-p 0.0.0.0:8080:80/tcp' <<< "$run_ok"; then
    good "P2-9(control): HostIp=0.0.0.0 -> docker run keeps '-p 0.0.0.0:8080:80/tcp' (old container did publish 8080/tcp -> 0.0.0.0:8080)"
else
    bad "P2-9(control): rc=$rc_ok old_port=[$old_port_line] run=[$run_ok]"
fi

# --- Fault: HostIp query fails (daemon timeout) -> upgrade refuses, container untouched ---
setup_upgrade
HOSTIP_MODE=fail; export HOSTIP_MODE
wallos_install_or_update </dev/null >"$TMP/iu9-fail.log" 2>&1; rc_fail=$?
if [[ "$rc_fail" == 1 ]] && grep -q 'inspect PortBindings -> FAIL' "$TMP/docker.log" \
   && ! grep -q '^stop ' "$TMP/docker.log" \
   && ! grep -q '^run ' "$TMP/docker.log" \
   && grep -q 'port binding unknown' "$TMP/iu9-fail.log" \
   && [[ "$(cat "$TMP/dstate/present")" == 1 && "$(cat "$TMP/dstate/running")" == 1 ]]; then
    good "P2-9: HostIp inspect fails (daemon timeout) -> upgrade REFUSES rc=1 ('port binding unknown'), no stop/run in docker log, old container still present and running (no silent -p drop)"
else
    bad "P2-9: rc=$rc_fail docker_log=[$(cat "$TMP/docker.log" | tr '\n' ' ')] present=$(cat "$TMP/dstate/present") running=$(cat "$TMP/dstate/running") log=$(head -c 300 "$TMP/iu9-fail.log")"
fi

# --- Anti-regression: no binding at all -> upgrade proceeds, no -p (correct) ---
setup_upgrade
HOSTIP_MODE=empty; export HOSTIP_MODE
wallos_install_or_update </dev/null >"$TMP/iu9-empty.log" 2>&1; rc_empty=$?
run_empty=$(grep '^run ' "$TMP/docker.log" || true)
if [[ "$rc_empty" == 0 ]] && ! grep -qF -- ' -p ' <<< "$run_empty" \
   && grep -qF -- '--restart unless-stopped' <<< "$run_empty"; then
    good "P2-9(empty): PortBindings={} (nothing published) -> upgrade completes rc=0 with no -p (correct: there was nothing to preserve)"
else
    bad "P2-9(empty): rc=$rc_empty run=[$run_empty]"
fi

# --- Empty HostIp with a binding present means all interfaces -> -p preserved ---
setup_upgrade
HOSTIP_MODE=emptyip; export HOSTIP_MODE
wallos_install_or_update </dev/null >"$TMP/iu9-emptyip.log" 2>&1; rc_eip=$?
run_eip=$(grep '^run ' "$TMP/docker.log" || true)
if [[ "$rc_eip" == 0 ]] && grep -qF -- '-p 0.0.0.0:8080:80/tcp' <<< "$run_eip"; then
    good "P2-9(emptyip): binding with empty HostIp (Docker all-interfaces) -> docker run keeps '-p 0.0.0.0:8080:80/tcp'"
else
    bad "P2-9(emptyip): rc=$rc_eip run=[$run_eip]"
fi

# --- Empty inspect output (rc=0, no stdout) is a failed query, not an empty HostIp ---
setup_upgrade
HOSTIP_MODE=emptyout; export HOSTIP_MODE
wallos_install_or_update </dev/null >"$TMP/iu9-emptyout.log" 2>&1; rc_eo=$?
if [[ "$rc_eo" == 1 ]] && ! grep -q '^stop ' "$TMP/docker.log" \
   && ! grep -q '^run ' "$TMP/docker.log" \
   && grep -q 'port binding unknown' "$TMP/iu9-emptyout.log" \
   && [[ "$(cat "$TMP/dstate/present")" == 1 && "$(cat "$TMP/dstate/running")" == 1 ]]; then
    good "P2-9(emptyout, GPT arbitration): inspect returns rc=0 but prints NOTHING -> upgrade REFUSES rc=1 ('port binding unknown'), old container untouched (jq on empty input exits 0 with no output, which must not be misread as an empty HostIp / all interfaces)"
else
    bad "P2-9(emptyout): rc=$rc_eo docker_log=[$(cat "$TMP/docker.log" | tr '\n' ' ')] present=$(cat "$TMP/dstate/present") running=$(cat "$TMP/dstate/running") log=$(head -c 300 "$TMP/iu9-emptyout.log")"
fi

printf 'RESULT: %s failures\n' "$failures"
exit "$failures"
