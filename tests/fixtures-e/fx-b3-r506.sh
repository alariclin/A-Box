#!/usr/bin/env bash
# B3 follow-up check 2 (20261130): R5-06 port string format.
# _vless_enc_saved_port_ok decides whether a saved ENC port may be
# kept (numeric, in range, != peer, not used by a NON-ENC live
# inbound). Three suspected gaps, all in how ports are compared:
#   (1) peer check is a STRING comparison: saved "0443" vs peer "443"
#       are the same numeric port but compare different, so the pair
#       could be kept identical.
#   (2) the live-inbound check is jq `.port == $p` with a NUMERIC $p:
#       a live inbound whose .port is the STRING "8443" never equals
#       8443, so the collision is missed.
#   (3) a live inbound whose .port is a RANGE string "8443-8445"
#       never equals a single port, so any port inside the range is
#       missed.
# The fixture calls the REAL _vless_enc_saved_port_ok from the built
# install.sh. _ok <label> <port> <peer> <stripped-json> <expect: 0|1>
# (expect is the function's return code: 0 = keep, 1 = reselect).
# A FAIL here confirms the defect; a PASS on all rows falsifies it.
set -u
source "$(dirname "$0")/fx-lib.sh"

T="$(mktemp -d /tmp/b3-r506.XXXXXX)"; chmod 755 "$T"
export T
umask 027

_trap_cleanup() { command rm -rf -- "$T"; true; }
trap '_trap_cleanup' EXIT

fx_extract_func "$INSTALL_SH" "_vless_enc_saved_port_ok" "$T/fn-ok.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-ok.sh"
# _vless_enc_saved_port_ok now validates via valid_port (src/03).
fx_extract_func "$INSTALL_SH" "valid_port" "$T/fn-valid-port.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-valid-port.sh"
fx_extract_func "$INSTALL_SH" "valid_decimal_upto" "$T/fn-valid-decimal.sh" || exit 1
# shellcheck disable=SC1091
source "$T/fn-valid-decimal.sh"

PASS=0; FAIL=0
_ok() {
    local label="$1" port="$2" peer="$3" stripped="$4" expect="$5" missing="${6:-0}" rc
    _vless_enc_saved_port_ok "$port" "$peer" "$stripped" 1 "$missing"
    rc=$?
    if [[ "$rc" == "$expect" ]]; then
        PASS=$((PASS + 1)); printf 'PASS: %s (rc=%s)\n' "$label" "$rc"
    else
        FAIL=$((FAIL + 1)); printf 'FAIL: %s (rc=%s want %s)\n' "$label" "$rc" "$expect" >&2
    fi
}

# Controls (existing behaviour, must stay green).
_ok 'number port collides with live number port' 8443 9443 '{"inbounds":[{"port":8443,"tag":"vless"}]}' 1
_ok 'free port accepted' 8443 9443 '{"inbounds":[{"port":9443,"tag":"vless"}]}' 0
_ok 'ENC inbounds excluded from collision' 8443 9443 '{"inbounds":[{"port":8443,"tag":"vision-enc"}]}' 0
_ok 'peer equal (same string) rejected' 8443 8443 '{"inbounds":[]}' 1
_ok 'empty peer: saved port kept (single-port save)' 8443 '' '{"inbounds":[]}' 0
_ok 'non-numeric peer forces reselect' 8443 'abc' '{"inbounds":[]}' 1

# Suspect 1: zero-padded peer.
_ok 'zero-padded saved port vs same numeric peer' 0443 443 '{"inbounds":[]}' 1
_ok 'zero-padded peer vs same numeric saved port' 443 0443 '{"inbounds":[]}' 1

# Suspect 2: live port as a string.
_ok 'live string port collides' 8443 9443 '{"inbounds":[{"port":"8443","tag":"vless"}]}' 1
_ok 'live string port, different number, accepted' 8443 9443 '{"inbounds":[{"port":"9443","tag":"vless"}]}' 0
_ok 'live string port on ENC tag excluded' 8443 9443 '{"inbounds":[{"port":"8443","tag":"xhttp-enc"}]}' 0

# Suspect 3: live port as a range string.
_ok 'live range port contains saved port (start)' 8443 9443 '{"inbounds":[{"port":"8443-8445","tag":"vless"}]}' 1
_ok 'live range port contains saved port (middle)' 8444 9443 '{"inbounds":[{"port":"8443-8445","tag":"vless"}]}' 1
_ok 'live range port contains saved port (end)' 8445 9443 '{"inbounds":[{"port":"8443-8445","tag":"vless"}]}' 1
_ok 'live range port does not contain saved port' 8446 9443 '{"inbounds":[{"port":"8443-8445","tag":"vless"}]}' 0

# Follow-up (a): a padded candidate must cross into jq as a canonical
# decimal. Old code passed "0443" as --argjson (invalid JSON number
# syntax) so jq errored and every padded candidate was reselected.
_ok 'padded candidate, empty peer, no collision: kept' 0443 '' '{"inbounds":[]}' 0
_ok 'padded candidate, empty peer, live 443 (number): rejected' 0443 '' '{"inbounds":[{"port":443,"tag":"vless"}]}' 1
_ok 'padded candidate, empty peer, live "443" (string): rejected' 0443 '' '{"inbounds":[{"port":"443","tag":"vless"}]}' 1
_ok 'padded candidate, distinct peer, no collision: kept' 0443 9443 '{"inbounds":[]}' 0
_ok 'heavily padded candidate kept (canonical form)' 000443 '' '{"inbounds":[]}' 0

# Follow-up (b): the Bash range check must not overflow. Old code
# wrapped a 20-digit candidate to 1 in 64-bit arithmetic and accepted
# it (with an empty peer and a missing config, GPT's exact case).
_ok '20-digit candidate rejected (overflow)' 18446744073709551617 '' '{"inbounds":[]}' 1
_ok '20-digit candidate rejected (missing config)' 18446744073709551617 '' '' 1 1
_ok '65536 rejected (out of range)' 65536 '' '{"inbounds":[]}' 1
_ok '0 rejected (out of range)' 0 '' '{"inbounds":[]}' 1
_ok 'huge peer does not equal candidate (peer validated separately)' 443 18446744073709551617 '{"inbounds":[]}' 0

# Follow-up (c): an unrecognized live port shape means "unknown",
# not "no collision" -- fail closed (reselect).
_ok 'live "env:PORT" string rejected (unresolved spec)' 8443 '' '{"inbounds":[{"port":"env:PORT","tag":"vless"}]}' 1
_ok 'live boolean port rejected (unrecognized type)' 8443 '' '{"inbounds":[{"port":true,"tag":"vless"}]}' 1
_ok 'live null/missing port is not a collision' 8443 '' '{"inbounds":[{"tag":"vless"}]}' 0
_ok 'live "env:PORT" on ENC tag excluded' 8443 '' '{"inbounds":[{"port":"env:PORT","tag":"vision-enc"}]}' 0

printf 'fx-b3-r506: %s PASS, %s FAIL\n' "$PASS" "$FAIL"
[[ "$FAIL" == 0 ]]
