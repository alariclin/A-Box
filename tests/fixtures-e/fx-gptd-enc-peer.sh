#!/usr/bin/env bash
# GPT-D item6: vless_enc_pick_ports single-leg -- the unselected leg's
# saved port must not act as the mutual-exclusion peer unless that leg
# is also wanted or a live enc inbound for it exists. Two equal saved
# values with no unselected listener used to force a needless reselect
# + .env rewrite.
# Fixture-first: case 1 FAILS on the pre-fix tree.
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)" || exit 1
[[ -n "$TMP" && -d "$TMP" ]] || exit 1
trap 'rm -rf -- "$TMP"' EXIT
failures=0

for f in valid_decimal_upto valid_port _vless_enc_saved_port_ok vless_enc_pick_ports; do
    fx_extract_func "$INSTALL_SH" "$f" "$TMP/$f.sh" || exit 1
done

CFG="$TMP/xray.json"
XRAY_SLOT_CFG="$CFG"
ABOX_ENV="$TMP/.env"; : > "$ABOX_ENV"
jsonc_strip_comments() { cat "$1"; }
_xrc_env_port_value() { return 1; }
ENV_LOG="$TMP/env.log"
env_set_value() { printf '%s=%s\n' "$1" "$2" >> "$ENV_LOG"; }
_vless_enc_pick_free_port() { printf '34567'; }
for f in valid_decimal_upto valid_port _vless_enc_saved_port_ok vless_enc_pick_ports; do
    # shellcheck disable=SC1090
    source "$TMP/$f.sh"
done

# Case 1: VISION only, both saved 24443, live has vision only.
printf '%s' '{"inbounds":[{"tag":"vision","port":443}]}' > "$CFG"
: > "$ENV_LOG"
VLESS_ENC_PORT=24443 VLESS_ENC_XHTTP_PORT=24444
VLESS_ENC_PORT=24443; VLESS_ENC_XHTTP_PORT=24443
vless_enc_pick_ports VISION
if [[ "$VLESS_ENC_PORT" == 24443 && ! -s "$ENV_LOG" ]]; then
    fx_pass 'single-leg equal saved, no unselected listener: port kept, no .env rewrite'
else
    fx_fail "single-leg equal saved: port=$VLESS_ENC_PORT env_log=[$(cat "$ENV_LOG")]"
    failures=$((failures + 1))
fi

# Case 2: VISION only, live xhttp-enc listens on the saved xhttp port
# -> peer is real, equal saved vision port must reselect.
printf '%s' '{"inbounds":[{"tag":"vision","port":443},{"tag":"xhttp-enc","port":24443}]}' > "$CFG"
: > "$ENV_LOG"
VLESS_ENC_PORT=24443; VLESS_ENC_XHTTP_PORT=24443
vless_enc_pick_ports VISION
if [[ "$VLESS_ENC_PORT" == 34567 ]]; then
    fx_pass 'single-leg live xhttp-enc peer: reselected'
else
    fx_fail "single-leg live peer: port=$VLESS_ENC_PORT want 34567"
    failures=$((failures + 1))
fi

# Case 3: both legs wanted, equal saved -> second leg reselects.
printf '%s' '{"inbounds":[{"tag":"vision","port":443},{"tag":"xhttp","port":2053}]}' > "$CFG"
: > "$ENV_LOG"
VLESS_ENC_PORT=24443; VLESS_ENC_XHTTP_PORT=24443
vless_enc_pick_ports VISION_XHTTP
if [[ "$VLESS_ENC_PORT" != "$VLESS_ENC_XHTTP_PORT" ]]; then
    fx_pass "both legs equal saved: ports differ ($VLESS_ENC_PORT/$VLESS_ENC_XHTTP_PORT)"
else
    fx_fail "both legs: vision=$VLESS_ENC_PORT xhttp=$VLESS_ENC_XHTTP_PORT still equal"
    failures=$((failures + 1))
fi

if (( failures == 0 )); then printf 'ALL PASS\n'; exit 0; fi
printf '%s assertion(s) FAILED\n' "$failures" >&2
exit 1
