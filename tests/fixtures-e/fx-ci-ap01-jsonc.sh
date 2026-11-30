#!/usr/bin/env bash
# AP-01 (CI fix, PR #233): check_merged_inbounds_no_port_conflict reads a
# LIVE JSONC config, so every jq read must go through
# jsonc_strip_comments first. A commented config must parse exactly like
# the same config uncommented: real conflicts are still refused, and
# clean configs are still accepted. Runs against the built install.sh;
# extracts the REAL functions (never a hand copy).
# Fixture-first: on unmodified 71a95c6 code the accept-cases below FAIL
# (bare jq cannot parse the comments, so the gate refuses everything
# as "cannot parse").
set -u
source "$(dirname "$0")/fx-lib.sh"

TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
fx_extract_func "$INSTALL_SH" _abox_addr_norm "$TMP/norm.sh" || exit 1
fx_extract_func "$INSTALL_SH" _abox_listen_overlaps "$TMP/overlap.sh" || exit 1
fx_extract_func "$INSTALL_SH" check_merged_inbounds_no_port_conflict "$TMP/check.sh" || exit 1
fx_extract_func "$INSTALL_SH" jsonc_strip_comments "$TMP/strip.sh" || exit 1
cat "$TMP/norm.sh" "$TMP/overlap.sh" "$TMP/check.sh" "$TMP/strip.sh" > "$TMP/fns.sh"
fx_msg_stub > "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/stubs.sh"
# shellcheck disable=SC1091
source "$TMP/fns.sh"
failures=0; total=0
expect_refuse() { # $1=file $2=core $3=label
    total=$((total+1))
    if check_merged_inbounds_no_port_conflict "$1" "$2" 2>"$TMP/err.txt"; then
        fx_fail "$3: expected REFUSAL, got accept"; failures=$((failures + 1))
    else
        fx_pass "$3: refused ($(head -c 160 "$TMP/err.txt" | tr '\n' ' '))"
    fi
}
expect_accept() { # $1=file $2=core $3=label
    total=$((total+1))
    if check_merged_inbounds_no_port_conflict "$1" "$2" 2>"$TMP/err.txt"; then
        fx_pass "$3: accepted"
    else
        fx_fail "$3: expected ACCEPT, got refusal: $(cat "$TMP/err.txt" | tr '\n' ' ')"; failures=$((failures + 1))
    fi
}

# --- xray: // line comment + /* block comment, real conflict ---
cat > "$TMP/c1.json" <<'EOF'
// vision inbound on 443
{
  /* trojan shares the port on purpose */
  "inbounds": [
    {"tag": "vision", "port": 443, "protocol": "vless", "listen": "0.0.0.0"},
    {"tag": "trojan", "port": 443, "protocol": "trojan", "listen": "0.0.0.0"}
  ]
}
EOF
expect_refuse "$TMP/c1.json" xray 'CI-AP01-1 xray commented conflict refused'

# --- xray: commented, no conflict ---
cat > "$TMP/c2.json" <<'EOF'
{
  // vision on 443, trojan elsewhere
  "inbounds": [
    {"tag": "vision", "port": 443, "protocol": "vless", "listen": "0.0.0.0"}, // trailing comment
    {"tag": "trojan", "port": 8443, "protocol": "trojan", "listen": "0.0.0.0"}
  ]
}
EOF
expect_accept "$TMP/c2.json" xray 'CI-AP01-2 xray commented clean accepted'

# --- sing-box: commented, real conflict ---
cat > "$TMP/c3.json" <<'EOF'
/* sing-box twin of c1 */
{
  "inbounds": [
    {"tag": "vless", "type": "vless", "listen": "0.0.0.0", "listen_port": 443},
    {"tag": "trojan", "type": "trojan", "listen": "0.0.0.0", "listen_port": 443}
  ]
}
EOF
expect_refuse "$TMP/c3.json" sing-box 'CI-AP01-3 sing-box commented conflict refused'

# --- sing-box: commented, no conflict ---
cat > "$TMP/c4.json" <<'EOF'
{
  "inbounds": [
    {"tag": "vless", "type": "vless", "listen": "0.0.0.0", "listen_port": 443}, // vless
    {"tag": "trojan", "type": "trojan", "listen": "0.0.0.0", "listen_port": 8443} // trojan
  ]
}
EOF
expect_accept "$TMP/c4.json" sing-box 'CI-AP01-4 sing-box commented clean accepted'

# --- env:VAR port read through a comment (the exact read the gate flagged) ---
cat > "$TMP/c5.json" <<'EOF'
{
  // port comes from the environment
  "inbounds": [
    {"tag": "vision", "port": "env:CI_AP01_PORT", "protocol": "vless", "listen": "0.0.0.0"},
    {"tag": "trojan", "port": 443, "protocol": "trojan", "listen": "0.0.0.0"}
  ]
}
EOF
export CI_AP01_PORT=443
expect_refuse "$TMP/c5.json" xray 'CI-AP01-5 env:CI_AP01_PORT=443 through comment refused'
export CI_AP01_PORT=8443
expect_accept "$TMP/c5.json" xray 'CI-AP01-6 env:CI_AP01_PORT=8443 through comment accepted'
unset CI_AP01_PORT

# --- a fake "port": 443 inside a comment must not invent a conflict ---
cat > "$TMP/c6.json" <<'EOF'
{
  // was "port": 443 before the move
  "inbounds": [
    {"tag": "vision", "port": 8443, "protocol": "vless", "listen": "0.0.0.0"},
    {"tag": "trojan", "port": 443, "protocol": "trojan", "listen": "0.0.0.0"}
  ]
}
EOF
expect_accept "$TMP/c6.json" xray 'CI-AP01-7 commented-out port 443 ignored, accepted'

if (( failures == 0 )); then fx_pass "CI AP-01 JSONC gate ($total cases)"; exit 0; fi
printf '%s of %s assertion(s) FAILED\n' "$failures" "$total" >&2
exit 1
