#!/bin/bash
# Publish-side gate for update-core-mirror.yml (runs BEFORE signing).
# The publish job previously trusted the verify job's artifacts for:
#   - version tags (R9C19-N2: old genuine Q substituted for pinned P)
#   - per-arch mapping (R4N19-02: Xray-amd64 record pointing at the arm64 file)
#   - history baseline (R5C19-01: manifest + assets swapped together)
#   - full history (R14C19-01: a historical record silently deleted)
#   - immutable binaries (R11C19-02: --clobber overwrote a same-name asset)
#   - stability (R5C19-02: numeric-tag prerelease must not pass as stable)
# This gate independently re-checks all six before anything is signed.
# It NEVER executes a binary; it only reads manifests and queries APIs.
#
# Usage: verify-publish-gate.sh <verified-dir>
# Env: GITHUB_REPOSITORY (required), ABOX_TRUSTED_PUBKEY_B64 (optional
# override for testing; defaults to the install.sh trust anchor).
# Exit 0 only when every applicable check passes.
set -uo pipefail

VERIFIED="${1:-}"
[[ -n "$VERIFIED" && -d "$VERIFIED" ]] || { echo "ERROR: verified dir missing: $VERIFIED"; exit 1; }
[[ -n "${GITHUB_REPOSITORY:-}" ]] || { echo "ERROR: GITHUB_REPOSITORY not set"; exit 1; }
[[ -f "$VERIFIED/CORE-VERSIONS" && -f "$VERIFIED/SHA256SUMS" ]] || {
  echo "ERROR: verified/CORE-VERSIONS or verified/SHA256SUMS missing"; exit 1; }

TRUSTED_PUBKEY_B64="${ABOX_TRUSTED_PUBKEY_B64:-7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ=}"

tag_of() { grep "^$1=" "$VERIFIED/CORE-VERSIONS" | cut -d= -f2; }

# --- Tag formats (same regexes as the upload step; before any API use) ---
XRAY_TAG="$(tag_of Xray)"; SB_TAG="$(tag_of sing-box)"; HY_TAG="$(tag_of Hysteria)"
CF_TAG="$(tag_of cloudflared)"; WG_TAG="$(tag_of wgcf)"; SS_TAG="$(tag_of Shadowsocks)"
[[ "$XRAY_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid Xray tag: $XRAY_TAG"; exit 1; }
[[ "$SB_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid sing-box tag: $SB_TAG"; exit 1; }
[[ "$HY_TAG" =~ ^app/v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid Hysteria tag: $HY_TAG"; exit 1; }
[[ "$CF_TAG" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid cloudflared tag: $CF_TAG"; exit 1; }
[[ "$WG_TAG" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid wgcf tag: $WG_TAG"; exit 1; }
[[ "$SS_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid Shadowsocks tag: $SS_TAG"; exit 1; }

# --- R4N19-02: per-arch record filenames must carry the key's arch marker ---
# A swapped mapping (Xray-amd64 -> arm64 file) passes every digest check
# because the files themselves are genuine; only the key<->filename link
# exposes it. Markers are per-core (wgcf uses underscores, Xray uses linux-64).
arch_fail=0
check_arch() { # $1 = key, $2 = required substring, $3 = forbidden substring (may be empty)
  local val
  val="$(tag_of "$1")"
  [[ -n "$val" ]] || { echo "ERROR: CORE-VERSIONS record missing: $1"; arch_fail=1; return; }
  if [[ "$val" != *"$2"* ]]; then echo "ERROR: $1 record '$val' lacks arch marker '$2'"; arch_fail=1; fi
  if [[ -n "${3:-}" && "$val" == *"$3"* ]]; then echo "ERROR: $1 record '$val' carries forbidden marker '$3'"; arch_fail=1; fi
}
check_arch Xray-amd64 "linux-64.zip" "arm64"
check_arch Xray-arm64 "linux-arm64-v8a.zip" ""
check_arch sing-box-amd64-glibc "linux-amd64-glibc" "arm64"
check_arch sing-box-amd64-musl "linux-amd64-musl" "arm64"
check_arch sing-box-arm64-glibc "linux-arm64-glibc" ""
check_arch sing-box-arm64-musl "linux-arm64-musl" ""
check_arch Hysteria-amd64 "linux-amd64" "arm64"
check_arch Hysteria-arm64 "linux-arm64" ""
check_arch Shadowsocks-x86_64-gnu "x86_64-unknown-linux-gnu" "aarch64"
check_arch Shadowsocks-x86_64-musl "x86_64-unknown-linux-musl" "aarch64"
check_arch Shadowsocks-aarch64-gnu "aarch64-unknown-linux-gnu" ""
check_arch Shadowsocks-aarch64-musl "aarch64-unknown-linux-musl" ""
check_arch cloudflared-amd64 "linux-amd64" "arm64"
check_arch cloudflared-arm64 "linux-arm64" ""
check_arch wgcf-amd64 "linux_amd64" "arm64"
check_arch wgcf-arm64 "linux_arm64" ""
[[ "$arch_fail" -eq 0 ]] || exit 1
echo "Per-arch mapping OK."

# SemVer compare on prefix-stripped versions: echoes -1, 0, or 1.
semver_cmp() {
  local a="${1#v}" b="${2#v}" a1 a2 a3 b1 b2 b3
  a="${a#app/}"; b="${b#app/}"
  IFS=. read -r a1 a2 a3 <<< "$a"; IFS=. read -r b1 b2 b3 <<< "$b"
  for pair in "$a1:$b1" "$a2:$b2" "$a3:$b3"; do
    local x="${pair%%:*}" y="${pair##*:}"
    [[ "$x" -lt "$y" ]] && { echo -1; return; }
    [[ "$x" -gt "$y" ]] && { echo 1; return; }
  done
  echo 0
}

# --- R5C19-02: each tag must be a stable release (adopted immediately) ---
check_stable_release() { # $1 = repo, $2 = tag for API, $3 = display tag
  local repo="$1" tag="$2" disp="$3" rel pre draft pub
  rel="$(gh api "repos/$repo/releases/tags/$tag" 2>/dev/null)" || {
    echo "ERROR: upstream release not found: $repo:$disp"; return 1; }
  # Strict stability check: draft/prerelease must be boolean false (not the
  # string "false"), tag_name must equal the requested tag, published_at
  # must be a non-empty string. No age comparison (2026-11-10 policy).
  if ! jq -e --arg tag "$tag" '
    type == "object"
    and (.draft == false)
    and (.prerelease == false)
    and (.tag_name == $tag)
    and ((.published_at // "") | (type == "string" and length > 0))
  ' <<< "$rel" >/dev/null; then
    # NOTE: do NOT use '.prerelease // empty' for diagnostics -- jq's //
    # treats false as missing, so a stable release would read as empty.
    pre="$(jq -r '.prerelease' <<< "$rel")"
    draft="$(jq -r '.draft' <<< "$rel")"
    pub="$(jq -r '.published_at // empty' <<< "$rel")"
    echo "ERROR: $repo:$disp is not a stable release (prerelease=$pre draft=$draft published_at=$pub)"
    return 1
  fi
  echo "Stable OK: $repo:$disp"
}
check_stable_release "XTLS/Xray-core" "$XRAY_TAG" "$XRAY_TAG" || exit 1
check_stable_release "SagerNet/sing-box" "$SB_TAG" "$SB_TAG" || exit 1
check_stable_release "HyNetworks/hysteria" "$HY_TAG" "$HY_TAG" || exit 1
check_stable_release "shadowsocks/shadowsocks-rust" "$SS_TAG" "$SS_TAG" || exit 1
check_stable_release "cloudflare/cloudflared" "$CF_TAG" "$CF_TAG" || exit 1
check_stable_release "ViRb3/wgcf" "v$WG_TAG" "$WG_TAG" || exit 1

# --- Current Release baseline (for history / monotonicity / no-clobber) ---
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
if ! release_json="$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/core-binaries" 2>/dev/null)"; then
  echo "NOTE: no existing core-binaries Release; history/monotonicity/no-clobber checks skipped (first publish)."
  echo "Publish gate PASSED (first publish; arch + stable verified)."
  exit 0
fi

# R11C19-02: no-clobber -- a same-name binary asset must be byte-identical.
# (Manifests are excluded: CORE-VERSIONS/SHA256SUMS change every publish by design.)
for f in "$VERIFIED"/*; do
  [[ -f "$f" ]] || continue
  name="$(basename "$f")"
  case "$name" in
    Xray-*.zip|sing-box-*.tar.gz|hysteria-*|shadowsocks-*.tar.xz|cloudflared-*|wgcf_*) ;;
    *) continue ;;
  esac
  gh_digest="$(jq -r --arg n "$name" '[.assets[]? | select(.name == $n)] | if length == 1 then .[0].digest // empty else empty end' <<< "$release_json")"
  if [[ -n "$gh_digest" ]]; then
    actual="sha256:$(sha256sum "$f" | awk '{print $1}')"
    [[ "${actual,,}" == "${gh_digest,,}" ]] || {
      echo "ERROR: existing Release asset $name digest differs from incoming file; refusing to clobber an immutable binary"; exit 1; }
    echo "No-clobber OK: $name matches existing asset."
  fi
done

# Download current manifests for the authenticated-baseline checks.
gh release download core-binaries -p SHA256SUMS -D "$TMPD" >/dev/null 2>&1 || true
gh release download core-binaries -p SHA256SUMS.sig -D "$TMPD" >/dev/null 2>&1 || true
gh release download core-binaries -p CORE-VERSIONS -D "$TMPD" >/dev/null 2>&1 || true
if [[ ! -f "$TMPD/SHA256SUMS" ]]; then
  echo "NOTE: current Release has no SHA256SUMS asset; history/monotonicity checks skipped."
  echo "Publish gate PASSED (no manifest baseline; arch + stable + no-clobber verified)."
  exit 0
fi
# R5C19-01: authenticate the baseline manifest before trusting it.
# Missing .sig = bootstrap (the Release predates F-05 signing): warn and
# skip baseline-dependent checks, but do NOT abort -- otherwise the first
# signed publish could never happen. A PRESENT but INVALID .sig aborts.
BASELINE_AUTH=0
if [[ -f "$TMPD/SHA256SUMS.sig" ]]; then
  python3 -c 'import base64,sys;raw=base64.b64decode(sys.argv[1],validate=True);assert len(raw)==32;der=bytes.fromhex("302a300506032b6570032100")+raw;sys.stdout.write("-----BEGIN PUBLIC KEY-----\n"+base64.encodebytes(der).decode().strip()+"\n-----END PUBLIC KEY-----\n")' "$TRUSTED_PUBKEY_B64" > "$TMPD/trusted.pub"
  if openssl pkeyutl -verify -pubin -inkey "$TMPD/trusted.pub" -rawin \
      -in "$TMPD/SHA256SUMS" -sigfile <(base64 -d "$TMPD/SHA256SUMS.sig") >/dev/null 2>&1; then
    BASELINE_AUTH=1
    echo "Baseline manifest signature OK."
  else
    echo "ERROR: current Release SHA256SUMS signature invalid; refusing to trust a tampered baseline"; exit 1
  fi
else
  echo "WARNING: current Release has no SHA256SUMS.sig (pre-signing baseline); history/monotonicity checks skipped until the first signed publish."
fi

if [[ "$BASELINE_AUTH" -eq 1 ]]; then
  # R14C19-01 (C2): no silent truncation -- but superseded old-version
  # records may be dropped, exactly when the prune script plans to
  # delete them. CORE-VERSIONS is a mutable pointer: exactly one entry
  # must remain, digest may change (covered by the dedicated new-file
  # digest check). Any other dropped record must be in the prune plan;
  # any planned deletion the manifest kept is also a failure (manifest
  # and prune plan must agree). Deleting a current-version record, an
  # unknown record, or substituting another arch/core fails here.
  cv_count="$(awk '$2 == "CORE-VERSIONS"' "$VERIFIED/SHA256SUMS" | wc -l)"
  [[ "$cv_count" -eq 1 ]] || { echo "ERROR: new manifest must contain exactly one CORE-VERSIONS record (found $cv_count)"; exit 1; }
  # --ignore-retention: the plan must list every superseded record
  # even if the new manifest wrongly retained it, so the set comparison
  # below catches an untrimmed manifest too (not just over-deletion).
  bash "$(dirname "$0")/prune-core-mirror.sh" --repo "$GITHUB_REPOSITORY" --tag core-binaries \
    --core-versions "$VERIFIED/CORE-VERSIONS" --new-manifest "$VERIFIED/SHA256SUMS" \
    --old-manifest "$TMPD/SHA256SUMS" --dry-run --ignore-retention > "$TMPD/prune-plan.txt" || {
    echo "ERROR: prune plan failed; refusing to trust the new manifest"; exit 1; }
  awk '$1 == "DELETE" {print $2}' "$TMPD/prune-plan.txt" | sort -u > "$TMPD/planned.txt"
  : > "$TMPD/dropped.txt"
  while read -r sum name extra || [[ -n "$sum" ]]; do
    [[ -n "${sum:-}" ]] || continue
    [[ "$name" == "CORE-VERSIONS" ]] && continue
    if ! awk -v n="$name" '$2 == n {found=1; exit} END {exit !found}' "$VERIFIED/SHA256SUMS"; then
      printf '%s\n' "$name" >> "$TMPD/dropped.txt"
    else
      new_sum="$(awk -v n="$name" '$2 == n {print $1; exit}' "$VERIFIED/SHA256SUMS")"
      [[ "${new_sum,,}" == "${sum,,}" ]] || { echo "ERROR: retained record digest changed: $name"; exit 1; }
    fi
  done < "$TMPD/SHA256SUMS"
  sort -u "$TMPD/dropped.txt" -o "$TMPD/dropped.txt"
  if ! cmp -s "$TMPD/dropped.txt" "$TMPD/planned.txt"; then
    echo "ERROR: dropped manifest records do not match the prune plan:"
    comm -3 "$TMPD/dropped.txt" "$TMPD/planned.txt" | sed 's/^/  /'
    exit 1
  fi
  echo "History preservation OK (only prune-planned superseded records dropped; CORE-VERSIONS present once)."
  # R9C19-N2: no downgrade vs the authenticated current pins.
  if [[ -f "$TMPD/CORE-VERSIONS" ]]; then
    cur() { grep "^$1=" "$TMPD/CORE-VERSIONS" | cut -d= -f2; }
    for key in Xray sing-box Hysteria Shadowsocks cloudflared wgcf; do
      old="$(cur "$key")"; new="$(tag_of "$key")"
      [[ -n "$old" && -n "$new" ]] || continue
      cmp="$(semver_cmp "$new" "$old")"
      [[ "$cmp" -ge 0 ]] || { echo "ERROR: downgrade vs current Release: $key $old -> $new"; exit 1; }
    done
    echo "Monotonicity OK (no downgrade vs current Release)."
  fi
fi
echo "Publish gate PASSED."
exit 0
