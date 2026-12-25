#!/usr/bin/env bash
# Dual-arch signed OTA release pipeline (leg A). Builds musl
# x86_64 + aarch64, mints one signed meta per arch, verifies each
# before declaring success. Local/CI shared; CI wrapper is
# .github/workflows/ota-release.yml (workflow_dispatch only).
#
# Usage:
#   scripts/ota-release.sh [--out DIR] [--expires-days N] [--skip-build]
#                          [--allow-unsigned]
#   scripts/ota-release.sh --drill        # ephemeral-key drill only
#
# Signing key: env ABOX_SIGNING_PRIVKEY_B64 (base64 raw 32-byte
# seed; CI injects the ABOX_SIGNING_PRIVKEY_B64_ENV environment
# secret under this name). Without it the script FAILS (N-68:
# an unsigned run must never look like a successful release);
# pass --allow-unsigned explicitly for a local unsigned mint.
# ABOX_OTA_REQUIRE_SIGN=1 (CI) also makes a missing key fatal
# even with --allow-unsigned.
# The signer pubkey is pinned to release-2026; a different key
# refuses to sign (ota-meta.py --expect-pubkey-b64).
#
# Version truth comes from Cargo.toml only (version +
# [package.metadata.abox]); build.rs already gates their agreement.
set -Eeuo pipefail
cd "$(dirname "$0")/.."

OUT="dist/ota"
EXPIRES_DAYS=90
SKIP_BUILD=0
DRILL=0
ALLOW_UNSIGNED=0
usage() { echo "usage: scripts/ota-release.sh [--out DIR] [--expires-days N] [--skip-build] [--allow-unsigned] [--drill]" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) [[ $# -ge 2 ]] || usage; OUT="$2"; shift 2 ;;
    --expires-days) [[ $# -ge 2 ]] || usage; EXPIRES_DAYS="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    --drill) DRILL=1; shift ;;
    *) echo "ota-release: unknown arg $1" >&2; exit 2 ;;
  esac
done

# B-C31: expires range + OUT symlink refusal at script layer.
if ! [[ "$EXPIRES_DAYS" =~ ^[0-9]+$ ]] || (( EXPIRES_DAYS < 1 || EXPIRES_DAYS > 366 )); then
  echo "ota-release: --expires-days must be 1..366" >&2; exit 2
fi
[[ ! -L "$OUT" ]] || { echo "ota-release: --out is a symlink; refusing" >&2; exit 1; }
if [[ "$DRILL" == 1 ]]; then
  python3 scripts/ota-meta.py drill
  exit 0
fi

# --- version single source (Cargo.toml) ---------------------------
read_meta() { # key -> value from [package.metadata.abox] / [package]
  python3 - "$1" <<'PY'
import re, sys
key = sys.argv[1]
section = ""
for line in open("Cargo.toml", encoding="utf-8"):
    t = line.strip()
    if t.startswith("["):
        section = t.split("#")[0].strip()
        continue
    m = re.match(rf'{re.escape(key)}\s*=\s*"?([^"\s#]+)"?\s*(?:#.*)?$', t)
    if m and ((key == "version" and section == "[package]")
              or (key != "version" and section == "[package.metadata.abox]")):
        print(m.group(1))
        break
else:
    sys.exit(f"ota-release: {key} not found in Cargo.toml")
PY
}
VERSION="$(read_meta version)"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ota-release: bad version $VERSION" >&2; exit 1; }
BUILD="$(read_meta build)"
BUILD_EPOCH="$(read_meta build_epoch)"
echo "ota-release: version=$VERSION build=$BUILD epoch=$BUILD_EPOCH"

# --- build both musl targets --------------------------------------
# rust-toolchain.toml pins the toolchain + both musl targets;
# .cargo/config.toml supplies the aarch64 rust-lld linker.
TARGETS=(x86_64-unknown-linux-musl aarch64-unknown-linux-musl)
if [[ "$SKIP_BUILD" == 0 ]]; then
  for t in "${TARGETS[@]}"; do
    echo "ota-release: cargo build --release --target $t"
    cargo build --release --locked --target "$t"
  done
fi

mkdir -p "$OUT"
# Drop stale artifacts from a previous run so an unsigned/failed run
# never leaves a mixed signed set behind.
rm -f "$OUT"/abox-rs-* "$OUT"/ota-meta-*.json "$OUT"/SHA256SUMS
PROD_PUBKEY_B64="7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ="
for t in "${TARGETS[@]}"; do
  arch="${t%%-*}"
  bin="target/$t/release/abox-rs"
  [[ -f "$bin" ]] || { echo "ota-release: missing $bin" >&2; exit 1; }
  # ELF arch sanity: refuse to package a mislabelled binary.
  file_desc="$(file -b "$bin")"
  case "$file_desc" in
    *x86-64*)  [[ "$arch" == x86_64 ]]  || { echo "ota-release: $bin is x86-64 but labelled $arch" >&2; exit 1; } ;;
    *aarch64*) [[ "$arch" == aarch64 ]] || { echo "ota-release: $bin is aarch64 but labelled $arch" >&2; exit 1; } ;;
    *) echo "ota-release: cannot confirm ELF arch of $bin: $file_desc" >&2; exit 1 ;;
  esac
  # N-68: OTA packages must be statically linked (musl); a
  # dynamically linked binary breaks on hosts without its loader.
  case "$file_desc" in
    *"statically linked"*|*"static-pie linked"*) ;;
    *) echo "ota-release: $bin is not statically linked: $file_desc" >&2; exit 1 ;;
  esac
  # Embedded build string must match Cargo.toml (catches --skip-build
  # reusing a stale binary under a new version label).
  grep -a -q -x -F "$BUILD" "$bin" || grep -a -q -F "build=$BUILD" "$bin" || { echo "ota-release: $bin does not embed build $BUILD (stale binary?)" >&2; exit 1; }
  pkg="$OUT/abox-rs-$VERSION-$arch"
  cp "$bin" "$pkg"
  chmod 755 "$pkg"
  python3 scripts/ota-meta.py mint --pkg "$pkg" --arch "$arch" \
    --version "$VERSION" --build "$BUILD" --build-epoch "$BUILD_EPOCH" \
    --expires-days "$EXPIRES_DAYS" --out "$OUT/ota-meta-$arch.unsigned.json"
done

# --- sign + verify -------------------------------------------------
if [[ -z "${ABOX_SIGNING_PRIVKEY_B64:-}" ]]; then
  if [[ "${ABOX_OTA_REQUIRE_SIGN:-0}" == 1 || "$ALLOW_UNSIGNED" != 1 ]]; then
    echo "ota-release: ABOX_SIGNING_PRIVKEY_B64 unset; refusing unsigned release (pass --allow-unsigned for a local unsigned mint)" >&2
    ls -lh "$OUT" >&2 || true
    exit 1
  fi
  echo "ota-release: WARNING no signing key; left UNSIGNED metas in $OUT (clients will refuse them)" >&2
  ls -lh "$OUT"
  exit 0
fi
for t in "${TARGETS[@]}"; do
  arch="${t%%-*}"
  python3 scripts/ota-meta.py sign \
    --meta "$OUT/ota-meta-$arch.unsigned.json" \
    --key-env ABOX_SIGNING_PRIVKEY_B64 \
    --expect-pubkey-b64 "$PROD_PUBKEY_B64" \
    --out "$OUT/ota-meta-$arch.json"
  python3 scripts/ota-meta.py verify \
    --meta "$OUT/ota-meta-$arch.json" \
    --pkg "$OUT/abox-rs-$VERSION-$arch" \
    --pubkey-b64 "$PROD_PUBKEY_B64"
done
rm -f "$OUT"/ota-meta-*.unsigned.json
( cd "$OUT" && sha256sum "abox-rs-$VERSION-x86_64" "abox-rs-$VERSION-aarch64" ota-meta-x86_64.json ota-meta-aarch64.json > SHA256SUMS )
echo "ota-release: OK -> $OUT"
ls -lh "$OUT"
