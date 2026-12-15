#!/usr/bin/env bash
# Dual-arch signed OTA release pipeline (leg A). Builds musl
# x86_64 + aarch64, mints one signed meta per arch, verifies each
# before declaring success. Local/CI shared; CI wrapper is
# .github/workflows/ota-release.yml (workflow_dispatch only).
#
# Usage:
#   scripts/ota-release.sh [--out DIR] [--expires-days N] [--skip-build]
#   scripts/ota-release.sh --drill        # ephemeral-key drill only
#
# Signing key: env ABOX_SIGNING_PRIVKEY_B64 (base64 raw 32-byte
# seed; CI injects the ABOX_SIGNING_PRIVKEY_B64_ENV environment
# secret under this name). Without it the script still builds and
# mints UNSIGNED metas, then stops before signing with a clear
# message -- it never fabricates a signature. Set
# ABOX_OTA_REQUIRE_SIGN=1 (CI does) to make a missing key fatal.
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
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --expires-days) EXPIRES_DAYS="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --drill) DRILL=1; shift ;;
    *) echo "ota-release: unknown arg $1" >&2; exit 2 ;;
  esac
done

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
        section = t
        continue
    m = re.match(rf'{re.escape(key)}\s*=\s*"?([^"\s]+)"?\s*$', t)
    if m and ((key == "version" and section == "[package]")
              or (key != "version" and section == "[package.metadata.abox]")):
        print(m.group(1))
        break
else:
    sys.exit(f"ota-release: {key} not found in Cargo.toml")
PY
}
VERSION="$(read_meta version)"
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
PROD_PUBKEY_B64="7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ="
for t in "${TARGETS[@]}"; do
  arch="${t%%-*}"
  bin="target/$t/release/abox-rs"
  [[ -f "$bin" ]] || { echo "ota-release: missing $bin" >&2; exit 1; }
  # ELF arch sanity: refuse to package a mislabelled binary.
  case "$(file -b "$bin")" in
    *x86-64*)  [[ "$arch" == x86_64 ]]  || { echo "ota-release: $bin is x86-64 but labelled $arch" >&2; exit 1; } ;;
    *aarch64*) [[ "$arch" == aarch64 ]] || { echo "ota-release: $bin is aarch64 but labelled $arch" >&2; exit 1; } ;;
    *) echo "ota-release: cannot confirm ELF arch of $bin: $(file -b "$bin")" >&2; exit 1 ;;
  esac
  pkg="$OUT/abox-rs-$VERSION-$arch"
  cp "$bin" "$pkg"
  chmod 755 "$pkg"
  python3 scripts/ota-meta.py mint --pkg "$pkg" --arch "$arch" \
    --version "$VERSION" --build "$BUILD" --build-epoch "$BUILD_EPOCH" \
    --expires-days "$EXPIRES_DAYS" --out "$OUT/ota-meta-$arch.unsigned.json"
done

# --- sign + verify -------------------------------------------------
if [[ -z "${ABOX_SIGNING_PRIVKEY_B64:-}" ]]; then
  if [[ "${ABOX_OTA_REQUIRE_SIGN:-0}" == 1 ]]; then
    echo "ota-release: ABOX_SIGNING_PRIVKEY_B64 unset and ABOX_OTA_REQUIRE_SIGN=1; refusing unsigned release" >&2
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
( cd "$OUT" && sha256sum abox-rs-* ota-meta-*.json > SHA256SUMS )
echo "ota-release: OK -> $OUT"
ls -lh "$OUT"
