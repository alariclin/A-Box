#!/usr/bin/env bash
# Regression fixtures for Neon C/H H-01 + H-15.
# Local only: ephemeral Ed25519 key, file:// release fixture,
# fake PATH (python3/openssl selectively absent), no network.
set -u
cd "$(dirname "$0")/.." || exit 1
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAIL=0
check() { # $1=label $2=rc
  if [[ "$2" == 0 ]]; then echo "PASS $1"; else echo "FAIL $1"; FAIL=1; fi
}

for tool in python3 openssl jq curl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "SKIP test-neon-ch: $tool missing"; exit 0; }
done

case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) echo "SKIP test-neon-ch: unsupported arch $(uname -m)"; exit 0 ;;
esac

# --- H-01 fixture: signed meta + fake binary -------------------
mkdir -p "$WORK/release" "$WORK/release-tampered" "$WORK/tmp"
cat > "$WORK/release/abox-rs-0.1.999-$ARCH" <<'BIN'
#!/bin/sh
echo neon-ch-fixture-ran
BIN
chmod +x "$WORK/release/abox-rs-0.1.999-$ARCH"
openssl genpkey -algorithm ED25519 -out "$WORK/test-key.pem" >/dev/null 2>&1 || exit 1
chmod 600 "$WORK/test-key.pem"
PUB_B64="$(openssl pkey -in "$WORK/test-key.pem" -pubout -outform DER 2>/dev/null \
  | tail -c 32 | openssl base64 -e -A)"
[[ ${#PUB_B64} == 44 ]] || { echo "FAIL derive test pubkey"; exit 1; }
EPOCH="$(sed -n "s/^ABOX_BUILD_EPOCH=//p" install.sh | head -n 1)"
[[ "$EPOCH" =~ ^[0-9]+$ ]] || { echo "FAIL read ABOX_BUILD_EPOCH"; exit 1; }
EPOCH=$((EPOCH + 1))
python3 scripts/ota-meta.py mint \
  --pkg "$WORK/release/abox-rs-0.1.999-$ARCH" --arch "$ARCH" \
  --version 0.1.999 --build neon-ch-fixture --build-epoch "$EPOCH" \
  --seq "$EPOCH" --expires $(( $(date +%s) + 86400 )) \
  --out "$WORK/meta.unsigned.json" >/dev/null || exit 1
python3 scripts/ota-meta.py sign --meta "$WORK/meta.unsigned.json" \
  --key-file "$WORK/test-key.pem" --expect-pubkey-b64 "$PUB_B64" \
  --out "$WORK/release/ota-meta-$ARCH.json" >/dev/null || exit 1
cp "$WORK/release/abox-rs-0.1.999-$ARCH" "$WORK/release-tampered/"
python3 - "$WORK/release/ota-meta-$ARCH.json" "$WORK/release-tampered/ota-meta-$ARCH.json" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1], encoding="utf-8"))
sig = meta["signature"]
meta["signature"] = ("B" if sig[0] != "B" else "A") + sig[1:]
json.dump(meta, open(sys.argv[2], "w", encoding="utf-8"), sort_keys=True)
PY

# install.sh copy trusting only the ephemeral test key.
python3 - install.sh "$WORK/install-test.sh" "$PUB_B64" <<'PY'
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
out, n = re.subn(r"'release-2026:[^']*'", f"'test:{sys.argv[3]}'", src, count=1)
assert n == 1, "signing pubkey entry not found"
open(sys.argv[2], "w", encoding="utf-8").write(out)
PY

# Fake PATH: every tool install.sh needs except python3; openssl
# only in the with-openssl variant.
make_path() { # $1=dir $2=with-openssl(0/1)
  mkdir -p "$1"
  local tool src
  for tool in uname mktemp curl sed grep head awk wc tr cat sha256sum \
              mkdir chmod mv cp rm date id dirname basename tail stat; do
    src="$(command -v "$tool")" && ln -s "$src" "$1/$tool"
  done
  if [[ "$2" == 1 ]]; then ln -s "$(command -v openssl)" "$1/openssl"; fi
}
make_path "$WORK/path-openssl" 1
make_path "$WORK/path-bare" 0

run_install() { # $1=pathdir $2=release $3=installdir $4=opt-in(0/1)
  local envs=(PATH="$1" HOME="$WORK/home" TMPDIR="$WORK/tmp"
              ABOX_OTA_BASE_URL="file://$2" ABOX_INSTALL_DIR="$3")
  [[ "$4" == 1 ]] && envs+=(ABOX_ALLOW_UNVERIFIED_META=1)
  env -i "${envs[@]}" /bin/bash "$WORK/install-test.sh" 2>&1
}
mkdir -p "$WORK/home"

out="$(run_install "$WORK/path-openssl" "$WORK/release" "$WORK/inst1" 0)"; rc=$?
if [[ $rc == 0 && "$out" == *"meta signature verified via openssl (no python3"* \
   && "$out" == *"neon-ch-fixture-ran"* && -x "$WORK/inst1/abox-rs" ]]; then
  check "H01 no-python openssl verify installs" 0
else
  check "H01 no-python openssl verify installs" 1
fi

out="$(run_install "$WORK/path-openssl" "$WORK/release-tampered" "$WORK/inst2" 0)"; rc=$?
if [[ $rc != 0 && "$out" == *"signature verification FAILED"* && ! -e "$WORK/inst2/abox-rs" ]]; then
  check "H01 tampered meta refused without python" 0
else
  check "H01 tampered meta refused without python" 1
fi

out="$(run_install "$WORK/path-bare" "$WORK/release" "$WORK/inst3" 0)"; rc=$?
if [[ $rc != 0 && "$out" == *"refusing unverified meta"* \
   && "$out" == *"ABOX_ALLOW_UNVERIFIED_META=1"* && ! -e "$WORK/inst3/abox-rs" ]]; then
  check "H01 unverifiable meta fail-closed by default" 0
else
  check "H01 unverifiable meta fail-closed by default" 1
fi

out="$(run_install "$WORK/path-bare" "$WORK/release" "$WORK/inst4" 1)"; rc=$?
if [[ $rc == 0 && "$out" == *"explicit compatibility opt-in"* \
   && "$out" == *"neon-ch-fixture-ran"* && -x "$WORK/inst4/abox-rs" ]]; then
  check "H01 explicit opt-in compatibility path" 0
else
  check "H01 explicit opt-in compatibility path" 1
fi

# --- H-15: paginated asset lists merge every page --------------
# Page 1 carries SHA256SUMS; page 2 does not. The old
# --paginate-without---slurp shape judged only the last page.
printf '%s\n%s\n' \
  '[{"name":"SHA256SUMS","digest":"sha256:aa"},{"name":"old.zip","digest":"sha256:bb"}]' \
  '[{"name":"new.zip","digest":"sha256:cc"}]' > "$WORK/pages.json"
jq -s '[.[][] | {name: .name, digest: (.digest // "")}]' \
  "$WORK/pages.json" > "$WORK/assets.json"
jq -e 'any(.[]; .name == "SHA256SUMS") and any(.[]; .name == "new.zip")' \
  "$WORK/assets.json" >/dev/null
check "H15 slurp fixture keeps page-1 asset" $?
grep -q -- '--paginate --slurp' scripts/verify-publish-gate.sh \
  && grep -qF '[.[][] | {name: .name' scripts/verify-publish-gate.sh
check "H15 verify-publish-gate uses slurp merge" $?
grep -q -- '--paginate --slurp' scripts/prune-core-mirror.sh \
  && grep -qF '[.[][] | {id: .id, name: .name' scripts/prune-core-mirror.sh
check "H15 prune-core-mirror uses slurp merge" $?

# --- H-15: signing secret isolation by job ---------------------
python3 - .github/workflows/ota-release.yml <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
assert sum(1 for l in text.splitlines() if l.strip() == "environment: signing") == 1, "signing env must appear once"
jobs = {}
current = None
for line in text.splitlines():
    m = re.match(r"^  ([a-z][a-z0-9_-]*):\s*$", line)
    if m:
        current = m.group(1)
        jobs[current] = []
    elif current is not None:
        jobs[current].append(line)
jobs = {k: "\n".join(v) for k, v in jobs.items()}
assert {"build", "sign", "publish"} <= set(jobs), jobs.keys()
assert "environment:" not in jobs["build"], "build must have no environment"
assert "secrets." not in jobs["build"], "build must not see secrets"
assert "--allow-unsigned" in jobs["build"]
assert "needs: build" in jobs["sign"]
assert "environment: signing" in jobs["sign"]
assert "secrets.ABOX_SIGNING_PRIVKEY_B64_ENV" in jobs["sign"]
assert "cargo" not in jobs["sign"], "sign job must not build"
assert "needs: sign" in jobs["publish"]
assert "environment:" not in jobs["publish"], "publish must leave signing env"
assert "secrets." not in jobs["publish"], "publish must not see secrets"
PY
check "H15 ota-release build/sign/publish isolation" $?

exit "$FAIL"
