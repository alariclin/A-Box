#!/usr/bin/env bash
# Fixture for prune-core-mirror.sh self-healing (final batch):
# a re-run whose old manifest is already pruned must still delete
# superseded live assets, and an empty plan must still verify_final.
# Uses a fake `gh` on PATH; no network, no real Release touched.
set -u
cd "$(dirname "$0")/.." || exit 1
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
FAIL=0
check() { # $1=label $2=rc
  if [[ "$2" == 0 ]]; then echo "PASS $1"; else echo "FAIL $1"; FAIL=1; fi
}

# --- fake gh -------------------------------------------------------------
# State: $GH_STATE/assets.tsv lines "id<TAB>name<TAB>sha256hex"
#        $GH_STATE/CORE-VERSIONS (served by release download)
cat > "$WORK/bin/gh" <<'GH'
#!/usr/bin/env bash
set -u
case "${1:-} ${2:-}" in
  "api repos/test/repo/releases/tags/core-binaries")
    echo 4242 ;;
  "api repos/test/repo/releases/4242/assets?per_page=100")
    python3 - "$GH_STATE/assets.tsv" <<'PY'
import json, sys
rows = []
for line in open(sys.argv[1]):
    line = line.rstrip("\n")
    if not line:
        continue
    i, name, digest = line.split("\t")
    rows.append({"id": int(i), "name": name, "digest": "sha256:" + digest})
print(json.dumps([rows]))  # --paginate --slurp: array of pages
PY
    ;;
  "api -X")
    # gh api -X DELETE repos/test/repo/releases/assets/<id>
    id="${4##*/}"
    grep -vP "^${id}\t" "$GH_STATE/assets.tsv" > "$GH_STATE/assets.new" || true
    mv "$GH_STATE/assets.new" "$GH_STATE/assets.tsv"
    ;;
  "release download")
    dir=""
    while (( $# > 0 )); do
      if [[ "$1" == "--dir" ]]; then dir="$2"; fi
      shift
    done
    cp "$GH_STATE/CORE-VERSIONS" "$dir/CORE-VERSIONS"
    ;;
  *)
    echo "fake gh: unhandled: $*" >&2
    exit 1
    ;;
esac
GH
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH"
export GH_STATE="$WORK/state"
mkdir -p "$GH_STATE"

# --- manifests -----------------------------------------------------------
# All six cores complete; cloudflared current 2026.12.0, residue
# cloudflared-2026.10.2-linux-amd64 still live but absent from both
# manifests (the mid-prune crash state).
python3 - "$WORK" <<'PY'
import hashlib, os, sys
w = sys.argv[1]
slots = {
    "Xray": ("v1.0.0", ["Xray-v1.0.0-linux-64.zip", "Xray-v1.0.0-linux-arm64-v8a.zip"],
             ["amd64", "arm64"]),
    "sing-box": ("v1.0.0", ["sing-box-1.0.0-linux-amd64-glibc.tar.gz",
                            "sing-box-1.0.0-linux-amd64-musl.tar.gz",
                            "sing-box-1.0.0-linux-arm64-glibc.tar.gz",
                            "sing-box-1.0.0-linux-arm64-musl.tar.gz"],
                 ["amd64-glibc", "amd64-musl", "arm64-glibc", "arm64-musl"]),
    "Hysteria": ("app/v1.0.0", ["hysteria-app-v1.0.0-linux-amd64",
                                "hysteria-app-v1.0.0-linux-arm64"],
                 ["amd64", "arm64"]),
    "Shadowsocks": ("v1.0.0", ["shadowsocks-v1.0.0.x86_64-unknown-linux-gnu.tar.xz",
                               "shadowsocks-v1.0.0.x86_64-unknown-linux-musl.tar.xz",
                               "shadowsocks-v1.0.0.aarch64-unknown-linux-gnu.tar.xz",
                               "shadowsocks-v1.0.0.aarch64-unknown-linux-musl.tar.xz"],
                    ["x86_64-gnu", "x86_64-musl", "aarch64-gnu", "aarch64-musl"]),
    "cloudflared": ("2026.12.0", ["cloudflared-2026.12.0-linux-amd64",
                                  "cloudflared-2026.12.0-linux-arm64"],
                    ["amd64", "arm64"]),
    "wgcf": ("1.0.0", ["wgcf_1.0.0_linux_amd64", "wgcf_1.0.0_linux_arm64"],
             ["amd64", "arm64"]),
}
def digest(name):
    return hashlib.sha256(name.encode()).hexdigest()
cv = []
manifest = []
assets = []
aid = 100
for core, (ver, files, slotnames) in slots.items():
    cv.append(f"{core}={ver}")
    for slot, f in zip(slotnames, files):
        cv.append(f"{core}-{slot}={f}")
        manifest.append(f"{digest(f)}  {f}")
        aid += 1
        assets.append(f"{aid}\t{f}\t{digest(f)}")
# residue: superseded cloudflared, live only
residue = "cloudflared-2026.10.2-linux-amd64"
assets.append(f"999\t{residue}\t{digest(residue)}")
open(os.path.join(w, "CORE-VERSIONS"), "w").write("\n".join(cv) + "\n")
open(os.path.join(w, "state", "CORE-VERSIONS"), "w").write("\n".join(cv) + "\n")
open(os.path.join(w, "new-manifest"), "w").write("\n".join(manifest) + "\n")
# old manifest already pruned == new manifest (mid-prune crash re-run)
open(os.path.join(w, "old-manifest"), "w").write("\n".join(manifest) + "\n")
open(os.path.join(w, "state", "assets.tsv"), "w").write("\n".join(assets) + "\n")
PY

run_prune() {
  PRUNE_LOCK_FILE="$WORK/prune.lock" bash scripts/prune-core-mirror.sh \
    --repo test/repo --tag core-binaries \
    --core-versions "$WORK/CORE-VERSIONS" \
    --new-manifest "$WORK/new-manifest" \
    --old-manifest "$WORK/old-manifest" 2>"$WORK/prune.err"
}

# 1. Re-run with pruned old manifest deletes the live residue.
out="$(run_prune)"; rc=$?
[[ $rc == 0 && "$out" == *"DELETE cloudflared-2026.10.2-linux-amd64"* ]] \
  && ! grep -q 'cloudflared-2026.10.2' "$GH_STATE/assets.tsv"
check "prune self-heals from live list" $?

# 2. Empty plan still runs verify_final and succeeds on a clean set.
out="$(run_prune)"; rc=$?
[[ $rc == 0 ]] && grep -q 'final set verified' "$WORK/prune.err"
check "empty plan still verifies final set" $?

# 3. Residue that cannot be planned (replacement digest broken in the
#    live list) makes verify_final fail instead of false success.
python3 - "$GH_STATE/assets.tsv" <<'PY'
import hashlib, sys
p = sys.argv[1]
lines = [l.rstrip("\n") for l in open(p) if l.strip()]
# break the replacement digest so the plan keeps the residue
lines = [l.replace(hashlib.sha256(b"cloudflared-2026.12.0-linux-amd64").hexdigest(),
                   "0" * 64) for l in lines]
residue = "cloudflared-2026.10.2-linux-amd64"
lines.append(f"998\t{residue}\t{hashlib.sha256(residue.encode()).hexdigest()}")
open(p, "w").write("\n".join(lines) + "\n")
PY
out="$(run_prune)"; rc=$?
[[ $rc != 0 ]] && grep -q 'final verification\|verification failed' "$WORK/prune.err" \
  && grep -q 'cloudflared-2026.10.2' "$GH_STATE/assets.tsv" \
  && [[ "$out" != *"DELETE cloudflared-2026.10.2"* ]]
check "unplannable residue fails final verification" $?

exit "$FAIL"
