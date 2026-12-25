#!/bin/bash
# CORE-VERSIONS completeness gate (R1-19-F02).
# Usage: verify-core-versions-gate.sh [verified-dir] (default: verified)
# The publish job previously checked only the 5 version tags, so a
# list missing an asset record, a record pointing at a missing file,
# or a file with no record was still signed and published. This gate
# runs BEFORE signing and fails closed on all three gaps:
#  1. Completeness: every required key present and non-empty.
#  2. Forward: every asset record points at a file in the dir.
#  3. Reverse: every non-metadata file is referenced by a record.
# DS13-F6/F7: strict parse -- duplicate/unknown/malformed lines are
# rejected, asset values must be plain basenames (no ../ escape, no
# metadata names), and reverse coverage counts asset records only.
# Exit 0 on pass, 1 with an ERROR line on any gap.
set -euo pipefail
dir="${1:-verified}"
[[ -f "$dir/CORE-VERSIONS" ]] || { echo "ERROR: $dir/CORE-VERSIONS missing"; exit 1; }
python3 -I - "$dir" <<'PYEOF'
import os, re, sys
d = sys.argv[1]
required = "schema updated_at_utc Xray Xray-amd64 Xray-arm64 sing-box sing-box-amd64-glibc sing-box-amd64-musl sing-box-arm64-glibc sing-box-arm64-musl Hysteria Hysteria-amd64 Hysteria-arm64 Shadowsocks Shadowsocks-x86_64-gnu Shadowsocks-x86_64-musl Shadowsocks-aarch64-gnu Shadowsocks-aarch64-musl cloudflared cloudflared-amd64 cloudflared-arm64 wgcf wgcf-amd64 wgcf-arm64".split()
assets = "Xray-amd64 Xray-arm64 sing-box-amd64-glibc sing-box-amd64-musl sing-box-arm64-glibc sing-box-arm64-musl Hysteria-amd64 Hysteria-arm64 Shadowsocks-x86_64-gnu Shadowsocks-x86_64-musl Shadowsocks-aarch64-gnu Shadowsocks-aarch64-musl cloudflared-amd64 cloudflared-arm64 wgcf-amd64 wgcf-arm64".split()
def fail(msg):
    print(f"ERROR: {msg}"); sys.exit(1)
seen = {}
for line in open(os.path.join(d, "CORE-VERSIONS"), encoding="utf-8").read().splitlines():
    if not re.fullmatch(r"[A-Za-z0-9_-]+=[^=\s]+", line):
        fail(f"malformed CORE-VERSIONS line: {line!r}")
    k, v = line.split("=", 1)
    if k in seen:
        fail(f"duplicate CORE-VERSIONS key: {k}")
    seen[k] = v
unknown = sorted(set(seen) - set(required))
if unknown:
    fail(f"unknown CORE-VERSIONS key(s): {','.join(unknown)}")
for key in required:
    if not seen.get(key):
        fail(f"CORE-VERSIONS missing or empty record: {key}")
if seen["schema"] != "1":
    fail(f"CORE-VERSIONS schema is {seen['schema']}, expected 1")
import datetime
try:
    ts = datetime.datetime.strptime(seen["updated_at_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
except ValueError:
    fail("updated_at_utc malformed")
now = datetime.datetime.now(datetime.timezone.utc)
if ts > now + datetime.timedelta(days=1) or ts < now - datetime.timedelta(days=366):
    fail("updated_at_utc out of window")
for core in ("Xray", "sing-box", "Hysteria", "Shadowsocks", "cloudflared", "wgcf"):
    ver = seen[core].removeprefix("app/").removeprefix("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
        fail(f"{core} version malformed: {seen[core]}")
referenced = set()
for key in assets:
    val = seen[key]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", val) or ".." in val:
        fail(f"CORE-VERSIONS record {key}={val} is not a plain asset basename")
    if val in ("CORE-VERSIONS", "SHA256SUMS", "SHA256SUMS.incoming") or val.endswith(".sig"):
        fail(f"CORE-VERSIONS record {key}={val} points at a metadata file")
    path = os.path.join(d, val)
    if os.path.islink(path) or not os.path.isfile(path):
        fail(f"CORE-VERSIONS record {key}={val} has no regular file in {d}/")
    if val in referenced:
        fail(f"asset file {val} referenced by multiple slots")
    referenced.add(val)
for base in sorted(os.listdir(d)):
    path = os.path.join(d, base)
    if os.path.islink(path):
        fail(f"symlink in verified dir: {base}")
    if os.path.isdir(path):
        fail(f"subdirectory in verified dir: {base}")
    if not os.path.isfile(path):
        continue
    if base in ("CORE-VERSIONS", "SHA256SUMS", "SHA256SUMS.incoming") or base.endswith(".sig"):
        continue
    if base not in referenced:
        fail(f"file {base} in {d}/ has no CORE-VERSIONS record")
print("OK: CORE-VERSIONS complete (forward + reverse coverage pass)")
PYEOF
