#!/usr/bin/env python3
"""Workflow regression gates (Neon v208 M01/M02/M03, L3, S3).

Text-level invariants for .github/workflows/*.yml:
- M01: SNI dry_run must compare the string explicitly; the
  ${SNI_DRY_RUN:+--dry-run} form expands for "false" too.
- M02: the one-off sign-wallos workflow stays deleted
  (update-mirrors signs + re-verifies SHA256SUMS itself).
- M03: the signing private key is read from the environment,
  never passed in argv, and every temp key file gets an EXIT
  trap shred (failure/cancel paths included).
- L3: publish steps use !cancelled(), not always().
- S3: OTA asset listing paginates (gh api --paginate).
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
WF = ROOT / ".github" / "workflows"
failures = []


def check(cond, msg):
    if not cond:
        failures.append(msg)


texts = {p.name: p.read_text(encoding="utf-8") for p in WF.glob("*.yml")}

# M01
sni = texts.get("refresh-sni-library.yml", "")
sni_code = "\n".join(
    line for line in sni.splitlines() if not line.lstrip().startswith("#"))
check("${SNI_DRY_RUN:+" not in sni_code, "M01: ${SNI_DRY_RUN:+...} is back")
check('[[ "$SNI_DRY_RUN" == "true" ]]' in sni,
      "M01: explicit SNI_DRY_RUN == true comparison missing")
# Shell semantics fixture: false must not yield --dry-run.
import subprocess
out = subprocess.run(
    ["bash", "-c",
     'for v in true false ""; do a=(); '
     '[[ "$v" == "true" ]] && a=(--dry-run); echo "$v:${a[*]}"; done'],
    capture_output=True, text=True)
check(out.stdout.splitlines() == ["true:--dry-run", "false:", ":"],
      f"M01: dry-run arg logic wrong: {out.stdout!r}")

# M02
check("sign-wallos-sha256sums.yml" not in texts,
      "M02: one-off sign-wallos workflow is back")
check("SHA256SUMS.sig" in texts.get("update-mirrors.yml", ""),
      "M02: update-mirrors no longer signs SHA256SUMS")

# M03
for name, text in texts.items():
    check('"$ABOX_SIGNING_PRIVKEY_B64" >' not in text
          and "' \"$ABOX_SIGNING_PRIVKEY_B64\"" not in text,
          f"M03: {name} passes the private key in argv")
    keys = text.count('SIGN_KEY_FILE="$(mktemp /tmp/abox-sign-priv.')
    traps = len(re.findall(
        r"trap 'shred -u \"\$SIGN_KEY_FILE\".*' EXIT", text))
    check(traps >= keys,
          f"M03: {name} has {keys} temp key files but {traps} EXIT traps")

# L3
mirrors = texts.get("update-mirrors.yml", "")
check("if: always()" not in mirrors,
      "L3: update-mirrors publish step uses always() again")
check(mirrors.count("!cancelled() &&") >= 2,
      "L3: publish steps lost their !cancelled() gate")

# S3
ota = texts.get("ota-release.yml", "")
check("gh api --paginate" in ota, "S3: OTA asset listing not paginated")
check(".assets[].name" not in ota,
      "S3: OTA listing uses the truncated embedded assets page")

if failures:
    for f in failures:
        print(f"FAIL: {f}", file=sys.stderr)
    sys.exit(1)
print("workflow gates ok")
