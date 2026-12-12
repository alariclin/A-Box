#!/usr/bin/env python3
"""Release-metadata CI gate: build epoch, signing pubkey, shebangs.

Three checks, each fail-closed (exit 1 on any violation, 2 on
checker error):

1. ABOX_BUILD / ABOX_BUILD_EPOCH monotonicity.  The single source
   is src/01-bootstrap.sh; install.sh must carry the identical pair
   (the rebuild+cmp gate also covers this, but the pair is checked
   here directly so a stale install.sh is named, not just diffed).
   Format: ABOX_BUILD='YYYY-MM-DD-<slug>-v<rev>' with a real
   calendar date not more than 2 days in the future (timezone
   slack), ABOX_BUILD_EPOCH == YYYYMMDD<rev> exactly.  Against git
   history: when a base ref is available (env ABOX_CI_BASE_REF,
   else origin/main, else main) the epoch must be >= the base
   ref's epoch, and strictly greater when src/ or install.sh
   differs from the base ref -- a shipped code change without an
   epoch bump breaks OTA direction checks on installed copies.
   When no base ref exists (shallow clone), the build date must
   not predate the HEAD commit date.

2. Signing pubkey single source of truth.  The canonical key is
   the release-2026 entry of ABOX_SIGNING_PUBKEYS in
   src/01-bootstrap.sh.  Every anchor-shaped copy across src/,
   .github/workflows/, scripts/ and mirrors/SIGNING_PUBKEYS
   (expected_pub=, _mirror_pubkey_b64=, ABOX_SIGNING_PUBKEY_B64:,
   ANCHOR_PUBKEY_B64=, ${ABOX_TRUSTED_PUBKEY_B64:-...},
   b64decode("...") verify-key construction, release-2026:...)
   must equal the canonical key, and every file that is known to
   carry an anchor must still carry at least one.  Test-vector
   keys in the self-test are not anchor-shaped and are ignored.

3. Shebang whitelist.  Every #! line in install.sh, build.sh,
   src/*.sh and scripts/*.{sh,py} -- including heredoc-generated
   scripts, which run on the VPS -- must be one of the whitelisted
   interpreters, and install.sh / build.sh / scripts/* must start
   with a whitelisted shebang on line 1.  src/ modules are
   fragments (no line-1 shebang except the 00-header block, which
   build.sh turns into install.sh line 1).

Usage: python3 scripts/ci-check-metadata.py [--verbose]
Run from the repository root.
"""

import datetime
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path.cwd()

SHEBANG_WHITELIST = {
    "#!/bin/bash",
    "#!/usr/bin/env bash",
    "#!/bin/sh",
    "#!/sbin/openrc-run",
    "#!/usr/bin/env python3",
}

# Files that must each carry at least one anchor copy of the
# canonical pubkey.  Update this list in the same commit that
# legitimately adds/removes an anchor site (key rotation included).
PUBKEY_ANCHOR_FILES = [
    "src/01-bootstrap.sh",
    "mirrors/SIGNING_PUBKEYS",
    ".github/workflows/sign-core-mirror-metadata.yml",
    ".github/workflows/sign-wallos-sha256sums.yml",
    ".github/workflows/update-core-mirror.yml",
    ".github/workflows/update-geo-mirror.yml",
    ".github/workflows/update-mirrors.yml",
    "scripts/verify-core-mirror-live.sh",
    "scripts/verify-publish-gate.sh",
]

_B64 = r"([A-Za-z0-9+/]{43}=)"
ANCHOR_RES = [
    re.compile(r"expected_pub=[\"']" + _B64),
    re.compile(r"_mirror_pubkey_b64=[\"']" + _B64),
    re.compile(r"ABOX_SIGNING_PUBKEY_B64:\s*[\"']?" + _B64),
    re.compile(r"ANCHOR_PUBKEY_B64=[\"']" + _B64),
    re.compile(r"ABOX_TRUSTED_PUBKEY_B64:-" + _B64),
    re.compile(r"b64decode\(\"" + _B64 + r"\""),
    re.compile(r"(?m)^release-2026:" + _B64 + r"$"),
    re.compile(r"'release-2026:" + _B64 + r"'"),
]

BUILD_RE = re.compile(
    r"^ABOX_BUILD='(\d{4})-(\d{2})-(\d{2})-[A-Za-z0-9][A-Za-z0-9-]*"
    r"-v(\d+)'$", re.M)
EPOCH_RE = re.compile(r"^ABOX_BUILD_EPOCH=(\d+)$", re.M)
CANONICAL_RE = re.compile(r"'release-2026:" + _B64 + r"'")


def git(*args):
    r = subprocess.run(["git", *args], capture_output=True,
                       text=True, cwd=ROOT)
    return r.returncode, r.stdout.strip()


def parse_build(text, where, errors):
    mb = BUILD_RE.search(text)
    me = EPOCH_RE.search(text)
    if not mb or not me:
        errors.append(f"{where}: ABOX_BUILD/ABOX_BUILD_EPOCH pair "
                      f"not found in the required format")
        return None
    y, mo, d, rev = (int(mb.group(i)) for i in (1, 2, 3, 4))
    epoch = me.group(1)
    try:
        build_date = datetime.date(y, mo, d)
    except ValueError:
        errors.append(f"{where}: ABOX_BUILD date {y}-{mo:02d}-{d:02d} "
                      f"is not a real calendar date")
        return None
    want_epoch = f"{y:04d}{mo:02d}{d:02d}{rev}"
    if epoch != want_epoch:
        errors.append(f"{where}: ABOX_BUILD_EPOCH={epoch} does not "
                      f"equal date+revision {want_epoch}")
        return None
    today = datetime.datetime.now(datetime.timezone.utc).date()
    if build_date > today + datetime.timedelta(days=2):
        errors.append(f"{where}: ABOX_BUILD date {build_date} is "
                      f"more than 2 days in the future (today UTC "
                      f"{today})")
        return None
    return build_date, int(epoch)


def check_build_epoch(errors, verbose):
    src = (ROOT / "src/01-bootstrap.sh").read_text(encoding="utf-8")
    cur = parse_build(src, "src/01-bootstrap.sh", errors)
    if cur is None:
        return
    build_date, epoch = cur
    inst = (ROOT / "install.sh").read_text(encoding="utf-8")
    inst_pair = parse_build(inst, "install.sh", errors)
    if inst_pair is not None and inst_pair != cur:
        errors.append(f"install.sh build pair {inst_pair} != "
                      f"src/01-bootstrap.sh {cur}; run bash build.sh")

    import os
    base = None
    for cand in [os.environ.get("ABOX_CI_BASE_REF"),
                 "origin/main", "main"]:
        if cand and git("rev-parse", "--verify", "--quiet",
                        cand + "^{commit}")[0] == 0:
            base = cand
            break
    if base is None:
        rc, head_date = git("log", "-1", "--format=%cs", "HEAD")
        if rc == 0 and head_date:
            hd = datetime.date.fromisoformat(head_date)
            if build_date < hd:
                errors.append(
                    f"no base ref available and ABOX_BUILD date "
                    f"{build_date} predates HEAD commit date {hd}; "
                    f"bump ABOX_BUILD/ABOX_BUILD_EPOCH")
            elif verbose:
                print(f"  build epoch {epoch}: no base ref, date "
                      f"{build_date} >= HEAD {hd}")
        return
    rc, base_src = git("show", f"{base}:src/01-bootstrap.sh")
    if rc != 0:
        errors.append(f"cannot read src/01-bootstrap.sh at {base}")
        return
    base_pair = parse_build(base_src, f"{base}:src/01-bootstrap.sh",
                            errors)
    if base_pair is None:
        return
    base_epoch = base_pair[1]
    if epoch < base_epoch:
        errors.append(f"ABOX_BUILD_EPOCH {epoch} goes backwards vs "
                      f"{base} ({base_epoch})")
        return
    # Code changed vs base => epoch must strictly increase, or OTA
    # direction checks cannot tell the new build from the old one.
    rc, _ = git("diff", "--quiet", base, "--", "src", "install.sh")
    code_changed = (rc != 0)
    if not code_changed:
        # Uncommitted working-tree changes count too (local runs).
        rc2, _ = git("diff", "--quiet", "--", "src", "install.sh")
        code_changed = (rc2 != 0)
    if code_changed and epoch == base_epoch:
        errors.append(
            f"src/ or install.sh changed vs {base} but "
            f"ABOX_BUILD_EPOCH is unchanged ({epoch}); bump "
            f"ABOX_BUILD/ABOX_BUILD_EPOCH in src/01-bootstrap.sh "
            f"and run bash build.sh")
    elif verbose:
        print(f"  build epoch {epoch} vs {base} {base_epoch} "
              f"(code_changed={code_changed})")


def check_pubkey(errors, verbose):
    src = (ROOT / "src/01-bootstrap.sh").read_text(encoding="utf-8")
    m = CANONICAL_RE.search(src)
    if not m:
        errors.append("src/01-bootstrap.sh: canonical "
                      "release-2026 pubkey entry not found")
        return
    canonical = m.group(1)
    scan = []
    for pat in ("src/*.sh", ".github/workflows/*.yml",
                "scripts/*.sh", "scripts/*.py"):
        scan.extend(sorted(ROOT.glob(pat)))
    scan.append(ROOT / "mirrors/SIGNING_PUBKEYS")
    found_in = {}
    total = 0
    for path in scan:
        if not path.is_file():
            continue
        rel = str(path.relative_to(ROOT))
        text = path.read_text(encoding="utf-8", errors="replace")
        for rx in ANCHOR_RES:
            for hit in rx.finditer(text):
                total += 1
                found_in.setdefault(rel, 0)
                found_in[rel] += 1
                if hit.group(1) != canonical:
                    line = text[:hit.start()].count("\n") + 1
                    errors.append(
                        f"{rel}:{line}: pubkey anchor "
                        f"{hit.group(1)} != canonical {canonical} "
                        f"(src/01-bootstrap.sh ABOX_SIGNING_PUBKEYS)")
    for rel in PUBKEY_ANCHOR_FILES:
        if found_in.get(rel, 0) == 0:
            errors.append(f"{rel}: no pubkey anchor found; every "
                          f"known anchor file must carry the "
                          f"canonical key (update "
                          f"PUBKEY_ANCHOR_FILES if this removal is "
                          f"intentional)")
    if verbose:
        print(f"  pubkey anchors: {total} copies in "
              f"{len(found_in)} files, canonical {canonical}")


def check_shebangs(errors, verbose):
    files = [ROOT / "install.sh", ROOT / "build.sh"]
    files += sorted(ROOT.glob("src/*.sh"))
    files += sorted(ROOT.glob("scripts/*.sh"))
    files += sorted(ROOT.glob("scripts/*.py"))
    count = 0
    for path in files:
        if not path.is_file():
            errors.append(f"{path.relative_to(ROOT)}: missing")
            continue
        rel = str(path.relative_to(ROOT))
        lines = path.read_text(encoding="utf-8",
                               errors="replace").splitlines()
        if rel == "install.sh" or rel == "build.sh" or \
                rel.startswith("scripts/"):
            first = lines[0].strip() if lines else ""
            if first not in SHEBANG_WHITELIST:
                errors.append(f"{rel}:1: first line {first!r} is "
                              f"not a whitelisted shebang")
        for i, ln in enumerate(lines, 1):
            if ln.startswith("#!"):
                count += 1
                if ln.strip() not in SHEBANG_WHITELIST:
                    errors.append(
                        f"{rel}:{i}: shebang {ln.strip()!r} not in "
                        f"whitelist {sorted(SHEBANG_WHITELIST)}")
    if verbose:
        print(f"  shebangs: {count} #! lines, all whitelisted"
              if not errors else f"  shebangs: {count} #! lines")


def main(argv):
    verbose = "--verbose" in argv
    if not (ROOT / "src/01-bootstrap.sh").is_file():
        print("ERROR: run from the repository root", file=sys.stderr)
        return 2
    errors = []
    check_build_epoch(errors, verbose)
    check_pubkey(errors, verbose)
    check_shebangs(errors, verbose)
    if errors:
        print("METADATA GATE FAILED:")
        for e in errors:
            print(f"  ERROR: {e}")
        return 1
    print("OK: metadata gate passed (build epoch monotonic, "
          "pubkey anchors consistent, shebangs whitelisted)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
