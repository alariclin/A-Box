#!/usr/bin/env python3
"""Gate: README install.sh pins, SNI candidate counts, showcase images.

Pin definition: the newest commit reachable from HEAD that touched
install.sh (`git log -n1 --format=%H -- install.sh`). Note TREESAME
history simplification: a merge commit that is TREESAME to one parent
for install.sh is skipped, so the pin lands on the branch commit that
actually changed the file -- which is exactly the commit whose
install.sh blob must equal HEAD's. Both facts are asserted: pin ==
latest-touching commit AND blob(pin:install.sh) == blob(HEAD:install.sh).
A stale-but-blob-identical pin therefore fails (deterministic re-pin),
and a pin whose install.sh differs from HEAD always fails.

Counts: non-blank, non-comment lines of data/sni-candidates.txt,
formatted per language: en/zh/zh-tw/ja comma groups, ru space groups,
fa Persian digits with U+066C separator.

Images: each README must reference exactly its five docs/showcase-*.png
files, each existing with a PNG signature. (Generation is NOT gated:
the screenshots carry virtualised fixture data that a live run cannot
reproduce byte-for-byte; see docs note in the workflow.)

Usage: check-readme-pins.py [--write] [--base SHA]
--write rewrites the six pins and six counts in place (local re-pin).
--base (PR mode): if install.sh changed vs base, a stale pin is a
warning, not an error -- the pin must name a commit on main, and the
squash-merge SHA does not exist until the PR lands. The strict check
then runs on the push to main and stays red until the re-pin lands.
The pin must also be an ancestor of HEAD, so a pin naming a deleted
branch commit (unreachable after squash) fails instead of 404ing.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
READMES = {  # file -> language tag used in showcase image names
    "README.md": "en",
    "README-zh.md": "zh",
    "README-zh-tw.md": "zh-tw",
    "README-ja.md": "ja",
    "README-ru.md": "ru",
    "README-fa.md": "fa",
}
SCENES = ["menu", "toolbox", "more-protocols", "xhttp-cdn", "cn-block"]
PIN_RE = re.compile(r"(raw\.githubusercontent\.com/[^/\s]+/[^/\s]+/)([0-9a-f]{40})(/install\.sh)")
FA_DIGITS = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args],
                          capture_output=True, text=True, check=True).stdout.strip()


def expected_pin():
    pin = git("log", "-n1", "--format=%H", "--", "install.sh")
    if not re.fullmatch(r"[0-9a-f]{40}", pin):
        sys.exit(f"::error::cannot resolve install.sh pin: {pin!r}")
    if git("rev-parse", f"{pin}:install.sh") != git("rev-parse", "HEAD:install.sh"):
        sys.exit("::error::pin commit install.sh blob != HEAD blob")
    return pin


def sni_count():
    lines = (ROOT / "data/sni-candidates.txt").read_text(encoding="utf-8").splitlines()
    return sum(1 for ln in lines if ln.strip() and not ln.lstrip().startswith("#"))


def fmt_count(n, lang):
    grouped = f"{n:,}"
    if lang == "ru":
        return grouped.replace(",", " ")
    if lang == "fa":
        return grouped.replace(",", "٬").translate(FA_DIGITS)
    return grouped


def main():
    write = "--write" in sys.argv[1:]
    base = None
    if "--base" in sys.argv:
        base = sys.argv[sys.argv.index("--base") + 1]
    pin, count = expected_pin(), sni_count()
    errors, warnings = [], []
    pin_stale_ok = False
    if base and set(base) != {"0"}:
        changed = subprocess.run(
            ["git", "-C", str(ROOT), "diff", "--name-only", base, "HEAD", "--", "install.sh"],
            capture_output=True, text=True).stdout.strip()
        pin_stale_ok = bool(changed)
    anc = subprocess.run(["git", "-C", str(ROOT), "merge-base", "--is-ancestor", pin, "HEAD"])
    if anc.returncode != 0:
        errors.append(f"pin {pin} is not an ancestor of HEAD (unreachable after squash?)")
    for fname, lang in READMES.items():
        path = ROOT / fname
        text = path.read_text(encoding="utf-8")
        pins = PIN_RE.findall(text)
        if len(pins) != 1:
            errors.append(f"{fname}: expected exactly 1 install.sh pin, found {len(pins)}")
        elif pins[0][1] != pin:
            msg = f"{fname}: pin {pins[0][1]} != expected {pin}"
            (warnings if pin_stale_ok else errors).append(msg)
        want = fmt_count(count, lang)
        sni_lines = [ln for ln in text.splitlines() if "sni-candidates" in ln]
        if len(sni_lines) != 1 or want not in sni_lines[0]:
            errors.append(f"{fname}: SNI count {want!r} not on the sni-candidates line")
        for scene in SCENES:
            rel = f"docs/showcase-{scene}-{lang}.png"
            if rel not in text:
                errors.append(f"{fname}: missing image reference {rel}")
            img = ROOT / rel
            if not img.is_file() or img.read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
                errors.append(f"{rel}: missing or not a PNG")
        if write:
            new = PIN_RE.sub(lambda m: m.group(1) + pin + m.group(3), text)
            # Replace only the count token on the sni-candidates line.
            out = []
            for ln in new.splitlines(keepends=True):
                if "sni-candidates" in ln:
                    ln = re.sub(r"[\d۰-۹][\d۰-۹,٬ ]*\d", want, ln, count=1)
                out.append(ln)
            new = "".join(out)
            if new != text:
                path.write_text(new, encoding="utf-8")
                print(f"{fname}: rewritten (pin {pin[:7]}, count {want})")
    for w in warnings:
        print(f"::warning::{w} (install.sh changed in this PR; re-pin after merge)")
    if errors and not write:
        for e in errors:
            print(f"::error::{e}")
        print("hint: run `python3 tools/check-readme-pins.py --write` and commit the result")
        return 1
    print(f"OK: pin {pin} in 6 READMEs, SNI count {count} formatted per language, "
          f"30 showcase images present and referenced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
