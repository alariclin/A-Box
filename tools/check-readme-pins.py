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
# A count token: ASCII or Persian digits, optionally grouped by
# comma / U+066C / space. Single-digit counts are valid tokens.
COUNT_RE = re.compile(r"(?<![0-9\u06f0-\u06f9,\u066c])[0-9\u06f0-\u06f9](?:[0-9\u06f0-\u06f9,\u066c ]*[0-9\u06f0-\u06f9])?(?![0-9\u06f0-\u06f9,\u066c])")
IMAGE_RE = re.compile(r"(?<![A-Za-z0-9_./-])docs/showcase-[A-Za-z0-9-]+\.png")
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


def is_ancestor(sha, ref):
    return subprocess.run(
        ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", sha, ref],
        capture_output=True).returncode == 0


def count_tokens(line):
    """(raw, value) for each number token on the line."""
    out = []
    for m in COUNT_RE.finditer(line):
        raw = m.group(0)
        digits = raw.translate(str.maketrans("۰۱۲۳۴۵۶۷۸۹", "0123456789"))
        digits = re.sub(r"[,٬ ]", "", digits)
        out.append((raw, int(digits)))
    return out


def validate(pin, count, pin_stale_ok, base):
    errors, warnings = [], []
    for fname, lang in READMES.items():
        text = (ROOT / fname).read_text(encoding="utf-8")
        pins = PIN_RE.findall(text)
        if len(pins) != 1:
            errors.append(f"{fname}: expected exactly 1 install.sh pin, found {len(pins)}")
        else:
            readme_pin = pins[0][1]
            # Ancestor-check the pin the README actually references
            # (checking the expected pin is a tautology: it is
            # derived from HEAD history). A deleted-branch or
            # PR-only SHA must fail even when a stale pin is only
            # a warning in --base mode.
            if not is_ancestor(readme_pin, "HEAD"):
                errors.append(
                    f"{fname}: pin {readme_pin} is not an ancestor of HEAD "
                    "(unreachable after squash?)")
            elif base and set(base) != {"0"} and not is_ancestor(readme_pin, base):
                errors.append(
                    f"{fname}: pin {readme_pin} is not an ancestor of base {base} "
                    "(not on main; unreachable after squash?)")
            elif readme_pin != pin:
                msg = f"{fname}: pin {readme_pin} != expected {pin}"
                (warnings if pin_stale_ok else errors).append(msg)
        want = fmt_count(count, lang)
        sni_lines = [ln for ln in text.splitlines() if "sni-candidates" in ln]
        # Exact token equality, not substring: count 20 must not
        # pass against a README saying 120 or 1,200.
        if len(sni_lines) != 1 or (want, count) not in count_tokens(sni_lines[0]):
            errors.append(f"{fname}: SNI count {want!r} not on the sni-candidates line")
        # Exactly this language's five images, each once: extra,
        # duplicate or other-language references fail.
        expected_images = [f"docs/showcase-{scene}-{lang}.png" for scene in SCENES]
        found_images = IMAGE_RE.findall(text)
        if sorted(found_images) != sorted(expected_images):
            errors.append(
                f"{fname}: showcase images {sorted(found_images)} != "
                f"expected {sorted(expected_images)}")
        for rel in expected_images:
            img = ROOT / rel
            if not img.is_file() or img.read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
                errors.append(f"{rel}: missing or not a PNG")
    return errors, warnings


def main():
    write = "--write" in sys.argv[1:]
    base = None
    if "--base" in sys.argv:
        base = sys.argv[sys.argv.index("--base") + 1]
    pin, count = expected_pin(), sni_count()
    pin_stale_ok = False
    if base and set(base) != {"0"}:
        changed = subprocess.run(
            ["git", "-C", str(ROOT), "diff", "--name-only", base, "HEAD", "--", "install.sh"],
            capture_output=True, text=True).stdout.strip()
        pin_stale_ok = bool(changed)
    if write:
        # expected_pin() only sees committed blobs; rewriting pins
        # while install.sh has uncommitted changes would pin a
        # blob that is about to change. Refuse until committed.
        dirty = git("status", "--porcelain", "--", "install.sh")
        if dirty:
            print("::error::install.sh has uncommitted changes; commit it "
                  "before --write re-pins the READMEs")
            return 1
        for fname, lang in READMES.items():
            path = ROOT / fname
            text = path.read_text(encoding="utf-8")
            new = PIN_RE.sub(lambda m: m.group(1) + pin + m.group(3), text)
            want = fmt_count(count, lang)
            out = []
            for ln in new.splitlines(keepends=True):
                if "sni-candidates" in ln:
                    ln = COUNT_RE.sub(want, ln, count=1)
                out.append(ln)
            new = "".join(out)
            if new != text:
                path.write_text(new, encoding="utf-8")
                print(f"{fname}: rewritten (pin {pin[:7]}, count {want})")
    # Validate (again, after --write): errors the rewrite cannot
    # fix -- missing images, multiple pins, missing sni line --
    # must still fail instead of being masked by --write.
    errors, warnings = validate(pin, count, pin_stale_ok, base)
    for w in warnings:
        print(f"::warning::{w} (install.sh changed in this PR; re-pin after merge)")
    if errors:
        for e in errors:
            print(f"::error::{e}")
        if not write:
            print("hint: run `python3 tools/check-readme-pins.py --write` and commit the result")
        return 1
    print(f"OK: pin {pin} in 6 READMEs, SNI count {count} formatted per language, "
          f"30 showcase images present and referenced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
