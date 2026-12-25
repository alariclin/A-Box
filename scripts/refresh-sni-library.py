#!/usr/bin/env python3
"""Re-verify every SNI candidate and keep only the live subset.

Why this exists: the shipped library (4088 hosts, frozen
2026-11-29) was built by expanding synthetic subdomain variants
(api./www./docs./...) of strong apexes without checking that the
names exist. A 2026-12-21 sample found only ~23/100 usable, so
the on-VPS probe burned most of its budget on dead names (the
live certificate check still prevented a wrong pick).

Method, per host, fail-closed (mirrors the safe-fit tier in
src/health.rs sni_fit_tier and the all-answers-public screen in
src/probe.rs sni_choose_public_ip):
  1. DoH JSON lookup (Cloudflare, falling back to Google) for A,
     then AAAA when no A exists. NXDOMAIN / no address / any
     non-public answer drops the name.
  2. Direct TLS to a resolved public IP with SNI = the host,
     full certificate-chain + hostname (SAN) verification via
     the system trust store, ALPN offering h2,http/1.1.
  3. Keep only TLS 1.3 + ALPN h2 + verified certificate.

A hostname kept here is still only a candidate: it enters use
after the live tier probe from the current VPS (ASN/country/
latency are per-VPS and are not judged here).

Safety gate: the output file is written only when the sweep
looks like a real sweep -- at least 100 keeps, at least 5% of
the input kept, and at most 20% DoH errors. A network outage or
DoH rate-limit therefore fails the run instead of wiping the
library. Writes are atomic (temp file + rename in place).

Usage:
  scripts/refresh-sni-library.py [--input PATH] [--output PATH]
      [--report PATH] [--workers N] [--limit N] [--dry-run]
      [--date YYYY-MM-DD] [--allow-small]
Then regenerate the embedded table:
  scripts/gen-sni-library.py --from-candidates data/sni-candidates.txt \
      > src/sni_library.rs

Refreshing re-checks the current candidate file; names dropped
in an earlier sweep are not resurrected. To re-seed from a wider
pool, point --input at that pool file.
"""
import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

DOH_PROVIDERS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)
USER_AGENT = "A-Box-SNI-refresh/1.0 (+https://github.com/alariclin/A-Box)"
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def parse_candidates(text):
    """Sorted unique valid hostnames from a candidate file body."""
    hosts = set()
    for line in text.splitlines():
        # Inline comments after a host are tolerated on input even
        # though the rendered file never emits them.
        token = line.split("#", 1)[0].strip().lower()
        if token and _HOST_RE.match(token):
            hosts.add(token)
    return sorted(hosts)


def _is_public(ip_text):
    try:
        return ipaddress.ip_address(ip_text).is_global
    except ValueError:
        return False


def classify(doh_status, answers, tls):
    """(keep, reason) for one probed host. Pure; fixture-tested.

    doh_status: DNS rcode, or None when every DoH attempt failed.
    answers: A/AAAA address strings from the DoH answer.
    tls: None when no TLS probe ran, else a dict with
         ok/version/alpn/error from probe_tls().
    """
    if doh_status is None:
        return False, "doh-error"
    if doh_status == 3:
        return False, "nxdomain"
    if doh_status != 0:
        return False, "doh-rcode"
    if not answers:
        return False, "no-address"
    if not all(_is_public(a) for a in answers):
        return False, "non-public-answer"
    if not tls or not tls.get("ok"):
        return False, "tls-failed"
    if tls.get("version") != "TLSv1.3":
        return False, "not-tls13"
    if tls.get("alpn") != "h2":
        return False, "not-h2"
    return True, "keep"


def write_gate_error(total, counts):
    """None when the sweep may overwrite the library, else why not."""
    keep = counts.get("keep", 0)
    doh_errors = counts.get("doh-error", 0)
    if total <= 0:
        return "empty input"
    if doh_errors > total * 0.20:
        return (
            f"doh-error {doh_errors}/{total} > 20%: sweep looks like "
            "an outage or rate-limit, refusing to overwrite"
        )
    if keep < 100:
        return f"only {keep} keeps (<100): refusing to overwrite"
    if keep < total * 0.05:
        return f"keep ratio {keep}/{total} < 5%: refusing to overwrite"
    return None


def render_candidates(kept, date, total, counts):
    dropped = total - counts.get("keep", 0)
    lines = [
        "# A-Box SNI candidate hostnames (candidate pool; not a global availability guarantee)",
        "# Format: one ASCII hostname per line. Blank lines and lines beginning with # are ignored.",
        "# A hostname enters a recommendation only after probing from the current VPS.",
        f"# Verified live {date} by scripts/refresh-sni-library.py: DoH (Cloudflare/Google)",
        "# resolution to public addresses + direct TLS with certificate-chain and hostname",
        "# (SAN) verification, keeping only TLS 1.3 + ALPN h2. "
        f"Kept {counts.get('keep', 0)} of {total} checked; dropped {dropped} "
        "(NXDOMAIN/no-address/non-public/TLS).",
        "# Refresh monthly via .github/workflows/refresh-sni-library.yml (opens a PR),",
        "# or manually: scripts/refresh-sni-library.py && "
        "scripts/gen-sni-library.py --from-candidates data/sni-candidates.txt > src/sni_library.rs",
    ]
    lines.extend(sorted(kept))
    return "\n".join(lines) + "\n"


# ---------- live probes (not exercised by the offline fixtures) ----------

def _doh_query(name, qtype, timeout):
    """One DoH JSON query with provider fallback. Returns
    (rcode, [address...], [cname targets...]) or (None, [], [])."""
    last_error = None
    for attempt, base in enumerate(DOH_PROVIDERS):
        url = base + "?" + urllib.parse.urlencode({"name": name, "type": qtype})
        req = urllib.request.Request(
            url, headers={"accept": "application/dns-json",
                          "user-agent": USER_AGENT}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = json.loads(resp.read(1 << 20))
            rcode = body.get("Status")
            if not isinstance(rcode, int):
                raise ValueError("DoH body without numeric Status")
            want = 1 if qtype == "A" else 28
            answers, cnames = [], []
            for ans in body.get("Answer") or []:
                if ans.get("type") == want and isinstance(ans.get("data"), str):
                    answers.append(ans["data"].rstrip("."))
                elif ans.get("type") == 5 and isinstance(ans.get("data"), str):
                    cnames.append(ans["data"].rstrip(".").lower())
            return rcode, answers, cnames
        except (OSError, ValueError, urllib.error.URLError) as exc:
            last_error = exc
            if attempt + 1 < len(DOH_PROVIDERS):
                time.sleep(0.5 * (attempt + 1))
    print(f"doh {name} {qtype}: {last_error}", file=sys.stderr)
    return None, [], []


def resolve(host, timeout):
    """(rcode, answers): A first, AAAA only when A is empty,
    following a bare CNAME chain at most 3 hops."""
    name = host
    for _ in range(4):
        rcode, answers, cnames = _doh_query(name, "A", timeout)
        if rcode is None or rcode != 0:
            return rcode, []
        if answers:
            return 0, answers
        rcode6, answers6, cnames6 = _doh_query(name, "AAAA", timeout)
        if rcode6 is None or rcode6 != 0:
            return rcode6, []
        if answers6:
            return 0, answers6
        targets = cnames or cnames6
        if not targets or not _HOST_RE.match(targets[0]):
            return 0, []
        name = targets[0]
    return 0, []


def probe_tls(host, ip_text, timeout):
    """Verified TLS handshake to ip:443 with SNI=host."""
    result = {"ok": False, "version": "", "alpn": "", "error": ""}
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    family = socket.AF_INET6 if ":" in ip_text else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            raw.connect((ip_text, 443))
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                result.update(
                    ok=True,
                    version=tls.version() or "",
                    alpn=tls.selected_alpn_protocol() or "",
                )
    except (OSError, ssl.SSLError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"[:200]
    return result


def probe_host(host, doh_timeout, tls_timeout):
    rcode, answers = resolve(host, doh_timeout)
    tls = None
    if rcode == 0 and answers and all(_is_public(a) for a in answers):
        # Try up to 3 answers: anycast/GeoDNS sets can contain one
        # dead edge beside live ones. Prefer a full pass; otherwise
        # keep the first completed handshake for classification.
        seen = []
        for ip_text in answers:
            if ip_text not in seen:
                seen.append(ip_text)
        for ip_text in seen[:3]:
            attempt = probe_tls(host, ip_text, tls_timeout)
            if attempt["ok"] and attempt["version"] == "TLSv1.3" \
                    and attempt["alpn"] == "h2":
                tls = attempt
                break
            if tls is None or (attempt["ok"] and not tls["ok"]):
                tls = attempt
    keep, reason = classify(rcode, answers, tls)
    return {"host": host, "keep": keep, "reason": reason,
            "answers": answers, "tls": tls}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input", default="data/sni-candidates.txt")
    ap.add_argument("--output", default=None,
                    help="default: overwrite --input in place")
    ap.add_argument("--report", default=None, help="write JSON sweep report")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--limit", type=int, default=0,
                    help="probe only the first N hosts (sampling)")
    ap.add_argument("--dry-run", action="store_true",
                    help="probe and report, write nothing")
    ap.add_argument("--allow-small", action="store_true",
                    help="bypass the write gate (sampling/tests only)")
    ap.add_argument("--date", default=None,
                    help="provenance date YYYY-MM-DD (default: today UTC)")
    ap.add_argument("--doh-timeout", type=float, default=8.0)
    ap.add_argument("--tls-timeout", type=float, default=8.0)
    args = ap.parse_args(argv)
    # B-C35: bounded workers/date; limit sampling never writes.
    if not (1 <= args.workers <= 64):
        print("--workers must be 1..64", file=sys.stderr); return 2
    if args.limit < 0:
        print("--limit must be >= 0", file=sys.stderr); return 2
    if args.date:
        try:
            d = datetime.date.fromisoformat(args.date)
        except ValueError:
            print("--date must be YYYY-MM-DD", file=sys.stderr); return 2
        today = datetime.datetime.now(datetime.timezone.utc).date()
        if d > today or (today - d).days > 366:
            print("--date out of reasonable range", file=sys.stderr); return 2

    with open(args.input, encoding="utf-8") as fh:
        hosts = parse_candidates(fh.read())
    if args.limit > 0:
        hosts = hosts[: args.limit]
    if not hosts:
        print("no candidates parsed", file=sys.stderr)
        return 2
    date = args.date or datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%d"
    )

    results = []
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=max(1, args.workers)
    ) as pool:
        futures = [
            pool.submit(probe_host, h, args.doh_timeout, args.tls_timeout)
            for h in hosts
        ]
        for i, fut in enumerate(
            concurrent.futures.as_completed(futures), start=1
        ):
            results.append(fut.result())
            if i % 500 == 0 or i == len(hosts):
                print(f"probed {i}/{len(hosts)}", file=sys.stderr)

    counts = {}
    for r in results:
        counts[r["reason"]] = counts.get(r["reason"], 0) + 1
    kept = sorted(r["host"] for r in results if r["keep"])
    print(f"total={len(hosts)} kept={len(kept)} counts={counts}")

    if args.report:
        if os.path.islink(args.report):
            print("refusing to write report through symlink", file=sys.stderr); return 2
        report = {
            "date": date,
            "total": len(hosts),
            "kept": kept,
            "counts": counts,
            "dropped": {
                reason: sorted(
                    r["host"] for r in results if r["reason"] == reason
                )
                for reason in sorted(counts)
                if reason != "keep"
            },
        }
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, sort_keys=True)
            fh.write("\n")

    if args.dry_run:
        return 0
    if args.limit > 0:
        print("--limit sampling run: refusing to write candidate file", file=sys.stderr)
        return 2
    gate = write_gate_error(len(hosts), counts)
    if gate and not args.allow_small:
        print(f"write gate: {gate}", file=sys.stderr)
        return 1
    output = args.output or args.input
    if os.path.islink(output):
        print("refusing to write through symlink output", file=sys.stderr); return 2
    body = render_candidates(kept, date, len(hosts), counts)
    out_dir = os.path.dirname(os.path.abspath(output))
    fd, tmp = tempfile.mkstemp(dir=out_dir, prefix=".sni-candidates.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
            fh.flush(); os.fsync(fh.fileno())
        try:
            os.chmod(tmp, os.stat(output).st_mode & 0o777)
        except OSError:
            os.chmod(tmp, 0o644)
        os.replace(tmp, output)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    print(f"wrote {output}: {len(kept)} hosts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
