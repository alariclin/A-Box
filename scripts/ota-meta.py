#!/usr/bin/env python3
"""Mint / sign / verify A-Box Rust OTA meta (protocol abox-ota-meta-v1).

The Rust verifier (src/ed25519.rs::ota_meta_signing_bytes +
src/apply.rs::apply_ota) is the authority; this tool produces
exactly what it accepts:

  signing bytes = b"abox-ota-meta-v1\\n" || canonical_json(meta - signature)
  canonical_json = keys sorted recursively, no whitespace, UTF-8,
                   integers only (a float anywhere is unverifiable)
  signature      = base64(raw 64-byte Ed25519 sig) in meta["signature"]

Meta shape (all fields signed, so none can be swapped post-signing):
  protocol     "abox-ota-meta-v1"
  version      semver from Cargo.toml, e.g. "0.1.201" (downgrade gate)
  build        "2026-12-14-rust-v195"  ([package.metadata.abox])
  build_epoch  20261214195
  arch         "x86_64" | "aarch64"  (apply_ota refuses a foreign arch)
  seq          anti-rollback high-water; defaults to build_epoch
  expires      unix epoch; apply_ota refuses expired / never-expires
  sha256       hex sha256 of the package binary
  size         package size in bytes
  signature    added by `sign`

NOTE divergence: the Bash repo's .github/workflows/sign-ota-meta.yml
signs canonical_json WITHOUT the "abox-ota-meta-v1\\n" prefix (it uses
the in-meta protocol field as the only domain separator). A meta
signed that way FAILS Rust verification. Do not use that workflow
for Rust OTA until it gains the prefix; this tool is the signer.

Private key input (sign only), never printed, temp files 0600 and
removed on every path:
  --key-env NAME   env var holding base64 of the raw 32-byte seed
                   (CI: ABOX_SIGNING_PRIVKEY_B64_ENV secret)
  --key-file PEM   Ed25519 PKCS8 PEM file (local drill / manual)
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

PROTOCOL = "abox-ota-meta-v1"
PREFIX = b"abox-ota-meta-v1\n"
# release-2026, mirrors ABOX_SIGNING_PUBKEYS in src/ed25519.rs /
# install.sh. Public key only; verification never trusts a key
# shipped next to the meta being verified.
PROD_PUBKEY_B64 = "7V4PBUUVpnfYhKu5LBxACxywpYEtvnDpVpvFnSrOujQ="
ARCHES = ("x86_64", "aarch64")


def die(msg):
    print(f"ota-meta: error: {msg}", file=sys.stderr)
    sys.exit(1)


def check_no_floats(v, path="$"):
    if isinstance(v, bool) or v is None or isinstance(v, (str, int)):
        return
    if isinstance(v, float):
        die(f"{path}: float is not signable (integers only)")
    if isinstance(v, list):
        for i, x in enumerate(v):
            check_no_floats(x, f"{path}[{i}]")
        return
    if isinstance(v, dict):
        for k, x in v.items():
            check_no_floats(x, f"{path}.{k}")
        return
    die(f"{path}: unsupported type {type(v).__name__}")


def canonical_bytes(meta):
    if not isinstance(meta, dict):
        die("meta is not a JSON object")
    body = {k: v for k, v in meta.items() if k != "signature"}
    check_no_floats(body)
    try:
        return PREFIX + json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except UnicodeEncodeError:
        die("meta contains lone surrogates; not canonical-encodable")


def validate_meta(meta, *, require_signature):
    if not isinstance(meta, dict):
        die("meta is not a JSON object")
    if meta.get("protocol") != PROTOCOL:
        die(f"protocol != {PROTOCOL}")
    if meta.get("arch") not in ARCHES:
        die(f"arch {meta.get('arch')!r} not in {ARCHES}")
    version = meta.get("version")
    # B-C30: exactly 3 canonical components, u32 range.
    if not isinstance(version, str) or not re.fullmatch(
        r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version
    ) or any(int(x) > 2**32 - 1 for x in version.split(".")):
        die(f"version {version!r} is not canonical semver x.y.z")
    for k in ("build_epoch", "seq", "expires", "size"):
        if not isinstance(meta.get(k), int) or isinstance(meta.get(k), bool):
            die(f"{k} missing or not an integer")
    if not (0 < meta["seq"] < 2**64):
        die("seq must be in 1..2^64-1")
    if meta["build_epoch"] <= 0 or meta["build_epoch"] >= 2**64:
        die("build_epoch must be in 1..2^64-1")
    if meta["size"] <= 0:
        die("size must be > 0 (empty package refused)")
    now = int(time.time())
    if meta["expires"] <= now or meta["expires"] > now + 366 * 86400:
        die("expires must be future and within 366 days (never-expires refused)")
    if not re.fullmatch(r"[0-9a-f]{64}", str(meta.get("sha256", ""))):
        die("sha256 must be 64 lowercase hex")
    if not isinstance(meta.get("build"), str) or not meta["build"]:
        die("build missing")
    sig = meta.get("signature")
    if require_signature and not (isinstance(sig, str) and sig.strip()):
        die("meta has no signature")
    if sig:
        try:
            raw = base64.b64decode(sig, validate=True)
        except Exception:
            die("signature is not valid base64")
        if len(raw) != 64:
            die("signature is not 64 raw bytes")


def load_meta(path):
    def no_dup(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                die(f"duplicate JSON key {k!r}")
            obj[k] = v
        return obj
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f, object_pairs_hook=no_dup)
    except (ValueError, UnicodeDecodeError) as e:
        die(f"meta is not valid JSON: {e}")


def write_meta(meta, path):
    if os.path.islink(path):
        die(f"refusing to write through symlink {path}")
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".ota-meta-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(meta, f, sort_keys=True, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def pem_from_seed_b64(b64):
    try:
        raw = base64.b64decode(b64.strip(), validate=True)
    except Exception:
        die("private key env is not valid base64")
    if len(raw) != 32:
        die("private key seed is not 32 bytes")
    der = bytes.fromhex("302e020100300506032b657004220420") + raw
    return (
        "-----BEGIN PRIVATE KEY-----\n"
        + base64.encodebytes(der).decode().strip()
        + "\n-----END PRIVATE KEY-----\n"
    )


def pem_from_pubkey_b64(b64):
    raw = base64.b64decode(b64, validate=True)
    if len(raw) != 32:
        die("public key is not 32 bytes")
    der = bytes.fromhex("302a300506032b6570032100") + raw
    return (
        "-----BEGIN PUBLIC KEY-----\n"
        + base64.encodebytes(der).decode().strip()
        + "\n-----END PUBLIC KEY-----\n"
    )


def openssl(args, **kw):
    return subprocess.run(["openssl", *args], capture_output=True, **kw)


def sign_bytes(msg, priv_pem_text):
    with tempfile.TemporaryDirectory() as td:
        os.chmod(td, 0o700)
        key = os.path.join(td, "priv.pem")
        with open(key, "w", encoding="utf-8") as f:
            f.write(priv_pem_text)
        os.chmod(key, 0o600)
        msg_f, sig_f = os.path.join(td, "msg"), os.path.join(td, "sig")
        with open(msg_f, "wb") as f:
            f.write(msg)
        r = openssl(["pkeyutl", "-sign", "-rawin", "-inkey", key,
                     "-in", msg_f, "-out", sig_f])
        if r.returncode != 0:
            die(f"openssl sign failed: {r.stderr.decode(errors='replace').strip()}")
        with open(sig_f, "rb") as f:
            sig = f.read()
        # Derived pubkey, so the caller can pin which key signed.
        r = openssl(["pkey", "-in", key, "-pubout", "-outform", "DER"])
        if r.returncode != 0 or len(r.stdout) < 32:
            die("openssl pubkey derivation failed")
        return sig, base64.b64encode(r.stdout[-32:]).decode()


def verify_bytes(msg, sig, pubkey_b64):
    with tempfile.TemporaryDirectory() as td:
        pub = os.path.join(td, "pub.pem")
        with open(pub, "w", encoding="utf-8") as f:
            f.write(pem_from_pubkey_b64(pubkey_b64))
        msg_f, sig_f = os.path.join(td, "msg"), os.path.join(td, "sig")
        with open(msg_f, "wb") as f:
            f.write(msg)
        with open(sig_f, "wb") as f:
            f.write(sig)
        r = openssl(["pkeyutl", "-verify", "-pubin", "-inkey", pub,
                     "-rawin", "-in", msg_f, "-sigfile", sig_f])
        return r.returncode == 0


def pkg_digest_size(path):
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk); n += len(chunk)
    return h.hexdigest(), n


def cmd_mint(a):
    if not (1 <= a.expires_days <= 366):
        die("--expires-days must be 1..366")
    digest, size = pkg_digest_size(a.pkg)
    if size <= 0:
        die("package is empty; refusing mint")
    meta = {
        "protocol": PROTOCOL,
        "version": a.version,
        "build": a.build,
        "build_epoch": a.build_epoch,
        "arch": a.arch,
        "seq": a.seq if a.seq is not None else a.build_epoch,
        "expires": a.expires if a.expires is not None
        else int(time.time()) + a.expires_days * 86400,
        "sha256": digest,
        "size": size,
    }
    validate_meta(meta, require_signature=False)
    write_meta(meta, a.out)
    print(f"minted {a.out}: arch={a.arch} version={a.version} "
          f"seq={meta['seq']} expires={meta['expires']} "
          f"sha256={meta['sha256']} size={meta['size']}")


def cmd_sign(a):
    meta = load_meta(a.meta)
    validate_meta(meta, require_signature=False)
    if meta.get("signature"):
        die("meta already carries a signature; refusing to re-sign")
    if a.key_env:
        b64 = os.environ.get(a.key_env, "")
        if not b64:
            die(f"env {a.key_env} is empty/unset; cannot sign (fail closed)")
        priv = pem_from_seed_b64(b64)
    elif a.key_file:
        st = os.stat(a.key_file)
        if st.st_mode & 0o077:
            die("key file must be mode 0600 or stricter")
        priv = open(a.key_file, encoding="utf-8").read()
    else:
        die("sign needs --key-env or --key-file")
    sig, derived_pub = sign_bytes(canonical_bytes(meta), priv)
    if len(sig) != 64:
        die("signature is not 64 raw bytes")
    if not a.expect_pubkey_b64:
        die("sign requires --expect-pubkey-b64 (wrong-key guard)")
    if derived_pub != a.expect_pubkey_b64:
        die("signing key does not match the expected public key; refusing")
    # Self-verify before anything is written out.
    if not verify_bytes(canonical_bytes(meta), sig, derived_pub):
        die("self-verify failed")
    meta["signature"] = base64.b64encode(sig).decode()
    write_meta(meta, a.out)
    print(f"signed {a.meta} -> {a.out} (signer pubkey {derived_pub})")


def cmd_verify(a):
    meta = load_meta(a.meta)
    validate_meta(meta, require_signature=True)
    if a.check_expiry and int(time.time()) > meta["expires"]:
        die("meta expired")
    if a.pkg:
        digest, size = pkg_digest_size(a.pkg)
        if digest != meta["sha256"]:
            die("package sha256 does not match meta")
        if size != meta["size"]:
            die("package size does not match meta")
    sig = base64.b64decode(meta["signature"], validate=True)
    if not verify_bytes(canonical_bytes(meta), sig, a.pubkey_b64):
        die("Ed25519 signature verification FAILED")
    print(f"verify OK: {a.meta} arch={meta['arch']} version={meta['version']} "
          f"seq={meta['seq']} build={meta['build']}")


def cmd_canonical(a):
    sys.stdout.buffer.write(canonical_bytes(load_meta(a.meta)))


def cmd_drill(a):
    """Ephemeral-key end-to-end drill: mint/sign/verify + tamper cases.
    Uses a throwaway key in a temp dir; the production key is never
    involved and a drill meta can never pass a real client."""
    with tempfile.TemporaryDirectory() as td:
        pkg = os.path.join(td, "abox-rs-fake")
        with open(pkg, "wb") as f:
            f.write(b"fake-abox-binary-for-drill\n" * 64)
        priv = os.path.join(td, "drill-priv.pem")
        r = openssl(["genpkey", "-algorithm", "ed25519", "-out", priv])
        if r.returncode != 0:
            die("drill keygen failed")
        r = openssl(["pkey", "-in", priv, "-pubout", "-outform", "DER"])
        drill_pub = base64.b64encode(r.stdout[-32:]).decode()
        assert drill_pub != PROD_PUBKEY_B64

        meta_f, signed_f = os.path.join(td, "meta.json"), os.path.join(td, "signed.json")
        cmd_mint(argparse.Namespace(
            pkg=pkg, arch="x86_64", version="0.1.201",
            build="2026-12-14-rust-v195", build_epoch=20261214195,
            seq=None, expires=None, expires_days=90, out=meta_f))
        cmd_sign(argparse.Namespace(
            meta=meta_f, key_env=None, key_file=priv,
            expect_pubkey_b64=drill_pub, out=signed_f))
        cmd_verify(argparse.Namespace(
            meta=signed_f, pkg=pkg, pubkey_b64=drill_pub, check_expiry=True))
        print("drill PASS: mint+sign+verify (ephemeral key)")

        meta = load_meta(signed_f)
        for name, mutate in [
            ("tampered version", lambda m: m.update(version="0.1.196")),
            ("tampered arch", lambda m: m.update(arch="aarch64")),
            ("tampered sha256", lambda m: m.update(sha256="0" * 64)),
            ("tampered seq", lambda m: m.update(seq=m["seq"] + 1)),
        ]:
            bad = dict(meta)
            mutate(bad)
            sig = base64.b64decode(bad["signature"], validate=True)
            if verify_bytes(canonical_bytes(bad), sig, drill_pub):
                die(f"drill FAIL: {name} still verifies")
            print(f"drill PASS: {name} rejected")
        # Prefix-less (old Bash sign-ota-meta.yml) signature must fail
        # under the Rust convention: sign canonical WITHOUT prefix.
        body = {k: v for k, v in meta.items() if k != "signature"}
        noprefix = json.dumps(body, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False).encode()
        sig, _ = sign_bytes(noprefix, open(priv, encoding="utf-8").read())
        if verify_bytes(canonical_bytes(meta), sig, drill_pub):
            die("drill FAIL: prefix-less signature verifies (conventions merged?)")
        print("drill PASS: prefix-less (old Bash workflow) signature rejected "
              "under Rust convention")
        # Production pubkey must reject the drill signature.
        sig = base64.b64decode(meta["signature"], validate=True)
        if verify_bytes(canonical_bytes(meta), sig, PROD_PUBKEY_B64):
            die("drill FAIL: drill signature verifies under production key")
        print("drill PASS: drill meta rejected under production pubkey")
    print("DRILL_OK")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("mint")
    p.add_argument("--pkg", required=True)
    p.add_argument("--arch", required=True, choices=ARCHES)
    p.add_argument("--version", required=True)
    p.add_argument("--build", required=True)
    p.add_argument("--build-epoch", required=True, type=int)
    p.add_argument("--seq", type=int)
    p.add_argument("--expires", type=int)
    p.add_argument("--expires-days", type=int, default=90)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_mint)

    p = sub.add_parser("sign")
    p.add_argument("--meta", required=True)
    p.add_argument("--key-env")
    p.add_argument("--key-file")
    p.add_argument("--expect-pubkey-b64")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_sign)

    p = sub.add_parser("verify")
    p.add_argument("--meta", required=True)
    p.add_argument("--pkg")
    p.add_argument("--pubkey-b64", default=PROD_PUBKEY_B64)
    p.add_argument("--no-check-expiry", dest="check_expiry",
                   action="store_false", default=True)
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("canonical")
    p.add_argument("--meta", required=True)
    p.set_defaults(fn=cmd_canonical)

    p = sub.add_parser("drill")
    p.set_defaults(fn=cmd_drill)

    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
