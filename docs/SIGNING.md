# Ed25519 Signing for Mirror Metadata and A-Box OTA

A-Box is a Rust binary (version in `Cargo.toml`). The same Ed25519 trust root signs two
things: the mirror metadata below, and the A-Box OTA release
(`abox-ota`) that carries the signed Rust binaries. The pinned
`install.sh` is only a thin bootstrap that downloads and verifies
that binary; it is not the product.

## What is signed

Detached Ed25519 signatures (`.sig` files, base64 text of the raw 64-byte
signature) are published alongside mirror metadata:

| Metadata file      | Signature file          | Release          |
|--------------------|-------------------------|------------------|
| `CORE-VERSIONS`    | `CORE-VERSIONS.sig`     | `core-binaries`  |
| `SHA256SUMS`       | `SHA256SUMS.sig`        | `core-binaries`  |
| `SHA256SUMS`       | `SHA256SUMS.sig`        | `test-tools-mirror` |
| `wallos-manifest.txt` | `wallos-manifest.txt.sig` | `wallos-mirror` |
| `SHA256SUMS`       | `SHA256SUMS.sig`        | `wallos-mirror` |
| `SHA256SUMS`       | `SHA256SUMS.sig`        | `geo-mirror`    |
| `ota-meta-<arch>.json` | signature inside the meta (`signature` field) | `abox-ota` |

> **Note:** `test-tools-mirror` assets were originally verified by
> SHA256 checksum only. Since the P3-02 hardening, the mirror
> workflow also publishes a detached Ed25519 signature for its
> `SHA256SUMS`, and the Rust binary verifies it fail-closed (a missing
> or invalid signature blocks execution of the mirrored test
> scripts; the upstream-first download path is unaffected).

Mirror-metadata verification inside the Rust binary is built in. The
thin bootstrap, which runs before the binary exists on the machine,
verifies the OTA meta with **`openssl` + `python3`** when they are
present; when `python3` is missing it explicitly downgrades to
SHA-256 + HTTPS only and says so — there is no bootstrap commit
pin check, and it never claims the signature was verified. No GPG / minisign / signify dependency —
GPG was rejected (heavy, `~/.gnupg` state issues on Alpine/minimal), and
minisign/signify are missing from CentOS/RHEL default repos.

## Trust root

Public keys are **hardcoded** in the Rust binary (`src/ed25519.rs`) and,
in the same `name:<base64-pubkey>` format, in the thin bootstrap
(`ABOX_SIGNING_PUBKEYS`).
A key fetched from the Release being verified would prove nothing (attacker
replaces metadata + sig + key together). `mirrors/SIGNING_PUBKEYS` mirrors
the array for external audit; it is never read at runtime.

## Maintainer setup

> **Current state:** initial provisioning is complete. The Rust binary
> and the bootstrap already ship the active production key
> (`release-2026`, also mirrored in `mirrors/SIGNING_PUBKEYS` for
> external audit), and signature enforcement is on by default.
> A first-time install takes
> no key action. The steps below provision a **new** key (rotation),
> not a first install.

### 1. Generate the production keypair

```bash
umask 077
openssl genpkey -algorithm ed25519 -out abox-signing-priv.pem
openssl pkey -in abox-signing-priv.pem -pubout -out abox-signing-pub.pem
# raw 32-byte public key, base64:
python3 - <<'PY'
import base64
pem = open('abox-signing-pub.pem').read()
der = base64.b64decode(''.join(l for l in pem.splitlines() if '---' not in l))
print(base64.b64encode(der[-32:]).decode())
PY
```

**Guard the private key.** It signs everything clients trust.

### 2. Install the public key

- Append a new `name:<base64-pubkey>` entry (release-style name, e.g.
  `release-2027`) to the trust root in `src/ed25519.rs` and to
  `ABOX_SIGNING_PUBKEYS` in the bootstrap. Keep the
  active key listed until CI has re-signed with the new key; removal
  of the old key follows the Rotation steps below.
- Update `mirrors/SIGNING_PUBKEYS` identically.
- Bump `ABOX_SIGNING_MIN_TIMESTAMP_UTC` to the rotation date.

### 3. Add the private key to GitHub Secrets

Secret name: **`ABOX_SIGNING_PRIVKEY_B64_ENV`**, stored as an
**environment secret** in the `signing` environment (deployment branch
policy: `main` only; every signing job declares `environment: signing`,
so non-`main` runs cannot read the key).
Value: base64 of the **raw 32-byte private seed**, i.e.:

```bash
python3 - <<'PY'
import base64
pem = open('abox-signing-priv.pem').read()
der = base64.b64decode(''.join(l for l in pem.splitlines() if '---' not in l))
# PKCS#8 Ed25519: last 32 bytes are the seed
print(base64.b64encode(der[-32:]).decode())
PY
```

The CI signing step (`Sign mirror metadata (F-05)` in
`update-core-mirror.yml`, and the equivalent signing steps in
`update-mirrors.yml`) reconstructs the PEM from
this secret, signs with `openssl pkeyutl -sign -rawin`, and uploads
`<file>.sig` next to each metadata file. The step fails closed when the
secret is absent: a missing `ABOX_SIGNING_PRIVKEY_B64_ENV` environment
secret makes the signing
step exit 1 (`update-core-mirror.yml`, R6C19-02; Wallos manifests in
`update-mirrors.yml`, R6C19-03 — that workflow signs both
`wallos-manifest.txt` and `SHA256SUMS` itself and re-downloads and
re-verifies them after publishing; the former one-off
`sign-wallos-sha256sums.yml` workflow was removed), and the
pre-publish gate refuses to upload
manifests whose `.sig` files are missing — so unsigned metadata is never
published over signed metadata. Forks or CI runs without the key therefore
fail at signing instead of publishing unsigned manifests; to publish, they
must provision their own `signing` environment secret under the same name. The single exception
is the scheduled (non-manual) test-tools refresh in `update-mirrors.yml`,
which logs a notice and skips signing; a manual (`workflow_dispatch`)
test-tools refresh fails closed like the rest.

### 4. Enforcement

Enforcement is on by default in the Rust binary. Missing/invalid signature →
the asset source is rejected (fail-closed); the client falls back to
the next trusted source and dies if none remain. It never
warn-and-continues, and there is no environment-variable escape hatch
that disables OTA signature verification.

## Rotation

1. Add the new public key to `src/ed25519.rs` and to the bootstrap's
   `ABOX_SIGNING_PUBKEYS` (keep the old one).
2. Switch CI to the new private key (`ABOX_SIGNING_PRIVKEY_B64_ENV`
   environment secret in the `signing` environment).
3. After one release cycle, remove the old public key.

## Emergency revocation

1. Add the compromised key's fingerprint
   (`sha256 hex` of the raw 32-byte public key) to the revoked list in
   `src/ed25519.rs` and bump `build_epoch` in `Cargo.toml`.
2. Generate a new keypair; add the new public key to the trust root
   (keep the revoked fingerprint listed).
3. CI re-signs all Release metadata with the new private key
   (`ABOX_SIGNING_PRIVKEY_B64_ENV` environment secret must be updated first).
4. Ship the updated binary and bootstrap; clients reject anything signed by the
   revoked key even if the signature is otherwise valid.

> **Note (H5):** There is a single active signing key (`release-2026`).
> There is no pre-provisioned backup key; rotation generates a new keypair
> on demand following the steps above.

## Anti-replay

Every signed metadata file carries a UTC timestamp
(`updated_at_utc` in CORE-VERSIONS, `retrieved_at_utc` in
wallos-manifest.txt). Clients reject metadata older than
`ABOX_SIGNING_MIN_TIMESTAMP_UTC` — this blocks downgrade/replay with
stale-but-validly-signed metadata. Bump the floor on every rotation or
revocation event.

## A-Box OTA (`abox-ota` release)

The Rust binaries themselves are distributed from the fixed-tag
`abox-ota` release: versioned, immutable assets
`abox-rs-<version>-<arch>` (x86_64 and aarch64 static musl) plus a
per-architecture `ota-meta-<arch>.json`. The meta protocol is
`abox-ota-meta-v1`: the signed bytes are
`b"abox-ota-meta-v1\n" || canonical_json(meta - signature)`, and the
meta carries protocol, version, build, build_epoch, arch, seq
(= build_epoch), expiry, and the binary's SHA-256 and size — every
field is inside the signature. A meta signed without the
`abox-ota-meta-v1\n` prefix is invalid and is rejected.

Both the bootstrap (first install) and the binary's own OTA update
verify fail-closed before installing: signature, SHA-256 of the
downloaded binary, architecture match with the running/requested
binary, expiry, and a sequence high-water mark that refuses
rollback to an older build. Any check failing refuses the update;
there is no warn-and-continue. The only weaker path is the
bootstrap downgrade documented above when `python3`/`openssl` are
absent, and it is announced on screen, never silent.

Because the meta expires, a fresh signed meta must be published
before expiry even when no new version ships; the `abox-ota` tag
itself is never deleted.
