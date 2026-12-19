# Version & signed OTA release (leg A, 2026-12-13)

## Version single source

`Cargo.toml` is the authoritative source of the release number
(`install.sh` carries a synced copy, see the bump procedure below):

| Surface | Shape | Source |
|---|---|---|
| Cargo semver / OTA meta `version` | `0.1.<build>` | `[package] version` |
| `BUILD` (`--version`, status JSON) | `<date>-rust-v<build>` | `[package.metadata.abox] build` |
| `BUILD_EPOCH` | `<yyyymmdd><build>` | `[package.metadata.abox] build_epoch` |

(Values move every release; `Cargo.toml` is the authoritative
source — this table deliberately does not copy them.)

`build`/`build_epoch` keep the Bash `install.sh`
`ABOX_BUILD`/`ABOX_BUILD_EPOCH` shape (unified at v194 on
2026-12-13, when Bash was v194 while Rust still said Cargo
`0.1.0` / BUILD v193; v195 is the first Rust-only release). Semver patch = build number, so the OTA downgrade
gate's numeric-tuple comparison is monotonic in the build number.

`build.rs` re-exports build/build_epoch as `ABOX_BUILD` /
`ABOX_BUILD_EPOCH` env vars for `src/state.rs` and **fails the
build** if version/build/epoch disagree. Bump procedure: edit the
three lines in `Cargo.toml` together and sync the copy in
`install.sh` (`ABOX_BUILD` / `ABOX_BUILD_EPOCH`) to match — the CI
epoch gate fails on drift between the two. The golden vectors in
`tests/version_ota_pipeline.rs` and the drill example in
`scripts/ota-meta.py` are fixed historical samples (they pin the
canonical signing bytes, not the current release) and are **not**
updated per release.

## OTA meta protocol (abox-ota-meta-v1)

One meta per architecture, minted/signed/verified by
`scripts/ota-meta.py`; the Rust verifier
(`src/ed25519.rs::ota_meta_signing_bytes`, `src/apply.rs::apply_ota`)
is the authority:

- Signing bytes: `b"abox-ota-meta-v1\n" || canonical_json(meta − signature)`
  (keys sorted recursively, no whitespace, UTF-8, integers only).
- `signature`: base64 of the raw 64-byte Ed25519 signature.
- Fields: `protocol`, `version`, `build`, `build_epoch`, `arch`
  (`x86_64`|`aarch64`), `seq` (= build_epoch, anti-rollback
  high-water), `expires` (unix epoch, default +90 days), `sha256`,
  `size`, `signature`. Every field is signed.
- `apply_ota` enforces, fail-closed: valid signature under the
  compiled-in `release-2026` trust root, `seq > 0` and above the
  recorded high-water, unexpired, numeric version not below the
  installed one, **`arch` equal to the running binary's arch**
  (added leg A: a signed aarch64 package no longer installs over
  x86_64), package sha256 match, rollback-blocklist.

> **Divergence warning:** the Bash repo's
> `.github/workflows/sign-ota-meta.yml` signs canonical JSON
> *without* the `abox-ota-meta-v1\n` prefix. Such a meta fails
> Rust verification (proven by the drill). Do not sign Rust OTA
> metas with that workflow until it gains the prefix.

## Pipeline

```bash
scripts/ota-release.sh --drill     # ephemeral-key mint/sign/verify
                                   # + tamper/prefix-less/prod-key
                                   # rejection cases; no prod key
scripts/ota-release.sh             # build musl x86_64+aarch64,
                                   # mint metas; sign+verify iff
                                   # ABOX_SIGNING_PRIVKEY_B64 is set
                                   # (base64 raw 32-byte seed),
                                   # else leaves unsigned metas and
                                   # says so (ABOX_OTA_REQUIRE_SIGN=1
                                   # makes a missing key fatal, CI)
```

Outputs in `dist/ota/`: `abox-rs-<version>-<arch>` (static musl,
ELF arch checked against the label), `ota-meta-<arch>.json`
(signed) + `.unsigned.json`, `SHA256SUMS`. The signer pubkey is
pinned to `release-2026`; a different key refuses to sign.

CI: `.github/workflows/ota-release.yml` is triggered manually via
`workflow_dispatch` only (publishing is a maintainer decision to
dispatch; nothing publishes on push). The `build-sign` job runs
the drill first, builds both architectures and signs with the
`signing` environment secret `ABOX_SIGNING_PRIVKEY_B64_ENV` (same
as the Bash mirror workflows). The `publish` job — the only job
with write permission — then publishes automatically: it
re-verifies the signed metas, creates the `abox-ota` release as a
draft if absent, uploads the versioned assets (an already
published asset with a different digest is an error; versioned
assets are immutable), uploads `SHA256SUMS` last, and un-drafts
the release.

## Client downloader (`ota check` / `ota update`)

`src/ota_download.rs`, fixed release base
`https://github.com/alariclin/A-Box/releases/download/abox-ota`:

- `ota check --live` fetches `ota-meta-<arch>.json` (https-only,
  64 KiB cap), verifies it in full (signature / seq / expiry /
  arch / sha256 shape / rollback blocklist / downgrade gate
  against recorded + compiled version), and reports whether a
  newer signed release exists. No package is downloaded.
- `ota update --live` additionally derives the package asset
  name `abox-rs-<version>-<arch>` from the verified meta
  (version must be a plain numeric tuple), downloads it
  https-only with the signed `size` as the exact cap (64 MiB
  hard ceiling), then hands it to `apply_ota`, which re-runs
  every check plus the package sha256 and seq high-water
  before the atomic swap. Any failure leaves the installed
  binary untouched; the previous generation is retained for
  `rollback-legacy`.
- Downloads share the host-action dual gate: `--live` plus
  `ABOX_RS_ALLOW_LIVE=1`. Offline installs keep working via
  `ota --pkg F --meta F`.
- Arch labels are `x86_64` / `aarch64` everywhere (meta file,
  asset name, signed `arch` field), matching ota-release.sh.
