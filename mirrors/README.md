# Release mirrors

Large binary archives belong in GitHub Releases rather than the Git tree.

## A-Box OTA binaries

The A-Box Rust binaries (static musl for x86_64 and aarch64,
a few MB each; see the Release assets for exact sizes) are distributed from the fixed-tag `abox-ota`
Release: versioned, immutable assets `abox-rs-<version>-<arch>` plus
per-architecture signed meta `ota-meta-<arch>.json` (protocol
`abox-ota-meta-v1`, Ed25519; see `docs/SIGNING.md`). The pinned
`install.sh` is only a thin bootstrap that downloads the matching
binary from this Release, verifies it fail-closed (signature,
SHA-256, architecture, expiry, anti-rollback sequence), and runs it;
the binary's own OTA update uses the same Release and checks. Keep
the `abox-ota` tag stable and never delete it; a fresh signed meta
must be published before the current one expires, even without a new
version.

## Core binaries

The stable core recovery endpoint is the Release [`A-Box Core Binary Mirrors`](https://github.com/alariclin/A-Box/releases/tag/core-binaries), with the fixed tag `core-binaries`. Keep this tag stable across routine A-Box releases. Xray, sing-box, Hysteria and shadowsocks-rust all default to `auto-stable`; fixed-name compatibility assets are not the default installation path for Xray. When resolving a new automatic target, A-Box tries official upstream stable-release metadata before current mirror metadata. Mirror assets must pass validation against `SHA256SUMS` and the actual binary version. If an upstream asset download fails, automatic recovery first tries the exact target tag in the versioned mirror, then the current verified mirror version, which may be older; there is no automatic fixed-pin fallback. Explicit version requests (menu 14 or `core --name <core> --version X.Y.Z`) may use mirror recovery only when the asset matches the selected tag exactly, never by substituting another tag. If no usable candidate remains, installation is refused. The former versioned Release `core-mirrors-v171` has been removed; older A-Box copies that hard-code that tag can no longer download assets from it. New deployments must use `core-binaries`.

There is no `pinned` policy and no `ABOX_*_VERSION` / `ABOX_*_UPDATE_POLICY` environment override: cores follow `auto-stable`, or an explicit version requested in menu 14 / `core --name <core> --version X.Y.Z`. Historical mirror mappings do not guarantee that the corresponding versions remain available. See the `CORE-VERSIONS` asset in this Release for the current version pointer. For explicit versions, mirror recovery never silently changes the selected version; automatic recovery may instead select the current verified mirror version. Installed cores below the security floors in `ops audit` (xray 26.10.31, sing-box 1.13.0, hysteria 2.9.2, shadowsocks 1.23.0) are flagged there; there is no `ABOX_ALLOW_CORE_DOWNGRADE` switch.

### Per-core update policy

- **Xray / sing-box / Hysteria / shadowsocks-rust: `auto-stable`.** All four default to the latest official stable release, excluding drafts and prereleases. There is no cooling-off period; adoption still requires binary verification, a config check and a health gate. New automatic targets are resolved from upstream stable-release metadata first, then current mirror metadata. If an upstream download fails, recovery tries the same-tag versioned mirror before the current verified mirror version, which may be older. If no usable upstream or mirror candidate remains, installation is refused rather than falling back automatically to a fixed compatibility pin. Xray >= `v26.9.8` introduces the REALITY ML-KEM ClientHello requirement; A-Box exports `support-x25519mlkem768` in Clash YAML, and client interoperability must still be verified when adopting a new Xray release.

Explicit versions are requested in menu 14 or with `core --name <core> --version X.Y.Z`; mirror recovery for an explicit version must match the selected tag exactly and cannot silently substitute another version.

### No multi-version rollback store

After new assets have been verified and published, mirror refresh prunes superseded assets with `scripts/prune-core-mirror.sh`. The Release does not guarantee retention of previous-version rollback candidates and must not be treated as a multi-version rollback store. Versioned filenames are immutable; never overwrite an existing asset.

### Utilities (Argo / WARP)

The mirror also carries the two versioned helper binaries used by standalone features: `cloudflared-<version>-linux-<arch>` (Argo tunnels) and `wgcf_<version>_linux_<arch>` (WARP provisioning), for amd64 and arm64. cloudflared tracks the latest stable release: The cloudflared version floor built into the Rust binary is the verified fallback floor, not a cap — install and update resolve the latest stable release first and accept it only when the GitHub API asset digest and the release-notes SHA-256 checksum agree, and a recorded target above the latest stable result is retained rather than silently downgraded. wgcf likewise tracks the upstream latest release: the mirror refresh resolves the latest ViRb3/wgcf release and A-Box resolves it at runtime too (an older installed wgcf is upgraded automatically). Both are verified like core assets (official digest, architecture, version probe where available). A-Box tries the mirror copy first and falls back to the official release URL for the resolved version; either way, the downloaded bytes must match the SHA-256 digest from that release (API asset digest, or the release's checksums.txt).

## Wallos recovery

The stable Release name is `wallos-mirror`; asset names are fixed and contain no version suffix:

- `wallos-source.tar.gz` — source archive for the latest non-prerelease upstream release, including its license.
- `wallos-linux-amd64.tar.gz`, `wallos-linux-arm64.tar.gz` and `wallos-linux-armv7.tar.gz` — Docker archives tagged with the exact version recorded in the manifest.
- `wallos-manifest.txt` and `SHA256SUMS` — upstream tag, image tag, retrieval time, architecture, and checksums.
- Versioned rollback assets for the two retained generations (the latest two stable upstream releases: current + one rollback): `wallos-versions.txt` lists the retained tags, and each retained version carries `wallos-manifest-vX.Y.Z.txt` plus `wallos-linux-<arch>-vX.Y.Z.tar.gz` archives, all recorded in `SHA256SUMS`. Older published versions are pruned only after the new generation is verified and published.

The Wallos workflow updates this Release with `--clobber`. The current A-Box client installs the Docker Hub image (`bellamy/wallos@sha256:2bafb54e0068af7a7841a4d88769c485ae6d155c4b7fcfcf3f1086dfb6621842` by default — the v6.2.0 multi-arch index digest, pinned in `src/wallos_acme.rs`; never the mutable `latest` tag) directly and does not consume this recovery copy automatically; the mirror is a manually usable recovery store. Wallos data backups are staged and validated before publication; Wallos binds to loopback by default.

## Benchmark and IP-quality tools

The stable Release name is `test-tools-mirror`; asset names also remain fixed:

- `bench.sh` — upstream VPS benchmark script.
- `Check.Place.sh` — upstream IP quality / streaming / route script.
- `acheck-rs-x86_64` / `acheck-rs-aarch64` — the A-Check IP-quality tool (Rust binaries extracted from the upstream A-Check release zips; A-Check is Rust-only since v4.17.0); refresh requires a manually reviewed `KNOWN_GOOD_SHA256` pin for `bench.sh`, `Check.Place.sh` and both `acheck-rs-*` binaries alike.
- `YABS-LICENSE` and `IPQuality-LICENSE` — upstream license texts.
- `test-tools-manifest.txt` and `SHA256SUMS` — source URLs, retrieval time, validation results, and digests.

For bench/IP-quality the toolbox tries the upstream script first and runs it only when its SHA-256 matches the digest pinned in the binary (`BENCH_UPSTREAM_SHA256_PIN` / `CHECK_PLACE_UPSTREAM_SHA256_PIN` in `src/toolbox.rs`, refreshed together with this mirror), after size, shebang, HTML error-page signature and Bash-syntax checks; it displays SHA-256 and asks for confirmation. On any upstream fetch failure or digest mismatch it falls back to the mirror copy, which is only executed after its digest matches the Ed25519-signed `SHA256SUMS`. A-Check runs only the pinned signed mirror binary for the host architecture (no live fetch, no Python). These checks are not a complete security audit of third-party scripts.

## Geo data mirror

The stable Release name is `geo-mirror`; it is the signed fallback that `fetch_geo_data` uses when the unauthenticated GitHub API is rate-limited. It mirrors the Loyalsoldier `geoip.dat` / `geosite.dat` assets under fixed names, plus `geo-manifest.txt` (upstream tag, upstream publish time and retrieval time), `SHA256SUMS` and its detached signature `SHA256SUMS.sig`. Each generation is also uploaded under generation-suffixed names (`geoip.<tag>.dat`, `geosite.<tag>.dat`, and matching manifest/signature copies) before the fixed names are replaced, and the current plus newest other generation are retained, so a failed refresh never destroys the last usable signed mirror. `.github/workflows/update-geo-mirror.yml` refreshes it daily (and on manual dispatch; the default manual run is a non-publishing dry run). The client verifies the signature and hashes before use, applies a freshness gate (30 days by default) and refuses generation rollback.

## Updating mirrors

`.github/workflows/update-core-mirror.yml` runs every 3 days and can be dispatched manually; pull requests run the same publisher in a read-only dry run, while manual dispatch also defaults to a non-mutating dry run. Set `dry_run=false` only to publish manually. It downloads each upstream core repository's `releases/latest` asset set. For utilities, it reads cloudflared's verified fallback floor from the Rust binary's built-in constant (A-Box itself resolves the latest stable cloudflared at runtime; see above) and resolves the latest ViRb3/wgcf release. It rejects draft/prerelease tags, requires exact official URLs and GitHub-provided SHA-256 digests, validates archive structure and ELF architecture, and probes executable-reported versions where the CI runner can run that binary (native amd64 glibc builds). Cross-architecture and musl variants are not executed on the runner; their official digest and architecture are checked, and A-Box revalidates the actual binary version on the target before installation. Versioned filenames are immutable: if a versioned filename already exists with a different digest, the workflow fails instead of overwriting the existing asset. It updates `CORE-VERSIONS` and publishes `SHA256SUMS` last, then runs `scripts/prune-core-mirror.sh` to delete superseded assets; historical versions are not retained as a multi-version rollback archive. `.github/workflows/update-mirrors.yml` separately refreshes Wallos weekly; benchmark/IP-quality scripts are refreshed only by manually dispatching it with `refresh_test_tool_mirror=true`. The checks detect corruption and mismatched versions but do not prove third-party code benign. Mirror metadata carries a detached Ed25519 signature layer: `SHA256SUMS.sig` (and `CORE-VERSIONS.sig` / `wallos-manifest.txt.sig` where applicable) is the base64 of a raw 64-byte Ed25519 signature over the metadata file, verified by A-Box against the embedded public keys (see `mirrors/SIGNING_PUBKEYS` and `docs/SIGNING.md`) before the recorded digests are trusted; a missing or invalid signature fails closed.
