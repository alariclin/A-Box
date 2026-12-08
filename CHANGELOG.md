# Changelog

All notable changes to A-Box are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This file
starts with the 2026-11-09 fix batch; earlier history was not tracked
in a changelog and is not reconstructed here.

## [Unreleased]

### Batches after 2026-11-09 (through tip `9f4917a`)

Summary of the main batches that landed after the 2026-11-09 fix
batch, recorded from the repository history; per-commit detail stays
in `git log` (commit subjects are intentionally title-only).

#### Added

- Native core options: Shadowsocks-2022 can run on the native
  shadowsocks-rust core and Hysteria2 on the official hysteria core,
  selectable for standalone and combined deployments (menu 18-9 for
  native Shadowsocks-2022); native is the default/silent choice,
  core built-in remains available.
- Signed `geo-mirror` Release (Loyalsoldier `geoip.dat` /
  `geosite.dat`) as the `fetch_geo_data` fallback, refreshed daily
  with two generations retained; see `mirrors/README.md`.
- Least-privilege setup guidance, in all six interface languages,
  for Wallos behind Cloudflare Access and for Hysteria2 DNS-01
  certificate issuance. WARP enablement is now explicit.
- `acheck.py` (A-Check) added to the `test-tools-mirror` asset set,
  pinned by a manually reviewed digest like the other tools.
- Unified project icon (`icon.webp`) across the six READMEs.

#### Changed

- cloudflared and Caddy install/update resolve the latest stable
  release first, verified by SHA-256 (and SHA-512 for Caddy)
  against upstream metadata, with the in-script version kept as a
  verified fallback floor (cloudflared 2026.12.0, Caddy 2.11.9);
  a newer recorded target is never silently downgraded. An older
  installed wgcf is upgraded automatically.
- sing-box compatibility/fallback pin refreshed to v1.14.8
  (`ABOX_SINGBOX_DEFAULT_VERSION` / `ABOX_SINGBOX_MIRROR_VERSION`);
  all four cores (Xray, sing-box, Hysteria, shadowsocks-rust)
  default to `auto-stable`.
- Mirror housekeeping: superseded core/Wallos/geo/test-tools assets
  pruned after the replacement generation is verified and
  published (Wallos and geo retain two generations; the core
  mirror keeps the current verified set, 20 assets at last
  cleanup). Mirror metadata (`SHA256SUMS`, `CORE-VERSIONS`,
  `wallos-manifest.txt`) carries detached Ed25519 `.sig`
  signatures, verified fail-closed by the installer.
- `install.sh` is assembled from `src/` modules by `build.sh`
  (byte-identical regeneration, checked in CI); README install
  commands pin a verified commit.

#### Fixed

- Pass-3 review batch: the confirmed Critical/High/Medium findings
  from the full-code review rounds were fixed and re-verified
  (real-device matrix, six languages, 14-system harness).
- Boot autostart: `A-Box-firewall` could run before Docker created
  the filter table, leaving `iptables-save` empty and the restore
  step exiting before Xray/Hysteria started; a prime probe chain
  now forces table creation first, verified by a real reboot with
  all services starting together.
- REALITY first-connection delay: route-only DNS handling removed
  the added lookup latency on the first connection.

Base: tip `3352270` (`2026-11-07`). Fix batch of 2026-11-09
(GPT full review + Sydney real-device matrix + DeepSeek audit).

### Docs (block A1)

- `docs/SIGNING.md`: missing signing key is now documented as
  fail-closed — the CI signing step exits 1 when
  `ABOX_SIGNING_PRIVKEY_B64` is absent (`update-core-mirror.yml`,
  R6C19-02; Wallos manifests in `update-mirrors.yml`, R6C19-03) and
  the pre-publish gate refuses unsigned manifests. The previous
  "skips gracefully" wording contradicted both the workflows and the
  document's own Section 4, and is removed. The single exception is
  documented: the scheduled (non-manual) test-tools refresh logs a
  notice and skips signing.
- `docs/GLOBAL-BEST.md`: control-plane requirement corrected from
  Bash 4.3+ to Bash 4.4+, matching `install.sh`. Removed the
  `--preflight` flag, which does not exist as a CLI flag
  (`install.sh` has 0 occurrences); the real scriptable flags
  `--self-test` and `--status` remain listed.
- Added `THIRD-PARTY-NOTICES`: sing-box is GPLv3 (upstream
  https://github.com/SagerNet/sing-box), with Corresponding Source
  pointers and a written offer under GPLv3 section 6(b). A-Box itself
  remains Apache License 2.0 (`LICENSE`, unchanged).
- Added `SECURITY.md`, `CONTRIBUTING.md`, `CODEOWNERS`,
  `CODE_OF_CONDUCT.md`, GitHub issue templates (bug report, feature
  request) and a pull-request template (see below).

