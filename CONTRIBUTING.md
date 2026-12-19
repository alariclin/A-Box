# Contributing to A-Box

A-Box is a Rust program (version in `Cargo.toml`). It is distributed as static musl
binaries for x86_64 and aarch64 from the `abox-ota` release; the
pinned `install.sh` in the repository root is only a thin bootstrap
that downloads the signed binary for the detected architecture,
verifies it, and runs it. There is no longer a single-file Bash
product to edit — changes go in the Rust sources.

## Workflow

1. Fork https://github.com/alariclin/A-Box and create a branch off
   the current tip of `main` (CI runs on `main` and `fix/**`
   branches).
2. Make focused changes — one concern per pull request.
3. Verify before opening the PR (see below).
4. Open a pull request against `main`. `main` is branch-protected:
   changes land through pull requests, never by direct push.
5. Fill in the PR template: what changed, why, how it was tested.

Commit messages in this repository are title-only: the message is
exactly `update`, with no body.

## Before you submit

Run the same gates CI runs, from the repository root:

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

- Build both release targets and confirm they are static musl
  binaries of the expected architecture:

  ```bash
  cargo build --release --locked --target x86_64-unknown-linux-musl
  cargo build --release --locked --target aarch64-unknown-linux-musl
  ```

  The toolchain and targets are pinned in `rust-toolchain.toml`
  (channel 1.100.1, the maintainer's verified toolchain); do not
  bump them in an unrelated PR. That channel may not be fetchable
  everywhere — CI itself builds with public stable
  (`RUSTUP_TOOLCHAIN=stable`, MSRV 1.88), and so may you.
- The built-in self-test must pass, from the repository root:
  `cargo run --locked -- --self-test`. It is an offline check in
  the Rust binary itself and needs no root. A passing self-test
  does not replace a real installation or a client connectivity
  test — say in the PR what you actually ran, and on what.
- If you changed user-visible text, keep all six menu languages in
  sync (zh / en / ru / fa / zh-tw / ja), including the six READMEs,
  which are kept line-aligned with each other. Do not ship a feature
  with only the Chinese strings filled in. Protocol and technology
  names (Trojan-Reality, TUIC, AnyTLS, SOCKS5, ShadowTLS, Hysteria,
  Shadowsocks, VLESS, XHTTP, Reality, and the like) are never
  translated — they stay in their Latin original form in every
  language, including brand names in prose.
- Screenshots are per-language renders of the real interface
  (`docs/showcase-*-<lang>.png`); if your change alters a menu,
  re-render the affected screenshots in all six languages with
  virtualised IP / system / hardware details.
- Do not commit secrets, keys, real IPs, real domains or credentials.
  Test fixtures must use documentation-range addresses
  (e.g. `203.0.113.0/24`) and example values only.
- Destructive or host-mutating paths must be exercised in a sandbox
  root with high ports first; never test them against a production
  node. State the boundary of what was verified (for example,
  sandbox matrix vs. a real `--live` deployment) in the PR.

## Versioning and releases

- The version lives in `Cargo.toml`: `version`, `build` and
  `build_epoch` move together and are checked for consistency at
  build time. Bump all three in the same commit, and in that same
  commit update `ABOX_BUILD` and `ABOX_BUILD_EPOCH` in `install.sh`
  to match `build` and `build_epoch` exactly (CI fails on drift).
  `build_epoch` must increase monotonically, because OTA
  anti-rollback compares sequence numbers derived from it.
- Distribution is by signed binary, not by script: the maintainer
  publishes versioned assets plus signed `ota-meta-<arch>.json`
  to the fixed-tag `abox-ota` release (see `docs/SIGNING.md`), and
  the six READMEs pin the bootstrap `install.sh` to an immutable
  commit. Contributors do not publish releases, sign metadata, or
  re-pin the READMEs — do not open a release PR; the maintainer
  handles publishing. Never delete the `abox-ota`, `core-binaries`,
  `geo-mirror`, `test-tools-mirror` or `wallos-mirror` tags.
- If your change touches the bootstrap, keep it thin: architecture
  detection, download, verification, exec — no product logic. Its
  verification downgrade when `python3`/`openssl` are missing must
  stay explicit on screen; never claim a signature was checked
  when it was not.

## Where things live

- `src/` — the Rust product (menu, deployment, OTA verification,
  i18n tables). `src/i18n_data.rs` and `src/sni_library.rs` are
  generated tables embedded in the binary; regenerate them with the
  scripts under `scripts/` rather than hand-editing the blobs.
- `install.sh` — the thin bootstrap only (see above). It forwards
  its arguments to the Rust binary, so compatibility aliases such
  as `--self-test`, `--status`, `--start` / `--stop`,
  `--vless-enc`, `--export-backup-key` and
  `--convert-legacy-backup` are implemented in the binary, not in
  the bootstrap.
- `data/sni-candidates.txt` — the SNI candidate seed list (4,088
  hostnames), embedded into the binary at build time and kept as
  the regeneration source.
- `docs/` — design and operations docs (`docs/SIGNING.md` for the
  Ed25519 mirror and OTA signing) and the per-language screenshots.
- `mirrors/` — mirror metadata and the signing public keys
  (`mirrors/SIGNING_PUBKEYS` is an audit copy; the trust root is
  hardcoded in the binary and the bootstrap).
- `scripts/` — maintainer-side helper scripts (i18n/SNI table
  generation, OTA meta minting and release, mirror upkeep).
- `.github/workflows/` — CI and mirror-update workflows.
- `THIRD-PARTY-NOTICES` — license notices for bundled third-party
  software (sing-box is GPLv3; see that file before redistributing).
