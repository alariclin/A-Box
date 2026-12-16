# Backups

## Default location

Default backups live in **`/root/A-Box-backups`** (mode 0700,
root-owned), outside the `/etc/ddr` state tree:

- `abox-rs backup` (no `--dest`) creates
  `/root/A-Box-backups/backup-<epoch>`; the menu backup page and
  the pre-uninstall backup create `menu-<epoch>` there; the
  Wallos default backup creates `wallos-<epoch>` there (rotation
  keeps the newest 5 Wallos backups in that home).
- A bundle directory created by A-Box is mode 0700 and its
  internal directories are 0700; bundle files are 0600.
- The separated recovery key stays in
  `/root/A-Box-backup-keys/<bundle>.key` (0700 directory).
- In a sandbox `--root DIR`, the home maps to
  `DIR/root/A-Box-backups`; the host's real `/root` is never
  written.

An explicit `--dest DIR` (or a path typed in the menu) is the
operator's choice and is used as given. A pre-existing explicit
destination keeps its mode; a destination A-Box creates is 0700.

## Legacy location (read-only)

Older versions wrote default backups to `/etc/ddr/backups`.
That home is now read-only compatibility:

- `abox-rs backup list` lists both homes and marks legacy
  entries; `backup list|verify --dest DIR` verifies one bundle.
- Legacy bundles still restore with
  `abox-rs restore --src /etc/ddr/backups/<bundle>`.
- Autorecover still scans the legacy home for candidates.
- No new default backup is written there, and Wallos rotation
  never prunes it.

## Uninstall

A full uninstall never deletes `/root/A-Box-backups` or
`/root/A-Box-backup-keys`; the report names how many backups and
recovery keys were kept and where. Legacy bundles still under
`/etc/ddr/backups` are migrated into `/root/A-Box-backups`
before the state tree is removed (or kept in place and reported
if migration is impossible) — they are never silently deleted.
Purging backups is a manual `rm -rf /root/A-Box-backups` by the
operator.

## Directory modes (H-15)

State, backup, and key directories carry exact modes regardless
of umask, and symlinked ancestors are refused:

| Directory | Mode | Why |
|---|---|---|
| `/root`, `/root/A-Box-backups`, `/root/A-Box-backup-keys` | 0700 | backup bundles and recovery keys |
| `/etc/ddr` | 0711 | traverse-only: `abox-*` cores reach `cn-block` rule files, nobody lists the secret files |
| `/etc/ddr/users.d`, `subscribe`, `warp`, `xhttp-cdn`, `standalone-links.d`, `optbatch`, `core-history`, `fw`, `tools`, `.tx`, `backups`, `.core-download` | 0700 | registries, links, keys, journals, stage/download dirs; root processes only |
| `/etc/ddr/cn-block` | 0755 | public geo rule files read by `abox-*` cores |
| `/etc/hysteria/acme`, `/etc/sing-box/acme` | 0700 | issued private keys; owned by the reading `abox-*` account |
| core config dirs (`/etc/sing-box`, `/etc/hysteria`, `/etc/shadowsocks`, `/usr/local/etc/xray`) | platform/0750-normalized | must stay traversable by their `abox-*` service user; never blanket-0700 |
