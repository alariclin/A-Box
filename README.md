<div align="center">
  <img src="icon.webp" width="230" alt="A-Box">
  <h1>A-Box</h1>
  <p><b>One-click deployment and management toolkit for Linux network services</b> — Xray / sing-box / Hysteria 2 · six-language menu</p>
  <p>
    <img src="https://img.shields.io/badge/license-GPLv3-blue" alt="license">
    <img src="https://img.shields.io/badge/platform-Linux-orange" alt="platform">
  </p>
  <p>
    <a href="README.md">English</a> ·
    <a href="README-zh.md">简体中文</a> ·
    <a href="README-zh-tw.md">繁體中文</a> ·
    <a href="README-ja.md">日本語</a> ·
    <a href="README-ru.md">Русский</a> ·
    <a href="README-fa.md">فارسی</a>
  </p>
</div>

---

## Screenshot

Main menu (status matrix, system / network information and the deployment menu):

![Main menu](docs/showcase-menu-en.png)

Toolbox (menu 11):

![Toolbox](docs/showcase-toolbox-en.png)

More protocols (menu 18):

![More protocols](docs/showcase-more-protocols-en.png)

XHTTP-CDN (menu 18 -> 8 -> 2):

![XHTTP-CDN](docs/showcase-xhttp-cdn-en.png)
Options: Trojan-Reality (Xray/sing-box), TUIC (sing-box), AnyTLS (sing-box), SOCKS5/Mixed (Xray/sing-box), ShadowTLS (sing-box), Argo (CDN), Snell-V6 (sing-box), VLESS-XHTTP-Reality, Shadowsocks-2022 (shadowsocks-rust)

Mainland blacklist (toolbox item 19):

![cn-block](docs/showcase-cn-block-en.png)

## What it is

A-Box deploys and maintains proxy and network services on a Linux VPS: it installs and configures Xray, sing-box and the official Hysteria 2 server and generates client configurations. Day-to-day operations — firewall rules, Fail2ban protection, DNS settings, backups, upgrades and diagnostics — live in one interactive menu in six languages. Nothing is deployed before you pick it in the menu, and destructive actions ask for confirmation first.

## Quick start

Run this on your VPS:

```bash
curl -fsSL https://raw.githubusercontent.com/alariclin/A-Box/a9605a671d5369ac3840e9cc41b8a51a74f23355/install.sh -o A-Box.sh && sudo bash A-Box.sh
```

- Third-party mirrors are transport only, not an official endpoint: download, byte-compare against the official source above (`cmp`), and only then run. The installer verifies the signed download before running it, and says so on screen if it must downgrade the check (missing `python3`/`openssl`).
- Reopen the menu by running `sudo bash A-Box.sh` again; arguments such as `--lang en` pass through (see Command line below). On a fresh Alpine system, run `apk add --no-cache bash curl sudo` first.

## Main menu

| No. | Xray-core | No. | sing-box |
|---:|---|---:|---|
| 1 | VLESS-Vision-Reality | 6 | VLESS-Vision-Reality |
| 2 | VLESS + SS-2022 | 7 | VLESS + SS-2022 |
| 3 | Shadowsocks-2022 | 8 | Shadowsocks-2022 |
| 4 | Hysteria 2 (official server) | 9 | Hysteria 2 (sing-box) |
| 5 | All protocols: 3-in-1 (Xray+Hy2) | 10 | All protocols: 3-in-1 (sing-box) |

The Xray 3-in-1 combines Vision (TCP 443), Shadowsocks-2022 (TCP/UDP 8443) and Hysteria 2 (UDP 443). The sing-box 3-in-1 combines Vision, Shadowsocks-2022 and Hysteria 2; it does not include XHTTP. XHTTP is available as a standalone entry under menu 18 (More Protocols). Shadowsocks-2022 and Hysteria 2 run their native companion servers by default (shadowsocks-rust / official Hysteria); the recorded implementation lives in `/etc/ddr/.env` as `SS_IMPL` / `HY2_IMPL` (`native` or `builtin`).

| No. | Tools & system | No. | Operations |
|---:|---|---:|---|
| 11 | Toolbox | 16 | Wipe nodes & reset environment (delete one / wipe all / reset) |
| 12 | View node configs & links | 17 | Monthly traffic quota |
| 13 | User guide & manual | 18 | More protocols (submenu below) |
| 14 | Update cores & A-Box (OTA) | 19 | Language settings |
| 15 | VPS optimization | 20 | Uninstall A-Box & cores |
| 0 | Exit | | |

### More protocols (menu 18)

Standalone deployments, independent of the combined bundles above. Each one asks for a port, generates or accepts a password, verifies the configuration with the core before writing it, registers its share link under menu 12, and refreshes the Fail2ban rules when it finishes. Where a protocol uses an SNI, deployment offers a choice: press Enter for automatic best-SNI selection or type a domain; the SNI of an already deployed node can be changed later in the toolbox (item 12).

| No. | Protocol | Notes |
|---:|---|---|
| 1 | Trojan-Reality | Standalone Trojan with REALITY; choose the Xray or sing-box core |
| 2 | TUIC | TUIC v5 on sing-box, UDP, self-signed certificate |
| 3 | AnyTLS | AnyTLS on sing-box, with REALITY |
| 4 | SOCKS5 / Mixed | Standalone SOCKS5 with authentication; choose the core |
| 5 | ShadowTLS | ShadowTLS v3 on sing-box, detouring to an internal Shadowsocks-2022 inbound |
| 6 | Argo (CDN) | VMess / VLESS over WebSocket through a Cloudflare Tunnel — no inbound port is opened on the server. Temporary quick tunnels get a random `*.trycloudflare.com` address that changes on restart; fixed tunnels use your own domain and tunnel token |
| 7 | Snell-V6 | Snell v6 on sing-box, TCP/UDP, random default port (20000–55000), UUID as PSK; requires sing-box 1.14+ / Shadowrocket / Surge 5.20+ / 6.7+ / Throne — v1–v4 clients cannot connect to a v6 node |
| 8 | VLESS-XHTTP-Reality | VLESS + XHTTP + Reality on Xray, default port 2053; direct deployment (Reality SNI, mode auto, path /xhttp). Its submenu also offers CDN Full (strict) deployment: clients connect to your Cloudflare orange-cloud domain on 443 and Cloudflare forwards to the origin XHTTP+TLS inbound (default port 2083, mode packet-up, path /xhttp-cdn) with an Origin CA or trusted public certificate you supply at runtime; disable keeps the settings for restore |
| 9 | Shadowsocks-2022 (shadowsocks-rust) | Standalone native Shadowsocks-2022 on shadowsocks-rust, TCP/UDP, default port 8443 |

## Status panel

The top of the menu shows a 16-cell status matrix (running / not started / fault) for Xray, sing-box, Hy2, Trojan, TUIC, AnyTLS, ShadowTLS, SOCKS5, WARP, Cloudflare, Fail2ban, Wallos, Traffic, Docker, BBR and Firewall, followed by system, hardware and network lines. The network line identifies the egress IP's location and type (datacentre / residential / mobile, anycast or native). Deployed nodes are listed with their ports and SNI. A green cell means the service is running or listening; it is not an end-to-end connectivity test — verify with a client. The users section below lists, per node, the active users with their own traffic (shown in M/G units), quota and expiry when set; blocked or disabled users are not shown on the panel — they are managed in the toolbox (item 14).

## Toolbox (menu 11)

| No. | Function | No. | Function |
|---:|---|---:|---|
| 1 | A-Check IP reputation check | 9 | Local SNI selection test |
| 2 | System benchmark & download speed test | 10 | Mini-host SNI selection test |
| 3 | IP quality / streaming / route test | 11 | SNI test records |
| 4 | Export redacted diagnostics | 12 | Edit node SNI |
| 5 | WARP & split routing | 13 | Configuration backup / restore |
| 6 | Swap memory (zram / swap file) | 14 | Multi-user / subscription export |
| 7 | VPS one-click optimization | 15 | Wallos install / upgrade / backup |
| 8 | IP / DNS / timezone / source settings | 16 | Specified-IP access (only listed IPs connect) |
| 17 | Custom shortcut | 18 | SSH key-only login (disable password) |
| 19 | Block mainland domains & IPs | 0 | Back to main menu |

The test scripts (items 2–3) fetch upstream first but run the upstream copy only when its SHA-256 matches the digest pinned in the binary (plus a structural sanity check and `bash -n`). If the upstream fetch fails or the digest differs, they fall back to the copies in the verified `test-tools-mirror` release (Ed25519 signature + SHA-256 verified); if both are unavailable, nothing is executed. A-Check (item 1) instead runs only the pinned copy from the verified `test-tools-mirror` release (Ed25519-signed SHA256SUMS + SHA-256 + structural checks); if any check fails, nothing is executed — there is no live fetch and no fallback to a local cache.

Item 1, **A-Check**, is the IP-reputation checker from the companion [A-Check](https://github.com/alariclin/A-Check) project. It runs only the pinned Rust binary (`acheck-rs-x86_64` / `acheck-rs-aarch64`, extracted from the upstream A-Check release) from the verified `test-tools-mirror` release: it must match the Ed25519-signed SHA256SUMS entry, the signed manifest must name its version, and it must pass the ELF structural check before it runs; it is executed from the verified temporary file rather than the shared cache path (a verified copy is also installed under `/etc/ddr/tools`). If any check fails, nothing is executed — there is no live fetch from the A-Check repository and no fallback to a previously cached copy. No Python is required.

**Multi-user management (toolbox item 14).** Every deployed node — combos and standalone protocols alike, on Xray, sing-box and the official Hysteria 2 — can carry multiple named users, each with its own credential and share link / QR code. Per user you can set a monthly traffic quota (GB), an expiry (in days) and an allowed time window. A background check runs every 5 minutes and enforces them: expired, over-quota or out-of-window users are revoked automatically (on Xray cores the revocation is hot, with no restart). Per-user traffic statistics and quota enforcement exist on the Xray family (StatsService); the official sing-box binary exposes no per-user statistics, so on sing-box only expiry and time-window rules apply. The official Hysteria 2 per-user traffic statistics are wired in as read-only reconciliation (toolbox item 14, warns at 80%, never kicks); hard quota enforcement waits until the numbers are verified. All user links can be exported at once as subscription files.

**Multiple instances of one protocol.** When a standalone protocol already exists on a core, its deploy entry now offers "add another instance": the extra copy gets its own port, credentials and user list (tags suffixed -2, -3, ...) and is managed and deleted independently.

**Safety & alerts, placed with the feature they belong to (no separate submenu).** Hysteria 2 per-user traffic read-only reconciliation (warns at 80%, never kicks) and outbound alerts (Telegram/ntfy/Webhook/email, notify-only) live in multi-user management (toolbox 14); the hourly Reality target patrol (switches to a verified backup only after 3 consecutive failures) is in Edit node SNI (toolbox 12); the core version safety floor (rollback never lands on a dangerous build) applies in core upgrade/rollback (main menu 14); SSH key-only login and its 10-minute trial (auto-reverts if unconfirmed, anti-lockout) are in toolbox 18; the read-only security audit with certificate inventory is under diagnostics (toolbox 4); opt-in automatic security updates (never auto-reboots) are in VPS one-click optimization (toolbox 7). Toolbox 19 is the mainland blacklist alone.

## Subsystems

**Client configurations.** Every deployment prints a share link and a QR code (links over 900 bytes are not drawn as terminal QR; copy the link or use the export bundle). Menu 12 re-displays node parameters and links, shows a link QR code, and generates the unified export bundle under `/etc/ddr/export/` (`main/` administrator bundle plus isolated `users/<name>/` bundles; also `ops export [--server HOST] [--user NAME]`). Each bundle carries `nodes.uri.txt`, `subscription.base64.txt`, `mihomo-proxies.yaml`, `mihomo.yaml`, `sing-box-outbounds.json`, `sing-box.json`, `surge.conf` and `quantumultx.conf`, with a credential-free `manifest.json` recording per-format omissions (for example AnyTLS+Reality is omitted from Mihomo, XHTTP from sing-box/Quantumult X, Snell v6 is Surge/Mihomo-only). No online subscription server is included in this version; exports are local files only. Per-user node names carry the user prefix, and duplicate names across cores carry the core suffix. The Xray core pin is raised to v26.12.31 after config and live cross-version tests; upstream release notes are still pending and issues will be rechecked after 48 hours.

**VLESS native encryption (opt-in).** Xray's native VLESS encryption is available only as an explicit opt-in on separate inbounds; existing REALITY/TLS inbounds are not changed. Manage it with `--vless-enc enable|disable|status`. Only Xray clients can connect to these inbounds.

**WARP & split routing.** One-click Cloudflare WARP egress as a native WireGuard outbound/endpoint, with streaming, CN-direct and global presets, plus custom domain routing rules and multi-host SOCKS5 outbounds. Anonymous WARP registration requires explicit enablement: interactive use asks for confirmation first, and automation must set `ABOX_WARP_ENABLE=1` (an existing persisted account needs no new consent).

**Mainland blacklist (opt-in, off by default).** When an app on your phone or computer quietly reports data (location, device, usage) to a mainland server, the connection is cut right here on the server. The cost: mainland websites and apps will not open through this node. In the full tier 198 essential domains (60 essential + 138 suggested) plus optional packs (Kaspersky, Lenovo, HoYoverse, Geetest, mainland AI) are let through; an essential-only tier and strict preset-off are also available, and Hong Kong/Taiwan/Macau are not blocked by default (turn that on separately if needed). It covers every protocol (Xray, sing-box, Hysteria 2, Shadowsocks-2022) from the same Loyalsoldier Geo data, updated weekly; turning it off restores your configs exactly. Note: Shadowsocks-2022 is one tier weaker -- the let-through list cannot be done on that protocol, so push/update domains may be blocked when they go through it. Manage it in toolbox item 19, or answer the question during deployment. It cannot be combined with the CN-direct preset. The preset whitelist can also be turned off in the same menu for strict block-everything, at the cost of possible connectivity-check, push and system-update breakage.

**Specified-IP access (toolbox item 16).** Pick a deployed proxy port (VLESS, Hysteria 2, TUIC, AnyTLS, ShadowTLS, Snell, Shadowsocks, SOCKS5, Trojan and the rest) and only the IPs on your list may connect to that port; every other IP cannot connect, and ports you do not pick are unaffected. On a landing server list the frontend node IP, for direct use list your local egress IP — a wrong entry locks you out, so every change is a trial that must be confirmed within the time limit or it is automatically undone, and the current SSH source IP can be added in one pick. Native iptables/ip6tables backend only; UFW, firewalld and native nftables are refused explicitly rather than written under. This is not the mainland block above: that controls where traffic goes, this controls who may connect in.

**Split-routing editor, core rollback, and scripted setup.** The editor (toolbox item 5) sends a kind of website down a chosen path -- direct, WARP, a landing server, or blocked -- with typed rules, ordering, and a preview of conflicts and uncovered protocols; presets only touch their own rules. For the four cores (Xray, sing-box, Hysteria, shadowsocks-rust), core upgrades keep the previous two versions on the machine, so a bad upgrade rolls back offline in one step and stays pinned until you clear the pin (menu 14); this rollback pin covers those four cores only. For automation, `deploy`/`policy`/`upgrade` accept a JSON manifest with `--plan` (read-only preview) and `--apply` (idempotent), `--json` output, and exit codes 0/2/3/4/5; secrets go in a separate 0600 file, never in the manifest.

**DNS settings.** Automatic measurement picks the fastest resolver from live queries for plain DNS, DoT and DoH; there are also custom entries, Cloudflare / Quad9 presets, a rollback snapshot of the previous configuration, and a three-mode stack setting (IPv4 only / IPv6 only / dual stack). DoT applies through systemd-resolved; DoH runs through a local dnscrypt-proxy forwarder.

**Wallos.** Optional self-hosted subscription tracker (Docker). The menu installs the `bellamy/wallos@sha256:4a1307d062877f39b741844dcd9b2ea33aaf7a9abf33590ecc0c72a186377225` image bound to `127.0.0.1` by default; data persists under `/opt/wallos`, the previous generation is snapshotted for rollback, and status/backup/repair are in the same toolbox page. A public HTTPS frontend or tunnel is not bundled — put your own reverse proxy (for example Caddy `2.11.9` or newer) or tunnel in front, and never enter personal data over plain HTTP.

**Active defense.** Fail2ban is installed automatically when missing. Its jails cover SSH plus every public port found in the live Xray / sing-box configurations — not just the ports of the last deployment — with incremental ban times. Wallos gets its own jail on its login endpoint.

**Fast mode.** Toggle it in toolbox item 8 (host settings → UX mode); the state is recorded in `/etc/ddr/.fast-mode` and skips repeated confirmation prompts during deployments. There is no environment-variable switch.

**Native companion selection.** Shadowsocks / Hysteria run the native companion core by default (shadowsocks-rust / official Hysteria); the recorded choice is `SS_IMPL` / `HY2_IMPL` in `/etc/ddr/.env` (`native` or the sing-box `builtin`). There are no `ABOX_SS_IMPL` / `ABOX_HY2_IMPL` environment preselects. For a private Wallos deployment, putting Cloudflare Access in front of the tunnel hostname is recommended so the login page is not publicly reachable.

**Backup, upgrades, OTA.** Configuration backup/restore uses a versioned manifest with a recovery key (`--export-backup-key`). Core upgrades keep existing node parameters. A-Box's own OTA update downloads from the `abox-ota` release and verifies fail-closed before installing: the Ed25519-signed meta (`abox-ota-meta-v1` protocol), the binary's SHA-256, architecture match, expiry, and an anti-rollback sequence — any check failing refuses the update. The first install through the bootstrap applies the same checks, subject to the explicit downgrade note in Quick start. Xray Geo data can be updated separately.

**Core versions.** Xray, sing-box, Hysteria and shadowsocks-rust all default to the latest official stable release (`auto-stable`; draft/prerelease tags excluded). There is no cooling-off period; adoption still requires SHA-256 manifest verification, a binary version probe, a config check and a health gate. After an upstream download failure in `auto-stable` mode, automatic recovery re-selects a version: it tries the same-tag versioned mirror first, then the current verified mirror version, which may be older. If no usable upstream or mirror candidate exists, installation is refused; there is no automatic fixed-pin fallback. An explicit version can be requested in menu 14 or with `core --name <core> --version X.Y.Z`; for an explicit request, mirror recovery must match the selected tag exactly and never silently switches versions. For these four cores there is no `pinned` policy and no `ABOX_*_VERSION` / `ABOX_*_UPDATE_POLICY` environment override (the cloudflared fallback pin below is the exception). Xray >= `v26.9.8` has a REALITY ML-KEM ClientHello requirement that can break client interoperability, so client handshakes must still be verified when adopting a new Xray release. Argo cloudflared installs the latest stable release after digest/checksum cross-verification, falling back to the verified pin `2026.12.2`; the Wallos HTTPS frontend Caddy is not bundled — if you install it yourself, use Caddy `2.11.9` or newer. Ed25519 signature verification is enforced where signatures are published (see `docs/SIGNING.md`). Superseded assets in `core-binaries` are pruned on mirror refresh; historical compatibility-pin mappings do not guarantee availability, so this release is not a multi-version rollback store.

**SNI candidates.** The repository ships a seed list of 746 candidate hostnames (`data/sni-candidates.txt`, embedded in the Rust binary). The toolbox can test them from the target VPS (full or mini test) and records the results. A listed hostname is only a candidate: it is not a guarantee that it works from your network or suits a specific REALITY deployment. The workflow fails closed when no valid list is available.

## Command line

| Command | Purpose |
|---|---|
| `sudo bash A-Box.sh` | Open the interactive menu (bootstrap downloads and verifies the signed Rust binary first) |
| `sudo bash A-Box.sh --help` | Show command-line help |
| `sudo bash A-Box.sh --lang zh` / `zh-tw` / `en` / `ja` / `ru` / `fa` | Start with a given UI language |
| `sudo bash A-Box.sh --self-test` | Run the built-in self-tests (compatibility alias) |
| `sudo bash A-Box.sh --status` | Show managed services and configuration status (alias of `status`) |
| `sudo bash A-Box.sh --start` / `--stop` | Start or stop the managed services (compatibility aliases) |
| `sudo bash A-Box.sh --version` | Show the A-Box version and build identifier |
| `sudo bash A-Box.sh --vless-enc enable\|disable\|status` | Manage VLESS native encryption (alias of `vless-enc`; separate opt-in inbounds, Xray clients only) |
| `sudo bash A-Box.sh deploy\|policy\|upgrade --manifest FILE (--plan\|--apply) [--json]` | Scripted deploy/policy/upgrade from a JSON manifest (secrets in a separate 0600 file) |
| `sudo bash A-Box.sh --export-backup-key /secure/path.key` | Export the backup recovery key (compatibility alias) |
| `sudo bash A-Box.sh --convert-legacy-backup OLD.tar.gz /root/converted` | Convert a legacy backup to the current format (compatibility alias) |

`--self-test`, `--status`, `--start` / `--stop`, `--vless-enc`, `--export-backup-key` and `--convert-legacy-backup` are compatibility aliases for the Rust binary's native commands. A passing self-test does not replace a real installation or a client connectivity test.

## System requirements

Systems (14): Debian 10 / 11 / 12 / 13, Ubuntu 20.04 / 22.04 / 24.04, Rocky Linux 8 / 9, AlmaLinux 8 / 9, Fedora 40, Alpine 3.18 / 3.19. The Rust static musl binary passed a 14-system container matrix over this list, and the same build passed a 159/159 functional matrix on three real machines — Ubuntu (S1), Debian 13 (S2) and aarch64 (Osaka) — run in a sandbox root with high ports. That matrix did not verify a real `--live` deployment, systemd start/stop, or host firewall changes, so test on your own VPS before production use; the 14-system result is not a claim that every listed system was live-deployed.

| Item | Requirement |
|---|---|
| Init system | systemd or OpenRC (the A-Box binary itself is static musl, with no glibc or runtime dependency; host operations still use system tools such as curl and openssl) |
| CPU | amd64 / x86_64 or arm64 / aarch64 |
| Privileges | root, or sudo |
| Network | Access to the OS package repositories and to GitHub / upstream release endpoints; the ports you deploy must be reachable (open them in your cloud provider's firewall as well) |

## Notes

- The panel's IP-type and location data comes from public IP-intelligence services and can occasionally be wrong; the multi-source check reduces, but does not eliminate, errors.
- If you put your own Caddy with a Let's Encrypt IP certificate in front of Wallos, the certificate is short-lived (about 160 hours), is renewed by your Caddy, and appears in public Certificate Transparency logs, as all publicly trusted certificates do.
- Temporary Argo tunnel addresses change every time cloudflared restarts. Use a fixed tunnel with your own domain for a stable address.
- BBR/FQ tuning, DNS changes and WARP routing are applied only when you select them, and DNS / tuning changes keep a rollback path.
- Keep backups and the recovery key in a separate, protected location.

## Compliance and disclaimer

Use this project only on servers, networks and systems that you own, manage, or have explicit permission to operate, and only in compliance with the laws and regulations that apply to you — including local rules on encryption, proxying and network access. It is intended for systems administration, network testing and research in authorised environments. Do not use it for unauthorised access, attacks, abuse, or evading lawful oversight.

The software is provided "as is", without warranty of any kind. Review the bootstrap before running it, confirm the binary signature check passed, and keep recoverable backups before maintenance or upgrades. You are responsible for the legal, operational and security consequences of using it.

## Feedback and license

- Issues: [GitHub Issues](https://github.com/alariclin/A-Box/issues)
- Released under the [GNU General Public License v3.0 (GPLv3)](LICENSE).
