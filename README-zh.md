<div align="center">
  <img src="icon.webp" width="230" alt="A-Box">
  <h1>A-Box</h1>
  <p><b>Linux 网络服务一键部署与管理工具箱</b> — Rust 二进制 v0.1.195 · Xray / sing-box / Hysteria 2 · 六种语言菜单</p>
  <p>
    <img src="https://img.shields.io/badge/license-GPLv3-blue" alt="license">
    <img src="https://img.shields.io/badge/Rust-0.1.195-green" alt="rust">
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

## 界面截图

主菜单（状态矩阵、系统/网络信息与部署菜单）：

![主菜单](docs/showcase-menu-zh.png)

综合工具箱（菜单 11）：

![综合工具箱](docs/showcase-toolbox-zh.png)

更多协议（菜单 18）：

![更多协议](docs/showcase-more-protocols-zh.png)

XHTTP-CDN（菜单 18 → 8 → 2）：

![XHTTP-CDN](docs/showcase-xhttp-cdn-zh.png)
选项：Trojan-Reality (Xray/sing-box)、TUIC (sing-box)、AnyTLS (sing-box)、SOCKS5/Mixed (Xray/sing-box)、ShadowTLS (sing-box)、Argo (CDN)、Snell-V6 (sing-box)、VLESS-XHTTP-Reality、Shadowsocks-2022 (shadowsocks-rust)

大陆黑名单（工具箱第 19 项）：

![cn-block](docs/showcase-cn-block-zh.png)

## 这是什么

A-Box 0.1.195 是一个 Rust 程序，以 x86_64 与 aarch64 双架构静态 musl 二进制分发（约 3.4–3.9 MB，视架构而定）。命令中钉住的 `install.sh` 只是一个薄引导脚本：它识别架构、从 `abox-ota` release 下载对应架构的签名二进制、校验后运行。A-Box 用于在 Linux VPS 上部署和维护代理与网络服务：安装和配置 Xray、sing-box 与官方 Hysteria 2 服务端，生成客户端配置，并把日常运维——防火墙规则、Fail2ban 防护、DNS 设置、备份、升级与诊断——收进一个六种语言的交互菜单。你在菜单里选定之前，不会部署任何东西；破坏性操作都会先要求确认。

## 快速开始

官方来源，命令已锁定到不可变的提交。这一步只下载薄引导脚本；引导脚本随后从 `abox-ota` release 拉取对应架构的签名 Rust 二进制，校验后运行：

```bash
curl -fsSL https://raw.githubusercontent.com/alariclin/A-Box/cfa09d15a8775f66d1a7c3b8ca5d7081d3e3af79/install.sh -o A-Box.sh && sudo bash A-Box.sh
```

第三方镜像（与上面是同一个锁定引导脚本，仅作传输通道，不是官方入口）。不要直接运行：先下载，再与官方来源逐字节比对，通过后才运行。仅在信任该代理时使用镜像；未经核对的镜像文件不得用于生产：

```bash
curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/alariclin/A-Box/cfa09d15a8775f66d1a7c3b8ca5d7081d3e3af79/install.sh -o A-Box.sh &&
curl -fsSL https://raw.githubusercontent.com/alariclin/A-Box/cfa09d15a8775f66d1a7c3b8ca5d7081d3e3af79/install.sh -o A-Box.official.sh &&
cmp A-Box.sh A-Box.official.sh && sudo bash A-Box.sh
```

- 引导脚本只需要 POSIX shell、`curl` 或 `wget`、`sha256sum`；Rust 二进制本身是静态 musl，零运行时依赖。全新的 Alpine 系统运行 `apk add --no-cache curl sudo` 即可（BusyBox 自带的 `wget`/`sha256sum` 也能用）。若缺少 `python3`/`openssl`，引导脚本无法验 Ed25519 签名，会明确降级为 SHA-256 + HTTPS + 钉住的提交，并在屏幕上明示，绝不假装已验签。
- 再次打开菜单时重新运行 `sudo bash A-Box.sh`。本版本不承诺 `ab` / `abox` / `sb` 启动快捷键，不要依赖它存在。
- 参数会经引导脚本透传给 Rust 二进制，例如 `sudo bash A-Box.sh --lang zh`（见下方命令行一节）。
- 生产环境使用前，请通过独立可信渠道核对下载到的引导脚本，并确认二进制验签成功（不是上面说的降级路径）。

## 主菜单

| 编号 | Xray 核心 | 编号 | sing-box |
|---:|---|---:|---|
| 1 | VLESS-Vision-Reality | 6 | VLESS-Vision-Reality |
| 2 | VLESS + SS-2022 | 7 | VLESS + SS-2022 |
| 3 | Shadowsocks-2022 | 8 | Shadowsocks-2022 |
| 4 | Hysteria 2（官方服务端） | 9 | Hysteria 2（sing-box） |
| 5 | 全协议三合一（Xray+Hy2） | 10 | 全协议三合一（sing-box） |

Xray 三合一包含 Vision（TCP 443）、Shadowsocks-2022（TCP/UDP 8443）与 Hysteria 2（UDP 443）。sing-box 三合一包含 Vision、Shadowsocks-2022 与 Hysteria 2，不含 XHTTP。XHTTP 在菜单 18 作为独立入口提供。Shadowsocks-2022 部署（菜单 2/3/5/7/8/10）会询问使用原生 shadowsocks-rust 服务端还是核心内置实现，默认原生；sing-box 的 Hysteria 2 部署（菜单 9/10）同样询问官方 hysteria 服务端还是 sing-box 内置，默认原生。非交互部署取原生默认。

| 编号 | 工具与系统 | 编号 | 运维与策略 |
|---:|---|---:|---|
| 11 | 综合工具箱 | 16 | 清空节点与重置环境（删单个/清空全部/重置环境） |
| 12 | 查看节点配置与参数 | 17 | 流量管控与额度限制 |
| 13 | 使用帮助与说明书 | 18 | 更多协议（子菜单见下） |
| 14 | 核心与 A-Box 升级（OTA） | 19 | 多语言设置 |
| 15 | VPS 一键优化 | 20 | 彻底卸载 A-Box 与核心 |
| 0 | 退出 | | |

### 更多协议（菜单 18）

独立部署，与上面的组合部署互不影响。每个协议都会询问端口、生成或接受密码、写入前先用核心校验配置、把分享链接登记到菜单 12，并在结束时刷新 Fail2ban 规则。涉及 SNI 的协议在部署时可选：回车自动优选，或手填域名；已部署节点的 SNI 可在工具箱 12 修改。

| 编号 | 协议 | 说明 |
|---:|---|---|
| 1 | Trojan-Reality | 独立 Trojan + REALITY，可选 Xray 或 sing-box 核心 |
| 2 | TUIC | sing-box 的 TUIC v5，UDP，自签证书 |
| 3 | AnyTLS | sing-box 的 AnyTLS，带 REALITY |
| 4 | SOCKS5 / Mixed | 独立 SOCKS5，带账号密码认证，可选核心 |
| 5 | ShadowTLS | sing-box 的 ShadowTLS v3，转接到内部 Shadowsocks-2022 入站 |
| 6 | Argo (CDN) | VMess / VLESS 经 WebSocket 走 Cloudflare 隧道，服务器不开任何入站端口。临时隧道是随机 `*.trycloudflare.com` 地址，重启即变；固定隧道用你自己的域名和隧道令牌 |
| 7 | Snell-V6 | sing-box 的 Snell v6，TCP/UDP，默认随机端口（20000–55000），UUID 作 PSK；需 sing-box 1.14+ / Shadowrocket / Surge 5.20+/6.7+ / Throne，v1–v4 客户端无法连接 v6 节点 |
| 8 | VLESS-XHTTP-Reality | Xray 的 VLESS + XHTTP + Reality，默认端口 2053；直连部署（Reality SNI，mode auto，path /xhttp）。其子菜单另有 CDN Full (strict) 部署：客户端连你的 Cloudflare 橙云域名 443，Cloudflare 回源到源站 XHTTP+TLS 入站（默认端口 2083，mode packet-up，path /xhttp-cdn），证书用运行时输入的 Origin CA 或受信公共证书；关闭保留配置可恢复 |
| 9 | Shadowsocks-2022 (shadowsocks-rust) | 独立原生 Shadowsocks-2022（shadowsocks-rust），TCP/UDP，默认端口 8443 |

## 状态面板

菜单顶部是 16 格状态矩阵（运行 / 未开启 / 故障）：Xray、sing-box、Hy2、Trojan、TUIC、AnyTLS、ShadowTLS、SOCKS5、WARP、Cloudflare、Fail2ban、Wallos、Traffic、Docker、BBR、Firewall，其后是系统、硬件与网络信息行。网络行会标注出口 IP 的位置与类型（机房 / 住宅 / 蜂窝、任播或原生）。已部署节点会列出端口与 SNI。绿格只表示服务在运行或端口在监听，不等于端到端连通，请以客户端实测为准。其下是用户区：按节点列出在用用户各自的用量（只用 M/G 单位）、已设的限额与到期；封锁或停用的用户不在面板显示，只在工具箱 14 里管理。

## 综合工具箱（菜单 11）

| 编号 | 功能 | 编号 | 功能 |
|---:|---|---:|---|
| 1 | A-Check IP 纯净度检测 | 9 | 本地 SNI 优选 |
| 2 | 系统性能与下载测速 | 10 | 微型主机 SNI 优选 |
| 3 | IP 质量 / 流媒体解锁 / 回程测试 | 11 | SNI 优选记录 |
| 4 | 导出脱敏诊断包 | 12 | 修改节点 SNI |
| 5 | WARP 与分流管理 | 13 | 配置备份 / 恢复 |
| 6 | 交换内存（zram / Swap）| 14 | 多用户 / 订阅链接导出 |
| 7 | VPS 一键优化 | 15 | Wallos 安装 / 升级 / 备份 |
| 8 | IP / DNS / 时区 / 下载源设置 | 16 | 指定 IP 连接（只让名单 IP 连） |
| 17 | 自定义快捷键 | 18 | SSH 只用密钥登录（关密码） |
| 19 | 屏蔽大陆域名与 IP | 0 | 返回主菜单 |

第 2、3 项的测试脚本默认拉取上游最新版并做结构校验；拉取或校验失败时，回退到经校验的 `test-tools-mirror` 发布中的钉版备份（Ed25519 签名与 SHA-256 双重校验）；两者都不可用时不执行任何脚本。第 1 项 A-Check 则只运行经校验的 `test-tools-mirror` 发布中的钉版备份（Ed25519 签名 SHA256SUMS + SHA-256 + 结构校验）；任一校验失败即不执行，不实时拉取、也不回退本机缓存。

第 1 项 **A-Check** 是配套项目 [A-Check](https://github.com/alariclin/A-Check) 的 IP 纯净度检测工具。脚本只运行经校验的 `test-tools-mirror` 发布中的钉版备份：须与 Ed25519 签名的 SHA256SUMS 条目一致并通过结构校验（shebang、VERSION 标记、大小、py_compile）才运行，且从校验过的临时文件执行、而非共享缓存路径（校验过的副本同时会安装到 `/etc/ddr/tools`）。任一校验失败即不执行，不从 A-Check 仓库实时拉取、也不回退旧缓存。需要 Python 3.8 或更高版本。

**多用户管理（工具箱 14）。** 每个已部署的节点——组合与独立协议均可，覆盖 Xray、sing-box 与 Hy2 官方版——都能添加多个命名用户，每人独立凭据、独立分享链接与二维码。可按用户设置每月流量限额 (GB)、到期天数与可用时段；后台每 5 分钟检查一次并自动执行：到期、超限额或时段外的用户会被自动吊销（Xray 家族为热吊销、无需重启）。按用户流量统计与限额执行仅 Xray 家族可用 (StatsService)；sing-box 官方二进制无按用户统计，该核心上仅到期与时段规则生效；Hy2 官方版已接入按用户流量统计做只读对账（工具箱 14，到 80% 提醒、不踢人），硬限额执行等数字验准后再开。全部用户链接可一键导出为订阅文件。

**同协议多实例。** 某独立协议在某核心上已存在时，其部署入口会提供「新增一个实例」：新实例有独立的端口、凭据与用户名单（标签后缀 -2、-3……），可独立管理与删除。

**安全与告警（按功能归类，没有独立子菜单）。** Hysteria 2 用户流量只读对账（到 80% 提醒、不踢人）与出站告警（Telegram/ntfy/Webhook/邮件，只通知）在多用户管理里（工具箱 14）；Reality 目标每小时巡检（连败 3 次才换已验证备用）在修改节点 SNI 里（工具箱 12）；核心版本安全下限（回退不落危险版）在核心升级/回退里（主菜单 14）；SSH 只用密钥与 10 分钟试运行（没确认自动恢复防锁死）在工具箱 18；只读安全审计与证书清单在诊断里（工具箱 4）；系统自动安全更新（可选开、永不自动重启）在 VPS 一键优化里（工具箱 7）。工具箱 19 只有大陆黑名单。

## 子系统

**客户端配置。** 每次部署都会打印分享链接和二维码。菜单 12 随时可重看全部节点参数与链接——包括菜单 18 的独立协议——并导出 Clash / Mihomo YAML、sing-box JSON 与 v2rayN / v2rayNG 配置。支持在服务端添加或吊销多个 UUID，并按用户分别导出。导出文件中的节点名在双核心都提供该协议时带核心后缀，例如 `Trojan-Reality-sing-box`、`Trojan-Reality-Xray`、`SOCKS5-Xray`、`SOCKS5-sing-box`，单核心协议保留协议名（`TUIC`、`AnyTLS-Reality`、`ShadowTLS`）；独立节点分享链接的片段为协议名，按用户组合链接为 `#<标签>-<用户>`。

**VLESS 原生加密（opt-in）。** Xray 的 VLESS 原生加密仅作为显式 opt-in 提供，使用独立入站，不改动现有 REALITY/TLS 入站。用 `--vless-enc enable|disable|status` 管理。仅 Xray 客户端可连接此类入站。

**WARP 与分流。** 一键把 Cloudflare WARP 作为原生 WireGuard 出站部署，带流媒体、CN 直连与全局三种预设，外加自定义域名分流规则和多主机 SOCKS5 出站。匿名 WARP 注册须显式启用：交互使用时先询问确认，自动化须设置 `ABOX_WARP_ENABLE=1`（已有持久化账号无需再次同意）。

**大陆黑名单（可选，默认关闭）。** 手机或电脑上的应用偷偷向大陆服务器上报信息（位置、设备、用量）时，在服务器这边直接拦掉，不让它连上。代价：大陆网站和 App 通过这个节点会打不开。连通性检测、推送、系统更新、证书校验这 大全档放行 198 个必要域名（必需 60 + 建议 138）加可选包（Kaspersky、Lenovo、HoYoverse、Geetest、大陆 AI），另有必需档与关闭预置极致全拦，港澳台默认不拦、需要时单独开启，不受影响。它覆盖全部协议（Xray、sing-box、Hysteria 2、Shadowsocks-2022），同源 Loyalsoldier Geo 数据、每周更新；关掉后配置原样恢复。注意 Shadowsocks-2022 弱一档：放行名单在这个协议上做不到，推送、更新等域名走它时也可能被拦；其他协议不受影响。在工具箱第 19 项管理，或部署时回答询问。它与 CN 直连预设互斥。 预置白名单也可以在同一菜单关掉，变成极致全拦，代价是测速、推送、系统更新可能异常。

**指定 IP 连接（工具箱第 16 项）。** 选一个已部署的代理端口（VLESS、Hysteria 2、TUIC、AnyTLS、ShadowTLS、Snell、Shadowsocks、SOCKS5、Trojan 等），只让名单里的 IP 连这个端口，其他 IP 连不上；没选的端口不受影响。落地机填前置节点 IP、直连填本地出口 IP，填错会把自己锁在外面，所以每次改动都是试运行：限时内确认才保留，没确认自动撤销；当前 SSH 来源 IP 可以一键加入。只支持原生 iptables/ip6tables 后端，UFW、firewalld、原生 nftables 会明确拒绝、不会偷偷写入。这和上面的大陆黑名单不是一回事：那个管流量去哪里，这个管谁能连进来。

**分流编辑器、核心回退与脚本化部署。** 编辑器（工具箱第 5 项）把某类网站指定走哪条路——直连、WARP、落地机，或直接拦掉——规则带类型、可排序，保存前能预览冲突和没覆盖到的协议；预设只动自己加的规则。核心升级会在本机留两代旧版本，升级不好用时一键离线退回并钉版，不会又被自动升级回去（菜单 14，清除钉版后恢复）。自动化可用 `deploy`/`policy`/`upgrade` 加 JSON 清单：`--plan` 只读预览、`--apply` 幂等执行、`--json` 机器输出，退出码 0/2/3/4/5；密钥放单独的 0600 文件，绝不写进清单。

**DNS 设置。** 自动实测优选会用真实查询分别测出最快的明文 DNS、DoT 与 DoH；另有自定义填写、Cloudflare / Quad9 预置、改动前的配置快照回滚，以及三模式设置（仅 IPv4 / 仅 IPv6 / 双栈）。DoT 经 systemd-resolved 生效；DoH 经本地 dnscrypt-proxy 转发。

**Wallos。** 可选的自托管订阅管理器（Docker）。安装时选择访问方式：公网 HTTPS（Caddy 终结 Let's Encrypt 的 IP 证书，自动续期；失败时经你确认才回退到下一种方式）、仅本机 + SSH 隧道、用自己域名的 Cloudflare 隧道，或公网明文 HTTP 容灾。带状态页、数据库健康检查与 tar 备份。

**主动防御。** 系统没有 Fail2ban 时自动安装。它的 jail 除 SSH 外，还覆盖从现行 Xray / sing-box 配置里收割到的全部公网端口——不只是最近一次部署的端口——封禁时长递增。Wallos 有盯住其登录入口的专属 jail。

**快速模式。** 设置 `ABOX_FAST=1` 后，部署过程中的重复确认提示会被跳过。

**原生伴随核心选择。** `ABOX_SS_IMPL` 与 `ABOX_HY2_IMPL` 预选组合部署中 Shadowsocks / Hysteria 的实现：`native` 使用独立伴随核心（shadowsocks-rust / 官方 Hysteria），`builtin` 使用 sing-box 内置入站。留空（默认）时交互询问，无终端时默认 `native`；非法值直接报错。Wallos 私用部署建议在隧道域名前加 Cloudflare Access，避免登录页公开可达。

**备份、升级与 OTA。** 配置备份/恢复使用带版本号的清单格式与恢复密钥（`--export-backup-key`）。核心升级保留现有节点参数。A-Box 自身的 OTA 更新从 `abox-ota` release 下载，安装前 fail-closed 全套校验：Ed25519 签名的 meta（`abox-ota-meta-v1` 协议）、二进制 SHA-256、架构匹配、有效期与防回滚序号，任一不过即拒绝更新。经引导脚本的首次安装走同一套校验（降级情形见快速开始的明示说明）。Xray Geo 数据可单独更新。

**核心版本。** Xray、sing-box、Hysteria 与 shadowsocks-rust 均默认跟随官方最新稳定版（`auto-stable`，排除草稿／预发布标签）。不设冷却期；采用前仍须通过 SHA-256 清单校验、二进制版本探测、配置检查与健康检查关卡。上游下载失败后，自动恢复先尝试同标签版本化镜像，再尝试当前经验证的镜像版本，后者可能较旧。上游与镜像均无可用候选时，安装程序拒绝安装；不会自动回落到固定兼容钉版。显式 `pinned` 策略选择 Rust 二进制中内置的默认兼容版本；显式版本覆盖则请求其指定标签，并优先于更新策略。两者通过镜像恢复时都必须匹配所选标签。Xray >= `v26.9.8` 对 REALITY ClientHello 有 ML-KEM 要求，可能破坏客户端互通，因此采用新版 Xray 时仍须验证客户端握手。Argo 使用的 cloudflared 与 Wallos 的 HTTPS 前端 Caddy 均在 digest/checksums 交叉校验后安装最新稳定版，失败时回退到已验地板版 cloudflared `2026.12.0` 与 Caddy `2.11.9`。已发布签名时强制执行 Ed25519 验签（见 `docs/SIGNING.md`）。`core-binaries` 中被取代的资产会在镜像刷新时删除；历史兼容钉版映射不保证对应版本仍然可用，因此该发布不是多版本回滚库。

**SNI 候选。** 仓库自带 4,088 条候选域名种子列表（`data/sni-candidates.txt`，已内嵌进 Rust 二进制）。工具箱可在目标 VPS 上实测优选（完整版或微型版）并保存记录。列表里的域名只是候选，不保证在你的网络可用、也不保证适合某个具体的 REALITY 部署。拿不到有效列表时该流程直接失败，不硬凑。

## 命令行

| 命令 | 用途 |
|---|---|
| `sudo bash A-Box.sh` | 打开交互菜单（引导脚本先下载并校验签名 Rust 二进制） |
| `sudo bash A-Box.sh --help` | 显示命令行帮助 |
| `sudo bash A-Box.sh --lang zh` / `zh-tw` / `en` / `ja` / `ru` / `fa` | 指定界面语言启动 |
| `sudo bash A-Box.sh --self-test` | 运行内置自检（兼容别名） |
| `sudo bash A-Box.sh --status` | 显示受管服务与配置状态（`status` 的别名） |
| `sudo bash A-Box.sh --start` / `--stop` | 启动或停止受管服务（兼容别名） |
| `sudo bash A-Box.sh --version` | 显示 A-Box 版本（0.1.195）与构建标识 |
| `sudo bash A-Box.sh --vless-enc enable\|disable\|status` | 管理 VLESS 原生加密（`vless-enc` 的别名；独立 opt-in 入站，仅 Xray 客户端） |
| `sudo bash A-Box.sh deploy\|policy\|upgrade --manifest FILE (--plan\|--apply) [--json]` | 用 JSON 清单脚本化部署/策略/升级（密钥放单独 0600 文件） |
| `sudo bash A-Box.sh --export-backup-key /secure/path.key` | 导出备份恢复密钥（兼容别名） |
| `sudo bash A-Box.sh --convert-legacy-backup OLD.tar.gz /root/converted` | 把旧格式备份转换为现行格式（兼容别名） |

`--self-test`、`--status`、`--start` / `--stop`、`--vless-enc`、`--export-backup-key`、`--convert-legacy-backup` 是 Rust 二进制原生命令的兼容别名。自检通过不等于真实安装或客户端连通验证都通过。

## 系统要求

系统（14 个）：Debian 10 / 11 / 12 / 13、Ubuntu 20.04 / 22.04 / 24.04、Rocky Linux 8 / 9、AlmaLinux 8 / 9、Fedora 40、Alpine 3.18 / 3.19。Rust 静态 musl 二进制已通过覆盖此清单的 14 系统容器矩阵；同一构建还在三台真机上通过 159/159 功能矩阵——Ubuntu（S1）、Debian 13（S2）、aarch64（大阪）——均为沙箱根目录加高位端口运行。该矩阵未验证真实 `--live` 部署、systemd 启停与宿主机防火墙改动，生产使用前请先在自己的 VPS 上实测；14 系统结果不等于清单内每个系统都做过真实部署。

| 项目 | 要求 |
|---|---|
| 初始化系统 | systemd 或 OpenRC (静态 musl 二进制，无 glibc 与运行时依赖) |
| CPU | amd64 / x86_64 或 arm64 / aarch64 |
| 权限 | root，或 sudo |
| 网络 | 能访问系统软件源与 GitHub / 上游发布端点；部署的端口必须可达（云厂商防火墙也要放行） |

## 注意事项

- 面板的 IP 类型与位置数据来自公开 IP 情报服务，偶有误判；多源比对只能减少、不能消除错误。
- Let's Encrypt 的 IP 证书（Wallos HTTPS 模式）有效期很短（约 160 小时），由 Caddy 自动续期；它们会出现在公开的证书透明度日志中，与所有公开信任的证书一样。
- Argo 临时隧道地址在 cloudflared 每次重启后都会变化；需要固定地址请使用自有域名的固定隧道。
- BBR/FQ 调优、DNS 修改与 WARP 分流都只在你选用时才应用，DNS 与调优改动保留回滚路径。
- 备份与恢复密钥请存放在独立且受保护的位置。

## 合规与免责

请仅在你拥有、管理或已获得明确授权的服务器、网络与系统上使用本项目，并遵守适用于你的法律法规——包括当地关于加密、代理与网络访问的规定。本项目面向授权环境下的系统管理、网络测试与研究。不得用于未授权访问、攻击、滥用或规避合法监管。

本软件按“现状”提供，不附任何担保。运行前请先审阅引导脚本、确认二进制验签通过，维护或升级前请保留可恢复的备份。使用后果由你自行承担法律、运维与安全责任。

## 反馈与许可

- 问题反馈：[GitHub Issues](https://github.com/alariclin/A-Box/issues)
- 本项目以 [GNU General Public License v3.0 (GPLv3)](LICENSE) 发布。
