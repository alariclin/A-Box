<div align="center">
  <img src="icon.webp" width="230" alt="A-Box">
  <h1>A-Box</h1>
  <p><b>Linux 網路服務一鍵部署與管理工具箱</b> — Rust 二進位 v0.1.195 · Xray / sing-box / Hysteria 2 · 六種語言選單</p>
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

## 介面截圖

主選單（狀態矩陣、系統/網路資訊與部署選單）：

![主選單](docs/showcase-menu-zh-tw.png)

綜合工具箱（選單 11）：

![綜合工具箱](docs/showcase-toolbox-zh-tw.png)

更多協議（選單 18）：

![更多協議](docs/showcase-more-protocols-zh-tw.png)

XHTTP-CDN（選單 18 → 8 → 2）：

![XHTTP-CDN](docs/showcase-xhttp-cdn-zh-tw.png)
選項：Trojan-Reality (Xray/sing-box)、TUIC (sing-box)、AnyTLS (sing-box)、SOCKS5/Mixed (Xray/sing-box)、ShadowTLS (sing-box)、Argo (CDN)、Snell-V6 (sing-box)、VLESS-XHTTP-Reality、Shadowsocks-2022 (shadowsocks-rust)

大陸黑名單（工具箱第 19 項）：

![cn-block](docs/showcase-cn-block-zh-tw.png)

## 這是什麼

A-Box 0.1.195 是一個 Rust 程式，以 x86_64 與 aarch64 雙架構靜態 musl 二進位分發（約 3.4–3.9 MB，視架構而定）。指令中釘住的 `install.sh` 只是一個薄引導腳本：它辨識架構、從 `abox-ota` release 下載對應架構的簽名二進位、校驗後執行。A-Box 用於在 Linux VPS 上部署和維護代理與網路服務：安裝和設定 Xray、sing-box 與官方 Hysteria 2 伺服器端，產生用戶端設定，並把日常維運——防火牆規則、Fail2ban 防護、DNS 設定、備份、升級與診斷——收進一個六種語言的互動選單。你在選單裡選定之前，不會部署任何東西；破壞性操作都會先要求確認。

## 快速開始

官方來源，指令已鎖定到不可變的提交。這一步只下載薄引導腳本；引導腳本隨後從 `abox-ota` release 拉取對應架構的簽名 Rust 二進位，校驗後執行：

```bash
curl -fsSL https://raw.githubusercontent.com/alariclin/A-Box/cfa09d15a8775f66d1a7c3b8ca5d7081d3e3af79/install.sh -o A-Box.sh && sudo bash A-Box.sh
```

第三方鏡像（與上面是同一個鎖定引導腳本，僅作傳輸通道，不是官方入口）。不要直接執行：先下載，再與官方來源逐位元組比對，通過後才執行。僅在信任該代理時使用鏡像；未經核對的鏡像檔案不得用於生產：

```bash
curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/alariclin/A-Box/cfa09d15a8775f66d1a7c3b8ca5d7081d3e3af79/install.sh -o A-Box.sh &&
curl -fsSL https://raw.githubusercontent.com/alariclin/A-Box/cfa09d15a8775f66d1a7c3b8ca5d7081d3e3af79/install.sh -o A-Box.official.sh &&
cmp A-Box.sh A-Box.official.sh && sudo bash A-Box.sh
```

- 引導腳本只需要 POSIX shell、`curl` 或 `wget`、`sha256sum`；Rust 二進位本身是靜態 musl，零執行時依賴。全新的 Alpine 系統執行 `apk add --no-cache curl sudo` 即可（BusyBox 自帶的 `wget`/`sha256sum` 也能用）。若缺少 `python3`/`openssl`，引導腳本無法驗 Ed25519 簽名，會明確降級為 SHA-256 + HTTPS + 釘住的提交，並在螢幕上明示，絕不假裝已驗簽。
- 再次開啟選單時重新執行 `sudo bash A-Box.sh`。本版本不承諾 `ab` / `abox` / `sb` 啟動快捷鍵，不要依賴它存在。
- 參數會經引導腳本透傳給 Rust 二進位，例如 `sudo bash A-Box.sh --lang zh-tw`（見下方命令行一節）。
- 生產環境使用前，請透過獨立可信管道核對下載到的引導腳本，並確認二進位驗簽成功（不是上面說的降級路徑）。

## 主選單

| 編號 | Xray 核心 | 編號 | sing-box |
|---:|---|---:|---|
| 1 | VLESS-Vision-Reality | 6 | VLESS-Vision-Reality |
| 2 | VLESS + SS-2022 | 7 | VLESS + SS-2022 |
| 3 | Shadowsocks-2022 | 8 | Shadowsocks-2022 |
| 4 | Hysteria 2（官方伺服器端） | 9 | Hysteria 2（sing-box） |
| 5 | 全協議三合一（Xray+Hy2） | 10 | 全協議三合一（sing-box） |

Xray 三合一包含 Vision（TCP 443）、Shadowsocks-2022（TCP/UDP 8443）與 Hysteria 2（UDP 443）。sing-box 三合一包含 Vision、Shadowsocks-2022 與 Hysteria 2，不含 XHTTP。XHTTP 已移至選單 18（更多協議）作為獨立入口。 Shadowsocks-2022 部署（選單 2/3/5/7/8/10）會詢問使用原生 shadowsocks-rust 伺服器端還是核心內建實作，預設原生；sing-box 的 Hysteria 2 部署（選單 9/10）同樣詢問官方 hysteria 伺服器端還是 sing-box 內建，預設原生。非互動部署取原生預設。

| 編號 | 工具與系統 | 編號 | 維運與策略 |
|---:|---|---:|---|
| 11 | 綜合工具箱 | 16 | 清空節點與重置環境（刪單個/清空全部/重置環境） |
| 12 | 查看節點配置與參數 | 17 | 流量管控與額度限制 |
| 13 | 使用幫助與說明書 | 18 | 更多協議（子選單見下） |
| 14 | 核心與 A-Box 升級（OTA） | 19 | 多語言設定 |
| 15 | VPS 一鍵優化 | 20 | 徹底卸載 A-Box 與核心 |
| 0 | 退出 | | |

### 更多協議（選單 18）

獨立部署，與上面的組合部署互不影響。每個協議都會詢問連接埠、產生或接受密碼、寫入前先用核心校驗設定、把分享連結登記到選單 12，並在結束時刷新 Fail2ban 規則。涉及 SNI 的協定在部署時可選：Enter 自動優選，或手填網域；已部署節點的 SNI 可在工具箱 12 修改。

| 編號 | 協議 | 說明 |
|---:|---|---|
| 1 | Trojan-Reality | 獨立 Trojan + REALITY，可選 Xray 或 sing-box 核心 |
| 2 | TUIC | sing-box 的 TUIC v5，UDP，自簽憑證 |
| 3 | AnyTLS | sing-box 的 AnyTLS，帶 REALITY |
| 4 | SOCKS5 / Mixed | 獨立 SOCKS5，帶帳號密碼認證，可選核心 |
| 5 | ShadowTLS | sing-box 的 ShadowTLS v3，轉接到內部 Shadowsocks-2022 入站 |
| 6 | Argo (CDN) | VMess / VLESS 經 WebSocket 走 Cloudflare 隧道，伺服器不開任何入站連接埠。臨時隧道是隨機 `*.trycloudflare.com` 位址，重新啟動即變；固定隧道用你自己的網域和隧道權杖 |
| 7 | Snell-V6 | sing-box 的 Snell v6，TCP/UDP，預設隨機連接埠（20000–55000），UUID 作 PSK；需 sing-box 1.14+ / Shadowrocket / Surge 5.20+/6.7+ / Throne，v1–v4 用戶端無法連接 v6 節點 |
| 8 | VLESS-XHTTP-Reality | Xray 的 VLESS + XHTTP + Reality，預設連接埠 2053；直連部署（Reality SNI，mode auto，path /xhttp）。其子選單另有 CDN Full (strict) 部署：用戶端連你的 Cloudflare 橙雲網域 443，Cloudflare 回源到源站 XHTTP+TLS 入站（預設連接埠 2083，mode packet-up，path /xhttp-cdn），證書用執行時輸入的 Origin CA 或受信公共證書；關閉保留設定可恢復 |
| 9 | Shadowsocks-2022 (shadowsocks-rust) | 獨立原生 Shadowsocks-2022（shadowsocks-rust），TCP/UDP，預設連接埠 8443 |

## 狀態面板

選單頂部是 16 格狀態矩陣（運行 / 未開啟 / 故障）：Xray、sing-box、Hy2、Trojan、TUIC、AnyTLS、ShadowTLS、SOCKS5、WARP、Cloudflare、Fail2ban、Wallos、Traffic、Docker、BBR、Firewall，其後是系統、硬體與網路資訊行。網路行會標註出口 IP 的位置與類型（機房 / 住宅 / 蜂窩、任播或原生）。已部署節點會列出連接埠與 SNI。綠格只表示服務在運行或連接埠在監聽，不等於端到端連通，請以用戶端實測為準。其下是用戶區：按節點列出在用用戶各自的用量（只用 M/G 單位）、已設的限額與到期；封鎖或停用的用戶不在面板顯示，只在工具箱 14 裡管理。

## 綜合工具箱（選單 11）

| 編號 | 功能 | 編號 | 功能 |
|---:|---|---:|---|
| 1 | A-Check IP 純淨度檢測 | 9 | 本地 SNI 優選 |
| 2 | 系統效能與下載測速 | 10 | 微型主機 SNI 優選 |
| 3 | IP 品質 / 串流解鎖 / 回程測試 | 11 | SNI 優選記錄 |
| 4 | 匯出脫敏診斷包 | 12 | 修改節點 SNI |
| 5 | WARP 與分流管理 | 13 | 配置備份 / 還原 |
| 6 | 交換記憶體（zram / Swap）| 14 | 多用戶 / 訂閱連結匯出 |
| 7 | VPS 一鍵優化 | 15 | Wallos 安裝 / 升級 / 備份 |
| 8 | IP / DNS / 時區 / 下載源設定 | 16 | 指定 IP 連接（只讓名單 IP 連） |
| 17 | 自訂快捷鍵 | 18 | SSH 只用金鑰登入（關密碼） |
| 19 | 屏蔽大陸域名與 IP | 0 | 返回主選單 |

第 2、3 項的測試腳本預設拉取上游最新版並做結構校驗；拉取或校驗失敗時，回退到經校驗的 `test-tools-mirror` 發布中的釘版備份（Ed25519 簽名與 SHA-256 雙重校驗）；兩者都不可用時不執行任何腳本。第 1 項 A-Check 則只執行經校驗的 `test-tools-mirror` 發布中的釘版備份（Ed25519 簽名 SHA256SUMS + SHA-256 + 結構校驗）；任一校驗失敗即不執行，不即時拉取、也不回退本機快取。

第 1 項 **A-Check** 是配套專案 [A-Check](https://github.com/alariclin/A-Check) 的 IP 純淨度檢測工具。腳本只執行經校驗的 `test-tools-mirror` 發布中的釘版備份：須與 Ed25519 簽名的 SHA256SUMS 條目一致並通過結構校驗（shebang、VERSION 標記、大小、py_compile）才執行，且從校驗過的暫存檔執行、而非共用快取路徑（校驗過的副本同時會安裝到 `/etc/ddr/tools`）。任一校驗失敗即不執行，不從 A-Check 倉庫即時拉取、也不回退舊快取。需要 Python 3.8 或更高版本。

**多用戶管理（工具箱 14）。** 每個已部署的節點——組合與獨立協定均可，涵蓋 Xray、sing-box 與 Hy2 官方版——都能新增多個命名用戶，每人獨立憑據、獨立分享連結與 QR 碼。可按用戶設定每月流量限額 (GB)、到期天數與可用時段；背景每 5 分鐘檢查一次並自動執行：到期、超限額或時段外的用戶會被自動撤銷（Xray 家族為熱撤銷、無需重啟）。按用戶流量統計與限額執行僅 Xray 家族可用 (StatsService)；sing-box 官方版無按用戶統計，該核心上僅到期與時段規則生效；Hy2 官方版已接入按用戶流量統計做只讀對賬（工具箱 14，到 80% 提醒、不踢人），硬限額執行等數字驗準後再開。全部用戶連結可一鍵匯出為訂閱檔案。

**同協定多實例。** 某獨立協定在某核心上已存在時，其部署入口會提供「新增一個實例」：新實例有獨立的埠、憑據與用戶名單（標籤後綴 -2、-3……），可獨立管理與刪除。

**安全與警示（按功能歸類，沒有獨立子選單）。** Hysteria 2 每用戶流量唯讀對帳（達到 80% 時警告，絕不強制斷開）與外發警示（Telegram/ntfy/Webhook/電子郵件，僅通知）在多用戶管理裡（工具箱 14）；每小時 Reality 目標巡查（連續 3 次失敗後才切換至已驗證備用）在修改節點 SNI 裡（工具箱 12）；核心版本安全底線（回滾不會降級至危險版本）在核心升級/回退裡（主選單 14）；SSH 只用金鑰與 10 分鐘試用期（未確認自動還原防鎖定）在工具箱 18；唯讀安全稽核與憑證清單在診斷裡（工具箱 4）；自動安全更新（需主動啟用、絕不自動重新啟動）在 VPS 一鍵優化裡（工具箱 7）。工具箱 19 只有大陸黑名單。

## 子系統

**用戶端配置。** 每次部署都會列印分享連結和 QR 碼。選單 12 隨時可重看全部節點參數與連結——包括選單 18 的獨立協議——並匯出 Clash / Mihomo YAML、sing-box JSON 與 v2rayN / v2rayNG 配置。支援在伺服器端新增或撤銷多個 UUID，並按用戶分別匯出。匯出檔案中的節點名在雙核心都提供該協定時帶核心後綴，例如 `Trojan-Reality-sing-box`、`Trojan-Reality-Xray`、`SOCKS5-Xray`、`SOCKS5-sing-box`，單核心協定保留協定名（`TUIC`、`AnyTLS-Reality`、`ShadowTLS`）；獨立節點分享連結的片段為協定名，按用戶組合連結為 `#<標籤>-<用戶>`。

**VLESS 原生加密（opt-in）。** Xray 的 VLESS 原生加密僅作為顯式 opt-in 提供，使用獨立入站，不改動現有 REALITY/TLS 入站。用 `--vless-enc enable|disable|status` 管理。僅 Xray 用戶端可連接此類入站。

**WARP 與分流。** 一鍵把 Cloudflare WARP 作為原生 WireGuard 出站部署，帶串流、CN 直連與全域三種預設，外加自訂網域分流規則和多主機 SOCKS5 出站。匿名 WARP 註冊須顯式啟用：互動使用時先詢問確認，自動化須設定 `ABOX_WARP_ENABLE=1`（已有持久化帳號無需再次同意）。

**大陸黑名單（可選，預設關閉）。** 手機或電腦上的應用偷偷向大陸伺服器上報資訊（位置、裝置、用量）時，在伺服器這邊直接攔掉，不讓它連上。代價：大陸網站和 App 透過這個節點會打不開。連通性檢測、推送、系統更新、憑證校驗這 大全檔放行 198 個必要域名（必需 60 + 建議 138）加可選包（Kaspersky、Lenovo、HoYoverse、Geetest、大陸 AI），另有必需檔與關閉預置極致全攔，港澳台預設不攔、需要時單獨開啟，不受影響。它覆蓋全部協議（Xray、sing-box、Hysteria 2、Shadowsocks-2022），同源 Loyalsoldier Geo 資料、每週更新；關掉後配置原樣恢復。注意 Shadowsocks-2022 弱一檔：放行名單在這個協議上做不到，推送、更新等域名走它時也可能被攔；其他協議不受影響。在工具箱第 19 項管理，或部署時回答詢問。它與 CN 直連預設互斥。 預置白名單也可以在同一選單關掉，變成極致全攔，代價是測速、推送、系統更新可能異常。

**指定 IP 連接（工具箱第 16 項）。** 選一個已部署的代理連接埠（VLESS、Hysteria 2、TUIC、AnyTLS、ShadowTLS、Snell、Shadowsocks、SOCKS5、Trojan 等），只讓名單裡的 IP 連這個連接埠，其他 IP 連不上；沒選的連接埠不受影響。落地機填前置節點 IP、直連填本地出口 IP，填錯會把自己鎖在外面，所以每次改動都是試運行：限時內確認才保留，沒確認自動撤銷；目前 SSH 來源 IP 可以一鍵加入。只支援原生 iptables/ip6tables 後端，UFW、firewalld、原生 nftables 會明確拒絕、不會偷偷寫入。這和上面的大陸黑名單不是一回事：那個管流量去哪裡，這個管誰能連進來。

**分流編輯器、核心回退與腳本化部署。** 編輯器（工具箱第 5 項）把某類網站指定走哪條路——直連、WARP、落地機，或直接攔掉——規則帶類型、可排序，儲存前能預覽衝突和沒覆蓋到的協議；預設只動自己加的規則。核心升級會在本機留兩代舊版本，升級不好用時一鍵離線退回並釘版，不會又被自動升級回去（選單 14，清除釘版後恢復）。自動化可用 `deploy`/`policy`/`upgrade` 加 JSON 清單：`--plan` 唯讀預覽、`--apply` 冪等執行、`--json` 機器輸出，退出碼 0/2/3/4/5；密鑰放單獨的 0600 檔案，絕不寫進清單。

**DNS 設定。** 自動實測優選會用真實查詢分別測出最快的明文 DNS、DoT 與 DoH；另有自訂填寫、Cloudflare / Quad9 預置、改動前的配置快照還原，以及三模式設定（僅 IPv4 / 僅 IPv6 / 雙棧）。DoT 經 systemd-resolved 生效；DoH 經本地 dnscrypt-proxy 轉發。

**Wallos。** 可選的自託管訂閱管理器（Docker）。安裝時選擇存取方式：公網 HTTPS（Caddy 終結 Let's Encrypt 的 IP 憑證，自動續期；失敗時經你確認才回退到下一種方式）、僅本機 + SSH 隧道、用自己網域的 Cloudflare 隧道，或公網明文 HTTP 容災。帶狀態頁、資料庫健康檢查與 tar 備份。

**主動防禦。** 系統沒有 Fail2ban 時自動安裝。它的 jail 除 SSH 外，還覆蓋從現行 Xray / sing-box 設定裡收割到的全部公網連接埠——不只是最近一次部署的連接埠——封禁時長遞增。Wallos 有盯住其登入入口的專屬 jail。

**快速模式。** 設定 `ABOX_FAST=1` 後，部署過程中的重複確認提示會被跳過。

**原生伴隨核心選擇。** `ABOX_SS_IMPL` 與 `ABOX_HY2_IMPL` 預選組合部署中 Shadowsocks / Hysteria 的實作：`native` 使用獨立伴隨核心（shadowsocks-rust / 官方 Hysteria），`builtin` 使用 sing-box 內建入站。留空（預設）時互動詢問，無終端時預設 `native`；非法值直接報錯。Wallos 私用部署建議在隧道域名前加 Cloudflare Access，避免登入頁公開可達。

**備份、升級與 OTA。** 配置備份/還原使用帶版本號的清單格式與還原金鑰（`--export-backup-key`）。核心升級保留現有節點參數。A-Box 自身的 OTA 更新從 `abox-ota` release 下載，安裝前 fail-closed 全套校驗：Ed25519 簽名的 meta（`abox-ota-meta-v1` 協議）、二進位 SHA-256、架構匹配、有效期與防回滾序號，任一不過即拒絕更新。經引導腳本的首次安裝走同一套校驗（降級情形見快速開始的明示說明）。Xray Geo 資料可單獨更新。

**核心版本。** Xray、sing-box、Hysteria 與 shadowsocks-rust 均預設跟隨官方最新穩定版（`auto-stable`，排除草稿／預發佈標籤）。不設冷卻期；採用前仍須通過 SHA-256 清單校驗、二進位版本探測、設定檢查與健康檢查關卡。上游下載失敗後，自動復原先嘗試同標籤版本化鏡像，再嘗試目前經驗證的鏡像版本，後者可能較舊。上游與鏡像均無可用候選時，安裝程式拒絕安裝；不會自動回退到固定相容釘版。明確指定的 `pinned` 策略選擇 Rust 二進位中內建的預設相容版本；明確指定的版本覆寫則要求其指定標籤，並優先於更新策略。兩者透過鏡像復原時都必須符合所選標籤。Xray >= `v26.9.8` 對 REALITY ClientHello 有 ML-KEM 要求，可能破壞用戶端互通，因此採用新版 Xray 時仍須驗證用戶端握手。Argo 使用的 cloudflared 與 Wallos 的 HTTPS 前端 Caddy 均在 digest/checksums 交叉校驗後安裝最新穩定版，失敗時回退到已驗地板版 cloudflared `2026.12.0` 與 Caddy `2.11.9`。已發佈簽章時強制執行 Ed25519 驗簽（見 `docs/SIGNING.md`）。`core-binaries` 中被取代的資產會在鏡像更新時刪除；歷史相容釘版對應關係不保證對應版本仍然可用，因此該發佈不是多版本回滾庫。

**SNI 候選。** 倉庫自帶 4,088 條候選網域種子列表（`data/sni-candidates.txt`，已內嵌進 Rust 二進位）。工具箱可在目標 VPS 上實測優選（完整版或微型版）並保存記錄。列表裡的網域只是候選，不保證在你的網路可用、也不保證適合某個具體的 REALITY 部署。拿不到有效列表時該流程直接失敗，不硬湊。

## 命令行

| 指令 | 用途 |
|---|---|
| `sudo bash A-Box.sh` | 開啟互動選單（引導腳本先下載並校驗簽名 Rust 二進位） |
| `sudo bash A-Box.sh --help` | 顯示命令行幫助 |
| `sudo bash A-Box.sh --lang zh` / `zh-tw` / `en` / `ja` / `ru` / `fa` | 指定介面語言啟動 |
| `sudo bash A-Box.sh --self-test` | 執行內建自檢（相容別名） |
| `sudo bash A-Box.sh --status` | 顯示受管服務與配置狀態（`status` 的別名） |
| `sudo bash A-Box.sh --start` / `--stop` | 啟動或停止受管服務（相容別名） |
| `sudo bash A-Box.sh --version` | 顯示 A-Box 版本（0.1.195）與建置標識 |
| `sudo bash A-Box.sh --vless-enc enable\|disable\|status` | 管理 VLESS 原生加密（`vless-enc` 的別名；獨立 opt-in 入站，僅 Xray 用戶端） |
| `sudo bash A-Box.sh deploy\|policy\|upgrade --manifest FILE (--plan\|--apply) [--json]` | 用 JSON 清單腳本化部署/策略/升級（密鑰放單獨 0600 檔案） |
| `sudo bash A-Box.sh --export-backup-key /secure/path.key` | 匯出備份還原金鑰（相容別名） |
| `sudo bash A-Box.sh --convert-legacy-backup OLD.tar.gz /root/converted` | 把舊格式備份轉換為現行格式（相容別名） |

`--self-test`、`--status`、`--start` / `--stop`、`--vless-enc`、`--export-backup-key`、`--convert-legacy-backup` 是 Rust 二進位原生指令的相容別名。自檢通過不等於真實安裝或用戶端連通驗證都通過。

## 系統要求

系統（14 個）：Debian 10 / 11 / 12 / 13、Ubuntu 20.04 / 22.04 / 24.04、Rocky Linux 8 / 9、AlmaLinux 8 / 9、Fedora 40、Alpine 3.18 / 3.19。Rust 靜態 musl 二進位已通過覆蓋此清單的 14 系統容器矩陣；同一建置還在三台真機上通過 159/159 功能矩陣——Ubuntu（S1）、Debian 13（S2）、aarch64（大阪）——均為沙箱根目錄加高位連接埠執行。該矩陣未驗證真實 `--live` 部署、systemd 啟停與宿主機防火牆改動，生產使用前請先在自己的 VPS 上實測；14 系統結果不等於清單內每個系統都做過真實部署。

| 項目 | 要求 |
|---|---|
| 初始化系統 | systemd 或 OpenRC (靜態 musl 二進位，無 glibc 與執行時依賴) |
| CPU | amd64 / x86_64 或 arm64 / aarch64 |
| 權限 | root，或 sudo |
| 網路 | 能存取系統套件來源與 GitHub / 上游發布端點；部署的連接埠必須可達（雲端廠商防火牆也要放行） |

## 注意事項

- 面板的 IP 類型與位置資料來自公開 IP 情報服務，偶有誤判；多源比對只能減少、不能消除錯誤。
- Let's Encrypt 的 IP 憑證（Wallos HTTPS 模式）有效期很短（約 160 小時），由 Caddy 自動續期；它們會出現在公開的憑證透明度日誌中，與所有公開信任的憑證一樣。
- Argo 臨時隧道位址在 cloudflared 每次重新啟動後都會變化；需要固定位址請使用自有網域的固定隧道。
- BBR/FQ 調校、DNS 修改與 WARP 分流都只在你選用時才套用，DNS 與調校改動保留回滾路徑。
- 備份與還原金鑰請存放在獨立且受保護的位置。

## 合規與免責

請僅在你擁有、管理或已獲得明確授權的伺服器、網路與系統上使用本專案，並遵守適用於你的法律法規——包括當地關於加密、代理與網路存取的規定。本專案面向授權環境下的系統管理、網路測試與研究。不得用於未授權存取、攻擊、濫用或規避合法監管。

本軟體按「現狀」提供，不附任何擔保。執行前請先審閱引導腳本、確認二進位驗簽通過，維護或升級前請保留可還原的備份。使用後果由你自行承擔法律、維運與安全責任。

## 回饋與授權

- 問題回饋：[GitHub Issues](https://github.com/alariclin/A-Box/issues)
- 本專案以 [GNU General Public License v3.0 (GPLv3)](LICENSE) 發布。
