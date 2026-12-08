<div align="center">
  <img src="icon.webp" width="230" alt="A-Box">
  <h1>A-Box</h1>
  <p><b>Linux ネットワークサービスの一括導入・管理ツールキット</b> — 単一ファイルの Bash スクリプト · Xray / sing-box / Hysteria 2 · 6言語メニュー</p>
  <p>
    <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="license">
    <img src="https://img.shields.io/badge/script-Bash-green" alt="bash">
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

## スクリーンショット

メインメニュー（ステータスマトリクス、システム/ネットワーク情報、導入メニュー）：

![メインメニュー](docs/showcase-menu-ja.png)

ツールボックス（メニュー 11）：

![ツールボックス](docs/showcase-toolbox-ja.png)

追加のプロトコル（メニュー 18）：

![追加のプロトコル](docs/showcase-more-protocols-ja.png)
選択肢：Trojan-Reality (Xray/sing-box)、TUIC (sing-box)、AnyTLS (sing-box)、SOCKS5/Mixed (Xray/sing-box)、ShadowTLS (sing-box)、Argo (CDN)、Snell-V6 (sing-box)、VLESS-XHTTP-Reality、Shadowsocks-2022 (shadowsocks-rust)

## 概要

A-Box は単一ファイルの Bash スクリプト（`install.sh`、約106,387行）で、Linux VPS 上のプロキシおよびネットワークサービスの導入と保守を行います。Xray、sing-box、公式 Hysteria 2 サーバーのインストールと設定、クライアント設定の生成に加え、ファイアウォールルール、Fail2ban、DNS 設定、バックアップ、アップグレード、診断といった日常運用を、6言語対応の対話型メニューにまとめています。メニューで選択するまで何も導入されず、破壊的な操作では必ず確認を求めます。

## クイックスタート

公式ソース（不変のコミットに固定）：

```bash
curl -fsSL https://raw.githubusercontent.com/alariclin/A-Box/ad1db800bc172276578f83dbaa73fa718b82c017/install.sh -o A-Box.sh && sudo bash A-Box.sh
```

サードパーティミラー（同じ固定ファイルの転送経路であり、公式の入口ではありません）。直接実行せず、ダウンロードして公式ソースとバイト単位で照合し、一致してから実行してください。ミラーはプロキシを信頼できる場合にのみ使用し、未検証のミラーファイルを本番で実行しないでください：

```bash
curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/alariclin/A-Box/ad1db800bc172276578f83dbaa73fa718b82c017/install.sh -o A-Box.sh &&
curl -fsSL https://raw.githubusercontent.com/alariclin/A-Box/ad1db800bc172276578f83dbaa73fa718b82c017/install.sh -o A-Box.official.sh &&
cmp A-Box.sh A-Box.official.sh && sudo bash A-Box.sh
```

- 新規の Alpine では、先に `apk add --no-cache bash curl sudo` を実行してください。
- 初回実行後は `ab`（または `abox`）と入力すればメニューを再度開けます。どちらのショートカットも使え、既存の古い `sb` ショートカットがあってもそのまま残ります。
- `ab` が他のプログラムに既に使われている場合、インストーラーは `abox` を使うか、カスタム名を入力するか、`sb` を残すかを尋ねます。起動ショートカットは後からツールボックスの 17 番（カスタムショートカット）で変更できます。
- 本番利用の前に、ダウンロードしたファイルを独立した信頼できる経路で確認してください。

## メインメニュー

| No. | Xray コア | No. | sing-box |
|---:|---|---:|---|
| 1 | VLESS-Vision-Reality | 6 | VLESS-Vision-Reality |
| 2 | VLESS + SS-2022 | 7 | VLESS + SS-2022 |
| 3 | Shadowsocks-2022 | 8 | Shadowsocks-2022 |
| 4 | Hysteria 2（公式サーバー） | 9 | Hysteria 2（sing-box） |
| 5 | 全プロトコル・3-in-1（Xray+Hy2） | 10 | 全プロトコル・3-in-1（sing-box） |

Xray の 3-in-1 は Vision（TCP 443）、Shadowsocks-2022（TCP/UDP 8443）、Hysteria 2（UDP 443）の組み合わせです。sing-box の 3-in-1 は Vision、Shadowsocks-2022、Hysteria 2 の組み合わせで、XHTTP は含みません。XHTTP はメニュー 18（追加のプロトコル）の独立した項目として利用できます。 Shadowsocks-2022 の導入（メニュー 2/3/5/7/8/10）では、ネイティブの shadowsocks-rust サーバーかコア内蔵実装かを選択でき、デフォルトはネイティブです。sing-box の Hysteria 2 導入（メニュー 9/10）でも公式 hysteria サーバーか sing-box 内蔵かを選択でき、デフォルトはネイティブです。非対話型の導入ではネイティブが既定値になります。

| No. | ツールとシステム | No. | 運用 |
|---:|---|---:|---|
| 11 | ツールボックス | 16 | ノード消去と環境リセット（単一削除/全削除/環境リセット） |
| 12 | ノード設定とリンクの表示 | 17 | 月間トラフィック制限 |
| 13 | ユーザーガイドとマニュアル | 18 | 追加のプロトコル（下記サブメニュー） |
| 14 | コアとスクリプトの更新（OTA） | 19 | 言語設定 |
| 15 | VPS 一括最適化 | 20 | スクリプトとコアのアンインストール |
| 0 | 終了 | R | ワンクリック Reality（ショートカットキー） |

### 追加のプロトコル（メニュー 18）

上記の統合パッケージとは独立した単体導入です。各プロトコルとも、ポートを尋ね、パスワードを生成または受け付け、書き込み前にコアで設定を検証し、共有リンクをメニュー 12 に登録し、終了時に Fail2ban ルールを更新します。SNI を使うプロトコルでは、導入時に Enter で自動優選するかドメインを手入力するか選べます。導入済みノードの SNI はツールボックス（12）で変更できます。

| No. | プロトコル | 説明 |
|---:|---|---|
| 1 | Trojan-Reality | 単体 Trojan + REALITY。Xray / sing-box コアを選択可能 |
| 2 | TUIC | sing-box の TUIC v5、UDP、自己署名証明書 |
| 3 | AnyTLS | sing-box の AnyTLS、REALITY 付き |
| 4 | SOCKS5 / Mixed | 認証付き単体 SOCKS5。コアを選択可能 |
| 5 | ShadowTLS | sing-box の ShadowTLS v3、内部の Shadowsocks-2022 インバウンドへ迂回 |
| 6 | Argo (CDN) | VMess / VLESS を WebSocket で Cloudflare トンネル経由にし、サーバー側のインバウンドポートを開きません。一時トンネルはランダムな `*.trycloudflare.com` アドレスで再起動ごとに変わります。固定トンネルは自分のドメインとトンネルトークンを使用します |
| 7 | Snell-V6 | sing-box の Snell v6、TCP/UDP、デフォルトはランダムポート（20000–55000）、PSK は UUID。sing-box 1.14+ / Shadowrocket / Surge 5.20+ / 6.7+ / Throne が必要で、v1–v4 クライアントは v6 ノードに接続できません |
| 8 | VLESS-XHTTP-Reality | Xray の VLESS + XHTTP + Reality、デフォルトポート 2053。直接導入（Reality SNI、mode auto、path /xhttp）。サブメニュー内の CDN 選択肢は構造上の項目のみで、実際には導入されません |
| 9 | Shadowsocks-2022 (shadowsocks-rust) | shadowsocks-rust による単独のネイティブ Shadowsocks-2022、TCP/UDP、デフォルトポート 8443 |

## ステータスパネル

メニュー上部には16セルのステータスマトリクス（実行中 / 未開始 / 異常）が表示されます：Xray、sing-box、Hy2、Trojan、TUIC、AnyTLS、ShadowTLS、SOCKS5、WARP、Cloudflare、Fail2ban、Wallos、Traffic、Docker、BBR、Firewall。その下にシステム、ハードウェア、ネットワークの情報行が続きます。ネットワーク行には出口 IP の位置と種別（データセンター / 住宅 / モバイル、エニーキャストかネイティブか）が表示されます。導入済みノードはポートと SNI とともに一覧表示されます。緑のセルはサービスが動作中かポートがリッスン中であることを示すだけで、エンドツーエンドの接続性を保証するものではありません。クライアントで実測してください。その下のユーザー欄には、ノードごとにアクティブなユーザーの使用量（M/G 単位）と、設定済みの上限・有効期限が表示されます。ブロック済み・無効化済みのユーザーはパネルに表示されず、ツールボックス（14）でのみ管理します。

## ツールボックス（メニュー 11）

| No. | 機能 | No. | 機能 |
|---:|---|---:|---|
| 1 | A-Check IP 品質チェック | 9 | ローカル SNI 最適化 |
| 2 | システムベンチマークと速度測定 | 10 | ミニホスト SNI 最適化 |
| 3 | IP品質 / ストリーミング / ルートテスト | 11 | SNI テスト記録 |
| 4 | 診断パッケージのエクスポート | 12 | ノード SNI の変更 |
| 5 | WARP と振り分け管理 | 13 | 設定のバックアップ / 復元 |
| 6 | スワップメモリ（zram / Swap）| 14 | 複数ユーザー / サブスクリプション出力 |
| 7 | VPS ワンクリック最適化 | 15 | Wallos インストール / 更新 / バックアップ |
| 8 | IP / DNS / タイムゾーン / ダウンロードソース設定 | 16 | SS-2022 アクセス許可リスト |
| 0 | メインメニューに戻る | 17 | カスタムショートカット |

項目 2・3 のテストスクリプトは、デフォルトで上流の最新版を取得し構造チェックを行います。取得またはチェックに失敗した場合は、検証済み `test-tools-mirror` リリース内の固定コピー（Ed25519 署名 + SHA-256 の二重検証）にフォールバックし、両方とも利用できない場合は何も実行しません。項目 1 の A-Check は、検証済み `test-tools-mirror` リリース内の固定コピーのみを実行します（Ed25519 署名付き SHA256SUMS + SHA-256 + 構造チェック）。いずれかのチェックに失敗した場合は何も実行しません。リアルタイム取得もローカルキャッシュへのフォールバックもありません。

項目 1 の **A-Check** は、姉妹プロジェクト [A-Check](https://github.com/alariclin/A-Check) の IP 評判チェッカーです。スクリプトは検証済み `test-tools-mirror` リリース内の固定コピーのみを実行します。Ed25519 署名付き SHA256SUMS のエントリと一致し、実行前に構造チェック（shebang、VERSION マーカー、サイズ、py_compile）に合格しなければならず、共有キャッシュパスではなく検証済みの一時ファイルから実行されます（検証済みのコピーは `/etc/ddr/tools` にもインストールされます）。いずれかのチェックに失敗した場合は何も実行しません。A-Check リポジトリからのリアルタイム取得も、以前のキャッシュへのフォールバックもありません。Python 3.8 以上が必要です。

**ユーザー管理（ツールボックス 14）。** デプロイ済みのすべてのノード（組み合わせ・単独プロトコルを問わず、Xray / sing-box / 公式 Hysteria 2）には、名前付きユーザーを複数追加でき、各ユーザーに専用の認証情報と共有リンク / QR コードが付きます。ユーザーごとに月間流量制限 (GB)、有効期限（日数）、利用可能時間帯を設定でき、5 分ごとのバックグラウンドチェックが自動執行します。期限切れ・制限超過・時間帯外のユーザーは自動的に失効します（Xray 系では再起動なしのホット失効）。ユーザー別統計と制限執行は Xray 系（StatsService）でのみ利用可能で、sing-box 公式バイナリにはユーザー別統計がないため、sing-box では期限と時間帯のルールのみが効きます。公式 Hysteria 2 バイナリにはユーザー別 Traffic Stats API がありますが、本スクリプトは現在、統計ソースを利用していません。そのため Hysteria 2 でもクォータは効きません。全ユーザーのリンクは購読ファイルとして一括エクスポートできます。

**同一プロトコルの複数インスタンス。** 単独プロトコルがすでにそのコアに存在する場合、デプロイ入口で「インスタンスを追加」を選べます。追加分は独自のポート・認証情報・ユーザーリストを持ち（タグ接尾辞 -2、-3 …）、独立して管理・削除できます。

## サブシステム

**クライアント設定。** 導入のたびに共有リンクと QR コードを表示します。メニュー 12 では、メニュー 18 の単体プロトコルを含め、すべてのノードパラメータとリンクをいつでも再表示でき、Clash / Mihomo YAML、sing-box JSON、v2rayN / v2rayNG 設定をエクスポートできます。サーバー側で複数の UUID を追加・失効でき、ユーザーごとにエクスポートできます。エクスポートファイルのノード名は、両コアで提供されるプロトコルではコアの接尾辞が付きます（例：`Trojan-Reality-sing-box`、`Trojan-Reality-Xray`、`SOCKS5-Xray`、`SOCKS5-sing-box`）。単独コアのプロトコルはプロトコル名のままです（`TUIC`、`AnyTLS-Reality`、`ShadowTLS`）。単体ノードの共有リンクのフラグメントはプロトコル名のままで、ユーザー別コンボリンクは `#<タグ>-<ユーザー>` です。

**VLESS ネイティブ暗号化（opt-in）。** Xray の VLESS ネイティブ暗号化は明示的な opt-in としてのみ提供され、独立したインバウンドを使用します。既存の REALITY/TLS インバウンドは変更されません。管理は `--vless-enc enable|disable|status` で行います。このインバウンドに接続できるのは Xray クライアントのみです。

**WARP と振り分け。** Cloudflare WARP をネイティブの WireGuard アウトバウンドとしてワンクリックで導入します。ストリーミング、CN 直結、グローバルの3プリセットに加え、カスタムのドメイン振り分けルールと複数ホストの SOCKS5 アウトバウンドに対応します。匿名の WARP 登録には明示的な有効化が必要です。対話利用では事前に確認を求め、自動化では `ABOX_WARP_ENABLE=1` の設定が必要です（保存済みアカウントがある場合は再同意不要）。

**DNS 設定。** 自動実測では、実際のクエリで平文 DNS、DoT、DoH それぞれ最速のリゾルバを選びます。そのほか手動入力、Cloudflare / Quad9 のプリセット、変更前スナップショットへのロールバック、3モード設定（IPv4 のみ / IPv6 のみ / デュアルスタック）があります。DoT は systemd-resolved 経由、DoH はローカルの dnscrypt-proxy 転送で動作します。

**Wallos。** オプションのセルフホスト型サブスクリプション管理ツール（Docker）。インストール時にアクセス方法を選びます：公開 HTTPS（Caddy が Let's Encrypt の IP 証明書を終端し自動更新。失敗した場合は確認のうえでのみ次の方式にフォールバック）、ローカルのみ + SSH トンネル、自分のドメインを使う Cloudflare トンネル、または公開平文 HTTP（フォールバック用）。ステータス表示、データベースのヘルスチェック、tar バックアップを備えます。

**能動的防御。** Fail2ban が無いシステムには自動でインストールします。その jail は SSH に加え、現在の Xray / sing-box 設定から収集したすべての公開ポートを対象にします——直近の導入分だけではありません——また BAN 時間は段階的に延びます。Wallos にはログイン入口専用の jail があります。

**高速モード。** `ABOX_FAST=1` を設定すると、導入中の繰り返しの確認プロンプトが省略されます。

**ネイティブコンパニオン選択。** `ABOX_SS_IMPL` と `ABOX_HY2_IMPL` は、コンボ導入における Shadowsocks / Hysteria の実装を事前選択します。`native` は独立コンパニオンコア（shadowsocks-rust / 公式 Hysteria）、`builtin` は sing-box 内蔵インバウンドを使います。空（デフォルト）の場合は対話で尋ね、端末がない場合は `native` がデフォルトです。無効な値はエラーになります。Wallos を私用で運用する場合は、ログインページを公開しないよう、トンネルホスト名の前に Cloudflare Access を置くことを推奨します。

**バックアップ、アップグレード、OTA。** 設定のバックアップ/復元は、バージョン付きマニフェスト形式と復旧キー（`--export-backup-key`）を使います。コアのアップグレードでは既存のノードパラメータが保持されます。スクリプト自体の OTA 更新は SHA-256 を表示し、明示的な確認を求めます。Xray の Geo データは個別に更新できます。

**コアバージョン。** Xray、sing-box、Hysteria、shadowsocks-rust はすべて、既定で最新の公式安定版に追随します（`auto-stable`。ドラフトとプレリリースのタグは除外）。クールダウン期間はありませんが、採用には引き続き SHA-256 マニフェスト照合、バイナリのバージョン確認、設定検査、ヘルスゲートの通過が必要です。上流からのダウンロードに失敗した場合、自動復旧ではまず同じタグのバージョン付きミラーアセットを試し、次にミラーの現在の検証済みバージョンを試します。後者は元の候補より古い場合があります。上流にもミラーにも利用可能な候補がなければ、インストールを拒否します。固定された互換バージョンへの自動フォールバックはありません。明示的な `pinned` ポリシーは `install.sh` に設定された既定の互換バージョンを選択します。一方、バージョンを明示的に指定すると、そのタグが要求され、ポリシーより優先されます。どちらの場合も、ミラーからの復旧は選択されたタグと完全に一致する必要があります。Xray >= `v26.9.8` には REALITY ClientHello の ML-KEM 要件があり、クライアントとの相互運用性を損なう可能性があるため、新しい Xray リリースの採用時には引き続きクライアントのハンドシェイクを検証する必要があります。Argo 用 cloudflared と Wallos HTTPS フロントエンド用 Caddy は、digest/checksums の相互検証後に最新安定版をインストールし、失敗時は検証済み下限版 cloudflared `2026.12.0` と Caddy `2.11.9` にフォールバックします。署名が公開されている場合は Ed25519 署名検証を強制します（`docs/SIGNING.md` 参照）。`core-binaries` の置き換え済みアセットはミラー更新時に削除されます。過去の互換固定版の対応表は、そのバージョンが引き続き利用可能であることを保証しないため、このリリースは複数バージョンのロールバック保管庫ではありません。

**SNI 候補。** リポジトリには 4,092 件の候補ドメインのシードリスト（`data/sni-candidates.txt`）が含まれます。ツールボックスで対象 VPS から実測して選定（フル版またはミニ版）し、結果を記録できます。リストに載っていることは候補であるという意味にすぎず、そのネットワークで使えることや、特定の REALITY 導入に適することを保証しません。有効なリストが得られない場合、この処理は失敗として終了します。

## コマンドライン

| コマンド | 用途 |
|---|---|
| `sudo bash A-Box.sh` | 対話型メニューを開く |
| `sudo bash A-Box.sh --help` | コマンドラインヘルプを表示 |
| `sudo bash A-Box.sh --lang zh` / `zh-tw` / `en` / `ja` / `ru` / `fa` | UI 言語を指定して起動 |
| `sudo bash A-Box.sh --self-test` | 内蔵セルフテストを実行 |
| `sudo bash A-Box.sh --status` | 管理対象サービスと設定の状態を表示 |
| `sudo bash A-Box.sh --start` / `--stop` | 管理対象サービスを起動 / 停止 |
| `sudo bash A-Box.sh --version` | スクリプトのビルド識別子を表示 |
| `sudo bash A-Box.sh --vless-enc enable|disable|status` | VLESS ネイティブ暗号化を管理（独立した opt-in インバウンド、Xray クライアントのみ） |
| `sudo bash A-Box.sh --export-backup-key /secure/path.key` | バックアップ復旧キーをエクスポート |
| `sudo bash A-Box.sh --convert-legacy-backup OLD.tar.gz /root/converted` | 旧形式のバックアップを現行形式に変換 |

セルフテストの合格は、実際のインストール、クライアント接続確認の代わりにはなりません。

## システム要件

実測済みシステム（14）：Debian 10 / 11 / 12 / 13、Ubuntu 20.04 / 22.04 / 24.04、Rocky Linux 8 / 9、AlmaLinux 8 / 9、Fedora 40、Alpine 3.18 / 3.19。14 システムのマトリクスは GitHub CI ではなく、外部の VPS テストスクリプト `vps-all-systems-test.sh` が実際の VPS ホスト上で実行します。CI は Bash 構文検査、ShellCheck、ubuntu-latest 上の組み込みセルフテスト、および Debian/Alpine のテストフィクスチャ互換性マトリクスを実行します。

| 項目 | 要件 |
|---|---|
| init システム | systemd または OpenRC |
| CPU | amd64 / x86_64 または arm64 / aarch64 |
| 権限 | root、または sudo |
| ネットワーク | OS のパッケージリポジトリと GitHub / 上流のリリースエンドポイントへアクセスできること。導入するポートに到達できること（クラウド事業者のファイアウォールでも開放が必要） |

## 注意事項

- パネルの IP 種別と位置データは公開の IP インテリジェンスサービス由来で、まれに誤ることがあります。複数ソースの照合で誤りは減りますが、完全にはなくなりません。
- Let's Encrypt の IP 証明書（Wallos HTTPS モード）は有効期間が短く（約160時間）、Caddy が自動更新します。公開信頼された証明書と同様、公開の Certificate Transparency ログに記録されます。
- Argo の一時トンネルアドレスは cloudflared の再起動ごとに変わります。固定アドレスが必要な場合は、自分のドメインで固定トンネルを使ってください。
- BBR/FQ チューニング、DNS 変更、WARP の振り分けは、選択したときにのみ適用されます。DNS とチューニングの変更にはロールバック経路があります。
- バックアップと復旧キーは、独立した保護された場所に保管してください。

## 準拠と免責

本プロジェクトは、自分が所有・管理するか、明示的な許可を得たサーバー、ネットワーク、システムでのみ使用し、適用される法令——暗号化、プロキシ、ネットワークアクセスに関する地域の規則を含む——を守ってください。想定用途は、許可された環境でのシステム管理、ネットワークテスト、研究です。無許可のアクセス、攻撃、濫用、正当な監督の回避には使用しないでください。

本ソフトウェアは「現状のまま」提供され、いかなる保証もありません。実行前にスクリプトの内容を確認し、保守やアップグレードの前には復旧可能なバックアップを取ってください。利用に伴う法的・運用的・セキュリティ上の結果は利用者の責任です。

## フィードバックとライセンス

- 問題報告：[GitHub Issues](https://github.com/alariclin/A-Box/issues)
- 本プロジェクトは [Apache License 2.0](LICENSE) で公開されています。
