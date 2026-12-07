# teamviewer-inventory

社内の Windows PC の TeamViewer の版を一覧で見るための Cloudflare Worker と、PC 側の PowerShell スクリプト。

## 仕組み

```
PC (ログオン時、LOCAL SERVICE)                        Worker (tv-inventory.ippoan.org)            D1
launcher.ps1 ── GET /agent/latest ──────────────────▶ 最新の版 {version, script, sig} ◀──────── agent_releases
   │  埋め込んだ公開鍵で署名を検証・巻き戻しを拒否
   └─ 本体をメモリ上で実行 ── POST /api/report ─────▶ 形を検査して upsert ─────────────────────▶ pcs

管理者 (ブラウザ) ── Cloudflare Access ──▶ GET /  ・ /api/list ・ DELETE /api/pcs/:name
                                          GET /admin ・ POST /admin/agent (+ TOTP の 6 桁)
                                             └─ Worker が secret の鍵で署名して版を +1
```

### 口

| 口 | 認証 | 内容 |
|---|---|---|
| `POST /api/report` | なし | `{name, tv_version, domain_joined, agent_version}` だけを受ける。JSON 以外は 415、1 KB 超は 413 (Content-Length と実際に読んだ量の両方)、形違い・余分なキーは 400、接続元 IP ごとに 1 分 60 回 (超えると 429)、登録は 200 件まで (新しい名前は 409、既存の更新は通る)。正常は 204 |
| `GET /agent/latest` | なし | 最新の本体の封筒 `{version, script (base64), sig (base64)}`。版が無ければ 404 |
| `GET /` | Access | 一覧の HTML。最大の版より古い行に色、最終送信が 7 日より前の行は薄く |
| `GET /api/list` | Access | 一覧の JSON (名前順) |
| `DELETE /api/pcs/:name` | Access | 行を消す (偽の登録の掃除) |
| `GET /admin` | Access | 本体の公開フォーム |
| `POST /admin/agent` | Access + TOTP | 本体 (text/plain、UTF-8、64 KB まで) を公開。ヘッダ `X-TOTP` に 6 桁 |

Access の内側の口は、Worker の中でも `Cf-Access-Jwt-Assertion` を JWKS で検証する (署名・iss・aud・exp)。
`ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` (wrangler.toml の vars) が空の間は常に 403。

### 本体の公開の守り

1. **Cloudflare Access** (1 段目)
2. **TOTP** (2 段目): RFC 6238、SHA-1、30 秒、6 桁、前後 1 刻みまで。使った刻みは D1 に記録し、同じ刻み (とそれより前) の再利用は拒否。公開の試行は Access の email ごとに 1 分 5 回まで。secret `ADMIN_TOTP_SECRET` が無ければ常に 403
3. **署名**: 公開のとき Worker が secret `AGENT_SIGNING_KEY` (RSA 3072、PKCS#8) で署名する。
   署名する内容は `"tv-inventory-agent\n" + <version> + "\n" + <本体の UTF-8 バイト>` (RSASSA-PKCS1-v1_5 / SHA-256)。
   launcher は埋め込んだ公開鍵で検証し、合わなければ何もしない。D1 の書き換えや社内の TLS 傍受で本体を差し替えられても実行されない
4. **巻き戻しの拒否**: launcher は最後に実行した版を `state\last_version` に持ち、それより小さい版は実行しない。
   `last_version` が無い・読めない・整数でないときも実行しない (fail-closed)

秘密鍵と TOTP の秘密は Worker の secret にだけ在る。人の手元・repo・CI には無い。

### 残る危険 (この守りの外)

- **Worker をデプロイできる人** (Cloudflare の API token を持つ人、または main へ merge できる人) は、Worker の中身ごと差し替えられる
  (秘密鍵で好きな本体に署名させるコードを入れられる)。ここは `deploy.yml` の `environment: production` の承認者付きの保護と、
  API token の配布先を絞ることで守る
- Access のアカウントと認証アプリの両方を取られると公開できる
- launcher.ps1 自体は自動更新しない。公開鍵を入れ替えたら全端末で install.ps1 をやり直す

## PC 側 (`agent/`)

| ファイル | 役目 |
|---|---|
| `launcher.ps1` | 端末に置く起動用。`/agent/latest` を取り (TLS 1.2、全体 30 秒)、署名と版を確かめ、検証したバイトをそのまま `[ScriptBlock]::Create` で実行する (一時ファイルに書かない)。失敗は `C:\ProgramData\TeamViewerInventory\state\launcher.log` に 1 行 |
| `body.ps1` | **最初に公開する本体の原本**。repo からは配らない (管理画面で公開する)。`HKLM:\SOFTWARE\TeamViewer` / `WOW6432Node` の `Version`、無ければ Uninstall キーの `DisplayVersion` を読み、`POST /api/report` |
| `install.ps1` | 管理者で 1 回。フォルダの ACL を固め、launcher に公開鍵を埋め込んで置き、タスクスケジューラに登録する |
| `signing-pub.xml` / `.pem` | 署名の公開鍵。`scripts/setup-secrets.sh` が書く (まだ無い間は install.ps1 が止まる) |

ps1 は ASCII だけで書く (Windows PowerShell 5.1 は BOM 無しの .ps1 を ANSI として読むため)。CI が検査する。

### install.ps1 がすること

- `C:\ProgramData\TeamViewerInventory` を (既に在っても) 所有者 Administrators・継承なし・SYSTEM と Administrators のフル制御だけにする。
  中の既存ファイルも同じ ACL に揃え、junction / symlink は (リンク自体を) 消す。一般ユーザーが先にフォルダを作って所有者になる攻撃を潰すため
- `launcher.ps1` を置く (LOCAL SERVICE は読むだけ)
- `state\` を作り LOCAL SERVICE に変更権。`state\last_version` は無いか壊れていれば `0` を書く (正しい値が在れば残す)
- タスク `TeamViewerInventory`: ログオン時 (任意のユーザー)、`NT AUTHORITY\LOCAL SERVICE` で
  `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File …\launcher.ps1`、実行時間の上限 1 分。
  SYSTEM にしないのは、万一署名鍵が漏れたときの被害を小さくするため (HKLM の読み取りと送信だけなので足りる)

LOCAL SERVICE はユーザーのプロキシ設定を使わない。プロキシ必須のネットワークでは送れない。

## 運用

### 初回のデプロイ

1. (運用者) `scripts/setup-secrets.sh` — 署名鍵と TOTP の秘密を作って `wrangler secret put` に流し、公開鍵を
   `agent/signing-pub.xml` / `.pem` に書く。`otpauth://` の URI を 1 回だけ表示する (ファイルには残さない)。公開鍵は PR で commit する
2. (運用者) Cloudflare Access のアプリを作る: `/`・`/api/list`・`/api/pcs/*`・`/admin*` を守り、`/api/report` と `/agent/latest` は通す。
   wrangler.toml の `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` を埋める
3. (管理者) 表示された URI を認証アプリに登録し、`/admin` から `agent/body.ps1` を公開する (版 1)
4. 各 PC で `agent/` を (signing-pub.xml ごと) コピーし、管理者で `install.ps1`

### 本体の更新

`agent/body.ps1` を直して PR → merge (原本の記録) → `/admin` で貼り付けて 6 桁を入れて公開。次のログオンから全端末が新しい版で動く。

### 鍵の入れ替え

- TOTP だけ: `scripts/setup-secrets.sh --totp-only`
- 署名鍵: `scripts/setup-secrets.sh --rotate-signing-key` → 公開鍵を commit → 管理画面で本体を公開し直す → **全端末で install.ps1 をやり直す**

### デプロイ

`main` への push で `.github/workflows/deploy.yml` が `wrangler d1 migrations apply --remote` → `wrangler deploy` を走らせる
(`environment: production`)。PR では `ci.yml` が型検査・テスト・PowerShell の構文検査・署名の相互検証 (使い捨て鍵) を回す。

## 開発

```
npm ci
npm test              # vitest + @cloudflare/vitest-pool-workers (D1 は miniflare)
npx tsc --noEmit
npm run interop       # 使い捨て鍵で Worker の署名 → openssl 検証 (pwsh があれば launcher の検証関数も)
```
