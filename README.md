# mcp-cf-access-go

自宅サーバで動かす **Claude 用リモート MCP サーバ** の Go テンプレートです。
公開は **Cloudflare Tunnel（cloudflared）**、ログインは **Cloudflare Access の Managed OAuth** に任せるので、
サーバ側に OAuth の実装は要りません。claude.ai（Web）・デスクトップ・iPhone/Android アプリから、自分のアカウントでログインして使えます。

```
Claude (Web / iPhone) ──HTTPS──▶ Cloudflare Access（Google 等でログイン・自分のメールだけ許可）
                                      │  cloudflared トンネル（ポート開放なし）
                                      ▼
                              このサーバ :8000  ── Cf-Access-Jwt-Assertion を検証
```

- MCP: 公式 [Go SDK](https://github.com/modelcontextprotocol/go-sdk)、Streamable HTTP（`/mcp`）
- 認証: Access が付ける `Cf-Access-Jwt-Assertion`（JWT）を署名・発行者・AUD・有効期限で検証。任意でメールの許可リスト
- ツールからはログイン中のユーザーを `req.Extra.TokenInfo` 経由で取得できます（サンプル: `whoami`）
- サンプルツール: `whoami`, `server_time`

## このテンプレートの使い方

GitHub の **Use this template** で自分のリポジトリを作り、モジュールパスを書き換えます（PowerShell）。

```powershell
$new = "github.com/you/your-mcp"
go mod edit -module $new
Get-ChildItem -Recurse -Filter *.go | ForEach-Object { (Get-Content $_.FullName -Raw) -replace 'github.com/nanaios/mcp-cf-access-go', $new | Set-Content $_.FullName -NoNewline }
go build ./...
```

ツールは [internal/tools/tools.go](internal/tools/tools.go) に追加します。

## 1. ローカルで動かす（認証なし）

```powershell
$env:INSECURE_SKIP_AUTH="true"; go run ./cmd/server
```

`127.0.0.1:8000` でだけ起動します（認証なしで `0.0.0.0` などに公開しようとすると起動を拒否します）。
Claude Code から試す場合:

```powershell
claude mcp add --transport http local-mcp http://127.0.0.1:8000/mcp
```

## 2. Cloudflare の設定

前提: Cloudflare に自分のドメインがあること（`trycloudflare.com` の一時 URL は起動ごとに変わるので不可。Claude のコネクタは URL を後から変更できません）。

1. **トンネルを作る**（Zero Trust > Networks > Tunnels）
   - Docker で動かす場合: トンネルを作成してトークンを控え、Public hostname を `mcp.example.com` → `http://mcp:8000` に設定
   - ホストで直接動かす場合: [cloudflared/config.example.yml](cloudflared/config.example.yml) を参照（サービスは `http://127.0.0.1:8000`）
2. **Access アプリを作る**（Zero Trust > Access controls > Applications > Add > **Self-hosted**）
   - ドメイン: `mcp.example.com`
   - ポリシー: Allow / Include **Emails** = 自分のメールアドレス
   - ログイン方法（Identity providers）: Google や GitHub、ワンタイム PIN など
   - ※ **MCP Server Portal ではなく Self-hosted アプリ** を使う（ポータル経由だと claude.ai の Connect が効かない報告あり）
3. **Managed OAuth を有効にする**（アプリの Advanced settings）
   - Managed OAuth: **On**（Off のままだと Access がログイン画面へ 302 を返し、Claude が接続できません）
   - Allowed redirect URIs: `https://claude.ai/*` と `https://claude.com/*`
   - Claude Code からも使うなら Allow localhost clients / Allow loopback clients も On
   - Grant session duration（リフレッシュトークンの寿命）を 1〜2 週間程度にすると再ログインが減ります
4. アプリの Overview にある **Application Audience (AUD) Tag** と、チームドメイン（`<team>.cloudflareaccess.com`）を控える

> Managed OAuth が無料の Zero Trust プランで使えるかは公式ドキュメントに明記がありません。設定画面に項目が出るか確認してください。

## 3. サーバを起動する

### Docker Compose（サーバ + cloudflared）

```powershell
Copy-Item .env.example .env   # 値を埋める
docker compose up -d --build
```

### バイナリ直接

```powershell
go build -o server.exe ./cmd/server
$env:CF_ACCESS_TEAM_DOMAIN="myteam.cloudflareaccess.com"; $env:CF_ACCESS_AUD="<AUD>"; $env:ALLOWED_EMAILS="you@example.com"; ./server.exe
```

別ターミナルで `cloudflared tunnel --config cloudflared/config.yml run mcp`（または `cloudflared tunnel run --token <TOKEN>`）。

## 4. Claude に追加する

1. claude.ai の **Customize > Connectors > Add > Add custom connector**
2. URL: `https://mcp.example.com/mcp`
3. 認証は検出されたもの（OAuth）のまま追加し、**Connect** → Access のログイン画面でサインイン
4. チャットで「whoami を実行して」と頼み、自分のメールが返れば完了。Web で追加すれば iPhone アプリでも使えます

## 環境変数

| 変数 | 必須 | 説明 |
|---|---|---|
| `CF_ACCESS_TEAM_DOMAIN` | ○ | `myteam.cloudflareaccess.com` |
| `CF_ACCESS_AUD` | ○ | Access アプリの AUD タグ |
| `ALLOWED_EMAILS` | | 追加の許可リスト（カンマ区切り）。設定するとサービストークンは通りません |
| `LISTEN_ADDR` | | 既定 `127.0.0.1:8000`（Docker イメージでは `0.0.0.0:8000`） |
| `INSECURE_SKIP_AUTH` | | `true` で認証なし。ループバックアドレスでのみ起動可（開発用） |
| `LOG_LEVEL` | | `debug` / `info` / `warn` / `error` |
| `TUNNEL_TOKEN` | | compose.yaml の cloudflared 用 |

## 仕組みと注意点

- Access を通らずに届いたリクエスト（JWT なし・不正）は **403** で拒否します。401 にすると Claude がこのサーバ相手に OAuth を始めてしまうためです（OAuth の窓口は Access 側）。
- cloudflared は `127.0.0.1` から公開ホスト名の Host ヘッダで接続してくるため、SDK の DNS リバインディング保護は認証有効時のみ無効化しています（JWT 検証で代替）。
- **Cloudflare のプロキシは 100 秒以内にレスポンスヘッダが返らないと 524 で切ります。** SDK は SSE のキープアライブを送るので通常は問題ありませんが、長い処理は分割を検討してください（Claude 側の上限は 1 回 240 秒）。
- Bot Fight Mode 等が Anthropic の送信元（`160.79.104.0/21`）を止める場合があります。つながらない時は Security Events を確認してください。
- 二重チェックとして cloudflared 側でも Access JWT を必須にできます（`cloudflared/config.example.yml` の `originRequest.access`）。

## 開発

```powershell
go vet ./...
go test ./...
```

テストは偽の Access 発行者（JWKS サーバ）を立てて、JWT 検証と MCP クライアントからの end-to-end 呼び出しを確認します。

## 参考

- [Claude: Authentication for connectors](https://claude.com/docs/connectors/building/authentication)
- [Claude: Build an MCP server for Claude](https://claude.com/docs/connectors/building/index.md)
- [Cloudflare: Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)
- [Cloudflare: Secure MCP servers with Access](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/secure-mcp-servers/)

## ライセンス

[MIT](LICENSE)
