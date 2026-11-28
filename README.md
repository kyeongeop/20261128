# 20261128

Repository initialized for 20261128.

## OIDC 回调地址白名单（企业身份管理控制台）

Go 1.24，仅使用标准库（`net/http`、`crypto`、`encoding/json` 等），无第三方依赖。

### 功能

- **URI 规范化**：小写 scheme/host、去末尾点、去默认端口、折叠 `.`/`..` 路径段、丢弃 fragment；拒绝 userinfo、通配符 host 与非 http(s) scheme。
- **域名白名单**：`fixtures/whitelist.json` 配置规则，`exact`（精确匹配）或 `subdomain`（含自身及任意深度子域）两种模式。
- **保存时提示差异**：登记/修改响应中的 `results[].warnings` 与 `normalized.diffs` 列出管理员输入与实际存储 host 的全部差异及命中的白名单规则。
- **修改二次确认**：`POST /api/apps/{id}/redirects:prepare` 返回 `before`/`after` 与 HMAC 签名的 `confirm_token`（10 分钟有效、一次性）；`POST .../redirects:confirm` 携带 token 后才生效。
- **审计留痕**：每次创建/修改在存储中追加 `AuditRecord`，保留修改前后值与操作人。

### 运行

```sh
go run ./cmd/console -addr 127.0.0.1:8080 \
  -whitelist fixtures/whitelist.json -store fixtures/apps.json
```

### API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/whitelist` | 查看白名单规则 |
| GET | `/api/apps` | 列出应用 |
| POST | `/api/apps` | 登记应用 `{id, name, redirect_uris, actor}` |
| POST | `/api/apps/{id}/redirects:prepare` | 预提交修改，返回 before/after 与确认令牌 |
| POST | `/api/apps/{id}/redirects:confirm` | 携带 `{token}` 确认生效 |
| GET | `/api/apps/{id}/audits` | 查询该应用的修改留痕 |

### 测试

```sh
go test ./...
```

测试仅使用本地夹具 `internal/callback/testdata/whitelist.json`。
