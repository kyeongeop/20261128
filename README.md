# 内部软件包仓库：一次性下载凭证

这是一个无第三方依赖的 Go 1.24 内部包仓库示例。CI 下载包时不再需要账号 Cookie，而是使用由管理员签发、与包版本绑定的短时下载凭证。

凭证同时绑定以下属性：

- 包名和版本，不能跨版本使用；
- 用途（purpose），下载时可再次声明并校验；
- 绝对过期时间，到达过期时间后立即拒绝；
- 最大使用次数。`1` 是一次性模式，大于 `1` 是有限次数模式；
- 管理员可随时撤销。

## 关键语义

- 使用次数在请求开始时原子扣减。并发请求不会超过 `max_uses`。
- 过期、撤销、用途不匹配、包版本不匹配和次数耗尽的请求都不会扣减次数。
- 凭证通过校验并开始发送响应后，不再查询凭证状态。因此撤销发生时，已经发出的 tar 流可以完整结束；后续新请求返回 `410 Gone`。
- 服务端只保存凭证令牌的 SHA-256 摘要，不保存令牌明文。令牌只在签发响应中出现一次。
- 下载归档由 `archive/tar` 动态生成，响应带有 tar 字节的 SHA-256 校验值。
- 凭证不会从 Cookie 或账号会话中读取；没有下载凭证的请求始终失败。

## 快速开始

准备一个包版本目录：

```text
packages/
  demo/
    1.0.0/
      README.md
      bin/demo
```

启动服务：

```bash
export REPO_ADMIN_TOKEN='replace-with-a-long-random-secret'
go run ./cmd/repository \
  -addr=:8080 \
  -data=./packages
```

也可以用环境变量 `REPO_ADDR`、`REPO_DATA_DIR` 配置监听地址和数据目录。数据目录不存在时服务以空仓库启动；向该目录发布文件需要重启服务重新加载。

## 签发凭证

一次性、10 分钟有效：

```bash
curl -sS -X POST \
  -H "Authorization: Bearer $REPO_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/api/v1/packages/demo/1.0.0/credentials \
  -d '{
    "purpose": "ci-build",
    "expires_in_seconds": 600,
    "mode": "one_time"
  }'
```

有限 5 次：

```bash
curl -sS -X POST \
  -H "Authorization: Bearer $REPO_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/api/v1/packages/demo/1.0.0/credentials \
  -d '{
    "purpose": "ci-build",
    "expires_in_seconds": 600,
    "mode": "limited",
    "max_uses": 5
  }'
```

也可以不传 `mode`，只传 `max_uses`。`max_uses: 1` 即一次性模式。过期时间还可以用 RFC3339 的 `expires_at` 表示，此时不要同时传 `expires_in_seconds`。

签发响应中的 `token` 和 `download_url` 只返回一次：

```json
{
  "id": "cred_...",
  "token": "pkgdl_...",
  "package": "demo",
  "version": "1.0.0",
  "purpose": "ci-build",
  "mode": "one_time",
  "expires_at": "2026-11-28T03:10:00Z",
  "max_uses": 1,
  "used": 0,
  "remaining_uses": 1,
  "created_at": "2026-11-28T03:00:00Z",
  "download_url": "/api/v1/download/pkgdl_..."
}
```

## 下载

推荐把凭证放进请求头，避免令牌出现在代理访问日志中：

```bash
curl --fail-with-body \
  -H "Authorization: Bearer $DOWNLOAD_TOKEN" \
  http://127.0.0.1:8080/api/v1/packages/demo/1.0.0/download \
  -o demo-1.0.0.tar
```

也支持三种等价方式：

```text
GET /api/v1/download/{token}
GET /api/v1/download?token={token}
GET /api/v1/download?credential={token}
```

需要显式校验用途时，添加 `?purpose=ci-build` 或请求头 `X-Download-Purpose: ci-build`。如果提供了用途，必须与签发时绑定的一致。

响应头包括：

```text
Content-Type: application/x-tar
Content-Disposition: attachment; filename="demo-1.0.0.tar"
X-Package-SHA256: <sha256 hex>
Digest: sha-256=<sha256 base64>
X-Credential-Remaining: <remaining uses>
Cache-Control: no-store, private
```

## 查询与撤销

```bash
curl -sS \
  -H "Authorization: Bearer $REPO_ADMIN_TOKEN" \
  http://127.0.0.1:8080/api/v1/credentials/$CREDENTIAL_ID

curl -sS -X DELETE \
  -H "Authorization: Bearer $REPO_ADMIN_TOKEN" \
  http://127.0.0.1:8080/api/v1/credentials/$CREDENTIAL_ID
```

撤销是幂等的。撤销成功后，正在传输的响应不受影响，下一次请求返回 `410 Gone`，错误码为 `credential_revoked`。

## API

| 方法 | 路径 | 认证 | 作用 |
| --- | --- | --- | --- |
| `POST` | `/api/v1/packages/{name}/{version}/credentials` | 管理员 Bearer | 签发下载凭证 |
| `GET` | `/api/v1/packages/{name}/{version}/download` | 下载凭证 | 下载绑定版本的 tar |
| `GET` | `/api/v1/download/{token}` | 令牌自身 | 下载绑定版本的 tar |
| `GET` | `/api/v1/download?token=...` | 令牌自身 | 下载绑定版本的 tar |
| `GET` | `/api/v1/credentials/{id}` | 管理员 Bearer | 查询使用和撤销状态 |
| `DELETE` | `/api/v1/credentials/{id}` | 管理员 Bearer | 撤销凭证 |
| `GET` | `/healthz` | 无 | 健康检查 |

管理员令牌只从 `REPO_ADMIN_TOKEN` 读取。未配置时，管理接口返回 `503`，不会退化为匿名管理。

下载失败状态：

| 状态 | 错误码 | 原因 |
| --- | --- | --- |
| `401` | `missing_credential` / `invalid_credential` | 缺少或未知凭证 |
| `403` | `purpose_mismatch` / `package_mismatch` | 用途或包版本绑定不一致 |
| `410` | `credential_expired` | 已过期 |
| `410` | `credential_revoked` | 已撤销 |
| `410` | `credential_exhausted` | 次数已用完 |

## 构建与测试

```bash
go test -race ./...
go build ./...
```

测试覆盖一次性/有限次数、并发原子扣减、过期与绑定校验、Cookie 不参与授权、tar 内容与 SHA-256，以及“撤销后已开始流仍完成、下一次请求失败”。

在干净目录验证：

```bash
tmp="$(mktemp -d)"
cp -a go.mod pkg cmd README.md "$tmp"/
(cd "$tmp" && go test -race ./... && go build ./...)
```

当前实现把包和凭证保存在进程内存中；服务重启后历史凭证失效，包由数据目录重新加载。部署时应在外层启用 HTTPS，并限制管理员令牌的分发范围。
