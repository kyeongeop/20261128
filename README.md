# 内部软件包仓库：隔离区

这是一个使用 Go 1.24 标准库实现的内部包仓库。包进入隔离区后：

- 包内所有版本的原始下载入口返回 `410 Gone`，响应明确说明包正在安全审查。
- 隔离期间不能发布该包的新版本，返回 `423 Locked`。
- 安全人员可以导出元数据、审计记录和原始归档，但不能发布新版本。
- 隔离、解除隔离和管理员应急覆盖分别要求不同权限。
- 所有状态变更和应急访问都写入审计记录。

服务只使用 `net/http`、`archive/tar`、`crypto/sha256` 和标准库，不依赖外部数据库。

## 运行

```bash
go test ./...
go run ./cmd/server
```

默认监听 `:8080`，可以通过 `ADDR` 修改：

```bash
ADDR=127.0.0.1:9000 go run ./cmd/server
```

当前实现使用进程内存储，适合测试和单实例演示；重启会丢失数据。权限通过
`X-Actor` 和 `X-Role` 请求头传递，生产环境应由可信的 SSO/网关注入这两个
请求头，不能让公网客户端自行设置。

## 权限

| 角色 | 权限 | 允许操作 |
| --- | --- | --- |
| `publisher` | `packages.publish` | 发布新版本 |
| `security` | `packages.quarantine` | 隔离包 |
| `security` | `packages.evidence.export` | 导出元数据和证据 |
| `release-manager` | `packages.unquarantine` | 解除隔离 |
| `administrator` | `packages.admin.override` | 隔离状态下的应急单版本下载 |

这些权限没有交叉授予。例如，`security` 不能发布版本或解除隔离，
`release-manager` 不能执行应急覆盖，`administrator` 不能隔离或解除隔离。

## API

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| `PUT` | `/api/v1/packages/{name}/versions/{version}` | `packages.publish` | 发布 tar 归档 |
| `GET` | `/api/v1/packages/{name}/versions/{version}/download` | 无 | 原始下载入口 |
| `GET` | `/api/v1/packages/{name}` | 无 | 包和版本元数据 |
| `POST` | `/api/v1/packages/{name}/quarantine` | `packages.quarantine` | 隔离整个包 |
| `POST` | `/api/v1/packages/{name}/unquarantine` | `packages.unquarantine` | 解除隔离 |
| `GET` | `/api/v1/packages/{name}/evidence` | `packages.evidence.export` | 导出证据 tar |
| `POST` | `/api/v1/packages/{name}/admin-override` | `packages.admin.override` | 审计应急下载 |

隔离和解除请求体都需要 `reason`：

```json
{"reason": "malware signature matched"}
```

管理员应急覆盖请求体：

```json
{"version": "1.0.0", "reason": "forensic retrieval"}
```

应急覆盖只返回指定版本的归档，不解除隔离、不允许发布，并记录
`admin_override` 审计事件。

## 使用示例

发布 tar 包：

```bash
curl -X PUT \
  -H 'X-Actor: alice' \
  -H 'X-Role: publisher' \
  -H 'Content-Type: application/x-tar' \
  --data-binary @widget-1.0.0.tar \
  http://localhost:8080/api/v1/packages/widget/versions/1.0.0
```

隔离包：

```bash
curl -X POST \
  -H 'X-Actor: security-1' \
  -H 'X-Role: security' \
  -H 'Content-Type: application/json' \
  -d '{"reason":"suspicious build step"}' \
  http://localhost:8080/api/v1/packages/widget/quarantine
```

隔离后下载返回：

```http
HTTP/1.1 410 Gone
Content-Type: application/json

{"error":"package_quarantined","message":"Package widget is quarantined. Downloads are disabled while security review is in progress.","status":"quarantined"}
```

导出证据：

```bash
curl -H 'X-Actor: security-1' \
  -H 'X-Role: security' \
  -o widget-evidence.tar \
  http://localhost:8080/api/v1/packages/widget/evidence
```

证据 tar 包含：

- `manifest.json`：包状态、版本、每个归档和文件的 SHA-256。
- `audit.json`：发布、隔离、解除和应急覆盖的审计链。
- `versions/{version}/archive.tar`：原始包归档。
- `SHA256SUMS`：证据包内各文件的 SHA-256。

## 归档处理

发布内容必须是 tar。服务会：

- 限制归档为 64 MiB。
- 使用 `crypto/sha256` 计算整个归档和每个普通文件的摘要。
- 拒绝绝对路径、`..` 路径段、反斜杠路径、重复路径、符号链接和设备文件。
- 仅记录普通文件和目录，并在证据导出中保留原始归档。

## 测试

`go test ./...` 覆盖发布、下载、隔离阻断、发布冻结、权限分离、
解除隔离、应急覆盖审计、证据 tar 内容以及恶意路径归档拒绝。
