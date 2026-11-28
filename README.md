# TeamShare 批量撤销分享

单进程团队文件共享服务。管理员可以按负责人、目录、创建时间和链接状态筛选分享链接，先预览受影响文件数，再填写原因一次性撤销。批量操作与审计记录在同一个事务中提交：全部成功或全部回滚。

仅使用 Go 1.24 标准库（`net/http`、`os`、`encoding/json` 等），无外部数据库或运行时依赖。

## 运行

```bash
go run . -addr :8080 -data data
```

也可使用环境变量：

```bash
TEAMSHARE_ADDR=:8080 TEAMSHARE_DATA=data go run .
```

打开 `http://localhost:8080/` 使用管理页面。服务始终是一个 Go 进程；状态写入 `data/state.json`，上传内容写入 `data/files/`。

## 操作流程

1. 在页面选择负责人、目录、创建时间范围和链接状态。
2. 点击“预览影响”，页面展示“受影响文件数”和“将撤销链接数”，并列出文件明细。
3. 填写撤销原因。
4. 点击“确认批量撤销”。前端会提交预览时的文件数与链接数；若期间范围发生变化，服务端返回 `409 preview_stale` 并阻止提交，必须重新预览。
5. 成功后页面刷新链接与审计记录。已撤销链接仍保留在状态文件中，审计记录不会删除。

## HTTP API

### 文件与分享

```text
POST /api/files                  multipart：file、可选 directory
GET  /api/files
POST /api/shares                 {"fileId":"...","ttl":"1h|1d|7d|permanent"}
GET  /api/shares?owner=&directory=&createdFrom=&createdTo=&status=
POST /api/shares/{id}/revoke     单条撤销，创建者身份取 X-User
GET  /s/{id}                     公开预览
GET  /s/{id}/download            公开下载
```

创建分享时，负责人取 `X-User` 请求头，缺省为 `anonymous`。

### 批量预览

```text
POST /api/shares/batch/preview
```

```json
{
  "filter": {
    "owner": "alice@example.com",
    "directory": "/财务",
    "createdFrom": "2026-11-01T00:00:00Z",
    "createdTo": "2026-11-30",
    "status": "active"
  }
}
```

兼容请求 `POST /api/shares/revoke/preview` 与 `POST /api/shares/batch-revoke/preview`。筛选字段也可平铺在请求体顶层。

响应包含：

- `fileCount`：受影响的不同文件数。
- `shareCount`：将被撤销的链接数。
- `files`：按文件聚合的明细。
- `shares`：将撤销的链接明细。

### 批量撤销

```text
POST /api/shares/batch/revoke
```

```json
{
  "filter": {
    "owner": "alice@example.com",
    "directory": "/财务",
    "status": "active"
  },
  "reason": "SEC-2026-042 安全事件处置",
  "expectedFileCount": 2,
  "expectedShareCount": 3
}
```

兼容请求 `POST /api/shares/batch-revoke` 与 `POST /api/shares/revoke`。`reason` 必填且最多 500 个字符。`expectedFileCount` / `expectedShareCount` 可选；管理页面会始终发送，用于防止预览后范围漂移。

### 审计

```text
GET /api/audits?limit=50
```

返回 `{"records":[...],"count":N}`，按时间倒序。每条记录包含操作人、原因、筛选条件、批次 ID、受影响文件与链接的前置状态。

## 筛选语义

- `owner`：分享链接负责人，精确匹配。
- `directory`：目录及其全部子目录；`/` 表示全部目录。
- `createdFrom` / `createdTo`：分享链接创建时间，闭区间。支持 RFC3339；`YYYY-MM-DD` 的结束时间按当天最后一纳秒处理。
- `status`：`active`、`expired`、`revoked`、`all`。`active` 表示未撤销且未过期。
- 批量预览和撤销只处理尚未撤销的匹配链接，因此 `status=revoked` 的预览数量为 0，重复撤销不会产生重复审计。
- 批量接口至少需要一个筛选条件，避免误操作全量数据。

## 原子性与审计

文件元数据、分享记录和审计记录共同保存在 `state.json`。批量撤销在 Store 互斥锁内执行：

1. 计算匹配集合与受影响文件数。
2. 保存内存快照。
3. 将全部匹配链接标记撤销，并追加一条审计记录。
4. 将完整状态写入同目录临时文件，`fsync` 后原子 `rename`。
5. 若写入或重命名失败，恢复内存快照并返回错误；旧状态文件保持不变。

撤销后的分享记录只标记状态，不删除。进程重启后，撤销时间、批次 ID、原因及审计记录均由 `state.json` 恢复。

## 快速验证

```bash
# 上传并建立样例链接
curl -F 'file=@report.pdf' -F 'directory=/财务/2026' http://localhost:8080/api/files
curl -H 'Content-Type: application/json' -H 'X-User: alice@example.com' \
  -d '{"fileId":"<file-id>","ttl":"7d"}' http://localhost:8080/api/shares

# 预览
curl -H 'Content-Type: application/json' \
  -d '{"filter":{"owner":"alice@example.com","directory":"/财务","status":"active"}}' \
  http://localhost:8080/api/shares/batch/preview

# 撤销
curl -H 'Content-Type: application/json' -H 'X-Admin-User: security-admin' \
  -d '{"filter":{"owner":"alice@example.com","directory":"/财务","status":"active"},"reason":"SEC-042 处置外链"}' \
  http://localhost:8080/api/shares/batch/revoke

# 审计
curl http://localhost:8080/api/audits
```

## 测试

```bash
go test ./...
go test -race ./...
go vet ./...
```

测试覆盖复合筛选、目录子树、状态与创建时间筛选、预览计数、过期预览阻断、落盘失败整体回滚、审计与撤销状态重启恢复、页面静态资源。

## 身份说明

示例通过 `X-User` 与 `X-Admin-User` 识别操作者，生产部署应在前置认证代理或后续接入的认证层中校验身份，不应直接信任客户端请求头。
