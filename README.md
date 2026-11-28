# 20261128

Repository initialized for 20261128.

## 企业身份管理控制台 · 会话批量终止

当用户账号出现风险时，管理员可按 **用户、设备、应用、会话创建时间** 组合条件批量终止会话。
终止后立即生效：

- 刷新令牌：服务端仅保存哈希，会话终止后刷新接口返回 `401`；
- 访问令牌：HMAC-SHA256 签名校验之外还会核对会话状态，已终止会话的令牌一律判为无效；
- 活动连接：连接注册表按会话强制关闭所有长连接。

终止时向受影响应用推送 webhook 通知；无法通知的应用会单独列入任务的
`unnotified_apps`，并进入持久化重试队列（后台 worker 按退避重试，也可手动强制重试）。

### 技术栈与结构

Go 1.24，仅使用标准库（`net/http`、`crypto`、`encoding/json`）。数据落在仓库内
`data/` 目录的 JSON 文件（原子写入），不依赖任何云服务。

```
cmd/identity-console/   服务入口
internal/session/       会话模型、文件存储、令牌签发/校验、连接注册表
internal/terminate/     批量终止编排与任务持久化
internal/notify/        应用 webhook 通知与重试队列
internal/api/           HTTP API
configs/apps.json       各应用的会话事件回调地址
data/                   运行时数据（sessions.json / terminations.json / retry_queue.json / signing.key）
```

### 运行

```sh
go build ./cmd/identity-console
./identity-console -addr :8080 -data-dir data -apps-config configs/apps.json
```

### API 一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/sessions` | 创建会话，返回访问令牌与刷新令牌 |
| POST | `/api/tokens/refresh` | 轮换刷新令牌并签发新访问令牌 |
| POST | `/api/tokens/validate` | 校验访问令牌（含会话状态） |
| GET  | `/api/connections?access_token=...` | 模拟应用长连接，终止时被服务器关闭 |
| POST | `/api/admin/session-terminations` | 批量终止（`dry_run: true` 可预览命中会话） |
| GET  | `/api/admin/session-terminations` | 终止任务列表 |
| GET  | `/api/admin/session-terminations/{id}` | 任务详情（含未通知应用清单） |
| GET  | `/api/admin/retry-queue` | 查看通知重试队列 |
| POST | `/api/admin/retry-queue/drain` | 立即强制重试队列中的通知 |

批量终止请求示例：

```json
{
  "filter": {
    "user_ids": ["alice"],
    "device_ids": ["laptop-1"],
    "app_ids": ["mail-app"],
    "created_after": "2026-11-01T00:00:00Z",
    "created_before": "2026-11-28T00:00:00Z"
  },
  "reason": "account at risk",
  "requested_by": "admin-1"
}
```

过滤字段均可选，留空表示不限制；时间边界按会话创建时间过滤。

### 测试

```sh
go test ./...
```
