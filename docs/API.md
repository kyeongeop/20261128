# 内部软件包仓库 — 审计日志检索设计

## 目标

审计日志原本只能按时间翻页，一次发布事故涉及的上传、签名、隔离、下载
分散在多页中无法还原。本服务在纯本地文件、无云服务的前提下提供：

1. 按 **包、版本、用户、动作、客户端、请求标识** 的组合检索；
2. 按 **发布标识（releaseId）** 展开一次发布的完整事件链；
3. 导出时 **保持原始顺序**，并对 **口令类字段统一脱敏**。

技术栈限定为 Go 1.24 标准库：`net/http` 路由、`archive/tar` 包校验与
归档导出、`crypto/sha256` 内容寻址与关联标识生成。

## 存储布局

所有数据都在启动参数 `-data` 指定的目录内：

```
data/
├── audit.log                  # append-only JSON Lines 审计日志
└── packages/
    ├── blobs/<name>@<ver>.tar # 原始 tar 包
    └── meta/<name>@<ver>.json # 包元数据（状态、sha256、releaseId）
```

- `audit.log` 只追加、不修改；每条记录带单调递增的 `seq`，天然保序。
- 启动时重建内存索引，进程重启后历史事件和 `seq` 均延续。
- 上传流同时写入文件与 `sha256` 哈希，落盘前用 `archive/tar` 校验，
  非 tar、空归档、`..` 路径条目一律拒绝（HTTP 415）。

## 关联模型

- 上传成功时为该包版本生成 `releaseId`（如 `rel-97bed36c…`），后续
  签名、隔离、解除隔离、发布、下载事件全部继承同一 `releaseId`。
- 每个请求可由调用方通过 `X-Request-Id` 传入请求标识；未传则服务端
  生成 `req-…`，响应头原样回显，便于跨系统串联。

## 审计事件

| 字段 | 说明 |
| --- | --- |
| `seq` | 单调递增序号，也是分页游标，决定原始顺序 |
| `time` | RFC3339Nano UTC 时间 |
| `action` | `upload`/`sign`/`quarantine`/`unquarantine`/`publish`/`download` |
| `package` `version` | 包坐标 |
| `user` | 来自 `X-User` 头的操作者 |
| `client` | `User-Agent` 客户端标识 |
| `requestId` | 请求标识，支持精确检索 |
| `releaseId` | 一次发布的关联标识，用于事件链展开 |
| `detail` | 状态流转、sha256、请求头、原因等上下文 |

## 组合检索语义

`GET /api/audit/events` 的查询参数：

| 参数 | 重复出现 | 语义 |
| --- | --- | --- |
| `package` | 是 | 包名，多值 OR |
| `version` | 是 | 版本，多值 OR |
| `user` | 是 | 用户，多值 OR |
| `action` | 是 | 动作，多值 OR，未知值返回 400 |
| `client` | 是 | 客户端，多值 OR |
| `requestId` | 否 | 请求标识精确匹配 |
| `releaseId` | 否 | 发布标识精确匹配 |
| `from` `to` | 否 | RFC3339 时间范围，包含边界 |
| `limit` `cursor` | 否 | 分页，默认 100、上限 1000 |

同一字段多值取 OR，不同字段之间取 AND。结果始终按 `seq` 升序，
响应中的 `nextCursor` 即下一页起点。

## 发布展开

`GET /api/audit/releases/{releaseId}` 返回该发布的全部事件，按 `seq`
升序排列，典型链路为：

```
upload → sign → quarantine → unquarantine → publish → download
```

一次发布可能经历多次隔离/下载，展开结果完整保留每次事件，不做合并。

## 导出与脱敏

`GET /api/audit/export` 复用同一套组合过滤参数：

- `format=ndjson`（默认）：JSON Lines 流式下载；
- `format=tar`：tar 归档，内含保序的 `events.ndjson` 与 `manifest.json`。

导出与所有查询响应都经过深拷贝脱敏，磁盘日志原文不变。字段名（含
HTTP 头名称，大小写不敏感）命中以下片段即替换为 `***REDACTED***`：

`password`、`passwd`、`secret`、`token`、`authorization`、`apikey`、
`api-key`。因此 `Authorization: Bearer …`、`X-Api-Key`、请求体中的
`password` 等口令类字段均不会出现在任何对外输出中。

## HTTP 接口一览

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| POST | `/api/packages/{name}/{version}/upload` | 上传 tar 包 |
| POST | `/api/packages/{name}/{version}/sign` | 标记已签名 |
| POST | `/api/packages/{name}/{version}/quarantine` | 隔离 |
| POST | `/api/packages/{name}/{version}/unquarantine` | 解除隔离 |
| POST | `/api/packages/{name}/{version}/publish` | 发布 |
| GET | `/api/packages/{name}/{version}/download` | 下载原始 tar |
| GET | `/api/packages` | 列出包元数据 |
| GET | `/api/audit/events` | 组合检索 + 游标分页 |
| GET | `/api/audit/releases/{releaseId}` | 发布事件链展开 |
| GET | `/api/audit/export` | NDJSON/TAR 保序脱敏导出 |

## 运行与测试

```bash
go run . -addr :8080 -data ./data
go test ./... -race
```
