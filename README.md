# 20261128

团队文件共享应用 —— 文件访问时间线（File Access Timeline）。

管理员追查文件外泄时不再只能看到最后一次修改：文件详情页提供合并后的访问时间线，
覆盖创建、授权、预览、下载、撤销、移动六类事件，支持按用户、动作和时间段筛选；
重复上报通过稳定去重键合并，删除事件留下逻辑墓碑（tombstone）防止“复活”，
每条事件可直接跳到对应版本。

## 技术栈

- Go 1.24，仅用标准库 `net/http`、`os`、`encoding/json`（另用 `crypto/sha256` 生成去重键）
- 无外部数据库：全部数据保存在单个 JSON 文件，临时文件 + 原子 rename 落盘
- 测试统一 `go test`

## 目录结构

- `internal/timeline` —— 领域类型、稳定去重键、JSON 文件存储与筛选
- `internal/httpapi` —— `net/http` 路由与 JSON API
- `web` —— 通过 `go:embed` 打包的详情页与静态脚本
- `cmd/fileshare` —— 服务入口

## 运行

```bash
go run ./cmd/fileshare -addr :8080 -data data/timeline.json
```

浏览器打开 `http://localhost:8080/`，登记文件后进入「文件访问时间线」详情页。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/files` | 登记文件，同时写入 created 事件与 v1 版本 |
| GET | `/api/files` | 文件列表 |
| GET | `/api/files/{id}` | 文件元数据 |
| POST | `/api/files/{id}/versions` | 登记新版本 |
| GET | `/api/files/{id}/versions` | 版本列表 |
| POST | `/api/files/{id}/events` | 上报事件；重复上报返回 `200` 且 `duplicate=true` |
| GET | `/api/files/{id}/timeline` | 时间线，支持 `actor_id`、`action`、`from`、`to`（RFC3339）筛选 |
| DELETE | `/api/files/{id}/events/{key}` | 删除事件并写入墓碑 |
| GET | `/files/{id}` | 文件详情页（访问时间线） |

## 去重与删除语义

- 请求带 `client_id` 时去重键为 `cid:<client_id>`，由上报方控制幂等。
- 未带时按键值字段（文件、动作、用户、发生时间、版本、目标用户、路径、备注）
  做 SHA-256，得到 `h:<hash>`；相同逻辑事件重复上报只保留一条。
- 删除只移除事件本体，去重键进入 `tombstones`；之后相同键的上报返回
  `409 ErrEventTombstoned`，墓碑随 JSON 持久化，重启后依然生效。
- 时间线按发生时间倒序，同时间用入库序列号打破并列。

## 测试

```bash
go test ./...
go test -race ./...
```
