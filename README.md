# 20261128

Repository initialized for 20261128.

## 团队文件共享应用 — 目录紧急冻结

基于 Go 1.24 标准库（`net/http`、`os`、`encoding/json`）实现的团队文件共享服务，
内置共享目录紧急冻结能力，用于异常外传时立即切断所有读取，同时不删除任何数据。

### 冻结语义

- 冻结只切换状态标记并持久化，共享目录中的文件不会被移动、修改或删除。
- 冻结后所有普通用户、访客和后台任务的读取（目录列表、文件下载）一律返回
  `423 Locked`，统一经过 `Store` 访问守卫，无法绕过。
- 每次被拒绝的访问都会写入审计日志（访问者、路径、时间、原因），冻结期间
  日志仍可持续写入，因为状态与日志保存在共享目录之外的独立 admin 目录。
- 解冻必须同时提供原因（`reason`）和管理员确认（`confirm: true`），
  且请求需携带管理员令牌；冻结状态在进程重启后依然生效。

### 目录结构

- `cmd/teamfileshare/main.go`：服务入口与优雅关闭
- `internal/fileshare/freeze.go`：冻结状态机与持久化
- `internal/fileshare/store.go`：共享目录访问守卫（含路径穿越防护）
- `internal/fileshare/audit.go`：JSON Lines 审计日志
- `internal/fileshare/background.go`：后台索引任务（同样受冻结约束）
- `internal/fileshare/server.go`、`admin.go`：HTTP 接口

### 运行与测试

```bash
go build ./...
go test ./...
ADMIN_TOKEN=secret123 go run ./cmd/teamfileshare
```

可通过环境变量 `SHARED_DIR`、`ADMIN_DIR`、`ADDR`、`ADMIN_TOKEN` 调整配置。

### 接口

- `GET /files`、`GET /files/{path...}`：目录列表与文件下载
- `POST /admin/freeze`：紧急冻结，请求体 `{"reason":"..."}`
- `POST /admin/unfreeze`：解冻，请求体 `{"reason":"...","confirm":true}`
- `GET /admin/status`：冻结状态
- `GET /admin/audit`：审计事件（含被拒绝的访问）

管理员接口需带 `Authorization: Bearer <ADMIN_TOKEN>`。
访问者通过 `X-Actor-Type`（`user`/`guest`/`background`）与 `X-Actor-Id` 标识，
缺省视为匿名访客。
