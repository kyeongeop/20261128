# 企业身份管理控制台 — 租户管理员边界

多租户身份控制台后端。所有租户共用一套控制台，但租户管理员的查询、计数与
导出都被强制限制在本租户内；超级管理员保留跨租户能力。

## 技术约束

- Go 1.24（`go.mod` 声明 `go 1.24`），无第三方依赖，可离线构建。
- 代码与测试仅使用标准库，直接 import 限定在 `net/http`、`crypto/*`
  （`hmac`/`rand`/`sha256`/`subtle`）、`encoding/json`（含 `base64`）以及
  支撑性标准库（`context`、`sync`、`time` 等）。

## 目录结构

- `cmd/eimd/main.go`：HTTP 服务入口。
- `internal/console/model.go`：租户、管理员、应用、用户与响应模型。
- `internal/console/store.go`：内存存储，所有租户数据读取都经过作用域解析。
- `internal/console/password.go`：PBKDF2-HMAC-SHA256 口令哈希与常量时间校验。
- `internal/console/token.go`：HMAC-SHA256 签名令牌（过期、防篡改）。
- `internal/console/server.go`：路由与逐请求鉴权 / 上下文重校验中间件。
- `internal/console/handlers.go`：登录、切换租户、会话、列表、计数、导出。
- `internal/console/seed.go`：演示数据（两个活跃租户 + 一个停用租户）。
- `internal/console/*_test.go`：边界、计数过滤、导出隔离与重校验测试。

## 租户边界如何落地

- `Store.ResolveScope` 是唯一的作用域入口：租户管理员固定绑定本租户，请求
  其他租户返回 `ErrScopeDenied`；超级管理员默认全局，可显式指定任意活跃租户。
- 应用列表中的 `user_count`、`/api/overview` 聚合计数都在同一租户过滤下计算，
  不会把其他租户的用户计入。
- `/api/export` 只输出解析后作用域内的应用与用户，并带附件下载响应头。
- 鉴权中间件在每个请求上基于实时存储重校验：令牌签名、账号是否仍启用、
  角色是否一致、令牌租户与管理员绑定是否一致、租户是否仍活跃。租户被停用或
  管理员被禁用后，旧令牌立即失效（fail-closed），不依赖任何页面旧数据。
- 切换租户由服务端重新校验并签发新令牌；租户管理员只能重新确认本租户，跨租户
  请求返回 403。

## HTTP 接口

- `POST /api/auth/login`：账号密码登录，返回签名令牌与会话。
- `POST /api/auth/switch-tenant`：服务端重校验租户上下文并换发新令牌。
- `GET  /api/session`：返回服务端从令牌加实时存储推导的当前上下文。
- `GET  /api/overview`：作用域内应用数 / 用户数。
- `GET  /api/applications`：作用域内应用及各应用用户数。
- `GET  /api/users`：作用域内用户。
- `GET  /api/export`：作用域内数据的 JSON 导出（附件下载）。
- 超级管理员可用 `?tenant_id=<id>` 显式指定作用域；租户管理员携带该参数访问
  其他租户时返回 403。

## 构建与测试

```sh
go build ./...
go test ./...
```

干净目录离线验证：

```sh
GOPROXY=off CGO_ENABLED=0 go build ./...
GOPROXY=off go test ./...
```

## 演示账号（口令均为 `Passw0rd!`）

- `root`：超级管理员，全局跨租户。
- `acme.admin`：`tenant-a` 租户管理员。
- `globex.admin`：`tenant-b` 租户管理员。
- `inactive.admin`：已停用，登录与旧令牌均被拒绝。
