# Account Recovery Code Rotation

企业身份管理控制台中的“账户恢复码轮换”服务。单个 Go 进程，Go 1.24，仅使用标准库
（`net/http`、`crypto/*`、`encoding/json`、`html/template`、`embed`）。

## 安全模型

- 恢复码由 `crypto/rand` 生成（4 组 ×4 字符，去除易混淆字符），每批 10 个。
- 落盘的每个码只有 HMAC-SHA256 哈希（主密钥派生的独立子密钥 + 常量时间比较）。
- 整批明文用 AES-256-GCM 加密后保存，仅供**账户本人**通过下载接口解密获取。
- 数据文件与主密钥文件均为 `0600`；主密钥可用 `RC_MASTER_KEY` 环境变量注入。
- 管理员接口只返回元数据并可触发轮换，`RotateAsAdmin` 在服务层即丢弃明文，
  响应 schema 不含 `codes` 字段；下载接口没有“目标用户”参数，管理员无法读取他人码。
- 用户口令使用 PBKDF2-HMAC-SHA256（600k 次迭代）加盐存储，会话令牌为 256 位随机值。

## 业务规则

- **下载**：明文恢复码仅以 `text/plain` 附件下发，HTML 页面永不渲染明文；
  下载页展示生成时间（UTC）与剩余可用数量。
- **首次使用即失效**：兑换在写锁内匹配哈希，命中后原子置为 `used`，
  重复提交（含大小写/空格/连字符变体）一律拒绝。
- **轮换即作废**：重新生成时旧批次整体 `revoked`，其中未用码全部标记 `revoked`，
  历史批次保留用于审计。
- 所有变更先在深拷贝上执行，成功后整体替换内存状态并原子写盘（临时文件 + rename），
  失败回滚，进程重启后状态完整保留。

## 页面与接口

浏览器页面：

- `GET /login`、`POST /login`、`POST /logout`
- `GET /redeem`、`POST /redeem`：公开的恢复码兑换页
- `GET /console`：本人批次列表（生成时间、剩余数量、轮换入口）
- `GET /recovery/download`：下载页（生成时间 + 剩余数量）
- `GET /recovery/download/file`：明文文件下载（仅本人）
- `POST /recovery/rotate`：本人轮换，响应直接为新码文件
- `GET /admin`、`POST /admin/users/{username}/rotate`：管理员目录与轮换

JSON API（同套业务规则，前缀 `/api/v1`）：

- `POST /auth/login`、`POST /auth/logout`
- `POST /recovery/redeem`（无需登录，恢复码本身即凭证）
- `GET /recovery/metadata`、`POST /recovery/rotate`、`GET /recovery/download`
- `GET /admin/users`、`POST /admin/users/{username}/rotate`

## 运行

```bash
go run .                       # 默认监听 :8080，数据写入 ./data/
RC_ADDR=:9090 go run .         # 自定义端口
RC_ADMIN_PASSWORD=... RC_USER_PASSWORD=... go run .
RC_MASTER_KEY=<64 位十六进制>  # 可选：外置主密钥
RC_COOKIE_SECURE=1             # 反代 HTTPS 下开启 Secure Cookie
```

首次启动自动创建种子账号 `admin` / `alice`（默认口令 `admin-change-me`、
`alice-change-me`，生产环境必须用环境变量覆盖）。

## 测试

```bash
go test ./...      # 含哈希/加密原语、一次性兑换、轮换作废、权限与端到端 HTTP 用例
go test -race ./...
```

## 代码结构

- `main.go`：配置、种子账号、HTTP server 生命周期
- `internal/security`：随机码、PBKDF2、HMAC、AES-GCM、主密钥管理
- `internal/store`：数据模型、读写锁、深拷贝事务与原子 JSON 持久化
- `internal/service`：轮换、兑换、元数据、本人下载、管理员轮换
- `internal/web`：路由、会话、中间件、处理器与内嵌 HTML 模板
