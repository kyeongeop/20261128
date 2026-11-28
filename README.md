# 20261128

Repository initialized for 20261128.

## 企业身份管理控制台：单点登出（SLO）传播

主门户登出后，向所有持有该会话的已授权应用传播 back-channel 登出事件，
跟踪每个应用的确认状态与重试结果；离线应用恢复后可通过推送重试或主动拉取
补投滞留事件；重复通知通过 `jti` 去重与 `sid` 会话隔离保证幂等，不会把用户
重新登录后的新会话意外登出。

仅依赖 Go 1.24 标准库（`net/http`、`crypto/hmac`、`crypto/sha256`、
`crypto/rand`、`encoding/json`），无外部数据库，状态保存在带锁的内存存储中。

### 目录结构

- `slo/types.go`：应用、登出事件、投递记录与尝试结果等核心类型
- `slo/store.go`：`Store` 接口与线程安全的 `MemoryStore` 实现
- `slo/token.go`：SLO-JWT 的 HMAC-SHA256 签发与验签（常量时间比较）
- `slo/manager.go`：登出事件创建、推送、失败重试、尝试/确认状态记录
- `slo/manager_pull.go`：滞留事件拉取、应用确认、状态查询、后台重试循环
- `slo/app.go` / `slo/app_handler.go`：应用侧会话存储与 back-channel 回调
  （验签、`jti` 去重、仅结束匹配 `sid` 的活跃会话）
- `slo/http.go`：控制台 HTTP 路由
- `cmd/console/main.go`：可运行的演示服务

### 控制台 HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/slo/logout` | 入参 `{"session_id":"..."}`，创建登出事件并向该会话的全部授权应用推送 |
| GET | `/slo/events/{eventID}` | 查询事件下每个应用的投递状态、全部尝试记录与确认时间 |
| GET | `/slo/apps/{appID}/events` | 应用恢复后拉取本应用仍为 pending 的滞留事件及登出令牌 |
| POST | `/slo/apps/{appID}/events/{eventID}/ack` | 应用确认处理完成，重复确认保持幂等 |

### 幂等与隔离语义

- 登出令牌携带 `iss`、`aud`、`sub`、`sid`、`jti`、`iat`，应用校验签名、
  受众、签发时间后才处理；非法令牌返回 401 且不改动任何会话。
- 应用以 `jti` 记录已处理事件：重复通知返回 `duplicate: true`，不重复执行登出。
- 登出只作用于令牌中 `sid` 对应的会话；用户重新登录产生的新 `sid` 不受滞留、
  重放的旧事件影响。
- 即使本地不存在对应会话，事件也会被标记为已处理，防止旧令牌重放伤害后续会话。
- 控制台侧对已 ack 的投递不再重试；ack 接口重复调用不追加尝试记录。

### 离线恢复

- 推送失败（连接错误或非 2xx）会记录带时间、通道、HTTP 状态与错误原因的尝试，
  投递保持 `pending`；后台重试循环（`RunRetryLoop`）按间隔继续推送，
  达到 `MaxAttempts` 后停止推送但保留滞留记录。
- 应用恢复后也可调用拉取接口获取滞留令牌，本地验签处理后通过 ack 接口确认，
  该路径的尝试以 `pull` 通道记录。

### 测试

```sh
go test ./...          # 全部单元与集成测试
go test -race ./...    # 含竞态检测
go test -cover ./...   # 覆盖率
```

测试覆盖：令牌签发/验签与篡改拒绝、应用回调幂等与新会话隔离、推送确认与
状态记录、离线失败重试与恢复确认、重试上限、拉取补投与 ack 幂等、
真实 HTTP 端口的端到端链路及后台重试循环。
