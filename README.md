# 20261128

Repository initialized for 20261128.

## 临时组成员资格（企业身份管理控制台）

项目临时成员经常忘记退出而留下长期权限。本服务为组内临时成员资格提供完整的
时间边界、续期审批与到期治理，单个 Go 进程，仅使用 Go 1.24 标准库
（`net/http`、`crypto`、`encoding/json` 等），内存存储，无外部依赖。

### 能力

1. **时间边界**：加入成员时必须显式给出开始时间与到期时间；未到开始时间为
   `scheduled`，到达后自动转为 `active`，到期自动转为 `expired` 并移除成员。
2. **续期审批**：成员或管理员提交续期申请（期望的新到期时间），管理员批准后才延长；
   单次延长受最长上限约束，可驳回并填写理由。审批通过签发 HMAC-SHA256 续期凭证。
3. **到期提醒**：进入到期提醒窗口（默认提前 24 小时）的资格自动发送一次性提醒；
   续期产生新到期时间后会重新具备提醒资格。
4. **自动移除与应用通知**：到期（或管理员提前撤销）时，成员被移除，组的全部依赖应用
   都会收到 `membership.expired` / `membership.revoked` Webhook 事件，事件同时落地审计。
5. **历史资格不可覆盖**：每次续期把当前资格区间归档为不可变历史再开启新区间；
   已失效（expired/revoked）的资格不能再续，审批期间到期的申请也无法复活资格，
   手动延长永远无法覆盖已经失效的历史资格，只能重新加入生成全新资格。

### 运行与测试

```sh
go test ./...        # 全部测试（内存存储，无外部数据库）
go run ./cmd/console # 启动控制台，默认监听 :8080（ADDR 环境变量可覆盖）
```

后台每分钟执行一轮维护（到期移除 + 到期提醒），也可通过
`POST /maintenance/run` 手动触发。

### API 一览

- `POST /groups` / `GET /groups` / `GET /groups/{id}` 组管理
- `POST /groups/{id}/memberships` 加入临时成员（含开始/到期时间、通知方式）
- `GET /groups/{id}/memberships` 查看组内资格（含历史区间）
- `GET /memberships/{id}` 查询单条资格（读取时自动推进到期状态）
- `POST /memberships/{id}/revoke` 管理员提前移除
- `POST /memberships/{id}/renewals` / `GET /memberships/{id}/renewals` 续期申请
- `POST /renewals/{id}/approve|reject` / `GET /renewals/{id}` 续期审批
- `POST /applications` 注册依赖组的下游应用
- `GET /users/{userID}/memberships` 用户当前有效资格
- `POST /maintenance/run` 手动执行到期移除与提醒
