# 20261128

Repository initialized for 20261128.

## MFA 重置工作流（企业身份管理控制台）

员工丢失认证器后，不再由管理员直接清空 MFA 字段，而是走带审批的重置流程：

1. **申请**：员工提交丢失原因、通知方式（email/sms/webhook）与允许的结束条件
   （`window_expiry` 到期自动结束、`reregister` 重新注册即结束、`admin_revoke` 管理员可撤销）。
2. **审批**：管理员批准后签发临时恢复窗口（带 HMAC-SHA256 恢复令牌，窗口时长受上限约束）；
   也可驳回并填写理由。每个状态变更都按申请时声明的通知方式外发通知。
3. **恢复窗口**：窗口生效期间，用户可登录普通应用，但访问高敏感应用会被拒绝
   （`POST /access-check` 返回 403）。
4. **结束与重新注册**：窗口到期（或按声明条件被撤销/提前注册）后，用户必须重新注册 MFA，
   流程进入 `completed` 后才恢复高敏感应用访问。

### 运行与测试

```sh
go test ./...        # 全部测试（内存存储，无外部数据库）
go run ./cmd/console # 启动控制台，默认监听 :8080（ADDR 环境变量可覆盖）
```

### API 一览

- `POST /mfa-reset-requests` 提交申请
- `GET /mfa-reset-requests` / `GET /mfa-reset-requests/{id}` 查询
- `POST /mfa-reset-requests/{id}/approve|reject|revoke|reregister` 审批与流转
- `POST /access-check` 高敏感应用访问判定

代码仅使用 Go 1.24 标准库（`net/http`、`crypto`、`encoding/json` 等）。
