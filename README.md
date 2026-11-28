# 企业身份管理控制台：设备信任状态

在现有用户 MFA 状态之外，提供设备级信任视图。用户可登记设备、查看最后验证时间、X.509 证书状态和风险标记，并撤销自己失去控制的设备。撤销会在同一次文件写入中失效该设备的全部会话与推送凭据。

实现只使用 Go 1.24 标准库，HTTP 层使用 `net/http`，证书解析与指纹使用 `crypto/x509`、`crypto/sha256`，数据使用 `encoding/json` 持久化到仓库内文件，不依赖云服务。

## 运行

```bash
go test ./...
go run .
```

打开 <http://localhost:8080>。默认监听 `:8080`，默认数据文件为 `data/identity.json`，默认演示用户为 `usr_001`。

```bash
go run . -addr :8080 -data data/identity.json -user usr_001
```

如果数据文件不存在，服务会生成一份包含受信任、即将到期、高风险和已撤销设备的演示数据；已有文件不会被覆盖。

## 设备字段

- `registered_at`：设备登记时间。
- `last_verified_at`：最后一次成功验证时间；从未验证时为空。
- `certificate_status`：`valid`、`expiring_soon`、`expired`、`not_yet_valid`、`invalid` 或 `missing`。
- `certificate_fingerprint`：上传 PEM 证书后计算出的 SHA-256 指纹。
- `risk_flags`：持久化风险标记与实时计算标记的并集。
- `trust_status`：`trusted`、`attention`、`unverified`、`at_risk` 或 `revoked`。

实时风险规则：

- 证书在 30 天内到期标记 `certificate_expiring_soon`。
- 证书过期、尚未生效或缺失分别标记 `certificate_expired`、`certificate_not_yet_valid`、`certificate_missing`。
- 从未验证标记 `never_verified`；超过 90 天未验证标记 `verification_stale`。
- 登记时传入的自定义风险标记（例如 `os_outdated`）会保留并参与高风险判定。

## HTTP API

默认使用演示用户 `usr_001`。请求头 `X-User-ID` 可指定当前用户；生产部署应将 `-user` 设为空，并由可信认证代理注入该请求头。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/api/me` | 当前用户及 MFA 状态 |
| `GET` | `/api/devices` | 当前用户的全部设备（含已撤销设备） |
| `GET` | `/api/devices/{id}` | 当前用户的单台设备 |
| `POST` | `/api/devices` | 登记设备 |
| `POST` | `/api/devices/{id}/verify` | 记录验证并可选更新证书 |
| `POST` | `/api/devices/{id}/revoke` | 撤销本人设备 |
| `DELETE` | `/api/devices/{id}` | 撤销本人设备（可用 `reason` 查询参数） |

登记请求：

```json
{
  "name": "研发笔记本",
  "platform": "macOS 15.2",
  "certificate_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "risk_flags": ["os_outdated"]
}
```

验证请求中的 `certificate_pem` 可省略；撤销请求体可传 `{"reason":"设备丢失"}`。

撤销响应：

```json
{
  "device": {"id": "dev_...", "trust_status": "revoked"},
  "sessions_revoked": 1,
  "push_credentials_revoked": 1
}
```

设备不存在返回 `404`，访问其他用户设备返回 `403`，重复撤销保持幂等且不会改写原撤销时间或原因。

## 数据与一致性

`data/identity.json` 同时保存用户、设备、会话和推送凭据。每次变更先写入同目录临时文件、执行 `fsync`，再原子重命名；写入失败时内存状态不会提交。撤销设备时，设备、会话和推送凭据作为同一份状态一次性落盘。

该文件存储适合单实例部署。多实例场景需要在文件层之外增加共享事务存储，但这不在本次无云服务约束内。
