# 本地 TLS 网关：多节点证书一致性

这是一个 Go 1.24 本地 TLS 网关实现，重点解决扩容后节点加载不同证书版本的问题：

- 每个节点保存可回滚的证书版本库，并在 TLS 握手时原子读取当前版本。
- 控制面维护节点清单，显示每个节点的证书摘要、有效期和当前生效时间。
- 节点代理启动后每 10 秒自动上报，控制面按心跳 TTL 标记失联节点。
- 只有所有节点都上报同一目标版本、心跳未过期且证书当前有效时，才标记全量生效。
- 回滚记录每个节点的旧版本、目标版本和实际版本，并逐节点下发旧证书。

核心包只使用 Go 1.24 标准库：

| 包 | 职责 | 关键标准库 |
| --- | --- | --- |
| `certver` | 证书解析、SHA-256 摘要、版本归档、热加载 | `crypto/tls`、`crypto/x509` |
| `tlsgateway` | 本地 HTTPS 监听与连接管理 | `net`、`net/http`、`crypto/tls` |
| `controlplane` | 节点清单、一致性校验、滚动发布、按节点回滚 | `net/http`、`context` |
| `nodeagent` | 单节点证书 API、上报、归档恢复 | `net`、`net/http` |

## 版本与生效规则

`version` 是完整证书链的 SHA-256 摘要，格式为 `sha256:<hex>`。摘要按链顺序对
长度前缀后的 DER 编码计算，因此只替换中间证书也会产生新版本。每个节点同时上报
`leaf_digest`，便于核对叶子证书。

`effective_at` 表示该版本在此节点完成持久化并开始参与 TLS 握手的时间；
`not_before` / `not_after` 是证书自身的有效期。控制面会同时展示这些字段。

滚动发布状态：

- `propagating`：至少一个节点尚未上报目标版本，`fully_effective=false`。
- `effective`：全部预期节点上报目标版本、心跳新鲜、证书当前有效且摘要一致，
  此时才写入 `fully_effective=true` 和 `fully_effective_at`。
- `rolling_back`：已按节点生成回滚计划并开始下发。
- `rolled_back`：每个节点都确认回到自己的 `before_version`。

## 快速运行

```bash
go run ./cmd/gateway demo
```

演示会启动 1 个控制面、3 个真实 TLS 网关节点和 3 个节点代理，然后：

1. 加载同一份 v1 证书并显示节点清单。
2. 开始 v2 发布，只更新 2/3 节点，验证仍为传播中。
3. 更新最后一个节点，验证全量生效，并通过 TLS 握手检查所有节点。
4. 按每个节点的 v1 摘要执行回滚，再次验证握手已恢复旧证书。

## 构建与测试

```bash
make all          # go build ./... && go test ./...
make test-race    # go test -race ./...
```

测试覆盖证书摘要、密钥不匹配、过期证书、持久化恢复、TLS 轮换握手、缺报/失联/
版本不一致、传播完成门槛，以及不同节点回滚到不同旧版本。

## HTTP API

节点本地管理面：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/v1/certificate` | 当前证书版本、摘要和 `effective_at` |
| `GET` | `/v1/versions` | 可供回滚的归档版本 |
| `POST` | `/v1/certificates` | 上传并激活 `cert_pem` / `key_pem` |
| `POST` | `/v1/activate` | 按 `version` 恢复归档证书 |
| `POST` | `/v1/report` | 向控制面发送心跳 |

控制面：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `POST` | `/v1/nodes` | 注册预期节点 `{id, admin_url}` |
| `POST` | `/v1/nodes/{id}/reports` | 接收节点快照 |
| `GET` | `/v1/inventory` | 全节点摘要、生效时间、一致性结果 |
| `POST` | `/v1/rollouts` | 以 `{target_version}` 开始滚动发布 |
| `GET` | `/v1/rollouts/{id}` | 查看每个节点的传播/回滚位置 |
| `POST` | `/v1/rollouts/{id}/rollback` | 按每节点 `before_version` 下发回滚 |

节点上传示例：

```bash
curl -sS http://127.0.0.1:9101/v1/certificates \
  -H 'Content-Type: application/json' \
  -d "{\"cert_pem\":$(jq -Rs . tls.crt),\"key_pem\":$(jq -Rs . tls.key)}"
```

控制面清单返回节点级数据：

```json
{
  "consistent": false,
  "version": "",
  "nodes": [
    {
      "node_id": "node-1",
      "version": "sha256:...",
      "leaf_digest": "...",
      "effective_at": "2026-11-28T04:42:42.891Z",
      "fresh": true,
      "valid_now": true,
      "in_sync": false
    }
  ],
  "issues": ["nodes report different certificate versions"]
}
```

## 实现说明

节点激活新证书时先解析 `crypto/x509`，再通过 `tls.X509KeyPair` 校验私钥，
写入 `versions/<chain-digest>.crt|key` 和 `active.json`，最后才替换
`atomic.Pointer[tls.Certificate]`。因此新的握手不会看到尚未持久化的版本。

`tlsgateway.Server` 使用 `net.Listen` 加 `tls.NewListener`；`GetCertificate`
每次握手读取当前指针，不需要重建监听器。控制面的成员集合是校验边界，未上报、
心跳超时、证书过期或摘要不一致都会使 `consistent=false`。

回滚不维护一个“集群上一版本”字段，而是在发布开始时保存
`RolloutNode.before_version`。`HTTPCommander` 根据每个节点的 `admin_url`
调用 `/v1/activate`，因此即使扩容过程中各节点旧版本不同，也能准确定位。

节点管理面和控制面未内置身份认证，示例均绑定 `127.0.0.1`。部署时应放在回环
地址、受控内网或已有鉴权代理之后，不要把管理面直接暴露到公网。
