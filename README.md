# 本地 TLS 网关：一次性邀请注册

这个项目实现一套仅使用 Go 1.24 标准库的客户端证书自助注册流程。管理员
创建一次性邀请，客户端完成密钥持有挑战后获得由本地 CA 签发的证书。证书
只能访问邀请中指定的服务。

## 安全语义

- 邀请令牌为 256 位随机值，内存中只保存 SHA-256 哈希，明文只在创建响应中
  返回一次。
- 邀请绑定 `service`、`purpose`、截止时间和证书 TTL。证书有效期不会超过
  邀请截止时间。
- 挑战包含随机 nonce，客户端必须用 CSR 中的私钥签名。服务端先校验 CSR
  签名，再校验挑战签名。
- 邀请在成功签发时原子地标记为已使用。并发请求最多只有一个成功；失败、
  签名错误或过期请求都不会消耗邀请。
- 客户端证书包含且仅包含一个 URI SAN：
  `spiffe://local-gateway/service/<service>`。`purpose` 写入证书 OU，
  EKU 固定为 `clientAuth`。
- 网关使用 TLS 1.3 和 `tls.VerifyClientCertIfGiven`：注册阶段不要求客户端
  证书，访问服务时必须提供通过本地 CA 验证的证书，并额外精确匹配 URL 中的
  服务名。
- 邀请和挑战只存在内存中，不依赖外部数据库。进程重启会使未使用的邀请和
  挑战失效，已经签发的证书仍由持久化的本地 CA 验证。

## 代码结构

- `internal/pki`：本地 CA、服务器证书、客户端证书和服务 URI 校验。
- `internal/registration`：邀请状态机、挑战签名和一次性签发。
- `internal/gateway`：HTTP 注册接口及按服务鉴权的 mTLS 网关。
- `internal/enrollclient`：客户端注册流程。
- `cmd/gateway`：启动本地 TLS 网关并持久化 CA。
- `cmd/register`：执行邀请注册并写出 `client.crt`、`client.key`、`ca.crt`。

## 注册协议

1. 管理员创建邀请：

   `POST /v1/admin/invitations`

   ```json
   {
     "service": "payments",
     "purpose": "deployment",
     "valid_for_seconds": 3600,
     "certificate_ttl_seconds": 1800
   }
   ```

   请求头必须包含 `Authorization: Bearer <admin-token>`。响应中的 `token`
   只返回这一次。

2. 客户端获取挑战：

   `POST /v1/registrations/challenge`

   ```json
   {"token": "<invitation-token>"}
   ```

3. 客户端生成本地私钥和 CSR，并对 `ChallengeMessage` 签名。签名必须使用
   CSR 中的同一私钥。

4. 提交注册：

   `POST /v1/registrations`

   ```json
   {
     "token": "<invitation-token>",
     "challenge_id": "<challenge-id>",
     "csr": "<base64 DER>",
     "signature": "<base64 signature>"
   }
   ```

   成功返回 PEM 证书和 CA 证书。邀请已使用返回 `409`，邀请过期返回 `410`。

## 本地运行

启动网关。首次运行会在状态目录创建本地 CA；`ca.key` 权限为 `0600`。

```bash
export GATEWAY_ADMIN_TOKEN='replace-with-a-long-random-secret'
go run ./cmd/gateway
```

默认监听 `https://127.0.0.1:8443`，CA 位于 `.gateway-state/ca.crt`。

创建邀请：

```bash
curl --cacert .gateway-state/ca.crt \
  -H "Authorization: Bearer $GATEWAY_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"service":"payments","purpose":"deployment","valid_for_seconds":3600}' \
  https://localhost:8443/v1/admin/invitations
```

用返回的一次性令牌注册：

```bash
export GATEWAY_INVITE_TOKEN='<token from response>'
go run ./cmd/register -gateway https://localhost:8443 -ca .gateway-state/ca.crt
```

访问指定服务。证书用于其他服务路径时返回 `403`：

```bash
curl --cacert .client-certs/ca.crt \
  --cert .client-certs/client.crt \
  --key .client-certs/client.key \
  https://localhost:8443/v1/services/payments
```

## 测试

测试全部使用 `go test`，不启动外部数据库：

```bash
go test ./...
go test -race ./...
go vet ./...
```

网关测试覆盖管理员鉴权、挑战注册、mTLS 调用、跨服务访问拒绝和邀请重放
拒绝；注册包测试覆盖过期、错误签名不消耗邀请以及并发只成功一次。
