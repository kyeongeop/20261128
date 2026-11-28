# 本地 TLS 网关：自动续期预演

这是一个可运行的单进程 Go 1.24 服务，用标准库实现本地 TLS 网关与“先预演、后续期”的证书更新流程。

真实续期不会直接覆盖生产文件，而是必须满足以下条件：

1. 存在针对同一证书、同一输入状态的成功预演结果；
2. 预演中的临时证书链能在本机回环地址完成 TLS 握手；
3. 所有标记为必需的已登记客户端都握手成功；
4. 预演之后证书、私钥、签发者或客户端配置没有发生变化。

## 快速开始

```bash
go run ./cmd/tls-gateway init-demo --dir demo
go run ./cmd/tls-gateway status --config demo/config.json
go run ./cmd/tls-gateway preview --config demo/config.json
```

演示配置中 `api` 证书已进入续期窗口。预演会生成临时根证书、中间证书和叶证书，然后通过 `127.0.0.1` 上的临时监听器完成真实 `crypto/tls` 握手。

预演通过后执行真实续期：

```bash
go run ./cmd/tls-gateway renew --config demo/config.json
```

启动单进程网关和管理 API：

```bash
go run ./cmd/tls-gateway serve --config demo/config.json
```

```bash
curl --noproxy '*' \
  --resolve api.local:8443:127.0.0.1 \
  --cacert demo/pki/root.pem \
  https://api.local:8443/
```

## 预演流程

`preview` 默认读取“下一个待续期证书”：在所有满足 `not_after - renew_before <= now` 的证书中，按到期时间、证书 ID 排序后取第一个。也可以用 `--cert api` 指定证书。

预演包含以下步骤：

1. 读取源证书及其当前链；
2. 用 HKDF-SHA256 派生 Ed25519 密钥，生成可复现的临时根、中间和叶证书；
3. 将临时链放入内存中的 `tls.Certificate`，不写生产证书或私钥；
4. 在 `net.Listen("tcp", "127.0.0.1:0")` 上启动临时 TLS 服务端；
5. 对每个受影响的客户端画像执行 `crypto/tls` 握手与 `crypto/x509` 验证；
6. 输出客户端影响报告、临时链摘要、输入摘要和可复现的 `result_id`。

客户端影响直接来自报告中的 `affected_clients` 数组：

- `status=pass`：该客户端可用临时链完成握手；
- `status=fail`：该客户端会受影响，`reason` 给出 TLS 版本、ALPN、信任链或 SPKI 固定失败原因；
- `required=false`：该客户端是非必需客户端，失败会显示但不会阻断续期；
- `blocking=true`：该必需客户端失败，预演整体不通过。

`legacy-scanner` 在演示中故意只支持 TLS 1.1，`pinned-robot` 固定了旧证书的公钥。两者都会显示为受影响的可选客户端，但不会阻断演示中的续期。生产环境不应把真正必须兼容的客户端标记为 `optional`。

## 可重复性

同一配置和同一源证书下，重复运行 `preview` 会得到逐字节相同的 JSON 结果和相同的临时链摘要：

```bash
go run ./cmd/tls-gateway preview --config demo/config.json --json > preview-1.json
go run ./cmd/tls-gateway preview --config demo/config.json --json > preview-2.json
cmp preview-1.json preview-2.json
```

实现方式：

- 临时根、中间和叶密钥都由 `crypto/hkdf` 从输入摘要确定性派生；
- 使用 Ed25519，签名本身是确定性的；
- 序列号、SubjectKeyId、有效期和 SAN 都来自源证书或输入摘要，不依赖当前时间；
- 结果不包含运行时间戳，`result_id` 是结果内容的 SHA-256。

预演结果保存在 `<state_dir>/previews/<certificate-id>.json`，临时链和临时根分别保存在同目录的 `.chain.pem` 和 `.root.pem`。真实续期只读取 `.json` 进行闸门判断。

## 续期闸门与写入

`renew` 会重新读取当前证书并计算输入摘要。以下任一情况都会拒绝续期：

- 没有预演结果；
- 最近一次预演失败；
- 预演对应的证书 ID 不匹配；
- 证书、私钥、签发者证书/私钥、客户端列表、固定公钥或客户端根文件发生变化；
- 证书已经不在续期窗口内。

闸门通过后，服务使用配置中的 `issuer` 签发新证书；没有配置 `issuer` 时生成自签名证书。生产证书与私钥先写入同目录临时文件并 `fsync`，再原子 `rename` 覆盖。写入失败会尽量恢复旧内容，且不会在预演阶段改动生产路径。

## 配置

```json
{
  "listen": "127.0.0.1:8443",
  "admin_listen": "127.0.0.1:8080",
  "state_dir": ".tls-gateway",
  "preview_seed": "tls-gateway-demo-preview-v1",
  "handshake_timeout": "5s",
  "certificates": [
    {
      "id": "api",
      "cert_file": "pki/api/cert.pem",
      "key_file": "pki/api/key.pem",
      "renew_before": "168h",
      "validity": "2160h",
      "alpn": ["h2", "http/1.1"],
      "issuer": {
        "cert_file": "pki/intermediate.pem",
        "key_file": "pki/intermediate-key.pem",
        "chain_file": "pki/root.pem"
      }
    }
  ],
  "clients": [
    {
      "id": "web-console",
      "server_name": "api.local",
      "root_files": ["pki/root.pem"],
      "min_tls_version": "1.2",
      "max_tls_version": "1.3",
      "alpn": ["h2"],
      "trust_preview_ca": true
    }
  ]
}
```

关键字段：

- `renew_before`：提前多久进入续期窗口；
- `validity`：真实续期后的新证书有效期；
- `issuer`：真实续期使用的签发证书和私钥，`chain_file` 可附加上级证书；
- `root_files`：模拟客户端信任的根证书；
- `trust_preview_ca`：把本次临时根加入模拟客户端的信任库。关闭后只使用 `root_files`，可以观察真实信任失败；
- `pinned_spki_sha256`：客户端固定的 SPKI SHA-256，支持十六进制或 Base64；
- `optional`：默认 `false`，即客户端失败会阻断真实续期；
- `certificate_id`：可把客户端显式绑定到某张证书，否则按 SNI 与证书 SAN 匹配。

`admin_listen` 必须是回环地址，避免无认证的管理接口暴露到网络。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/healthz` | 健康检查 |
| `GET` | `/api/certificates` | 证书清单、到期时间、是否进入续期窗口 |
| `GET` | `/api/clients` | 客户端画像 |
| `GET` | `/api/renewals/next` | 下一个待续期证书 |
| `POST` | `/api/renewals/preview` | 执行预演，body 可为 `{"certificate_id":"api"}` |
| `POST` | `/api/renewals/apply` | 通过闸门执行真实续期 |
| `GET` | `/api/renewals/previews/{id}` | 读取已保存的预演结果 |

预演失败返回 `422`，续期被闸门拒绝返回 `409`。预演成功和失败都会保存结果，只有 `passed=true` 的结果可用于续期。

## 包结构

- `internal/config`：配置加载、TLS 版本解析；
- `internal/inventory`：读取证书、选择下一个待续期证书；
- `internal/pki`：证书/私钥解析、PEM 编解码、原子文件替换；
- `internal/preview`：HKDF + Ed25519 临时链、回环 TLS 握手、客户端影响报告；
- `internal/renewal`：预演闸门与真实签发；
- `internal/gateway`：单进程 TLS 网关和管理 API；
- `internal/demo`：演示 PKI 和配置生成。

## 测试

```bash
go test ./...
go vet ./...
```

测试覆盖：预演可复现、预演不修改生产文件、必需客户端失败阻断、输入变化使预演失效、无预演拒绝续期、通过预演后原子续期、API 预演/续期流程。

## 边界说明

预演中的临时根证书是本机测试信任锚，用于验证链结构、SNI、TLS 版本、ALPN 和 SPKI 固定等兼容性。它不能替代真实 CA 的签发和外部网络可达性测试；真实 ACME、CA 回调或跨网络客户端需要在生产预发环境补充验证。服务本身不调用外部进程，预演、网关和续期都在同一个 Go 进程内完成。
