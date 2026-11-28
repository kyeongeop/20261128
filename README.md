# 本地 TLS 策略兼容矩阵网关

这是一个只依赖 Go 标准库的本地 TLS 网关。它按 SNI 域名查表，并在
`crypto/tls` 握手阶段执行以下策略：

- 最低/最高 TLS 版本
- 允许的 TLS 1.0-1.2 套件白名单
- 允许的服务端证书类型（RSA / ECDSA / Ed25519）

仓库同时提供内置客户端场景，通过 `net` 本地回环真实握手，而不是只做静态
表判断。每个场景结果会被归类为：

| 结果 | 含义 | 示例 |
| --- | --- | --- |
| `allowed` | 策略与客户端能力有交集，握手和证书校验都成功 | TLS 1.3 + ECDSA |
| `policy_rejected` | 域名策略主动拒绝客户端 | 域要求 TLS 1.3，客户端只支持 TLS 1.2；套件/证书类型不在白名单 |
| `client_unsupported` | 客户端 TLS 能力低于网关基线，策略没有机会协商 | 只支持 TLS 1.0 的旧客户端 |
| `certificate_error` | 协商成功，但客户端 `crypto/x509` 校验失败 | 未知 CA、主机名不匹配、证书过期 |

## 快速开始

```bash
go test ./...

# 运行全部内置客户端场景并打印矩阵
go run ./cmd/tls-matrix

# 启动本地 TLS 网关，默认监听 127.0.0.1:8443
go run ./cmd/tls-gateway -listen 127.0.0.1:8443
```

`tls-matrix` 的典型输出包含实际协商出的版本、套件和证书类型：

```text
SCENARIO                   DOMAIN                  EXPECTED            OUTCOME
modern-to-ecdsa            ecdsa.example.test      allowed             allowed
tls12-rsa-allowed          rsa.example.test        allowed             allowed
cipher-not-allowed         rsa.example.test        policy_rejected     policy_rejected
version-below-minimum      tls13.example.test      policy_rejected     policy_rejected
legacy-client-unsupported  rsa.example.test        client_unsupported  client_unsupported
unknown-ca                 rsa.example.test        certificate_error   certificate_error
```

## 策略矩阵格式

策略文件为本地 JSON，`min_version`/`max_version` 支持 `TLS1.0` 到
`TLS1.3`，也支持 `crypto/tls` 的数值版本号。套件使用 IANA 名称；证书类型
支持 `rsa`、`ecdsa`、`ed25519`。

```json
{
  "schema": "tls-policy-matrix/v1",
  "default": {
    "min_version": "TLS1.2",
    "certificate_types": ["rsa"]
  },
  "domains": {
    "api.example.test": {
      "min_version": "TLS1.2",
      "max_version": "TLS1.2",
      "allowed_cipher_suites": [
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
      ],
      "certificate_types": ["rsa"]
    },
    "modern.example.test": {
      "min_version": "TLS1.3",
      "allowed_cipher_suites": [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256"
      ],
      "certificate_types": ["ecdsa"]
    }
  }
}
```

域名精确匹配优先；支持单层通配符 `*.example.test`；没有匹配时使用
`default`。省略 `allowed_cipher_suites` 或 `certificate_types` 表示使用
Go 安全默认套件或“所有已配置证书类型”。

本地证书清单使用相对路径：

```json
{
  "certificates": [
    {
      "domain": "api.example.test",
      "type": "rsa",
      "cert_file": "certs/api-rsa.crt",
      "key_file": "certs/api-rsa.key"
    }
  ]
}
```

同一域名可以同时配置 RSA 和 ECDSA 证书，网关会同时过滤域名策略、客户端
签名算法和 TLS 1.2 套件所要求的证书类型。

## 内置客户端场景

夹具位于 `testdata/`，包含本地 CA、RSA/ECDSA/过期证书和主机名不匹配证书。
内置场景覆盖：

| 场景 | 域名 | 预期 |
| --- | --- | --- |
| `modern-to-ecdsa` | `ecdsa.example.test` | `allowed`，TLS 1.3 + ECDSA |
| `tls12-rsa-allowed` | `rsa.example.test` | `allowed`，TLS 1.2 + AES-128-GCM |
| `tls12-ecdsa-dual` | `dual.example.test` | `allowed`，按套件选择 ECDSA 证书 |
| `tls12-rsa-dual` | `dual.example.test` | `allowed`，按套件选择 RSA 证书 |
| `tls13-ecdsa-allowed` | `tls13.example.test` | `allowed`，强制 TLS 1.3 |
| `cipher-not-allowed` | `rsa.example.test` | `policy_rejected`，客户端只提供白名单外套件 |
| `version-below-minimum` | `tls13.example.test` | `policy_rejected`，TLS 1.2 客户端低于域名下限 |
| `cert-type-rejected` | `ecdsa.example.test` | `policy_rejected`，RSA-only 客户端与 ECDSA-only 域名冲突 |
| `legacy-client-unsupported` | `rsa.example.test` | `client_unsupported`，TLS 1.0 低于网关基线 |
| `unknown-ca` | `rsa.example.test` | `certificate_error`，客户端不信任本地 CA |
| `wrong-hostname` | `wronghost.example.test` | `certificate_error`，证书 SAN 与 SNI 不符 |
| `expired-certificate` | `expired.example.test` | `certificate_error`，证书已过期 |

场景执行顺序为：先由 `crypto/tls` 完成真实握手，再由
`tls.ConnectionState` 核对实际版本/套件/证书类型。`certificate_error` 来自
客户端 `crypto/x509` 校验错误，与服务端策略拒绝分开记录。

## Go 1.24 实现边界

- `policy.go` / `compatibility.go`：版本、套件、证书类型解析与预检矩阵。
- `gateway.go`：`tls.Config.GetConfigForClient` 在 SNI 确定后返回该域名的
  精确 `MinVersion`、`MaxVersion`、套件和证书；`net.Listener` 只绑定本机。
- `certstore.go`：`crypto/x509` 解析叶证书并以公钥族索引 RSA/ECDSA/Ed25519。
- `scenario_run.go`：本地 TCP 回环握手，收集两端错误并分类。

`crypto/tls` 的 `Config.CipherSuites` 只控制 TLS 1.0-1.2；TLS 1.3 套件由
Go 内部固定，无法通过公开 API 配置。因此本网关对只允许部分 TLS 1.3 套件的
策略会在 `NewGateway` 阶段明确报错；要么允许三个标准 TLS 1.3 套件，要么把
`max_version` 限制为 `TLS1.2`。这避免矩阵声称限制生效但实际协商忽略。

## 在代码中使用

```go
fixtures, err := gateway.LoadLocalFixtures("testdata")
if err != nil {
    log.Fatal(err)
}
tlsGateway, err := gateway.NewGateway(
    fixtures.Matrix,
    fixtures.Certificates,
    gateway.GatewayOptions{},
)
if err != nil {
    log.Fatal(err)
}

scenarios, _ := gateway.BuiltinScenarios(fixtures.CAPEM)
results, err := gateway.RunScenarios(context.Background(), tlsGateway, scenarios)
```

如需更新本地证书，可重新运行标准库生成器：

```bash
go run ./tools/genfixtures
```

生成器只写入 `testdata/certs/`，运行时不访问网络、不使用第三方依赖。
