# 20261128

Repository initialized for 20261128.

## SNI 证书路由网关

本地 TLS 网关：一个监听地址托管多个域名，按客户端 SNI 选择证书。
技术栈：Go 1.24、`crypto/tls`、`crypto/x509`、`net`，无外部依赖。

### 选择优先级

1. **显式域名**：`api.example.com` 精确匹配（大小写不敏感，容忍末尾点）。
2. **通配域名**：`*.apps.example.com` 匹配单个子域名标签；多条通配命中时最长后缀优先。
3. **默认证书**：以上都未命中时使用。

未知 SNI 的行为由配置项 `unknown_sni` 决定：

- `"reject"`：直接拒绝 TLS 握手（`GetCertificate` 返回错误）。
- `"default"`：回退到默认证书（缺省值）。

每次选择都会写入 debug 日志（`-debug` 开启），包含 `server_name`、
`reason`（`exact` / `wildcard` / `default` / `unknown-reject`）、命中的
规则和证书 CN。

### 配置与热更新

配置见 `config/routes.json`，证书文件路径相对于配置文件所在目录解析。
发送 `SIGHUP` 触发重载：路由表整体原子替换，**新连接的握手使用新表，
已建立的连接保留其握手时刻的选择结果**；重载失败时保留旧配置。

### 运行

```sh
go run ./scripts/gencerts.go -out certs   # 生成开发用自签证书
go run ./cmd/gateway -listen 127.0.0.1:8443 -config config/routes.json -debug
```

验证：

```sh
openssl s_client -connect 127.0.0.1:8443 -servername api.example.com
openssl s_client -connect 127.0.0.1:8443 -servername web.apps.example.com
openssl s_client -connect 127.0.0.1:8443 -servername unknown.example.net  # reject 模式下握手失败
```

### 测试

```sh
go test ./...
```

### 结构

- `internal/router/`：路由核心（优先级选择、原子快照、配置加载、debug 日志）。
- `cmd/gateway/`：网关入口（监听、SIGHUP 热更新、TLS 终止）。
- `config/routes.json`：示例路由配置。
- `scripts/gencerts.go`：开发证书生成工具。
