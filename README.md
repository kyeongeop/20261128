# 20261128

Repository initialized for 20261128.

## tlsrelay — TLS 网关证书热加载

单进程 TLS 回显网关（Go 1.24，仅标准库 `crypto/tls` / `crypto/x509` / `net`），
支持证书热加载与失败回滚：

- **文件监听**：轮询证书/私钥文件内容哈希，变化时触发重载（`watch.go`）。
- **配对校验**：解析 PEM、校验私钥与证书公钥匹配、拒绝过期/未生效证书（`reload.go`）。
- **原子切换**：`atomic.Pointer[tls.Certificate]` 整体替换，`GetCertificate` 无锁读取。
- **失败回滚**：新证书未通过校验则不触碰当前状态，旧证书继续服务；同一坏文件不重复重试。

### 运行

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout key.pem -out cert.pem -days 30 -nodes -subj /CN=localhost
go run . -addr :8443 -cert cert.pem -key key.pem -poll 500ms
```

更新证书时直接覆盖 `cert.pem` / `key.pem` 即可：旧连接正常完成，
新连接使用新证书；写入错误文件只会记录日志，不影响现有状态。

### 测试

```sh
go test -race ./...
```

`pressure_test.go` 在持续握手压力下轮换证书，验证旧连接可完成、
新连接拿到新证书、无效文件不破坏服务。
