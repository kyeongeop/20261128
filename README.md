# 本地 TLS 网关：客户端证书即时吊销

基于 Go 1.24（`crypto/tls`、`crypto/x509`、`net`）实现的 mTLS 网关。服务下线后，
可按**证书序列号 + 主体 + 用途**即时吊销客户端证书：吊销立即对所有新连接生效，
网关拒绝新握手，并通知后端清理该证书持有的会话。全部状态保存在进程内存中，
不依赖任何外部数据库。

## 模块结构

- `gateway/store.go`：并发安全的内存吊销表，按序列号索引；重复吊销幂等，
  对未知序列号执行 `Unrevoke` 返回 `ErrUnknownSerial` 且不改动任何其他证书状态。
- `gateway/purpose.go`：吊销用途，映射到证书 EKU（`clientAuth`、`serverAuth`、
  `codeSigning`、`emailProtection`，以及匹配一切的 `any`）。
- `gateway/gateway.go`：TLS 网关。通过 `tls.Config.VerifyConnection` 在每次完整
  握手时校验吊销列表；禁用会话票据/恢复，防止 resumed handshake 绕过吊销；
  `Serve` 显式驱动服务端握手，在 TLS 1.3 下以服务端结论为准立即关闭被拒连接。
- `gateway/notifier.go`：`net.TCP` 通知器，逐行 JSON 推送 `revoke`/`unrevoke`
  事件；`MultiNotifier` 向多个后端扇出，单个后端故障不影响其他后端。
- `gateway/backend.go`：参考后端，接收通知并按序列号清空 `SessionRegistry`
  中的全部会话；重复清理天然幂等。

## 用法示例

```go
gw := gateway.NewGateway(serverTLSConfig, gateway.TCPNotifier{Address: backendAddr})
listener, _ := gw.Listen("tcp", ":8443")
go gw.Serve(listener, handleAppConnection)

// 按序列号、主体、用途即时吊销；重复调用同一序列号幂等，只通知一次。
_, err := gw.Revoke(cert.SerialNumber.Text(16), cert.Subject,
    []gateway.Purpose{gateway.PurposeClientAuth}, "service decommissioned")

// 或直接传入解析后的证书，自动推导序列号、主体和用途。
gw.RevokeCertificate(cert, nil, "incident response")

// 解除吊销；未知序列号返回 ErrUnknownSerial，且不影响其他证书。
gw.Unrevoke(serial)
```

## 语义保证

- **即时性**：吊销写入内存表后，下一条新连接的完整握手即被
  `VerifyConnection` 拒绝（错误包装 `ErrCertificateRevoked`）。
- **幂等**：同一序列号重复吊销返回既有记录、保留原始时间戳、不重复通知后端。
- **隔离性**：吊销表按精确序列号存取，未知序列号的任何操作都不会删除或修改
  其他证书的状态。
- **后端清理**：首次吊销后通过 TCP 推送事件，后端按序列号删除全部会话；
  通知失败不会回滚吊销，网关仍继续拒绝新握手，错误返回给调用方以便重试。
- **无恢复绕过**：禁用 TLS 会话票据并在服务端显式 `Handshake()`，确保每条
  连接都经过吊销校验，应用数据不可能从被吊销连接流入。

## 测试

```bash
go test ./...
go test -race -count=1 ./...
```

测试在进程内生成测试 CA 与客户端证书，使用真实的 loopback TLS/TCP 连接，
覆盖幂等吊销、未知序列号隔离、主体/用途匹配、握手拒绝、TLS 1.3 数据面阻断、
后端会话清理、通知扇出与并发竞态。
