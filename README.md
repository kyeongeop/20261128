# 20261128

内部软件包仓库（Go 1.24，仅标准库 `net/http`/`archive/tar`/`crypto/sha256`），
数据全部落在仓库本地文件，不依赖任何云服务。

核心能力：

- 审计日志按包、版本、用户、动作、客户端、请求标识组合检索（游标分页）；
- 按 `releaseId` 展开一次发布关联的上传、签名、隔离、解除隔离、发布、下载事件；
- 导出保持日志原始顺序，口令类字段（password/token/Authorization/API Key 等）
  统一替换为 `***REDACTED***`；
- 上传 tar 包经 `archive/tar` 校验并以 `crypto/sha256` 记录内容哈希。

快速开始：

```bash
go run . -addr :8080 -data ./data

curl -X POST localhost:8080/api/packages/widget/1.0.0/upload \
  -H 'X-User: alice' -H 'X-Request-Id: req-42' --data-binary @widget.tar
curl 'localhost:8080/api/audit/events?package=widget&user=alice&action=upload'
curl 'localhost:8080/api/audit/export?package=widget&format=tar' -o audit.tar
```

接口与设计细节见 [docs/API.md](docs/API.md)，测试：`go test ./... -race`。
