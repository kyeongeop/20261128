# 20261128

Repository initialized for 20261128.

## teamshare

团队文件共享应用（Go 1.24，仅标准库 `net/http` / `os` / `encoding/json`）。

```sh
TEAMSHARE_DATA=data TEAMSHARE_ADDR=:8080 go run .
```

### 接口

- `POST /api/files`：multipart 上传（字段名 `file`）。
- `POST /api/shares`：`{"fileId":"...","ttl":"1h|1d|7d"}` 创建分享；
  `ttl` 省略或为空表示永久链接。创建者身份取 `X-User` 请求头。
- `POST /api/shares/{id}/revoke`：创建者撤销分享（需同一 `X-User`）。
- `GET /s/{id}`、`GET /s/{id}/download`、`GET /s/{id}/thumb`：
  公开预览 / 下载 / 缩略图。链接过期或被撤销后，三个接口统一返回
  `410 Gone` 与同一个失效页。

### 持久化与重启恢复

所有文件与分享记录落盘到 `TEAMSHARE_DATA`（`state.json` + `files/` +
`thumbs/`），每次变更原子写入。过期判断完全基于记录中的 `expiresAt`
时间戳与当前时间，不依赖任何内存计时器，进程重启后状态完整恢复。

### 测试

```sh
go test ./...
```

`server_test.go` 包含重启恢复测试：用同一数据目录重新打开 `Store`
（模拟重启），验证过期与撤销状态由落盘时间戳驱动。
