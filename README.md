# 20261128

团队文件共享应用的**一次性预览令牌**服务。替代可长期重复使用的预览链接：
每个令牌都绑定具体文件、版本、用户、用途与过期时间，成功兑换一次或过期后
立即失效，转发链接无法再次打开。

仅使用 Go 1.24 标准库（`net/http`、`os`、`encoding/json` 等），无第三方依赖。

## 令牌结构

令牌为 `base64url(JSON).base64url(HMAC-SHA256)` 两段式字符串，JSON 载荷包含：

| 字段 | 含义 |
| --- | --- |
| `jti` | 令牌唯一 ID（128 位随机数），一次性消费的跟踪键 |
| `file_name` | 绑定的文件名 |
| `version` | 绑定的文件版本（正整数） |
| `user` | 被授权预览的用户 |
| `purpose` | 用途：`preview` 或 `thumbnail`，不能跨端点使用 |
| `iat` / `exp` | 签发时间与过期时间（Unix 秒） |

HMAC 密钥首次启动时随机生成并保存在 `data/secret.key`（权限 0600）。

## 一次性语义与批量缩略图

- 所有已签发令牌登记在 `data/tokens.json`，兑换记录通过互斥锁 + 临时文件
  `os.Rename` 原子落盘；进程重启后已消费状态仍然有效。
- 同一令牌的并发请求只有一个成功（`-race` 测试覆盖），其余返回 401。
- 同一页面的每张缩略图签发**各自独立 `jti` 的令牌**，因此浏览器并行发起的
  批量缩略图请求互不影响，全部各成功一次；只有真正重复提交同一令牌才判定为重放。
- 过期令牌在首次出示时即标记为已消费，杜绝“等到过期前后重试”的绕过。

## 接口

- `POST /tokens`：签发单个令牌，JSON 体含 `file_name`、`version`、`user`、
  `purpose`，可选 `ttl`（默认 5m，范围 1s–24h）。
- `GET /page?file=&version=&user=&thumbnails=N`：一次签发 1 个预览令牌和
  N 个缩略图令牌（N 默认 8，上限 64），用于整页加载。
- `GET /preview?token=`：兑换 `preview` 令牌，返回文件内容（`http.ServeContent`）。
- `GET /thumbnail?token=&index=`：兑换 `thumbnail` 令牌，返回缩略图占位响应。
- `GET /healthz`：健康检查。

错误约定：缺少/伪造/重放/过期令牌返回 401；用途不匹配返回 403；
请求参数错误返回 400。文件路径经过清洗，`..` 与绝对路径无法逃逸共享目录。

## 运行与测试

```bash
go build ./...
go test ./... -count=1 -race

PREVIEW_ADDR=:8080 \
PREVIEW_DATA_DIR=./data \
PREVIEW_FILES_DIR=./data/files \
go run .
```

```bash
curl -s -X POST localhost:8080/tokens \
  -d '{"file_name":"q3.pdf","version":9,"user":"alice","purpose":"preview","ttl":"2m"}'
curl -s "localhost:8080/preview?token=<返回的 token>"
```

## 代码布局

- `token.go`：声明结构、HMAC 签名/验签、过期与用途校验。
- `store.go`：基于 `os` + `encoding/json` 的原子持久化一次性令牌存储。
- `server.go`：`net/http` 路由、令牌签发、预览/缩略图兑换、路径安全。
- `main.go`：密钥初始化、存储装配与服务启动。
- `*_test.go`：签名、存储、并发竞争、HTTP 端到端与批量缩略图测试。
