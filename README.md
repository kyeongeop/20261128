# 团队文件共享：访客邀请与回收

仅使用 Go 1.24 标准库（`net/http`、`os`、`encoding/json` 等）实现的访客访问流程，
让外部访客无需借用正式账号即可访问被授权的目录。

## 能力

- 成员创建邀请：显示名、可选口令、一个或多个访问目录、到期时间。
- 访客凭邀请码（带口令时还需口令）首次加入，换取访客会话令牌。
- 访客只能看到并浏览授权目录；路径穿越与越权目录一律返回 403。
- 邀请人可随时回收，回收后该邀请的所有访客会话立即失效。
- 到期邀请在加入和每次请求时都会被拦截。
- 授权目录被移动或删除时自动同步：移动后授权路径跟随新位置，
  删除后目录对访客不可见并返回 410；后台定时同步 + 访问时即时校验双保险。
- 邀请和会话通过 `encoding/json` 原子写入持久化，进程重启后仍有效。

## 目录结构

- `cmd/fileshare`：HTTP 服务入口。
- `internal/guest`：邀请、会话、目录同步与文件访问领域逻辑。
- `internal/httpapi`：路由、成员鉴权和 JSON 接口。
- `testdata/fixtures`：本地成员账号与团队文件夹具，无外部依赖。

## 运行

```bash
go run ./cmd/fileshare \
  -addr=:8080 \
  -root=testdata/fixtures/workspace \
  -members=testdata/fixtures/members.json \
  -store=data/guest-store.json \
  -sync-interval=5s
```

成员令牌来自 `testdata/fixtures/members.json`（例如 `member-token-alice`）。

## API

成员接口需要 `Authorization: Bearer <member-token>`：

- `POST /api/invitations`：创建邀请。
- `GET /api/invitations`：查看全部邀请及状态（`active`/`missing`/`expired`/`revoked`）。
- `POST /api/invitations/{id}/revoke`：回收邀请。

访客接口（加入之外需要 `Authorization: Bearer <guest-token>`）：

- `POST /api/guest/join`：邀请码 + 可选口令加入，返回会话令牌。
- `GET /api/guest/directories`：查看当前可见的授权目录。
- `GET /api/guest/browse?path=<相对路径>`：浏览授权目录内容。
- `GET /api/guest/files?path=<相对路径>`：只读下载授权目录内文件。

### 示例

```bash
# 1. 成员创建邀请
curl -X POST localhost:8080/api/invitations \
  -H 'Authorization: Bearer member-token-alice' \
  -H 'Content-Type: application/json' \
  -d '{"display_name":"外部顾问","passphrase":"door-2026",
       "directories":["team/reports"],"expires_at":"2026-12-31T23:59:59Z"}'

# 2. 访客加入
curl -X POST localhost:8080/api/guest/join \
  -H 'Content-Type: application/json' \
  -d '{"code":"<邀请码>","passphrase":"door-2026"}'

# 3. 访客浏览（只允许授权目录）
curl 'localhost:8080/api/guest/browse?path=team/reports' \
  -H 'Authorization: Bearer <访客令牌>'

# 4. 邀请人随时回收
curl -X POST localhost:8080/api/invitations/<邀请ID>/revoke \
  -H 'Authorization: Bearer member-token-alice'
```

## 测试

```bash
go test ./...
go vet ./...
```
