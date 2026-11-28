# pkgrepo — 本地软件包仓库（作用域令牌）

只依赖 Go 1.24 标准库（`net/http`、`archive/tar`、`crypto/sha256` 等）的内部软件包仓库。
所有数据都落在仓库目录内的普通文件中，不引入任何云服务或外部数据库。

## 能力概览

- **作用域令牌**：每个令牌绑定到
  - 明确的**动作集合**（`read` / `publish` / `revoke`）；
  - 一个**命名空间前缀**；
  - 一个可选的**包名 glob 模式**（基于 `path.Match`）。
- **三种用途（purpose）**，是动作集合的固定预设：

  | 用途 | 动作 |
  | --- | --- |
  | `readonly` | `read` |
  | `publish` | `read`, `publish` |
  | `revoke` | `read`, `revoke` |

  另有 `custom` 用途，可用可重复的 `--action` 自定义动作组合。
- **全量审计**：令牌的成功与失败使用都会追加一条 JSON 审计记录。
- **不泄漏其他前缀**：授权在任何资源存在性检查之前执行；拒绝统一返回
  `403 {"error":"forbidden"}`，无法据此判断别的命名空间或包是否存在。

## 目录与数据布局

```
data/
  tokens/
    tokens.json        # 令牌记录，仅保存 SHA-256 哈希，明文不落盘
    tokens.lock        # 跨进程文件锁
  packages/
    <namespace>/<name>/<version>/
      package.tar
      package.tar.sha256
      yanked           # 撤回标记（存在即表示已撤回）
    packages.lock
  audit/
    audit.log          # 每行一条 JSON 审计事件
```

## 快速开始

```bash
# 只读令牌：只能读取 acme/team-a 下的包
go run ./cmd/pkgrepo token create \
  --data ./data --purpose readonly --namespace acme/team-a

# 发布令牌：限定前缀 + 包名 glob，输出中的 secret 只显示一次
go run ./cmd/pkgrepo token create \
  --data ./data --purpose publish \
  --namespace acme/team-a --package 'lib-*'

# 撤回令牌
go run ./cmd/pkgrepo token create \
  --data ./data --purpose revoke --namespace acme/team-a

# 启动服务
go run ./cmd/pkgrepo serve --data ./data --addr :8080
```

## HTTP 接口

令牌通过 `Authorization: Bearer <secret>` 或 `X-Repo-Token: <secret>` 提供。

| 方法 | 路径 | 动作 | 说明 |
| --- | --- | --- | --- |
| `PUT` | `/v1/packages/<ns...>/<name>/versions/<version>` | `publish` | 上传 tar 包 |
| `GET` | `/v1/packages/<ns...>/<name>/versions/<version>` | `read` | 下载 tar 包，响应头带 `X-Checksum-Sha256` |
| `GET` | `/v1/packages/<ns...>/<name>` | `read` | 列出该包的版本与校验和 |
| `DELETE` | `/v1/packages/<ns...>/<name>/versions/<version>` | `revoke` | 撤回（yank）某个版本 |

显式的 `versions` 段用于消除“多段命名空间 + 名称 + 版本”的路径歧义。

```bash
# 发布
curl -X PUT --data-binary @pkg.tar \
  -H "Authorization: Bearer $PUBLISH_TOKEN" \
  http://localhost:8080/v1/packages/acme/team-a/lib-foo/versions/1.0.0

# 下载（响应头返回 sha256）
curl -D - -o dl.tar \
  -H "Authorization: Bearer $READ_TOKEN" \
  http://localhost:8080/v1/packages/acme/team-a/lib-foo/versions/1.0.0

# 撤回
curl -X DELETE -H "Authorization: Bearer $REVOKE_TOKEN" \
  http://localhost:8080/v1/packages/acme/team-a/lib-foo/versions/1.0.0
```

## 安全模型

- **前缀边界**：`acme/team-a` 匹配 `acme/team-a` 与其严格后代
  （如 `acme/team-a/web`），但不匹配 `acme/team-ab`，避免字符串前缀混淆。
- **包模式**：不含 `/` 的 glob 只匹配包名段；含 `/` 时匹配完整的
  `namespace/name` 坐标。模式在创建令牌时即校验语法。
- **先授权后查资源**：动作、前缀、包模式全部通过后才会访问文件系统，
  因此 403 与 404 不会暴露其他前缀是否存在。
- **令牌存储**：只保存密钥的 SHA-256 哈希，使用恒定时间比较；明文 secret
  仅在创建时返回一次。
- **tar 安全**：拒绝绝对路径、`..` 穿越、符号/硬链接、非普通文件/目录条目和空归档；
  上传时同步计算 SHA-256，并保留 GNU tar 尾部填充块以保证字节级完整。
- **路径校验**：命名空间、包名、版本均受限字符集，落盘前再做一次目录逃逸检查。
- **审计**：认证失败、授权失败、成功发布/下载/撤回都会记录，字段包含
  令牌 id、用途、动作、请求坐标、结果、原因与状态码；管理动作（创建/撤回令牌）同样留痕。

## 测试

```bash
go vet ./...
go test ./...
```
