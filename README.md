# 内部软件包仓库：来源证明与稳定通道

这是一个仅使用 Go 1.24 标准库实现的内部软件包仓库。发布版本时同时接收
tar 制品和本地来源证明文件（provenance），发布页会展示构建来源、材料摘要
和制品 SHA-256。只有三类校验全部通过的版本才进入稳定下载通道。

实现只依赖 `net/http`、`archive/tar`、`crypto/sha256`、`encoding/json`
等标准库，不使用外部数据库或第三方模块。

## 校验规则

每个版本发布时执行以下校验：

1. **材料摘要**：来源证明中的每个 material 必须带有合法的 SHA-256。若发布
   时同时上传了 material 文件内容，则重新计算摘要并与声明值比较。
2. **构建器标识**：`builder.id` 必须精确匹配受信任构建器。默认只信任
   `internal-builder`，可用 `TRUSTED_BUILDERS` 配置逗号分隔的允许列表。
3. **产物摘要**：来源证明中的 subject/artifact SHA-256 必须等于上传 tar 的
   SHA-256。

缺少 `builder`、`materials` 或 `artifact` 字段时，发布页显示 `unknown`，
接口不会因为空字段崩溃；但该版本不能进入稳定通道。JSON 本身损坏的来源
证明也会保留为候选版本，并展示失败原因。

## 运行

```bash
go test ./...
go build ./cmd/server

ADDR=:8080 TRUSTED_BUILDERS=internal-builder go run ./cmd/server
```

`ADDR` 默认是 `:8080`。当前存储是带读写锁的进程内实现，适合单实例演示；
重启会丢失已发布内容。

## 发布版本

发布接口使用 `multipart/form-data`。`archive` 是 tar 制品，`provenance`
是本地来源证明 JSON：

```bash
tar -cf widget-1.0.0.tar -C dist .
ARTIFACT_DIGEST=$(sha256sum widget-1.0.0.tar | awk '{print $1}')

cat > provenance.json <<EOF
{
  "subject": [
    {"name": "widget-1.0.0.tar", "digest": {"sha256": "$ARTIFACT_DIGEST"}}
  ],
  "predicate": {
    "builder": {"id": "internal-builder"},
    "materials": [
      {"uri": "git+https://git.internal/widget@abc123",
       "digest": {"sha256": "<material-sha256>"}}
    ]
  }
}
EOF

curl -X PUT \
  -H 'X-Actor: alice' \
  -F 'archive=@widget-1.0.0.tar' \
  -F 'provenance=@provenance.json' \
  http://localhost:8080/api/v1/packages/widget/versions/1.0.0
```

也可以上传材料内容做真实摘要比对。字段名使用 `material`，文件名需与
provenance 中的 URI 末尾一致；或使用 `material:<uri>` 明确指定：

```bash
curl -X PUT \
  -F 'archive=@widget-1.0.0.tar' \
  -F 'provenance=@provenance.json' \
  -F 'material=@src/widget.go' \
  http://localhost:8080/api/v1/packages/widget/versions/1.0.0
```

紧凑格式也受支持，适合内部构建脚本直接生成：

```json
{
  "builderId": "internal-builder",
  "artifactDigest": "sha256:...",
  "materialDigest": "sha256:..."
}
```

如果客户端直接发送 tar 请求体，可以用请求头传来源证明：

```bash
curl -X PUT \
  -H 'Content-Type: application/x-tar' \
  -H 'X-Artifact-Filename: widget-1.0.0.tar' \
  -H "X-Provenance-Base64: $(base64 -w0 provenance.json)" \
  --data-binary @widget-1.0.0.tar \
  http://localhost:8080/api/v1/packages/widget/versions/1.0.0
```

发布成功返回 `201`。响应头包含 `X-Checksum-Sha256`、
`X-Verification-Status` 和 `X-Release-Channel`。

## 通道

| 校验结果 | 通道 | 稳定下载 |
| --- | --- | --- |
| 构建器、材料、产物全部通过 | `stable` | 允许 |
| 任一字段缺失或不匹配 | `candidate` | 返回 `409 not_in_stable_channel` |
| 未提供来源证明 | `candidate` | 返回 `409 not_in_stable_channel` |

候选版本仍可通过 candidate 下载接口获取，便于排查；它不会出现在
`/api/v1/channels/stable` 清单中。发布页也会明确标注“未进入稳定下载通道”。

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `PUT` | `/api/v1/packages/{name}/versions/{version}` | 发布 tar + 来源证明 |
| `GET` | `/api/v1/packages/{name}` | 包元数据、所有版本、通道 |
| `GET` | `/api/v1/packages/{name}/versions/{version}` | 单版本来源与摘要元数据 |
| `GET` | `/api/v1/packages/{name}/versions/{version}/download` | 仅稳定通道可下载 |
| `GET` | `/api/v1/packages/{name}/versions/{version}/candidate/download` | 候选版本下载 |
| `GET` | `/api/v1/packages/{name}/download` | 最新稳定版本下载 |
| `GET` | `/api/v1/channels/stable` | 稳定通道版本清单 |
| `GET` | `/api/v1/packages/{name}/versions/{version}/release` | 发布页 HTML |
| `GET` | `/releases/{name}/{version}` | 发布页 HTML 别名 |
| `GET` | `/releases/{name}` | 最新稳定版；没有稳定版时展示最新候选 |
| `GET` | `/healthz` | 健康检查 |

发布页同时展示：

- 构建器标识、材料 URI 与 SHA-256；
- 来源证明声明的产物摘要；
- 本地重新计算的制品 SHA-256；
- 三项校验结果、失败原因和当前下载通道。

## 归档处理

- tar 上限 64 MiB，来源证明上限 1 MiB，材料上传上限 16 MiB。
- 拒绝绝对路径、`..` 路径段、反斜杠路径、重复路径、符号链接和设备文件。
- 整个归档、归档内每个普通文件以及上传材料均使用 `crypto/sha256` 计算摘要。
- 发布页使用 `html/template` 转义所有来源证明字段。

## 测试

```bash
go test ./...
go test -race ./...
go vet ./...
```

测试覆盖成功发布进入稳定通道、产物摘要不匹配、构建器不受信任、缺少字段显示
`unknown`、材料内容不匹配、raw tar + base64 来源证明、恶意 tar 路径和重复版本。
