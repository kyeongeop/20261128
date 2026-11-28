# 共享文件夹权限

一个单进程 Go 服务，演示团队文件共享中的目录权限继承、单文件覆盖和移动后重算。仅使用 Go 1.24 标准库（`net/http`、`os`、`encoding/json` 等）。

## 运行

```bash
go run . -addr :8080 -data data/state.json
```

也可使用环境变量 `ADDR`、`DATA_FILE`。打开 `http://localhost:8080/` 查看目录树，点击任意节点进入权限编辑页。

```bash
go test ./...
go test -race ./...
```

## 权限规则

- 节点分为 `folder` 和 `file`，目录可任意嵌套。
- 每个节点只保存自己的显式规则；不保存从上级复制来的平铺权限。
- 解析某个用户的有效权限时，沿“根目录 → 当前节点”的祖先链查找，最近一条同用户规则生效。
- 目录规则向所有子孙继承；文件规则只覆盖当前文件。
- `none` 是显式阻断，可在下层阻止继承来的角色；删除覆盖后自动回退到最近祖先。
- ACL 始终以不可变用户 ID 为键，同名用户不会串权。
- 移动节点只改变父节点。有效权限在读取时按新祖先链实时重算，因此旧目录继承不会残留；节点自身的显式覆盖会随节点保留。

权限编辑页会显示每项有效权限的：

- 来源类型：`inherited` 或 `override`
- 来源节点 ID 与完整路径
- 来源层级（根目录为第 1 级）

种子数据包含两个同名 `alice` 用户（`u-alice-1`、`u-alice-2`）以及多层目录，便于检查同名隔离和覆盖链。

## HTTP API

所有 API 使用 JSON，错误格式为：

```json
{"error":{"code":"invalid","message":"..."}}
```

### 用户与目录树

```text
GET    /api/users
POST   /api/users
GET    /api/tree
GET    /api/nodes
POST   /api/nodes
GET    /api/nodes/{id}
DELETE /api/nodes/{id}
```

创建节点：

```bash
curl -X POST http://localhost:8080/api/nodes \
  -H 'Content-Type: application/json' \
  -d '{"parent_id":"folder-team","name":"设计","type":"folder"}'
```

### 权限

```text
GET    /api/nodes/{id}/permissions
PUT    /api/nodes/{id}/permissions
PATCH  /api/nodes/{id}/permissions/{userID}
DELETE /api/nodes/{id}/permissions/{userID}
POST   /api/nodes/{id}/move
```

角色：`viewer`、`editor`、`manager`、`none`。

单个覆盖：

```bash
curl -X PATCH http://localhost:8080/api/nodes/file-architecture/permissions/u-alice-1 \
  -H 'Content-Type: application/json' \
  -d '{"role":"editor"}'
```

替换当前节点的全部显式规则：

```bash
curl -X PUT http://localhost:8080/api/nodes/file-architecture/permissions \
  -H 'Content-Type: application/json' \
  -d '{"entries":[{"user_id":"u-alice-1","role":"editor"}]}'
```

删除覆盖并恢复继承：

```bash
curl -X DELETE http://localhost:8080/api/nodes/file-architecture/permissions/u-alice-1
```

移动节点：

```bash
curl -X POST http://localhost:8080/api/nodes/file-architecture/move \
  -H 'Content-Type: application/json' \
  -d '{"parent_id":"folder-team"}'
```

移动响应同时返回新路径和重算后的 `permissions`。

权限响应示例：

```json
{
  "node": {"id":"file-architecture","path":"/共享/团队/工程/规格/架构说明.md","level":5},
  "effective": [
    {
      "user": {"id":"u-alice-2","username":"alice","display_name":"Alice Chen (外包)"},
      "role": "viewer",
      "source": {
        "kind": "inherited",
        "node_id": "folder-eng",
        "path": "/共享/团队/工程",
        "level": 3
      }
    }
  ],
  "explicit": [],
  "chain": []
}
```

## 数据持久化

状态默认写入 `data/state.json`。写入采用同目录临时文件、`fsync` 后原子重命名，服务重启后恢复用户、节点和显式规则。`data/` 已加入 `.gitignore`。

生产环境接入真实身份认证后，应以认证主体映射到本服务的用户 ID，不应信任请求体中的用户身份。
