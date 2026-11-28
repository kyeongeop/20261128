# 企业身份管理控制台：角色变更差异审批

管理员编辑角色时，保存前生成**新增 / 移除 / 继承影响**的差异视图；
包含敏感动作的变更必须由**另一名管理员**审批，且支持**只批准其中部分动作**。

仅使用 Go 1.24 标准库（`net/http`、`crypto`、`encoding/json` 等），
数据来自本地 JSON 夹具（`testdata/roles.json`），无第三方依赖。

## 运行

```sh
go run ./cmd/console -addr :8080 -fixture testdata/roles.json
```

## 测试

```sh
go test ./...
```

## API 流程

1. `POST /api/roles/{id}/changes` — 提交目标动作集合，返回差异视图
   （`diff.added` / `diff.removed` / `diff.inherited_impact`）与内容哈希。
   含敏感动作时状态为 `pending_approval`，否则为 `ready`。
2. `GET /api/changes/{id}` — 查看变更单与差异。
3. `POST /api/changes/{id}/approve` — 另一名管理员审批；
   `{"approver":"bob","actions":[...]}` 仅批准列出的动作（部分批准），
   省略 `actions` 表示全部批准。提交人自审批返回 403。
4. `POST /api/changes/{id}/reject` — 驳回变更。
5. `POST /api/changes/{id}/apply` — 应用已批准的动作子集；
   审批哈希与变更内容（SHA-256）不一致时返回 409。

## 目录

- `internal/identity` — 角色模型、差异计算、变更单与审批状态机
- `internal/server` — JSON HTTP API
- `cmd/console` — 服务入口
- `testdata/roles.json` — 动作目录（含敏感标记）与角色继承夹具
