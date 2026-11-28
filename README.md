# pkgrepo — 内部软件包仓库（含删除冷静期）

单进程 Go 服务（仅依赖 Go 1.24 标准库：`net/http`、`archive/tar`、
`crypto/sha256` 等），提供内部软件包的上传、下载、构建引用登记，以及
带冷静期的删除流程，避免维护者即时删除导致在建流水线突然失败。

## 删除冷静期模型

包版本有三种状态：`active` → `pending_delete` → `deleted`。

1. **申请删除**：维护者调用 `POST /delete-requests`，包进入
   `pending_delete`，响应同时列出受影响的下载记录与构建（含当前仍在
   运行、会阻断删除的 `referenced_by`）。
2. **冷静期内**：包仍可正常下载，既有流水线不中断；申请可由申请人或
   管理员撤回（`POST /delete-requests/{id}/withdraw`），撤回后包恢复
   `active`。冷静期长度由 `-cooldown` 配置，默认 7 天。
3. **到期确认**：冷静期到期后申请变为 `expired`，必须由**另一个**有
   权限的管理员账号调用确认接口；申请人本人确认会被拒绝（403），未
   到期确认返回 412。
4. **引用保护**：到期确认时若仍有 `running` 状态的构建引用该包，确认
   返回 409 并带回阻断构建，包无法进入 `deleted`；等构建结束后才能
   再次确认完成删除（元数据保留审计，payload blob 被清除）。

## 角色与认证

所有接口使用 Bearer Token，token→用户/角色映射在 JSON 文件中配置
（见 `config/tokens.json.example`）。

- `maintainer`：上传包、登记/结束构建、申请删除、撤回自己的申请。
- `admin`：以上全部，外加撤回任意冷静期内申请、到期最终确认删除。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 健康检查（无需鉴权以外的探活，仍走 token 中间件） |
| GET | `/packages` | 列出未删除的包版本 |
| GET | `/packages/{name}/{version}` | 查询单个包及状态 |
| PUT | `/packages/{name}/{version}` | 上传 tar 包（body 即 tar 字节流） |
| GET | `/packages/{name}/{version}/download` | 下载（冷静期内仍可用） |
| GET | `/packages/{name}/{version}/impact` | 查看受影响下载与构建 |
| POST | `/builds` | 登记构建，body `{"uses":[{"name","version"}]}` |
| POST | `/builds/{id}/finish` | 构建结束，body `{"state":"succeeded|failed|cancelled"}` |
| POST | `/delete-requests` | 申请删除，body `{"name","version"}` |
| GET | `/delete-requests` | 列出全部删除申请 |
| GET | `/delete-requests/{id}` | 查询申请及实时影响面 |
| POST | `/delete-requests/{id}/withdraw` | 冷静期内撤回 |
| POST | `/delete-requests/{id}/confirm` | 到期后异账号管理员确认 |

## 运行

```bash
cp config/tokens.json.example config/tokens.json   # 按需修改 token
go run ./cmd/pkgrepo \
  -addr=:8080 \
  -data=./data \
  -tokens=./config/tokens.json \
  -cooldown=168h
```

也可用环境变量 `PKGREPO_ADDR`、`PKGREPO_DATA`、`PKGREPO_TOKENS` 覆盖。
服务收到 SIGINT/SIGTERM 时优雅关停。

## 存储布局

- `data/state.json`：全部元数据（包、下载记录、构建、删除申请、ID 序列），
  每次变更通过临时文件 + 原子 rename 落盘。
- `data/blobs/<sha256>`：内容寻址的 tar payload；确认删除后对应 blob
  被移除，元数据保留用于审计。

上传时先整体落盘，再对落盘字节计算 `crypto/sha256` 并用 `archive/tar`
校验结构，因此服务端摘要与客户端对同一文件计算的结果完全一致。

## 测试

```bash
go test ./...          # 单元 + HTTP 端到端测试（含可控时钟）
go test -race ./...    # 竞态检测
```

测试覆盖：非 tar/重复上传拒绝、冷静期内可下载与撤回、未到期确认拦截、
同账号确认拦截、运行中构建阻断删除、构建结束后异账号确认、重启状态恢复。

## 代码结构

- `cmd/pkgrepo`：进程入口与 HTTP 服务生命周期。
- `internal/store`：内存状态、JSON 持久化、内容寻址 blob。
- `internal/service`：业务逻辑与删除冷静期状态机。
- `internal/httpapi`：`net/http` 路由、Bearer Token 鉴权与错误映射。
