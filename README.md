# Team Files 孤儿权限清理

这是团队文件共享应用的孤儿权限清理服务。它先扫描权限表生成预览，再按预览执行变更；不会先改数据后报告结果。

- 纯 Go 1.24 标准库：`net/http`、`os`、`encoding/json`
- 数据保存在本地 JSON 文件，不依赖外部数据库
- 预览把每条权限归入 `file_deleted`、`directory_moved`、`user_disabled`、`valid` 四类
- 执行时生成持久化变更清单，可按批次暂停，并从失败项或任意未完成轮次继续
- 权限更新使用临时文件加原子替换，单项成功后再落检查点

## 快速开始

需要 Go 1.24 或更新版本。

```bash
go test ./...
go run ./cmd/server -root ./shared -data ./data -state ./state
```

服务默认监听 `:8080`。启动参数也可用环境变量设置：

| 参数 | 环境变量 | 默认值 |
| --- | --- | --- |
| `-addr` | `TEAMFILES_ADDR` | `:8080` |
| `-root` | `TEAMFILES_ROOT` | `./shared` |
| `-data` | `TEAMFILES_DATA_DIR` | `./data` |
| `-state` | `TEAMFILES_STATE_DIR` | `./state` |

`-permissions`、`-users`、`-resources` 可分别覆盖三个 JSON 文件路径。

## 输入数据

`permissions.json` 是权限表：

```json
[
  {
    "id": "perm-1",
    "user_id": "user-1",
    "path": "old/reports",
    "kind": "directory",
    "resource_id": "dir-reports"
  },
  {
    "id": "perm-2",
    "user_id": "user-1",
    "path": "docs/gone.txt",
    "kind": "file"
  }
]
```

`users.json` 保存用户状态：

```json
[
  {"id": "user-1", "name": "Alice", "status": "active"},
  {"id": "user-2", "name": "Bob", "status": "disabled"}
]
```

`resources.json` 是可选资源目录。目录发生移动后，它可以直接给出资源的新路径：

```json
[
  {"id": "dir-reports", "path": "archive/reports", "kind": "directory"}
]
```

三份文件都使用严格的 JSON 解码；未知字段、重复 ID 或空 ID 会被拒绝。

### 目录移动的识别

目录没有可持久化的天然路径身份，因此按以下顺序识别移动：

1. `permissions.json` 的 `resource_id` 与 `resources.json` 中同一 ID 的新路径匹配；
2. 扫描共享根目录，找到内容为该 `resource_id` 的 `.teamfiles-id` 标记文件；
3. 没有资源 ID 时，若根目录下只有一个同名目录，则把它作为迁移候选。

第三种方式是保守的启发式；预览会展示 `new_path` 和原因，执行前应由操作者确认。要获得确定性结果，建议为每个目录写入 `.teamfiles-id`，或维护 `resources.json`。

## 判定规则

每条权限只得到一个最终类别。判定顺序如下：

| 类别 | 条件 | 执行动作 |
| --- | --- | --- |
| `user_disabled` | 用户不存在或状态不是 `active` | 删除权限 |
| `directory_moved` | 目标目录不在旧路径，但能定位到新路径 | 把权限路径改为 `new_path` |
| `file_deleted` | 目标不存在，或类型与权限记录不符 | 删除权限 |
| `valid` | 用户有效，目标存在且类型匹配 | 不变 |

用户优先判定，所以停用用户的权限统一归为 `user_disabled`。目录已移动但无法证明新位置时，会归为 `file_deleted`，避免误改。

## HTTP API

### 1. 生成预览

```http
POST /api/v1/cleanup/previews
```

请求体可省略。响应 `201`：

```json
{
  "id": "preview_...",
  "created_at": "2026-11-28T03:00:00Z",
  "root": "./shared",
  "summary": {
    "file_deleted": 1,
    "directory_moved": 1,
    "user_disabled": 1,
    "valid": 1
  },
  "items": [
    {
      "permission_id": "perm-1",
      "user_id": "user-1",
      "resource_id": "dir-reports",
      "kind": "directory",
      "old_path": "old/reports",
      "new_path": "archive/reports",
      "category": "directory_moved",
      "action": "move_permission",
      "reason": "directory identity marker was found at a new path"
    }
  ],
  "total": 4,
  "executable": 3
}
```

预览本身不修改权限表。它会被写入状态目录，后续执行严格使用这一份审核过的快照。

之后可按 ID 重新读取预览：

```http
GET /api/v1/cleanup/previews/{preview_id}
```

### 2. 执行预览

```http
POST /api/v1/cleanup/executions
Content-Type: application/json

{"preview_id": "preview_...", "batch_size": 100}
```

`batch_size` 是一轮最多执行的变更数，默认 `100`。响应 `201` 中包含 `job` 和 `manifest`：

- `job.status` 为 `completed`、`partial`、`failed` 或 `running`
- `job.next_index` 是下一轮游标
- `job.rounds` 保存每轮的开始/结束游标、成功数、失败数和失败原因
- `manifest.changes` 为每项变更记录 `pending`、`applied` 或 `failed` 状态

同一预览可以按需分多轮执行。`partial` 表示批次上限已到；`failed` 表示当前项失败并停在该游标。

### 3. 从失败轮或未完成轮继续

```http
POST /api/v1/cleanup/executions/{job_id}/resume
Content-Type: application/json

{"batch_size": 50}
```

也可使用 `POST /api/v1/cleanup/resume`，请求体传 `{"job_id": "job_...", "batch_size": 50}`。

续跑从 `job.next_index` 开始，不重放已成功项。删除和改路径操作都是幂等的：如果上次在“数据已改、检查点未落盘”的窗口中断，续跑会识别并补齐清单，不会重复破坏数据。

### 4. 查询任务和变更清单

```http
GET /api/v1/cleanup/executions/{job_id}
GET /api/v1/cleanup/executions/{job_id}/manifest
```

任务、预览和清单分别持久化在：

```text
state/previews/<preview_id>.json
state/jobs/<job_id>.json
state/manifests/<job_id>.json
```

因此进程重启后仍可查询和续跑。批次执行时，每成功一项都会更新清单和游标检查点；失败项保留原游标，下一次请求会重试该项。

## 一致性说明

- 执行前会重新读取权限表。若某权限在预览后路径已变化，该项以 `permission changed after preview` 失败，不会按旧快照误删；重新生成预览后再执行。
- 权限表更新在单进程内串行化；部署多个写实例时应由外部负载均衡保证同一数据目录只有一个写实例。
- 服务只接受共享根目录内的相对路径，`../`、绝对路径和卷路径不会被访问。
