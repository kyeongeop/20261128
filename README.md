# 事故时间线 · 冲突事件合并

同一用户登录事件在多个系统中出现不同时间时，本应用会生成合并候选，展示每个来源的原始时间、字段差异和可解释可信度。分析员可以保留合并、拆分来源或标记未知，所有操作都会写入审计记录。

技术栈：Python 3.12、FastAPI、SQLite、pytest。

## 功能

- **候选检测**：相同用户、相同事件类型、跨来源且时间差不超过 300 秒时自动生成候选。
- **来源时间并列展示**：保留来源原始时间字符串、时区和标准化 UTC 时间。
- **字段差异**：逐字段对比来源值，区分系统字段、时间字段与影响可信度的业务字段。
- **可解释可信度**：综合时间接近度、业务字段一致率和来源可靠度，并返回各分项和权重。
- **三种分析员处置**：
  - `keep`：保留为一个合并时间线事件。
  - `split`：为每个来源生成独立时间线事件。
  - `unknown`：保留来源并生成一个“未知”状态的时间线事件。
- **原始记录不可变**：`raw_events` 禁止更新和删除；时间线通过关联表引用原始记录，不复制也不覆盖来源时间。
- **审计记录**：每次处置记录分析员、备注、结果事件 ID 和处置时间，且禁止修改或删除。
- **演示工作台**：启动时自动生成冲突场景，可直接在浏览器中操作。

## 安装

需要 Python 3.12 和 [uv](https://docs.astral.sh/uv/)。

```bash
uv sync --python 3.12
```

依赖和版本锁定在 `pyproject.toml` 与 `uv.lock` 中。若本机尚未安装 Python 3.12，可先执行：

```bash
uv python install 3.12
uv sync --python 3.12
```

## 运行入口

```bash
uv run uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

- 分析员工作台：<http://127.0.0.1:8000/>
- OpenAPI 文档：<http://127.0.0.1:8000/docs>
- 健康检查：<http://127.0.0.1:8000/healthz>

首次启动会在 `data/timeline.db` 创建数据库并写入演示数据。默认包含两个待处理冲突，以及已合并、已拆分、已标记未知的时间线示例。

### 配置

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `TIMELINE_DB` | `data/timeline.db` | SQLite 数据库路径 |
| `MERGE_WINDOW_SECONDS` | `300` | 候选检测时间窗 |
| `AUTO_SEED_DEMO` | `true` | 空库启动时是否写入演示数据 |

禁用演示数据并指定数据库：

```bash
AUTO_SEED_DEMO=0 TIMELINE_DB=/tmp/incident.db \
  uv run uvicorn app.main:app --host 0.0.0.0 --port 8000
```

重新生成演示数据：

```bash
rm -f data/timeline.db data/timeline.db-shm data/timeline.db-wal
uv run uvicorn app.main:app --reload --port 8000
```

## 测试命令

```bash
uv run pytest
```

只运行决策与原始记录完整性测试：

```bash
uv run pytest tests/test_decisions.py -q
```

测试使用临时 SQLite 文件，不会修改 `data/timeline.db`。

## API 示例

写入两个不同来源的登录事件：

```bash
curl -X POST http://127.0.0.1:8000/api/events \
  -H 'Content-Type: application/json' \
  -d '{
    "source_key": "sso",
    "source_name": "企业 SSO",
    "source_reliability": 0.95,
    "source_event_id": "sso-1001",
    "event_type": "login",
    "actor": "alice@example.com",
    "occurred_at": "2026-11-28T09:14:22+08:00",
    "timezone": "Asia/Shanghai",
    "fields": {"ip": "203.0.113.24", "device": "MacBook Pro"}
  }'

curl -X POST http://127.0.0.1:8000/api/events \
  -H 'Content-Type: application/json' \
  -d '{
    "source_key": "vpn",
    "source_name": "VPN 网关",
    "source_reliability": 0.82,
    "source_event_id": "vpn-7781",
    "event_type": "login",
    "actor": "alice@example.com",
    "occurred_at": "2026-11-28T01:15:03Z",
    "timezone": "UTC",
    "fields": {"ip": "203.0.113.24", "device": "MacBook Pro"}
  }'
```

第二个请求会返回 `candidate_id`。查询候选详情并提交处置：

```bash
curl http://127.0.0.1:8000/api/candidates/1

curl -X POST http://127.0.0.1:8000/api/candidates/1/decision \
  -H 'Content-Type: application/json' \
  -d '{"decision": "keep", "reviewer": "analyst-7", "note": "同一会话"}'
```

### 主要接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `POST` | `/api/events` | 写入原始事件并自动检测候选 |
| `GET` | `/api/candidates` | 候选列表，可用 `?status=pending` 筛选 |
| `GET` | `/api/candidates/{id}` | 来源时间、字段差异、可信度与可执行操作 |
| `POST` | `/api/candidates/{id}/decision` | `keep`、`split` 或 `unknown` |
| `GET` | `/api/timeline` | 已处置时间线，包含全部关联来源 |
| `GET` | `/api/raw-events` | 完整原始记录审计视图 |
| `GET` | `/api/decisions` | 不可变分析员决策审计记录 |
| `GET` | `/api/stats` | 待处理、时间线、原始记录数量 |

## 合并规则

候选检测条件：

1. 用户标识完全相同。
2. `event_type` 完全相同。
3. 来源不同。
4. 两条原始时间的 UTC 差值不超过 `MERGE_WINDOW_SECONDS`。

可信度按以下权重计算：

```text
confidence =
  0.50 * 时间接近度
  + 0.30 * 业务字段一致率
  + 0.20 * 各来源平均可靠度
```

- 时间接近度：`1 - 最大时间差 / 合并窗口`。
- 业务字段一致率：相同值字段数 / 参与比较字段数。
- 来源可靠度：分析员配置或接入系统给出的 `0..1` 值。
- 来源标识、来源事件 ID 和来源时间会展示差异，但不参与可信度计算。

## 数据完整性

- 原始事件写入后由 SQLite 触发器拒绝 `UPDATE` 和 `DELETE`。
- 合并、拆分和未知处置都只写 `timeline_events` 和 `timeline_event_sources` 关联表。
- `timeline_event_sources.raw_event_id` 唯一，确保一条原始记录不会被挂到多个时间线事件。
- 决策采用一次性提交；重复处置返回 `409`，避免静默覆盖历史判断。
- `merge_decisions` 同样由 SQLite 触发器禁止更新和删除。
