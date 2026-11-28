# Incident Timeline — 时间线查询语言

事故时间线应用：Python 3.12 + FastAPI + SQLite + pytest，本地运行，
不依赖 Redis、消息队列或外部账号服务。

## 快速开始

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest            # 运行测试
.venv/bin/python -m uvicorn app.main:app --port 8000
```

数据库路径用环境变量 `TIMELINE_DB` 指定（默认 `timeline.db`）。

## 查询语言

```
query     := selector ( "->" selector )*        # -> 表示“之后发生”
selector  := or_expr
or_expr   := and_expr ( "OR" and_expr )*
and_expr  := unary ( "AND" unary )*
unary     := "NOT" unary | "(" or_expr ")" | predicate
predicate := field op value | tag:value | window:start..end
```

- **事件字段**：`host` `service` `level` `type` `message` `trace_id` `duration_ms`
- **操作符**：`:`/`=` 等于，`!=` 不等于，`~` 包含（仅 message），`> >= < <=`（仅数值字段）
- **证据标签**：`tag:evidence`
- **时间窗口**：`window:2026-11-28T10:00:00Z..2026-11-28T12:00:00Z`，两端均可留空（`window:..2026-11-28`）
- **前后关系**：`service:auth -> tag:root-cause` 匹配按时间严格递增的事件链
- 关键字 `AND`/`OR`/`NOT` 大小写不敏感；含空格的值用引号：`message~"db timeout"`

示例：

```
host:web-1 AND (level:error OR level:warn) AND window:2026-11-28T10:00..2026-11-28T11:00
service:auth AND level:error -> message~"db timeout" AND duration_ms>=1000 -> tag:evidence
```

## API

| 端点 | 说明 |
| --- | --- |
| `POST /api/events` | 写入事件（JSON body） |
| `GET /api/query?q=...&limit=...&format=json\|csv` | 执行查询；`format=csv` 导出 CSV 附件 |
| `GET /api/query/validate?q=...` | 仅校验语法 |
| `GET /api/health` | 健康检查与事件总数 |

**结果限制**：`limit` 默认 100，最大 1000（超出自动截断）；响应中
`truncated: true` 表示还有更多结果。序列匹配每个选择器最多扫描 5000 行。

**语法错误**：返回 HTTP 422，并给出 1 起始的列号与出错片段：

```json
{"detail": {"message": "unknown field 'pod'; allowed: ...", "column": 16,
            "fragment": "host:web-1 AND pod:x"}}
```

## 代码结构

- `app/lexer.py` / `app/parser.py` / `app/ast_nodes.py` — 查询语言（词法、语法、AST）
- `app/engine.py` — AST 编译为 SQL、序列匹配、结果限制
- `app/store.py` — SQLite 事件存储（时间戳归一化为 UTC ISO-8601）
- `app/export.py` — JSON / CSV 导出
- `app/main.py` — FastAPI 端点
- `tests/` — pytest 测试（lexer / parser / engine / API）
