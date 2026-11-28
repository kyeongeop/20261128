# 事故时间线导出脱敏服务

事故报告发送给外部分析员前，对内部主机名、邮箱和令牌执行“导出前脱敏”。
技术栈：Python 3.12、FastAPI、SQLite、pytest。

## 能力

- 字段级规则：按 JSON 路径通配（`*` 单段、`**` 多段）整体替换，例如 `**.api_key`。
- 正则规则：对字符串内匹配片段逐个替换，内置内部邮箱、内部主机名、
  Bearer 令牌、JWT/长十六进制令牌与 `ak_live/sk_live` 密钥前缀等规则。
- 上下文例外：按路径 + 精确值或值正则放行（如外部分析员联系人邮箱、
  已对外披露的公开引用），并记录例外原因与样例。
- 脱敏预览：`GET /incidents/{id}/redaction-preview` 先看替换效果与统计，
  报告包含每条规则的替换数、例外数和例外样例。
- 确定性导出：同一事件 + 同一规则集合重复导出，占位符编号、脱敏报文与
  SHA-256 `content_hash` 完全一致；规则按 `(priority, id)` 排序，
  引擎不使用随机数或时间。

## 目录

- `app/redaction/`：脱敏引擎（规则模型、路径匹配、替换引擎）。
- `app/routers/`：事件、规则、预览与导出接口。
- `app/db.py`、`app/repositories.py`：SQLite 建表与仓库层。
- `tests/fixtures/`：默认规则 `default_rules.json` 与示例事件
  `sample_incident.json`（测试数据统一放仓库 fixture）。
- `tests/`：pytest 用例（引擎单测、路径匹配、API 集成、防泄漏）。

## 运行

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --reload
# 测试
.venv/bin/python -m pytest
```

数据库路径可用环境变量 `INCIDENT_DB_PATH` 覆盖（测试自动指向临时库）。

## 主要接口

- `POST /incidents` / `GET /incidents` / `GET /incidents/{id}/raw`
- `GET/POST /rules`、`PUT/DELETE /rules/{id}`
- `GET  /incidents/{id}/redaction-preview` 脱敏预览（不落库）
- `POST /incidents/{id}/exports` 脱敏并落库，返回报文、报告与哈希
- `GET  /incidents/{id}/exports`、`GET /incidents/{id}/exports/{export_id}`
