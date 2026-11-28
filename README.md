# 漏洞分诊工作台 — 修复时限策略

可配置的漏洞修复期限服务：组合 **可达性、资产暴露、数据等级、现有例外**
计算到期时间并返回命中的规则。规则/例外的修改只影响新案件，存量案件必须
通过**显式批量重算**才会变更，且全程保留审计历史。

技术栈：Python 3.12、FastAPI、标准库 `sqlite3`、pytest；不依赖 Redis、
消息队列或任何外部账号服务。

## 快速开始

```bash
uv venv --python 3.12 .venv
uv pip install -e . --group dev
VULN_DB_PATH=/tmp/workbench.db .venv/bin/uvicorn app.main:app --reload
# 交互式文档：http://127.0.0.1:8000/docs
.venv/bin/python -m pytest
```

数据库路径由环境变量 `VULN_DB_PATH` 控制，默认 `./vuln_workbench.db`，
首次启动自动建表并写入默认策略。

## 规则模型

每条规则包含三个可空维度（`NULL` = 通配）、基础修复天数 `days` 和
`priority`（越小越优先）。评估时取第一条全部维度命中的活动规则：

1. `reachability`：`internet` / `internal` / `isolated`
2. `asset_exposure`：`public` / `restricted` / `isolated`
3. `data_level`：`high` / `medium` / `low`

命中规则后，叠加案件引用的、当前仍生效的例外 `extension_days`：

```
到期时间 = 发现时间(UTC) + 规则基础天数 + Σ 生效例外延期天数
```

默认策略见 `app/seed.py`，末尾的 `default-seven-days` 是全通配兜底，
保留了改造前“统一七天”的行为；数据库无可用规则时引擎还有内置七天兜底。

## 快照与版本隔离

- 每次规则/例外增删改都会使全局 `policy_version` +1，规则自身 `version` +1。
- 创建案件时固化 `rule_snapshot`、`exception_snapshot`、`rule_version`
  与 `policy_version`，之后修改规则不会改动任何存量案件。
- 新案件按最新策略计算；存量案件只能通过 `POST /api/recalculations`
  显式重算，重算以 `discovered_at` 为锚点、沿用案件当前的例外列表。
- 每次重算生成批次记录，到期时间变化的案件写入 `deadline_history`
  （含旧值/新值、政策版本、原因、批次 ID）。

## 目录结构

```
app/
  enums.py              # 维度与状态枚举
  db.py                 # SQLite 连接、建表
  seed.py               # 默认期限规则
  timeutil.py           # UTC 时间与日历天计算
  schemas.py            # Pydantic 模型
  policy/
    engine.py           # 规则匹配、例外叠加、快照
    service.py          # 规则 CRUD 与政策版本
    exceptions.py       # 例外 CRUD
    cases.py            # 案件创建与序列化
    recalc.py           # 批量重算与审计
  api/                  # FastAPI 路由
tests/                  # pytest（引擎单测 + API 工作流）
docs/API.md             # 接口明细
```

## 主要接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/policy/meta` | 当前政策版本 |
| POST | `/api/policy/preview` | 预演命中规则与到期时间（不落库） |
| GET/POST | `/api/rules` | 规则列表/新建 |
| PATCH/DELETE | `/api/rules/{id}` | 规则修改/删除 |
| GET/POST | `/api/exceptions` | 例外列表/新建 |
| GET/POST | `/api/vulnerabilities` | 案件列表/创建（含命中规则展示） |
| PATCH | `/api/vulnerabilities/{id}/status` | 案件状态流转 |
| GET | `/api/vulnerabilities/{id}/history` | 到期时间审计 |
| POST | `/api/recalculations` | 显式批量重算 |
| GET | `/api/recalculations` | 重算批次记录 |
