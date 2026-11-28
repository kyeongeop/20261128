# 事故时间线：假设与证据关联

分析员在事故文档中会同时维护多个假设，却很难快速看出哪些事件支持、
反驳或暂时无法判断某个假设。本应用提供“假设卡片”：在每个假设下把
事件标注为 **支持 / 反驳 / 未知** 并填写理由。

核心设计原则：**判断与原始事件分离存储**。事件表只保存原始证据，
所有立场和理由放在独立的判断表中；切换假设只是换一个只读聚合视图，
不会修改、复制或删除任何原始事件。

## 技术栈

- Python 3.12、FastAPI、SQLite（SQLAlchemy 2.0 ORM）、pytest + httpx
- 不使用 Redis、消息队列或外部账号服务；默认数据库为本地文件 `timeline.db`
- 前端为原生 HTML/CSS/JS 单页，无构建步骤，由 FastAPI 静态托管

## 快速开始

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:create_app --factory --reload
```

- 界面：<http://127.0.0.1:8000/>
- API 文档（Swagger）：<http://127.0.0.1:8000/docs>
- 健康检查：`GET /health`
- 数据库路径可用环境变量覆盖：`TIMELINE_DATABASE_URL=sqlite:////tmp/foo.db`

## 运行测试

```bash
.venv/bin/python -m pytest
```

每个测试使用独立的临时 SQLite 库，并打开外键约束（`PRAGMA foreign_keys=ON`）。

## 数据模型

| 表 | 说明 |
| --- | --- |
| `events` | 原始事件（证据）：标题、描述、来源、发生时间，不含任何假设立场 |
| `hypotheses` | 分析假设：标题、描述 |
| `assessments` | 某假设对某事件的判断：`stance`（support/refute/unknown）+ 必填 `reason` |

- `assessments` 对 `(hypothesis_id, event_id)` 建唯一约束，同一假设下
  每个事件只有一条判断，重复提交走 upsert（更新立场与理由）。
- 数据库层加 `CHECK` 约束：立场只能是三个枚举值，理由去除空白后非空。
- 外键 `ON DELETE CASCADE`：删除假设或事件时清理对应判断，原始事件
  不会因为删除假设而受影响。

## API 概览

### 事件（原始证据）

- `POST /events`、`GET /events`、`GET /events/{id}`
- `PATCH /events/{id}`、`DELETE /events/{id}`

### 假设

- `POST /hypotheses`、`GET /hypotheses`、`GET /hypotheses/{id}`
- `PATCH /hypotheses/{id}`、`DELETE /hypotheses/{id}`
- `GET /hypotheses/{id}/card` —— 假设卡片：事件时间线 + 每条事件在该
  假设下的判断（未标注为 `null`）+ 支持/反驳/未知/未标注计数

### 判断（标注）

- `PUT /hypotheses/{id}/assessments` —— 请求体
  `{"event_id": 1, "stance": "support", "reason": "时间吻合"}`，存在则更新
- `GET /hypotheses/{id}/assessments`
- `GET /hypotheses/{id}/assessments/events/{event_id}`
- `DELETE /hypotheses/{id}/assessments/events/{event_id}` —— 清除判断，
  事件本身保持不变

## 目录结构

```
app/
  main.py          # FastAPI 应用工厂与静态页面挂载
  config.py        # 配置（SQLite 路径等）
  database.py      # 引擎、会话、SQLite 外键开关
  models.py        # Event / Hypothesis / Assessment ORM 模型
  schemas.py       # Pydantic 请求/响应模型与校验
  crud.py          # 数据库操作与假设卡片聚合
  routers/         # events / hypotheses / assessments 路由
  static/          # 前端单页（index.html、styles.css、app.js）
tests/             # pytest 测试（接口 + 数据库约束）
```
