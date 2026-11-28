# 漏洞分诊工作台：多别名案件合并

同一漏洞在不同数据库（NVD / GitHub Advisory / CNVD 等）使用不同编号，
导致重复派单。本服务提供别名传递检测、人工确认合并与可恢复的拆分。

技术栈：Python 3.12 · FastAPI · SQLite · pytest（无 Redis / 消息队列 / 外部账号服务）。

## 运行

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --port 8000
```

数据库路径通过环境变量 `APP_DB_PATH` 指定（默认 `workbench.db`）。

## 核心流程

1. `POST /cases` 登记案件，携带各来源的别名（`aliases`）与观测
   （`observations`：来源描述 + 证据 `evidence`）。
2. `GET /merge-candidates` 别名传递分组：共享别名（含传递闭包）的
   开放案件被归为疑似重复组，并给出传播后的完整别名集及来源。
3. `GET /merge-preview?case_ids=1,2` 合并前比对：逐来源展示描述与证据，
   并给出各案件描述相对主案件的 unified diff。
4. `POST /merges` 创建合并提案（`pending`，必须人工确认）；
   `POST /merges/{id}/confirm` 确认后成员案件置为 `merged`，
   负责人归并到主案件负责人并记录 `assignee_history` 快照；
   `POST /merges/{id}/reject` 驳回。
5. `POST /cases/{id}/split` 拆分：成员案件恢复 `open`，负责人从快照恢复，
   历史评论始终保留在原案件上，拆分后各自完整可见。

## 测试

```bash
.venv/bin/python -m pytest -q
```
