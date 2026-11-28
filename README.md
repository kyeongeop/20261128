# Incident Timeline - 多源事件导入向导

事故复盘时间线应用：把认证日志、进程事件、网络连接三类数据源通过导入向导
合并进案件时间线，替代手工复制。无法识别的文件会保留原始路径与错误原因，
不会静默丢弃。

## 技术栈

Python 3.12 / FastAPI / SQLite / pytest

## 快速开始

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/uvicorn app.main:app --port 8000
.venv/bin/pytest
```

## 导入向导流程

1. `POST /cases` (form: `name`) — 创建案件。
2. `POST /imports/preview` (multipart: `files`, form: `default_timezone`,
   `default_year`) — 逐文件识别源类型、字段映射、时区（时间戳自带偏移为
   `detected`，否则按默认时区 `assumed`）、主机与事件类型；返回合并排序后
   的时间线预览和每个文件/每行的错误（含原始路径与原因）。此阶段不写案件。
3. `GET /imports/{session_id}/preview` / `GET /imports/{session_id}/errors` —
   复查预览时间线与错误清单。
4. `POST /cases/{case_id}/imports/{session_id}/commit` — 确认后写入案件
   （幂等，重复提交不会重复写入）。
5. `GET /cases/{case_id}/timeline` — 案件合并时间线（UTC 排序）。

## 支持的数据源

- `auth_log`：syslog 风格认证日志（sshd/sudo/pam）。
- `process_events`：CSV，表头别名自动映射（如 `utc_time`→timestamp、
  `computer`→host、`process_name`→process）。
- `network_connections`：CSV，自动映射 src/dst IP、端口、协议、状态。

测试数据在 `tests/fixtures/`。
