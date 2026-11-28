# 20261128

Repository initialized for 20261128.

## Incident Timeline

事故时间线应用：时间线事件可附带"事件证据链接"，链接记录源文件的行号、
字节偏移、行内容哈希前缀和整文件哈希前缀。解析链接时严格校验——文件一旦
更新，旧定位返回 `410 Gone`（`status: "stale"`），不会跳转到相似位置。
所有接口通过 Bearer token 做权限控制。

技术栈：Python 3.12、FastAPI、SQLite、pytest。

### 环境准备

```bash
uv venv --python python3.12 .venv
uv pip install --python .venv/bin/python -r requirements.txt
```

### 运行

```bash
.venv/bin/uvicorn app.main:app --reload
```

可选环境变量：

- `TIMELINE_DB`：SQLite 数据库路径（默认 `timeline.db`）
- `EVIDENCE_ROOT`：证据文件根目录（默认 `evidence_files/`），证据链接的
  `file_path` 均为相对该目录的路径，目录逃逸会被拒绝

### 测试

```bash
.venv/bin/python -m pytest -q
```

### 接口概览

- `POST /events`（`events:write`）：创建事件并捕获证据定位
- `GET /events`、`GET /events/{id}`（`events:read`）：查询时间线
- `GET /evidence/{id}`（`evidence:read`）：证据链接元数据
- `GET /evidence/{id}/resolve`（`evidence:read`）：解析定位；文件未变返回
  行内容，文件已变更/删除返回 `410` 失效信息

内置演示账号（见 `app/db.py` 的 `SEED_PRINCIPALS`）：

| Token            | 权限                                     |
| ---------------- | ---------------------------------------- |
| `admin-token`    | `events:read events:write evidence:read` |
| `viewer-token`   | `events:read evidence:read`              |
| `reporter-token` | `events:read events:write`               |

示例：

```bash
curl -X POST localhost:8000/events \
  -H "Authorization: Bearer admin-token" -H "Content-Type: application/json" \
  -d '{"title": "DB outage", "occurred_at": "2026-11-28T10:02:13Z",
       "evidence": [{"file_path": "app.log", "line_no": 3}]}'

curl localhost:8000/evidence/1/resolve -H "Authorization: Bearer viewer-token"
```
