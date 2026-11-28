# 事故时间线与案件交接清单

分析员换班时需要清楚知道哪些线索已经检查过。本应用在事故时间线管理的
基础上提供**案件交接清单**：自动汇总未确认事件、未完成假设、待补证据和
权限说明，支持手写备注；接手人确认后，原负责人只保留只读访问。

## 技术栈

- Python 3.12
- FastAPI（API 框架，自带 `/docs` Swagger 界面）
- SQLite（标准库 `sqlite3`，数据文件由环境变量 `DB_PATH` 指定）
- pytest + FastAPI TestClient（测试）

## 快速开始

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 运行应用（二选一）
.venv/bin/python run.py
.venv/bin/python -m uvicorn app.main:app --reload
```

服务默认监听 `http://127.0.0.1:8000`，接口文档见 `http://127.0.0.1:8000/docs`。
默认数据库文件为项目根目录下的 `incident.db`，可用 `DB_PATH=/path/to.db` 覆盖。

## 运行测试

```bash
.venv/bin/python -m pytest
```

每个测试使用独立的临时 SQLite 数据库（见 `tests/conftest.py`）。
另有端到端冒烟脚本，会真实启动 uvicorn 并跑通一次交接：

```bash
./scripts/smoke_test.sh
```

## 项目结构

```
app/
  main.py              # FastAPI 应用工厂与入口
  database.py          # SQLite 连接、行工厂与表结构
  schemas.py           # Pydantic 请求/响应模型
  services.py          # 权限校验、清单生成、交接确认、备注追加
  deps.py              # X-Analyst-Id 请求头依赖
  routers/
    cases.py           # 分析员、案件、事件/假设/证据
    handovers.py       # 交接清单相关接口
tests/                 # pytest 测试（17 个用例）
scripts/smoke_test.sh  # 端到端冒烟脚本
run.py                 # 本地开发运行入口
```

## 交接清单如何工作

请求通过 `X-Analyst-Id` 请求头识别当前分析员。案件成员有两种角色：

- `owner` 负责人：可读写案件数据、发起/刷新交接
- `readonly` 只读成员：可查看案件与交接清单、追加手写备注，不能修改业务数据

### 交接流程

1. 负责人调用 `POST /cases/{case_id}/handovers` 指定接手人，系统生成交接单
   （状态 `draft`），接手人自动以只读身份加入案件。
2. 交接清单按案件当前数据派生四个分区：
   - `unconfirmed_event` 未确认事件（事件状态为 `unconfirmed`）
   - `open_hypothesis` 未完成假设（假设状态为 `open` 或 `in_progress`）
   - `pending_evidence` 待补证据（证据状态为 `pending`）
   - `permission_note` 权限说明（成员当前角色，以及确认后的权限变化规则）
3. 分析员可通过 `POST .../notes` 追加手写备注。备注存储在只追加表
   `handover_notes` 中；刷新清单只会重建 `handover_entries`，**永远不会
   修改或删除备注**。
4. 接手人调用 `POST .../confirm` 确认后，在同一事务内：
   - 接手人角色升为 `owner`，案件 `owner_id` 切换；
   - 原负责人角色降为 `readonly`，只保留只读访问；
   - 权限说明条目重建以反映新角色，手写备注原样保留；
   - 交接单变为 `confirmed`，清单与备注全部冻结。

## 主要接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/analysts` | 创建分析员 |
| POST | `/cases` | 创建案件（当前分析员为负责人） |
| GET | `/cases/{case_id}` | 查看案件（成员可读） |
| POST | `/cases/{case_id}/events` | 新增时间线事件（仅负责人） |
| PATCH | `/cases/{case_id}/events/{id}/status` | 更新事件确认状态（仅负责人） |
| POST | `/cases/{case_id}/hypotheses` | 新增假设（仅负责人） |
| PATCH | `/cases/{case_id}/hypotheses/{id}/status` | 更新假设状态（仅负责人） |
| POST | `/cases/{case_id}/evidence` | 新增证据（仅负责人） |
| PATCH | `/cases/{case_id}/evidence/{id}/status` | 更新证据状态（仅负责人） |
| POST | `/cases/{case_id}/handovers` | 发起交接并生成清单（仅负责人） |
| GET | `/cases/{case_id}/handovers/{id}` | 查看交接清单与手写备注 |
| POST | `/cases/{case_id}/handovers/{id}/refresh` | 刷新清单条目（保留备注） |
| POST | `/cases/{case_id}/handovers/{id}/notes` | 追加手写备注（成员可用） |
| POST | `/cases/{case_id}/handovers/{id}/confirm` | 接手人确认交接 |

### 最小调用示例

```bash
# 发起交接
curl -X POST http://127.0.0.1:8000/cases/1/handovers \
  -H 'X-Analyst-Id: 1' -H 'Content-Type: application/json' \
  -d '{"incoming_analyst_id": 2}'

# 追加手写备注
curl -X POST http://127.0.0.1:8000/cases/1/handovers/1/notes \
  -H 'X-Analyst-Id: 1' -H 'Content-Type: application/json' \
  -d '{"content": "温度告警优先核查空调传感器"}'

# 接手人确认（确认后分析员 1 变为只读）
curl -X POST http://127.0.0.1:8000/cases/1/handovers/1/confirm \
  -H 'X-Analyst-Id: 2'
```
