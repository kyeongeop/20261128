# 20261128

Repository initialized for 20261128.

## 漏洞分诊工作台

针对 SBOM 误报问题, 按 **Python 3.12 + FastAPI + SQLite + pytest** 组织实现
漏洞函数可达性标记: 读取项目入口、源码调用图(AST 静态分析)和漏洞函数清单,
输出三级结论及调用路径。**可达性结论仅依据源码调用图, 不依据包版本号。**

- `reachable` 可达: 存在从入口到漏洞函数的静态调用路径, 返回完整路径
- `unreachable` 不可达: 项目源码完全未引用漏洞所在包
- `unknown` 未知: 包被引用但静态分析无法确认(死代码调用、动态分发等)

### 环境准备

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 运行入口

```bash
.venv/bin/uvicorn app.main:app --reload
```

服务启动后:

- `POST /triages` 提交分诊: `source_root`(源码目录)、`entry_points`(如
  `["main"]` 或 `["main:handler"]`)、`vulnerabilities`(漏洞函数清单,
  示例见 `samples/vulnerabilities.json`)
- `GET /triages` 列出分诊批次
- `GET /triages/{id}?verdict=reachable` 按结论过滤查看详情与调用路径

对示例项目 `samples/demo_app` 分诊:

```bash
curl -X POST http://127.0.0.1:8000/triages \
  -H 'Content-Type: application/json' \
  -d "{\"source_root\": \"samples/demo_app\", \"entry_points\": [\"main\"], \
       \"vulnerabilities\": $(cat samples/vulnerabilities.json)}"
```

### 测试命令

```bash
.venv/bin/python -m pytest -q
```

### 代码结构

- `app/reachability.py` AST 调用图构建与三级可达性判定
- `app/main.py` FastAPI 接口(运行入口)
- `app/db.py` SQLite 存储(分诊批次与结论, 默认 `data/triage.db`,
  可用环境变量 `TRIAGE_DB_PATH` 覆盖)
- `app/schemas.py` 请求/响应模型
- `samples/demo_app/` 示例被分析项目(覆盖可达/不可达/未知三种场景)
- `tests/` pytest 测试(引擎与接口)
