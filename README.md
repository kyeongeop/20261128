# 漏洞分诊工作台 — 漏洞通告导入

把三个本地数据源（OSV JSON、CVRF/CSAF XML、供应商 CSV）的漏洞通告导入
统一案件库：归一化包标识、受影响范围、引用与严重度，完整保留原始记录，
重复导入只更新原案件而不会产生重复数据。

技术栈：Python 3.12 · FastAPI · SQLite（标准库 `sqlite3`）· pytest。

## 目录结构

```
app/
  models.py              # 统一领域模型（Package/AffectedRange/Reference/Severity）
  cvss.py                # CVSS v3.1 基础分计算与严重度评级
  normalize.py           # CPE 2.3 解析、PURL 构建、范围去重
  db.py                  # SQLite 表结构与幂等 upsert
  repository.py          # 查询/序列化
  config.py              # 环境变量配置
  dependencies.py        # FastAPI 数据库连接依赖
  main.py                # FastAPI 应用入口
  importers/
    base.py              # 导入器接口与异常
    osv.py               # 数据源 1：OSV JSON
    cvrf.py              # 数据源 2：CVRF 1.2 XML
    vendor_csv.py        # 数据源 3：供应商 CSV（含列名映射）
    registry.py          # 导入器注册、目录扫描、导入报告
  routers/
    importer.py          # /imports/* 触发导入
    advisories.py        # /advisories/* 查询
fixtures/sources/        # 三个数据源的样例文件（测试与演示共用）
tests/                   # pytest 测试（33 个用例）
```

## 统一模型与字段映射

| 统一字段 | OSV JSON | CVRF XML | 供应商 CSV |
| --- | --- | --- | --- |
| 案件键 `source + source_ref` | `osv` + `id` | `cvrf` + `CVE`（无 CVE 时 `文档ID#v序号`） | `vendor_csv` + 通告号列 |
| CVE | `aliases` 中 `CVE-*` | `Vulnerability/CVE` | `CVE` 列 |
| 包标识 `purl` | `package.purl` 或由 ecosystem/name 构建 | 由 CPE 2.3 解析，带版本 `@version` | CPE 解析或 ecosystem+组件名构建 |
| 受影响范围 | `ranges.events`（introduced/fixed/last_affected） | CPE 版本（`= 版本` 约束） | `Affected Versions` + `Patched In` |
| 引用 | `references[].url/type` | `References/Reference@URL` | `Links` 列（支持 `;`、`|`、空格分隔） |
| 严重度 | CVSS 向量 → 基础分 → 评级 | `CVSSScoreSets` 向量/分数，回退 `Threats` 文本 | CVSS 向量/分数，回退 `Rating` 文本 |
| 原始记录 | 整条 JSON | 漏洞节点转 JSON | 该通告的全部 CSV 行 |

- 严重度统一为 `none/low/medium/high/critical/unknown`，评级遵循 CVSS v3.1
  阈值（`<4` low、`<7` medium、`<9` high、`>=9` critical）。
- PURL 形如 `pkg:npm/acme-router`、`pkg:pypi/internal-reportlib`、
  `pkg:application/acme/gateway@7.2`。

## 去重与原始记录

- `advisories` 表对 `(source, source_ref)` 建唯一约束；重复导入执行
  upsert：子表（包、范围、引用）整体重建，案件 ID 保持不变，不产生重复行。
- 每条案件在 `raw_record` 列保留来源原文（JSON 字符串），并记录
  `raw_format`、`imported_at`、`updated_at`。

## 快速开始

```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

uvicorn app.main:app --reload          # 启动服务，默认库 ./vuln_triage.db
pytest                                  # 运行全部测试
```

可用环境变量：`VULN_DB_PATH`（SQLite 路径）、`VULN_FIXTURE_DIR`（样例目录）。

## HTTP 接口

| 方法与路径 | 说明 |
| --- | --- |
| `GET /health` | 健康检查 |
| `POST /imports/fixtures` | 导入仓库内置 `fixtures/sources` |
| `POST /imports/directory` | 导入本机目录（body：`{"path": "..."}`，递归扫描） |
| `POST /imports/upload?filename=x.csv` | 上传单个源文件（原始请求体） |
| `GET /advisories` | 列表，支持 `cve_id`、`severity`、`limit` 过滤 |
| `GET /advisories/{source}/{source_ref}` | 案件详情（含包、范围、引用与原始记录） |

导入响应示例：

```json
{
  "files_scanned": 3,
  "files_imported": 3,
  "advisories_created": 5,
  "advisories_updated": 0,
  "skipped": [],
  "errors": []
}
```

再次导入时 `advisories_created` 为 0、`advisories_updated` 为原有案件数。
单个文件损坏会记录在 `errors` 中，不影响同目录其他文件导入。
