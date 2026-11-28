# 漏洞分诊工作台：负责人自动建议

重复漏洞案件常在几个人之间来回转派。本服务基于 **包、仓库、所属团队、最近维护记录**
为每个漏洞案件给出负责人建议、评分理由和备选人；人工覆盖会被持久化，后续数据导入
不会把负责人自动改回。

技术栈：Python 3.12、FastAPI、SQLite（标准库 `sqlite3`）、pytest。

## 建议算法

同一 `dedup_key` 下的案件视为重复案件，对每位**在职**人员计算确定性评分：

| 信号 | 计算方式 |
| --- | --- |
| 包维护 | 每条该包维护记录 `5.0 × 0.5^(距今天数/90)`，越近期权重越高 |
| 仓库维护 | 每条该仓库维护记录 `3.0 × 同样的 90 天半衰期衰减` |
| 团队匹配 | 属于包/仓库负责团队 `+2.0` |
| 重复案件熟悉度 | 每处理过一条同 `dedup_key` 案件 `+1.5` |
| 转派惩罚 | 重复案件中每次参与不同人之间的转派 `-2.0`，抑制“踢皮球” |

总分最高者为建议负责人，其后 2 名为备选人；响应包含逐项分数明细与自然语言理由。
无任何匹配信号时建议负责人为 `null`，理由提示转交安全值班团队。停用人员不会被建议，
但其历史维护与转派记录仍保留并参与他人评分。

## 人工覆盖不被导入改回

- `PUT /vulnerabilities/{key}/owner` 在 `owner_overrides` 表写入固定负责人，并同步
  更新案件当前负责人、追加一条 `manual_override` 审计记录。
- `POST /imports` 幂等 upsert（按 `external_key` 去重）；若案件存在人工覆盖，导入数据
  中的 `current_owner` 被忽略，返回计数 `overrides_preserved`，覆盖关系保持不变。
- `DELETE /vulnerabilities/{key}/owner` 解除固定，恢复自动建议。

## HTTP 接口

- `GET /health`
- `GET /vulnerabilities/{external_key}/suggestion` — 建议负责人、理由、备选人、全部候选人评分
- `POST /imports` — 批量 upsert 漏洞案件，保留人工覆盖
- `PUT /vulnerabilities/{external_key}/owner` — 设置人工覆盖
- `DELETE /vulnerabilities/{external_key}/owner` — 解除人工覆盖

## 数据

所有种子数据放在仓库 `fixtures/` 下的 JSON 文件（团队、人员、仓库、包、维护事件、
漏洞案件、历史转派、人工覆盖），由 `src/vuln_triage/loader.py` 载入 SQLite。

## 运行与测试

```bash
uv sync                                  # 安装依赖（Python 3.12）
uv run pytest                            # 全部测试（统一使用 pytest）
uv run uvicorn vuln_triage.app:app --reload
```

应用入口为 `src/vuln_triage/app.py` 的 `create_app()`，测试通过 `:memory:` SQLite
与 FastAPI `TestClient` 运行，无需外部服务。
