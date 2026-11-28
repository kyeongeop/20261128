# API 说明

所有时间均为 UTC，ISO-8601 格式（`2026-11-01T00:00:00Z`）。

## 策略元数据

- `GET /api/policy/meta`：当前全局 `policy_version`，任何规则/例外变更都会使其 +1。
- `POST /api/policy/preview`：给定三维度（可选锚点时间与例外 ID），返回命中规则、
  基础天数、例外延期、总天数与到期时间，不落库。

## 期限规则 `/api/rules`

- `GET /api/rules?active_only=false`：按 `priority` 升序列出全部规则。
- `POST /api/rules`：新建规则。三个维度为 `null` 表示通配。
- `GET /api/rules/{id}`、`PATCH /api/rules/{id}`、`DELETE /api/rules/{id}`。
- PATCH 会使该规则 `version` +1，并提升全局 `policy_version`。

规则字段：`name`、`description`、`reachability`、`asset_exposure`、
`data_level`、`days`、`priority`、`active`。

## 例外 `/api/exceptions`

- `GET /api/exceptions`、`POST /api/exceptions`。
- `GET/PATCH/DELETE /api/exceptions/{id}`。
- 字段：`title`、`reason`、`extension_days`、`status`、
  `effective_from`、`effective_to`。
- 仅 `active` 且当前 UTC 时间落在生效窗口内的例外可用于案件，否则返回 400。

## 漏洞案件 `/api/vulnerabilities`

- `GET /api/vulnerabilities?status=open`：列表。
- `POST /api/vulnerabilities`：创建时立即评估，响应中包含：
  - `due_at`、`base_days`、`extension_days`
  - `rule_name`、`rule_version`、`matched_rule`
  - `rule_snapshot`、`exception_snapshot`、`policy_version`
- `GET /api/vulnerabilities/{id}`：详情。
- `PATCH /api/vulnerabilities/{id}/status`：状态流转。
- `GET /api/vulnerabilities/{id}/history`：到期时间变更审计。

## 批量重算 `/api/recalculations`

- `POST /api/recalculations`：显式重算，请求体可选：
  - `reason`：审计原因
  - `status`：仅重算指定状态
  - `vulnerability_ids`：显式指定案件集合（不存在返回 404）
  - `include_terminal`：默认跳过 `resolved`/`risk_accepted`
- 仅当新到期时间与旧值不同才更新案件并写历史；无变化也会记录批次。
- 响应：`matched_count`、`changed_count`、`changed_vulnerability_ids`、
  `policy_version`、重算后的案件列表。
- `GET /api/recalculations`：历史批次。
