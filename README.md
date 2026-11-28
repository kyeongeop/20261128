# 发布回滚影响图（rollback-impact）

发布制品管理平台的新功能：准备回滚某个版本时，自动汇总会被牵连的下游，
区分**可立即回滚**与**需人工协调**的对象，并导出回滚清单。

影响图覆盖四类下游：

- 直接依赖（含传递依赖，BFS 输出深度与依赖路径）
- 镜像副本（按是否自动同步分类）
- 测试环境（按是否可流水线自动重建分类）
- 已下载凭证（按是否已轮换分类；未轮换凭证必须人工吊销）

## 技术约束

- 仅使用 Rust + Cargo，直接依赖限定为 `serde`/`serde_json`、`sha2`、`object`
- 只读取仓库内 `fixtures/` 夹具，无网络、数据库或目录外文件访问
- 错误码稳定（见下表），CLI 以 JSON 形式输出到 stderr

## 构建与测试

离线环境下指定本机已缓存依赖的 CARGO_HOME：

```bash
CARGO_HOME=/home/hj/.cargo cargo build --offline
CARGO_HOME=/home/hj/.cargo cargo test --offline
```

## 用法

```bash
cargo run -- graph \
  --fixture fixtures/demo-platform \
  --product payments-gateway \
  --version 1.4.0 \
  --format markdown \
  --output /tmp/rollback-checklist.md
```

选项：`--fixture`、`--product`、`--version` 必填；`--format json|markdown`
（默认 json）、`--output`（缺省打印到 stdout）、`--at`（固定时间戳，便于复现）、
`--require-candidate`（无历史版本时以 E1008 失败）。

## 稳定错误码

| 错误码 | 含义 | 退出码 |
| --- | --- | --- |
| E1001 | 夹具目录不存在 | 2 |
| E1002 | 必需夹具文件缺失 | 2 |
| E1003 | 夹具 JSON 不合法 | 2 |
| E1004 | 夹具外键引用断裂 | 2 |
| E1005 | 回滚目标版本不存在 | 2 |
| E1006 | 制品 blob 文件缺失 | 2 |
| E1007 | 制品二进制无法被 object 解析 | 2 |
| E1008 | 无可用的回退历史版本 | 2 |
| E1009 | 回滚清单导出失败 | 3 |

## 仓库结构

- `src/model` 夹具与影响图数据模型
- `src/loader.rs` 只读夹具加载与外键校验
- `src/inspect.rs` sha256 摘要与 ELF（object）元数据解析
- `src/graph.rs` 传递依赖遍历与四类对象处置分类
- `src/export.rs` JSON / Markdown 回滚清单
- `src/cli` 命令行入口
- `fixtures/demo-platform` 正常场景夹具（含真实 ELF blob）
- `fixtures/broken-platform` 截断 ELF（E1007）
- `fixtures/broken-ref` 外键断裂（E1004）
- `fixtures/lone-release` 无历史版本（E1008）
- `tests/` 25 个集成/单元测试
