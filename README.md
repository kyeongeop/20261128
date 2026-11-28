# 发布制品管理平台：制品隔离与恢复

发现构建污染后，无需再删除整次发布。本功能把指定版本移入**制品隔离区**：

- 从所有渠道的下载入口移除该版本；
- 冻结该版本的后续推广（隔离期间 `publish` 一律拒绝，错误码 `E1004`）；
- 原始包原样保留在隔离区，并固化 SHA-256、大小及 `object` 解析出的
  格式/架构/build-id 等证据；
- 清理后可申请恢复到**指定渠道**，恢复必须由不同于申请人的**第二人确认**，
  确认前重新校验隔离包哈希，任何篡改都阻断恢复（`E1010`）。

技术约束：仅使用 Rust / Cargo / `serde_json` / `sha2` / `object`
（`object` 关闭默认特性，仅启用 `read` + `std`）；测试只读取仓库内
`tests/fixtures/` 夹具；错误码稳定，见 [ERROR_CODES.md](ERROR_CODES.md)。

## 仓库布局

```text
src/
  error.rs       稳定错误码（E10xx 业务 / E19xx 平台）
  model.rs       catalog、隔离证据、恢复申请/结论的 JSON 模型
  inspect.rs     sha2 哈希与 object 对象文件检查
  store.rs       仓库布局、初始化、隔离、推广冻结
  recovery.rs    恢复申请、第二人确认、恢复落地
  main.rs        qart CLI（JSON 输出）
tests/
  fixtures/      只读仓库夹具（含真实 ELF 制品）
  common/        夹具复制到临时目录的测试辅助
  quarantine.rs  隔离行为测试
  recovery.rs    恢复双人确认与审计测试
  inspect.rs     哈希/对象检查测试
```

运行时仓库目录：

```text
<store>/
  catalog.json
  packages/<artifact>/<version>/
  quarantine/<versionId>/
    quarantine.json        隔离证据（恢复后追加 recovered 标记，不删除）
    package/               原始包
  recovery/requests/<id>.json
  recovery/decisions/<id>.json
```

## 构建与测试

```bash
cargo build
cargo test
bash scripts/smoke.sh   # CLI 端到端冒烟（在 target/smoke-store 副本上运行）
```

## CLI 示例

```bash
qart --store <store> quarantine --artifact app --version 1.1.0 \
  --operator alice --reason "污染指纹"
qart --store <store> recover-request --version app@1.1.0 \
  --channel stable --requester alice --reason "清理完成"
qart --store <store> recover-decide --request <requestId> \
  --confirmer bob --approve --note "复核通过"
```

所有输出为单行 JSON；失败输出 `{"ok":false,"code":...,"message":...}`。
