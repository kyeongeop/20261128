# 发布制品压缩包结构检查（archive-check）

发布上传原先只校验外层压缩包哈希。本工具进一步解析压缩包内部文件树，对每个成员
执行结构安全检查，并把问题通过稳定错误码标记到具体压缩包成员；修复包重新上传时
可与上一版报告做结构对比。

## 技术约束

- Rust + Cargo，直接依赖仅 `serde_json`、`sha2`、`object`，tar 解析为仓库内自带实现。
- 只读取仓库内 `fixtures/` 目录的确定性夹具，测试不访问网络、不依赖系统 `tar`。
- 错误码字符串属于对外契约，只允许追加，不允许修改或复用（见 `src/error_code.rs`）。

## 检查项与稳定错误码

| 错误码 | 检查项 | 判定要点 |
| --- | --- | --- |
| `E1001` | 绝对路径 | POSIX `/...`、Windows `C:\...`、UNC `\\...` |
| `E1002` | 路径穿越 | 词法规范化后 `..` 逃逸出压缩包根目录 |
| `E1003` | 链接目标逃逸 | 符号链接/硬链接目标为绝对路径，或相对目标穿越包根 |
| `E1004` | 重复路径 | 规范化后与先前成员路径相同，记录首个成员序号 |
| `E1005` | 异常权限 | setuid/setgid、0777、全局可写、目录无执行位 |
| `E2001` | 压缩包损坏 | 截断、校验和错误、结束标记后脏数据 |

每条 finding 都携带 `member_index` 与原始 `path`，可直接定位回压缩包成员。

## 用法

```bash
# 检查单个 tar，报告输出到 stdout，退出码 0 通过 / 1 发现问题 / 2 用法或 IO 错误
cargo run --bin archive-check -- check fixtures/release-bad.tar

# 报告落盘
cargo run --bin archive-check -- check fixtures/release-bad.tar --output report.json

# 修复包重新上传：与上一版报告对比，输出新增/删除/修改成员与未解决问题
cargo run --bin archive-check -- \
  check fixtures/release-fixed.tar --previous report.json
```

报告中的 `structure_diff` 以规范化成员路径为对齐键，包含 `added`、`removed`、
`modified`（类型/权限/大小/链接目标/内容 SHA-256 变化）与 `unresolved_findings`
（上一版问题在本版中仍然存在的条目）。

成员报告还包含：

- 外层压缩包 SHA-256 与每个普通文件成员的内容 SHA-256（`sha2`）。
- 二进制成员的 `format`/`architecture`/`is_64`/`kind` 识别结果（`object`）。
- 支持 ustar 前缀路径、GNU `L`/`K` 长名扩展与 PAX `x`/`g` 扩展头。

## 夹具与测试

```bash
# 重新生成 fixtures/ 下的确定性 tar（字节级可复现）
cargo run --bin make_fixtures

cargo test
cargo clippy --all-targets
```

`fixtures/` 中的夹具：

- `release-good.tar`：结构干净的正常发布包。
- `release-bad.tar`：覆盖 `E1001`–`E1005` 全部检查项的问题包。
- `release-fixed.tar`：修复后的 1.0.1 包，用于版本结构对比。
- `release-partial-fix.tar`：部分修复包，验证 modified 与 unresolved 追踪。
- `truncated.tar`、`trailing-garbage.tar`：触发 `E2001` 的损坏包。
- `longname.tar`：GNU 与 PAX 长路径扩展头解析夹具。
