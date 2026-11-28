# 20261128

发布制品管理平台 - 构建目标归因。

把安全报告中的二进制文件名映射回项目、构建目标、链接命令与源文件，冲突目标
完整保留。Rust + Cargo 实现，仅依赖 `serde_json`、`sha2`、`object`，只读取
仓库内夹具，错误码保持稳定。

## 快速开始

```bash
cargo test
cargo run -- attribute
```

夹具布局、归因规则、错误码与报告结构见 [docs/attribution.md](docs/attribution.md)。
