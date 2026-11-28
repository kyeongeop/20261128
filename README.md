# 发布制品管理平台：来源证明验证

发布页不再只展示制品哈希，而是从本地来源证明文件重建一条可审计的验证链：

```text
产物 SHA-256 → 来源证明声明摘要 → 构建器标识 → 材料摘要 → 发布结论
```

只有三个信任锚点全部匹配时，报告状态才是 `verified`。未知来源证明格式只会
进入 `manual_review`（待人工确认），不会解释其中的 `builder`、`artifact` 或
`materials` 字段，也不会渲染为验证通过。

Rust + Cargo 实现，直接依赖只有 `serde_json`、`sha2` 和 `object`。测试只读取
仓库内 `fixtures/` 夹具，不访问网络或仓库外路径。

## 快速开始

```bash
cargo test
cargo run -- verify
```

默认验证 `fixtures/releases/valid.json`，并写入：

- `report/provenance-report.json`：机器可读验证报告；
- `report/index.html`：发布页，展示完整验证链、材料摘要和稳定错误码。

指定夹具：

```bash
cargo run -- verify --release fixtures/releases/compact-valid.json
cargo run -- verify --release fixtures/releases/unknown-format.json
```

也可以绕过发布描述文件，直接验证本地文件：

```bash
cargo run -- verify \
  --artifact fixtures/artifacts/widget.o \
  --provenance fixtures/provenance/slsa-valid.json \
  --builder internal-builder \
  --material 'git+https://git.internal/widget/src/widget.c=fixtures/materials/widget.c'
```

需要把“材料内容必须随发布提供”作为硬性条件时：

```bash
cargo run -- verify \
  --release fixtures/releases/material-unresolved.json \
  --require-material-content
```

此时缺失材料内容会进入 `manual_review`，而不是直接通过或直接判定失败。

## 校验规则

### 1. 产物摘要

使用 `sha2` 重新计算本地制品的 SHA-256，并与来源证明声明的 subject/artifact
摘要比较。`sha256:<hex>`、`sha256-<hex>` 和裸十六进制均被规范化，大小写不敏感。

### 2. 构建器标识

来源证明中的构建器标识必须与发布描述文件的 `builder` 完全一致，并且位于
可信构建器集合内。默认可信集合就是期望构建器；`--trusted-builder` 可以显式
覆盖允许列表。

### 3. 材料摘要

来源证明中的每个 material 都必须带有合法 SHA-256。若发布描述文件或
`--material URI=PATH` 提供了本地材料内容，则重新计算其摘要并比较。未提供
本地内容时，默认只确认声明摘要格式合法；使用 `--require-material-content`
则改为待人工确认。

## 支持的来源证明格式

- SLSA/in-toto statement：`subject`、`predicateType`、`predicate`；
- SLSA v0.2：`predicate.builder.id`、`predicate.materials`；
- SLSA v1：`predicate.runDetails.builder.id`、
  `predicate.buildDefinition.resolvedDependencies`；
- 平台紧凑格式：`builderId`、`artifactDigest`、`materials`、
  `materialDigest`。

只有上述形状会被解释。其他 JSON（即使嵌套字段看起来像构建器或摘要）统一
标记为 `unknown` 并要求人工确认。

## 状态与退出码

| 状态 | 退出码 | 含义 |
| --- | --- | --- |
| `verified` | `0` | 材料、构建器和产物三个锚点全部通过 |
| `failed` | `1` | 摘要不匹配、构建器不受信任、JSON 损坏或必需字段缺失 |
| `manual_review` | `3` | 未知格式、证据不足或要求材料内容但未提供 |
| 运行错误 | `2` | 命令行用法、描述文件或报告写入错误 |

稳定错误码见 [ERROR_CODES.md](ERROR_CODES.md)。错误码数字只允许追加，不允许
重编号、改名或复用。

## 发布描述文件

`fixtures/releases/valid.json`：

```json
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/slsa-valid.json",
  "materials": [
    {
      "uri": "git+https://git.internal/widget/src/widget.c",
      "path": "../materials/widget.c"
    }
  ]
}
```

相对路径先按描述文件所在目录解析；找不到时再按当前工作目录解析。

## 仓库布局

```text
src/
  artifact.rs     object 格式/架构识别与制品 SHA-256
  digest.rs       SHA-256 规范化和十六进制编码
  error.rs        稳定 PV-E 错误码
  model.rs        验证链、材料、报告模型
  provenance.rs   SLSA/in-toto/紧凑格式解析
  release.rs      发布描述文件加载与路径解析
  render.rs       确定性 JSON 与 HTML 发布页
  verify.rs       三锚点验证与结论
  main.rs         release-provenance CLI
fixtures/
  artifacts/      真实 ELF 制品
  materials/      本地材料夹具
  provenance/     有效、损坏、未知格式和摘要不匹配证明
  releases/       端到端发布描述
tests/
  verification.rs 解析、验证、HTML 安全与人工确认语义
  cli.rs          退出码、报告落盘和直接模式
```

`fixtures/generate.sh` 可重新生成确定性夹具；测试本身只读 `fixtures/`。
