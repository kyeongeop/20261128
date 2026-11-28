# release-sbom

自动生成 SBOM（软件物料清单）功能，属于发布制品管理平台。每次发布在原有压缩包
之外，同时交付一份精简的 CycloneDX 1.5 JSON 清单。

## 能力范围

- 关联项目（名称/版本）、包（名称/版本/包管理器/vendored 标记）、构建配置
  （profile、target、rustc、features、flags、源码修订、构建器）与发布产物摘要。
- 产物摘要包含相对路径、字节大小、SHA-256 摘要、二进制格式与 CPU 架构
  （通过 `object` 识别 ELF / PE / Mach-O / wasm / ar，gzip 与普通数据单独标注）。
- 同名多版本包、以及同版本 vendored 与非 vendored 包生成各自独立的组件，绝不合并。
- 输出按 `bom-ref` 排序的确定性 JSON，重复发布字节一致。
- 任一步骤失败都会阻止清单上传，但保留 `sbom-build.log` 构建日志与已暂存的清单。

## 技术约束

- 语言与工具链：Rust + Cargo。
- 仅依赖 `serde_json`、`sha2`、`object` 三个 crate（见 `Cargo.toml`）。
- 测试只读取仓库内 `fixtures/` 夹具，不访问网络或仓库外路径。
- 错误码保持稳定，见 `docs/error-codes.md`。

## 请求描述格式

参考 `fixtures/valid/inputs/release-request.json`：

```json
{
  "project": { "name": "edge-gateway", "version": "4.2.0" },
  "packages": [
    { "name": "serde", "version": "1.0.210", "package_manager": "cargo", "vendored": false }
  ],
  "build": {
    "profile": "release-lto",
    "target": "x86_64-unknown-linux-gnu",
    "rustc": "1.100.0",
    "features": ["metrics"],
    "flags": ["-C", "lto=fat"],
    "source_revision": "<git sha>",
    "builder": "platform-pipeline"
  },
  "artifacts": ["bin/app", "dist/notes.txt.gz"]
}
```

`artifacts` 中的路径必须是相对路径，禁止绝对路径与 `..` 越界。

## CLI

```bash
cargo run -- fixtures/valid/inputs/release-request.json \
  --artifact-root fixtures/valid \
  --stage-dir target/stage \
  --upload-dir target/upload
```

成功后上传目录出现 `release.cdx.json`，暂存目录同时保留 `release.cdx.json` 与
`sbom-build.log`。失败时进程以非零码退出，输出形如 `SBOM-E1008: ...` 的稳定错误码，
且不会创建或写入上传目录。

## 测试

```bash
cargo test
```

二进制夹具由 `fixtures/valid/regenerate.sh` 再生成（需要 gcc/ar/gzip），再生成结果与
已提交夹具字节一致。
