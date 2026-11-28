# 20261128

Repository initialized for 20261128.

## rpath-risk: 动态库路径风险面板

发布制品管理平台的动态库路径风险扫描器。解析 ELF 制品的 `RPATH`、
`RUNPATH`、`$ORIGIN` 与 `DT_NEEDED` 依赖链，按加载器优先级列出搜索目录
及其来源（自身 RPATH、祖先 RPATH、RUNPATH、系统默认目录），并对照
允许目录配置产出风险报告。

### 使用

```sh
cargo run -- scan --root fixtures/elf/bundle --config fixtures/config/allowed_dirs.json
```

- `--root`：待扫描的制品目录（只读取该目录内文件）。
- `--config`：允许目录配置（JSON）。`allowed_dirs` 支持 `$ORIGIN`，
  按每个制品自身位置展开；`system_libs` 列出基础系统库，不纳入
  缺失依赖检查。
- `--output`：报告输出路径，缺省打印到 stdout。

### 风险码（稳定，勿改名）

| 代码 | 含义 |
| --- | --- |
| `DLR-EMPTY-PATH` | RPATH/RUNPATH 含空路径项，加载器会搜索进程工作目录 |
| `DLR-RELATIVE-PATH` | 相对路径搜索目录 |
| `DLR-DIR-NOT-ALLOWED` | 搜索目录不在允许列表内 |
| `DLR-MISSING-DEP` | 直接依赖未随制品发布 |

### 错误码与退出码（稳定，勿改名）

| 代码 | 退出码 | 含义 |
| --- | --- | --- |
| `DLE-IO` | 2 | 制品读取失败 |
| `DLE-PARSE` | 2 | 非 ELF 或解析失败 |
| `DLE-CONFIG` | 2 | 配置无效 |
| `DLE-USAGE` | 64 | 命令行用法错误 |

扫描成功时退出码为 0（无风险）或 1（发现风险）。

### 夹具

`fixtures/elf/bundle` 下的 ELF 夹具由 `fixtures/elf/gen_fixtures.sh`
生成（需要 `cc`），覆盖空路径项、相对路径、`$ORIGIN` 逃逸、
多级依赖（app → libmid → libleaf）与缺失依赖。测试只读取仓库内夹具：

```sh
cargo test
```
