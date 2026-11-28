# 20261128

Repository initialized for 20261128.

## release-gate：多目标加固门禁

发布制品管理平台的发布门禁。发布包通常同时包含可执行文件、共享库和静态库，
本工具按目标类型分别检查 PIE、NX、RELRO、BIND_NOW 和符号证据（stack-protector /
FORTIFY 符号）。无法确认的属性输出 `unknown`，且不计为通过；任一必需目标不达标
即阻止发布，并在 HTML 页面中列出具体文件。

### 用法

```sh
cargo run -- check <package-dir> [--json report.json] [--html report.html]
```

### 目标类型与必需检查

- `executable`：PIE、NX、RELRO、BIND_NOW、符号证据全部为必需。
- `shared-library`：NX、RELRO、BIND_NOW、符号证据为必需；PIE 仅作报告。
- `static-library`：仅符号证据为必需；链接期属性输出 `unknown`（不适用）。

### 退出码（稳定契约，不得变更）

- `0`：全部必需目标达标
- `10`：门禁失败，报告中列出阻止发布的文件
- `20`：命令行用法错误
- `30`：发布包不可读或目标无法解析
- `40`：报告文件写入失败

### 测试

测试只读取仓库内夹具。夹具由源码生成：

```sh
sh fixtures/build.sh   # 生成 fixtures/bin 下的各加固等级样本
cargo test
```
