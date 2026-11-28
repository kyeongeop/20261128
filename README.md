# 20261128

Repository initialized for 20261128.

## 可重复构建对比（repro-compare）

发布制品管理平台的可重复构建对比工具：同一提交在两台构建机上的产物，
比较文件集合、大小、SHA-256 摘要与已知可变元数据，并把差异分类为
**源码差异**、**工具链差异**、**已知可变元数据** 与 **未解释差异**。
管理员可以在例外文件中对某类差异建立带过期时间的例外；过期例外不再生效。

### 用法

```sh
cargo run -- compare \
  --left fixtures/build-a \
  --right fixtures/build-b \
  --exceptions fixtures/exceptions.json \
  --out report
```

输出：

- `report/comparison.json` — 机器可读报告（`schema_version: 1`）
- `report/index.html` — 可重复构建对比页

退出码：`0` 所有差异均被生效中的例外覆盖；`1` 仍有未覆盖差异；`2` 运行错误。

### 分类规则

- 文件仅出现在一侧 → 源码差异
- 内容相同但权限位不同、ELF 差异仅位于 `.note.gnu.build-id`、
  文本差异行全部命中时间戳/构建路径模式 → 已知可变元数据
- ELF `.comment` 生产者串不同，或清单记录的工具链不同 → 工具链差异
- 其余 → 未解释差异

### 例外文件

```json
{ "exceptions": [ {
  "id": "EXC-0001", "category": "toolchain", "path_pattern": "bin/*",
  "reason": "...", "created_by": "admin@example.com",
  "expires_at": "2027-06-01T00:00:00Z"
} ] }
```

`category` 取值：`source` / `toolchain` / `volatile_metadata` / `unexplained`；
`path_pattern` 支持 `*`（任意后缀）与 `?`（单字符）；`expires_at` 为 RFC 3339，
过期后例外不再生效并列入报告的“已过期”区。

### 稳定错误码

以下错误码属于平台契约，不得重新编号或改义：

| 代码 | 含义 |
| --- | --- |
| E1001 | 命令行参数无效 |
| E1002 | 夹具根目录缺失或不是目录 |
| E1003 | 夹具内文件无法读取或哈希 |
| E1004 | 构建清单缺失或格式错误 |
| E1005 | 例外文件格式错误 |
| E1006 | 报告写入失败 |

### 夹具

`fixtures/` 内存放两套模拟构建产物（`build-a`、`build-b`）与例外文件，
工具只读取仓库内夹具。重新生成：`fixtures/generate.sh`（需要 gcc、objcopy）。

测试：`cargo test`。
