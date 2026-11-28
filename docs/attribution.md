# 构建目标归因（Build Target Attribution）

安全扫描报告通常只给出二进制文件名（如 `payment`），开发人员无法直接定位
产出它的项目、Cargo/构建目标、链接命令和源文件。本工具读取**仓库内夹具**，
建立「产物 → 构建目标 → 链接命令 → 源文件」映射，并把报告中的每个问题归因到
具体项目与目标；当同一产物由多个目标生成时，冲突会被完整保留。

## 技术栈与边界

- Rust + Cargo 实现，直接依赖只有 `serde_json`、`sha2`、`object`。
- 只读取仓库根目录内的夹具：所有路径都经过规范化并校验包含关系，逃逸根目录
  的路径返回 `E2001`，输出文件同样不能写到仓库外。
- 不执行任何产物，不发起网络访问；`sha2` 计算 SHA-256，`object` 解析
  ELF/Mach-O/PE 的格式、架构与 GNU Build ID，并从调试段提取内嵌源路径。
- 错误码是公开契约，只允许追加，禁止重排或复用（见下）。

## 夹具布局

```text
fixtures/
├── build-manifest.json     # 项目 -> 目标 -> 产物/链接命令/源文件
├── security-report.json    # 仅知道产物名（可选 sha256/build_id）的扫描结果
├── projects/<project>/src/ # 构建目标对应的源文件
└── artifacts/<dir>/        # 真实编译的二进制产物
```

`build-manifest.json` 的每个目标包含：

- `project`：项目标识，如 `services/billing`
- `name` / `kind`：目标名与类型（`bin`、`cdylib` 等）
- `artifact`：仓库相对产物路径
- `link_command`：完整链接命令行
- `sources`：编译进该目标的源文件列表

## 归因规则

1. 以产物**基名**建立索引；同名产物汇聚为一个候选组。
2. 报告问题携带 `sha256` 或 `build_id` 时，在候选组中精确选择目标，状态为
   `resolved_by_hash`，同时保留全部候选。
3. 仅一个可行目标时直接归因为 `attributed`。
4. 多个目标同名且无法消歧时标记 `conflict`，保留全部候选并附 `E2005`。
5. 没有任何目标产出该产物、或产物文件缺失/无法解析时标记 `unattributed`，
   分别附 `E2002` 或 `E2006`。

两类冲突都会保留：

- `same-artifact-name-different-paths`：不同项目产出同名文件（如两个
  `payment`）。
- `duplicate-target-same-path`：两个目标声明同一个输出路径（同一产物由多个
  目标生成）。

## 稳定错误码

| 错误码 | 含义 |
| --- | --- |
| `E2001` | 夹具/输出路径逃逸仓库根目录 |
| `E2002` | 夹具文件不存在或不可读 |
| `E2003` | 夹具不是合法 JSON |
| `E2004` | JSON 缺少必填字段或字段类型错误 |
| `E2005` | 同一产物由多个构建目标生成（冲突） |
| `E2006` | 产物不是受支持的对象文件格式 |
| `E2007` | CLI 参数缺失、未知或格式错误 |

致命错误以 `{"error":{"code":...,"message":...}}` 写到标准错误，退出码 `2`；
可恢复的产物级问题进入报告内的 `errors` 数组，不中断整批归因。

## CLI

```bash
# 全量归因（默认读取 fixtures/ 下两份清单，报告打印到标准输出）
cargo run -- attribute

# 指定仓库根、清单路径与输出文件（输出必须位于仓库内）
cargo run -- attribute --root . \
  --manifest fixtures/build-manifest.json \
  --report fixtures/security-report.json \
  --output target/attribution-report.json

# 检查单个产物：哈希、Build ID、格式与内嵌源路径
cargo run -- inspect --root . --artifact fixtures/artifacts/gateway/gateway
```

## 报告结构

- `issues[]`：每个扫描问题带 `status`、`candidates`（全部候选跳转）与
  `attribution`（选中目标的项目、`target_id`、产物路径、链接命令、源文件、
  SHA-256、Build ID）。
- `artifact_index[]`：产物基名到全部目标的映射，含冲突标记、哈希、Build ID、
  内嵌源路径与产物级错误。
- `issue_counts`：各状态计数，便于平台侧汇总。
