# 测试夹具（只读）

`store-alpha/` 是一个完整的本地制品仓库夹具：

- `catalog.json`：三个渠道 `stable` / `beta` / `canary` 的下载入口。
  `app@1.0.0` 在 stable 与 beta，`app@1.1.0` 仅在 beta。
- `packages/app/<version>/app-bin`：由 `rustc` 生成的真实 ELF64 可执行文件，
  带 GNU build-id，供 `object` 解析与 `sha2` 哈希。
- `SHA256SUMS`：两个制品的预期 SHA-256，供测试比对。
- `quarantine/`、`recovery/requests/`、`recovery/decisions/`：空目录，
  测试运行后在副本中写入隔离与恢复记录。

约束：测试与库代码**只读取本目录**。集成测试通过 `tests/common/mod.rs`
把整个夹具复制到系统临时目录后再操作，夹具本身永远不被修改。
