# 本地 TLS 网关：证书库存与到期提醒

证书文件分散在多个目录、运维只能靠日历提醒的场景下，本服务提供统一的
证书库存页，按域名汇总每份证书的签发者、到期时间、链完整性和当前使用
状态，并支持按到期日筛选。证书文件被替换但网关配置未重载时，页面会明确
标记“不一致”。

技术栈仅使用 Go 1.24 标准库：`crypto/tls`、`crypto/x509`、`net`
（`net/http`、`tls.Listen`），无任何第三方依赖，所有证书夹具均在本地生成。

## 快速开始

```bash
# 1. 生成本地 PKI 夹具（根 CA、中间 CA、5 份叶子证书，分布在两个目录）
go run ./cmd/genfixtures -out .

# 2. 启动 TLS 网关与证书库存管理服务
go run ./cmd/gateway -config configs/gateway.json -admin 127.0.0.1:8080

# 3. 打开库存页
open http://127.0.0.1:8080/certificates/
```

## 库存页能力

- 列表字段：域名（SAN/CN）、签发者、到期时间、剩余天数、链完整性、
  当前使用状态、证书路径与 SHA-256 指纹。
- 到期筛选：
  - `expiringBefore=YYYY-MM-DD`：到期日早于指定日期。
  - `expiringWithinDays=N`：N 天内到期（不含已过期项）。
  - `includeExpired=1`：同时展示已过期证书。
  - HTML 页面顶部有对应筛选表单，JSON API 复用同一套参数。
- 汇总卡片：已过期、30 天内到期、替换后未重载、链不完整的数量。
- 一键重载：页面按钮或 `POST /certificates/reload`，让网关重新读取
  证书文件并刷新运行时指纹。

## 使用状态语义

| 状态 | 含义 |
| --- | --- |
| `active` | 配置引用该文件，且网关运行中加载的叶子与磁盘文件指纹一致 |
| `stale-not-reloaded` | 配置引用该文件，但磁盘叶子指纹与网关实际加载的不一致——文件已替换、配置未重载 |
| `unused` | 文件存在于证书目录，但没有任何虚拟主机配置引用它 |
| `unknown` | 配置引用该文件，但运行时注册表中没有对应域名的加载记录 |

不一致检测通过对比两份 SHA-256 指纹实现：库存扫描实时读取磁盘证书，
运行时注册表（`internal/runtime`）记录网关 `tls.Certificate` 中实际
加载的叶子 DER 指纹。

## 模拟“替换未重载”

```bash
# 网关保持运行，仅替换 api.localtls.dev 的证书与私钥
go run ./cmd/genfixtures -out . -rotate
curl -s http://127.0.0.1:8080/api/certificates/ | grep stale-not-reloaded

# 重载后状态恢复为 active
curl -X POST http://127.0.0.1:8080/certificates/reload
```

## 夹具场景

`cmd/genfixtures` 生成的本地夹具覆盖：

- `www.localtls.dev`：完整链，60 天后到期。
- `api.localtls.dev`：完整链，20 天后到期；`-rotate` 可触发未重载场景。
- `expired.localtls.dev`：完整链但已过期（链完整性与到期状态分开评估）。
- `brokenchain.localtls.dev`：仅叶子 PEM，缺少中间证书与根证书。
- `orphan.localtls.dev`：未被任何虚拟主机引用的孤立证书。

## 代码结构

```
cmd/gateway/        主程序：TLS 监听 + 库存管理 HTTP 服务
cmd/genfixtures/    本地 PKI 与证书夹具生成器
internal/certstore/ 文件扫描、PEM 解析、链完整性评估
internal/config/    网关 JSON 配置与域名→证书绑定
internal/runtime/   运行时叶子指纹注册表
internal/inventory/ 库存组装、使用状态判定、到期筛选
internal/gateway/   SNI TLS 网关、库存页/JSON API/重载接口
internal/testcert/  本地 CA 与叶子证书签发（夹具与测试共用）
```

## 测试

```bash
go test ./...
```

测试覆盖：多目录扫描与链完整性（完整/缺中间证书/无法解析/已过期但链完整）、
四种使用状态判定、到期筛选边界、替换未重载→重载恢复的完整流程，以及基于
`crypto/tls` 的真实 SNI 握手验证。
