# 企业身份管理控制台：SAML 元数据导入

单进程 Go 服务，用于导入企业 SAML 身份提供方元数据、维护签名证书信任窗口，并在证书到期后自动停用、向控制台展示影响范围。实现仅使用 Go 标准库。

## 运行

```bash
go run . -addr :8080 -data data/identity-state.json
```

也可以使用环境变量：

```bash
SAML_CONSOLE_ADDR=:8080 SAML_CONSOLE_DATA=data/identity-state.json go run .
```

浏览器打开 `http://localhost:8080/console`，粘贴元数据 XML 或选择 `.xml` 文件导入。

## 导入行为

- 从 `EntityDescriptor` 或 `EntitiesDescriptor` 读取第一个身份提供方。
- 解析 `entityID`、元数据 `validUntil`、`SingleSignOnService`、`SingleLogoutService` 和签名 `X509Certificate`。
- 同时解析证书自身的 `NotBefore` / `NotAfter`，只有当前处于有效期内的证书会被接受。
- 同一 `entityID` 再次导入时，旧证书不会立即删除；新旧有效证书形成重叠信任窗口。
- 旧证书到达 `NotAfter` 后自动标记为停用，不再接受；控制台展示受影响用户范围、SAML 能力、端点和已停用证书。
- 元数据超过 `validUntil` 时保留当前有效证书，但将配置标记为 `stale` 并提示重新导入。
- 状态保存为 JSON 文件，写入使用临时文件原子替换，权限为 `0600`。

## HTTP API

直接粘贴或上传 XML：

```bash
curl -X POST http://localhost:8080/api/v1/saml/metadata \
  -H 'Content-Type: application/xml' \
  --data-binary @idp-metadata.xml
```

通过 JSON 提交：

```bash
curl -X POST http://localhost:8080/api/v1/saml/metadata \
  -H 'Content-Type: application/json' \
  -d '{"metadata":"<EntityDescriptor ...>"}'
```

multipart 上传使用字段 `metadata` 或文件字段 `file`。查询配置与证书信任状态：

```bash
curl http://localhost:8080/api/v1/saml/configurations
curl 'http://localhost:8080/api/v1/saml/trust?entity_id=https%3A%2F%2Fidp.example.com&certificate_fingerprint=<sha256>'
```

## 验证

```bash
go test ./...
go vet ./...
go build ./...
```

测试覆盖元数据解析、新旧证书重叠、到期自动停用、状态持久化、控制台影响范围和三种导入格式。
