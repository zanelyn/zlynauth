# Native 授权与资源验票

Created: 2026-12-07T09:46:06+08:00\
Updated: 2026-12-07T10:01:32+08:00\
Status: complete\
Related: [Native 示例](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/native/README.md)、[资源服务器示例](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/resource/README.md)、[设备授权验收](logout-device.md)

验收在 `GOWORK=off` 下分别构建书目 CLI 和资源服务器。锁定的 `oidc-provider` 9.16.0 与书目服务使用临时 HTTPS 证书。

- 无凭据访问书目返回 401。Bearer 质询指向可访问的资源元数据，元数据公布资源 URI、issuer、`catalog:read` 和 Bearer 请求头传输方式。
- Chromium 显示 `catalog:read` 并完成同意。CLI 使用 PKCE S256 及带临时端口的 IPv4 回环回调换取面向该书目的访问令牌。认证内省成功，书目接口返回四本书，CLI 输出 `4 books`，撤销端点返回 200。
- 资源服务在 JWKS 和认证内省两种模式下分别使用真实 issuer 签发的令牌验票。正确受众与权限返回 200，其他资源的受众返回 401 及 `invalid_token`，缺少 `catalog:read` 返回 403 及 `insufficient_scope`。

按[浏览器验收准备](../../acceptance/README.md#run-the-browser-checks)安装依赖，在仓库根目录运行。

```sh
uv run --script acceptance/catalog.py
go test -count=1 ./native ./resource
```
