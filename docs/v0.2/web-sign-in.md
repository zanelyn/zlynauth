# Web 登录验收

Created: 2026-12-07T09:46:06+08:00\
Updated: 2026-12-07T17:19:59+08:00\
Status: complete\
Related: [Web 客户端契约](../web-sign-in.md)、[浏览器验收准备](../../acceptance/README.md#run-the-browser-checks)、[后台登出验收](logout-device.md)

浏览器验收使用锁定的 `oidc-provider` 9.16.0。两个独立配置的 HTTPS issuer 各自持有签名密钥。验收将同一个 Web 示例程序依次连到两个 issuer，使用机密客户端、精确回调地址和 PKCE S256。

| 场景 | 验证结果 |
| --- | --- |
| 独立登录事务 | 两个标签分别授权，拒绝一笔后另一笔仍可完成。从 Projects 和 Settings 发起的两次登录按相反顺序完成，各自回到原页面。 |
| 应用会话 | 取消换号保留原会话。换号和本地退出更新同一浏览器的标签，另一个浏览器的独立会话保持有效。 |
| 身份提供方登出 | 本地退出或在 issuer 取消登出后，可复用 SSO。以 GET 或表单 POST 确认身份提供方登出后，原浏览器需要重新输入凭据，另一个浏览器的应用和身份提供方会话仍然有效。GET 省略 ID Token hint，POST 在表单中发送。 |
| 更换 issuer | 同一程序重启切换到另一个 issuer 后拒绝旧 issuer 的待处理回调。新 issuer 只签发所需身份声明也可以登录。该 issuer 未公布登出端点，应用仍可完成本地退出。 |

从仓库根目录运行浏览器验收和相关 Go 测试。

```sh
uv run --script acceptance/run.py
go test -count=1 ./web ./internal/oidc
go -C examples/web test -count=1 ./...
```

浏览器验收使用示例的进程内会话存储。Go 测试另覆盖浏览器绑定、单次消费和不同注册共享事务存储时的隔离。持久化事务的代次撤回和存储要求见 [Web 客户端契约](../web-sign-in.md#shared-pending-transactions)。

2026-12-07 复验：两个 issuer 为 Alice 签发了相同的随机 `sub`。同一 Web 程序在第一个 issuer 下将她映射到 `primary-alice`，在第二个 issuer 下映射到 `secondary-alice`。
