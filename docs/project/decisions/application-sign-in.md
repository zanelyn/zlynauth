# ZlynAuth 应用侧登录的职责与验收

Created: 2026-12-03T14:14:46+08:00\
Updated: 2026-12-08T15:08:30+08:00\
Status: approved\
Related: [角色包一览](../../../README.zh-CN.md#角色包一览)、[Web 客户端契约](../../web-sign-in.md)

## 职责分工

| 参与方 | 职责 |
| --- | --- |
| 部署方 | 选择可信的 HTTPS issuer，登记机密客户端和精确回调地址，配置凭据和所需 scope。 |
| 身份提供方 | 认证用户、处理选账号和同意请求，签发令牌并公布验签密钥。 |
| ZlynAuth | 每个 Web 客户端信任一个 issuer。库负责发现、浏览器绑定、PKCE 换码和 ID Token 验证，向应用交付经过验证的身份。 |
| 应用 | 用 `(issuer, subject)` 绑定本地账号，决定是否接纳登录、回到哪个页面，以及会话期限和业务权限。邮箱、昵称和头像可用于展示。 |

## 浏览器与会话

每个标签页的 GET 请求通过 `Begin` 保存登录事务。应用写入自己的响应头和 Cookie，再用 `LoginRedirect.Redirect` 将浏览器交给身份提供方。`Callback` 消费匹配的事务，返回外部身份和应用提交的 `AppData` 原始字节。应用可在这 1,024 字节内保存本次登录的路由标识或会话关联信息，并在跳转前校验目标。应用在账号获准后建立会话。同一浏览器中取消一次换号，可以保留原会话。示例允许同批匿名登录在身份和 OP 会话均匹配时完成，冲突的回调返回 HTTP 409。检出目录中的 `examples/web/README.md` 介绍了多标签页登录。

默认事务存储在进程内。多个实例要处理彼此的回调时，需共享支持原子消费的存储。v0.3.0 使用 v2 事务命名空间；部署切换时可安排旧登录完成，或让用户重新开始登录。撤回登记后，共享存储和会话写入都须拒绝旧代次，再次启用该登记时使用新代次。[共享登录事务](../../web-sign-in.md#shared-pending-transactions)

本地退出由应用结束会话。联动退出将浏览器交给身份提供方。联动退出返回时，`ParseLogoutReturn` 解析登记的回跳请求。应用保管并比对返回的 state。后台登出时，`VerifyBackChannelLogout` 验证 POST 请求并返回带 `ClientID` 的事件。应用在同一事务中撤销匹配会话并记录通知回执。[联动退出](../../web-sign-in.md#local-and-provider-logout) · [后台登出](../../web-sign-in.md#receive-back-channel-logout)

## 原生客户端和资源服务

原生客户端使用单独登记的公开客户端，通过系统浏览器与本机回环回调或设备授权取得凭据。应用保存和恢复访问令牌的实际授权范围。刷新时可用 `RefreshOptions.Scopes` 单独指定本次请求范围。资源服务通过 `ParseBearerHeader` 解析请求头，验证令牌的受众。应用检查操作所需的 scope，并执行业务授权。HTTP MCP 服务可使用受保护资源元数据和 Bearer 质询公布授权服务器。示例分别位于 `examples/native/` 和 `examples/resource/`。[MCP 授权服务器发现](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)

## 验收

v0.2 的[Web 登录验收](../../v0.2/web-sign-in.md)覆盖多标签、换号和切换 issuer 后的账号绑定。[后台登出与设备授权](../../v0.2/logout-device.md)覆盖按会话或主体登出、通知重投和设备同意流程。[原生授权与资源验票](../../v0.2/native-resource.md)覆盖回环登录、受众和 scope。接入外部身份提供方时，可用同一 Web 示例验证实际登记。[验收入口](../../../acceptance/README.md#run-the-browser-checks)
