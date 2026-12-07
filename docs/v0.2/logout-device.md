# Web 后台登出与 Native 设备授权验收

Created: 2026-12-07T09:46:06+08:00\
Updated: 2026-12-07T18:56:33+08:00\
Status: complete\
Related: [Web 后台登出契约](../web-sign-in.md#receive-back-channel-logout)、[Native 设备授权契约](../device-authorization.md)、[浏览器验收准备](../../acceptance/README.md#run-the-browser-checks)

浏览器验收使用临时 CA 和锁定的 `oidc-provider` 9.16.0。脚本运行独立的 Web、Native 与 Resource 示例并通过公开 HTTP 端点验证行为。

## Web 后台登出

- 同一主体用两个浏览器会话登录，另一主体用第三个会话登录。在 issuer 端结束会话后，issuer 通过 HTTPS 向应用发送签名通知。要求 `sid` 的注册仅撤销匹配的会话。只含 `sub` 的通知注销同一注册下该主体的两个会话。两种情况都保留另一主体的会话。原应用 Cookie 留在浏览器中。
- 再次登录后，重投同一通知返回 200，新会话仍然有效。应用在同一个原子操作中撤销会话并记录 `(issuer, clientID, jti)`，收据保留到 `exp`。
- 将示例收据容量限制为 1。表满时下一条通知返回 400，目标会话仍有效。已有收据到期后重投原始通知返回 200，目标会话失效，其他会话保持原状。该场景等待 issuer 的两分钟 Logout Token 有效期。

## Native 设备授权

- 无回调地址的公开客户端展示验证 URI 和用户码。issuer 首先返回 `authorization_pending`。用户用另一个浏览器输入并核对用户码，同意授权后，CLI 读取四本书并请求撤销。用户拒绝和授权到期也各有单独场景。
- 另一个公开 API 消费者验证实际授予的 scope、正确资源 200、错误受众 401、缩窄刷新后权限不足 403，以及撤销后的内省 `active: false` 和资源 401。
- 黑盒脚本验证 OP 至少返回一次 `authorization_pending`，未批准的设备授权最终返回 `expired`。Go 虚拟时钟测试验证首轮等待、`slow_down`、拨号超时退避、响应超时、到期和取消的精确时序。Go 测试还覆盖设备授权响应校验。示例拒绝包含终端控制字符的展示字段。

从仓库根目录运行。

```sh
uv run --script acceptance/backchannel.py
uv run --script acceptance/device.py
go test -count=1 ./web ./internal/oidc ./native ./internal/oauthhttp
go -C examples/web test -count=1 ./...
go -C examples/native test -count=1 ./...
```
