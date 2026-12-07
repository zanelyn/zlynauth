# ZlynAuth

[English](README.md) | 简体中文

[![CI](https://github.com/zanelyn/zlynauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/zanelyn/zlynauth/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zanelyn/zlynauth.svg)](https://pkg.go.dev/github.com/zanelyn/zlynauth)
[![Go Version](https://img.shields.io/github/go-mod/go-version/zanelyn/zlynauth)](go.mod)
[![Version](https://img.shields.io/github/v/tag/zanelyn/zlynauth?sort=semver&label=version)](https://github.com/zanelyn/zlynauth/tags)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

[Web 登录指南](docs/web-sign-in.md) · [设备授权指南](docs/device-authorization.md) · [签名算法指南](docs/signing-algorithms.md) · [独立示例](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples) · [反馈](#反馈与安全) · [安全策略](SECURITY.md)

ZlynAuth 为 Go 应用提供 OpenID Connect 浏览器登录与登出、原生 OAuth 2.0 授权和资源访问令牌验证。应用自行选择可信身份提供方、账号、会话和授权规则。

## 核心特性

- **JOSE 与 JWKS 验签**使用 Go 标准库，支持十种非对称 JWS 算法（`RS256/384/512`、`ES256/384/512`、`PS256/384/512` 和 RFC 9864 `Ed25519`）。拒绝旧标识符 `EdDSA`。`resource` 包的生产代码无第三方依赖。
- **OAuth 与 OIDC 流程**包括授权码与 PKCE S256、RFC 9207 `iss` 校验、RP-Initiated Logout（GET 与表单 POST）、Back-Channel Logout 1.0、RFC 8252 回环登录、RFC 8628 设备授权和 RFC 8707 资源指示符。
- **资源授权**使用 RFC 9068 JWT 验证或 RFC 7662 内省。对于 HTTP MCP，发布 RFC 9728 受保护资源元数据，并在 `WWW-Authenticate` Bearer 质询的 `resource_metadata` 参数中指向该文档。[资源示例](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/resource/README.md)
- **凭据脱敏**使用 `zlynauth.Secret` 和支持脱敏的结果类型处理 JSON 编码和日志输出。

## 角色包一览

模块路径为 `github.com/zanelyn/zlynauth`。

| 导入路径 | 库提供的能力 | 应用侧职责 | 独立示例 |
| --- | --- | --- | --- |
| [`github.com/zanelyn/zlynauth`](https://pkg.go.dev/github.com/zanelyn/zlynauth) | 脱敏凭据包装类型 `Secret` 与强类型 `SigningAlgorithm` 常量 | 选择登记算法并妥善保管明文凭据。 | — |
| [`github.com/zanelyn/zlynauth/web`](https://pkg.go.dev/github.com/zanelyn/zlynauth/web) | 浏览器登录、身份验证、每标签 `ReturnTo`、RP-Initiated Logout 与 Back-Channel Logout 验签 | 绑定本地账号、管理会话、原子处理登出收据并校验跳转目标。 | [`examples/web`](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/web) |
| [`github.com/zanelyn/zlynauth/native`](https://pkg.go.dev/github.com/zanelyn/zlynauth/native) | 本机回环 PKCE 登录、设备授权流（`LoginDevice`）、[刷新](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/native/README.md#store-and-rotate-credentials)与撤销 | 打开浏览器或展示设备验证指令，并安全持久化凭据。 | [`examples/native`](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/native) |
| [`github.com/zanelyn/zlynauth/resource`](https://pkg.go.dev/github.com/zanelyn/zlynauth/resource) | JWT 验证或内省，要求 `aud` 包含配置的受众。提供 RFC 9728 资源元数据与 Bearer 质询 | 发布资源元数据、校验业务 scope 并执行访问控制。 | [`examples/resource`](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/resource) |

## 安装

要求 Go 1.27.4 或更高版本。

```sh
go get github.com/zanelyn/zlynauth@v0.2.0
```

## 快速上手（Web 客户端）

注册机密客户端并登记精确的 HTTPS 回调地址。启动时调用一次 `registerSignIn`，通过 HTTPS 提供 mux 中的路由。导入 `context`、`errors`、`net/http`、`os`、`github.com/zanelyn/zlynauth` 和 `github.com/zanelyn/zlynauth/web`。

```go
func registerSignIn(
	ctx context.Context,
	mux *http.ServeMux,
	admit func(http.ResponseWriter, *http.Request, web.CallbackResult),
) error {
	client, err := web.New(ctx, web.Config{
		Issuer:       "https://id.example.com",
		ClientID:     "my-web-app",
		ClientSecret: zlynauth.NewSecret(os.Getenv("OIDC_CLIENT_SECRET")),
		RedirectURI:  "https://app.example.com/callback",
	})
	if err != nil {
		return err
	}

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		err := client.Begin(w, r, web.LoginOptions{
			ReturnTo: zlynauth.NewSecret("projects"),
		})
		switch {
		case errors.Is(err, web.ErrTooManyTransactions):
			http.Error(w, "Too many pending sign-ins", http.StatusTooManyRequests)
		case err != nil:
			http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
		}
	})

	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		result, err := client.Callback(w, r)
		switch {
		case errors.Is(err, web.ErrAccessDenied):
			http.Error(w, "Sign-in declined", http.StatusForbidden)
		case errors.Is(err, web.ErrInvalidCallback):
			http.Error(w, "Sign-in rejected", http.StatusBadRequest)
		case errors.Is(err, web.ErrClientAuthenticationRejected):
			http.Error(w, "Sign-in unavailable", http.StatusInternalServerError)
		case err != nil:
			http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
		default:
			admit(w, r, result)
		}
	})
	return nil
}
```

在处理 `/login` 前执行登录限流。在 `admit` 中应用登录策略，将 `result.Identity.Issuer` 和 `result.Identity.Subject` 映射到本地账号。在设置会话 Cookie 前创建或轮换本地会话。如果处理后台登出，将 `result.SessionID` 与会话一起保存。跳转前将 `result.ReturnTo.Value()` 映射到允许的本地路由。[Web 登录指南](docs/web-sign-in.md#verified-identity-and-application-policy)

独立模块涵盖登录与登出、原生登录与凭据管理，以及受保护 API 请求。

- [Web 登录与联动/后台登出示例](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/web)
- [Native 回环 PKCE 与设备授权 CLI 示例](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/native)
- [受保护 API 资源服务示例](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/resource)

## 使用指南

- [Web 登录、UserInfo 与登出契约](docs/web-sign-in.md)
- [CLI 设备授权流指南](docs/device-authorization.md)
- [签名算法选择与 JWKS 发布约定](docs/signing-algorithms.md)
- [接入飞书、企业微信、微信或 GitHub](docs/upstream-login.md)

## 开发与贡献

本地开发需要 [`go.mod`](go.mod) 中指定的 Go 版本、Git 2.40 或更高版本、[Task 3.55.0](https://github.com/go-task/task/releases/tag/v3.55.0) 与 `go -C engineering tool format version` 指定的 [golangci-lint](https://github.com/golangci/golangci-lint/releases) 版本。

本地验证命令和竞态检测环境见 [POSIX shell](CONTRIBUTING.md#posix-shell) 和 [Windows PowerShell](CONTRIBUTING.md#windows-powershell)。

```sh
task check               # 检查底座、格式、架构边界、lint、模块 tidy、单测与构建
task fmt:check           # 检查 Go 格式化与文本规范
task check:staged        # 校验 Git 暂存区的精确字节
task hooks:install       # 安装可选本地 pre-commit Hook
task check:architecture  # 校验包边界与公开签名
task lint                # 校验架构边界并 lint 全部模块
task test                # 运行所有已登记模块的单测
task test:race           # 开启竞态检测运行全部模块单测
task build               # 编译全部已登记模块的包与命令
```

共享 Go 工程工具与开发规范统一维护在 [`zanelyn/go-foundation`](https://github.com/zanelyn/go-foundation)，并通过 `engineering/go.mod` 与 `engineering/foundation.lock` 固定版本。

- [贡献指南](CONTRIBUTING.md)
- [项目架构与发布流程](docs/architecture.md)
- [工程规范](AGENTS.md)
- [Go 包与文件边界](docs/development/structure.md)
- [格式化与验证说明](docs/development/verification.md)
- [Git 与发布规范](docs/development/git.md)
- [文档规范](docs/AGENTS.md)
- [黑盒与消费者验收命令](acceptance/README.md)
- [应用侧登录设计决策（简体中文）](docs/project/decisions/application-sign-in.md)
- [发布检查清单](docs/v0.2/public-candidate.md)

## 反馈与安全

- 报告缺陷：[提交 Bug Report](https://github.com/zanelyn/zlynauth/issues/new?template=bug_report.yml)
- 建议功能或新 RFC：[提交 Feature Request](https://github.com/zanelyn/zlynauth/issues/new?template=feature_request.yml)
- 上报安全漏洞：**请勿创建公开 Issue。** 请遵循[安全策略](SECURITY.md)通过 [GitHub Security Advisories](https://github.com/zanelyn/zlynauth/security/advisories/new) 私密上报。

## 许可证

Copyright 2026 zanelyn

采用 [Apache License 2.0](LICENSE)（Apache-2.0）许可协议。第三方测试向量的署名与适用条款见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
