# v0.2.0 发布检查清单

Created: 2026-12-07T09:47:00+08:00\
Updated: 2026-12-07T17:19:43+08:00\
Status: approved\
Related: [发布流程](../architecture.md#releases)、[独立消费者与浏览器验收](../../acceptance/README.md)

首个公开版本的模块路径为 `github.com/zanelyn/zlynauth`，版本为 `v0.2.0`。

场景记录见 [Web 登录](web-sign-in.md)、[原生授权与资源验票](native-resource.md)、[JOSE、JWKS 与 Ed25519](jose-jwks.md)、[后台登出与设备授权](logout-device.md)。

## 发布前

1. 从公开仓库干净检出候选根提交并记录完整 SHA。用同一提交运行以下验收并记录命令、环境和实际结果。
   - 在 `GOWORK=off` 下运行 `task check`、`task test:race`，确认五个模块的 `go mod tidy -diff` 检查通过。
   - 运行五个浏览器验收脚本 `run.py`、`catalog.py`、`ed25519.py`、`backchannel.py` 和 `device.py`。Web 的 `--external` 入口也可用于预先注册的 issuer 和客户端。[浏览器验收命令](../../acceptance/README.md#run-the-browser-checks)
   - 核对同一完整 SHA 的 CI 运行。记录 Ubuntu 质量门禁与竞态检测、独立消费者检查、原生 Windows 和 macOS 检查的结果及运行链接。CI 运行 `python acceptance/consumer.py --revision HEAD`，从该提交构建本地代理的合成版本 `v0.0.0-ci.g<SHA>`。将它的 `h1` 随合成版本记录。[CI 工作流](../../.github/workflows/ci.yml)
2. 从验收提交制作完整源码 ZIP 和版本为 `v0.2.0` 的 Go 模块 ZIP。确认源码 ZIP 包含根模块、三个示例、工程模块、公开文档与根许可证。检查模块 ZIP 中的根许可证、公开包和嵌套模块边界。记录两个归档的 SHA-256。
3. 使用临时候选代理运行 `python acceptance/consumer.py v0.2.0`。仅为本次未发布版本检查设置 `GONOSUMDB=github.com/zanelyn/zlynauth`，并记录三个示例解析到的同一 `github.com/zanelyn/zlynauth@v0.2.0` 模块 `h1`。[v0.2.0 候选代理设置](https://github.com/zanelyn/zlynauth/blob/v0.2.0/acceptance/README.md#independent-go-consumers)

复验完整源码 ZIP 时，在解包目录运行 `git init` 后重新执行本地质量检查。空仓库即可让格式检查枚举解包后的文件。

## 发布后

从公开仓库的正式 `v0.2.0` 标签干净检出。用 `git rev-parse HEAD` 核对发布前记录的根提交 SHA。在该检出中，以新模块缓存通过公共 Go 代理和校验数据库验证正式版本。在线消费者脚本会创建临时空缓存。

```sh
git clone --branch v0.2.0 --single-branch https://github.com/zanelyn/zlynauth.git zlynauth-v0.2.0
cd zlynauth-v0.2.0
git rev-parse HEAD
GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GONOSUMDB=none \
  python acceptance/consumer.py v0.2.0
```

核对三个消费者解析到的正式 `h1` 与发布前同一模块路径、同一版本的候选 `h1` 一致。在 GitHub Release 中记录发布提交的完整 SHA、CI 运行链接和正式版本的 `h1`。
