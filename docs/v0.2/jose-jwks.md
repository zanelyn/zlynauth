# JOSE、JWKS 与 Ed25519 验收

Created: 2026-12-07T09:46:06+08:00\
Updated: 2026-12-07T10:26:28+08:00\
Status: complete\
Related: [算法与密钥发布约定](../signing-algorithms.md)、[浏览器验收准备](../../acceptance/README.md#run-the-browser-checks)

Web 按客户端登记验证 ID Token，默认使用 RS256。资源 JWKS 模式的默认算法策略允许库支持的十种算法。验收分别覆盖独立提供方签发的令牌和标准发布的测试向量。

## Chromium 与独立 issuer

锁定的 `oidc-provider` 9.16.0 在 JWKS 发布 RSA 和 Ed25519 公钥，向明确登记 Ed25519 的 Web 客户端签发 ID Token 和签名 UserInfo。浏览器完成登录后，回调返回由 UserInfo 单独提供的随机姓名。同一枚 issuer 签发的 RFC 9068 `at+jwt` 访问令牌在默认策略和仅允许 Ed25519 的资源端点都返回 200，在仅允许 RS256 的端点返回 401 与 `invalid_token`。

## 签名与哈希向量

| 向量来源 | 检查 |
| --- | --- |
| [RFC 7515 A.2–A.4](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-A.2) | 验证 RS256、ES256、ES512 的原始签名。P-521 向量包含带前导零的坐标和签名分量。 |
| 项目生成的 [PS384 样本](../../internal/jwks/testdata/standards.json) | Node.js 22.23.4 使用进程内存中临时生成的 2048 位 RSA 密钥、SHA-384 与 48 字节盐，对 `{"fixture":"zlynauth-ps384"}` 签名并使用导出的公钥验签。Go 测试读取固定的公钥与 JWS，验证原始签名并拒绝被改动的签名。 |
| [RFC 7638 §3.1](https://www.rfc-editor.org/rfc/rfc7638.html#section-3.1)、[RFC 8037 附录 A](https://www.rfc-editor.org/rfc/rfc8037.html#appendix-A) | 核对 RSA 和 OKP 公钥的 SHA-256 指纹，确认拒绝旧算法名 `EdDSA` 的 JWS。 |
| [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1)、[JOSE 曲线历史草案 A.5](https://datatracker.ietf.org/doc/html/draft-ietf-jose-cfrg-curves-00#appendix-A.5) | 验证五条 Ed25519 原语向量和带 `alg=Ed25519` 的完整 compact JWS。算法名见 [RFC 9864 §2.2](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2)。 |
| [OpenID Token Hash 指南 draft 00 表 2](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0-00.html#table-2) | 使用示例访问令牌的 ASCII 字节计算 SHA-512，核对左 32 字节的无填充 base64url 编码。 |

Go 测试另覆盖公钥与证书一致性、Ed25519 公钥点编码及小阶点拒绝、选钥、缓存过期、并发刷新、取消、受众和令牌用途。混合阶公钥仍可能通过导入检查。[JWKS 向量测试](../../internal/jwks/standards_test.go) · [Ed25519 公钥测试](../../internal/jwks/ed25519_key_test.go) · [令牌哈希测试](../../internal/oidc/hash_vector_test.go)

从仓库根目录运行。

```sh
uv run --script acceptance/ed25519.py
go test -count=1 ./internal/jwks ./internal/oidc ./web ./resource
```

其余标准测试向量的作者、原始出处及使用条款见[第三方声明](../../THIRD_PARTY_NOTICES.md)。
