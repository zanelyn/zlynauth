# Third-party notices

## JOSE examples from the IETF

[standards.json](internal/jwks/testdata/standards.json) contains the following IETF Code Components. The examples retain the public key members and the signed octets or expected thumbprint.

| Source | Authors and year | Test data |
| --- | --- | --- |
| [RFC 7515, Appendices A.2–A.4](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-A.2) | Michael B. Jones, John Bradley and Nat Sakimura, 2015 | RS256, ES256 and ES512 public JWKs and compact signatures |
| [RFC 7638, Section 3.1](https://www.rfc-editor.org/rfc/rfc7638.html#section-3.1) | Michael B. Jones and Nat Sakimura, 2015 | RSA public JWK and SHA-256 thumbprint |
| [RFC 8037, Appendices A.2–A.4](https://www.rfc-editor.org/rfc/rfc8037.html#appendix-A.2) | Ilari Liusvaara, 2017 | Ed25519 public JWK, SHA-256 thumbprint and compact signature with the legacy `EdDSA` header. The [JWK wire tests](internal/jwks/key_wire_test.go) also use the public JWK and modified encodings. |
| [draft-ietf-jose-cfrg-curves-00, Appendices A.2, A.4–A.5](https://datatracker.ietf.org/doc/html/draft-ietf-jose-cfrg-curves-00#appendix-A.2) | Ilari Liusvaara, 2015 | Ed25519 public JWK and compact signature with the `Ed25519` header from this historical Internet-Draft |

The project generated the PS384 example in the same file with Node.js. It is covered by the [project license](LICENSE).

### IETF Trust Revised BSD License

These IETF Code Components carry the Revised BSD License in Section 4.c. The Trust corrected the earlier label "Simplified BSD License" in 2021. [Trust Legal Provisions 5.0](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/) · [IETF Trust correction](https://trustee.ietf.org/about/announcements/a-clerical-correction-to-the-ietf-trust-legal-provisions-5-0/)

Copyright (c) 2015, 2017 IETF Trust and the persons identified as authors of the code. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

- Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
- Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Ed25519 test vectors from the IRTF

[rfc8032.json](internal/jwks/testdata/rfc8032.json) contains the public keys, messages and signatures for all five tests in Section 7.1 of RFC 8032 by Simon Josefsson and Ilari Liusvaara. Tests 1, 2, 3 and 1024 also appear in the original public-domain Ed25519 data by Daniel J. Bernstein, Niels Duif, Tanja Lange, Peter Schwabe and Bo-Yin Yang. The Libgcrypt test data cited in the RFC credit that source and record its public-domain status. The fifth test, `SHA(abc)`, is reproduced from the RFC. [RFC 8032, Section 7.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1) · [Libgcrypt test data and source attribution](https://github.com/gpg/libgcrypt/blob/master/tests/t-ed25519.inp)

The IRTF stream permits reuse and derivative works with attribution. RFC 8032 carries the IETF Trust's alternate-stream notice under Sections 8.c and 8.g of the Trust Legal Provisions. [IRTF publication rules, Section 3](https://www.rfc-editor.org/rfc/rfc5743.html#section-3) · [Trust Legal Provisions 5.0](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/)

Copyright (c) 2017 IETF Trust and the persons identified as the document authors. All rights reserved.

This document is subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents (http://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document.

## OpenID Foundation token hash example

Copyright (c) 2026 The OpenID Foundation.

The example access token and expected Ed25519 `at_hash` in [hash_vector_test.go](internal/oidc/hash_vector_test.go) come from Section 3 and Table 2 of the OpenID Foundation's *OpenID Connect Token Hash Algorithm Implementer's Guide 1.0*, draft 00, by Filip Skokan. Appendix A permits reproduction and derivative use for specification development and implementation with attribution. This attribution does not imply OpenID Foundation endorsement. [Example and Table 2](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0-00.html#section-3) · [Appendix A, Notices](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0-00.html#appendix-A)
