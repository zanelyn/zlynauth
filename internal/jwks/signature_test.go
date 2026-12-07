package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
)

const claims = `{"sub":"subject"}`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func serve(f roundTripFunc) *Set {
	return New(&http.Client{Transport: f}, "https://issuer.example/keys")
}

func response(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/jwk-set+json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func serveKeys(keys string) *Set {
	return serve(func(*http.Request) (*http.Response, error) { return response(keys), nil })
}

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func document(t *testing.T, keys ...josetest.Key) string {
	t.Helper()
	raw, err := json.Marshal(josetest.KeySet{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func signed(t *testing.T, alg zlynauth.SigningAlgorithm, key crypto.Signer, kid, typ string) string {
	t.Helper()
	header := map[string]any{}
	if typ != "" {
		header["typ"] = typ
	}
	if kid != "" {
		header["kid"] = kid
	}
	return josetest.Sign(t, string(alg), key, header, []byte(claims))
}

func TestSigningAlgorithms(t *testing.T) {
	t.Parallel()
	rsaPrivate := rsaKey(t)
	_, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	matrix := []struct {
		alg zlynauth.SigningAlgorithm
		key crypto.Signer
	}{
		{zlynauth.RS256, rsaPrivate}, {zlynauth.RS384, rsaPrivate}, {zlynauth.RS512, rsaPrivate},
		{zlynauth.PS256, rsaPrivate}, {zlynauth.PS384, rsaPrivate}, {zlynauth.PS512, rsaPrivate},
		{zlynauth.ES256, ecKey(t, elliptic.P256())}, {zlynauth.ES384, ecKey(t, elliptic.P384())},
		{zlynauth.ES512, ecKey(t, elliptic.P521())}, {zlynauth.Ed25519, edPrivate},
	}
	algs := Algorithms()
	if len(algs) != len(matrix) {
		t.Fatalf("got %d supported algorithms", len(algs))
	}
	algs[0] = "modified"
	if slices.Contains(Algorithms(), algs[0]) || Supported(algs[0]) {
		t.Fatal("algorithm defaults share mutable state")
	}
	for _, tc := range matrix {
		t.Run(string(tc.alg), func(t *testing.T) {
			if !Supported(tc.alg) {
				t.Fatal("algorithm missing from defaults")
			}
			set := serveKeys(document(t, josetest.Key{Key: tc.key.Public(), KeyID: "signer", Algorithm: string(tc.alg), Use: "sig"}))
			token := signed(t, tc.alg, tc.key, "signer", "at+jwt")
			payload, err := set.Verify(t.Context(), token, []zlynauth.SigningAlgorithm{tc.alg}, AccessToken)
			if err != nil || string(payload) != claims {
				t.Fatalf("verification returned %q, %v", payload, err)
			}
			if _, err := set.Verify(t.Context(), token, nil, AccessToken); !errors.Is(err, ErrInvalid) {
				t.Errorf("disabled algorithm returned %v", err)
			}
		})
	}
}

func TestProtectedHeaders(t *testing.T) {
	t.Parallel()
	sig := base64.RawURLEncoding.EncodeToString(make([]byte, 256))
	set := serve(func(*http.Request) (*http.Response, error) {
		t.Error("invalid header triggered key retrieval")
		return nil, ErrUnavailable
	})
	for _, header := range []string{
		`{}`, `{"alg":"none"}`, `{"alg":"HS256"}`, `{"alg":"EdDSA"}`, `{"alg":"rs256"}`,
		`{"alg":"RS256","alg":"RS256"}`, `{"alg":"RS256","typ":null}`, `{"alg":"RS256","kid":null}`,
		`{"alg":"RS256","kid":12}`, `{"alg":"RS256","kid":""}`, `{"alg":"RS256","crit":null}`,
		`{"alg":"RS256","crit":[]}`, `{"alg":"RS256","b64":false}`, `{"alg":"RS256","b64":"true"}`,
		`{"alg":"RS256","b64":null}`, `{"alg":"RS256","b64":true,"crit":["b64","b64"]}`,
		`{"alg":"RS256","crit":["b64"]}`, `{"alg":"RS256","crit":["extension"],"extension":true}`,
		`{"alg":"RS256","typ":"application/AT+JWT"}`,
		`{"ALG":"RS256"}`, `{"alg":"RS256","a\u006cg":"RS256"}`,
		`{"alg":"RS256","extension":{"x":0,"\u0078":1}}`,
		"{\"alg\":\"RS256\",\"kid\":\"\xff\"}", `{"alg":"RS256","kid":"\ud800"}`,
	} {
		token := base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30." + sig
		if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
			t.Errorf("header %s returned %v", header, err)
		}
		if _, err := LogoutHintPayload(token); !errors.Is(err, ErrInvalid) {
			t.Errorf("logout hint header %s returned %v", header, err)
		}
	}
	for _, token := range []string{
		`{"protected":"eyJhbGciOiJSUzI1NiJ9","payload":"e30","signature":"AA"}`,
		"eyJhbGciOiJSUzI1NiJ9.." + sig, "eyJhbGciOiJSUzI1NiJ9.e30.", "eyJhbGciOiJSUzI1NiJ9.e30." + sig + ".extra",
		"eyJhbGciOiJSUzI1NiJ9.e30." + sig[:len(sig)-1] + "B", "eyJhbGciOiJSUzI1NiJ9.e31." + sig,
		"eyJhbGciOiJSUzI1NiJ9.e30." + sig + "\n", "eyJhbGciOiJSUzI1NiJ9.e!00." + sig, "eyJhbGciOiJSUzI1NiJ9.e30.!" + sig[1:],
	} {
		if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid compact serialization returned %v", err)
		}
		if _, err := LogoutHintPayload(token); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid compact logout hint returned %v", err)
		}
	}
}

func TestTokenPurpose(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	set := serveKeys(document(t, josetest.Key{Key: key.Public()}))
	for _, tc := range []struct {
		typ                      string
		identity, access, logout bool
	}{
		{"", true, false, true}, {"JWT", true, false, true}, {"ApPLiCaTion/jWt", true, false, true},
		{"application/example-id", true, false, false}, {"at+jwt", false, true, false}, {"application/AT+jwt", false, true, false},
		{"LoGoUt+jWt", false, false, true}, {"ApPlIcAtIoN/LoGoUt+JwT", false, false, true},
		{"logout+jwt; charset=UTF-8", true, false, false}, {" at+jwt", true, false, false}, {"λ", true, false, false},
	} {
		token := signed(t, zlynauth.RS256, key, "", tc.typ)
		for purpose, valid := range map[Purpose]bool{IDToken: tc.identity, UserInfo: tc.identity, AccessToken: tc.access, LogoutToken: tc.logout} {
			_, err := set.Verify(t.Context(), token, Algorithms(), purpose)
			if valid && err != nil || !valid && !errors.Is(err, ErrInvalid) {
				t.Errorf("type %q, purpose %d: %v", tc.typ, purpose, err)
			}
		}
		if _, err := LogoutHintPayload(token); tc.identity && err != nil || !tc.identity && !errors.Is(err, ErrInvalid) {
			t.Errorf("type %q, offline hint: %v", tc.typ, err)
		}
	}
	header := map[string]any{"b64": true, "crit": []string{"b64"}}
	token := josetest.Sign(t, "RS256", key, header, []byte(claims))
	if _, err := set.Verify(t.Context(), token, Algorithms(), UserInfo); err != nil {
		t.Fatalf("recognized b64:true: %v", err)
	}
}

func TestProtectedContentType(t *testing.T) {
	t.Parallel()
	key := ecKey(t, elliptic.P256())
	set := serveKeys(document(t, josetest.Key{Key: key.Public()}))
	for _, tc := range []struct {
		contentType any
		want        error
	}{
		{"JWT", ErrInvalid}, {"jWt", ErrInvalid}, {"Application/Jwt", ErrInvalid},
		{"application/JWT; charset=utf-8", ErrInvalid}, {nil, ErrInvalid}, {42, ErrInvalid},
		{"application/json", nil},
	} {
		for _, purpose := range []Purpose{IDToken, UserInfo, AccessToken, LogoutToken} {
			header := map[string]any{"cty": tc.contentType}
			if purpose == AccessToken {
				header["typ"] = "at+jwt"
			}
			token := josetest.Sign(t, "ES256", key, header, []byte(claims))
			if _, err := set.Verify(t.Context(), token, Algorithms(), purpose); !errors.Is(err, tc.want) {
				t.Errorf("cty %v, purpose %d: %v", tc.contentType, purpose, err)
			}
			if purpose == IDToken {
				if _, err := LogoutHintPayload(token); !errors.Is(err, tc.want) {
					t.Errorf("cty %v, offline hint: %v", tc.contentType, err)
				}
			}
		}
	}
}

func TestPSSSaltLength(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	for _, tc := range []struct {
		alg  zlynauth.SigningAlgorithm
		hash crypto.Hash
	}{{zlynauth.PS256, crypto.SHA256}, {zlynauth.PS384, crypto.SHA384}, {zlynauth.PS512, crypto.SHA512}} {
		t.Run(string(tc.alg), func(t *testing.T) {
			set := serveKeys(document(t, josetest.Key{Key: key.Public(), Algorithm: string(tc.alg)}))
			token := signed(t, tc.alg, key, "", "")
			input := token[:strings.LastIndexByte(token, '.')]
			digest := tc.hash.New()
			digest.Write([]byte(input))
			for _, length := range []int{tc.hash.Size() - 1, tc.hash.Size() + 1} {
				sig, err := rsa.SignPSS(rand.Reader, key, tc.hash, digest.Sum(nil), &rsa.PSSOptions{SaltLength: length})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := set.Verify(t.Context(), input+"."+base64.RawURLEncoding.EncodeToString(sig), Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
					t.Errorf("salt length %d returned %v", length, err)
				}
			}
		})
	}
}

func TestRSASignatureMustMatchSelectedKeySize(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	for _, alg := range []zlynauth.SigningAlgorithm{zlynauth.RS256, zlynauth.PS256} {
		t.Run(string(alg), func(t *testing.T) {
			set := serveKeys(document(t, josetest.Key{Key: key.Public(), Algorithm: string(alg)}))
			token := signed(t, alg, key, "", "")
			parts := strings.Split(token, ".")
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			// A leading zero preserves the RSA integer but changes its width.
			parts[2] = base64.RawURLEncoding.EncodeToString(append([]byte{0}, sig...))
			if _, err := set.Verify(t.Context(), strings.Join(parts, "."), Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
				t.Fatalf("padded signature returned %v", err)
			}
		})
	}
}

func TestECDSARejectsDERSignature(t *testing.T) {
	t.Parallel()
	key := ecKey(t, elliptic.P256())
	set := serveKeys(document(t, josetest.Key{Key: key.Public()}))
	token := signed(t, zlynauth.ES256, key, "", "")
	if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); err != nil {
		t.Fatal(err)
	}
	input := token[:strings.LastIndexByte(token, '.')]
	digest := sha256.Sum256([]byte(input))
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], der) {
		t.Fatal("fixture DER signature failed verification")
	}
	if _, err := set.Verify(t.Context(), input+"."+base64.RawURLEncoding.EncodeToString(der), Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
		t.Errorf("DER signature returned %v", err)
	}
}

func TestSignatureWidthsBeforeKeyRetrieval(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		alg      zlynauth.SigningAlgorithm
		min, max int
	}{
		{zlynauth.RS256, 256, 1024}, {zlynauth.RS384, 256, 1024}, {zlynauth.RS512, 256, 1024},
		{zlynauth.PS256, 256, 1024}, {zlynauth.PS384, 256, 1024}, {zlynauth.PS512, 256, 1024},
		{zlynauth.ES256, 64, 64}, {zlynauth.ES384, 96, 96}, {zlynauth.ES512, 132, 132}, {zlynauth.Ed25519, 64, 64},
	} {
		t.Run(string(tc.alg), func(t *testing.T) {
			var requests atomic.Int32
			set := serve(func(*http.Request) (*http.Response, error) {
				requests.Add(1)
				return nil, ErrUnavailable
			})
			encode := base64.RawURLEncoding.EncodeToString
			input := encode([]byte(`{"alg":"`+string(tc.alg)+`"}`)) + "." + encode([]byte(claims)) + "."
			for _, size := range []int{tc.min - 1, tc.max + 1} {
				token := input + encode(make([]byte, size))
				if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
					t.Errorf("verification with %d signature bytes returned %v", size, err)
				}
				if _, err := LogoutHintPayload(token); !errors.Is(err, ErrInvalid) {
					t.Errorf("logout hint with %d signature bytes returned %v", size, err)
				}
			}
			for _, size := range []int{tc.min, tc.max} {
				token := input + encode(make([]byte, size))
				if payload, err := LogoutHintPayload(token); err != nil || string(payload) != claims {
					t.Errorf("logout hint with %d signature bytes returned %v", size, err)
				}
			}
			if got := requests.Load(); got != 0 {
				t.Errorf("key retrieval made %d requests, want 0", got)
			}
		})
	}
}

func TestCompactLimitsAndKeyParameters(t *testing.T) {
	t.Parallel()
	encode := base64.RawURLEncoding.EncodeToString
	sig := encode(make([]byte, 256))
	check := func(t *testing.T, header, payload string, valid bool) {
		t.Helper()
		token := encode([]byte(header)) + "." + encode([]byte(payload)) + "." + sig
		if got, err := LogoutHintPayload(token); valid && (err != nil || string(got) != payload) || !valid && !errors.Is(err, ErrInvalid) {
			t.Errorf("logout hint header size %d, token size %d: %v", len(header), len(token), err)
		}
		set := serve(func(*http.Request) (*http.Response, error) {
			if !valid {
				t.Error("rejected token triggered key retrieval")
			}
			return nil, ErrUnavailable
		})
		want := ErrInvalid
		if valid {
			want = ErrUnavailable
		}
		if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); !errors.Is(err, want) {
			t.Errorf("verification header size %d, token size %d: %v", len(header), len(token), err)
		}
	}
	for _, name := range []string{"jwk", "jku", "x5c", "x5u", "x5t", "x5t#S256"} {
		check(t, `{"alg":"RS256","`+name+`":null}`, "{}", false)
	}
	for _, tc := range []struct {
		name, member string
		valid        bool
	}{
		{"prefix alone", `"x5":true`, false},
		{"unknown certificate parameter", `"x5future":null`, false},
		{"unknown thumbprint algorithm", `"x5t#S512":"identifier"`, false},
		{"escaped prefix", `"x\u0035future":null`, false},
		{"substring", `"extra-x5future":null`, true},
		{"different prefix", `"x6future":null`, true},
		{"nested member", `"extra":{"x5future":null}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, `{"alg":"RS256",`+tc.member+`}`, "{}", tc.valid)
		})
	}
	for _, malformed := range []string{
		`{"ALG":"RS256"}`, `{"alg":"RS256","alg":"RS256"}`, `{"alg":"RS256","extra":true,"extra":false}`,
		`{"alg":"RS256","jwk":{},"jwk":null}`, `{"alg":"RS256","j\u0077k":{}}`,
	} {
		check(t, malformed, "{}", false)
	}
	for _, tc := range []struct {
		kid   string
		valid bool
	}{
		{"\xff", false},
		{`\ud800`, false},
		{`\udc00`, false},
		{"\ufffd", true},
		{`\ufffd`, true},
	} {
		check(t, `{"alg":"RS256","kid":"`+tc.kid+`"}`, "{}", tc.valid)
	}
	const header = `{"alg":"RS256","kid":"test"}`
	full := header + strings.Repeat(" ", maxHeaderBytes-len(header))
	check(t, full, "{}", true)
	check(t, full+" ", "{}", false)
	overhead := len(encode([]byte(header))) + len(sig) + 2
	for _, size := range []int{MaxTokenBytes, MaxTokenBytes + 1} {
		payload := "{}" + strings.Repeat(" ", base64.RawURLEncoding.DecodedLen(size-overhead)-2)
		if got := overhead + len(encode([]byte(payload))); got != size {
			t.Fatalf("compact fixture has %d bytes, want %d", got, size)
		}
		check(t, header, payload, size == MaxTokenBytes)
	}
}
