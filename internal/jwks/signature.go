package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	_ "crypto/sha256" // Register the JOSE SHA-256 digest.
	_ "crypto/sha512" // Register SHA-384 and SHA-512.
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"math/big"
	"mime"
	"slices"
	"strings"

	"github.com/zanelyn/zlynauth"
)

type signatureFamily uint8

const (
	pkcs1 signatureFamily = iota
	pss
	ecdsaSignature
	ed25519Signature
)

type signatureAlgorithm struct {
	name           zlynauth.SigningAlgorithm
	family         signatureFamily
	hash           crypto.Hash // Zero for Ed25519, which takes the original signing input.
	signatureBytes int         // Zero when the selected RSA key determines the size.
}

func (a signatureAlgorithm) acceptsSignatureSize(size int) bool {
	if a.signatureBytes == 0 {
		return size >= minRSABits/8 && size <= maxRSABits/8
	}
	return size == a.signatureBytes
}

var signatureAlgorithms = [...]signatureAlgorithm{
	{zlynauth.RS256, pkcs1, crypto.SHA256, 0},
	{zlynauth.RS384, pkcs1, crypto.SHA384, 0},
	{zlynauth.RS512, pkcs1, crypto.SHA512, 0},
	{zlynauth.ES256, ecdsaSignature, crypto.SHA256, 64},
	{zlynauth.ES384, ecdsaSignature, crypto.SHA384, 96},
	{zlynauth.ES512, ecdsaSignature, crypto.SHA512, 132},
	{zlynauth.PS256, pss, crypto.SHA256, 0},
	{zlynauth.PS384, pss, crypto.SHA384, 0},
	{zlynauth.PS512, pss, crypto.SHA512, 0},
	{zlynauth.Ed25519, ed25519Signature, 0, ed25519.SignatureSize},
}

// Algorithms returns a fresh slice of the supported asymmetric algorithms.
func Algorithms() []zlynauth.SigningAlgorithm {
	names := make([]zlynauth.SigningAlgorithm, 0, len(signatureAlgorithms))
	for _, alg := range signatureAlgorithms {
		names = append(names, alg.name)
	}
	return names
}

func lookupAlgorithm(name zlynauth.SigningAlgorithm) (signatureAlgorithm, bool) {
	for _, alg := range signatureAlgorithms {
		if alg.name == name {
			return alg, true
		}
	}
	return signatureAlgorithm{}, false
}

// Supported reports whether the library implements the given algorithm.
func Supported(alg zlynauth.SigningAlgorithm) bool {
	_, ok := lookupAlgorithm(alg)
	return ok
}

// Purpose determines the protected type and key identification requirements.
type Purpose uint8

const (
	// IDToken identifies an OpenID Connect ID token.
	IDToken Purpose = iota + 1
	// UserInfo identifies a signed OpenID Connect UserInfo response.
	UserInfo
	// AccessToken identifies an RFC 9068 JWT access token.
	AccessToken
	// LogoutToken identifies an OpenID Connect Back-Channel Logout Token.
	LogoutToken
)

// optionalString distinguishes an absent parameter from a malformed present one.
type optionalString string

func (s *optionalString) UnmarshalJSON(raw []byte) error {
	var value string
	if json.Unmarshal(raw, &value) != nil || value == "" {
		return ErrInvalid
	}
	*s = optionalString(value)
	return nil
}

const (
	// MaxTokenBytes bounds a serialized bearer or compact signed token.
	MaxTokenBytes  = 64 << 10
	maxHeaderBytes = 4 << 10
)

// forbiddenParameter rejects a field on presence, including an explicit null.
type forbiddenParameter struct{}

func (*forbiddenParameter) UnmarshalJSON([]byte) error { return ErrInvalid }

type protectedHeader struct {
	Algorithm   zlynauth.SigningAlgorithm `json:"alg"`
	KeyID       optionalString            `json:"kid"`
	Type        optionalString            `json:"typ"`
	ContentType optionalString            `json:"cty"`
	Critical    jsontext.Value            `json:"crit"`
	Base64      jsontext.Value            `json:"b64"`
	JWK         forbiddenParameter        `json:"jwk"`
	JKU         forbiddenParameter        `json:"jku"`
	Extensions  map[string]jsontext.Value `json:",embed"`
}

type compactSignature struct {
	algorithm signatureAlgorithm
	kid       string
	input     string
	payload   []byte
	signature []byte
}

func decodeSegment(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return nil, ErrInvalid
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func parse(raw string, allowed []zlynauth.SigningAlgorithm, purpose Purpose) (*compactSignature, error) {
	if len(raw) > MaxTokenBytes {
		return nil, ErrInvalid
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 || len(parts[0]) > base64.RawURLEncoding.EncodedLen(maxHeaderBytes) {
		return nil, ErrInvalid
	}
	protected, err := decodeSegment(parts[0])
	var header protectedHeader
	if err != nil || json.Unmarshal(protected, &header) != nil || !slices.Contains(allowed, header.Algorithm) {
		return nil, ErrInvalid
	}
	algorithm, ok := lookupAlgorithm(header.Algorithm)
	if !ok {
		return nil, ErrInvalid
	}
	for name := range header.Extensions {
		if strings.HasPrefix(name, "x5") {
			return nil, ErrInvalid
		}
	}
	if header.Base64 != nil && string(header.Base64) != "true" {
		return nil, ErrInvalid
	}
	if header.Critical != nil {
		var names []string
		if json.Unmarshal(header.Critical, &names) != nil || len(names) != 1 || names[0] != "b64" || header.Base64 == nil {
			return nil, ErrInvalid
		}
	}
	if header.ContentType != "" {
		mediaType, _, err := mime.ParseMediaType(string(header.ContentType))
		if err != nil || mediaType == "jwt" || mediaType == "application/jwt" {
			return nil, ErrInvalid
		}
	}
	signatureSize := base64.RawURLEncoding.DecodedLen(len(parts[2]))
	if !purpose.acceptsType(string(header.Type)) || !algorithm.acceptsSignatureSize(signatureSize) {
		return nil, ErrInvalid
	}
	payload, err := decodeSegment(parts[1])
	if err != nil {
		return nil, ErrInvalid
	}
	sig, err := decodeSegment(parts[2])
	if err != nil {
		return nil, ErrInvalid
	}
	return &compactSignature{
		algorithm: algorithm, kid: string(header.KeyID), input: raw[:len(parts[0])+1+len(parts[1])],
		payload: payload, signature: sig,
	}, nil
}

func (p Purpose) acceptsType(typ string) bool {
	// The registered spellings are ASCII. Require equal byte lengths so
	// Unicode case folding cannot introduce alternate non-ASCII spellings.
	is := func(want string) bool { return len(typ) == len(want) && strings.EqualFold(typ, want) }
	access := is("at+jwt") || is("application/at+jwt")
	logout := is("logout+jwt") || is("application/logout+jwt")
	switch p {
	case IDToken, UserInfo:
		return !access && !logout
	case AccessToken:
		return access
	case LogoutToken:
		return logout || typ == "" || is("jwt") || is("application/jwt")
	default:
		return false
	}
}

func (s *compactSignature) digest() []byte {
	hash := s.algorithm.hash.New()
	hash.Write([]byte(s.input))
	return hash.Sum(nil)
}

func (s *compactSignature) verifies(public publicKey) bool {
	switch s.algorithm.family {
	case ed25519Signature:
		key, ok := public.(ed25519.PublicKey)
		return ok && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, []byte(s.input), s.signature)
	case pkcs1, pss:
		key, ok := public.(*rsa.PublicKey)
		if !ok || len(s.signature) != key.Size() {
			return false
		}
		if s.algorithm.family == pss {
			return rsa.VerifyPSS(key, s.algorithm.hash, s.digest(), s.signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(key, s.algorithm.hash, s.digest(), s.signature) == nil
	case ecdsaSignature:
		key, ok := public.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		width := s.algorithm.signatureBytes / 2
		return ecdsa.Verify(key, s.digest(), new(big.Int).SetBytes(s.signature[:width]), new(big.Int).SetBytes(s.signature[width:]))
	}
	return false
}

// LogoutHintPayload reads an ID token previously verified at sign-in and
// recovered from trusted session storage. It checks the compact form and token
// purpose offline using every implemented algorithm. The caller checks the
// payload's registration binding.
func LogoutHintPayload(raw string) ([]byte, error) {
	jws, err := parse(raw, Algorithms(), IDToken)
	if err != nil {
		return nil, err
	}
	return jws.payload, nil
}
