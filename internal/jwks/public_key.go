package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"math/big"

	"github.com/zanelyn/zlynauth"
)

type publicKey interface {
	Equal(crypto.PublicKey) bool
}

// publicKey also returns the RFC 7638 thumbprint input. The members are in
// lexicographic order and all substituted values have been checked against
// the base64url alphabet or one of the supported curve names.
func (w *wireKey) publicKey() (publicKey, zlynauth.SigningAlgorithm, string) {
	switch w.Type {
	case "RSA":
		key := w.rsaPublicKey()
		if key != nil {
			return key, zlynauth.RS256, `{"e":"` + w.Exponent + `","kty":"RSA","n":"` + w.Modulus + `"}`
		}
	case "EC":
		key, alg := w.ecPublicKey()
		if key != nil {
			return key, alg, `{"crv":"` + w.Curve + `","kty":"EC","x":"` + w.X + `","y":"` + w.Y + `"}`
		}
	case "OKP":
		if w.Curve == "Ed25519" {
			x := fixedKeyBytes(w.X, ed25519.PublicKeySize)
			if x != nil && validEd25519Point([ed25519.PublicKeySize]byte(x)) {
				return ed25519.PublicKey(x), zlynauth.Ed25519, `{"crv":"Ed25519","kty":"OKP","x":"` + w.X + `"}`
			}
		}
	}
	return nil, "", ""
}

const (
	minRSABits = 2048
	maxRSABits = 8192
)

func (w *wireKey) rsaPublicKey() *rsa.PublicKey {
	if len(w.Modulus) > base64.RawURLEncoding.EncodedLen(maxRSABits/8) || len(w.Exponent) > base64.RawURLEncoding.EncodedLen(4) {
		return nil
	}
	n, err := decodeSegment(w.Modulus)
	if err != nil || n[0] == 0 {
		return nil
	}
	modulus := new(big.Int).SetBytes(n)
	if modulus.BitLen() < minRSABits || modulus.Bit(0) == 0 {
		return nil
	}
	e, err := decodeSegment(w.Exponent)
	if err != nil || e[0] == 0 {
		return nil
	}
	exponent := new(big.Int).SetBytes(e).Int64()
	if exponent < 3 || exponent > 1<<31-1 || exponent%2 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: modulus, E: int(exponent)}
}

func (w *wireKey) ecPublicKey() (*ecdsa.PublicKey, zlynauth.SigningAlgorithm) {
	var curve elliptic.Curve
	var alg zlynauth.SigningAlgorithm
	switch w.Curve {
	case "P-256":
		curve, alg = elliptic.P256(), zlynauth.ES256
	case "P-384":
		curve, alg = elliptic.P384(), zlynauth.ES384
	case "P-521":
		curve, alg = elliptic.P521(), zlynauth.ES512
	default:
		return nil, ""
	}
	size := (curve.Params().BitSize + 7) / 8
	x, y := fixedKeyBytes(w.X, size), fixedKeyBytes(w.Y, size)
	if x == nil || y == nil {
		return nil, ""
	}
	point := make([]byte, 1, 1+2*size)
	point[0] = 4 // SEC 1 uncompressed point.
	point = append(point, x...)
	point = append(point, y...)
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, ""
	}
	return key, alg
}

func fixedKeyBytes(encoded string, size int) []byte {
	if len(encoded) != base64.RawURLEncoding.EncodedLen(size) {
		return nil
	}
	data, err := decodeSegment(encoded)
	if err != nil {
		return nil
	}
	return data
}
