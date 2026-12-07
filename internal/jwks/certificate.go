package jwks

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- RFC 7517 defines x5t as a SHA-1 certificate identifier.
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/url"
	"strings"
)

type certificateParameters struct {
	Chain       jsontext.Value `json:"x5c"`
	URL         optionalString `json:"x5u"`
	ThumbSHA1   optionalString `json:"x5t"`
	ThumbSHA256 optionalString `json:"x5t#S256"`
}

// consistentWith reports whether the metadata matches the key and whether the
// leaf permits signing. The certificate URL never triggers another fetch.
func (p *certificateParameters) consistentWith(key publicKey) (consistent, canSign bool) {
	if p.URL != "" {
		if u, err := url.Parse(string(p.URL)); err != nil || !u.IsAbs() {
			return false, false
		}
	}
	sha1Thumb := fixedKeyBytes(string(p.ThumbSHA1), sha1.Size)
	sha256Thumb := fixedKeyBytes(string(p.ThumbSHA256), sha256.Size)
	if (p.ThumbSHA1 != "" && sha1Thumb == nil) || (p.ThumbSHA256 != "" && sha256Thumb == nil) {
		return false, false
	}
	if p.Chain == nil {
		return true, true
	}
	leaf := leafCertificate(p.Chain)
	if leaf == nil || !key.Equal(leaf.PublicKey) {
		return false, false
	}
	if sha1Thumb != nil {
		sum := sha1.Sum(leaf.Raw) // #nosec G401 -- Only compared to the supplied x5t identifier.
		if !bytes.Equal(sha1Thumb, sum[:]) {
			return false, false
		}
	}
	if sha256Thumb != nil {
		sum := sha256.Sum256(leaf.Raw)
		if !bytes.Equal(sha256Thumb, sum[:]) {
			return false, false
		}
	}
	return true, leaf.KeyUsage == 0 || leaf.KeyUsage&x509.KeyUsageDigitalSignature != 0
}

func leafCertificate(raw jsontext.Value) *x509.Certificate {
	var chain []string
	if json.Unmarshal(raw, &chain) != nil {
		return nil
	}
	var leaf, child *x509.Certificate
	for _, value := range chain {
		if strings.ContainsAny(value, "\r\n") {
			return nil
		}
		der, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil {
			return nil
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil
		}
		if child == nil {
			leaf = cert
		} else if !bytes.Equal(child.RawIssuer, cert.RawSubject) || child.CheckSignatureFrom(cert) != nil {
			return nil
		}
		child = cert
	}
	return leaf
}
