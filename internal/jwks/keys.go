package jwks

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"

	"github.com/zanelyn/zlynauth"
)

type signingKey struct {
	id        string
	algorithm zlynauth.SigningAlgorithm
	verifier  publicKey
	material  string
}

// maxPublishedKeys bounds per-record key and certificate processing, including
// ineligible records, while leaving room for overlapping issuer rotations.
const maxPublishedKeys = 256

type materialBinding struct {
	algorithm zlynauth.SigningAlgorithm
	conflict  bool
}

type keyRecords struct {
	keys          []signingKey
	publishedKeys int
}

func (r *keyRecords) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	start, err := d.ReadToken()
	if err != nil || start.Kind() != '[' {
		return ErrUnavailable
	}
	bindings := make(map[string]materialBinding)
	var raw jsontext.Value
	for d.PeekKind() != ']' {
		if r.publishedKeys == maxPublishedKeys {
			return ErrUnavailable
		}
		// The envelope stays strict. Validate each record separately so one bad
		// key still counts as published without suppressing usable siblings.
		if err := json.UnmarshalDecode(d, &raw, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)); err != nil {
			return err
		}
		r.publishedKeys++
		key, ok := decodeKey(raw)
		if !ok {
			continue
		}
		binding, exists := bindings[key.material]
		if !exists {
			binding.algorithm = key.algorithm
		} else if binding.algorithm != key.algorithm {
			binding.conflict = true
		}
		bindings[key.material] = binding
		if key.verifier != nil {
			r.keys = append(r.keys, key)
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return err
	}

	before := len(r.keys)
	r.keys = slices.DeleteFunc(r.keys, func(k signingKey) bool { return bindings[k.material].conflict })
	switch {
	case len(r.keys) == 0:
		r.keys = nil
	case len(r.keys) < before:
		kept := make([]signingKey, len(r.keys))
		copy(kept, r.keys)
		r.keys = kept
	}
	return nil
}

func decodeKeys(document []byte) (*snapshot, error) {
	var set struct {
		Keys *keyRecords `json:"keys"`
	}
	if json.Unmarshal(document, &set) != nil || set.Keys == nil {
		return nil, ErrUnavailable
	}
	return &snapshot{keys: set.Keys.keys, publishedKeys: set.Keys.publishedKeys}, nil
}

type wireKey struct {
	Type      string             `json:"kty"`
	Algorithm optionalString     `json:"alg"`
	KeyID     optionalString     `json:"kid"`
	Use       optionalString     `json:"use"`
	Ops       jsontext.Value     `json:"key_ops"`
	Modulus   string             `json:"n"`
	Exponent  string             `json:"e"`
	Curve     string             `json:"crv"`
	X         string             `json:"x"`
	Y         string             `json:"y"`
	D         forbiddenParameter `json:"d"`
	P         forbiddenParameter `json:"p"`
	Q         forbiddenParameter `json:"q"`
	DP        forbiddenParameter `json:"dp"`
	DQ        forbiddenParameter `json:"dq"`
	QI        forbiddenParameter `json:"qi"`
	OTH       forbiddenParameter `json:"oth"`
	K         forbiddenParameter `json:"k"`
	certificateParameters
}

func decodeKey(raw []byte) (signingKey, bool) {
	var wire wireKey
	if json.Unmarshal(raw, &wire) != nil {
		return signingKey{}, false
	}
	alg := zlynauth.SigningAlgorithm(wire.Algorithm)
	verify, validOps := verificationOps(wire.Ops)
	if !validOps {
		return signingKey{}, false
	}
	signing := (wire.Use == "" || wire.Use == "sig") && verify
	public, defaultAlg, canonical := wire.publicKey()
	if public == nil {
		return signingKey{}, false
	}
	consistent, canSign := wire.consistentWith(public)
	if !consistent {
		return signingKey{}, false
	}
	if alg == "" && signing && canSign {
		alg = defaultAlg
	}
	eligible := alg == defaultAlg
	if wire.Type == "RSA" {
		spec, supported := lookupAlgorithm(alg)
		eligible = supported && (spec.family == pkcs1 || spec.family == pss)
	}
	sum := sha256.Sum256([]byte(canonical))
	key := signingKey{id: string(wire.KeyID), algorithm: alg, material: string(sum[:])}
	if signing && eligible && canSign {
		key.verifier = public
	}
	return key, true
}

func verificationOps(raw jsontext.Value) (verify, valid bool) {
	if raw == nil {
		return true, true
	}
	var ops []string
	if json.Unmarshal(raw, &ops) != nil || ops == nil {
		return false, false
	}
	seen := make(map[string]bool, len(ops))
	for _, op := range ops {
		if op == "" || seen[op] {
			return false, false
		}
		seen[op] = true
	}
	return seen["verify"] && (len(ops) == 1 || len(ops) == 2 && seen["sign"]), true
}
