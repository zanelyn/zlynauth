package jwks

import (
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
)

func TestKeyMetadata(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	encoded, err := json.Marshal(josetest.Key{Key: key.Public()})
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]any
	if err := json.Unmarshal(encoded, &base); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		field string
		value any
		valid bool
	}{
		{"sig", "use", "sig", true}, {"enc", "use", "enc", false}, {"null-use", "use", nil, false},
		{"empty-use", "use", "", false}, {"empty-alg", "alg", "", false}, {"null-alg", "alg", nil, false},
		{"bad-alg", "alg", 32, false}, {"unsupported", "alg", "EdDSA", false}, {"wrong-type", "alg", "ES256", false},
		{"bad-kid", "kid", 14, false}, {"null-kid", "kid", nil, false},
		{"verify", "key_ops", []string{"verify"}, true}, {"sign-verify", "key_ops", []string{"sign", "verify"}, true},
		{"verify-sign", "key_ops", []string{"verify", "sign"}, true}, {"null-ops", "key_ops", nil, false},
		{"empty-ops", "key_ops", []string{}, false}, {"malformed-ops", "key_ops", "verify", false},
		{"mixed", "key_ops", []string{"verify", "encrypt"}, false}, {"duplicate", "key_ops", []string{"verify", "verify"}, false},
		{"only-sign", "key_ops", []string{"sign"}, false}, {"unknown-op", "key_ops", []string{"verify", "test"}, false},
		{"short-modulus", "n", "AQ", false}, {"even-exponent", "e", "Ag", false},
		{"oversized-exponent", "e", "AQAAAAAAAAEAAQ", false}, {"leading-zero-exponent", "e", "AAEAAQ", false},
		{"smallest-valid-exponent", "e", "Aw", true}, {"largest-valid-exponent", "e", "f____w", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := maps.Clone(base)
			fields[tc.field] = tc.value
			doc, err := json.Marshal(map[string]any{"keys": []any{fields}})
			if err != nil {
				t.Fatal(err)
			}
			set, err := decodeKeys(doc)
			if err != nil {
				t.Fatal(err)
			}
			if (len(set.keys) == 1) != tc.valid {
				t.Errorf("got %d keys", len(set.keys))
			}
		})
	}
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		fields := maps.Clone(base)
		fields[name] = nil
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := decodeKey(raw); ok {
			t.Errorf("accepted key containing null %s", name)
		}
	}
	private := maps.Clone(base)
	private["d"] = base64.RawURLEncoding.EncodeToString(key.D.Bytes())
	for _, record := range []any{
		private, map[string]string{"kty": "oct", "k": "AQ", "alg": "HS256"},
		josetest.Key{Key: ecKey(t, elliptic.P256()).Public(), Algorithm: "ES384"},
	} {
		doc, err := json.Marshal(map[string]any{"keys": []any{record}})
		if err != nil {
			t.Fatal(err)
		}
		set, err := decodeKeys(doc)
		if err != nil {
			t.Fatal(err)
		}
		if len(set.keys) != 0 {
			t.Errorf("ineligible key: got %d keys", len(set.keys))
		}
	}
}

func TestRSAModulusLimit(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	public := josetest.Key{Key: key.Public(), KeyID: "active"}
	modulus := func(bits int) *rsa.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).SetBit(key.N, bits-1, 1), E: key.E}
	}
	doc := document(t, public,
		josetest.Key{Key: modulus(8192), KeyID: "upper-limit"},
		josetest.Key{Key: modulus(8193), KeyID: "active"},
	)
	set, err := decodeKeys([]byte(doc))
	if err != nil || len(set.keys) != 2 || set.keys[1].id != "upper-limit" {
		t.Fatal("expected the 2048- and 8192-bit keys only")
	}
	// An oversized key with the same kid must not make the valid key ambiguous.
	if _, err := serveKeys(doc).Verify(t.Context(), signed(t, zlynauth.RS256, key, "active", ""), Algorithms(), IDToken); err != nil {
		t.Fatal(err)
	}
}

func TestKeyIdentification(t *testing.T) {
	t.Parallel()
	first := rsaKey(t)
	second := rsaKey(t)
	p256 := ecKey(t, elliptic.P256())
	firstKey := josetest.Key{Key: first.Public(), KeyID: "first"}
	alias := josetest.Key{Key: first.Public(), KeyID: "alias", Algorithm: "RS256"}
	other := josetest.Key{Key: second.Public(), KeyID: "second"}
	ec := josetest.Key{Key: p256.Public(), KeyID: "curve"}
	for _, tc := range []struct {
		name          string
		keys          []josetest.Key
		kid           string
		web, resource error
	}{
		{"only-record", []josetest.Key{firstKey}, "", nil, nil},
		{"only-applicable", []josetest.Key{firstKey, ec}, "", ErrInvalid, nil},
		{"only-eligible", []josetest.Key{firstKey, {Key: second.Public(), Use: "enc"}}, "", ErrInvalid, nil},
		{"ambiguous-without-id", []josetest.Key{firstKey, other}, "", ErrInvalid, ErrInvalid},
		{"explicit-id", []josetest.Key{firstKey, other}, "first", nil, nil},
		{"wrong-id", []josetest.Key{firstKey}, "unknown", ErrInvalid, ErrInvalid},
		{"wrong-signature", []josetest.Key{other}, "second", ErrInvalid, ErrInvalid},
		{"aliased", []josetest.Key{firstKey, alias}, "", ErrInvalid, nil},
		{"duplicate-record", []josetest.Key{firstKey, firstKey}, "first", nil, nil},
		{"duplicate-id", []josetest.Key{firstKey, {Key: second.Public(), KeyID: "first"}}, "first", ErrInvalid, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := document(t, tc.keys...)
			for _, purpose := range []Purpose{IDToken, UserInfo, AccessToken} {
				want, typ := tc.web, ""
				if purpose == AccessToken {
					want, typ = tc.resource, "at+jwt"
				}
				_, err := serveKeys(doc).Verify(t.Context(), signed(t, zlynauth.RS256, first, tc.kid, typ), Algorithms(), purpose)
				if !errors.Is(err, want) {
					t.Errorf("purpose %d: got %v, want %v", purpose, err, want)
				}
			}
		})
	}
	set := serveKeys(document(t, firstKey, ec))
	if _, err := set.Verify(t.Context(), signed(t, zlynauth.PS256, first, "first", ""), Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
		t.Errorf("RSA without alg used for PSS: %v", err)
	}
	if _, err := set.Verify(t.Context(), signed(t, zlynauth.ES256, p256, "curve", ""), Algorithms(), IDToken); err != nil {
		t.Errorf("EC without alg: %v", err)
	}
}

func TestConflictingAlgorithmsQuarantineEveryAlias(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	other := rsaKey(t)
	for _, conflicting := range []string{"PS256", "RS384", "ES256", "unsupported-signature"} {
		t.Run(conflicting, func(t *testing.T) {
			keys := []josetest.Key{
				{Key: key.Public(), KeyID: "first"},
				{Key: key.Public(), KeyID: "second", Algorithm: conflicting},
				{Key: key.Public(), KeyID: "third", Algorithm: "RS256"},
				{Key: other.Public(), KeyID: "independent", Algorithm: "RS256"},
			}
			set := serveKeys(document(t, keys...))
			for _, kid := range []string{"first", "second", "third"} {
				_, err := set.Verify(t.Context(), signed(t, zlynauth.RS256, key, kid, ""), Algorithms(), IDToken)
				if !errors.Is(err, ErrInvalid) {
					t.Errorf("conflicting alias %q: %v", kid, err)
				}
			}
			if _, err := set.Verify(t.Context(), signed(t, zlynauth.RS256, other, "independent", ""), Algorithms(), IDToken); err != nil {
				t.Errorf("independent key: %v", err)
			}
			if conflicting == "PS256" {
				_, err := set.Verify(t.Context(), signed(t, zlynauth.PS256, key, "second", ""), Algorithms(), IDToken)
				if !errors.Is(err, ErrInvalid) {
					t.Errorf("conflicting PSS signature: %v", err)
				}
			}
		})
	}
}

func TestPublishedKeyBudgetAndStorage(t *testing.T) {
	t.Parallel()
	key := ecKey(t, elliptic.P256())
	record, err := json.Marshal(josetest.Key{Key: key.Public(), KeyID: "good"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		keys      []string
		published int
		eligible  int
	}{
		{"empty", nil, 0, 0},
		{"ineligible at limit", slices.Repeat([]string{"null"}, maxPublishedKeys), maxPublishedKeys, 0},
		{"sparse at limit", append(slices.Repeat([]string{"{}"}, maxPublishedKeys-1), string(record)), maxPublishedKeys, 1},
		{"over limit", append(slices.Repeat([]string{"{}"}, maxPublishedKeys), string(record)), -1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, err := decodeKeys([]byte(`{"keys":[` + strings.Join(tc.keys, ",") + `]}`))
			if tc.published < 0 {
				if !errors.Is(err, ErrUnavailable) || set != nil {
					t.Fatal("accepted a partial snapshot of an oversized set")
				}
				return
			}
			if err != nil || set.publishedKeys != tc.published || len(set.keys) != tc.eligible ||
				cap(set.keys) > tc.eligible+1 || (set.keys == nil) != (tc.eligible == 0) {
				t.Fatal("incorrect record count or retained storage")
			}
		})
	}

	alias := josetest.Key{Key: key.Public(), KeyID: "alias"}
	conflict := alias
	conflict.Algorithm = "ES384"
	records := append(slices.Repeat([]josetest.Key{alias}, 64), conflict)
	set, err := decodeKeys([]byte(document(t, records...)))
	if err != nil || set.keys != nil {
		t.Fatal("all-quarantined set retained keys")
	}
	records = append(records, josetest.Key{Key: ecKey(t, elliptic.P256()).Public(), KeyID: "other"})
	set, err = decodeKeys([]byte(document(t, records...)))
	if err != nil || len(set.keys) != 1 || cap(set.keys) != 1 || set.keys[0].id != "other" {
		t.Fatal("filtered snapshot retained excess backing storage")
	}
}

func TestUnspecifiedNonSigningAlias(t *testing.T) {
	t.Parallel()
	first := ecKey(t, elliptic.P256())
	other := ecKey(t, elliptic.P256())
	raw, err := json.Marshal(josetest.Key{Key: first.Public(), KeyID: "non-signing"})
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]any
	if err := json.Unmarshal(raw, &base); err != nil {
		t.Fatal(err)
	}
	signing := josetest.Key{Key: first.Public(), KeyID: "signing"}
	independent := josetest.Key{Key: other.Public(), KeyID: "other"}
	for _, alias := range []map[string]any{{"use": "enc"}, {"key_ops": []string{"deriveKey"}}} {
		fields := maps.Clone(base)
		maps.Copy(fields, alias)
		for _, records := range [][]any{
			{fields, signing, independent}, {signing, fields, signing, independent},
			{signing, fields, fields, independent},
		} {
			doc, err := json.Marshal(map[string]any{"keys": records})
			if err != nil {
				t.Fatal(err)
			}
			set := serveKeys(string(doc))
			if _, err := set.Verify(t.Context(), signed(t, zlynauth.ES256, first, "signing", ""), Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
				t.Errorf("signing alias shared material with an unspecified non-signing key: %v", err)
			}
			if _, err := set.Verify(t.Context(), signed(t, zlynauth.ES256, other, "other", ""), Algorithms(), IDToken); err != nil {
				t.Errorf("independent key: %v", err)
			}
		}
	}
}
