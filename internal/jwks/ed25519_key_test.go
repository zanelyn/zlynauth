package jwks

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
)

func TestEd25519PublicPoint(t *testing.T) {
	t.Parallel()
	for range 32 {
		public, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if !validEd25519Point([ed25519.PublicKeySize]byte(public)) {
			t.Fatal("rejected a Go-generated Ed25519 public key")
		}
	}

	for _, tc := range []struct{ name, y string }{
		{"order-four", strings.Repeat("00", 32)},
		{"identity", "01" + strings.Repeat("00", 31)},
		{"order-two", "ec" + strings.Repeat("ff", 30) + "7f"},
		{"order-eight", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"},
		{"negative-order-eight-y", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"},
		{"noncanonical-zero", "ed" + strings.Repeat("ff", 30) + "7f"},
		{"noncanonical-one", "ee" + strings.Repeat("ff", 30) + "7f"},
		{"above-field-limit", strings.Repeat("ff", 31) + "7f"},
		{"off-curve", "02" + strings.Repeat("00", 31)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := hex.DecodeString(tc.y)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				t.Fatal("invalid test fixture")
			}
			point := [ed25519.PublicKeySize]byte(raw)
			for _, sign := range []byte{0, 0x80} {
				point[len(point)-1] |= sign
				if validEd25519Point(point) {
					t.Errorf("accepted invalid point with sign bit %02x", sign)
				}
			}
		})
	}
}

func TestEd25519InvalidSiblingWithoutKeyID(t *testing.T) {
	t.Parallel()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	offCurve := make(ed25519.PublicKey, ed25519.PublicKeySize)
	offCurve[0] = 2
	set := serveKeys(document(t, josetest.Key{Key: pub}, josetest.Key{Key: offCurve}))
	token := signed(t, zlynauth.Ed25519, private, "", "at+jwt")
	if _, err := set.Verify(t.Context(), token, Algorithms(), AccessToken); err != nil {
		t.Fatalf("the only eligible resource key should verify: %v", err)
	}
	token = signed(t, zlynauth.Ed25519, private, "", "")
	for _, purpose := range []Purpose{IDToken, UserInfo} {
		if _, err := set.Verify(t.Context(), token, Algorithms(), purpose); !errors.Is(err, ErrInvalid) {
			t.Errorf("purpose %d with two published keys returned %v", purpose, err)
		}
	}
}
