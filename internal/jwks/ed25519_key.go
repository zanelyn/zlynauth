package jwks

import (
	"crypto/ed25519"
	"math/big"
	"slices"
)

var (
	ed25519Prime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// RFC 8032 section 5.1 defines d = -121665/121666 modulo p.
	ed25519D, _ = new(big.Int).SetString("37095705934669439343138083508754565189542113879843219016388785533085940283555", 10)
	// RFC 9381 section 5.4.5 gives the y-coordinates of order-eight points as ±bad_y2.
	ed25519Order8Y, _    = new(big.Int).SetString("2707385501144840649318225287225658788936804267575313519463743609750303402022", 10)
	ed25519Order8YSquare = new(big.Int).Exp(ed25519Order8Y, big.NewInt(2), ed25519Prime)
)

// validEd25519Point checks a public JWK's compressed point and excludes pure
// small-order points. A mixed-order point can pass these checks.
func validEd25519Point(encoded [ed25519.PublicKeySize]byte) bool {
	encoded[len(encoded)-1] &= 0x7f // The top bit gives the sign of x.
	slices.Reverse(encoded[:])
	y := new(big.Int).SetBytes(encoded[:])
	if y.Cmp(ed25519Prime) >= 0 {
		return false
	}
	yy := new(big.Int).Mul(y, y)
	yy.Mod(yy, ed25519Prime)
	one := big.NewInt(1)
	// Squaring folds both signs of the small-order y-coordinates 0, ±1 and
	// ±bad_y2. This excludes both encodings of x = 0 as well.
	if yy.Sign() == 0 || yy.Cmp(one) == 0 || yy.Cmp(ed25519Order8YSquare) == 0 {
		return false
	}
	// RFC 8032 section 5.1.3 gives x² = u/v. For nonzero u,v, u/v and
	// u*v have the same quadratic character. Jacobi returns zero if v = 0.
	u := new(big.Int).Sub(yy, one)
	v := new(big.Int).Mul(ed25519D, yy)
	v.Add(v, one)
	return big.Jacobi(u.Mul(u, v), ed25519Prime) == 1
}
