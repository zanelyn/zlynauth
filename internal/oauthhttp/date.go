package oauthhttp

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// NumericDate decodes JSON seconds since the Unix epoch, exactly representable
// in years 1 through 9999 UTC at nanosecond precision. Its zero value is absent.
type NumericDate struct {
	time.Time
	Present bool
}

// ValidTokenTimes checks the supplied timestamps. Each caller enforces its required claims.
// Expiry is a hard deadline. Issuance and not-before allow one minute of clock skew,
// and both must precede expiry when it is present.
func ValidTokenTimes(now time.Time, exp, iat, nbf NumericDate) bool {
	latest := now.Add(time.Minute)
	if iat.Present && iat.After(latest) || nbf.Present && nbf.After(latest) {
		return false
	}
	return !exp.Present || now.Before(exp.Time) &&
		(!iat.Present || iat.Before(exp.Time)) && (!nbf.Present || nbf.Before(exp.Time))
}

var errNumericDate = errors.New("invalid NumericDate")

// UnmarshalJSON decodes a JSON number in decimal or exponent notation.
func (d *NumericDate) UnmarshalJSON(data []byte) error {
	raw, negative := strings.CutPrefix(string(data), "-")
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return errNumericDate
	}
	var expText string
	if i := strings.IndexAny(raw, "eE"); i >= 0 {
		expText, raw = raw[i+1:], raw[:i]
	}
	integer, fraction, _ := strings.Cut(raw, ".")
	digits := strings.TrimLeft(integer+fraction, "0")
	// A zero significand always denotes the epoch, regardless of its exponent.
	if digits == "" {
		*d = NumericDate{Time: time.Unix(0, 0).UTC(), Present: true}
		return nil
	}
	var exponent int64
	if expText != "" {
		// JSON syntax is already checked. Bound the exponent before any padding.
		var err error
		exponent, err = strconv.ParseInt(expText, 10, 32)
		if err != nil {
			return errNumericDate
		}
	}
	point := int64(len(digits)-len(fraction)) + exponent
	digits = strings.TrimRight(digits, "0")
	// Four-digit calendar years use at most 12 whole-second digits. Only
	// nine fractional digits can affect a time.Time without rounding.
	if point > 12 || int64(len(digits))-point > 9 {
		return errNumericDate
	}
	seconds := "0"
	if point > 0 {
		digits += strings.Repeat("0", max(0, int(point)-len(digits)))
		seconds, fraction = digits[:point], digits[point:]
	} else {
		fraction = strings.Repeat("0", int(-point)) + digits
	}
	sec, err := strconv.ParseInt(seconds, 10, 64)
	if err != nil {
		return errNumericDate
	}
	ns, err := strconv.ParseInt((fraction + "000000000")[:9], 10, 32)
	if err != nil {
		return errNumericDate
	}
	if negative {
		sec, ns = -sec, -ns
	}
	value := time.Unix(sec, ns).UTC()
	if value.Year() < 1 || value.Year() > 9999 {
		return errNumericDate
	}
	*d = NumericDate{Time: value, Present: true}
	return nil
}
