package oauthhttp

import (
	"net/netip"
	"regexp"
	"strings"
)

// RFC 3986 permits unreserved characters, sub-delimiters and escaped octets
// in a registered name. Other URI components also allow their own delimiters.
const (
	nameChar = `(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})`
	userInfo = `(?:(?:` + nameChar + `|:)*@)?`
	// Capture the IPv6 spelling for netip. IPvFuture uses its own literal syntax.
	ipLiteral = `\[(?:([0-9A-Fa-f:.]+)|[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+)\]`
)

var (
	resourceScheme    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)
	uriPathQuery      = regexp.MustCompile(`^(?:` + nameChar + `|[:@/?])*$`)
	resourceAuthority = regexp.MustCompile(`^` + userInfo + `(?:` + nameChar + `*|` + ipLiteral + `)(?::[0-9]*)?$`)
)

// ValidResourceURI checks an RFC 8707 resource identifier. A resource can be
// an opaque absolute URI and need not identify a network endpoint.
func ValidResourceURI(raw string) bool {
	scheme, rest, found := strings.Cut(raw, ":")
	return found && resourceScheme.MatchString(scheme) && validURIHierarchyAndQuery(rest)
}

// validURIReference checks absolute and relative references, including the
// optional fragment. A colon in the first path segment introduces a scheme.
func validURIReference(raw string) bool {
	base, fragment, _ := strings.Cut(raw, "#")
	if !uriPathQuery.MatchString(fragment) {
		return false
	}
	if i := strings.IndexAny(base, ":/?"); i >= 0 && base[i] == ':' {
		return ValidResourceURI(base)
	}
	return validURIHierarchyAndQuery(base)
}

func validURIHierarchyAndQuery(rest string) bool {
	if authority, ok := strings.CutPrefix(rest, "//"); ok {
		rest = ""
		if end := strings.IndexAny(authority, "/?"); end >= 0 {
			authority, rest = authority[:end], authority[end:]
		}
		host := resourceAuthority.FindStringSubmatch(authority)
		if host == nil {
			return false
		}
		if host[1] != "" {
			addr, err := netip.ParseAddr(host[1])
			if err != nil || !addr.Is6() {
				return false
			}
		}
	}
	return uriPathQuery.MatchString(rest)
}
