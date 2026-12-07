package oauthhttp

import (
	"net/url"
	"slices"
)

// ValidEndpointURL accepts a fixed HTTPS query only when it leaves the
// parameters owned by the client or callback available to the protocol.
func ValidEndpointURL(raw string, reserved ...string) bool {
	endpoint := ParseHTTPSURL(raw)
	if endpoint == nil {
		return false
	}
	query, err := url.ParseQuery(endpoint.RawQuery)
	return err == nil && !slices.ContainsFunc(reserved, query.Has)
}

// ValidAuthorizationEndpoint checks the code flow's query parameters in
// addition to those supplied by the specific client role.
func ValidAuthorizationEndpoint(raw string, roleParams ...string) bool {
	reserved := []string{"client_id", "response_type", "response_mode", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"}
	return ValidEndpointURL(raw, append(reserved, roleParams...)...)
}

// ValidTokenEndpoint leaves grant parameters and client authentication to the POST body or header.
func ValidTokenEndpoint(raw string) bool {
	return ValidEndpointURL(raw, "client_id", "client_secret", "grant_type", "code", "device_code", "redirect_uri", "code_verifier", "refresh_token", "resource", "scope")
}

// ValidAuthorizationResult requires one code or one error and disallows repeated error details.
// Authorization codes follow RFC 6749 Appendix A.11 (1*VSCHAR) and errors follow Appendix A.7 (1*NQSCHAR).
func ValidAuthorizationResult(params url.Values) bool {
	if len(params["code"])+len(params["error"]) != 1 || len(params["error_description"]) > 1 || len(params["error_uri"]) > 1 {
		return false
	}
	if len(params["error"]) == 1 {
		return validErrorCode(params.Get("error"))
	}
	return ValidCredential(params.Get("code"))
}

// validErrorCode checks the RFC 6749 error grammar, including spaces in extension codes.
func validErrorCode(value string) bool {
	for i := range len(value) {
		b := value[i]
		if b < 0x20 || b > 0x7e || b == '"' || b == '\\' {
			return false
		}
	}
	return value != ""
}

// ValidCredential accepts nonempty RFC 6749 VSCHAR sequences used for registered
// client IDs, client secrets, authorization codes and refresh tokens.
func ValidCredential(value string) bool {
	for i := range len(value) {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return value != ""
}

// ValidResponseIssuer applies the same RFC 9207 policy to successful and error responses.
// The configured issuer must advertise support before its callbacks may include iss.
func ValidResponseIssuer(params url.Values, issuer string, advertised bool) bool {
	values, present := params["iss"]
	if !advertised {
		return !present
	}
	return len(values) == 1 && values[0] == issuer
}
