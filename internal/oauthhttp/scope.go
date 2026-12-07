package oauthhttp

import (
	"encoding/json/v2"
	"errors"
	"strings"
)

// ScopeList decodes an explicit OAuth scope string. Its zero value represents an omitted field.
type ScopeList []string

// UnmarshalJSON requires one or more RFC 6749 scope tokens separated by single spaces.
func (s *ScopeList) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("invalid OAuth scope")
	}
	scopes := strings.Split(value, " ")
	if !ValidScopes(scopes) {
		return errors.New("invalid OAuth scope")
	}
	*s = scopes
	return nil
}

// ValidScopes checks RFC 6749 scope-token syntax. An empty list is valid.
func ValidScopes(scopes []string) bool {
	for _, scope := range scopes {
		// RFC 6749 scope-token excludes space, double quote, backslash and non-ASCII.
		if scope == "" || strings.IndexFunc(scope, func(c rune) bool {
			return c < 0x21 || c > 0x7e || c == '"' || c == '\\'
		}) >= 0 {
			return false
		}
	}
	return true
}
