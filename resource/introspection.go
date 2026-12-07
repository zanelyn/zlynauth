package resource

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// RFC 7662 uses integer timestamps, while JWT NumericDate allows fractions.
type introspectionDate oauthhttp.NumericDate

func (d *introspectionDate) UnmarshalJSON(data []byte) error {
	if bytes.ContainsAny(data, ".eE") {
		return ErrUnavailable
	}
	return (*oauthhttp.NumericDate)(d).UnmarshalJSON(data)
}

// The zero value means omitted. An explicit null is malformed.
type introspectionString struct {
	value   string
	present bool
}

func (s *introspectionString) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || data[0] != '"' || json.Unmarshal(data, &s.value) != nil {
		return ErrUnavailable
	}
	s.present = true
	return nil
}

func decodeIntrospection(document []byte, issuer string) (accessClaims, error) {
	var r struct {
		Active       *bool               `json:"active"`
		Issuer       introspectionString `json:"iss"`
		Type         introspectionString `json:"token_type"`
		Audience     oauthhttp.Audience  `json:"aud"`
		Expiry       introspectionDate   `json:"exp"`
		IssuedAt     introspectionDate   `json:"iat"`
		NotBefore    introspectionDate   `json:"nbf"`
		Subject      introspectionString `json:"sub"`
		ClientID     introspectionString `json:"client_id"`
		Scope        oauthhttp.ScopeList `json:"scope"`
		GrantType    introspectionString `json:"grant_type"`
		Grant        introspectionString `json:"gty"`
		TokenUse     introspectionString `json:"token_use"`
		Confirmation jsontext.Value      `json:"cnf"`
		ID           introspectionString `json:"jti"`
		Username     introspectionString `json:"username"`
	}
	if json.Unmarshal(document, &r) != nil || r.Active == nil ||
		r.Confirmation != nil && r.Confirmation[0] != '{' {
		return accessClaims{}, ErrUnavailable
	}
	if !*r.Active || r.Type.present && !strings.EqualFold(r.Type.value, "Bearer") ||
		r.Issuer.present && r.Issuer.value != issuer {
		return accessClaims{}, ErrInvalidToken
	}
	return accessClaims{
		Audience: r.Audience, Expiry: oauthhttp.NumericDate(r.Expiry),
		IssuedAt: oauthhttp.NumericDate(r.IssuedAt), NotBefore: oauthhttp.NumericDate(r.NotBefore),
		Subject: r.Subject.value, ClientID: r.ClientID.value, Scope: r.Scope,
		GrantType: r.GrantType.value, Grant: r.Grant.value, TokenUse: r.TokenUse.value,
		Confirmation: r.Confirmation,
	}, nil
}
