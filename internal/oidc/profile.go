package oidc

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/jwks"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// Keep optional claims independent: providers can return malformed values for
// one field while supplying usable values for the others.
type profileClaims map[string]jsontext.Value

func (c profileClaims) stringValue(name string) string {
	var value string
	if err := json.Unmarshal(c[name], &value); err != nil {
		return ""
	}
	return value
}

func (c profileClaims) audiences() []string {
	var audiences oauthhttp.Audience
	if json.Unmarshal(c["aud"], &audiences) != nil || slices.Contains(audiences, "") {
		return nil
	}
	return audiences
}

func (c profileClaims) validTimes(now time.Time) bool {
	_, _, valid := c.tokenTimes(now)
	return valid
}

func (c profileClaims) tokenTimes(now time.Time) (iat, exp oauthhttp.NumericDate, valid bool) {
	var nbf oauthhttp.NumericDate
	valid = (c["exp"] == nil || json.Unmarshal(c["exp"], &exp) == nil) &&
		(c["iat"] == nil || json.Unmarshal(c["iat"], &iat) == nil) &&
		(c["nbf"] == nil || json.Unmarshal(c["nbf"], &nbf) == nil) &&
		oauthhttp.ValidTokenTimes(now, exp, iat, nbf)
	return iat, exp, valid
}

func (c profileClaims) merge(id *Identity) {
	if name := c.stringValue("name"); name != "" {
		id.Name = name
	}
	if username := c.stringValue("preferred_username"); username != "" {
		id.PreferredUsername = username
	}
	if picture := c.stringValue("picture"); picture != "" {
		id.Picture = picture
	}
	if email := c.stringValue("email"); email != "" {
		if email != id.Email {
			id.Email, id.EmailVerified = email, nil
		}
		var verified *bool
		if err := json.Unmarshal(c["email_verified"], &verified); err == nil && verified != nil {
			id.EmailVerified = verified
		}
	}
}

// addUserInfo merges optional claims only after the response matches the verified subject.
func (p *Provider) addUserInfo(ctx context.Context, accessToken string, identity *Identity) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userInfoURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	wantType := "application/json"
	if p.infoAlgorithm != "" {
		wantType = "application/jwt"
	}
	req.Header.Set("Accept", wantType)
	// #nosec G704 -- Discovery validates the trusted issuer's HTTPS UserInfo endpoint.
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return
	}
	var body []byte
	var readErr error
	if matchesUserInfoResponse(resp, wantType) {
		body, readErr = io.ReadAll(resp.Body)
	}
	if err := resp.Body.Close(); err != nil || readErr != nil || body == nil {
		return
	}
	if p.infoAlgorithm != "" {
		body, err = p.keys.Verify(ctx, string(body), []zlynauth.SigningAlgorithm{p.infoAlgorithm}, jwks.UserInfo)
		if err != nil {
			return
		}
	}
	var claims profileClaims
	if json.Unmarshal(body, &claims) != nil || claims.stringValue("sub") != identity.Subject {
		return
	}
	if p.infoAlgorithm != "" && (claims.logoutEvent() != nil || claims.stringValue("iss") != p.issuer || !slices.Contains(claims.audiences(), p.oauth.ClientID) ||
		!claims.validTimes(time.Now())) {
		return
	}
	claims.merge(identity)
}

func matchesUserInfoResponse(resp *http.Response, wantType string) bool {
	types := resp.Header.Values("Content-Type")
	if resp.StatusCode != http.StatusOK || len(types) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(types[0])
	return err == nil && mediaType == wantType
}
