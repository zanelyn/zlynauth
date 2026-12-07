package oauthhttp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// Audience decodes the JWT aud claim's string and array-of-strings forms.
type Audience []string

// UnmarshalJSON accepts a single audience or an array of audience strings.
func (a *Audience) UnmarshalJSON(raw []byte) error {
	kind := jsontext.Value(raw).Kind()
	if kind == jsontext.KindString {
		var one string
		if err := json.Unmarshal(raw, &one); err != nil {
			return err
		}
		*a = Audience{one}
		return nil
	}
	if kind != jsontext.KindBeginArray {
		return errors.New("expected an audience string or array")
	}
	var values []*string
	if err := json.Unmarshal(raw, &values); err != nil {
		return err
	}
	audience := make(Audience, len(values))
	for i, value := range values {
		if value == nil {
			return errors.New("invalid null audience")
		}
		audience[i] = *value
	}
	*a = audience
	return nil
}
