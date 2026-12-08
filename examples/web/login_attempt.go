package main

import (
	"encoding/json/v2"
	"strings"
)

// loginAttempt is the application's server-side data for one sign-in.
type loginAttempt struct {
	Route    string `json:"route"`
	Binding  string `json:"binding"`
	Revision uint64 `json:"revision"`
	Epoch    uint64 `json:"epoch"`
}

func parseAttempt(value string) (loginAttempt, bool) {
	// An empty route or zero counter is meaningful only when explicitly recorded.
	var fields struct {
		Route    *string `json:"route"`
		Binding  *string `json:"binding"`
		Revision *uint64 `json:"revision"`
		Epoch    *uint64 `json:"epoch"`
	}
	if err := json.Unmarshal([]byte(value), &fields, json.RejectUnknownMembers(true)); err != nil ||
		fields.Route == nil || fields.Binding == nil || fields.Revision == nil || fields.Epoch == nil ||
		len(*fields.Binding) != 64 || strings.Trim(*fields.Binding, "0123456789abcdef") != "" {
		return loginAttempt{}, false
	}
	return loginAttempt{Route: *fields.Route, Binding: *fields.Binding, Revision: *fields.Revision, Epoch: *fields.Epoch}, true
}
