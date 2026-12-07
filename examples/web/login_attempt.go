package main

import (
	"strconv"
	"strings"
)

// loginAttempt travels only in the OIDC client's server-side transaction.
type loginAttempt struct {
	binding         string
	epoch, revision uint64
}

func (a loginAttempt) encode() string {
	return a.binding + ":" + strconv.FormatUint(a.revision, 10) + ":" + strconv.FormatUint(a.epoch, 10)
}

func parseAttempt(value string) (loginAttempt, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 3 || !validDigest(parts[0]) {
		return loginAttempt{}, false
	}
	revision, revErr := strconv.ParseUint(parts[1], 10, 64)
	epoch, epochErr := strconv.ParseUint(parts[2], 10, 64)
	return loginAttempt{binding: parts[0], revision: revision, epoch: epoch}, revErr == nil && epochErr == nil
}

func validDigest(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}
