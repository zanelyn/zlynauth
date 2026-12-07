package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

const (
	sessionCookie = "__Host-zlynauth-example-session"
	browserCookie = "__Host-zlynauth-example-browser"
)

func sessionDigest(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func readCookie(r *http.Request, name string) string {
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 {
		return ""
	}
	return cookies[0].Value
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func browserKey(r *http.Request) string {
	return sessionDigest(readCookie(r, browserCookie))
}
