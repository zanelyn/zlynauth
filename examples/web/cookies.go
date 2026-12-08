package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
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

// The process key and elapsed-time deadline let a page issue a binding before
// reserving a browser record. A restart also retires every unclaimed binding.
type browserBindings struct {
	key     [32]byte
	started time.Time
}

func newBrowserBindings() browserBindings {
	b := browserBindings{started: time.Now()}
	rand.Read(b.key[:])
	return b
}

func (b *browserBindings) tag(payload string) string {
	mac := hmac.New(sha256.New, b.key[:])
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func (b *browserBindings) issue(now time.Time) string {
	until := now.Sub(b.started) + anonymousLifetime
	payload := strconv.FormatInt(int64(until), 10) + "." + rand.Text()
	return b.tag(payload) + "." + payload
}

func (b *browserBindings) claimable(cookie string, now time.Time) bool {
	tag, payload, found := strings.Cut(cookie, ".")
	if !found || !hmac.Equal([]byte(tag), []byte(b.tag(payload))) {
		return false
	}
	expiry, _, _ := strings.Cut(payload, ".")
	until, err := strconv.ParseInt(expiry, 10, 64)
	return err == nil && now.Sub(b.started) < time.Duration(until)
}
