package main

import (
	"encoding/json/v2"
	"errors"
	"html/template"
	"log"
	"net/http"
	"path"
	"strings"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

type oidcLogin interface {
	Begin(*http.Request, web.LoginOptions) (web.LoginRedirect, error)
	Callback(http.ResponseWriter, *http.Request) (web.CallbackResult, error)
	CanRequestAccountSelection() bool
	SupportsProviderLogout() bool
	VerifyBackChannelLogout(*http.Request) (web.LogoutEvent, error)
	ParseLogoutReturn(*http.Request) (zlynauth.Secret, error)
	PrepareLogout(web.LogoutOptions) (web.LogoutRequest, error)
}

var _ oidcLogin = (*web.Client)(nil)

type application struct {
	login        oidcLogin
	clientID     string
	accounts     map[string]map[string]string
	sessions     sessionStore
	logoutMethod string
}

const (
	sessionChangedFragment = "#session-changed"
	sessionChangedURL      = "/" + sessionChangedFragment
)

var pages = map[string]struct{ path, title string }{
	"":         {"/", "Application sign-in example"},
	"projects": {"/projects", "Projects"},
	"settings": {"/settings", "Settings"},
}

func (a *application) routes() http.Handler {
	mux := http.NewServeMux()
	for view, page := range pages {
		path := page.path
		if path == "/" {
			path = "/{$}"
		}
		loginPath := "/login"
		if view != "" {
			loginPath += "/" + view
		}
		mux.HandleFunc("GET "+path, a.page(page.title, loginPath))
		mux.HandleFunc("GET "+loginPath, a.begin(view, false))
	}
	mux.HandleFunc("GET /switch-account", a.begin("", true))
	mux.HandleFunc("GET "+callbackPath, a.callback)
	mux.HandleFunc("POST /logout", a.logout)
	mux.HandleFunc("GET "+logoutCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		state, err := a.login.ParseLogoutReturn(r)
		// This example always requests a public landing page without state.
		if err != nil || !state.IsZero() {
			http.Error(w, "Invalid sign-out return", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, sessionChangedURL, http.StatusSeeOther)
	})
	browserRoutes := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// ServeMux redirects unclean paths with their original query. Reject
		// these requests before a redirect can carry any query parameters.
		if (r.URL.ForceQuery || r.URL.RawQuery != "") && !canonicalPath(r.URL.Path) {
			http.Error(w, "Invalid request path", http.StatusBadRequest)
			return
		}
		if r.URL.EscapedPath() == backChannelLogoutPath {
			a.backChannelLogout(w, r)
			return
		}
		browserRoutes.ServeHTTP(w, r)
	})
}

func canonicalPath(p string) bool {
	clean := path.Clean(p)
	return strings.HasPrefix(p, "/") && (p == clean || clean != "/" && p == clean+"/")
}

var homePage = template.Must(template.New("home").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Application sign-in example</title>
<h1>{{.Title}}</h1>
<nav><a href="/projects">Projects</a> | <a href="/settings">Settings</a></nav>
{{if .Cancelled}}<p>Sign-in was cancelled.</p>{{end}}
{{if .LogoutUnavailable}}<p>Signed out of this app. Provider sign-out is unavailable.</p>{{end}}
{{if .Account}}
<p>Local account: {{.Account}}</p>
{{if .CanSwitch}}<p><a href="/switch-account">Switch account</a></p>{{end}}
<form method="post" action="/logout">
<input type="hidden" name="csrf" value="{{.LogoutCSRF}}">
<button name="scope" value="local">Sign out of this app</button>
{{if .CanProviderLogout}}<button name="scope" value="provider">Sign out of this app and provider</button>{{end}}
</form>
{{else}}
<p><a href="{{.LoginPath}}">Sign in</a></p>
{{end}}
<script>
const changes = "BroadcastChannel" in window
  ? new BroadcastChannel("zlynauth-example-session")
  : null;
if (location.hash === "#session-changed") {
  history.replaceState(null, "", location.pathname + location.search);
  changes?.postMessage("changed");
}
if (changes) changes.onmessage = () => location.reload();
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) location.reload();
});
window.addEventListener("pageshow", event => {
  if (event.persisted) location.reload();
});
</script>
</html>`))

func (a *application) page(title, loginPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := a.sessions.load(readCookie(r, sessionCookie))
		if session.account == "" {
			if cookie := a.sessions.pageCookie(readCookie(r, browserCookie)); cookie != "" {
				setCookie(w, browserCookie, cookie, 0)
			}
		}
		page := struct {
			Title, Account, LoginPath, LogoutCSRF   string
			CanSwitch, CanProviderLogout, Cancelled bool
			LogoutUnavailable                       bool
		}{
			Title: title, Account: session.account, LoginPath: loginPath, LogoutCSRF: session.logoutCSRF,
			CanSwitch: a.login.CanRequestAccountSelection(), CanProviderLogout: a.login.SupportsProviderLogout(),
			Cancelled:         r.URL.Query().Get("login") == "cancelled",
			LogoutUnavailable: r.URL.Query().Get("logout") == "unavailable",
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := homePage.Execute(w, page); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
}

func (a *application) browserAttempt(w http.ResponseWriter, r *http.Request) (loginAttempt, string, bool) {
	attempt, cookie, err := a.sessions.snapshot(readCookie(r, browserCookie), readCookie(r, sessionCookie))
	if errors.Is(err, errSessionChanged) {
		http.Error(w, "Browser binding changed. Sign out before starting a new sign-in.", http.StatusConflict)
		return loginAttempt{}, "", false
	}
	if err != nil {
		http.Error(w, "Sign-in capacity reached", http.StatusServiceUnavailable)
		return loginAttempt{}, "", false
	}
	return attempt, cookie, true
}

func (a *application) begin(route string, selectAccount bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if selectAccount && !a.login.CanRequestAccountSelection() {
			http.Error(w, "Account selection is unavailable", http.StatusBadRequest)
			return
		}
		attempt, cookie, ok := a.browserAttempt(w, r)
		if !ok {
			return
		}
		attempt.Route = route
		payload, err := json.Marshal(attempt)
		var redirect web.LoginRedirect
		if err == nil {
			redirect, err = a.login.Begin(r, web.LoginOptions{AppData: zlynauth.NewSecret(string(payload)), SelectAccount: selectAccount})
		}
		a.sessions.finishBegin(attempt.Binding, err == nil)
		if err == nil {
			if cookie != "" {
				setCookie(w, browserCookie, cookie, 0)
			}
			redirect.Redirect(w, r)
			return
		}
		switch {
		case errors.Is(err, web.ErrAccountSelectionUnavailable):
			http.Error(w, "Account selection is unavailable", http.StatusBadRequest)
		case errors.Is(err, web.ErrTooManyTransactions):
			http.Error(w, "Too many pending sign-ins", http.StatusTooManyRequests)
		case errors.Is(err, web.ErrTransactionStoreUnavailable):
			http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
		default:
			http.Error(w, "Sign-in unavailable", http.StatusInternalServerError)
		}
	}
}

func (a *application) callback(w http.ResponseWriter, r *http.Request) {
	result, err := a.login.Callback(w, r)
	switch {
	case errors.Is(err, web.ErrAccessDenied):
		http.Redirect(w, r, "/?login=cancelled", http.StatusSeeOther)
		return
	case errors.Is(err, web.ErrAccountSelectionUnavailable):
		http.Error(w, "Account selection is unavailable", http.StatusBadRequest)
		return
	case errors.Is(err, web.ErrProviderUnavailable):
		http.Error(w, "Sign-in provider unavailable", http.StatusServiceUnavailable)
		return
	case errors.Is(err, web.ErrTransactionStoreUnavailable):
		http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
		return
	case errors.Is(err, web.ErrInvalidCallback):
		http.Error(w, "Sign-in rejected", http.StatusBadRequest)
		return
	case errors.Is(err, web.ErrClientAuthenticationRejected):
		log.Print("oidc_client_authentication_rejected")
		http.Error(w, "Sign-in unavailable", http.StatusInternalServerError)
		return
	case err != nil:
		http.Error(w, "Sign-in unavailable", http.StatusInternalServerError)
		return
	}

	// Application admission depends on the verified issuer and subject.
	account := a.accounts[result.Identity.Issuer][result.Identity.Subject]
	if account == "" {
		http.Error(w, "This identity has no local account", http.StatusForbidden)
		return
	}
	// Only server-selected route names can select a destination after sign-in.
	admission, valid := parseAttempt(result.AppData.Value())
	if !valid {
		http.Error(w, "Invalid sign-in data", http.StatusBadRequest)
		return
	}
	page, ok := pages[admission.Route]
	if !ok {
		http.Error(w, "Unknown sign-in destination", http.StatusBadRequest)
		return
	}
	var hint zlynauth.Secret
	if a.logoutMethod == http.MethodPost && a.login.SupportsProviderLogout() {
		hint = result.IDTokenHint
	}
	upstream := providerSession{issuer: result.Identity.Issuer, clientID: a.clientID, subject: result.Identity.Subject, sid: result.SessionID}
	id, err := a.sessions.rotate(readCookie(r, sessionCookie), browserKey(r), admission, account, upstream, hint)
	if err != nil {
		http.Error(w, "Session changed. Start sign-in again.", http.StatusConflict)
		return
	}
	if id != "" {
		setCookie(w, sessionCookie, id, int(sessionLifetime.Seconds()))
	}
	http.Redirect(w, r, page.path+sessionChangedFragment, http.StatusSeeOther)
}

func (a *application) logout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid sign-out form", http.StatusBadRequest)
		return
	}
	scope := r.PostForm.Get("scope")
	if scope != "local" && scope != "provider" {
		http.Error(w, "Invalid sign-out option", http.StatusBadRequest)
		return
	}
	hint, ok := a.sessions.end(readCookie(r, sessionCookie), r.PostForm.Get("csrf"))
	if !ok {
		http.Error(w, "Sign-out request rejected", http.StatusForbidden)
		return
	}
	setCookie(w, sessionCookie, "", -1)
	if scope == "local" || !a.login.SupportsProviderLogout() {
		http.Redirect(w, r, sessionChangedURL, http.StatusSeeOther)
		return
	}

	// The application session is already gone, including if the provider request fails.
	request, err := a.login.PrepareLogout(web.LogoutOptions{IDTokenHint: hint})
	if err != nil {
		http.Redirect(w, r, "/?logout=unavailable"+sessionChangedFragment, http.StatusSeeOther)
		return
	}
	if a.logoutMethod == http.MethodPost {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := logoutForm.Execute(w, request); err != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}
	http.Redirect(w, r, request.RedirectURL(), http.StatusSeeOther)
}

var logoutForm = template.Must(template.New("logout").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Continue signing out</title>
<h1>Signed out of this app</h1>
<form method="post" action="{{.Endpoint}}">
{{range $name, $values := .Form}}{{range $values}}
<input type="hidden" name="{{$name}}" value="{{.}}">
{{end}}{{end}}
<button>Continue to the provider</button>
</form>
<script>
if ("BroadcastChannel" in window) {
  const changes = new BroadcastChannel("zlynauth-example-session");
  changes.postMessage("changed");
}
document.querySelector("form").submit();
</script>
</html>`))
