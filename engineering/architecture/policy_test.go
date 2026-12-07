package main

import (
	"strings"
	"testing"
)

const jose = goJose + "/v4"

func TestSourcePolicy(t *testing.T) {
	tests := []struct {
		file, contents, want string
	}{
		{"future/future.go", "package future", "unregistered package"},
		{"internal/new/new.go", "package new", "unregistered package"},
		{"root.go", `package root; import "encoding/json"`, ""},
		{"external.go", `package root; import "example.com/crypto"`, "may not import"},
		{"root_linux.go", `package root; import "` + module + `/internal/oidc"`, "may not import"},
		{"web/role_windows.go", `package web; import "` + module + `/native"`, "may not import"},
		{"native/role_darwin.go", `package native; import "` + module + `/resource"`, "may not import"},
		{"resource/role_test.go", `package resource_test; import "` + module + `/web"`, "may not import"},
		{"resource/self_test.go", `package resource_test; import "` + module + `/resource"`, ""},
		{"internal/oidc/reverse_test.go", `package oidc; import "` + module + `/web"`, "may not import"},
		{"web/fixture.go", `package web; import "` + joseTest + `"`, "may not import"},
		{"web/fixture_test.go", `package web_test; import "` + joseTest + `"`, ""},
		{"web/testlib.go", `package web; import "` + jose + `"`, "may not import"},
		{"web/testlib_test.go", `package web_test; import "` + jose + `"`, "may not import"},
		{"examples/web/private.go", `package main; import "` + module + `/internal/oidc"`, "may not import"},
		{"native/driver.go", `package native; import "database/sql/driver"`, "may not import"},
		{"engineering/architecture/fake.go", `package main; import "notstdlib/driver"`, "may not import"},
		{"resource/cgo.go", `package resource; import "C"`, "may not import"},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			err := projectPolicy().CheckFile(tc.file, []byte(tc.contents))
			checkError(t, err, tc.want)
		})
	}
}

func checkError(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

func TestCompiledDependency(t *testing.T) {
	tests := []struct {
		pkg, dep string
		standard bool
		allowed  bool
	}{
		{module, "net/http", true, true},
		{module, jose, false, false},
		{module, module + "/internal/oauthhttp", false, false},
		{module + "/web", module, false, true},
		{module + "/web", webOIDC, false, true},
		{module + "/web", jose + "/cipher", false, false},
		{module + "/web", jose + "/jwt", false, false},
		{module + "/web", module + "/internal/oauthhttp", false, true},
		{module + "/web", module + "/internal/unregistered", false, false},
		{module + "/web", module + "/resource", false, false},
		{module + "/internal/oidc", module + "/web", false, false},
		{webOIDC, jwks, false, true},
		{module + "/internal/oidc", jose + "/jwt", false, false},
		{module + "/internal/oauthhttp", jose + "/json", false, false},
		{module + "/internal/oauthhttp", jose, false, false},
		{module + "/internal/oauthhttp", oauth, false, false},
		{module + "/internal/jwks", jose, false, false},
		{module + "/internal/jwks", jose + "/jwt", false, false},
		{jwks, webOIDC, false, false},
		{module + "/internal/jwks", oauth, false, false},
		{module + "/native", oauth, false, true},
		{module + "/native", oauth + "/internal", false, true},
		{module + "/native", jose + "/json", false, false},
		{module + "/native", jose, false, false},
		{module + "/native", jose + "/cipher", false, false},
		{module + "/native", jose + "/jwt", false, false},
		{module + "/native", webOIDC, false, false},
		{module + "/native", jwks, false, false},
		{module + "/native", foundation + "/cmd/format", false, false},
		{module + "/resource", jwks, false, true},
		{module + "/resource", jose, false, false},
		{module + "/resource", jose + "/jwt", false, false},
		{module + "/resource", webOIDC, false, false},
		{module + "/resource", oauth, false, false},
		{module + "/resource", oauth + "/internal", false, false},
		{module + "/resource", "github.com/zalando/go-keyring", false, false},
		{module + "/resource", "golang.org/x/sys/windows", false, false},
		{module + "/native", "modernc.org/sqlite", false, false},
		{module + "/native", "database/sql", true, false},
		{module + "/native", "database/sql/driver", true, false},
	}
	for _, tc := range tests {
		t.Run(tc.pkg+"/"+tc.dep, func(t *testing.T) {
			err := projectPolicy().CheckDependency(tc.pkg, tc.dep, tc.standard)
			if (err == nil) != tc.allowed {
				t.Errorf("compiledDependency(%q, %q, %t) = %v, want allowed=%t", tc.pkg, tc.dep, tc.standard, err, tc.allowed)
			}
		})
	}
}
