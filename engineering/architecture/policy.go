package main

import "github.com/zanelyn/go-foundation/architecture"

const (
	module     = "github.com/zanelyn/zlynauth"
	foundation = "github.com/zanelyn/go-foundation"
	oauthHTTP  = module + "/internal/oauthhttp"
	webOIDC    = module + "/internal/oidc"
	jwks       = module + "/internal/jwks"
	joseTest   = module + "/internal/josetest"
	goJose     = "github.com/go-jose/go-jose"
	oauth      = "golang.org/x/oauth2"
)

func packages(names ...string) []architecture.Scope {
	var scopes []architecture.Scope
	for _, name := range names {
		scopes = append(scopes, architecture.Exact(name))
	}
	return scopes
}

func projectPolicy() architecture.Policy {
	exact := architecture.Exact
	standard := &architecture.Access{}
	closure := func(deps ...string) *architecture.Access {
		return &architecture.Access{Allow: packages(deps...)}
	}
	api := &architecture.Access{Allow: packages(module)}
	library := []architecture.Package{
		{Directory: exact("."), Closure: standard, PublicAPI: standard},
		{Directory: exact("web"), Imports: architecture.Access{Allow: packages(module, oauthHTTP, webOIDC)},
			TestImports: packages(joseTest, oauth), PublicAPI: api,
			Closure: closure(module, oauthHTTP, webOIDC, jwks, oauth, oauth+"/internal")},
		{Directory: exact("native"), Imports: architecture.Access{Allow: packages(module, oauthHTTP, oauth)}, PublicAPI: api,
			Closure: closure(module, oauthHTTP, oauth, oauth+"/internal")},
		{Directory: exact("resource"), Imports: architecture.Access{Allow: packages(module, jwks, oauthHTTP)},
			TestImports: packages(joseTest), PublicAPI: api, Closure: closure(module, jwks, oauthHTTP)},
		{Directory: exact("internal/jwks"), Imports: architecture.Access{Allow: packages(module, oauthHTTP)},
			TestImports: packages(joseTest), Closure: closure(module, oauthHTTP)},
		{Directory: exact("internal/josetest"), Closure: standard},
		{Directory: exact("internal/oauthhttp"), Closure: standard},
		{Directory: exact("internal/oidc"), Imports: architecture.Access{Allow: packages(module, jwks, oauthHTTP, oauth)},
			TestImports: packages(joseTest), Closure: closure(module, jwks, oauthHTTP, oauth, oauth+"/internal")},
	}
	example := func(role string, deps ...string) architecture.Module {
		dir := "examples/" + role
		return architecture.Module{Directory: dir, Path: module + "/" + dir, Packages: []architecture.Package{
			{Directory: exact("."), Imports: architecture.Access{Allow: packages(deps...)}},
		}}
	}
	return architecture.Policy{
		Independent: true,
		Deny:        []architecture.Scope{architecture.Subtree("database/sql"), architecture.Subtree(goJose)},
		Targets:     []architecture.Target{{OS: "linux", Arch: "amd64"}, {OS: "windows", Arch: "amd64"}, {OS: "darwin", Arch: "amd64"}},
		Modules: []architecture.Module{
			{Directory: ".", Path: module, RequireClosure: true, RequirePublicAPI: true, Packages: library},
			{Directory: "engineering", Path: module + "/engineering", Packages: []architecture.Package{
				{Directory: exact("architecture"), Imports: architecture.Access{Allow: packages(foundation + "/architecture")}},
				{Directory: exact("candidate"), Imports: architecture.Access{Allow: packages("golang.org/x/mod/module", "golang.org/x/mod/zip")}},
			}},
			example("web", module, module+"/web"), example("native", module+"/native"), example("resource", module, module+"/resource"),
		},
	}
}
