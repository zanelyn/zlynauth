module github.com/zanelyn/zlynauth/engineering

go 1.27.4

require (
	github.com/zanelyn/go-foundation v0.1.4
	golang.org/x/mod v0.43.0
)

require golang.org/x/sys v0.50.0 // indirect

tool (
	github.com/zanelyn/go-foundation/cmd/format
	github.com/zanelyn/go-foundation/cmd/foundation
	github.com/zanelyn/go-foundation/cmd/hooks
)
