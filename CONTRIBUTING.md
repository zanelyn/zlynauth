# Contributing to ZlynAuth

Thank you for your interest in contributing to ZlynAuth.

## Before You Start

- Read the [engineering rules](AGENTS.md), [project architecture](docs/architecture.md), [package boundaries](docs/development/structure.md), and [Git and release conventions](docs/development/git.md).
- Install the Go version in [`go.mod`](go.mod), Git 2.40 or later (for `git archive --mtime`), Task 3.55.0, and the pinned `golangci-lint` version reported by `go -C engineering tool format version`.
- Keep each change focused on one clear purpose with matching tests and documentation. When updating `README.md`, keep `README.zh-CN.md` aligned in the same change.

## Verification

Run the local quality gate from the repository root before opening a pull request. Run `task check:staged` after staging your changes.

For changes affecting OAuth/OIDC protocol flows, JOSE verification, or standalone examples, also run the relevant scripts in the [acceptance guide](acceptance/README.md).

### POSIX shell

Enable cgo for `task test:race`. On Linux and other supported non-Darwin systems, install a C compiler. [Go race detector requirements](https://go.dev/doc/articles/race_detector#Requirements)

```sh
export GOFLAGS=" " GOWORK=off
task check
task test:race
```

### Windows PowerShell

On Windows amd64, use a C compiler with MinGW-w64 runtime libraries version 8 or later for `task test:race`. Run `go env CGO_ENABLED CC` to check that cgo is enabled and identify Go's C compiler. If Go uses GCC, `gcc --print-file-name=libsynchronization.a` should print a full path. [Go race detector requirements](https://go.dev/doc/articles/race_detector#Requirements)

```powershell
$env:GOFLAGS = ' '
$env:GOWORK = 'off'
task check
task test:race
```

## Pull Requests and Commits

- Use English Conventional Commits as defined in [Git and release conventions](docs/development/git.md#commit-boundaries-and-messages).
- Keep credentials, real tokens, private repository references, and local machine paths out of commits and issue reports.
- Report security issues privately through [SECURITY.md](SECURITY.md) rather than opening a public issue or pull request.
