# Formatting and verification

## Smallest sufficient verification

Start with the affected package and a real caller. Exercise conflicts and retries when changing persistent state. Run the repository's full quality gate for a release candidate or cross-repository change, and run race tests for concurrency. Record the command, toolchain, and observable result.

## Formatting

Run `task fmt:check` for the worktree. From the repository root, format selected Go files with `go -C engineering tool format write ../path/to/file.go`. The formatter reads the repository lint configuration and groups imports using each file's nearest `go.mod`.

The VS Code Go extension sends the buffer to `task fmt:stdin` from its working directory. For another source file, pass its contents on standard input and supply the path for module selection, for example `go -C engineering tool format stdin ../pkg/x.go < pkg/x.go` (formatted source is written to standard output).

Use UTF-8, LF, and a final newline on nonempty text files. Preserve intentional Markdown hard breaks. Use strict JSON in `.json` files; `.jsonc`, `.code-workspace`, `.code-snippets`, and supported `.vscode/*.json` configuration files (`settings.json`, `extensions.json`, `launch.json`, `tasks.json`, `mcp.json`) allow JSONC.

## Git index

Run `task check:staged` to check staged blobs, the staged formatting policy, and each file's nearest indexed `go.mod`. Partial staging and alternate indexes are supported. Install the optional hook with `task hooks:install`. If the repository already has a hook, call `task check:staged` from it. [Before committing](git.md#before-committing)

## Shared files

The tool version selected by the engineering module supplies eleven files. On first adoption, run `go -C engineering tool foundation init -root ..` from the repository root. Existing files must match the embedded bytes. Review differences before adopting them. Keep `engineering/foundation.lock` under version control.

After updating the module version, run `go -C engineering tool foundation sync -root ..`. The old lock identifies the installed baseline. Avoid editing managed files while `sync` is running. If a local edit conflicts, save local changes separately, restore the file from the old release (or replace it with the target release file), and rerun `sync` with the same version. An interruption can leave individual files updated with the previous lock still in place; rerun the same version to finish. Run `task check:foundation` to verify file contents and the complete lock offline.

## Shared tasks

| Check | Scope |
| --- | --- |
| `task fmt:check`, `task check:staged` | Worktree and index Go formatting, JSON/JSONC syntax, YAML conflict markers, and text encoding and line endings. |
| `task check:foundation` | Byte equality of shared files and their lock with the installed tool. |
| `task lint:config` | `golangci-lint` version alignment and `.golangci.yml` schema validation. |

Define project build, lint, test, race, and architecture tasks in the root `Taskfile.yaml`, and document release acceptance in the [project architecture guide](../architecture.md#releases). Run each maintained module independently and record native platform results separately from cross-platform dependency checks.
