# Git and Releases

## Commit Boundaries and Messages

- Keep each commit focused on one revertible purpose with its tests and documentation. Split unrelated features, fixes, refactors, and formatting.
- Use English Conventional Commits in the form `type(scope): imperative summary`, with one space after the colon and no trailing punctuation. Omit unnecessary scopes and use lowercase or kebab-case for scopes you keep. Aim for 72 characters and use at most 100. Describe the staged result. Leave file lists, run counts, and discussion history out of the title.
- Common types are `feat`, `fix`, `refactor`, `perf`, `docs`, `test`, `style`, `build`, `ci`, `chore`, and `revert`.
- Include a body for cross-module, migration, security, transaction, public behavior, and deployment changes, and whenever the title leaves the reason unclear. Explain dependency changes that affect callers or need context. Record the impact, migration steps, and checks that matter. Separate the title, body, and trailers with blank lines. Use `!` and a `BREAKING CHANGE:` trailer for incompatible changes, including during `0.x`.
- Use `Refs:` to link related work and use `Fixes #123` only for a resolved issue. Credit actual human co-authors. Keep temporary and work-in-progress commits out of shared history.

## Before Committing

1. Review `git status --short`, the diff and its statistics, and relevant untracked files. Preserve existing work. Keep secrets, private configuration, local workspace files, build outputs, logs, and temporary files out of commits.
2. Format edited files, stage explicit paths, and inspect `git diff --cached`. Stage the whole worktree only after reviewing all its contents and, when acting on a user's behalf, obtaining explicit authorization.
3. Run `task check:staged` and the [smallest sufficient verification](verification.md#smallest-sufficient-verification). Fix failures without bypassing checks. Compose the message from the index; when committing on a user's behalf, report the SHA, title, and remaining worktree state afterward.

## History and Pushes

When acting on a user's behalf, get explicit authorization before committing, amending, rebasing, tagging, or pushing (one authorization may cover an explicitly named sequence of operations). Before pushing, verify the remote, branch, outgoing commits, and worktree state. Get separate authorization for a force push.

Amend only the same unshared commit. Before rewriting history, verify the branch and commit range, make a recoverable backup, and identify references to the commits that will change.

## Releases

Identify releases with annotated Semantic Versioning tags. During 0.x use a patch for compatible fixes and a minor for new capabilities or breaking changes. Rehearse the exact candidate in a clean checkout and verify it through a consumer or deployment entry point. Record the source revision and artifact checksums. Follow the [project release procedure](../architecture.md#releases) for verification and publication. Preserve published tags and artifacts.
