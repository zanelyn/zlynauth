# Documentation Rules

## Ownership, Language, and Style

- Keep project status, adoption commands and navigation in the [README](../README.md). Put detailed guides in `docs/`. Give each rule one home and update affected commands and links with behavior changes. In consumer guides, use versioned source URLs rather than relative links for files outside that module's archive.
- Write engineering rules, the README, CHANGELOG, API documentation, and public examples in English. Write decisions and active iteration notes in Simplified Chinese. Preserve original quotations, identifiers, paths, and commands. If a Chinese README exists, keep it aligned with the English one.
- Use short sentences, concrete commands, and scannable lists. Omit tool internals and change history from usage guides, and limit claims to what the implementation and checks establish. Label planned features as planned and check edited commands, links, and formatting.

## API Contracts

- Exported Go declarations and their doc comments define the public API. Document caller-visible behavior there. Use runnable examples and Markdown guides for integration workflows, including failure and retry behavior. Link to the public declarations for individual types and operations.
- Keep implementation behavior, doc comments, and examples in sync.

## Decisions and Release History

- Keep enduring architectural decisions in `docs/project/decisions/`. Record `Created`, `Updated`, `Status` (`draft`, `approved`, `superseded`, or `abandoned`), and `Related` below the title using ISO 8601 timestamps with a timezone offset. When replacing a decision, mark the old one `superseded` and link to the replacement.
- Record released changes, breaking changes, and upgrade steps in `CHANGELOG.md` (and optional GitHub Releases) rather than accumulating versioned acceptance directories on `main`.
- Keep iteration plans and execution records only while work is active; once a release ships, distill lasting rules into evergreen guides or decision records and let Git history and tags archive temporary records.
