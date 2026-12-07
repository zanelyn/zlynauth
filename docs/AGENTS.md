# Documentation Rules

## Ownership, Language, and Style

- Keep project status, adoption commands and navigation in the [README](../README.md). Put detailed guides in `docs/`. Give each rule one home and update affected commands and links with behavior changes. In consumer guides, use versioned source URLs rather than relative links for files outside that module's archive.
- Write engineering rules, the README, API documentation, and public examples in English. Write iteration plans, decisions, and execution records in Simplified Chinese. Preserve original quotations, identifiers, paths, and commands. If a Chinese README exists, keep it aligned with the English one.
- Use short sentences, concrete commands, and scannable lists. Omit tool internals and change history from usage guides, and limit claims to what the implementation and checks establish. Label planned features as planned and check edited commands, links, and formatting.

## API Contracts

- Exported Go declarations and their doc comments define the public API. Document caller-visible behavior there. Use runnable examples and Markdown guides for integration workflows, including failure and retry behavior. Link to the public declarations for individual types and operations.
- Keep implementation behavior, doc comments, and examples in sync.

## Plans, Decisions, and Execution Records

- Keep enduring decisions in `docs/project/decisions/`. Put version-specific plans and execution records, including patch work, under `docs/vX.Y/` when there is work to track.
- Put `Created`, `Updated`, `Status`, and `Related` below the title. Use ISO 8601 timestamps with a timezone offset. Use `draft`, `approved`, `in-progress`, `complete`, or `abandoned` for the status.
- Plans state the objective, scope, decisions, invariants, risks, open questions, and acceptance criteria. Execution records link to the plan and record actual changes, commands, results, and any missing evidence. Append dated corrections to preserve earlier evidence. Mark work complete once all acceptance criteria have been verified.
