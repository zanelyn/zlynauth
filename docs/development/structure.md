# Go package and file boundaries

## Growing a Capability

1. Start from the consumer. Group operations with the same owner in one package. Split files when separate behaviors change for separate reasons.
2. Use a package-local implementation until a private dependency needs its own boundary. A capability can own `<capability>/internal/...`. Use module-level `internal/` for shared mechanisms or an adapter that contains an external implementation.
3. Publish a package when another caller needs a separately useful contract. Register every new public package explicitly. Put the project's approved families, edges, targets, and module roots in its [architecture policy](../../engineering/architecture/policy.go). Keep product names and directory choices there.
4. Introduce a Go module when consumers need a separately versioned dependency graph, toolchain floor, platform SDK, or release schedule. Measure the change with a clean consumer. Assign release ownership and exercise the nested module independently. Package count alone does not justify another module.
5. For commands, put configuration, composition, and process shutdown at the entry point. Define business operations with the component that owns them. Put persistence, transport, and operating-system details behind the relevant consumer boundary.

## Public Go Contracts

Define small interfaces where they are consumed. Prefer concrete return values and compile-time adapter assertions. A public core contract exposes types its owner can support. When an adapter exposes upstream types, allow their packages in its public API policy.

Pass context first on cancellable operations and propagate deadlines. Base limits and timeouts on protocol constraints or explicit operating budgets. Fit nested calls and retries within the remaining deadline. Give blocking cleanup that must outlive cancellation its own bounded budget. Bound concurrency and tie goroutine lifetimes to their owner. Keep external I/O outside storage transactions. Preserve safe causes with wrapping and check errors by type or identity. Keep raw inputs, credentials, and upstream diagnostics out of user-facing errors, logs, and unintended serialization.

## State, Security, and Contract Review

Keep one authoritative source for each piece of state. Reshape the model rather than layering special cases when the contract allows. Remove compatibility paths and tests that no supported contract, caller, or stored data requires.

Trace success and failure through the affected entry point:

- Verify who authenticates or authorizes, which writes commit together, what rolls back, when external I/O runs, and what the caller sees.
- Follow retries after partial failure, cancellation, and concurrent operations on the same state to confirm documented invariants hold.
- When changing a persistent adapter that owns a schema, test fresh initialization, restart, transactional failure, and upgrades against representative existing data.

## Go Comments

Start doc comments with the declared name. Document caller-visible invariants, zero values, error categories, ordering, concurrency, cancellation, lifetime, ownership, and side effects where relevant. Give temporary workarounds a removal condition. Keep change history in Git and record enduring design choices in [decision records](../AGENTS.md#plans-decisions-and-execution-records).

## Tests

- Keep tests next to the package. Group tests by behavior and use table-driven subtests for variants where they improve clarity.
- Prefer external `<pkg>_test` packages for public contracts. Use the owning package for behavior that requires access to unexported boundaries.
- Keep helpers and `testdata/` fixtures with their consumers. Test library behavior in its owning package. Exercise public contracts through the same entry points external callers use.
- When testing a specific rejection, vary one condition from a valid case and verify the outcome and side effects specified by the contract.
