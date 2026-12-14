# RULES.md — Coding Agent Rules for Ferrous

These rules bind any coding agent (human or AI) working in this repository. They are enforced, not advisory: a change that violates them should not be merged, regardless of how small or "temporary" it claims to be.

## 1. DRY — Don't Repeat Yourself

- Before writing a function, search the crate for an existing one that does the same thing. Three uses of the same logic is one function too many left un-extracted.
- No copy-pasted match arms, parsers, or validation logic across `core`, `blocklist`, `api`, and `cli`. Shared logic lives in one crate and is imported, never duplicated "to keep crates independent."
- Config parsing, error types, and ID/identity types are defined once, in one place, and reused everywhere they're needed — never redefined per-module.
- A second blocklist format parser (Phase 1) must share the tokenizer/line-reader with the first; only the per-format interpretation step differs.

## 2. No DIY where a maintained crate exists

- Do not hand-roll: DNS wire format parsing, TLS, HTTP serving, WireGuard, SQLite access, or TOML parsing. Use `hickory-dns`, `rustls`, `axum`, `boringtun`, `rusqlite`/`sqlx`, `toml` respectively, as already decided in PLAN.md.
- Writing a custom implementation of something a well-maintained crate already does is only acceptable when the crate is benchmarked and found insufficient — not on a hunch. Document the benchmark in the PR description if this happens.
- The one place custom code is expected and required: the domain-suffix trie matcher (Phase 1). That's the project's actual contribution — don't outsource it, and don't let it sprawl into doing more than domain matching.

## 3. Error handling

- No `unwrap()` or `expect()` on any path that can be reached from network input, user config, or a blocklist file. Every fallible path returns a typed `Result`.
- `unwrap()` is permitted only in tests and in code that is provably unreachable (document why, inline, at the call site).
- One error enum per crate boundary. Don't let `anyhow::Error` leak across crate APIs — convert to a typed error at the boundary so callers can match on failure modes.
- A query that fails to resolve, parse, or match must never crash the server. Log it, count it, return a safe default (usually: fail open to the upstream resolver, not fail closed and break the user's internet).

## 4. Function and module size

- A function doing more than one clearly-nameable thing gets split. If you can't name what it does in five words without "and," split it.
- No function over ~50 lines without a specific justification written as a comment above it.
- No module over ~400 lines. When a module grows past that, it's telling you it has more than one responsibility — split along that line, not by arbitrary line count.

## 5. Tests are not optional

- Every blocklist format parser ships with test fixtures covering: a normal entry, a comment line, a malformed line, an empty file, and at least one real-world sample pulled from an actual list (StevenBlack, EasyList, OISD).
- The trie matcher ships with a benchmark test (`criterion`) from day one, not added later "when it matters." Phase 0 and Phase 1 exit criteria are benchmarks — they need to exist as runnable tests, not a one-off manual measurement.
- Every API endpoint has at least one test for the happy path and one for a rejected/invalid input.
- No PR merges with reduced test coverage on the files it touches, no exceptions for "it's just glue code."

## 6. No speculative generality

- Don't add a config option, trait, or abstraction layer for a use case that isn't in PLAN.md yet. If Phase 4 isn't started, don't pre-build its hooks into Phase 1 code.
- Prefer a concrete type over a generic/trait abstraction until there are at least two real call sites that need the abstraction. One caller does not justify a trait.

## 7. Dependencies

- Every new crate dependency is justified in the PR: what it replaces, why it's needed, what its maintenance status is (check: last published version, open issue count, whether it's used by other serious projects).
- No dependency pulled in "just in case." If it's not used in the commit that adds it, it doesn't go in `Cargo.toml`.
- Run `cargo audit` and `cargo deny check` before any dependency bump; a flagged advisory blocks the merge until resolved or explicitly accepted with a written reason.

## 8. Formatting and lints

- `cargo fmt` and `cargo clippy --all-targets --all-features -- -D warnings` must pass cleanly before any commit. Clippy warnings are not suppressed with `#[allow(...)]` without a comment explaining why the lint doesn't apply here.
- `unsafe` blocks require a `// SAFETY:` comment immediately above explaining exactly what invariant makes the block sound. No `unsafe` without one.

## 9. Commits and PRs

- One logical change per commit. A commit message states what changed and why, not just what files moved.
- A PR that touches the DNS hot path (query parsing, trie lookup, response building) includes a before/after benchmark number in the description — this project's entire premise is speed, so every change to that path is measured, not assumed.
- No merging a phase's code before that phase's exit criterion (per PLAN.md) has a passing, committed test or benchmark proving it.

## 10. Security baseline

- Treat every byte from the network (DNS queries, DoH/DoT bodies, WireGuard handshakes) as hostile input. Parse defensively; malformed input is a logged, counted, dropped packet — never a panic.
- No secrets (WireGuard keys, API tokens) in logs, error messages, or committed config examples. Example configs use placeholder values clearly marked as such.
- Any code touching the query log or client identity data considers privacy by default: no more retained than Phase 2's stated bounded-retention policy, no new persistent store added without updating that policy in PLAN.md.
