# CLAUDE.md

**PySentry** - A fast, reliable security vulnerability scanner for Python projects, written in Rust.

## Rules

Each rule below exists because its violation shipped as a bug, a panic, or a security issue.

**Scope Discipline:**
- Do only what the task requires: no extra files, abstractions, dependencies, or features, no refactoring around a bug fix, no docstrings or annotations on code you did not change

**Stability Policy:**
- The CLI is the ONLY stable interface. Public Rust API stability is a non-goal - never propose compat shims or deprecation cycles for `lib.rs` items; prefer breaking changes. (The `rlib` crate type exists solely for the Python bindings.)
- `gh` is read-only in this repo (`gh pr view`, `gh issue view`, etc.): do not create, edit, or comment via `gh`. The one exception is the CI review job in `.github/workflows/claude.yml`, which posts its review with `gh pr comment`

**Resolver Isolation:**
- Resolvers run in isolated temp directories with the cache forced there (`UV_CACHE_DIR`, `PIP_CACHE_DIR`) - shared state or the project cache causes cross-project contamination
- Reference: `UvResolver::create_isolated_temp_dir()`, `PipToolsResolver::create_isolated_temp_dir()`
- Default timeout: 5 minutes (hardcoded) - may fail on slow networks/large dependency trees

**Error Handling & Safety:**
- Propagate errors with context (`?`, `.ok_or_else()`, `.context()`) - a panic crashes the binary for every user
- clippy (`unwrap_used`, `expect_used`, `indexing_slicing`; the gate runs with `-D warnings`) rejects `.unwrap()`/`.expect()`/`[]` outside tests. For an infallible-by-invariant call (e.g. `write!` into a `String`) add `#[allow(...)]` with a `// invariant: ...` comment saying why it cannot fail
- Exception: `let _ = self.cached_*.set()` is intentional - OnceLock set failure is benign
- Any other `let _ =` on a fallible call logs at WARN - silently swallowed errors are undebuggable in the field
- Public APIs return `Result<T>` for fallible operations

**Behavioral Invariants (each shipped as a bug at least once):**
- `fail_on` selects the exit condition only, never what is matched, reported, or displayed. `build_matcher_config` in `src/audit/pipeline.rs` pins `min_severity=Low` with a guard comment; this has regressed twice, so leave the pin alone
- Compare package names only via `PackageName` (`src/types.rs`): `PackageName::new` does full PEP 503 normalization (lowercase, then collapse `[-_.]+` runs to a single `-`), so `zope.interface`, `Zope_Interface`, and `zope-interface` compare equal; a property test in `src/types.rs` pins this against the PEP 503 reference. Raw string comparison shipped as cross-package vulnerability contamination once, so do not re-implement normalization elsewhere
- Per-group fail thresholds are **strictest-wins per context** (`effective_threshold` in `src/audit/pipeline.rs`): a finding's threshold is the MINIMUM across the contexts that reach it - each reaching `[groups.*]` contributes its threshold, and the main/prod context contributes the global `fail_on` ONLY when the package is main-reachable (`build_main_reachable`). Consequence: a group-only package may loosen below global, but a main-reachable package keeps global as a floor a group can only tighten. Do NOT collapse this to a plain `min(global, groups)` - that floors every package at global and silently breaks the loosen-dev case. Both attribution passes run ONLY when `[groups.*]` is configured
- Partial-fetch is **fail-closed by default** (`[sources].fail_on_partial = true`): when a source fails but ≥1 succeeds, the scan continues but exits 2 UNLESS `--no-fail-on-partial`. Total failure (all sources down) is always a hard error regardless of the knob. The partial marker is printed in EVERY format before the exit, so incompleteness is never silent. Do NOT flip the default to lenient

## Cross-File Invariants

When you change the left column, you MUST also do the middle column:

| If you change | You must also | Verify with |
|---|---|---|
| `Commands`/`ConfigCommands` dispatch in `src/main.rs` | mirror it in `src/python.rs` | `cargo check --all-features` |
| Serialization format of any cached payload | bump that cache's version marker (see Cache Safety) | `rg 'database_entry\('` / `RESOLUTION_CACHE_FORMAT_VERSION` |
| CLI args with `conflicts_with` constraints | re-check the invariant post-merge in `perform_audit` - clap only validates CLI args, NOT config-file values merged in later | regression test |
| Version in `Cargo.toml` | update hardcoded version strings in `README.md`, `docs/docs/troubleshooting.md`, `.github/ISSUE_TEMPLATE/bug_report.yml` (`pyproject.toml` is dynamic via maturin - no edit needed) | `rg '<old-version>'` returns nothing |
| Any user-facing option (new flag, or changed semantics) | wire BOTH entry paths - the CLI flag in `cli.rs` AND the config field through `merge.rs` - and test via a config file, not just the CLI. options that work on one path only have shipped as bugs | regression test with a `.pysentry.toml` fixture |

Note on `python.rs`: it is feature-gated (`#[cfg(feature = "python")]` in `lib.rs`), so plain `cargo check` will NOT compile it - drift only surfaces under `--all-features`. Do not edit `python.rs` preemptively; the exhaustive match makes the compiler catch real drift.

## Definition of Done

Before declaring any change complete, the gate must pass. Run it with one command:

```bash
just done
```

`just done` runs all three checks below. If `just` is unavailable, run them directly (`--all-features` is load-bearing - it compiles the feature-gated `python.rs`; note `cargo test` itself runs on default features because `--all-features` cannot link a test binary against the pyo3 extension-module):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Codebase Map

**Architecture:** Dual interface (Rust binary `pysentry` + Python package `pysentry-rs`)

One line per directory; read the module's `mod.rs`/source for current file layout.

- `src/main.rs` - CLI entry point and command dispatch
- `src/lib.rs` - `AuditEngine` API (high-level audit orchestrator)
- `src/cli.rs` - clap arg definitions
- `src/audit/` - Audit orchestration: CLI/config merging (`merge.rs`), pipeline execution (`pipeline.rs`)
- `src/commands/` - Subcommand handlers (`config`, `resolvers`, `check-version`)
- `src/cache/` - Multi-tier caching (`AuditCache`, `CacheEntry`)
- `src/dependency/` - Dependency scanning + external resolvers (uv preferred, pip-tools fallback)
- `src/parsers/` - Lock file and manifest parsers with priority system (see Parser Rules)
- `src/providers/` - Vulnerability data sources: PyPA, PyPI, OSV.dev + shared retry logic
- `src/vulnerability/` - Matching engine + database
- `src/output/` - Human, JSON, SARIF, markdown reports
- `src/maintenance/` - Package maintenance status checks
- `src/notifications/` - User-facing notices (e.g. version updates)
- `src/ci.rs` - CI environment detection
- `src/config.rs` - Hierarchical TOML config
- `src/python.rs` - PyO3 bindings mirroring `main.rs` dispatch (feature-gated, see Cross-File Invariants)

## Parser Rules

**Priority System:**
- Lower number = higher priority; lock files (priority 1) ALWAYS take precedence over manifest files
- Priority 1 (lock files): `lock.rs` (uv.lock), `poetry_lock.rs`, `pipfile_lock.rs`, `pylock.rs`
- Manifests (require external resolver): `pyproject.rs` (2), `pipfile.rs` (4), `pep723.rs` (5), `requirements.rs` (7)
- When adding a parser: return its priority via `ProjectParser::priority()`
- `manifest_reader.rs` reads direct deps from companion manifests (pyproject.toml, Pipfile)

**Known Limitations:**
- Path dependencies NOT extracted from lock files - virtual/editable installs skipped
- Poetry 2.x uses different marker format than 1.x - custom deserializer handles this
- Virtual packages and editable installs are excluded from vulnerability scans

## Cache Safety

- Atomic writes via temp-file + rename pattern - see `CacheEntry::write_atomic_sync`
- Idempotent deletes - `NotFound` errors treated as success
- Write failures only logged at WARN level, NEVER retried - retry storms corrupt the cache
- Resolution cache: 24h TTL by default (`[cache].resolution_ttl`), content-based keys (requirements + resolver + Python version)
- Vuln DB cache: 48h TTL by default (`[cache].vulnerability_ttl`)
- **Versioned cache keys:** any change to a cached payload's serialization format MUST bump that cache's version marker so old and new binaries never read each other's files. Vuln DB: the versioned source string each provider passes to `database_entry` (`pypa-vN`, `osv-vN-…`, `pypi-vN-…`). Resolution: `RESOLUTION_CACHE_FORMAT_VERSION` in `src/cache/audit.rs`. An old binary reading a new-format file has already shipped as a panic.

**Cache Locations:** `~/.cache/pysentry/vulnerability-db/`, `~/.cache/pysentry/dependency-resolution/`

## Rust Code Style

- New modules use `module_name.rs` (Rust 2024 convention); existing `mod.rs` files stay as they are
- Comments explain "why"; structure explains "what"
- Full words for variable names (`package_name` not `pkg`) - reduces cognitive load when scanning unfamiliar code. Exception: standard idioms like `i` for index

## Config & Runtime

**Config Discovery:** `.pysentry.toml`, then `pyproject.toml` `[tool.pysentry]` (project) → `~/.config/pysentry/config.toml` (user) → `/etc/pysentry/config.toml` (system, Unix only)
**Override Env Vars:** `PYSENTRY_CONFIG` (path override), `PYSENTRY_NO_CONFIG` (disable all config)

**CLI Structure:** See `src/cli.rs` (arg definitions), `src/audit/pipeline.rs` (audit execution), `src/commands/` (subcommand handlers), `src/main.rs` (dispatch)
- Main: `pysentry [options] [path]`
- Subcommands: `resolvers`, `check-version`, `config {init|validate|show|path}`

## Git Workflow

- Feature work lands on `dev`; releases merge `dev` → `main` via PR. NEVER target `main` directly
- Commit subjects: lowercase `type:` prefix - `feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `ci:`, `deps:`, and `ai:` for agent-tooling changes (CLAUDE.md, .claude/). Release commits are bare `vX.Y.Z`
- `AGENTS.md` is a symlink to `CLAUDE.md` - edit `CLAUDE.md` only
- Benchmarks are added AFTER a release via a `benchmark-X.Y.Z` branch - not part of the release PR

## Development Commands

```bash
just done                                              # gate: fmt-check + clippy + test (see Definition of Done)
cargo check --all-targets --all-features               # compiles the feature-gated python.rs

# Python bindings (requires maturin)
maturin develop                                        # dev build
maturin build --release                                # release wheel

cd benchmarks && python main.py                        # benchmarks
pre-commit run --all-files                             # hooks
```
